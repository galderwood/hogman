//! Zero-cloud-kill-switch cryptographic Layer-0 [`RevocationVerifier`] with lock-free
//! registry fetch and per-pen deny cooldown (`C5`), plus local revocation/freeze transition helpers.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::{AuthorityState, Ed25519PublicKey, GroupId};
use hogman_net::endpoint::{RevocationAction, RevocationVerifier};
use hogman_net::transport::{BoxFuture, PenId};

use crate::ops::{self, SyncPenOutcome};
use crate::state::{
    ClientStore, HotKeySlot, HotKeychainStore, OwnerKeyAccess, OwnerKeyVaultStore, PenClientRecord,
    PenLifecycleStatus, open_hot_keychain, open_owner_vault, open_owner_vault_readonly,
};

use super::runtime::DaemonInner;

/// Default per-pen cooldown between relay `Deny`-triggered Layer-0 revocation rechecks (`C5`).
pub const DEFAULT_DENY_RECHECK_COOLDOWN: Duration = Duration::from_secs(15);

/// Cryptographic Layer-0 [`RevocationVerifier`] wired into every pen's [`hogman_net::endpoint::PenEndpointConfig`].
///
/// Security & concurrency contracts (`C5`):
/// - Enforces a per-pen cooldown (`DEFAULT_DENY_RECHECK_COOLDOWN = 15 s`) so repeated relay
///   `Deny` hints cannot hammer `hogman-registry` or stall other pens.
/// - NEVER holds `store_lock` across async network HTTP I/O: briefly loads local pins/keys,
///   releases `store_lock`, fetches & verifies from `hogman-registry`, then briefly re-acquires
///   `store_lock` to persist atomically.
/// - Returns [`RevocationAction::ShutdownEndpoint`] **strictly** when verified Layer-0
///   [`AuthorityState`] confirms self-revocation or active-epoch equivocation freeze.
pub struct Layer0RevocationVerifier {
    state_dir: PathBuf,
    group_id: GroupId,
    allow_insecure_http: bool,
    store_lock: Arc<Mutex<()>>,
    daemon: Option<Weak<DaemonInner>>,
    cooldown: Duration,
    last_recheck: StdMutex<Option<Instant>>,
}

impl fmt::Debug for Layer0RevocationVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Layer0RevocationVerifier")
            .field("state_dir", &self.state_dir)
            .field("group_id", &self.group_id)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("cooldown", &self.cooldown)
            .finish()
    }
}

impl Layer0RevocationVerifier {
    /// Creates a verifier bound to a running [`DaemonInner`] with default `15 s` deny cooldown.
    pub(super) fn for_daemon(inner: &Arc<DaemonInner>, group_id: GroupId) -> Self {
        Self {
            state_dir: inner.config.state_dir.clone(),
            group_id,
            allow_insecure_http: inner.config.allow_insecure_http,
            store_lock: Arc::clone(&inner.store_lock),
            daemon: Some(Arc::downgrade(inner)),
            cooldown: DEFAULT_DENY_RECHECK_COOLDOWN,
            last_recheck: StdMutex::new(None),
        }
    }

    /// Creates a standalone verifier operating directly on `state_dir` (for tests or custom callers).
    pub fn standalone(state_dir: PathBuf, group_id: GroupId, allow_insecure_http: bool) -> Self {
        Self {
            state_dir,
            group_id,
            allow_insecure_http,
            store_lock: Arc::new(Mutex::new(())),
            daemon: None,
            cooldown: DEFAULT_DENY_RECHECK_COOLDOWN,
            last_recheck: StdMutex::new(None),
        }
    }

    /// Overrides the per-pen deny recheck cooldown (primarily for deterministic tests).
    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    /// Expires the per-pen deny recheck cooldown deterministically for unit tests without
    /// wall-clock sleeps.
    #[cfg(test)]
    pub fn reset_cooldown_for_test(&self) {
        let expired = Instant::now().checked_sub(self.cooldown + Duration::from_secs(1));
        *self.last_recheck.lock().expect("cooldown mutex poisoned") = expired;
    }

    async fn check_layer0_revocation(&self) -> RevocationAction {
        // Enforce per-pen cooldown BEFORE acquiring store_lock or hitting hogman-registry (C5).
        if !self.cooldown.is_zero() {
            let mut last = self.last_recheck.lock().expect("cooldown mutex poisoned");
            if let Some(prev) = *last
                && prev.elapsed() < self.cooldown
            {
                debug!(
                    group_id = %self.group_id.to_hex(),
                    cooldown_secs = self.cooldown.as_secs(),
                    "skipping Layer-0 revocation recheck during per-pen deny cooldown"
                );
                return RevocationAction::KeepRunning;
            }
            *last = Some(Instant::now());
        }

        // Stage 1 (brief lock, zero network): snapshot local pins + keys.
        let prepared = {
            let _guard = self.store_lock.lock().await;
            let state_dir = self.state_dir.clone();
            let gid_hex = self.group_id.to_hex();
            let allow_insecure_http = self.allow_insecure_http;
            let opt = tokio::task::spawn_blocking(move || {
                let store = match ClientStore::open(state_dir.clone()) {
                    Ok(s) => s,
                    Err(err) => {
                        warn!(
                            group_id = %gid_hex,
                            %err,
                            "Layer0RevocationVerifier failed opening ClientStore in stage 1"
                        );
                        return None;
                    }
                };
                let keychain = match open_hot_keychain(&state_dir) {
                    Ok(kc) => kc,
                    Err(err) => {
                        warn!(
                            group_id = %gid_hex,
                            %err,
                            "Layer0RevocationVerifier failed opening hot keychain in stage 1"
                        );
                        return None;
                    }
                };
                match ops::prepare_pen_sync(&store, &keychain, &gid_hex, None, allow_insecure_http)
                {
                    Ok(p) => Some(p),
                    Err(err) => {
                        warn!(
                            group_id = %gid_hex,
                            %err,
                            "Layer0RevocationVerifier failed preparing pen sync in stage 1"
                        );
                        None
                    }
                }
            })
            .await
            .unwrap_or_else(|err| {
                warn!(
                    group_id = %self.group_id.to_hex(),
                    %err,
                    "Layer0RevocationVerifier stage 1 task panicked"
                );
                None
            });
            match opt {
                Some(p) => p,
                None => return RevocationAction::KeepRunning,
            }
        };

        // Stage 2 (NO lock): async HTTP fetch & cryptographic verification against hogman-registry.
        let fetched = match ops::fetch_pen_sync_network_with_owner_fallback(&prepared, || {
            let owner_vault = open_owner_vault_readonly(&self.state_dir);
            match owner_vault.try_load_unattended(self.group_id) {
                Ok(OwnerKeyAccess::Unlocked(keys)) => Some(keys.sk_owner),
                Ok(OwnerKeyAccess::Absent | OwnerKeyAccess::Locked(_)) => None,
                Err(err) => {
                    warn!(
                        group_id = %self.group_id.to_hex(),
                        %err,
                        "Layer0RevocationVerifier failed loading owner signing key for sync fallback"
                    );
                    None
                }
            }
        })
        .await
        {
            Ok(f) => f,
            Err(err) => {
                debug!(
                    %err,
                    group_id = %self.group_id.to_hex(),
                    "Layer0RevocationVerifier sync failed; keeping endpoint running (zero cloud kill-switch)"
                );
                return RevocationAction::KeepRunning;
            }
        };

        // Stage 3 (brief lock, atomic persist + monotonic verification).
        let (confirmed, confirmed_self_revoked) = {
            let _guard = self.store_lock.lock().await;
            let state_dir = self.state_dir.clone();
            let group_id = self.group_id;
            tokio::task::spawn_blocking(move || {
                let mut store = match ClientStore::open(state_dir.clone()) {
                    Ok(s) => s,
                    Err(err) => {
                        warn!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "Layer0RevocationVerifier failed opening ClientStore in stage 3"
                        );
                        return (false, false);
                    }
                };
                let hot = match open_hot_keychain(&state_dir) {
                    Ok(kc) => kc,
                    Err(err) => {
                        warn!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "Layer0RevocationVerifier failed opening hot keychain in stage 3"
                        );
                        return (false, false);
                    }
                };
                let owner = match open_owner_vault(&state_dir) {
                    Ok(v) => v,
                    Err(err) => {
                        warn!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "Layer0RevocationVerifier failed opening owner vault in stage 3"
                        );
                        return (false, false);
                    }
                };
                let device_pubkey = prepared.rec.device_pubkey;
                match ops::apply_pen_sync_result_split(
                    &mut store, &hot, &owner, &prepared, fetched, false, false,
                ) {
                    Ok((outcome, _)) => {
                        ops::log_sync_pending_notices_warn(&outcome);
                        if (outcome.revoked || outcome.frozen || outcome.pending_delete)
                            && outcome.layer0_revocation_confirmed
                        {
                            let confirmed_any = confirm_revoked_or_frozen_in_store(
                                &mut store,
                                &group_id,
                                &device_pubkey,
                            );
                            let self_revoked = outcome.revoked
                                && confirm_self_revoked_in_store(
                                    &mut store,
                                    &group_id,
                                    &device_pubkey,
                                );
                            (confirmed_any, self_revoked)
                        } else {
                            (false, false)
                        }
                    }
                    Err(err) => {
                        debug!(
                            %err,
                            group_id = %group_id.to_hex(),
                            "Layer0RevocationVerifier apply failed; keeping endpoint running"
                        );
                        (false, false)
                    }
                }
            })
            .await
            .unwrap_or((false, false))
        };

        if confirmed {
            if let Some(weak) = &self.daemon
                && let Some(inner) = weak.upgrade()
            {
                let reason = if confirmed_self_revoked {
                    "device revoked in verified Layer-0 authority log"
                } else {
                    "pen frozen or pending deletion"
                };
                inner.emit_pen_revoked_if_tracked(&self.group_id, None, reason);
                // Do not call endpoint_mgr.deactivate_pen synchronously here because
                // ManagedPenEndpoint's revocation monitor closes its own endpoint
                // immediately upon receiving RevocationAction::ShutdownEndpoint.
                // `teardown_pen(..., false, false)` bumps `pen_teardown_gen`, removes
                // any live RunningPen without touching `reconcile_lock` (100% deadlock-free),
                // and defers `ep_ports` unregistration until the endpoint actually closes.
                let (closed_ep, ep_ports) = inner
                    .teardown_pen_deferring_endpoint_close(&self.group_id)
                    .await;
                if confirmed_self_revoked {
                    super::hosting::clear_pen_acme_certs_on_disk(
                        &inner.config.state_dir,
                        &self.group_id,
                    )
                    .await;
                }
                inner.publish_snapshots().await;
                // Wait for the revoked endpoint to close and deactivate any raced replacement
                // endpoint BEFORE unregistering its forbidden loopback/self ports.
                let bg_inner = Arc::clone(&inner);
                let bg_gid = self.group_id;
                tokio::spawn(async move {
                    struct DeferredPortsGuard {
                        inner: Arc<DaemonInner>,
                        ports: Vec<u16>,
                    }
                    impl Drop for DeferredPortsGuard {
                        fn drop(&mut self) {
                            for port in self.ports.drain(..) {
                                self.inner.unregister_forbidden_port(port);
                            }
                        }
                    }
                    let _ports_guard = DeferredPortsGuard {
                        inner: Arc::clone(&bg_inner),
                        ports: ep_ports,
                    };
                    if let Some(ep) = closed_ep {
                        ep.endpoint().closed().await;
                    }
                    bg_inner.deactivate_endpoint_if_inactive(&bg_gid).await;
                });
            } else if confirmed_self_revoked {
                super::hosting::clear_pen_acme_certs_on_disk(&self.state_dir, &self.group_id).await;
            }
            RevocationAction::ShutdownEndpoint
        } else {
            RevocationAction::KeepRunning
        }
    }
}

impl RevocationVerifier for Layer0RevocationVerifier {
    fn verify_revocation(
        &self,
        pen_id: PenId,
        relay_url: Url,
        reason: String,
    ) -> BoxFuture<'_, RevocationAction> {
        Box::pin(async move {
            if pen_id != *self.group_id.as_bytes() {
                return RevocationAction::KeepRunning;
            }
            debug!(
                group_id = %self.group_id.to_hex(),
                relay = %relay_url,
                reason = %reason,
                "relay reported auth denial; verifying against Layer-0 authority log"
            );
            self.check_layer0_revocation().await
        })
    }
}

/// Verifies strictly against the persisted verified Layer-0 authority log that
/// `device_pubkey` is revoked, the pen is frozen by equivocation, or the pen is pending deletion.
pub(super) fn confirm_revoked_or_frozen_in_store(
    store: &mut ClientStore,
    group_id: &GroupId,
    device_pubkey: &Ed25519PublicKey,
) -> bool {
    match store.load_pen_authority_log(group_id) {
        Ok(Some(state)) => {
            state.revoked_pubkeys().contains(device_pubkey)
                || state.is_frozen()
                || state.is_pending_delete()
        }
        _ => false,
    }
}

fn confirm_self_revoked_in_store(
    store: &mut ClientStore,
    group_id: &GroupId,
    device_pubkey: &Ed25519PublicKey,
) -> bool {
    match store.load_pen_authority_log(group_id) {
        Ok(Some(state)) => state.revoked_pubkeys().contains(device_pubkey),
        _ => false,
    }
}

/// Evaluates a verified local [`AuthorityState`] transition for `rec`, wiping `GMK`
/// and entering `Quarantined` / `Frozen` if confirmed.
pub(super) fn evaluate_local_state_transition(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    rec: &PenClientRecord,
    state: &AuthorityState,
    allow_insecure_http: bool,
) -> anyhow::Result<SyncPenOutcome> {
    if state.revoked_pubkeys().contains(&rec.device_pubkey) {
        let (persisted, ()) = store.commit_pen_then_run_locked(
            &rec.group_id,
            None,
            |q_rec| {
                q_rec.verify_authority_state(state)?;
                q_rec.zeroize_gmk_and_caches();
                q_rec.status = PenLifecycleStatus::Quarantined {
                    reason: "RevokeDevice(self) confirmed in verified Layer-0 authority log"
                        .to_owned(),
                    revoked_at_seq: Some(state.head_seq()),
                    webview_cache_purged: true,
                };
                Ok(())
            },
            |q_rec, root_dir| {
                // Commit `Quarantined` first and wipe GMK + wakes.json while still holding exclusive
                // `.state.lock` so concurrent PO Box / sync tasks cannot resurrect GMK on disk
                // (`I-158`) and any delete failure still leaves the pen safely non-`Active` for
                // subsequent startup/sync GMK/wakes sweeps.
                let delete_res = keychain.delete_hot_secret(&HotKeySlot::PenGmk(rec.group_id));
                let wakes_res = crate::state::wipe_pen_wakes_file_locked(root_dir, &rec.group_id);
                crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                    root_dir,
                    &q_rec.pen_slug,
                    allow_insecure_http,
                );
                delete_res?;
                wakes_res
            },
        )?;
        return Ok(SyncPenOutcome {
            group_id: rec.group_id,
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
        });
    }
    if state.is_frozen() {
        let (persisted, ()) = store.commit_pen_then_run_locked(
            &rec.group_id,
            None,
            |frozen_rec| {
                frozen_rec.verify_authority_state(state)?;
                frozen_rec.zeroize_gmk_and_caches();
                frozen_rec.status = PenLifecycleStatus::Frozen {
                    equiv_seq: state.equiv_seq().unwrap_or(state.head_seq()),
                };
                Ok(())
            },
            |_, _| {
                // Commit `Frozen` first and wipe GMK while still holding exclusive
                // `.state.lock` so concurrent `load_or_unwrap_verified_pen_gmk` calls can never
                // resurrect the wiped GMK (`I-158`), and any delete failure still leaves the pen
                // safely `Frozen` for subsequent startup/sync GMK sweeps.
                keychain.delete_hot_secret(&HotKeySlot::PenGmk(rec.group_id))?;
                Ok(())
            },
        )?;
        return Ok(SyncPenOutcome {
            group_id: rec.group_id,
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
        });
    }
    if state.is_pending_delete() {
        let delete_seq = state.pending_delete_seq().unwrap_or(state.head_seq());
        let requested_at_unix = state.pending_delete_requested_at_unix().unwrap_or(0);
        let delete_at_unix = (requested_at_unix > 0)
            .then_some(requested_at_unix)
            .and_then(|t| t.checked_add(hogman_dag::PEN_DELETE_GRACE_SECS))
            .and_then(|t| i64::try_from(t).ok());
        let (persisted, ()) = store.commit_pen_then_run_locked(
            &rec.group_id,
            None,
            |pd_rec| {
                pd_rec.verify_authority_state(state)?;
                pd_rec.zeroize_gmk_and_caches();
                pd_rec.record_verified_authority_head(state);
                pd_rec.status = PenLifecycleStatus::PendingDelete {
                    delete_seq,
                    requested_at_unix,
                    delete_at_unix,
                };
                Ok(())
            },
            |pd_rec, root_dir| {
                let delete_res = keychain.delete_hot_secret(&HotKeySlot::PenGmk(rec.group_id));
                let wakes_res = crate::state::wipe_pen_wakes_file_locked(root_dir, &rec.group_id);
                crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                    root_dir,
                    &pd_rec.pen_slug,
                    allow_insecure_http,
                );
                delete_res?;
                wakes_res
            },
        )?;
        return Ok(SyncPenOutcome {
            group_id: rec.group_id,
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
        });
    }
    let wakes_report =
        crate::state::reconcile_wakes_with_authority_atomic(store.root_dir(), &rec.group_id, state)?;
    Ok(SyncPenOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug.clone(),
        head_seq: state.head_seq(),
        owner_epoch: state.owner_epoch(),
        gmk_epoch: state.gmk_epoch(),
        directory_seq: rec.directory_seq,
        device_pubkey: rec.device_pubkey,
        wrapped_gmk_bytes: 0,
        gmk_unwrap_ok: ops::load_pen_gmk(keychain, rec.group_id)?.is_some(),
        revoked: false,
        frozen: false,
        pending_delete: false,
        layer0_revocation_confirmed: false,
        registry_access_denied: false,
        allowed_relay_urls: rec.allowed_relay_urls.iter().map(Url::to_string).collect(),
        new_member_devices: Vec::new(),
        hosting_enabled_notice: false,
        pending_notices: rec.pending_notices.clone(),
        committed_owner_ek: false,
        self_revokes_since_gmk_rotation: 0,
        revoked_published_wakers: wakes_report.revoked_published_wakers,
        directory: rec.directory.clone(),
    })
}
