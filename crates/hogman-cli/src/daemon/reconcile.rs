//! Per-pen lifecycle reconciliation: starting/stopping `ManagedPenEndpoint` +
//! `BlindConnectProxy`, background pending-join auto-sync + TTL expiry cleanup (`#4392`, `#4395`),
//! lock-free registry sync (`C5`), verified Layer-0 route table updates (`C4`), and teardown.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use dashmap::DashMap;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::{AuthorityState, Ed25519SecretKey, GroupId, derive_pen_transport_key};
use hogman_hostd::game_host::GameHostRegistry;
use hogman_hostd::stream_host::StreamHostRegistry;
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::PenTransport;

use crate::blind_proxy::{BlindConnectProxy, BlindProxyConfig, IrohPenTunnelDialer};
use crate::ops::{self, ResolvedConnectService, ResolvedShareRoute, SyncPenOutcome};
use crate::state::{
    ClientStore, HotKeySlot, HotKeychainStore, OwnerKeyAccess, OwnerKeyVaultStore, PenClientRecord,
    PenLifecycleStatus, open_hot_keychain, open_owner_vault, open_owner_vault_readonly,
    validate_control_plane_url,
};

use super::api_dial_adapter::ApiDialPool;
use super::autorenew::run_autorenew_pass_for_pen;
use super::connects::ConnectSupervisor;
use super::events::{DaemonEvent, PenEventSnapshot, diff_pen_event_snapshots, pen_revoked_event};
use super::hosting::{
    SelfDialSlot, clear_pen_acme_certs_on_disk, make_self_dial_opener,
    merge_local_hosted_shares_for_self_dial, stop_embedded_host,
};
use super::inbound_router::{
    DEFAULT_PEN_MAX_INBOUND_CONNECTIONS, PenInboundRouter, SendConnectionHandler,
};
use super::resolver::{DynamicShareHostResolver, LivePenRouteTable, VerifiedAuthorityRoutes};
use super::revocation::{Layer0RevocationVerifier, confirm_revoked_or_frozen_in_store};
use super::runtime::{DaemonInner, RunningPen};
use super::sync_loop::{
    HostSharesAutoRepublishState, PenSseWatchParams, PoboxWake, PoboxWakeSignal,
    spawn_pen_sse_watcher_with_pobox, spawn_pobox_wake_worker_for_pen,
};

struct PenSnapshotFromDisk {
    rec: PenClientRecord,
    has_gmk: bool,
    authority_state: Option<AuthorityState>,
    authority_routes: VerifiedAuthorityRoutes,
    resolved_shares: Vec<ResolvedShareRoute>,
    resolved_connect_services: Vec<ResolvedConnectService>,
    revoked_published_wakers: Vec<crate::state::RevokedPublishedWaker>,
    authority_log_error: bool,
    master_seed: Option<Zeroizing<[u8; 32]>>,
}

pub(super) type LockFreeSyncResult = (
    SyncPenOutcome,
    Option<PenClientRecord>,
    Option<AuthorityState>,
    VerifiedAuthorityRoutes,
    Vec<ResolvedShareRoute>,
    Vec<ResolvedConnectService>,
    bool,
);

pub(super) enum LockFreeSyncOutcome {
    Applied(Box<LockFreeSyncResult>),
    PenRemovedLocally,
}

/// RAII drop-cleanup guard for uncommitted resources during [`DaemonInner::start_pen_runtime`].
///
/// If `start_pen_runtime` is cancelled at any `.await` point or returns early before
/// committing `RunningPen` into `active_pens`, dropping this guard ensures:
/// - Any uncommitted `RunningPen` has its tasks aborted and proxy cancelled.
/// - Any registered proxy port is unregistered immediately.
/// - Any activated `ManagedPenEndpoint` is deactivated before its endpoint ports are unregistered.
struct UncommittedPenStartupGuard {
    inner: Arc<DaemonInner>,
    group_id: GroupId,
    endpoint_activated: bool,
    endpoint_ports: Vec<u16>,
    proxy_port: u16,
    running: Option<RunningPen>,
}

impl UncommittedPenStartupGuard {
    fn new(inner: Arc<DaemonInner>, group_id: GroupId) -> Self {
        Self {
            inner,
            group_id,
            endpoint_activated: false,
            endpoint_ports: Vec::new(),
            proxy_port: 0,
            running: None,
        }
    }

    fn record_endpoint_activated(&mut self) {
        self.endpoint_activated = true;
    }

    fn record_endpoint_port(&mut self, port: u16) {
        if port != 0 && !self.endpoint_ports.contains(&port) {
            self.inner.register_forbidden_port(port);
            self.endpoint_ports.push(port);
        }
    }

    fn record_proxy_port(&mut self, port: u16) {
        if port != 0 {
            self.inner.register_forbidden_port(port);
            self.proxy_port = port;
        }
    }

    fn disarm(&mut self) {
        self.endpoint_activated = false;
        self.endpoint_ports.clear();
        self.proxy_port = 0;
        self.running = None;
    }
}

impl Drop for UncommittedPenStartupGuard {
    fn drop(&mut self) {
        if let Some(mut running) = self.running.take() {
            running.cancel.cancel();
            running.api_dial_pool.shutdown_all();
            if let Some(sse) = running.sse_task.take() {
                sse.abort();
            }
            if let Some(pobox) = running.pobox_worker.take() {
                pobox.abort();
            }
            if let Some(sync) = running.sync_task.take() {
                sync.abort();
            }
            running.self_dial_slot.store(Arc::new(None));
            drop(running.proxy.take());
            let p_port = std::mem::replace(&mut running.registered_proxy_port, 0);
            if p_port != 0 {
                self.inner.unregister_forbidden_port(p_port);
            }
            let ep_ports = std::mem::take(&mut running.registered_endpoint_ports);
            for port in ep_ports {
                if !self.endpoint_ports.contains(&port) {
                    self.endpoint_ports.push(port);
                }
            }
        }
        if self.proxy_port != 0 {
            self.inner.unregister_forbidden_port(self.proxy_port);
            self.proxy_port = 0;
        }
        let ep_ports = std::mem::take(&mut self.endpoint_ports);
        if self.endpoint_activated {
            let inner = Arc::clone(&self.inner);
            let gid = self.group_id;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = inner.endpoint_mgr.deactivate_pen(gid.as_bytes()).await;
                    for port in ep_ports {
                        inner.unregister_forbidden_port(port);
                    }
                });
            } else {
                for port in ep_ports {
                    self.inner.unregister_forbidden_port(port);
                }
            }
        } else {
            for port in ep_ports {
                self.inner.unregister_forbidden_port(port);
            }
        }
    }
}

impl DaemonInner {
    pub(super) async fn refresh_from_store(self: &Arc<Self>) -> anyhow::Result<()> {
        let _reconcile_guard = self.reconcile_lock.lock().await;
        if self.cancel.is_cancelled() {
            return Ok(());
        }
        // B1 (S6/I-151): also fail closed on later store refreshes if a legacy hostd.json
        // pid_file still names a live standalone hogman-hostd process.
        {
            let state_dir = self.config.state_dir.clone();
            tokio::task::spawn_blocking(move || {
                crate::service::ensure_no_live_legacy_hostd(&state_dir)
            })
            .await
            .map_err(|err| anyhow::anyhow!("legacy hostd check task panicked: {err}"))??;
        }

        let disk_pens: Vec<PenSnapshotFromDisk> = {
            let _guard = self.store_lock.lock().await;
            let state_dir = self.config.state_dir.clone();
            let authority_cache = Arc::clone(&self.authority_cache);
            tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<PenSnapshotFromDisk>> {
                let mut store = ClientStore::open(state_dir.clone())?;
                let records: Vec<PenClientRecord> = store.list_pens().into_iter().cloned().collect();
                if records.is_empty() {
                    return Ok(Vec::new());
                }
                let keychain = open_hot_keychain(&state_dir)?;
                if records
                    .iter()
                    .any(|r| !matches!(r.status, PenLifecycleStatus::Active))
                    && let Err(err) = store.sweep_non_active_pen_gmks(&keychain)
                {
                    warn!(%err, "daemon reconcile non-Active pen GMK sweep failed");
                }
                // Never initialize a new master seed here so a running daemon cannot
                // regenerate a seed wiped by `hogman leave` (#4928 B3).
                let master_seed =
                    match keychain.load_hot_secret(&HotKeySlot::DeviceTransportMasterSeed)? {
                        Some(existing) => {
                            if existing.len() != 32 {
                                anyhow::bail!("corrupt device transport master seed length");
                            }
                            let mut seed = Zeroizing::new([0u8; 32]);
                            seed.copy_from_slice(existing.as_slice());
                            Some(seed)
                        }
                        None => None,
                    };
                let mut out = Vec::with_capacity(records.len());
                let now_unix = ops::unix_now_secs();
                for mut rec in records {
                    let has_gmk = ops::load_pen_gmk(&keychain, rec.group_id)?.is_some();
                    let (
                        authority_state,
                        authority_routes,
                        resolved_shares,
                        resolved_connect_services,
                        revoked_published_wakers,
                        authority_log_error,
                    ) = match authority_cache.get_or_load_readonly(&store, &rec) {
                        Ok(Some(st)) => {
                            // If logs/<gid>.json is somehow ahead of client_state.json
                            // (e.g. crash between log write and pin update), run the
                            // read-write loader once to persist monotonic pin progress.
                            if (st.head_seq() > rec.head_seq
                                || st.owner_epoch() > rec.owner_epoch)
                                && let Ok(Some(_)) = store.load_pen_authority_log(&rec.group_id)
                                && let Some(refreshed) = store.get_pen(&rec.group_id)
                            {
                                rec = refreshed.clone();
                            }
                            let routes = VerifiedAuthorityRoutes::from_authority_state(&st);
                            let mut shares =
                                ops::resolve_effective_pen_shares(&st, &rec, now_unix);
                            merge_local_hosted_shares_for_self_dial(
                                &st,
                                &rec,
                                &state_dir,
                                now_unix,
                                &mut shares,
                            );
                            let connect_services =
                                ops::resolve_effective_connect_services(&st, &rec);
                            let revoked_wakers =
                                if matches!(rec.status, PenLifecycleStatus::Active) {
                                    crate::state::detect_revoked_published_wakers_readonly(
                                        &state_dir,
                                        &rec.group_id,
                                        &st,
                                    )
                                    .unwrap_or_default()
                                } else {
                                    Vec::new()
                                };
                            (
                                Some((*st).clone()),
                                routes,
                                shares,
                                connect_services,
                                revoked_wakers,
                                false,
                            )
                        }
                        Ok(None) => (
                            None,
                            VerifiedAuthorityRoutes::default(),
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            false,
                        ),
                        Err(err) => {
                            warn!(
                                group_id = %rec.group_id.to_hex(),
                                pen = %rec.pen_slug,
                                %err,
                                "failed loading persisted authority log during daemon reconcile; preserving existing live routes"
                            );
                            (
                                None,
                                VerifiedAuthorityRoutes::default(),
                                Vec::new(),
                                Vec::new(),
                                Vec::new(),
                                true,
                            )
                        }
                    };
                    let pen_master_seed = master_seed.as_ref().map(|seed| {
                        let mut copy = Zeroizing::new([0u8; 32]);
                        copy.copy_from_slice(seed.as_slice());
                        copy
                    });
                    out.push(PenSnapshotFromDisk {
                        rec,
                        has_gmk,
                        authority_state,
                        authority_routes,
                        resolved_shares,
                        resolved_connect_services,
                        revoked_published_wakers,
                        authority_log_error,
                        master_seed: pen_master_seed,
                    });
                }
                Ok(out)
            })
            .await
            .map_err(|err| anyhow::anyhow!("refresh_from_store disk load panicked: {err}"))??
        };

        let known_ids: HashSet<GroupId> = disk_pens.iter().map(|p| p.rec.group_id).collect();
        let stale_active_ids: Vec<GroupId> = {
            self.active_pens
                .lock()
                .await
                .keys()
                .copied()
                .filter(|gid| !known_ids.contains(gid))
                .collect()
        };
        for gid in stale_active_ids {
            self.emit_pen_revoked_if_tracked(&gid, None, "pen removed from local state");
            self.teardown_pen(&gid, true, false).await;
        }
        self.prune_pending_tasks_not_in(&known_ids);

        let now_unix = ops::unix_now_secs();
        let mut host_reconcile_queue: Vec<(
            PenClientRecord,
            Option<AuthorityState>,
            bool,
            Ed25519SecretKey,
        )> = Vec::new();

        // Phase 1: Start/update every active pen's endpoint, proxy, routes, AND reconcile its
        // persistent `dials.json` (`DialSupervisor`) BEFORE Phase 2 starts or reloads any
        // embedded `HostdServer` (`RT-5`: every dial TCP port & UDS path is registered in
        // `DialGuard` before `HostdServer` starts or reconciles `streams.json`).
        for item in disk_pens {
            let gid = item.rec.group_id;
            let is_active_status = matches!(item.rec.status, PenLifecycleStatus::Active);

            // Pending join (head_seq == 0) while not quarantined/frozen (#4392, #4395).
            if is_active_status && item.rec.head_seq == 0 {
                self.teardown_pen(&gid, true, false).await;
                if let Some(exp) = item.rec.pending_invite_expires_at_unix
                    && now_unix >= exp
                {
                    self.stop_pending_join_task(&gid);
                    self.cleanup_expired_pending_pen(&gid).await;
                    continue;
                }
                self.ensure_pending_join_poller(gid);
                continue;
            }

            if !is_active_status || !item.has_gmk {
                let revoke_reason = match &item.rec.status {
                    PenLifecycleStatus::Quarantined { reason, .. } => reason.as_str(),
                    PenLifecycleStatus::Frozen { .. } => "pen frozen due to equivocation",
                    PenLifecycleStatus::PendingDelete { .. } => "pen pending deletion",
                    PenLifecycleStatus::Active => "pen GMK unavailable",
                };
                self.emit_pen_revoked_if_tracked(&gid, Some(&item.rec.pen_slug), revoke_reason);
                self.stop_pending_join_task(&gid);
                self.teardown_pen(&gid, true, false).await;
                if matches!(item.rec.status, PenLifecycleStatus::Quarantined { .. })
                    || item
                        .authority_state
                        .as_ref()
                        .is_some_and(|st| st.revoked_pubkeys().contains(&item.rec.device_pubkey))
                {
                    clear_pen_acme_certs_on_disk(&self.config.state_dir, &gid).await;
                }
                continue;
            }

            // Pen is now active with GMK: stop any pending-join poller cleanly.
            self.stop_pending_join_task(&gid);
            self.emit_wake_rotation_required_events(
                gid,
                &item.rec.pen_slug,
                &item.revoked_published_wakers,
            );

            let Some(master_seed) = item.master_seed else {
                warn!(
                    group_id = %gid.to_hex(),
                    "skipping pen startup: device transport master seed absent"
                );
                self.teardown_pen(&gid, true, false).await;
                continue;
            };
            let sk_transport = derive_pen_transport_key(&master_seed, &gid);
            drop(master_seed);
            if sk_transport.public_key() != item.rec.device_pubkey {
                warn!(
                    group_id = %gid.to_hex(),
                    "skipping pen startup: derived sk_transport does not match stored device_pubkey"
                );
                self.teardown_pen(&gid, true, false).await;
                continue;
            }

            let needs_restart_or_start = {
                let mut pens = self.active_pens.lock().await;
                if let Some(running) = pens.get_mut(&gid) {
                    if running.pen_slug != item.rec.pen_slug
                        || running.pen_apex != item.rec.pen_apex
                    {
                        true
                    } else {
                        running.head_seq.store(item.rec.head_seq, Ordering::Release);
                        if !item.authority_log_error {
                            let mut tbl = running
                                .routes
                                .write()
                                .expect("route table lock poisoned");
                            tbl.update(
                                item.resolved_shares.clone(),
                                item.rec.allowed_relay_urls.clone(),
                                item.authority_routes.clone(),
                            );
                            tbl.update_connect_services(
                                item.resolved_connect_services.clone(),
                                item.rec.pinned_stream_hosts.clone(),
                                item.rec.orphaned_stream_slugs.clone(),
                            );
                            drop(tbl);
                            running
                                .routes_version
                                .send_modify(|v| *v = v.wrapping_add(1));
                        }
                        let relays_changed = running.allowed_relays != item.rec.allowed_relay_urls
                            && !item.rec.allowed_relay_urls.is_empty();
                        if relays_changed {
                            running.allowed_relays = item.rec.allowed_relay_urls.clone();
                        }
                        if relays_changed {
                            let new_relays = item.rec.allowed_relay_urls.clone();
                            drop(pens);
                            if let Err(err) = self
                                .endpoint_mgr
                                .sync_pen_relays(gid.as_bytes(), new_relays)
                                .await
                            {
                                warn!(%err, group_id = %gid.to_hex(), "failed syncing pen relays");
                            }
                        }
                        false
                    }
                } else {
                    true
                }
            };

            let next_event_snap = if !item.authority_log_error {
                Some(PenEventSnapshot::capture(
                    &item.rec,
                    item.authority_state.as_ref(),
                    &item.resolved_shares,
                ))
            } else {
                None
            };

            if needs_restart_or_start {
                self.teardown_pen(&gid, true, false).await;
                let sk_for_host = Ed25519SecretKey::from_bytes(*sk_transport.as_bytes());
                if let Err(err) = self
                    .start_pen_runtime(
                        &item.rec,
                        sk_transport,
                        item.authority_routes,
                        item.resolved_shares,
                        item.resolved_connect_services,
                        next_event_snap,
                    )
                    .await
                {
                    warn!(
                        pen = %item.rec.pen_slug,
                        group_id = %gid.to_hex(),
                        %err,
                        "failed starting live pen endpoint/proxy"
                    );
                } else {
                    if let Err(err) = self.reconcile_connects_for_pen(&gid).await {
                        warn!(
                            pen = %item.rec.pen_slug,
                            group_id = %gid.to_hex(),
                            %err,
                            "failed reconciling persistent connects.json during pen startup (fail-closed)"
                        );
                    }
                    host_reconcile_queue.push((
                        item.rec,
                        item.authority_state,
                        item.authority_log_error,
                        sk_for_host,
                    ));
                }
            } else {
                if let Some(next_snap) = next_event_snap {
                    self.update_and_emit_pen_events(gid, next_snap);
                }
                if let Err(err) = self.reconcile_connects_for_pen(&gid).await {
                    warn!(
                        pen = %item.rec.pen_slug,
                        group_id = %gid.to_hex(),
                        %err,
                        "failed reconciling persistent connects.json during daemon refresh (fail-closed)"
                    );
                }
                host_reconcile_queue.push((
                    item.rec,
                    item.authority_state,
                    item.authority_log_error,
                    sk_transport,
                ));
            }
        }

        // Phase 2: Reconcile embedded `HostdServer` (`shares.json` + `streams.json`) strictly
        // AFTER all active pens' persistent connects have claimed their `DialGuard` ports/UDS paths.
        for (rec, authority_state, authority_log_error, sk_transport) in host_reconcile_queue {
            self.reconcile_embedded_host_for_pen(
                &rec,
                authority_state,
                authority_log_error,
                Some(sk_transport),
            )
            .await;
        }

        self.publish_snapshots().await;
        Ok(())
    }

    /// Reconciles persistent `connects.json` into the active `RunningPen`'s [`ConnectSupervisor`].
    pub(super) async fn reconcile_connects_for_pen(
        self: &Arc<Self>,
        group_id: &GroupId,
    ) -> anyhow::Result<()> {
        if self.cancel.is_cancelled() {
            return Ok(());
        }
        let supervisor_opt = {
            let pens = self.active_pens.lock().await;
            pens.get(group_id).map(|r| Arc::clone(&r.connect_supervisor))
        };
        if let Some(supervisor) = supervisor_opt {
            supervisor.reconcile_from_disk(self).await?;
        }
        Ok(())
    }

    pub(super) fn current_teardown_gen(&self, group_id: &GroupId) -> u64 {
        self.pen_teardown_gen
            .lock()
            .expect("pen_teardown_gen lock poisoned")
            .get(group_id)
            .copied()
            .unwrap_or(0)
    }

    async fn is_pen_eligible_to_run(&self, group_id: &GroupId) -> bool {
        let _guard = self.store_lock.lock().await;
        let state_dir = self.config.state_dir.clone();
        let gid = *group_id;
        tokio::task::spawn_blocking(move || {
            let store = match ClientStore::open(state_dir.clone()) {
                Ok(s) => s,
                Err(err) => {
                    warn!(
                        group_id = %gid.to_hex(),
                        %err,
                        "failed opening ClientStore while checking pen eligibility"
                    );
                    return false;
                }
            };
            let Some(rec) = store.get_pen(&gid) else {
                return false;
            };
            if !matches!(rec.status, PenLifecycleStatus::Active) || rec.head_seq == 0 {
                return false;
            }
            let keychain = match open_hot_keychain(&state_dir) {
                Ok(kc) => kc,
                Err(err) => {
                    warn!(
                        group_id = %gid.to_hex(),
                        %err,
                        "failed opening hot keychain while checking pen eligibility"
                    );
                    return false;
                }
            };
            match ops::load_pen_gmk(&keychain, gid) {
                Ok(opt) => opt.is_some(),
                Err(err) => {
                    warn!(
                        group_id = %gid.to_hex(),
                        %err,
                        "failed loading pen GMK while checking pen eligibility"
                    );
                    false
                }
            }
        })
        .await
        .unwrap_or_else(|err| {
            warn!(
                group_id = %group_id.to_hex(),
                %err,
                "pen eligibility check task failed"
            );
            false
        })
    }

    /// Best-effort asynchronous endpoint deactivation invoked after `Layer0RevocationVerifier`
    /// returns `ShutdownEndpoint` so a replacement endpoint bound concurrently during revocation
    /// verification cannot linger if `active_pens` no longer contains `group_id`.
    pub(super) async fn deactivate_endpoint_if_inactive(&self, group_id: &GroupId) {
        let is_active = self.active_pens.lock().await.contains_key(group_id);
        if !is_active {
            let _ = self.endpoint_mgr.deactivate_pen(group_id.as_bytes()).await;
        }
    }

    pub(super) fn update_and_emit_pen_events(&self, group_id: GroupId, next: PenEventSnapshot) {
        let events = {
            let mut map = self
                .pen_event_state
                .lock()
                .expect("pen_event_state lock poisoned");
            let prev = map.insert(group_id, next.clone());
            prev.map(|p| diff_pen_event_snapshots(&p, &next))
                .unwrap_or_default()
        };
        for ev in events {
            self.event_bus.publish(ev);
        }
    }

    pub(super) fn emit_pen_revoked_if_tracked(
        &self,
        group_id: &GroupId,
        fallback_pen_slug: Option<&str>,
        reason: &str,
    ) {
        let tracked = self
            .pen_event_state
            .lock()
            .expect("pen_event_state lock poisoned")
            .remove(group_id);
        let pen_slug = tracked
            .map(|s| s.pen_slug)
            .or_else(|| fallback_pen_slug.map(ToOwned::to_owned));
        if let Some(slug) = pen_slug {
            self.event_bus
                .publish(pen_revoked_event(slug, group_id, reason));
        }
    }

    pub(super) fn emit_wake_rotation_required_events(
        &self,
        group_id: GroupId,
        pen_slug: &str,
        revoked_wakers: &[crate::state::RevokedPublishedWaker],
    ) {
        for rw in revoked_wakers {
            let key = (
                group_id,
                rw.waker_device_pubkey_hex.clone(),
                rw.url_host.clone(),
                rw.config_seq,
            );
            let should_emit = {
                let mut emitted = self
                    .emitted_wake_rotation_warnings
                    .lock()
                    .expect("emitted_wake_rotation_warnings lock poisoned");
                emitted.insert(key)
            };
            if should_emit {
                let prefix_len = rw.waker_device_pubkey_hex.len().min(12);
                warn!(
                    pen = %pen_slug,
                    group_id = %group_id.to_hex(),
                    waker_prefix = %&rw.waker_device_pubkey_hex[..prefix_len],
                    url_host = %rw.url_host,
                    config_seq = rw.config_seq,
                    "WARNING: previously authorized waker was revoked; rotate wake hook credentials and re-run 'hogman wake publish' for remaining wakers"
                );
                self.event_bus.publish(DaemonEvent::WakeRotationRequired {
                    pen: pen_slug.to_owned(),
                    group_id: group_id.to_hex(),
                    waker_peer_id: rw.waker_device_pubkey_hex.clone(),
                    url_host: rw.url_host.clone(),
                    config_seq: rw.config_seq,
                });
            }
        }
    }

    async fn start_pen_runtime(
        self: &Arc<Self>,
        rec: &PenClientRecord,
        sk_transport: Ed25519SecretKey,
        authority_routes: VerifiedAuthorityRoutes,
        resolved_shares: Vec<ResolvedShareRoute>,
        resolved_connect_services: Vec<ResolvedConnectService>,
        initial_event_snap: Option<PenEventSnapshot>,
    ) -> anyhow::Result<()> {
        validate_control_plane_url("registry", &rec.registry_url, self.config.allow_insecure_http)?;
        crate::dev_guard::reject_prod_domain_in_dev_client("pen_apex", &rec.pen_apex)?;
        for relay in &rec.allowed_relay_urls {
            validate_control_plane_url("relay", relay, self.config.allow_insecure_http)?;
        }
        let proxy_cfg = BlindProxyConfig::new(rec.pen_slug.clone(), rec.pen_apex.clone())?;

        // Snapshot the per-pen teardown generation BEFORE verifying disk eligibility and
        // activating the endpoint so any concurrent teardown/revocation/removal that races
        // startup is guaranteed to abort insertion into `active_pens` and close the endpoint.
        let start_gen = self.current_teardown_gen(&rec.group_id);
        if self.cancel.is_cancelled() || !self.is_pen_eligible_to_run(&rec.group_id).await {
            return Ok(());
        }

        let mut ep_cfg = PenEndpointConfig::new(
            *rec.group_id.as_bytes(),
            *sk_transport.as_bytes(),
            rec.allowed_relay_urls.clone(),
        );
        // Non-host daemon endpoints only dial outbound and do not run an accept loop (G2).
        ep_cfg.alpns = Vec::new();
        ep_cfg.allow_insecure_http = self.config.allow_insecure_http;
        ep_cfg.allow_relay_disabled =
            self.config.allow_relay_disabled && ep_cfg.allowed_relay_urls.is_empty();
        ep_cfg.bind_addrs = self.config.bind_addrs.clone();
        ep_cfg.revocation_verifier = Some(Arc::new(Layer0RevocationVerifier::for_daemon(
            self,
            rec.group_id,
        )));

        let mut startup_guard = UncommittedPenStartupGuard::new(Arc::clone(self), rec.group_id);

        let endpoint = self.endpoint_mgr.activate_pen(ep_cfg).await?;
        startup_guard.record_endpoint_activated();
        for addr in endpoint
            .bound_sockets()
            .into_iter()
            .chain(self.config.bind_addrs.iter().copied())
            .chain(endpoint.local_addr().direct_addrs)
        {
            startup_guard.record_endpoint_port(addr.port());
        }

        if self.cancel.is_cancelled() || self.current_teardown_gen(&rec.group_id) != start_gen {
            let ep_ports = std::mem::take(&mut startup_guard.endpoint_ports);
            startup_guard.disarm();
            let _ = self
                .endpoint_mgr
                .deactivate_pen(rec.group_id.as_bytes())
                .await;
            for port in ep_ports {
                self.unregister_forbidden_port(port);
            }
            return Ok(());
        }

        let hints = self
            .direct_hints
            .read()
            .expect("direct_hints lock poisoned")
            .get(&rec.group_id)
            .cloned()
            .unwrap_or_default();
        let mut route_table = LivePenRouteTable::new(
            resolved_shares,
            rec.allowed_relay_urls.clone(),
            authority_routes,
            hints,
        );
        route_table.update_connect_services(
            resolved_connect_services,
            rec.pinned_stream_hosts.clone(),
            rec.orphaned_stream_slugs.clone(),
        );
        let routes = Arc::new(RwLock::new(route_table));
        let resolver = Arc::new(DynamicShareHostResolver::new(Arc::clone(&routes)));
        let self_dial_slot: SelfDialSlot = Arc::new(ArcSwap::from_pointee(None));
        let dialer = Arc::new(
            IrohPenTunnelDialer::new(Arc::clone(&endpoint), Arc::clone(&resolver) as _)
                .with_gossip_provider(resolver.gossip_provider())
                .with_self_dial_opener(make_self_dial_opener(Arc::clone(&self_dial_slot))),
        );
        let proxy = match BlindConnectProxy::start_with_on_bound(proxy_cfg, dialer, |addr| {
            // Condition 2 (`@swinherd` #5425): register bound proxy port in live DialGuard
            // synchronously BEFORE the accept loop starts.
            startup_guard.record_proxy_port(addr.port());
        })
        .await
        {
            Ok(p) => p,
            Err(err) => {
                let p_port = std::mem::replace(&mut startup_guard.proxy_port, 0);
                let ep_ports = std::mem::take(&mut startup_guard.endpoint_ports);
                startup_guard.disarm();
                if p_port != 0 {
                    self.unregister_forbidden_port(p_port);
                }
                let _ = self
                    .endpoint_mgr
                    .deactivate_pen(rec.group_id.as_bytes())
                    .await;
                for port in ep_ports {
                    self.unregister_forbidden_port(port);
                }
                return Err(err.into());
            }
        };

        let pen_cancel = self.cancel.child_token();
        let head_seq = Arc::new(AtomicU64::new(rec.head_seq));
        let sync_notify = Arc::new(Notify::new());

        let (pobox_wake, pobox_worker) = spawn_pobox_wake_worker_for_pen(
            self.config.state_dir.clone(),
            rec.group_id,
            rec.registry_url.clone(),
            self.config.allow_insecure_http,
            Some(self.event_bus.clone()),
            Some(Arc::clone(&self.authority_cache)),
            pen_cancel.clone(),
        );

        let sse_proxy_res = {
            let state_dir = self.config.state_dir.clone();
            let allow_insecure_http = self.config.allow_insecure_http;
            tokio::task::spawn_blocking(move || {
                crate::config::load_configured_proxy(&state_dir, allow_insecure_http)
            })
            .await
            .map_err(|err| anyhow::anyhow!("proxy config load task panicked: {err}"))?
        };
        let sse_task = match sse_proxy_res {
            Ok(sse_proxy) => Some(spawn_pen_sse_watcher_with_pobox(
                PenSseWatchParams {
                    group_id: rec.group_id,
                    registry_url: rec.registry_url.clone(),
                    proxy: sse_proxy,
                    sk_transport,
                    head_seq: Arc::clone(&head_seq),
                    sync_notify: Arc::clone(&sync_notify),
                    allow_insecure_http: self.config.allow_insecure_http,
                    initial_backoff: self.config.sse_initial_backoff,
                    max_backoff: self.config.sse_max_backoff,
                    cancel: pen_cancel.clone(),
                },
                self.config.state_dir.clone(),
                pobox_wake.clone(),
            )),
            Err(err) => {
                tracing::error!(
                    group_id = %rec.group_id.to_hex(),
                    %err,
                    "refusing to start daemon SSE watch because config.json could not be loaded safely (will not fall back to direct unproxied connection)"
                );
                None
            }
        };

        let sync_task = self.spawn_pen_reconcile_loop(
            rec.group_id,
            Arc::clone(&sync_notify),
            pobox_wake.clone(),
            pen_cancel.clone(),
        );

        let proxy_addr = proxy.local_addr();
        let (routes_version, routes_version_rx) = watch::channel(0u64);
        let send_handler: Arc<dyn SendConnectionHandler> =
            Arc::clone(&self.transfer_manager) as Arc<dyn SendConnectionHandler>;
        let inbound_router = PenInboundRouter::start(
            rec.group_id,
            rec.device_pubkey,
            Arc::clone(&endpoint),
            Arc::clone(&routes),
            routes_version_rx,
            Arc::clone(&self_dial_slot),
            self.inbound_runtime_handle(),
            pen_cancel.child_token(),
            DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
            send_handler,
        );
        if rec.accept_incoming_sends {
            let _ = inbound_router.set_send_persistent_enabled(true);
        }
        let connect_supervisor = ConnectSupervisor::new(
            rec.pen_slug.clone(),
            rec.group_id,
            rec.device_pubkey,
            Arc::clone(&endpoint),
            Arc::clone(&routes),
            routes_version.clone(),
            pen_cancel.clone(),
            self.dial_guard.clone(),
            self.event_bus.clone(),
            self.config.allow_insecure_http,
        );
        let api_dial_pool = ApiDialPool::new(
            rec.group_id,
            rec.pen_slug.clone(),
            rec.device_pubkey,
            Arc::clone(&endpoint),
            Arc::clone(&routes),
            routes_version.clone(),
            pen_cancel.clone(),
            self.config.allow_insecure_http,
        );
        let registered_endpoint_ports = std::mem::take(&mut startup_guard.endpoint_ports);
        let registered_proxy_port = std::mem::replace(&mut startup_guard.proxy_port, 0);
        startup_guard.running = Some(RunningPen {
            pen_slug: rec.pen_slug.clone(),
            pen_apex: rec.pen_apex.clone(),
            local_device_pubkey: rec.device_pubkey,
            endpoint,
            proxy: Some(proxy),
            routes,
            routes_version,
            head_seq,
            allowed_relays: rec.allowed_relay_urls.clone(),
            self_dial_slot,
            inbound_router,
            stream_registry: StreamHostRegistry::new(),
            game_registry: GameHostRegistry::new(),
            connect_supervisor,
            api_dial_pool,
            ephemeral_connects: Arc::new(DashMap::new()),
            next_ephemeral_connect_id: AtomicU64::new(1),
            embedded_host: None,
            registered_endpoint_ports,
            registered_proxy_port,
            cancel: pen_cancel,
            sse_task,
            pobox_worker: Some(pobox_worker),
            sync_task: Some(sync_task),
        });
        let mut displaced = None;
        let raced_teardown;
        {
            let mut pens = self.active_pens.lock().await;
            raced_teardown = self.current_teardown_gen(&rec.group_id) != start_gen;
            if !self.cancel.is_cancelled() && !raced_teardown {
                let committed = startup_guard.running.take().expect("just set Some");
                startup_guard.disarm();
                displaced = pens.insert(rec.group_id, committed);
                if let Some(snap) = initial_event_snap {
                    self.pen_event_state
                        .lock()
                        .expect("pen_event_state lock poisoned")
                        .insert(rec.group_id, snap);
                }
            }
        }
        if let Some(aborted) = startup_guard.running.take() {
            startup_guard.disarm();
            if raced_teardown {
                warn!(
                    group_id = %rec.group_id.to_hex(),
                    "aborted pen runtime startup because a concurrent teardown/revocation occurred during activation"
                );
            }
            let (_ep, ep_ports) = self.teardown_running_pen(aborted, false).await;
            let _ = self
                .endpoint_mgr
                .deactivate_pen(rec.group_id.as_bytes())
                .await;
            for port in ep_ports {
                self.unregister_forbidden_port(port);
            }
            return Ok(());
        }
        info!(
            pen = %rec.pen_slug,
            apex = %rec.pen_apex,
            %proxy_addr,
            "started live pen BlindConnectProxy + iroh endpoint"
        );
        if let Some(prev) = displaced {
            warn!(
                group_id = %rec.group_id.to_hex(),
                "displaced an existing RunningPen during reconcile; tearing down previous instance"
            );
            let (_prev_ep, prev_ep_ports) = self.teardown_running_pen(prev, false).await;
            for port in prev_ep_ports {
                self.unregister_forbidden_port(port);
            }
        }
        Ok(())
    }

    fn spawn_pen_reconcile_loop(
        self: &Arc<Self>,
        group_id: GroupId,
        sync_notify: Arc<Notify>,
        pobox_wake: PoboxWakeSignal,
        pen_cancel: CancellationToken,
    ) -> JoinHandle<()> {
        let inner_weak = Arc::downgrade(self);
        let interval_dur = self.config.sync_interval.max(Duration::from_millis(200));
        let republish_timing = self.config.auto_republish_timing;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;
            let mut auto_republish = HostSharesAutoRepublishState::new(republish_timing);

            // Evaluate once on pen startup in case initial startup sync already observed a
            // rotated `gmk_epoch` while the daemon was offline (`#6481`, `#6485`).
            if !pen_cancel.is_cancelled()
                && let Some(inner) = inner_weak.upgrade()
            {
                inner
                    .evaluate_host_shares_auto_republish(group_id, &mut auto_republish)
                    .await;
            }

            loop {
                enum LoopWake {
                    Cancel,
                    RepublishDue,
                    SyncNotify,
                    PeriodicTick,
                }
                let wake = {
                    let republish_sleep = async {
                        match auto_republish.next_deadline() {
                            Some(deadline) => tokio::time::sleep_until(deadline).await,
                            None => std::future::pending::<()>().await,
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = pen_cancel.cancelled() => LoopWake::Cancel,
                        _ = republish_sleep => LoopWake::RepublishDue,
                        _ = sync_notify.notified() => LoopWake::SyncNotify,
                        _ = ticker.tick() => LoopWake::PeriodicTick,
                    }
                };
                if pen_cancel.is_cancelled() {
                    auto_republish.clear_pending_and_backoff();
                    break;
                }
                let Some(inner) = inner_weak.upgrade() else {
                    break;
                };
                let periodic_tick = match wake {
                    LoopWake::Cancel => {
                        auto_republish.clear_pending_and_backoff();
                        break;
                    }
                    LoopWake::RepublishDue => {
                        inner
                            .execute_scheduled_host_shares_republish(
                                group_id,
                                &mut auto_republish,
                                &sync_notify,
                            )
                            .await;
                        continue;
                    }
                    LoopWake::SyncNotify => false,
                    LoopWake::PeriodicTick => true,
                };
                match inner.sync_and_apply_pen_outcome(group_id, true).await {
                    Ok(None) => {
                        auto_republish.clear_pending_and_backoff();
                        break;
                    }
                    Ok(Some(out))
                        if (out.revoked || out.frozen || out.pending_delete)
                            && out.layer0_revocation_confirmed =>
                    {
                        auto_republish.clear_pending_and_backoff();
                        break;
                    }
                    Ok(Some(out)) => {
                        if !out.registry_access_denied && !pen_cancel.is_cancelled() {
                            // Trigger #3 (`DX-07`/`RT-04`): drain queued direct + shout PO Box
                            // mail on periodic reconcile ticks so mail queued while offline is
                            // delivered automatically even if SSE missed a wake frame.
                            if periodic_tick {
                                pobox_wake.wake(PoboxWake::Both);
                            }
                            // Check if this active host needs to republish its own local
                            // `shares.json` + `streams.json` for `out.gmk_epoch` (`#6481`, `#6485`).
                            inner
                                .evaluate_host_shares_auto_republish(group_id, &mut auto_republish)
                                .await;
                            match run_autorenew_pass_for_pen(
                                &inner.config.state_dir,
                                group_id,
                                &inner.store_lock,
                                inner.config.allow_insecure_http,
                                ops::unix_now_secs(),
                            )
                            .await
                            {
                                Ok(ar) if !ar.renewed.is_empty() || ar.pruned > 0 => {
                                    // Never call `refresh_from_store` inline from an abortable
                                    // per-pen task; wake the daemon-owned store watcher instead.
                                    inner.reconcile_notify.notify_one();
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    debug!(
                                        group_id = %group_id.to_hex(),
                                        %err,
                                        "auto-renew pass deferred"
                                    );
                                }
                            }
                        }
                    }
                    Err(err) => {
                        debug!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "periodic pen sync failed; continuing offline"
                        );
                    }
                }
            }
        })
    }

    /// Inspects Layer-0 eligibility and fresh local `shares.json`/`streams.json` validation
    /// under a brief `store_lock` (strictly `HotKeychain`, zero `sk_owner`) and schedules a
    /// randomized jittered republish when this active host has not yet published for the
    /// current `(gmk_epoch, content_hash)` (`#6481`, `#6485`).
    async fn evaluate_host_shares_auto_republish(
        self: &Arc<Self>,
        group_id: GroupId,
        tracker: &mut HostSharesAutoRepublishState,
    ) {
        let state_dir = self.config.state_dir.clone();
        let allow_insecure_http = self.config.allow_insecure_http;
        let authority_cache = Arc::clone(&self.authority_cache);
        let dial_guard = self.dial_guard.clone();

        let eval_res = {
            let _guard = self.store_lock.lock().await;
            tokio::task::spawn_blocking(move || -> anyhow::Result<ops::AutoRepublishHostSharesPlan> {
                let store = ClientStore::open_readonly(state_dir.clone())?;
                let Some(rec) = store.get_pen(&group_id) else {
                    return Ok(ops::AutoRepublishHostSharesPlan::NotEligible);
                };
                if !matches!(rec.status, PenLifecycleStatus::Active) {
                    return Ok(ops::AutoRepublishHostSharesPlan::NotEligible);
                }
                let Some(state_arc) = authority_cache.get_or_load_readonly(&store, rec)? else {
                    return Ok(ops::AutoRepublishHostSharesPlan::NotEligible);
                };
                let keychain = open_hot_keychain(&state_dir)?;
                ops::prepare_auto_republish_local_host_shares(
                    &store,
                    &keychain,
                    &state_arc,
                    None,
                    None,
                    allow_insecure_http,
                    Some(&dial_guard),
                )
            })
            .await
        };

        match eval_res {
            Ok(Ok(ops::AutoRepublishHostSharesPlan::NotEligible))
            | Ok(Ok(ops::AutoRepublishHostSharesPlan::NoLocalEntries)) => {
                tracker.clear_pending_and_backoff();
            }
            Ok(Ok(ops::AutoRepublishHostSharesPlan::AlreadyCurrent {
                gmk_epoch,
                content_hash,
                ..
            })) => {
                tracker.record_published(gmk_epoch, content_hash);
            }
            Ok(Ok(ops::AutoRepublishHostSharesPlan::Ready(prepared))) => {
                if tracker.is_already_published(prepared.gmk_epoch, prepared.content_hash) {
                    tracker.record_published(prepared.gmk_epoch, prepared.content_hash);
                    return;
                }
                if let Some(delay) = tracker.schedule_if_needed(
                    prepared.gmk_epoch,
                    prepared.content_hash,
                    tokio::time::Instant::now(),
                ) {
                    debug!(
                        group_id = %group_id.to_hex(),
                        pen_slug = %prepared.pen_slug,
                        gmk_epoch = prepared.gmk_epoch,
                        entry_count = prepared.entries.len(),
                        delay_ms = delay.as_millis() as u64,
                        "scheduled automatic host-shares republish after GMK rotation"
                    );
                }
            }
            Ok(Err(_)) => {
                // Sanitized log (`#6485` #4): never log share targets, URLs, or local paths.
                tracker.clear_pending_and_backoff();
                warn!(
                    group_id = %group_id.to_hex(),
                    "skipping automatic host-shares republish: local shares/streams failed validation"
                );
            }
            Err(_) => {
                tracker.clear_pending_and_backoff();
                warn!(
                    group_id = %group_id.to_hex(),
                    "automatic host-shares republish evaluation task failed"
                );
            }
        }
    }

    /// Executes a scheduled lock-free 3-stage automatic `SignedHostShares` republish (`#6481`, `#6485`):
    /// Stage 1 re-verifies Layer-0 authority & fresh disk validation under brief `store_lock`,
    /// Stage 2 uploads via `sk_device` with ZERO locks held, and Stage 3 commits local pins/cache.
    async fn execute_scheduled_host_shares_republish(
        self: &Arc<Self>,
        group_id: GroupId,
        tracker: &mut HostSharesAutoRepublishState,
        sync_notify: &Arc<Notify>,
    ) {
        let state_dir = self.config.state_dir.clone();
        let allow_insecure_http = self.config.allow_insecure_http;
        let authority_cache = Arc::clone(&self.authority_cache);
        let dial_guard = self.dial_guard.clone();

        // Stage 1 (brief lock): fresh Layer-0 check + fresh disk re-validation + `sk_device` signing.
        let stage1 = {
            let _guard = self.store_lock.lock().await;
            tokio::task::spawn_blocking(
                move || -> anyhow::Result<(Option<AuthorityState>, ops::AutoRepublishHostSharesPlan)> {
                    let store = ClientStore::open_readonly(state_dir.clone())?;
                    let Some(rec) = store.get_pen(&group_id) else {
                        return Ok((None, ops::AutoRepublishHostSharesPlan::NotEligible));
                    };
                    if !matches!(rec.status, PenLifecycleStatus::Active) {
                        return Ok((None, ops::AutoRepublishHostSharesPlan::NotEligible));
                    }
                    let Some(state_arc) = authority_cache.get_or_load_readonly(&store, rec)? else {
                        return Ok((None, ops::AutoRepublishHostSharesPlan::NotEligible));
                    };
                    let state_owned = (*state_arc).clone();
                    let keychain = open_hot_keychain(&state_dir)?;
                    let plan = ops::prepare_auto_republish_local_host_shares(
                        &store,
                        &keychain,
                        &state_owned,
                        None,
                        None,
                        allow_insecure_http,
                        Some(&dial_guard),
                    )?;
                    Ok((Some(state_owned), plan))
                },
            )
            .await
        };

        let (state, prepared) = match stage1 {
            Ok(Ok((_, ops::AutoRepublishHostSharesPlan::NotEligible)))
            | Ok(Ok((_, ops::AutoRepublishHostSharesPlan::NoLocalEntries))) => {
                tracker.clear_pending_and_backoff();
                return;
            }
            Ok(Ok((_, ops::AutoRepublishHostSharesPlan::AlreadyCurrent {
                gmk_epoch,
                content_hash,
                ..
            }))) => {
                tracker.record_published(gmk_epoch, content_hash);
                return;
            }
            Ok(Ok((Some(st), ops::AutoRepublishHostSharesPlan::Ready(prep)))) => (st, prep),
            Ok(Ok((None, ops::AutoRepublishHostSharesPlan::Ready(_)))) => {
                tracker.clear_pending_and_backoff();
                return;
            }
            Ok(Err(_)) => {
                tracker.clear_pending_and_backoff();
                warn!(
                    group_id = %group_id.to_hex(),
                    "skipping automatic host-shares republish: local shares/streams failed validation"
                );
                return;
            }
            Err(_) => {
                tracker.clear_pending_and_backoff();
                warn!(
                    group_id = %group_id.to_hex(),
                    "automatic host-shares republish prepare task failed"
                );
                return;
            }
        };

        if tracker.is_already_published(prepared.gmk_epoch, prepared.content_hash) {
            tracker.record_published(prepared.gmk_epoch, prepared.content_hash);
            return;
        }

        // Stage 2 (ZERO locks): upload `sk_device`-signed, new-GMK-encrypted `SignedHostShares`.
        let client = match crate::registry_client::RegistryClient::new_with_proxy(
            prepared.target_registry.clone(),
            allow_insecure_http,
            prepared.proxy_url.as_ref(),
        ) {
            Ok(c) => c,
            Err(_) => {
                let delay = tracker.record_transient_failure(
                    prepared.gmk_epoch,
                    prepared.content_hash,
                    tokio::time::Instant::now(),
                );
                warn!(
                    group_id = %group_id.to_hex(),
                    pen_slug = %prepared.pen_slug,
                    gmk_epoch = prepared.gmk_epoch,
                    entry_count = prepared.entries.len(),
                    retry_in_secs = delay.as_secs(),
                    "deferred automatic host-shares republish: registry client init failed"
                );
                return;
            }
        };

        if let Err(err) = client
            .put_host_shares(&prepared.sk_device, &group_id, &prepared.signed)
            .await
        {
            if matches!(err.http_status(), Some(401 | 403 | 409)) {
                // Nudge Layer-0 sync promptly so any revocation/demotion or concurrent
                // shares_seq advance is reconciled immediately.
                sync_notify.notify_one();
            }
            let delay = tracker.record_transient_failure(
                prepared.gmk_epoch,
                prepared.content_hash,
                tokio::time::Instant::now(),
            );
            warn!(
                group_id = %group_id.to_hex(),
                pen_slug = %prepared.pen_slug,
                gmk_epoch = prepared.gmk_epoch,
                entry_count = prepared.entries.len(),
                retry_in_secs = delay.as_secs(),
                "transient error during automatic host-shares republish; backing off"
            );
            return;
        }

        // Stage 3 (brief lock): commit `local_host_shares_seq`, `host_shares_pins`, and
        // `cached_host_shares[own_pk]`.
        let gmk_epoch = prepared.gmk_epoch;
        let content_hash = prepared.content_hash;
        let entry_count = prepared.entries.len();
        let pen_slug = prepared.pen_slug.clone();
        let commit_state_dir = self.config.state_dir.clone();
        let commit_res = {
            let _guard = self.store_lock.lock().await;
            tokio::task::spawn_blocking(move || -> anyhow::Result<ops::AutoRepublishHostSharesOutcome> {
                let mut store = ClientStore::open(commit_state_dir)?;
                ops::commit_auto_republish_local_host_shares(&mut store, &state, &prepared)
            })
            .await
        };

        match commit_res {
            Ok(Ok(ops::AutoRepublishHostSharesOutcome::Republished {
                gmk_epoch,
                content_hash,
                entry_count,
                ..
            })) => {
                tracker.record_published(gmk_epoch, content_hash);
                info!(
                    group_id = %group_id.to_hex(),
                    pen_slug = %pen_slug,
                    gmk_epoch,
                    entry_count,
                    "automatically republished host shares after GMK rotation"
                );
                self.publish_snapshots().await;
            }
            Ok(Ok(_)) => {
                tracker.clear_pending_and_backoff();
            }
            Ok(Err(_)) | Err(_) => {
                let delay = tracker.record_transient_failure(
                    gmk_epoch,
                    content_hash,
                    tokio::time::Instant::now(),
                );
                warn!(
                    group_id = %group_id.to_hex(),
                    pen_slug = %pen_slug,
                    gmk_epoch,
                    entry_count,
                    retry_in_secs = delay.as_secs(),
                    "failed committing automatic host-shares republish; backing off"
                );
            }
        }
    }

    /// Executes lock-free 3-stage sync (`C5`): `store_lock` is NEVER held across async HTTP I/O.
    pub(super) async fn sync_pen_lock_free(
        self: &Arc<Self>,
        group_id: GroupId,
        treat_pending_403_as_pending: bool,
    ) -> anyhow::Result<LockFreeSyncOutcome> {
        // Stage 1 (brief lock): load local record + keys, release lock before network I/O.
        let prepared = {
            let _guard = self.store_lock.lock().await;
            let state_dir = self.config.state_dir.clone();
            let allow_insecure_http = self.config.allow_insecure_http;
            let authority_cache = Arc::clone(&self.authority_cache);
            let opt = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let store = ClientStore::open(state_dir.clone())?;
                if store.get_pen(&group_id).is_none() {
                    return Ok(None);
                }
                let keychain = open_hot_keychain(&state_dir)?;
                let p = ops::prepare_pen_sync_with_cache(
                    &store,
                    &keychain,
                    &authority_cache,
                    &group_id.to_hex(),
                    None,
                    allow_insecure_http,
                )?;
                Ok(Some(p))
            })
            .await
            .map_err(|err| anyhow::anyhow!("sync_pen stage 1 task panicked: {err}"))??;
            match opt {
                Some(p) => p,
                None => return Ok(LockFreeSyncOutcome::PenRemovedLocally),
            }
        };

        // Stage 2 (ZERO locks): async registry fetch + cryptographic verification.
        let state_dir = self.config.state_dir.clone();
        let fetched = match ops::fetch_pen_sync_network_with_owner_fallback(&prepared, || {
            let owner_vault = open_owner_vault_readonly(&state_dir);
            match owner_vault.try_load_unattended(group_id) {
                Ok(OwnerKeyAccess::Unlocked(keys)) => Some(keys.sk_owner),
                Ok(OwnerKeyAccess::Absent | OwnerKeyAccess::Locked(_)) => None,
                Err(err) => {
                    warn!(
                        group_id = %group_id.to_hex(),
                        %err,
                        "failed loading owner signing key for reconcile sync owner fallback"
                    );
                    None
                }
            }
        })
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let removed_locally = {
                    let _guard = self.store_lock.lock().await;
                    let sd = self.config.state_dir.clone();
                    tokio::task::spawn_blocking(move || {
                        ClientStore::open(sd)
                            .ok()
                            .is_some_and(|s| s.get_pen(&group_id).is_none())
                    })
                    .await
                    .unwrap_or(false)
                };
                if removed_locally {
                    return Ok(LockFreeSyncOutcome::PenRemovedLocally);
                }
                return Err(err);
            }
        };

        // Stage 3 (brief lock): reload latest disk pins, verify monotonic invariants, persist atomically.
        let result = {
            let _guard = self.store_lock.lock().await;
            let sd = self.config.state_dir.clone();
            tokio::task::spawn_blocking(move || -> anyhow::Result<Option<LockFreeSyncResult>> {
                let mut store = ClientStore::open(sd.clone())?;
                if store.get_pen(&group_id).is_none() {
                    return Ok(None);
                }
                let hot = open_hot_keychain(&sd)?;
                let owner = open_owner_vault(&sd)?;
                let device_pubkey = prepared.rec.device_pubkey;
                let (outcome, state_opt) = match ops::apply_pen_sync_result_split(
                    &mut store,
                    &hot,
                    &owner,
                    &prepared,
                    fetched,
                    false,
                    treat_pending_403_as_pending,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        if store.reload().is_ok() && store.get_pen(&group_id).is_none() {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                };
                ops::log_sync_pending_notices_warn(&outcome);

                let verified_revoked_or_frozen = (outcome.revoked
                    || outcome.frozen
                    || outcome.pending_delete)
                    && outcome.layer0_revocation_confirmed
                    && confirm_revoked_or_frozen_in_store(&mut store, &group_id, &device_pubkey);

                let updated_rec = store.get_pen(&group_id).cloned();
                let authority_routes = state_opt
                    .as_ref()
                    .map(VerifiedAuthorityRoutes::from_authority_state)
                    .unwrap_or_default();
                let now_unix = ops::unix_now_secs();
                let (resolved_shares, resolved_connect_services) = match (&state_opt, &updated_rec) {
                    (Some(st), Some(rec)) => {
                        let mut shares = ops::resolve_effective_pen_shares(st, rec, now_unix);
                        merge_local_hosted_shares_for_self_dial(
                            st,
                            rec,
                            &sd,
                            now_unix,
                            &mut shares,
                        );
                        let connects = ops::resolve_effective_connect_services(st, rec);
                        (shares, connects)
                    }
                    _ => (Vec::new(), Vec::new()),
                };
                Ok(Some((
                    outcome,
                    updated_rec,
                    state_opt,
                    authority_routes,
                    resolved_shares,
                    resolved_connect_services,
                    verified_revoked_or_frozen,
                )))
            })
            .await
            .map_err(|err| anyhow::anyhow!("sync_pen stage 3 task panicked: {err}"))??
        };

        match result {
            Some(res) => Ok(LockFreeSyncOutcome::Applied(Box::new(res))),
            None => Ok(LockFreeSyncOutcome::PenRemovedLocally),
        }
    }

    pub(super) async fn sync_and_apply_pen_outcome(
        self: &Arc<Self>,
        group_id: GroupId,
        from_sync_task: bool,
    ) -> anyhow::Result<Option<SyncPenOutcome>> {
        let (
            outcome,
            updated_rec,
            state_opt,
            authority_routes,
            resolved_shares,
            resolved_connect_services,
            verified_revoked_or_frozen,
        ) = match self.sync_pen_lock_free(group_id, false).await? {
            LockFreeSyncOutcome::PenRemovedLocally => {
                info!(
                    group_id = %group_id.to_hex(),
                    "pen was removed from local store during sync; tearing down pen proxy and endpoint"
                );
                self.emit_pen_revoked_if_tracked(&group_id, None, "pen removed from local state");
                self.teardown_pen(&group_id, true, from_sync_task).await;
                self.publish_snapshots().await;
                return Ok(None);
            }
            LockFreeSyncOutcome::Applied(res) => *res,
        };

        if verified_revoked_or_frozen {
            warn!(
                group_id = %group_id.to_hex(),
                revoked = outcome.revoked,
                frozen = outcome.frozen,
                pending_delete = outcome.pending_delete,
                "verified Layer-0 revocation/freeze/pending-delete detected; tearing down pen proxy and endpoint"
            );
            let reason = if outcome.revoked {
                "device revoked in verified Layer-0 authority log"
            } else if outcome.frozen {
                "pen frozen due to active-epoch equivocation"
            } else {
                "pen pending deletion"
            };
            self.emit_pen_revoked_if_tracked(&group_id, Some(&outcome.pen_slug), reason);
            self.teardown_pen(&group_id, true, from_sync_task).await;
            if outcome.revoked {
                clear_pen_acme_certs_on_disk(&self.config.state_dir, &group_id).await;
            }
            self.publish_snapshots().await;
            return Ok(Some(outcome));
        }

        // Zero unsigned-403 cloud kill-switch: keep proxy, endpoint, and route table intact.
        if outcome.registry_access_denied
            && !outcome.revoked
            && !outcome.frozen
            && !outcome.pending_delete
        {
            return Ok(Some(outcome));
        }

        if let Some(rec) = updated_rec {
            let next_event_snap =
                PenEventSnapshot::capture(&rec, state_opt.as_ref(), &resolved_shares);
            let mut relay_sync_target: Option<Vec<Url>> = None;
            {
                let mut pens = self.active_pens.lock().await;
                if let Some(running) = pens.get_mut(&group_id) {
                    running.head_seq.store(rec.head_seq, Ordering::Release);
                    {
                        let mut tbl = running
                            .routes
                            .write()
                            .expect("route table lock poisoned");
                        tbl.update(
                            resolved_shares,
                            rec.allowed_relay_urls.clone(),
                            authority_routes,
                        );
                        tbl.update_connect_services(
                            resolved_connect_services,
                            rec.pinned_stream_hosts.clone(),
                            rec.orphaned_stream_slugs.clone(),
                        );
                    }
                    running
                        .routes_version
                        .send_modify(|v| *v = v.wrapping_add(1));
                    if running.allowed_relays != rec.allowed_relay_urls
                        && !rec.allowed_relay_urls.is_empty()
                    {
                        running.allowed_relays = rec.allowed_relay_urls.clone();
                        relay_sync_target = Some(rec.allowed_relay_urls.clone());
                    }
                }
            }
            self.update_and_emit_pen_events(group_id, next_event_snap);
            self.emit_wake_rotation_required_events(
                group_id,
                &rec.pen_slug,
                &outcome.revoked_published_wakers,
            );
            if let Some(new_relays) = relay_sync_target
                && let Err(err) = self
                    .endpoint_mgr
                    .sync_pen_relays(group_id.as_bytes(), new_relays)
                    .await
            {
                warn!(%err, group_id = %group_id.to_hex(), "failed syncing updated pen relays");
            }
            self.reconcile_embedded_host_for_pen(&rec, state_opt, false, None)
                .await;
            self.publish_snapshots().await;
        }

        Ok(Some(outcome))
    }

    pub(super) async fn sync_and_apply_pen(
        self: &Arc<Self>,
        group_id: GroupId,
        from_sync_task: bool,
    ) -> anyhow::Result<SyncPenOutcome> {
        match self
            .sync_and_apply_pen_outcome(group_id, from_sync_task)
            .await
        {
            Ok(Some(outcome)) => Ok(outcome),
            Ok(None) => Err(anyhow::anyhow!(
                "pen {} was removed from local store",
                group_id.to_hex()
            )),
            Err(err) => Err(err),
        }
    }

    /// Tears down `group_id`'s live proxy, embedded host, and tasks, optionally deactivating
    /// its endpoint and unregistering endpoint ports only AFTER the endpoint is closed.
    pub(super) async fn teardown_pen(
        self: &Arc<Self>,
        group_id: &GroupId,
        deactivate_endpoint: bool,
        from_sync_task: bool,
    ) {
        let (ep_opt, ep_ports) = self
            .teardown_pen_inner(group_id, deactivate_endpoint, from_sync_task)
            .await;
        if !deactivate_endpoint && !ep_ports.is_empty() {
            let inner = Arc::clone(self);
            tokio::spawn(async move {
                if let Some(ep) = ep_opt {
                    ep.endpoint().closed().await;
                }
                for port in ep_ports {
                    inner.unregister_forbidden_port(port);
                }
            });
        }
    }

    /// Variant of [`Self::teardown_pen`] for `Layer0RevocationVerifier` (`deactivate_endpoint = false`)
    /// returning `(endpoint, ep_ports)` so the caller can unregister `ep_ports` strictly AFTER
    /// `endpoint.closed().await` and `deactivate_endpoint_if_inactive`.
    #[must_use]
    pub(super) async fn teardown_pen_deferring_endpoint_close(
        &self,
        group_id: &GroupId,
    ) -> (Option<Arc<ManagedPenEndpoint>>, Vec<u16>) {
        self.teardown_pen_inner(group_id, false, false).await
    }

    async fn teardown_pen_inner(
        &self,
        group_id: &GroupId,
        deactivate_endpoint: bool,
        from_sync_task: bool,
    ) -> (Option<Arc<ManagedPenEndpoint>>, Vec<u16>) {
        // Cancel all queued/armed/in-flight wake dispatches for this pen and clear its
        // deduplicated rotation-warning cache so re-enrollment re-emits cleanly.
        self.wake_dispatcher.cancel_pen(group_id);
        if let Ok(mut emitted) = self.emitted_wake_rotation_warnings.lock() {
            emitted.retain(|(gid, _, _, _)| gid != group_id);
        }

        // Atomically advance the per-pen teardown generation fence while removing any active
        // RunningPen so a concurrent `start_pen_runtime` cannot commit after teardown begins.
        // Never acquires `reconcile_lock`, `hosting_lock`, or `store_lock` (deadlock-free from revocation monitor).
        let removed = {
            let mut pens = self.active_pens.lock().await;
            {
                let mut gens = self
                    .pen_teardown_gen
                    .lock()
                    .expect("pen_teardown_gen lock poisoned");
                let entry = gens.entry(*group_id).or_insert(0);
                *entry = entry.wrapping_add(1);
            }
            pens.remove(group_id)
        };
        let (ep_opt, ep_ports) = if let Some(running) = removed {
            let (ep, ports) = self.teardown_running_pen(running, from_sync_task).await;
            (Some(ep), ports)
        } else {
            (None, Vec::new())
        };
        if deactivate_endpoint {
            let _ = self.endpoint_mgr.deactivate_pen(group_id.as_bytes()).await;
            for port in ep_ports {
                self.unregister_forbidden_port(port);
            }
            (None, Vec::new())
        } else {
            (ep_opt, ep_ports)
        }
    }

    async fn teardown_running_pen(
        &self,
        mut running: RunningPen,
        from_sync_task: bool,
    ) -> (Arc<ManagedPenEndpoint>, Vec<u16>) {
        running.cancel.cancel();
        running.api_dial_pool.shutdown_all();
        // Shut down persistent dials BEFORE clearing `running.routes` so every dial emits
        // terminal `DialStateChanged { state: "stopped", reason: Some("pen_revoked") }`
        // cleanly and releases DialGuard UDS paths & TCP ports (`RT-1`, `RT-5`).
        running.connect_supervisor.shutdown(Some("pen_revoked")).await;
        running.ephemeral_connects.clear();
        running
            .routes
            .write()
            .expect("route table lock poisoned")
            .clear();
        if let Some(sse_task) = running.sse_task.take() {
            sse_task.abort();
        }
        if let Some(pobox_worker) = running.pobox_worker.take() {
            pobox_worker.abort();
        }
        if let Some(sync_task) = running.sync_task.take()
            && !from_sync_task
        {
            sync_task.abort();
        }
        running.self_dial_slot.store(Arc::new(None));
        running.stream_registry.cancel_all();
        running.game_registry.cancel_all();
        if let Some(embedded_host) = running.embedded_host.take() {
            stop_embedded_host(
                embedded_host,
                &running.self_dial_slot,
                &running.inbound_router,
            )
            .await;
        }
        running.inbound_router.shutdown().await;
        if let Some(proxy) = running.proxy.take() {
            proxy.shutdown().await;
        }
        let proxy_port = std::mem::replace(&mut running.registered_proxy_port, 0);
        self.unregister_forbidden_port(proxy_port);
        let ep = Arc::clone(&running.endpoint);
        let ep_ports = std::mem::take(&mut running.registered_endpoint_ports);
        (ep, ep_ports)
    }
}
