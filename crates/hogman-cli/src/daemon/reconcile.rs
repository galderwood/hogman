//! Per-pen lifecycle reconciliation: starting/stopping `ManagedPenEndpoint` +
//! `BlindConnectProxy`, background pending-join auto-sync + TTL expiry cleanup (`#4392`, `#4395`),
//! lock-free registry sync (`C5`), verified Layer-0 route table updates (`C4`), and teardown.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::{AuthorityState, Ed25519SecretKey, GroupId, derive_pen_transport_key};
use hogman_net::endpoint::PenEndpointConfig;
use hogman_net::transport::PenTransport;

use crate::blind_proxy::{BlindConnectProxy, BlindProxyConfig, IrohPenTunnelDialer};
use crate::ops::{self, ResolvedShareRoute, SyncPenOutcome};
use crate::state::{
    ClientStore, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    PenLifecycleStatus, validate_control_plane_url,
};

use super::autorenew::run_autorenew_pass_for_pen;
use super::hosting::{
    SelfDialSlot, clear_pen_acme_certs_on_disk, make_self_dial_opener,
    merge_local_hosted_shares_for_self_dial, stop_embedded_host,
};
use super::resolver::{DynamicShareHostResolver, LivePenRouteTable, VerifiedAuthorityRoutes};
use super::revocation::{Layer0RevocationVerifier, confirm_revoked_or_frozen_in_store};
use super::runtime::{DaemonInner, RunningPen};
use super::sync_loop::{PenSseWatchParams, spawn_pen_sse_watcher_with_pobox};

struct PenSnapshotFromDisk {
    rec: PenClientRecord,
    has_gmk: bool,
    authority_state: Option<AuthorityState>,
    authority_routes: VerifiedAuthorityRoutes,
    resolved_shares: Vec<ResolvedShareRoute>,
    authority_log_error: bool,
    master_seed: Option<Zeroizing<[u8; 32]>>,
}

pub(super) type LockFreeSyncResult = (
    SyncPenOutcome,
    Option<PenClientRecord>,
    Option<AuthorityState>,
    VerifiedAuthorityRoutes,
    Vec<ResolvedShareRoute>,
    bool,
);

pub(super) enum LockFreeSyncOutcome {
    Applied(Box<LockFreeSyncResult>),
    PenRemovedLocally,
}

impl DaemonInner {
    pub(super) async fn refresh_from_store(self: &Arc<Self>) -> anyhow::Result<()> {
        let _reconcile_guard = self.reconcile_lock.lock().await;
        if self.cancel.is_cancelled() {
            return Ok(());
        }
        // B1 (S6/I-151): also fail closed on later store refreshes if a legacy hostd.json
        // pid_file still names a live standalone hogman-hostd process.
        crate::service::ensure_no_live_legacy_hostd(&self.config.state_dir)?;

        let disk_pens: Vec<PenSnapshotFromDisk> = {
            let _guard = self.store_lock.lock().await;
            let mut store = ClientStore::open(self.config.state_dir.clone())?;
            let records: Vec<PenClientRecord> = store.list_pens().into_iter().cloned().collect();
            if records.is_empty() {
                Vec::new()
            } else {
                let keychain = LocalFileKeychain::open(self.config.state_dir.join("keys"))?;
                // Never initialize a new master seed here so a running daemon cannot
                // regenerate a seed wiped by `hogman leave` (#4928 B3).
                let master_seed =
                    match keychain.load_secret(&KeychainSlot::device_transport_master_seed())? {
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
                for rec in records {
                    let has_gmk = ops::load_pen_gmk(&keychain, rec.group_id)?.is_some();
                    let (authority_state, authority_routes, resolved_shares, authority_log_error) =
                        match store.load_pen_authority_log(&rec.group_id) {
                            Ok(Some(st)) => {
                                let routes = VerifiedAuthorityRoutes::from_authority_state(&st);
                                let mut shares =
                                    ops::resolve_effective_pen_shares(&st, &rec, now_unix);
                                merge_local_hosted_shares_for_self_dial(
                                    &st,
                                    &rec,
                                    &self.config.state_dir,
                                    now_unix,
                                    &mut shares,
                                );
                                (Some(st), routes, shares, false)
                            }
                            Ok(None) => {
                                (None, VerifiedAuthorityRoutes::default(), Vec::new(), false)
                            }
                            Err(err) => {
                                warn!(
                                    group_id = %rec.group_id.to_hex(),
                                    pen = %rec.pen_slug,
                                    %err,
                                    "failed loading persisted authority log during daemon reconcile; preserving existing live routes"
                                );
                                (None, VerifiedAuthorityRoutes::default(), Vec::new(), true)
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
                        authority_log_error,
                        master_seed: pen_master_seed,
                    });
                }
                out
            }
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
            self.teardown_pen(&gid, true, false).await;
        }
        self.prune_pending_tasks_not_in(&known_ids);

        let now_unix = ops::unix_now_secs();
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

            let Some(master_seed) = item.master_seed else {
                warn!(
                    group_id = %gid.to_hex(),
                    "skipping pen startup: device transport master seed absent"
                );
                continue;
            };
            let sk_transport = derive_pen_transport_key(&master_seed, &gid);
            drop(master_seed);
            if sk_transport.public_key() != item.rec.device_pubkey {
                warn!(
                    group_id = %gid.to_hex(),
                    "skipping pen startup: derived sk_transport does not match stored device_pubkey"
                );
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
                            running
                                .routes
                                .write()
                                .expect("route table lock poisoned")
                                .update(
                                    item.resolved_shares.clone(),
                                    item.rec.allowed_relay_urls.clone(),
                                    item.authority_routes.clone(),
                                );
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

            if needs_restart_or_start {
                self.teardown_pen(&gid, true, false).await;
                let sk_for_host = Ed25519SecretKey::from_bytes(*sk_transport.as_bytes());
                if let Err(err) = self
                    .start_pen_runtime(
                        &item.rec,
                        sk_transport,
                        item.authority_routes,
                        item.resolved_shares,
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
                    self.reconcile_embedded_host_for_pen(
                        &item.rec,
                        item.authority_state,
                        item.authority_log_error,
                        Some(sk_for_host),
                    )
                    .await;
                }
            } else {
                self.reconcile_embedded_host_for_pen(
                    &item.rec,
                    item.authority_state,
                    item.authority_log_error,
                    Some(sk_transport),
                )
                .await;
            }
        }

        self.publish_snapshots().await;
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
        let Ok(store) = ClientStore::open(self.config.state_dir.clone()) else {
            return false;
        };
        let Some(rec) = store.get_pen(group_id) else {
            return false;
        };
        if !matches!(rec.status, PenLifecycleStatus::Active) || rec.head_seq == 0 {
            return false;
        }
        let Ok(keychain) = LocalFileKeychain::open(self.config.state_dir.join("keys")) else {
            return false;
        };
        ops::load_pen_gmk(&keychain, *group_id)
            .ok()
            .flatten()
            .is_some()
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

    async fn start_pen_runtime(
        self: &Arc<Self>,
        rec: &PenClientRecord,
        sk_transport: Ed25519SecretKey,
        authority_routes: VerifiedAuthorityRoutes,
        resolved_shares: Vec<ResolvedShareRoute>,
    ) -> anyhow::Result<()> {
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

        let endpoint = self.endpoint_mgr.activate_pen(ep_cfg).await?;
        let mut registered_endpoint_ports = Vec::new();
        for addr in endpoint
            .bound_sockets()
            .into_iter()
            .chain(self.config.bind_addrs.iter().copied())
            .chain(endpoint.local_addr().direct_addrs)
        {
            let port = addr.port();
            if port != 0 && !registered_endpoint_ports.contains(&port) {
                self.register_forbidden_port(port);
                registered_endpoint_ports.push(port);
            }
        }

        if self.cancel.is_cancelled() || self.current_teardown_gen(&rec.group_id) != start_gen {
            let _ = self
                .endpoint_mgr
                .deactivate_pen(rec.group_id.as_bytes())
                .await;
            for port in registered_endpoint_ports {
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
        let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
            resolved_shares,
            rec.allowed_relay_urls.clone(),
            authority_routes,
            hints,
        )));
        let resolver = Arc::new(DynamicShareHostResolver::new(Arc::clone(&routes)));
        let self_dial_slot: SelfDialSlot = Arc::new(ArcSwap::from_pointee(None));
        let dialer = Arc::new(
            IrohPenTunnelDialer::new(Arc::clone(&endpoint), Arc::clone(&resolver) as _)
                .with_gossip_provider(resolver.gossip_provider())
                .with_self_dial_opener(make_self_dial_opener(Arc::clone(&self_dial_slot))),
        );
        let mut registered_proxy_port: u16 = 0;
        let inner_for_bind = Arc::clone(self);
        let proxy = match BlindConnectProxy::start_with_on_bound(proxy_cfg, dialer, |addr| {
            // Condition 2 (`@swinherd` #5425): register bound proxy port in live DialGuard
            // synchronously BEFORE the accept loop starts.
            inner_for_bind.register_forbidden_port(addr.port());
            registered_proxy_port = addr.port();
        })
        .await
        {
            Ok(p) => p,
            Err(err) => {
                if registered_proxy_port != 0 {
                    self.unregister_forbidden_port(registered_proxy_port);
                }
                let _ = self
                    .endpoint_mgr
                    .deactivate_pen(rec.group_id.as_bytes())
                    .await;
                for port in registered_endpoint_ports {
                    self.unregister_forbidden_port(port);
                }
                return Err(err.into());
            }
        };

        let pen_cancel = self.cancel.child_token();
        let head_seq = Arc::new(AtomicU64::new(rec.head_seq));
        let sync_notify = Arc::new(Notify::new());

        let sse_task = match crate::config::load_configured_proxy(
            &self.config.state_dir,
            self.config.allow_insecure_http,
        ) {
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
            pen_cancel.clone(),
        );

        let proxy_addr = proxy.local_addr();
        let (routes_version, _routes_rx) = watch::channel(0u64);
        let running = RunningPen {
            pen_slug: rec.pen_slug.clone(),
            pen_apex: rec.pen_apex.clone(),
            local_device_pubkey: rec.device_pubkey,
            endpoint,
            proxy,
            routes,
            routes_version,
            head_seq,
            allowed_relays: rec.allowed_relay_urls.clone(),
            self_dial_slot,
            embedded_host: None,
            registered_endpoint_ports,
            registered_proxy_port,
            cancel: pen_cancel,
            sse_task,
            sync_task,
        };
        let mut pending_running = Some(running);
        let mut displaced = None;
        let raced_teardown;
        {
            let mut pens = self.active_pens.lock().await;
            raced_teardown = self.current_teardown_gen(&rec.group_id) != start_gen;
            if !self.cancel.is_cancelled() && !raced_teardown {
                displaced =
                    pens.insert(rec.group_id, pending_running.take().expect("just set Some"));
            }
        }
        if let Some(aborted) = pending_running {
            if raced_teardown {
                warn!(
                    group_id = %rec.group_id.to_hex(),
                    "aborted pen runtime startup because a concurrent teardown/revocation occurred during activation"
                );
            }
            let ep_ports = self.teardown_running_pen(aborted, false).await;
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
            let prev_ep_ports = self.teardown_running_pen(prev, false).await;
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
        pen_cancel: CancellationToken,
    ) -> JoinHandle<()> {
        let inner = Arc::clone(self);
        let interval_dur = self.config.sync_interval.max(Duration::from_millis(200));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    biased;
                    _ = pen_cancel.cancelled() => break,
                    _ = sync_notify.notified() => {}
                    _ = ticker.tick() => {}
                }
                if pen_cancel.is_cancelled() {
                    break;
                }
                match inner.sync_and_apply_pen_outcome(group_id, true).await {
                    Ok(None) => {
                        break;
                    }
                    Ok(Some(out))
                        if (out.revoked || out.frozen || out.pending_delete)
                            && out.layer0_revocation_confirmed =>
                    {
                        break;
                    }
                    Ok(Some(out)) => {
                        if !out.registry_access_denied && !pen_cancel.is_cancelled() {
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
                                    let _ = inner.refresh_from_store().await;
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

    /// Executes lock-free 3-stage sync (`C5`): `store_lock` is NEVER held across async HTTP I/O.
    pub(super) async fn sync_pen_lock_free(
        self: &Arc<Self>,
        group_id: GroupId,
        treat_pending_403_as_pending: bool,
    ) -> anyhow::Result<LockFreeSyncOutcome> {
        // Stage 1 (brief lock): load local record + keys, release lock before network I/O.
        let prepared = {
            let _guard = self.store_lock.lock().await;
            let store = ClientStore::open(self.config.state_dir.clone())?;
            if store.get_pen(&group_id).is_none() {
                return Ok(LockFreeSyncOutcome::PenRemovedLocally);
            }
            let keychain = LocalFileKeychain::open(self.config.state_dir.join("keys"))?;
            ops::prepare_pen_sync(
                &store,
                &keychain,
                &group_id.to_hex(),
                None,
                self.config.allow_insecure_http,
            )?
        };

        // Stage 2 (ZERO locks): async registry fetch + cryptographic verification.
        let state_dir = self.config.state_dir.clone();
        let fetched = match ops::fetch_pen_sync_network_with_owner_fallback(&prepared, || {
            let kc = LocalFileKeychain::open_readonly(state_dir.join("keys"));
            ops::load_owner_secret_key(&kc, group_id).ok()
        })
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let removed_locally = {
                    let _guard = self.store_lock.lock().await;
                    ClientStore::open(self.config.state_dir.clone())
                        .ok()
                        .is_some_and(|s| s.get_pen(&group_id).is_none())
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
            let mut store = ClientStore::open(self.config.state_dir.clone())?;
            if store.get_pen(&group_id).is_none() {
                return Ok(LockFreeSyncOutcome::PenRemovedLocally);
            }
            let keychain = LocalFileKeychain::open(self.config.state_dir.join("keys"))?;
            let device_pubkey = prepared.rec.device_pubkey;
            let (outcome, state_opt) = match ops::apply_pen_sync_result(
                &mut store,
                &keychain,
                &prepared,
                fetched,
                false,
                treat_pending_403_as_pending,
            ) {
                Ok(res) => res,
                Err(err) => {
                    if store.reload().is_ok() && store.get_pen(&group_id).is_none() {
                        return Ok(LockFreeSyncOutcome::PenRemovedLocally);
                    }
                    return Err(err);
                }
            };
            ops::log_sync_pending_notices_warn(&outcome);

            let verified_revoked_or_frozen =
                (outcome.revoked || outcome.frozen || outcome.pending_delete)
                    && outcome.layer0_revocation_confirmed
                    && confirm_revoked_or_frozen_in_store(&mut store, &group_id, &device_pubkey);

            let updated_rec = store.get_pen(&group_id).cloned();
            let authority_routes = state_opt
                .as_ref()
                .map(VerifiedAuthorityRoutes::from_authority_state)
                .unwrap_or_default();
            let now_unix = ops::unix_now_secs();
            let resolved_shares = match (&state_opt, &updated_rec) {
                (Some(st), Some(rec)) => {
                    let mut shares = ops::resolve_effective_pen_shares(st, rec, now_unix);
                    merge_local_hosted_shares_for_self_dial(
                        st,
                        rec,
                        &self.config.state_dir,
                        now_unix,
                        &mut shares,
                    );
                    shares
                }
                _ => Vec::new(),
            };
            (
                outcome,
                updated_rec,
                state_opt,
                authority_routes,
                resolved_shares,
                verified_revoked_or_frozen,
            )
        };

        Ok(LockFreeSyncOutcome::Applied(Box::new(result)))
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
            verified_revoked_or_frozen,
        ) = match self.sync_pen_lock_free(group_id, false).await? {
            LockFreeSyncOutcome::PenRemovedLocally => {
                info!(
                    group_id = %group_id.to_hex(),
                    "pen was removed from local store during sync; tearing down pen proxy and endpoint"
                );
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
            let mut relay_sync_target: Option<Vec<Url>> = None;
            {
                let mut pens = self.active_pens.lock().await;
                if let Some(running) = pens.get_mut(&group_id) {
                    running.head_seq.store(rec.head_seq, Ordering::Release);
                    running
                        .routes
                        .write()
                        .expect("route table lock poisoned")
                        .update(
                            resolved_shares,
                            rec.allowed_relay_urls.clone(),
                            authority_routes,
                        );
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

    pub(super) async fn teardown_pen(
        &self,
        group_id: &GroupId,
        deactivate_endpoint: bool,
        from_sync_task: bool,
    ) {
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
        let ep_ports = if let Some(running) = removed {
            self.teardown_running_pen(running, from_sync_task).await
        } else {
            Vec::new()
        };
        if deactivate_endpoint {
            let _ = self.endpoint_mgr.deactivate_pen(group_id.as_bytes()).await;
        }
        for port in ep_ports {
            self.unregister_forbidden_port(port);
        }
    }

    async fn teardown_running_pen(&self, running: RunningPen, from_sync_task: bool) -> Vec<u16> {
        running.cancel.cancel();
        running
            .routes
            .write()
            .expect("route table lock poisoned")
            .clear();
        if let Some(sse_task) = running.sse_task {
            sse_task.abort();
        }
        if !from_sync_task {
            running.sync_task.abort();
        }
        running.self_dial_slot.store(Arc::new(None));
        if let Some(embedded_host) = running.embedded_host {
            stop_embedded_host(embedded_host, &running.self_dial_slot, &running.endpoint).await;
        }
        running.proxy.shutdown().await;
        self.unregister_forbidden_port(running.registered_proxy_port);
        running.registered_endpoint_ports
    }
}
