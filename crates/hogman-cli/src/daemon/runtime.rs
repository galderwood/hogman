//! Live desktop client daemon runtime (`DaemonRuntime`), state container (`DaemonInner`),
//! snapshot publication, and graceful shutdown orchestration.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;

use hogman_dag::{CheckpointBlob, Ed25519PublicKey, GroupId, SignedLogEntry};
use hogman_hostd::ssrf::DialGuard;
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointManager};
use hogman_net::transport::{PeerEndpointAddr, PenTransport};

use crate::blind_proxy::BlindConnectProxy;
use crate::native_host::NativeHostSnapshot;
#[cfg(unix)]
use crate::native_host::UnixDaemonSnapshotServer;
use crate::ops::{self, SyncPenOutcome};
use crate::state::{ClientStore, LocalFileKeychain, PenLifecycleStatus};

use super::DaemonConfig;
#[cfg(unix)]
use super::game_ipc::{BoundGameIpcSocket, UnixDaemonGameIpcServer};
use super::hosting::{
    EmbeddedHostHandle, SelfDialSlot, clear_pen_acme_certs_on_disk, stop_embedded_host,
};
use super::lock_log::DaemonLockGuard;
use super::reconcile::LockFreeSyncOutcome;
use super::resolver::LivePenRouteTable;
use super::revocation::evaluate_local_state_transition;
use super::snapshots::{
    AdminDashboardSnapshot, build_admin_dashboard_snapshot, build_native_host_snapshot,
};

pub(super) struct RunningPen {
    pub(super) pen_slug: String,
    pub(super) pen_apex: String,
    pub(super) local_device_pubkey: Ed25519PublicKey,
    pub(super) endpoint: Arc<ManagedPenEndpoint>,
    pub(super) proxy: BlindConnectProxy,
    pub(super) routes: Arc<RwLock<LivePenRouteTable>>,
    pub(super) routes_version: watch::Sender<u64>,
    pub(super) head_seq: Arc<AtomicU64>,
    pub(super) allowed_relays: Vec<Url>,
    pub(super) self_dial_slot: SelfDialSlot,
    pub(super) embedded_host: Option<EmbeddedHostHandle>,
    pub(super) registered_endpoint_ports: Vec<u16>,
    pub(super) registered_proxy_port: u16,
    pub(super) cancel: CancellationToken,
    pub(super) sse_task: Option<JoinHandle<()>>,
    pub(super) sync_task: JoinHandle<()>,
}

pub(crate) struct DaemonInner {
    pub(crate) config: DaemonConfig,
    pub(crate) store_lock: Arc<Mutex<()>>,
    pub(super) reconcile_lock: Mutex<()>,
    pub(super) hosting_lock: Mutex<()>,
    pub(super) endpoint_mgr: Arc<PenEndpointManager>,
    pub(super) dial_guard: DialGuard,
    pub(super) port_refcounts: std::sync::Mutex<HashMap<u16, usize>>,
    pub(super) inbound_runtime: std::sync::Mutex<Option<tokio::runtime::Runtime>>,
    pub(super) active_pens: Mutex<HashMap<GroupId, RunningPen>>,
    /// Monotonic per-pen teardown generation fence serializing `start_pen_runtime` against
    /// concurrent `teardown_pen` / Layer-0 revocation / local removal without blocking the
    /// endpoint revocation monitor on `reconcile_lock`.
    ///
    /// Acyclic lock order (strictly deadlock-free, including inside `revocation.rs`):
    ///   - `reconcile_lock` -> `hosting_lock` -> `store_lock`
    ///   - `reconcile_lock` -> `hosting_lock` -> `active_pens` -> `pen_teardown_gen` (sync leaf, never held across `.await`)
    ///   - `reconcile_lock` -> `endpoint_mgr` per-pen lock
    ///   - `teardown_pen` NEVER acquires `reconcile_lock`, `hosting_lock`, or `store_lock`, and only calls
    ///     `endpoint_mgr.deactivate_pen` AFTER releasing `active_pens` + `pen_teardown_gen`.
    pub(super) pen_teardown_gen: std::sync::Mutex<HashMap<GroupId, u64>>,
    pub(super) pending_join_tasks: std::sync::Mutex<HashMap<GroupId, JoinHandle<()>>>,
    pub(super) store_watcher_task: Mutex<Option<JoinHandle<()>>>,
    pub(super) shares_watcher_task: Mutex<Option<JoinHandle<()>>>,
    pub(super) direct_hints: RwLock<HashMap<GroupId, HashMap<Ed25519PublicKey, Vec<SocketAddr>>>>,
    #[cfg(unix)]
    snapshot_server: Mutex<Option<UnixDaemonSnapshotServer>>,
    #[cfg(unix)]
    game_ipc_server: Mutex<Option<UnixDaemonGameIpcServer>>,
    daemon_lock: std::sync::Mutex<Option<DaemonLockGuard>>,
    pub(super) cancel: CancellationToken,
}

impl Drop for DaemonInner {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inbound_runtime.lock()
            && let Some(rt) = guard.take()
        {
            // Never panic if dropped inside an async runtime without explicit shutdown().
            rt.shutdown_background();
        }
    }
}

impl fmt::Debug for DaemonInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonInner")
            .field("state_dir", &self.config.state_dir)
            .field("endpoint_mgr", &self.endpoint_mgr)
            .finish_non_exhaustive()
    }
}

/// Live Hogman V2 desktop client daemon coordinating per-pen `iroh` endpoints,
/// blind `CONNECT` proxies, signed registry SSE watch + periodic sync, and `0600` Unix
/// snapshot IPC.
#[derive(Debug)]
pub struct DaemonRuntime {
    pub(crate) inner: Arc<DaemonInner>,
}

const MAX_RETIRED_ADMIN_SCAN_ENTRIES: usize = 4096;

/// Best-effort, symlink-safe cleanup of files left behind by the retired Local Admin UI.
///
/// Uses `symlink_metadata` and removes only regular files (`file_type().is_file()`), never
/// following symlinks or removing directories. Never fails daemon startup.
pub(crate) fn cleanup_retired_admin_files(state_dir: &Path) {
    let remove_regular_file = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            if let Err(err) = std::fs::remove_file(path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                warn!(path = %path.display(), %err, "failed removing retired admin file");
            }
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            warn!(path = %path.display(), %err, "failed inspecting retired admin file");
        }
    };

    remove_regular_file(&state_dir.join("admin_logout_epoch"));

    let entries = match std::fs::read_dir(state_dir) {
        Ok(iter) => iter,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            warn!(
                path = %state_dir.display(),
                %err,
                "failed scanning state_dir for retired admin launch files"
            );
            return;
        }
    };

    for entry in entries.take(MAX_RETIRED_ADMIN_SCAN_ENTRIES) {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                warn!(
                    path = %state_dir.display(),
                    %err,
                    "failed reading state_dir entry during retired admin cleanup"
                );
                continue;
            }
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with("admin-launch-") && name.ends_with(".html") {
            remove_regular_file(&entry.path());
        }
    }
}

impl DaemonRuntime {
    /// Starts the daemon runtime from `config`, acquiring the exclusive `<state_dir>/daemon.lock`,
    /// migrating legacy `<state_dir>/acme` if present, performing best-effort initial sync
    /// per pen (falling back cleanly to offline persisted state if the registry is unreachable),
    /// launching per-pen `ManagedPenEndpoint` + `BlindConnectProxy` + opt-in embedded `HostdServer`,
    /// and finalizing legacy `hostd.key`/`hostd.json` cleanup once pen endpoints are active.
    pub async fn start(config: DaemonConfig) -> anyhow::Result<Self> {
        hogman_net::ensure_crypto_provider();
        let daemon_lock = DaemonLockGuard::acquire(&config.state_dir)?;
        // B1 (S6/I-151): fail closed BEFORE migrating ACME storage or activating ANY pen
        // endpoints if legacy hostd.json's pid_file names a live standalone hogman-hostd process.
        crate::service::ensure_no_live_legacy_hostd(&config.state_dir)?;
        cleanup_retired_admin_files(&config.state_dir);
        super::sync_loop::sweep_expired_door_keys_on_startup(
            &config.state_dir,
            ops::unix_now_secs(),
        );

        // Phase 1 legacy hostd cutover: move <state_dir>/acme -> pens/<gid>/acme BEFORE starting pens
        // (leaving hostd.key and hostd.json intact until pen endpoints are confirmed active).
        match crate::service::migrate_legacy_hostd_state(&config.state_dir) {
            Ok(report) => {
                if let (Some(from), Some(to)) = (report.moved_acme_from, report.moved_acme_to) {
                    info!(
                        from = %from.display(),
                        to = %to.display(),
                        "migrated legacy ACME storage into per-pen directory"
                    );
                }
            }
            Err(err) => {
                warn!(
                    %err,
                    "failed migrating legacy hostd ACME storage; continuing with existing layout"
                );
            }
        }

        // Condition 3 (`@swinherd` #5425): block daemon <state_dir> (both raw and canonicalized)
        // for UnixSocket and Folder shares in live DialGuard.
        let mut unix_prefixes = vec![config.state_dir.clone()];
        if let Ok(canon) = std::fs::canonicalize(&config.state_dir)
            && !unix_prefixes.contains(&canon)
        {
            unix_prefixes.push(canon);
        }
        if let Some(ref sock_path) = config.socket_path
            && !unix_prefixes.iter().any(|p| sock_path.starts_with(p))
        {
            unix_prefixes.push(sock_path.clone());
        }
        if let Some(ref game_sock_path) = config.game_socket_path
            && !unix_prefixes.iter().any(|p| game_sock_path.starts_with(p))
        {
            unix_prefixes.push(game_sock_path.clone());
        }
        let dial_guard = DialGuard::new().with_forbidden_unix_prefixes(unix_prefixes);

        let initial_snap = {
            let store = ClientStore::open(config.state_dir.clone())?;
            build_native_host_snapshot(&store, &HashMap::new())
        };

        #[cfg(unix)]
        let snapshot_server = match &config.socket_path {
            Some(path) => Some(UnixDaemonSnapshotServer::bind(path.clone(), initial_snap)?),
            None => None,
        };
        #[cfg(unix)]
        let bound_game_sock = match &config.game_socket_path {
            Some(path) => Some(BoundGameIpcSocket::bind(path.clone())?),
            None => None,
        };
        #[cfg(not(unix))]
        let _ = &initial_snap;

        // Dedicated bounded inbound Tokio runtime (G7): built only after all fallible
        // synchronous setup above so early `?` returns never drop a `tokio::runtime::Runtime`
        // directly inside an async context (once inside `DaemonInner`, `Drop` calls
        // `shutdown_background()`).
        let inbound_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("hogman-inbound")
            .enable_all()
            .build()?;

        let direct_hints = config.direct_addrs.clone();
        let inner = Arc::new(DaemonInner {
            config,
            store_lock: Arc::new(Mutex::new(())),
            reconcile_lock: Mutex::new(()),
            hosting_lock: Mutex::new(()),
            endpoint_mgr: Arc::new(PenEndpointManager::new()),
            dial_guard,
            port_refcounts: std::sync::Mutex::new(HashMap::new()),
            inbound_runtime: std::sync::Mutex::new(Some(inbound_runtime)),
            active_pens: Mutex::new(HashMap::new()),
            pen_teardown_gen: std::sync::Mutex::new(HashMap::new()),
            pending_join_tasks: std::sync::Mutex::new(HashMap::new()),
            store_watcher_task: Mutex::new(None),
            shares_watcher_task: Mutex::new(None),
            direct_hints: RwLock::new(direct_hints),
            #[cfg(unix)]
            snapshot_server: Mutex::new(snapshot_server),
            #[cfg(unix)]
            game_ipc_server: Mutex::new(None),
            daemon_lock: std::sync::Mutex::new(Some(daemon_lock)),
            cancel: CancellationToken::new(),
        });

        // Best-effort initial lock-free sync per non-quarantined/non-frozen pen.
        // Expired pending joins are cleaned up locally before any network calls (#4395).
        let initial_pens: Vec<(GroupId, bool, Option<i64>)> = {
            let _guard = inner.store_lock.lock().await;
            let store = ClientStore::open(inner.config.state_dir.clone())?;
            store
                .list_pens()
                .into_iter()
                .filter(|p| matches!(p.status, PenLifecycleStatus::Active))
                .map(|p| {
                    (
                        p.group_id,
                        p.head_seq == 0,
                        p.pending_invite_expires_at_unix,
                    )
                })
                .collect()
        };
        let now_unix = ops::unix_now_secs();
        for (group_id, is_pending, expires_at_opt) in initial_pens {
            if is_pending
                && let Some(exp) = expires_at_opt
                && now_unix >= exp
            {
                inner.cleanup_expired_pending_pen(&group_id).await;
                continue;
            }
            match inner.sync_pen_lock_free(group_id, is_pending).await {
                Ok(LockFreeSyncOutcome::PenRemovedLocally) => {
                    debug!(
                        group_id = %group_id.to_hex(),
                        "daemon initial sync: pen removed locally"
                    );
                }
                Ok(LockFreeSyncOutcome::Applied(res)) => {
                    let (out, _, _, _, _, _) = *res;
                    if is_pending && out.registry_access_denied && !out.revoked {
                        debug!(
                            group_id = %group_id.to_hex(),
                            "daemon initial sync: pending join awaiting owner approval"
                        );
                    } else {
                        debug!(
                            pen = %out.pen_slug,
                            head_seq = out.head_seq,
                            revoked = out.revoked,
                            frozen = out.frozen,
                            "daemon initial pen sync finished"
                        );
                    }
                }
                Err(err) => {
                    if is_pending {
                        debug!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "daemon initial pending-join sync deferred; background poller will retry"
                        );
                    } else {
                        warn!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "daemon initial pen sync unreachable/failed; serving offline from persisted state"
                        );
                    }
                }
            }
        }

        let runtime = Self { inner };
        runtime.refresh_from_store().await?;

        #[cfg(unix)]
        if let Some(bound) = bound_game_sock {
            let srv = UnixDaemonGameIpcServer::start(bound, Arc::downgrade(&runtime.inner));
            *runtime.inner.game_ipc_server.lock().await = Some(srv);
        }

        // Phase 2 legacy hostd cutover (G9 / P2-2): only after active pen endpoints AND any
        // expected embedded HostdServer are confirmed live, zeroize & unlink legacy
        // <state_dir>/hostd.key and <state_dir>/hostd.json. If hosting was expected for a pen
        // (active host + local shares configured or unreadable) and embedded HostdServer failed
        // to start, omit that pen so hostd.key and hostd.json stay intact for rollback!
        let confirmed_cutover_pens = runtime.inner.confirmed_legacy_cutover_pens().await;
        match crate::service::finalize_legacy_hostd_cleanup(
            &runtime.inner.config.state_dir,
            &confirmed_cutover_pens,
        ) {
            Ok(removed) if !removed.is_empty() => {
                info!(
                    removed_count = removed.len(),
                    "finalized legacy hostd.key/hostd.json cleanup after unified daemon cutover"
                );
            }
            Ok(_) => {}
            Err(err) => {
                warn!(%err, "deferred legacy hostd.key/hostd.json cleanup");
            }
        }

        let watcher = runtime.inner.spawn_store_watcher();
        *runtime.inner.store_watcher_task.lock().await = Some(watcher);
        let shares_watcher = runtime.inner.spawn_shares_watcher();
        *runtime.inner.shares_watcher_task.lock().await = Some(shares_watcher);
        Ok(runtime)
    }

    /// Configures optional direct socket hints for `host_pubkey` inside `group_id`
    /// and updates the live [`LivePenRouteTable`] immediately if the pen is running.
    pub async fn set_host_direct_addrs(
        &self,
        group_id: GroupId,
        host_pubkey: Ed25519PublicKey,
        addrs: Vec<SocketAddr>,
    ) {
        {
            let mut hints = self
                .inner
                .direct_hints
                .write()
                .expect("direct_hints lock poisoned");
            let entry = hints.entry(group_id).or_default();
            if addrs.is_empty() {
                entry.remove(&host_pubkey);
            } else {
                entry.insert(host_pubkey, addrs.clone());
            }
        }
        let pens = self.inner.active_pens.lock().await;
        if let Some(running) = pens.get(&group_id) {
            running
                .routes
                .write()
                .expect("route table lock poisoned")
                .set_direct_addrs(host_pubkey, addrs);
        }
    }

    /// Returns the live proxy loopback address for `group_id`, if running.
    pub async fn pen_proxy_addr(&self, group_id: &GroupId) -> Option<SocketAddr> {
        self.inner
            .active_pens
            .lock()
            .await
            .get(group_id)
            .map(|p| p.proxy.local_addr())
    }

    /// Returns the active negotiated ALPNs on `group_id`'s shared [`ManagedPenEndpoint`], if running.
    pub async fn pen_endpoint_alpns(&self, group_id: &GroupId) -> Option<Vec<Vec<u8>>> {
        self.inner
            .active_pens
            .lock()
            .await
            .get(group_id)
            .map(|p| p.endpoint.alpns())
    }

    /// Returns the local [`PeerEndpointAddr`] of `group_id`'s shared [`ManagedPenEndpoint`], if running.
    pub async fn pen_local_addr(&self, group_id: &GroupId) -> Option<PeerEndpointAddr> {
        self.inner
            .active_pens
            .lock()
            .await
            .get(group_id)
            .map(|p| p.endpoint.local_addr())
    }

    /// Returns the synchronously bound local IP sockets of `group_id`'s shared
    /// [`ManagedPenEndpoint`], if running.
    pub async fn pen_bound_sockets(&self, group_id: &GroupId) -> Option<Vec<SocketAddr>> {
        self.inner
            .active_pens
            .lock()
            .await
            .get(group_id)
            .map(|p| p.endpoint.bound_sockets())
    }

    /// Returns `true` iff `group_id` currently has an active embedded [`hogman_hostd::HostdServer`].
    pub async fn is_pen_hosting(&self, group_id: &GroupId) -> bool {
        self.inner
            .active_pens
            .lock()
            .await
            .get(group_id)
            .is_some_and(|p| {
                p.embedded_host
                    .as_ref()
                    .is_some_and(|h| !h.run_task.is_finished())
            })
    }

    /// Returns the daemon's live SSRF [`DialGuard`] (forbidden self-ports and Unix prefixes).
    pub fn dial_guard(&self) -> &DialGuard {
        &self.inner.dial_guard
    }

    /// Returns a map of currently active running pen `GroupId -> proxy_port`.
    pub async fn active_pen_ports(&self) -> HashMap<GroupId, u16> {
        self.inner.active_ports_map().await
    }

    /// Builds a fresh [`AdminDashboardSnapshot`] reflecting live proxy ports and persisted state.
    pub async fn current_admin_snapshot(&self) -> AdminDashboardSnapshot {
        self.inner.build_current_admin_snapshot().await
    }

    /// Builds a fresh [`NativeHostSnapshot`] reflecting live proxy ports and persisted state.
    pub async fn current_native_snapshot(&self) -> NativeHostSnapshot {
        self.inner.build_current_native_snapshot().await
    }

    /// Reconciles running per-pen endpoints, proxies, route tables, and live snapshots
    /// against `ClientStore` + `LocalFileKeychain` on disk.
    pub async fn refresh_from_store(&self) -> anyhow::Result<()> {
        self.inner.refresh_from_store().await
    }

    /// Immediately triggers an authenticated sync for `pen_or_group_id`, updates live
    /// route tables / relays (or tears down on verified Layer-0 revocation/freeze),
    /// and republishes snapshots.
    pub async fn trigger_sync(&self, pen_or_group_id: &str) -> anyhow::Result<SyncPenOutcome> {
        let group_id = {
            let _guard = self.inner.store_lock.lock().await;
            let store = ClientStore::open(self.inner.config.state_dir.clone())?;
            ops::resolve_pen(&store, pen_or_group_id)?.group_id
        };
        let outcome = self.inner.sync_and_apply_pen(group_id, false).await?;
        if !outcome.revoked && !outcome.frozen && !outcome.pending_delete {
            self.inner.refresh_from_store().await?;
        }
        Ok(outcome)
    }

    /// Verifies and applies signed Layer-0 entries (e.g., from peer gossip) directly into
    /// `ClientStore`, immediately tearing down the pen if `RevokeDevice(self)` or `Frozen`
    /// is confirmed, or refreshing live route gossip & snapshots otherwise.
    pub async fn ingest_verified_layer0_entries(
        &self,
        group_id: &GroupId,
        entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    ) -> anyhow::Result<SyncPenOutcome> {
        self.inner
            .ingest_verified_layer0_entries(group_id, entries)
            .await
    }

    /// Returns the internal store mutex (test-only synchronization helper).
    #[cfg(test)]
    pub(crate) fn store_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.inner.store_lock)
    }

    /// Gracefully shuts down all sync/SSE loops, proxies, `PenEndpointManager`, and Unix
    /// snapshot server when held via `Arc<DaemonRuntime>`.
    pub async fn shutdown_shared(&self) {
        self.inner.shutdown_all().await;
    }

    /// Gracefully shuts down the daemon runtime and all managed resources.
    pub async fn shutdown(self) {
        self.inner.shutdown_all().await;
    }
}

impl DaemonInner {
    pub(super) fn inbound_runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.inbound_runtime
            .lock()
            .expect("inbound_runtime lock poisoned")
            .as_ref()
            .map(|rt| rt.handle().clone())
    }

    /// Computes the set of running pens confirmed safe for Phase 2 legacy `hostd.key`/
    /// `hostd.json` cleanup (`P2-2`): includes `gid` ONLY if its embedded `HostdServer` is live
    /// OR hosting is confirmed not expected (`!is_host_active` or no local shares in
    /// `pens/<gid>/shares.json`).
    async fn confirmed_legacy_cutover_pens(&self) -> HashSet<GroupId> {
        let running_snapshot: Vec<(GroupId, bool)> = {
            let pens = self.active_pens.lock().await;
            pens.iter()
                .map(|(gid, running)| {
                    let embedded_live = running
                        .embedded_host
                        .as_ref()
                        .is_some_and(|h| !h.run_task.is_finished());
                    (*gid, embedded_live)
                })
                .collect()
        };

        let mut confirmed = HashSet::new();
        let mut needs_disk_check = Vec::new();
        for (gid, embedded_live) in running_snapshot {
            if embedded_live {
                confirmed.insert(gid);
            } else {
                needs_disk_check.push(gid);
            }
        }
        if needs_disk_check.is_empty() {
            return confirmed;
        }

        let _guard = self.store_lock.lock().await;
        let Ok(mut store) = ClientStore::open(self.config.state_dir.clone()) else {
            return confirmed;
        };
        for gid in needs_disk_check {
            let Some(rec) = store.get_pen(&gid).cloned() else {
                continue;
            };
            let host_active = match store.load_pen_authority_log(&gid) {
                Ok(Some(st)) => {
                    st.is_host_active(&rec.device_pubkey)
                        && !st.is_frozen()
                        && !st.is_pending_delete()
                }
                Ok(None) => rec.is_host,
                Err(_) => true, // Fail closed: preserve legacy files if authority log cannot be read.
            };
            if !host_active {
                confirmed.insert(gid);
                continue;
            }
            let shares_path = ops::default_shares_file_path(&self.config.state_dir, &gid);
            let shares_confirmed_empty = match ops::load_local_shares_file_optional(&shares_path) {
                Ok(None) => true,
                Ok(Some(f)) => f.shares.is_empty(),
                Err(_) => false, // Corrupt/invalid shares.json caused hosting startup failure -> keep legacy files!
            };
            if shares_confirmed_empty {
                confirmed.insert(gid);
            } else {
                warn!(
                    group_id = %gid.to_hex(),
                    "preserving legacy hostd.key and hostd.json for rollback because embedded HostdServer did not start for an expected host pen"
                );
            }
        }
        confirmed
    }

    pub(super) async fn ingest_verified_layer0_entries(
        self: &Arc<Self>,
        group_id: &GroupId,
        entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    ) -> anyhow::Result<SyncPenOutcome> {
        let outcome = {
            let _guard = self.store_lock.lock().await;
            let mut store = ClientStore::open(self.config.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(self.config.state_dir.join("keys"))?;
            let rec = store
                .get_pen(group_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("pen {} not found", group_id.to_hex()))?;
            // `verify_and_ingest_entries` handles both full Genesis logs and incremental
            // gossip/push deltas (including proven active-epoch equivocation conflicts),
            // atomically persisting `logs/<group_id>.json` before advancing pins (`P2-3`).
            let state = store.verify_and_ingest_entries(group_id, entries)?;
            evaluate_local_state_transition(
                &mut store,
                &keychain,
                &rec,
                &state,
                self.config.allow_insecure_http,
            )?
        };

        if (outcome.revoked || outcome.frozen || outcome.pending_delete)
            && outcome.layer0_revocation_confirmed
        {
            self.teardown_pen(group_id, true, false).await;
            if outcome.revoked {
                clear_pen_acme_certs_on_disk(&self.config.state_dir, group_id).await;
            }
            self.publish_snapshots().await;
        } else {
            self.refresh_from_store().await?;
        }
        Ok(outcome)
    }

    async fn active_ports_map(&self) -> HashMap<GroupId, u16> {
        self.active_pens
            .lock()
            .await
            .iter()
            .map(|(gid, p)| (*gid, p.proxy.port()))
            .collect()
    }

    async fn build_current_admin_snapshot(&self) -> AdminDashboardSnapshot {
        let ports = self.active_ports_map().await;
        let _guard = self.store_lock.lock().await;
        match ClientStore::open(self.config.state_dir.clone()) {
            Ok(mut store) => build_admin_dashboard_snapshot(&mut store, &ports),
            Err(err) => {
                tracing::warn!(%err, "daemon failed opening client store for admin snapshot");
                AdminDashboardSnapshot {
                    warnings: vec![format!("failed opening local client state: {err}")],
                    ..AdminDashboardSnapshot::default()
                }
            }
        }
    }

    async fn build_current_native_snapshot(&self) -> NativeHostSnapshot {
        let ports = self.active_ports_map().await;
        let _guard = self.store_lock.lock().await;
        match ClientStore::open(self.config.state_dir.clone()) {
            Ok(store) => build_native_host_snapshot(&store, &ports),
            Err(err) => {
                tracing::warn!(%err, "daemon failed opening client store for native snapshot");
                NativeHostSnapshot::v2(Vec::new())
            }
        }
    }

    pub(super) async fn publish_snapshots(&self) {
        let ports = self.active_ports_map().await;
        let native_snap = {
            let _guard = self.store_lock.lock().await;
            match ClientStore::open(self.config.state_dir.clone()) {
                Ok(store) => Some(build_native_host_snapshot(&store, &ports)),
                Err(err) => {
                    warn!(%err, "failed opening ClientStore while publishing daemon snapshots");
                    None
                }
            }
        };

        #[cfg(unix)]
        if let Some(native) = native_snap {
            let srv = self.snapshot_server.lock().await;
            if let Some(ref ipc) = *srv
                && let Err(err) = ipc.publish(native)
            {
                warn!(%err, "failed publishing NativeHostSnapshot to Unix socket");
            }
        }
        #[cfg(not(unix))]
        let _ = native_snap;
    }

    async fn shutdown_all(&self) {
        self.cancel.cancel();

        if let Some(watcher) = self.store_watcher_task.lock().await.take() {
            watcher.abort();
        }
        if let Some(shares_watcher) = self.shares_watcher_task.lock().await.take() {
            shares_watcher.abort();
        }
        {
            let mut pending = self
                .pending_join_tasks
                .lock()
                .expect("pending_join_tasks lock poisoned");
            for (_, handle) in pending.drain() {
                handle.abort();
            }
        }

        #[cfg(unix)]
        {
            let game_ipc = self.game_ipc_server.lock().await.take();
            if let Some(srv) = game_ipc {
                srv.shutdown().await;
            }
        }

        let drained: Vec<RunningPen> = {
            let mut pens = self.active_pens.lock().await;
            pens.drain().map(|(_, p)| p).collect()
        };
        let mut endpoint_ports_to_remove = Vec::new();
        for running in drained {
            running.cancel.cancel();
            running
                .routes
                .write()
                .expect("route table lock poisoned")
                .clear();
            if let Some(sse_task) = running.sse_task {
                sse_task.abort();
            }
            running.sync_task.abort();
            running.self_dial_slot.store(Arc::new(None));
            if let Some(embedded_host) = running.embedded_host {
                stop_embedded_host(embedded_host, &running.self_dial_slot, &running.endpoint).await;
            }
            running.proxy.shutdown().await;
            self.unregister_forbidden_port(running.registered_proxy_port);
            endpoint_ports_to_remove.extend(running.registered_endpoint_ports);
        }

        self.endpoint_mgr.shutdown_all().await;
        for port in endpoint_ports_to_remove {
            self.unregister_forbidden_port(port);
        }

        let inbound_rt = self
            .inbound_runtime
            .lock()
            .expect("inbound_runtime lock poisoned")
            .take();
        if let Some(rt) = inbound_rt {
            let _ = tokio::task::spawn_blocking(move || {
                rt.shutdown_timeout(Duration::from_secs(2));
            })
            .await;
        }

        #[cfg(unix)]
        {
            let ipc = self.snapshot_server.lock().await.take();
            if let Some(srv) = ipc {
                srv.shutdown().await;
            }
        }

        // Release cross-process daemon.lock only after all endpoints, proxies, and IPC have stopped.
        let _ = self
            .daemon_lock
            .lock()
            .expect("daemon_lock poisoned")
            .take();
    }

    pub(super) fn register_forbidden_port(&self, port: u16) {
        if port == 0 {
            return;
        }
        let mut counts = self
            .port_refcounts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(port).or_insert(0);
        *entry = entry.saturating_add(1);
        if *entry == 1 {
            self.dial_guard.add_forbidden_port(port);
        }
    }

    pub(super) fn unregister_forbidden_port(&self, port: u16) {
        if port == 0 {
            return;
        }
        let mut counts = self
            .port_refcounts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&port) {
            if *count <= 1 {
                counts.remove(&port);
                self.dial_guard.remove_forbidden_port(port);
            } else {
                *count -= 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::cleanup_retired_admin_files;

    #[test]
    fn cleanup_retired_admin_files_removes_regular_files_and_skips_symlinks() {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random bytes");
        let root = std::env::temp_dir().join(format!("hm-cleanup-retired-{}", hex::encode(rnd)));
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).expect("create state dir");

        let epoch_file = state_dir.join("admin_logout_epoch");
        let launch_file = state_dir.join("admin-launch-abc.html");
        let keep_file = state_dir.join("other.html");
        let target_file = root.join("external-target.html");
        let symlink_path = state_dir.join("admin-launch-link.html");

        std::fs::write(&epoch_file, b"42").expect("write epoch");
        std::fs::write(&launch_file, b"<html></html>").expect("write launch");
        std::fs::write(&keep_file, b"keep").expect("write keep");
        std::fs::write(&target_file, b"precious").expect("write target");

        #[cfg(unix)]
        std::os::unix::fs::symlink(&target_file, &symlink_path).expect("create symlink");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target_file, &symlink_path).expect("create symlink");

        cleanup_retired_admin_files(&state_dir);

        assert!(!epoch_file.exists(), "admin_logout_epoch should be removed");
        assert!(
            !launch_file.exists(),
            "admin-launch-abc.html should be removed"
        );
        assert!(keep_file.exists(), "unrelated files must remain");
        assert!(
            target_file.exists(),
            "symlink target file must remain untouched"
        );
        assert_eq!(
            std::fs::read_to_string(&target_file).expect("read target"),
            "precious"
        );
        assert!(
            std::fs::symlink_metadata(&symlink_path)
                .expect("symlink metadata")
                .file_type()
                .is_symlink(),
            "symlink entry itself should not be followed or removed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
