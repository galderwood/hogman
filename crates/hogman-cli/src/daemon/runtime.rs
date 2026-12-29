//! Live desktop client daemon runtime (`DaemonRuntime`), state container (`DaemonInner`),
//! snapshot publication, and graceful shutdown orchestration.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::{Mutex, Notify, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;

use hogman_dag::{CheckpointBlob, Ed25519PublicKey, GroupId, SignedLogEntry};
use hogman_hostd::ssrf::DialGuard;
use hogman_hostd::stream_host::StreamHostRegistry;
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointManager};
use hogman_net::transport::{PeerEndpointAddr, PenTransport};

use crate::blind_proxy::BlindConnectProxy;
use crate::native_host::NativeHostSnapshot;
#[cfg(unix)]
use crate::native_host::UnixDaemonSnapshotServer;
use crate::ops::{self, SyncPenOutcome};
use crate::state::{ClientStore, PenLifecycleStatus, ValidatedAuthorityCache, open_hot_keychain};

use super::DaemonConfig;
#[cfg(unix)]
use super::api_dial::{
    ApiDialServerLimits, ApiDialServerState, BoundApiDialSocket, UnixApiDialServer,
    unlink_owned_socket,
};
use super::api_dial::{ApiDialError, default_api_dial_socket_path, resolve_api_dial_socket_path};
use super::api_dial_adapter::ApiDialPool;
#[cfg(unix)]
use super::api_dial_adapter::DaemonApiStreamDialer;
#[cfg(unix)]
use super::api_pobox::{DaemonApiPoboxSender, DaemonApiProxyPorts};
#[cfg(unix)]
use super::api_server::{
    ApiServerLimits, ApiServerState, BoundApiSocket, UnixDeveloperApiServer,
};
use super::api_server::{default_api_socket_dir, default_api_socket_path};
use super::developer_api_config::{DeveloperApiConfig, PenAllowMatch, load_developer_api_config};
use super::dials::{DialSupervisor, EphemeralDialEntry, MAX_PERSISTENT_DIALS_TOTAL};
use super::events::{DaemonEventBus, PenEventSnapshot};
use super::hosting::{
    EmbeddedHostHandle, SelfDialSlot, clear_pen_acme_certs_on_disk, stop_embedded_host,
};
use super::inbound_router::{
    EphemeralReceiveGuard, PenInboundRouter, SendConnectionHandler,
};
#[cfg(unix)]
use super::inbound_router::is_send_peer_authorized_in_state;
#[cfg(unix)]
use crate::send::manager::{AuthorizedSendPeerMeta, PenTransferManager, SendAuthorityChecker};
#[cfg(unix)]
use super::ipc::{BoundIpcSocket, UnixDaemonIpcServer};
use super::lock_log::DaemonLockGuard;
use super::reconcile::LockFreeSyncOutcome;
use super::resolver::LivePenRouteTable;
use super::revocation::evaluate_local_state_transition;
use super::snapshots::{
    AdminDashboardSnapshot, build_admin_dashboard_snapshot_with_cache,
    build_native_host_snapshot_with_cache,
};
use super::wake_dispatch::WakeDispatcher;

pub(super) struct RunningPen {
    pub(super) pen_slug: String,
    pub(super) pen_apex: String,
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) local_device_pubkey: Ed25519PublicKey,
    pub(super) endpoint: Arc<ManagedPenEndpoint>,
    pub(super) proxy: Option<BlindConnectProxy>,
    pub(super) routes: Arc<RwLock<LivePenRouteTable>>,
    pub(super) routes_version: watch::Sender<u64>,
    pub(super) head_seq: Arc<AtomicU64>,
    pub(super) allowed_relays: Vec<Url>,
    pub(super) self_dial_slot: SelfDialSlot,
    pub(super) inbound_router: Arc<PenInboundRouter>,
    pub(super) stream_registry: Arc<StreamHostRegistry>,
    pub(super) dial_supervisor: Arc<DialSupervisor>,
    pub(super) api_dial_pool: Arc<ApiDialPool>,
    pub(super) ephemeral_dials: Arc<DashMap<u64, EphemeralDialEntry>>,
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) next_ephemeral_dial_id: AtomicU64,
    pub(super) embedded_host: Option<EmbeddedHostHandle>,
    pub(super) registered_endpoint_ports: Vec<u16>,
    pub(super) registered_proxy_port: u16,
    pub(super) cancel: CancellationToken,
    pub(super) sse_task: Option<JoinHandle<()>>,
    pub(super) pobox_worker: Option<JoinHandle<()>>,
    pub(super) sync_task: Option<JoinHandle<()>>,
}

impl Drop for RunningPen {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.api_dial_pool.shutdown_all();
        if let Some(sse_task) = self.sse_task.take() {
            sse_task.abort();
        }
        if let Some(pobox_worker) = self.pobox_worker.take() {
            pobox_worker.abort();
        }
        if let Some(sync_task) = self.sync_task.take() {
            sync_task.abort();
        }
        self.self_dial_slot.store(Arc::new(None));
        self.inbound_router.shutdown_sync();
        self.stream_registry.cancel_all();
        drop(self.embedded_host.take());
        drop(self.proxy.take());
    }
}

pub(crate) struct DaemonInner {
    pub(crate) config: DaemonConfig,
    pub(crate) store_lock: Arc<Mutex<()>>,
    pub(super) authority_cache: Arc<ValidatedAuthorityCache>,
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) pen_config_reload_lock: Mutex<()>,
    pub(super) reconcile_lock: Mutex<()>,
    pub(super) hosting_lock: Mutex<()>,
    pub(super) reconcile_notify: Arc<Notify>,
    pub(super) endpoint_mgr: Arc<PenEndpointManager>,
    pub(super) dial_guard: DialGuard,
    pub(super) event_bus: DaemonEventBus,
    pub(super) wake_dispatcher: Arc<WakeDispatcher>,
    #[cfg(unix)]
    pub(super) transfer_manager: Arc<PenTransferManager>,
    pub(super) emitted_wake_rotation_warnings:
        std::sync::Mutex<HashSet<(GroupId, String, String, u64)>>,
    pub(super) pen_event_state: std::sync::Mutex<HashMap<GroupId, PenEventSnapshot>>,
    pub(super) port_refcounts: std::sync::Mutex<HashMap<u16, usize>>,
    pub(super) claimed_dial_tcp_binds: std::sync::Mutex<HashSet<SocketAddr>>,
    pub(super) persistent_dial_slots: Arc<Semaphore>,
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
    ipc_server: Mutex<Option<UnixDaemonIpcServer>>,
    #[cfg(unix)]
    api_server: Mutex<Option<UnixDeveloperApiServer>>,
    #[cfg(unix)]
    api_dial_server: Mutex<Option<UnixApiDialServer>>,
    daemon_lock: std::sync::Mutex<Option<DaemonLockGuard>>,
    pub(super) cancel: CancellationToken,
}

impl Drop for DaemonInner {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Ok(mut watcher) = self.store_watcher_task.try_lock()
            && let Some(handle) = watcher.take()
        {
            handle.abort();
        }
        if let Ok(mut shares_watcher) = self.shares_watcher_task.try_lock()
            && let Some(handle) = shares_watcher.take()
        {
            handle.abort();
        }
        if let Ok(mut pending) = self.pending_join_tasks.lock() {
            for (_, handle) in pending.drain() {
                handle.abort();
            }
        }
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

#[cfg(test)]
impl DaemonInner {
    pub(super) fn new_for_test(state_dir: std::path::PathBuf) -> Arc<Self> {
        let authority_cache = Arc::new(ValidatedAuthorityCache::new());
        let event_bus = DaemonEventBus::new();
        let cancel = CancellationToken::new();
        let wake_dispatcher = Arc::new(WakeDispatcher::new(
            state_dir.clone(),
            Arc::clone(&authority_cache),
            event_bus.clone(),
            cancel.child_token(),
        ));
        #[cfg(unix)]
        let transfer_manager = PenTransferManager::new(
            state_dir.clone(),
            event_bus.clone(),
            Arc::new(DaemonSendAuthorityChecker {
                state_dir: state_dir.clone(),
                authority_cache: Arc::clone(&authority_cache),
            }),
        );
        Arc::new(Self {
            config: DaemonConfig::new(state_dir),
            store_lock: Arc::new(Mutex::new(())),
            authority_cache,
            pen_config_reload_lock: Mutex::new(()),
            reconcile_lock: Mutex::new(()),
            hosting_lock: Mutex::new(()),
            reconcile_notify: Arc::new(Notify::new()),
            endpoint_mgr: Arc::new(PenEndpointManager::new()),
            dial_guard: DialGuard::new(),
            event_bus,
            wake_dispatcher,
            #[cfg(unix)]
            transfer_manager,
            emitted_wake_rotation_warnings: std::sync::Mutex::new(HashSet::new()),
            pen_event_state: std::sync::Mutex::new(HashMap::new()),
            port_refcounts: std::sync::Mutex::new(HashMap::new()),
            claimed_dial_tcp_binds: std::sync::Mutex::new(HashSet::new()),
            persistent_dial_slots: Arc::new(Semaphore::new(MAX_PERSISTENT_DIALS_TOTAL)),
            inbound_runtime: std::sync::Mutex::new(None),
            active_pens: Mutex::new(HashMap::new()),
            pen_teardown_gen: std::sync::Mutex::new(HashMap::new()),
            pending_join_tasks: std::sync::Mutex::new(HashMap::new()),
            store_watcher_task: Mutex::new(None),
            shares_watcher_task: Mutex::new(None),
            direct_hints: RwLock::new(HashMap::new()),
            #[cfg(unix)]
            snapshot_server: Mutex::new(None),
            #[cfg(unix)]
            ipc_server: Mutex::new(None),
            #[cfg(unix)]
            api_server: Mutex::new(None),
            #[cfg(unix)]
            api_dial_server: Mutex::new(None),
            daemon_lock: std::sync::Mutex::new(None),
            cancel,
        })
    }
}

/// Live Hogman V2 desktop client daemon coordinating per-pen `iroh` endpoints,
/// blind `CONNECT` proxies, signed registry SSE watch + periodic sync, and `0600` Unix
/// snapshot IPC.
#[derive(Debug)]
pub struct DaemonRuntime {
    pub(crate) inner: Arc<DaemonInner>,
}

impl Drop for DaemonRuntime {
    fn drop(&mut self) {
        self.inner.cancel.cancel();
    }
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
        let state_dir = config.state_dir.clone();
        let daemon_lock = tokio::task::spawn_blocking(move || DaemonLockGuard::acquire(&state_dir))
            .await
            .map_err(|err| anyhow::anyhow!("daemon lock acquisition task panicked: {err}"))??;
        Self::start_with_lock(config, daemon_lock).await
    }

    /// Starts the daemon runtime using a pre-acquired exclusive [`DaemonLockGuard`]
    /// (used by `hogman daemon` so `daemon.lock` is held BEFORE opening `daemon.log`).
    pub async fn start_with_lock(
        config: DaemonConfig,
        daemon_lock: DaemonLockGuard,
    ) -> anyhow::Result<Self> {
        Self::start_with_lock_inner(
            config,
            daemon_lock,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) async fn start_with_wake_executor(
        config: DaemonConfig,
        wake_executor: Arc<dyn crate::ops::WakeHttpExecutor>,
    ) -> anyhow::Result<Self> {
        let state_dir = config.state_dir.clone();
        let daemon_lock = tokio::task::spawn_blocking(move || DaemonLockGuard::acquire(&state_dir))
            .await
            .map_err(|err| anyhow::anyhow!("daemon lock acquisition task panicked: {err}"))??;
        Self::start_with_lock_inner(config, daemon_lock, Some(wake_executor)).await
    }

    async fn start_with_lock_inner(
        config: DaemonConfig,
        daemon_lock: DaemonLockGuard,
        #[cfg(test)] wake_executor_override: Option<Arc<dyn crate::ops::WakeHttpExecutor>>,
    ) -> anyhow::Result<Self> {
        crate::dev_guard::ensure_not_prod_state_dir(&config.state_dir)?;
        hogman_net::ensure_crypto_provider();
        let authority_cache = Arc::new(ValidatedAuthorityCache::new());
        let state_dir_for_prep = config.state_dir.clone();
        let (dial_guard, initial_snap, dev_api_cfg) = {
            let sock_path = config.socket_path.clone();
            let ipc_sock_path = config.ipc_socket_path.clone();
            let api_sock_path = config.api_socket_path.clone();
            let cache_for_prep = Arc::clone(&authority_cache);
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                // B1 (S6/I-151): fail closed BEFORE migrating ACME storage or activating ANY pen
                // endpoints if legacy hostd.json's pid_file names a live standalone hogman-hostd process.
                crate::service::ensure_no_live_legacy_hostd(&state_dir_for_prep)?;
                cleanup_retired_admin_files(&state_dir_for_prep);
                super::sync_loop::sweep_expired_door_keys_on_startup(
                    &state_dir_for_prep,
                    ops::unix_now_secs(),
                );
                super::sync_loop::sweep_non_active_pen_gmks_on_startup(&state_dir_for_prep);

                // Phase 1 legacy hostd cutover: move <state_dir>/acme -> pens/<gid>/acme BEFORE starting pens
                // (leaving hostd.key and hostd.json intact until pen endpoints are confirmed active).
                match crate::service::migrate_legacy_hostd_state(&state_dir_for_prep) {
                    Ok(report) => {
                        if let (Some(from), Some(to)) =
                            (report.moved_acme_from, report.moved_acme_to)
                        {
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

                // Condition 3 (`@swinherd` #5425) + Step 2 §3.2 + Compute Substrate v4 §4.1:
                // block daemon <state_dir>, <state_dir>/api, api.sock, dial.sock, daemon.sock,
                // and ipc.sock in live DialGuard.
                let mut unix_prefixes = vec![state_dir_for_prep.clone()];
                if let Ok(canon) = std::fs::canonicalize(&state_dir_for_prep)
                    && !unix_prefixes.contains(&canon)
                {
                    unix_prefixes.push(canon);
                }
                let default_api_dir = default_api_socket_dir(&state_dir_for_prep);
                let default_api_sock = default_api_socket_path(&state_dir_for_prep);
                let default_dial_sock = default_api_dial_socket_path(&state_dir_for_prep);
                let resolved_dial_sock =
                    resolve_api_dial_socket_path(&state_dir_for_prep, api_sock_path.as_deref());
                for p in [
                    default_api_dir,
                    default_api_sock,
                    default_dial_sock,
                    resolved_dial_sock.clone(),
                ] {
                    if !unix_prefixes.contains(&p) {
                        unix_prefixes.push(p);
                    }
                }
                if let Some(ref sp) = sock_path
                    && !unix_prefixes.iter().any(|p| sp.starts_with(p))
                {
                    unix_prefixes.push(sp.clone());
                }
                if let Some(ref isp) = ipc_sock_path
                    && !unix_prefixes.iter().any(|p| isp.starts_with(p))
                {
                    unix_prefixes.push(isp.clone());
                }
                if let Some(ref asp) = api_sock_path {
                    if let Some(parent) = asp.parent()
                        && !parent.as_os_str().is_empty()
                        && !unix_prefixes.contains(&parent.to_path_buf())
                    {
                        unix_prefixes.push(parent.to_path_buf());
                    }
                    if !unix_prefixes.contains(asp) {
                        unix_prefixes.push(asp.clone());
                    }
                }
                let dial_guard = DialGuard::new().with_forbidden_unix_prefixes(unix_prefixes);

                let (dev_api_cfg, dev_api_warn) = load_developer_api_config(&state_dir_for_prep);
                if let Some(msg) = dev_api_warn {
                    warn!("{msg}");
                }

                // Sec P1-1: unconditionally unlink stale api.sock / dial.sock on daemon startup
                // whenever disabled (strict owner-UID + symlink_metadata().is_socket(), never
                // following symlinks). `developer_api.json` is startup-loaded (restart required).
                #[cfg(unix)]
                {
                    let resolved_api_sock = api_sock_path
                        .clone()
                        .unwrap_or_else(|| default_api_socket_path(&state_dir_for_prep));
                    if !dev_api_cfg.enabled {
                        unlink_owned_socket(&resolved_api_sock);
                    }
                    if !dev_api_cfg.is_dial_enabled() {
                        unlink_owned_socket(&resolved_dial_sock);
                    }
                }

                let store = ClientStore::open(state_dir_for_prep)?;
                let initial_snap = build_native_host_snapshot_with_cache(
                    &store,
                    &HashMap::new(),
                    Some(&cache_for_prep),
                );
                Ok((dial_guard, initial_snap, dev_api_cfg))
            })
            .await
            .map_err(|err| anyhow::anyhow!("daemon startup prep task panicked: {err}"))??
        };

        #[cfg(unix)]
        let snapshot_server = match &config.socket_path {
            Some(path) => Some(UnixDaemonSnapshotServer::bind(path.clone(), initial_snap)?),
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
        let cancel = CancellationToken::new();
        let event_bus = DaemonEventBus::new();
        #[cfg(test)]
        let wake_dispatcher = match wake_executor_override {
            Some(exec) => Arc::new(WakeDispatcher::new_for_test(
                config.state_dir.clone(),
                Arc::clone(&authority_cache),
                event_bus.clone(),
                exec,
                cancel.child_token(),
                super::wake_dispatch::MAX_WAKE_CONCURRENT_TASKS,
                super::wake_dispatch::MAX_WAKE_QUEUE_ENTRIES,
                super::wake_dispatch::MAX_WAKE_TIMERS,
                0,
                Duration::from_millis(50),
                Arc::new(ops::unix_now_secs),
            )),
            None => Arc::new(WakeDispatcher::new(
                config.state_dir.clone(),
                Arc::clone(&authority_cache),
                event_bus.clone(),
                cancel.child_token(),
            )),
        };
        #[cfg(not(test))]
        let wake_dispatcher = Arc::new(WakeDispatcher::new(
            config.state_dir.clone(),
            Arc::clone(&authority_cache),
            event_bus.clone(),
            cancel.child_token(),
        ));
        #[cfg(unix)]
        let transfer_manager = PenTransferManager::new(
            config.state_dir.clone(),
            event_bus.clone(),
            Arc::new(DaemonSendAuthorityChecker {
                state_dir: config.state_dir.clone(),
                authority_cache: Arc::clone(&authority_cache),
            }),
        );
        #[cfg(unix)]
        {
            let _ = transfer_manager.sweep_all_expired_partials();
        }
        let inner = Arc::new(DaemonInner {
            config,
            store_lock: Arc::new(Mutex::new(())),
            authority_cache,
            pen_config_reload_lock: Mutex::new(()),
            reconcile_lock: Mutex::new(()),
            hosting_lock: Mutex::new(()),
            reconcile_notify: Arc::new(Notify::new()),
            endpoint_mgr: Arc::new(PenEndpointManager::new()),
            dial_guard,
            event_bus,
            wake_dispatcher,
            #[cfg(unix)]
            transfer_manager,
            emitted_wake_rotation_warnings: std::sync::Mutex::new(HashSet::new()),
            pen_event_state: std::sync::Mutex::new(HashMap::new()),
            port_refcounts: std::sync::Mutex::new(HashMap::new()),
            claimed_dial_tcp_binds: std::sync::Mutex::new(HashSet::new()),
            persistent_dial_slots: Arc::new(Semaphore::new(MAX_PERSISTENT_DIALS_TOTAL)),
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
            ipc_server: Mutex::new(None),
            #[cfg(unix)]
            api_server: Mutex::new(None),
            #[cfg(unix)]
            api_dial_server: Mutex::new(None),
            daemon_lock: std::sync::Mutex::new(Some(daemon_lock)),
            cancel,
        });

        // Best-effort initial lock-free sync per non-quarantined/non-frozen pen.
        // Expired pending joins are cleaned up locally before any network calls (#4395).
        let initial_pens: Vec<(GroupId, bool, Option<i64>)> = {
            let _guard = inner.store_lock.lock().await;
            let state_dir = inner.config.state_dir.clone();
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let store = ClientStore::open(state_dir)?;
                Ok(store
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
                    .collect())
            })
            .await
            .map_err(|err| anyhow::anyhow!("initial pen listing task panicked: {err}"))??
        };
        const MAX_CONCURRENT_STARTUP_SYNCS: usize = 8;
        let now_unix = ops::unix_now_secs();
        let mut to_sync: Vec<(GroupId, bool)> = Vec::with_capacity(initial_pens.len());
        for (group_id, is_pending, expires_at_opt) in initial_pens {
            if is_pending
                && let Some(exp) = expires_at_opt
                && now_unix >= exp
            {
                inner.cleanup_expired_pending_pen(&group_id).await;
                continue;
            }
            to_sync.push((group_id, is_pending));
        }
        let mut startup_syncs = tokio::task::JoinSet::new();
        for (group_id, is_pending) in to_sync {
            while startup_syncs.len() >= MAX_CONCURRENT_STARTUP_SYNCS {
                if let Some(Err(err)) = startup_syncs.join_next().await {
                    warn!(%err, "daemon initial pen sync task panicked");
                }
            }
            let inner_sync = Arc::clone(&inner);
            startup_syncs.spawn(async move {
                match inner_sync.sync_pen_lock_free(group_id, is_pending).await {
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
                            if !out.revoked
                                && !out.frozen
                                && !out.pending_delete
                                && !out.registry_access_denied
                            {
                                inner_sync.emit_wake_rotation_required_events(
                                    group_id,
                                    &out.pen_slug,
                                    &out.revoked_published_wakers,
                                );
                            }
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
            });
        }
        while let Some(res) = startup_syncs.join_next().await {
            if let Err(err) = res {
                warn!(%err, "daemon initial pen sync task panicked");
            }
        }

        let runtime = Self { inner };
        if let Err(err) = runtime.refresh_from_store().await {
            runtime.shutdown().await;
            return Err(err);
        }

        // Bind `ipc.sock` right before starting `UnixDaemonIpcServer` (after initial sync
        // and `refresh_from_store`) so tunnel clients never hang in an unserviced listen
        // backlog during slow offline startup.
        #[cfg(unix)]
        if let Some(ref ipc_sock_path) = runtime.inner.config.ipc_socket_path {
            let bound = match BoundIpcSocket::bind(ipc_sock_path.clone()) {
                Ok(bound) => bound,
                Err(err) => {
                    runtime.shutdown().await;
                    return Err(err.into());
                }
            };
            let srv = UnixDaemonIpcServer::start(bound, Arc::downgrade(&runtime.inner));
            *runtime.inner.ipc_server.lock().await = Some(srv);
        }

        // Opt-in `<state_dir>/api/dial.sock` programmatic stream dial server (v4 §4, `#5608`):
        // Fails closed to OFF unless `enabled && !allowed_pens.is_empty() && !allowed_dial_services.is_empty()`,
        // and never takes down daemon sync if binding fails.
        #[cfg(unix)]
        let mut dial_socket_available = false;
        #[cfg(unix)]
        if dev_api_cfg.is_dial_enabled() {
            let dial_sock_path = resolve_api_dial_socket_path(
                &runtime.inner.config.state_dir,
                runtime.inner.config.api_socket_path.as_deref(),
            );
            match BoundApiDialSocket::bind(dial_sock_path.clone()) {
                Ok(bound) => {
                    let dial_state = Arc::new(ApiDialServerState::new(
                        dev_api_cfg.clone(),
                        Arc::new(DaemonApiStreamDialer::new(
                            Arc::downgrade(&runtime.inner),
                            dev_api_cfg.clone(),
                        )),
                        ApiDialServerLimits::default(),
                        runtime.inner.cancel.child_token(),
                    ));
                    let srv = UnixApiDialServer::start(bound, dial_state);
                    *runtime.inner.api_dial_server.lock().await = Some(srv);
                    dial_socket_available = true;
                    info!(
                        socket = %dial_sock_path.display(),
                        "started opt-in programmatic stream dial Unix socket server"
                    );
                }
                Err(err) => {
                    warn!(
                        socket = %dial_sock_path.display(),
                        %err,
                        "failed binding opt-in developer dial.sock; continuing with dial.sock disabled"
                    );
                }
            }
        }

        // Opt-in `<state_dir>/api/api.sock` HTTP/JSON server (`§3.2`, `#5608`):
        // Fails closed to OFF if `developer_api.json` is absent, disabled, or invalid,
        // and never takes down daemon sync if binding fails.
        #[cfg(unix)]
        if dev_api_cfg.enabled {
            let api_sock_path = runtime
                .inner
                .config
                .api_socket_path
                .clone()
                .unwrap_or_else(|| default_api_socket_path(&runtime.inner.config.state_dir));
            match BoundApiSocket::bind(api_sock_path.clone()) {
                Ok(bound) => {
                    let api_state = Arc::new(ApiServerState::new(
                        runtime.inner.config.state_dir.clone(),
                        Arc::clone(&runtime.inner.store_lock),
                        Arc::clone(&runtime.inner.authority_cache),
                        dev_api_cfg,
                        dial_socket_available,
                        runtime.inner.event_bus.clone(),
                        Arc::new(DaemonApiPoboxSender::new(
                            runtime.inner.config.state_dir.clone(),
                            Arc::clone(&runtime.inner.store_lock),
                            Arc::clone(&runtime.inner.authority_cache),
                            Arc::clone(&runtime.inner.wake_dispatcher),
                            runtime.inner.config.allow_insecure_http,
                        )),
                        Arc::new(DaemonApiProxyPorts::new(Arc::downgrade(
                            &runtime.inner,
                        ))),
                        ApiServerLimits::default(),
                        runtime.inner.cancel.child_token(),
                    ));
                    let srv = UnixDeveloperApiServer::start(bound, api_state);
                    *runtime.inner.api_server.lock().await = Some(srv);
                    info!(
                        socket = %api_sock_path.display(),
                        "started opt-in developer API Unix socket server"
                    );
                }
                Err(err) => {
                    warn!(
                        socket = %api_sock_path.display(),
                        %err,
                        "failed binding opt-in developer API socket; continuing with api.sock disabled"
                    );
                }
            }
        }
        #[cfg(not(unix))]
        let _ = dev_api_cfg;

        // Phase 2 legacy hostd cutover (G9 / P2-2): only after active pen endpoints AND any
        // expected embedded HostdServer are confirmed live, zeroize & unlink legacy
        // <state_dir>/hostd.key and <state_dir>/hostd.json. If hosting was expected for a pen
        // (active host + local shares configured or unreadable) and embedded HostdServer failed
        // to start, omit that pen so hostd.key and hostd.json stay intact for rollback!
        let confirmed_cutover_pens = runtime.inner.confirmed_legacy_cutover_pens().await;
        let cutover_state_dir = runtime.inner.config.state_dir.clone();
        match tokio::task::spawn_blocking(move || {
            crate::service::finalize_legacy_hostd_cleanup(
                &cutover_state_dir,
                &confirmed_cutover_pens,
            )
        })
        .await
        {
            Ok(Ok(removed)) if !removed.is_empty() => {
                info!(
                    removed_count = removed.len(),
                    "finalized legacy hostd.key/hostd.json cleanup after unified daemon cutover"
                );
            }
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                warn!(%err, "deferred legacy hostd.key/hostd.json cleanup");
            }
            Err(err) => {
                warn!(%err, "legacy hostd cleanup task panicked");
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
            .and_then(|p| p.proxy.as_ref().map(BlindConnectProxy::local_addr))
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
            .is_some_and(|p| p.embedded_host.as_ref().is_some_and(|h| h.is_running()))
    }

    /// Sets persistent `ALPN_SEND` opt-in for `group_id` on its [`PenInboundRouter`].
    pub async fn set_pen_send_enabled(&self, group_id: &GroupId, enabled: bool) -> anyhow::Result<()> {
        let router = {
            let pens = self.inner.active_pens.lock().await;
            pens.get(group_id)
                .map(|p| Arc::clone(&p.inbound_router))
                .ok_or_else(|| anyhow::anyhow!("pen {} is not active", group_id.to_hex()))?
        };
        router.set_send_persistent_enabled(enabled)?;
        Ok(())
    }

    /// Acquires an ephemeral foreground `ALPN_SEND` receive guard for `group_id`.
    pub async fn acquire_pen_ephemeral_receive(
        &self,
        group_id: &GroupId,
    ) -> anyhow::Result<EphemeralReceiveGuard> {
        let router = {
            let pens = self.inner.active_pens.lock().await;
            pens.get(group_id)
                .map(|p| Arc::clone(&p.inbound_router))
                .ok_or_else(|| anyhow::anyhow!("pen {} is not active", group_id.to_hex()))?
        };
        Ok(router.acquire_ephemeral_receive())
    }

    /// Replaces the pluggable [`SendConnectionHandler`] on `group_id`'s [`PenInboundRouter`].
    pub async fn set_pen_send_handler(
        &self,
        group_id: &GroupId,
        handler: Arc<dyn SendConnectionHandler>,
    ) -> anyhow::Result<()> {
        let router = {
            let pens = self.inner.active_pens.lock().await;
            pens.get(group_id)
                .map(|p| Arc::clone(&p.inbound_router))
                .ok_or_else(|| anyhow::anyhow!("pen {} is not active", group_id.to_hex()))?
        };
        router.set_send_handler(handler);
        Ok(())
    }

    /// Returns the number of currently active inbound `ALPN_SEND` connections for `group_id`.
    pub async fn pen_active_send_connection_count(&self, group_id: &GroupId) -> Option<usize> {
        self.inner
            .active_pens
            .lock()
            .await
            .get(group_id)
            .map(|p| p.inbound_router.active_send_connection_count())
    }

    /// Returns the daemon's live SSRF [`DialGuard`] (forbidden self-ports and Unix prefixes).
    pub fn dial_guard(&self) -> &DialGuard {
        &self.inner.dial_guard
    }

    /// Returns a handle to the daemon's bounded in-memory [`DaemonEventBus`].
    pub fn event_bus(&self) -> &DaemonEventBus {
        &self.inner.event_bus
    }

    /// Returns a handle to the daemon's P2P file transfer manager.
    #[cfg(unix)]
    pub fn transfer_manager(&self) -> &Arc<PenTransferManager> {
        &self.inner.transfer_manager
    }

    /// Returns `true` iff the opt-in `<state_dir>/api/api.sock` server is running.
    #[cfg(unix)]
    pub async fn is_api_server_running(&self) -> bool {
        self.inner.api_server.lock().await.is_some()
    }

    /// Returns `true` iff the opt-in `<state_dir>/api/dial.sock` server is running.
    #[cfg(unix)]
    pub async fn is_api_dial_server_running(&self) -> bool {
        self.inner.api_dial_server.lock().await.is_some()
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
            let state_dir = self.inner.config.state_dir.clone();
            let target = pen_or_group_id.to_owned();
            tokio::task::spawn_blocking(move || -> anyhow::Result<GroupId> {
                let store = ClientStore::open(state_dir)?;
                Ok(ops::resolve_pen(&store, &target)?.group_id)
            })
            .await
            .map_err(|err| anyhow::anyhow!("trigger_sync resolve task panicked: {err}"))??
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
                        .is_some_and(|h| h.is_running());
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
        let state_dir = self.config.state_dir.clone();
        let authority_cache = Arc::clone(&self.authority_cache);
        let disk_confirmed = tokio::task::spawn_blocking(move || {
            let mut extra = HashSet::new();
            let Ok(store) = ClientStore::open(state_dir.clone()) else {
                return extra;
            };
            for gid in needs_disk_check {
                let Some(rec) = store.get_pen(&gid).cloned() else {
                    continue;
                };
                let host_active = match authority_cache.get_or_load_readonly(&store, &rec) {
                    Ok(Some(st)) => {
                        st.is_host_active(&rec.device_pubkey)
                            && !st.is_frozen()
                            && !st.is_pending_delete()
                    }
                    Ok(None) => rec.is_host,
                    Err(_) => true, // Fail closed: preserve legacy files if authority log cannot be read.
                };
                if !host_active {
                    extra.insert(gid);
                    continue;
                }
                let shares_path = ops::default_shares_file_path(&state_dir, &gid);
                let shares_confirmed_empty = match ops::load_local_shares_file_optional(&shares_path)
                {
                    Ok(None) => true,
                    Ok(Some(f)) => f.shares.is_empty(),
                    Err(_) => false, // Corrupt/invalid shares.json caused hosting startup failure -> keep legacy files!
                };
                let streams_path = ops::default_streams_file_path(&state_dir, &gid);
                let streams_confirmed_empty =
                    match ops::LocalStreamsFile::load_from_file_optional(&streams_path) {
                        Ok(None) => true,
                        Ok(Some(f)) => f.streams.is_empty(),
                        Err(_) => false,
                    };
                if shares_confirmed_empty && streams_confirmed_empty {
                    extra.insert(gid);
                } else {
                    warn!(
                        group_id = %gid.to_hex(),
                        "preserving legacy hostd.key and hostd.json for rollback because embedded HostdServer did not start for an expected host pen"
                    );
                }
            }
            extra
        })
        .await
        .unwrap_or_default();
        confirmed.extend(disk_confirmed);
        confirmed
    }

    pub(super) async fn ingest_verified_layer0_entries(
        self: &Arc<Self>,
        group_id: &GroupId,
        entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    ) -> anyhow::Result<SyncPenOutcome> {
        let outcome = {
            let _guard = self.store_lock.lock().await;
            let state_dir = self.config.state_dir.clone();
            let gid = *group_id;
            let allow_insecure_http = self.config.allow_insecure_http;
            tokio::task::spawn_blocking(move || -> anyhow::Result<SyncPenOutcome> {
                let mut store = ClientStore::open(state_dir.clone())?;
                let keychain = open_hot_keychain(&state_dir)?;
                let rec = store
                    .get_pen(&gid)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("pen {} not found", gid.to_hex()))?;
                // `verify_and_ingest_entries` handles both full Genesis logs and incremental
                // gossip/push deltas (including proven active-epoch equivocation conflicts),
                // atomically persisting `logs/<group_id>.json` before advancing pins (`P2-3`).
                let state = store.verify_and_ingest_entries(&gid, entries)?;
                evaluate_local_state_transition(
                    &mut store,
                    &keychain,
                    &rec,
                    &state,
                    allow_insecure_http,
                )
            })
            .await
            .map_err(|err| anyhow::anyhow!("layer0 ingest task panicked: {err}"))??
        };

        if (outcome.revoked || outcome.frozen || outcome.pending_delete)
            && outcome.layer0_revocation_confirmed
        {
            let reason = if outcome.revoked {
                "device revoked in verified Layer-0 authority log"
            } else if outcome.frozen {
                "pen frozen due to active-epoch equivocation"
            } else {
                "pen pending deletion"
            };
            self.emit_pen_revoked_if_tracked(group_id, Some(&outcome.pen_slug), reason);
            self.teardown_pen(group_id, true, false).await;
            if outcome.revoked {
                clear_pen_acme_certs_on_disk(&self.config.state_dir, group_id).await;
            }
            self.publish_snapshots().await;
        } else {
            self.emit_wake_rotation_required_events(
                *group_id,
                &outcome.pen_slug,
                &outcome.revoked_published_wakers,
            );
            self.refresh_from_store().await?;
        }
        Ok(outcome)
    }

    pub(super) async fn active_ports_map(&self) -> HashMap<GroupId, u16> {
        self.active_pens
            .lock()
            .await
            .iter()
            .filter_map(|(gid, p)| p.proxy.as_ref().map(|proxy| (*gid, proxy.port())))
            .collect()
    }

    /// Returns the set of `pen_slug`s currently shared by more than one non-cancelled active pen
    /// strictly from in-memory `active_pens` (`Sec P1-2`, zero `store_lock`, zero disk I/O).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) async fn colliding_active_pen_slugs(&self) -> HashSet<String> {
        let pens = self.active_pens.lock().await;
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for running in pens.values() {
            if !running.cancel.is_cancelled() {
                *counts.entry(running.pen_slug.as_str()).or_insert(0) += 1;
            }
        }
        counts
            .into_iter()
            .filter(|&(_, count)| count > 1)
            .map(|(slug, _)| slug.to_owned())
            .collect()
    }

    /// Narrow lock-free-of-store helper invoked by [`DaemonApiStreamDialer`] (`#5608`):
    /// resolves `raw_pen` (slug or 64-hex `GroupId`) strictly from in-memory `active_pens` and
    /// `direct_hints`, enforcing `DeveloperApiConfig::pen_allow_match` and `Sec P1-2`
    /// slug-collision fail-closed `conflict` even when addressed by 64-hex `GroupId`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) async fn resolve_api_dial_target(
        &self,
        raw_pen: &str,
        peer_id: Ed25519PublicKey,
        cfg: &DeveloperApiConfig,
    ) -> Result<(Arc<ApiDialPool>, Vec<SocketAddr>), ApiDialError> {
        if !cfg.is_dial_enabled() {
            return Err(ApiDialError::forbidden(
                "dial.sock is disabled in developer_api.json",
            ));
        }

        let is_gid = raw_pen.len() == 64
            && raw_pen
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let parsed_gid = if is_gid {
            Some(
                GroupId::from_hex(raw_pen)
                    .map_err(|_| ApiDialError::bad_request("invalid 64-hex group_id"))?,
            )
        } else {
            None
        };

        let (gid, pool) = {
            let pens = self.active_pens.lock().await;
            let mut active_slug_counts: HashMap<&str, usize> = HashMap::new();
            for running in pens.values() {
                if !running.cancel.is_cancelled() {
                    *active_slug_counts
                        .entry(running.pen_slug.as_str())
                        .or_insert(0) += 1;
                }
            }

            if let Some(gid) = parsed_gid {
                match pens.get(&gid).filter(|r| !r.cancel.is_cancelled()) {
                    Some(running) => match cfg.pen_allow_match(&gid, &running.pen_slug) {
                        PenAllowMatch::Denied => {
                            return Err(ApiDialError::forbidden(
                                "pen is not permitted by developer_api.json allowed_pens",
                            ));
                        }
                        PenAllowMatch::SlugOnly
                            if active_slug_counts
                                .get(running.pen_slug.as_str())
                                .copied()
                                .unwrap_or(0)
                                > 1 =>
                        {
                            return Err(ApiDialError::conflict(format!(
                                "multiple active pens share slug '{}'; pin the 64-hex group_id in developer_api.json allowed_pens",
                                running.pen_slug
                            )));
                        }
                        PenAllowMatch::Explicit | PenAllowMatch::SlugOnly => {
                            (gid, Arc::clone(&running.api_dial_pool))
                        }
                    },
                    None => {
                        if !cfg.is_pen_allowed(&gid, "") {
                            return Err(ApiDialError::forbidden(
                                "pen is not permitted by developer_api.json allowed_pens",
                            ));
                        }
                        return Err(ApiDialError::not_found("pen is not active"));
                    }
                }
            } else {
                let matching: Vec<(GroupId, &RunningPen)> = pens
                    .iter()
                    .filter(|(_, r)| !r.cancel.is_cancelled() && r.pen_slug == raw_pen)
                    .map(|(g, r)| (*g, r))
                    .collect();

                if matching.len() > 1 {
                    let any_allowed = matching
                        .iter()
                        .any(|(g, r)| cfg.is_pen_allowed(g, &r.pen_slug));
                    if !any_allowed {
                        return Err(ApiDialError::forbidden(
                            "pen is not permitted by developer_api.json allowed_pens",
                        ));
                    }
                    return Err(ApiDialError::conflict(format!(
                        "multiple active pens share slug '{raw_pen}'; specify the 64-hex group_id"
                    )));
                }

                if let Some(&(gid, running)) = matching.first() {
                    if !cfg.is_pen_allowed(&gid, &running.pen_slug) {
                        return Err(ApiDialError::forbidden(
                            "pen is not permitted by developer_api.json allowed_pens",
                        ));
                    }
                    (gid, Arc::clone(&running.api_dial_pool))
                } else {
                    let dummy_gid = GroupId([0u8; 32]);
                    if !cfg.is_pen_allowed(&dummy_gid, raw_pen) {
                        return Err(ApiDialError::forbidden(
                            "pen is not permitted by developer_api.json allowed_pens",
                        ));
                    }
                    return Err(ApiDialError::not_found("pen is not active"));
                }
            }
        };

        let extra_direct_hints = self
            .direct_hints
            .read()
            .expect("direct_hints lock poisoned")
            .get(&gid)
            .and_then(|m| m.get(&peer_id))
            .cloned()
            .unwrap_or_default();

        Ok((pool, extra_direct_hints))
    }

    async fn build_current_admin_snapshot(&self) -> AdminDashboardSnapshot {
        let ports = self.active_ports_map().await;
        let _guard = self.store_lock.lock().await;
        let state_dir = self.config.state_dir.clone();
        let authority_cache = Arc::clone(&self.authority_cache);
        match tokio::task::spawn_blocking(move || match ClientStore::open(state_dir) {
            Ok(store) => {
                build_admin_dashboard_snapshot_with_cache(&store, &ports, &authority_cache)
            }
            Err(err) => {
                tracing::warn!(%err, "daemon failed opening client store for admin snapshot");
                AdminDashboardSnapshot {
                    warnings: vec![format!("failed opening local client state: {err}")],
                    ..AdminDashboardSnapshot::default()
                }
            }
        })
        .await
        {
            Ok(snap) => snap,
            Err(err) => {
                tracing::warn!(%err, "admin snapshot task panicked");
                AdminDashboardSnapshot {
                    warnings: vec![format!("failed building admin snapshot: {err}")],
                    ..AdminDashboardSnapshot::default()
                }
            }
        }
    }

    async fn build_current_native_snapshot(&self) -> NativeHostSnapshot {
        let ports = self.active_ports_map().await;
        let _guard = self.store_lock.lock().await;
        let state_dir = self.config.state_dir.clone();
        let authority_cache = Arc::clone(&self.authority_cache);
        tokio::task::spawn_blocking(move || match ClientStore::open(state_dir) {
            Ok(store) => {
                build_native_host_snapshot_with_cache(&store, &ports, Some(&authority_cache))
            }
            Err(err) => {
                tracing::warn!(%err, "daemon failed opening client store for native snapshot");
                NativeHostSnapshot::v2(Vec::new())
            }
        })
        .await
        .unwrap_or_else(|err| {
            tracing::warn!(%err, "native snapshot task panicked");
            NativeHostSnapshot::v2(Vec::new())
        })
    }

    pub(super) async fn publish_snapshots(&self) {
        let ports = self.active_ports_map().await;
        let native_snap = {
            let _guard = self.store_lock.lock().await;
            let state_dir = self.config.state_dir.clone();
            let authority_cache = Arc::clone(&self.authority_cache);
            tokio::task::spawn_blocking(move || match ClientStore::open(state_dir) {
                Ok(store) => Some(build_native_host_snapshot_with_cache(
                    &store,
                    &ports,
                    Some(&authority_cache),
                )),
                Err(err) => {
                    warn!(%err, "failed opening ClientStore while publishing daemon snapshots");
                    None
                }
            })
            .await
            .unwrap_or(None)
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
            let api_dial = self.api_dial_server.lock().await.take();
            if let Some(srv) = api_dial {
                srv.shutdown().await;
            }
            let api = self.api_server.lock().await.take();
            if let Some(srv) = api {
                srv.shutdown().await;
            }
            let ipc = self.ipc_server.lock().await.take();
            if let Some(srv) = ipc {
                srv.shutdown().await;
            }
        }

        // Stop outbound wake dispatcher strictly after api.sock and ipc.sock stop accepting
        // new post-upload wake notifications (bounded 2 s drain).
        self.wake_dispatcher.shutdown().await;

        // Fence against any in-flight reconcile or embedded-host startup BEFORE tearing down
        // endpoints and releasing `daemon.lock` (preserving acyclic lock order:
        // `reconcile_lock` -> `hosting_lock` -> `active_pens` / `endpoint_mgr`).
        let _reconcile_guard = self.reconcile_lock.lock().await;
        let _hosting_guard = self.hosting_lock.lock().await;

        let drained: Vec<RunningPen> = {
            let mut pens = self.active_pens.lock().await;
            pens.drain().map(|(_, p)| p).collect()
        };
        let mut endpoint_ports_to_remove = Vec::new();
        for mut running in drained {
            running.cancel.cancel();
            running.api_dial_pool.shutdown_all();
            running.dial_supervisor.shutdown(None).await;
            running.ephemeral_dials.clear();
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
            if let Some(sync_task) = running.sync_task.take() {
                sync_task.abort();
            }
            running.self_dial_slot.store(Arc::new(None));
            running.stream_registry.cancel_all();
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
            endpoint_ports_to_remove.extend(std::mem::take(&mut running.registered_endpoint_ports));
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

#[cfg(unix)]
#[derive(Debug)]
struct DaemonSendAuthorityChecker {
    state_dir: std::path::PathBuf,
    authority_cache: Arc<ValidatedAuthorityCache>,
}

#[cfg(unix)]
impl SendAuthorityChecker for DaemonSendAuthorityChecker {
    fn verify_sender_authorized(
        &self,
        group_id: &GroupId,
        sender_peer_id: &Ed25519PublicKey,
    ) -> Option<AuthorizedSendPeerMeta> {
        let store = ClientStore::open_readonly(self.state_dir.clone()).ok()?;
        let rec = store.get_pen(group_id)?;
        if !matches!(rec.status, PenLifecycleStatus::Active) {
            return None;
        }
        let state = self
            .authority_cache
            .get_or_load_readonly(&store, rec)
            .ok()??;
        if !is_send_peer_authorized_in_state(&state, &rec.device_pubkey, sender_peer_id) {
            return None;
        }
        let (sender_handle, sender_device_name) = rec
            .directory
            .as_ref()
            .and_then(|d| d.members.get(sender_peer_id))
            .map(|p| (Some(p.handle.clone()), Some(p.device_name.clone())))
            .unwrap_or((None, None));
        Some(AuthorizedSendPeerMeta {
            pen_slug: rec.pen_slug.clone(),
            owner_epoch: state.owner_epoch(),
            sender_handle,
            sender_device_name,
        })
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

    #[tokio::test]
    async fn daemon_runtime_drop_cancels_background_tasks_and_releases_daemon_lock() {
        use std::sync::Arc;
        use std::time::Duration;

        #[cfg(unix)]
        use super::super::default_ipc_socket_path;
        use super::super::{DaemonConfig, DaemonRuntime, is_daemon_lock_held};

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random bytes");
        let root = std::env::temp_dir().join(format!("hm-rt-drop-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&root).expect("create temp state dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }

        let mut cfg = DaemonConfig::new(root.clone());
        cfg.sync_interval = Duration::from_millis(50);
        cfg.shares_watch_interval = Duration::from_millis(50);
        #[cfg(unix)]
        {
            cfg.socket_path = Some(root.join("daemon.sock"));
            cfg.ipc_socket_path = Some(default_ipc_socket_path(&root));
        }

        let daemon = DaemonRuntime::start(cfg).await.expect("start daemon");
        assert!(
            is_daemon_lock_held(&root),
            "daemon.lock must be held while running"
        );
        let weak_inner = Arc::downgrade(&daemon.inner);
        let cancel = daemon.inner.cancel.clone();

        // Drop DaemonRuntime WITHOUT calling `.shutdown().await`.
        drop(daemon);

        assert!(
            cancel.is_cancelled(),
            "DaemonRuntime::drop must immediately cancel background watcher/sync tasks"
        );

        // Background tasks hold only Weak<DaemonInner>, so once they observe cancellation
        // there must be zero Arc cycles keeping DaemonInner or daemon.lock alive.
        let mut released = false;
        for _ in 0..40 {
            if weak_inner.upgrade().is_none() && !is_daemon_lock_held(&root) {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            released,
            "DaemonInner and daemon.lock must be released cleanly after DaemonRuntime drops (no Arc cycle)"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
