//! Live desktop client daemon runtime (`DaemonRuntime`), state container (`DaemonInner`),
//! snapshot publication, and graceful shutdown orchestration.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::{CheckpointBlob, Ed25519PublicKey, GroupId, SignedLogEntry};
use hogman_net::endpoint::PenEndpointManager;

use crate::admin_ui::{AdminDashboardSnapshot, AdminUiServer};
use crate::blind_proxy::BlindConnectProxy;
use crate::native_host::NativeHostSnapshot;
#[cfg(unix)]
use crate::native_host::UnixDaemonSnapshotServer;
use crate::ops::{self, SyncPenOutcome};
use crate::state::{ClientStore, LocalFileKeychain, PenLifecycleStatus};

use super::DaemonConfig;
use super::resolver::LivePenRouteTable;
use super::revocation::evaluate_local_state_transition;
use super::snapshots::{build_admin_dashboard_snapshot, build_native_host_snapshot};

pub(super) struct RunningPen {
    pub(super) pen_slug: String,
    pub(super) pen_apex: String,
    pub(super) proxy: BlindConnectProxy,
    pub(super) routes: Arc<RwLock<LivePenRouteTable>>,
    pub(super) head_seq: Arc<AtomicU64>,
    pub(super) allowed_relays: Vec<Url>,
    pub(super) cancel: CancellationToken,
    pub(super) sse_task: Option<JoinHandle<()>>,
    pub(super) sync_task: JoinHandle<()>,
}

pub(crate) struct DaemonInner {
    pub(crate) config: DaemonConfig,
    pub(crate) store_lock: Arc<Mutex<()>>,
    pub(super) reconcile_lock: Mutex<()>,
    pub(super) endpoint_mgr: Arc<PenEndpointManager>,
    pub(super) active_pens: Mutex<HashMap<GroupId, RunningPen>>,
    pub(super) pending_join_tasks: std::sync::Mutex<HashMap<GroupId, JoinHandle<()>>>,
    pub(super) store_watcher_task: Mutex<Option<JoinHandle<()>>>,
    pub(super) direct_hints: RwLock<HashMap<GroupId, HashMap<Ed25519PublicKey, Vec<SocketAddr>>>>,
    #[cfg(unix)]
    snapshot_server: Mutex<Option<UnixDaemonSnapshotServer>>,
    admin_ui: RwLock<Option<Arc<AdminUiServer>>>,
    pub(super) cancel: CancellationToken,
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
/// blind `CONNECT` proxies, signed registry SSE watch + periodic sync, `0600` Unix
/// snapshot IPC, and live Local Admin UI snapshots.
#[derive(Debug)]
pub struct DaemonRuntime {
    pub(crate) inner: Arc<DaemonInner>,
}

impl DaemonRuntime {
    /// Starts the daemon runtime from `config`, performing best-effort initial sync
    /// per pen (falling back cleanly to offline persisted state if the registry is
    /// unreachable) and launching per-pen `ManagedPenEndpoint` + `BlindConnectProxy`.
    pub async fn start(config: DaemonConfig) -> anyhow::Result<Self> {
        hogman_net::ensure_crypto_provider();
        let initial_snap = {
            let store = ClientStore::open(config.state_dir.clone())?;
            build_native_host_snapshot(&store, &HashMap::new())
        };

        #[cfg(unix)]
        let snapshot_server = match &config.socket_path {
            Some(path) => Some(UnixDaemonSnapshotServer::bind(path.clone(), initial_snap)?),
            None => None,
        };
        #[cfg(not(unix))]
        let _ = &initial_snap;

        let direct_hints = config.direct_addrs.clone();
        let inner = Arc::new(DaemonInner {
            config,
            store_lock: Arc::new(Mutex::new(())),
            reconcile_lock: Mutex::new(()),
            endpoint_mgr: Arc::new(PenEndpointManager::new()),
            active_pens: Mutex::new(HashMap::new()),
            pending_join_tasks: std::sync::Mutex::new(HashMap::new()),
            store_watcher_task: Mutex::new(None),
            direct_hints: RwLock::new(direct_hints),
            #[cfg(unix)]
            snapshot_server: Mutex::new(snapshot_server),
            admin_ui: RwLock::new(None),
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
                Ok((out, _, _, _, _)) => {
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
        let watcher = runtime.inner.spawn_store_watcher();
        *runtime.inner.store_watcher_task.lock().await = Some(watcher);
        Ok(runtime)
    }

    /// Attaches an [`AdminUiServer`] so every pen start, stop, sync, or Admin UI
    /// mutation pushes live [`AdminDashboardSnapshot`] updates over WebSocket.
    pub async fn attach_admin_ui(&self, server: Arc<AdminUiServer>) {
        *self.inner.admin_ui.write().expect("admin_ui lock poisoned") = Some(server);
        self.inner.publish_snapshots().await;
    }

    /// Returns the shared disk-store lock used by [`crate::daemon::LiveAdminActionExecutor`].
    pub(crate) fn store_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.inner.store_lock)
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
        if !outcome.revoked && !outcome.frozen {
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
        let outcome = {
            let _guard = self.inner.store_lock.lock().await;
            let mut store = ClientStore::open(self.inner.config.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(self.inner.config.state_dir.join("keys"))?;
            let rec = store
                .get_pen(group_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("pen {} not found", group_id.to_hex()))?;
            let state = store.verify_and_sync_entries(group_id, entries)?;
            store.save_pen_authority_log(&state)?;
            evaluate_local_state_transition(
                &mut store,
                &keychain,
                &rec,
                &state,
                self.inner.config.allow_insecure_http,
            )?
        };

        if (outcome.revoked || outcome.frozen) && outcome.layer0_revocation_confirmed {
            self.inner.teardown_pen(group_id, true, false).await;
            self.inner.publish_snapshots().await;
        } else {
            self.inner.refresh_from_store().await?;
        }
        Ok(outcome)
    }

    /// Gracefully shuts down all sync/SSE loops, proxies, `PenEndpointManager`, attached
    /// Admin UI, and Unix snapshot server when held via `Arc<DaemonRuntime>`.
    pub async fn shutdown_shared(&self) {
        self.inner.shutdown_all().await;
    }

    /// Gracefully shuts down the daemon runtime and all managed resources.
    pub async fn shutdown(self) {
        self.inner.shutdown_all().await;
    }
}

impl DaemonInner {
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
            Err(_) => AdminDashboardSnapshot::default(),
        }
    }

    async fn build_current_native_snapshot(&self) -> NativeHostSnapshot {
        let ports = self.active_ports_map().await;
        let _guard = self.store_lock.lock().await;
        match ClientStore::open(self.config.state_dir.clone()) {
            Ok(store) => build_native_host_snapshot(&store, &ports),
            Err(_) => NativeHostSnapshot::v2(Vec::new()),
        }
    }

    pub(super) async fn publish_snapshots(&self) {
        let ports = self.active_ports_map().await;
        let (native_snap, admin_snap) = {
            let _guard = self.store_lock.lock().await;
            match ClientStore::open(self.config.state_dir.clone()) {
                Ok(mut store) => {
                    let native = build_native_host_snapshot(&store, &ports);
                    let admin = build_admin_dashboard_snapshot(&mut store, &ports);
                    (Some(native), Some(admin))
                }
                Err(err) => {
                    warn!(%err, "failed opening ClientStore while publishing daemon snapshots");
                    (None, None)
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

        if let Some(admin) = admin_snap {
            let srv_opt = self
                .admin_ui
                .read()
                .expect("admin_ui lock poisoned")
                .clone();
            if let Some(srv) = srv_opt {
                srv.update_snapshot(admin).await;
            }
        }
    }

    async fn shutdown_all(&self) {
        self.cancel.cancel();

        if let Some(watcher) = self.store_watcher_task.lock().await.take() {
            watcher.abort();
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

        let drained: Vec<RunningPen> = {
            let mut pens = self.active_pens.lock().await;
            pens.drain().map(|(_, p)| p).collect()
        };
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
            running.proxy.shutdown().await;
        }

        self.endpoint_mgr.shutdown_all().await;

        let admin_opt = self
            .admin_ui
            .write()
            .expect("admin_ui lock poisoned")
            .take();
        if let Some(admin) = admin_opt {
            admin.shutdown_ref().await;
        }

        #[cfg(unix)]
        {
            let ipc = self.snapshot_server.lock().await.take();
            if let Some(srv) = ipc {
                srv.shutdown().await;
            }
        }
    }
}
