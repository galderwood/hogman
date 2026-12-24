//! Live desktop client daemon runtime (`DaemonRuntime`), state container (`DaemonInner`),
//! snapshot publication, and graceful shutdown orchestration.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::{CheckpointBlob, Ed25519PublicKey, GroupId, SignedLogEntry};
use hogman_net::endpoint::PenEndpointManager;

use crate::blind_proxy::BlindConnectProxy;
use crate::native_host::NativeHostSnapshot;
#[cfg(unix)]
use crate::native_host::UnixDaemonSnapshotServer;
use crate::ops::{self, SyncPenOutcome};
use crate::state::{ClientStore, LocalFileKeychain, PenLifecycleStatus};

use super::DaemonConfig;
use super::reconcile::LockFreeSyncOutcome;
use super::resolver::LivePenRouteTable;
use super::revocation::evaluate_local_state_transition;
use super::snapshots::{
    AdminDashboardSnapshot, build_admin_dashboard_snapshot, build_native_host_snapshot,
};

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
    /// Monotonic per-pen teardown generation fence serializing `start_pen_runtime` against
    /// concurrent `teardown_pen` / Layer-0 revocation / local removal without blocking the
    /// endpoint revocation monitor on `reconcile_lock`.
    ///
    /// Acyclic lock order (strictly deadlock-free, including inside `revocation.rs`):
    ///   - `reconcile_lock` -> `store_lock`
    ///   - `reconcile_lock` -> `active_pens` -> `pen_teardown_gen` (sync leaf, never held across `.await`)
    ///   - `reconcile_lock` -> `endpoint_mgr` per-pen lock
    ///   - `teardown_pen` NEVER acquires `reconcile_lock` or `store_lock`, and only calls
    ///     `endpoint_mgr.deactivate_pen` AFTER releasing `active_pens` + `pen_teardown_gen`.
    pub(super) pen_teardown_gen: std::sync::Mutex<HashMap<GroupId, u64>>,
    pub(super) pending_join_tasks: std::sync::Mutex<HashMap<GroupId, JoinHandle<()>>>,
    pub(super) store_watcher_task: Mutex<Option<JoinHandle<()>>>,
    pub(super) direct_hints: RwLock<HashMap<GroupId, HashMap<Ed25519PublicKey, Vec<SocketAddr>>>>,
    #[cfg(unix)]
    snapshot_server: Mutex<Option<UnixDaemonSnapshotServer>>,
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
    /// Starts the daemon runtime from `config`, performing best-effort initial sync
    /// per pen (falling back cleanly to offline persisted state if the registry is
    /// unreachable) and launching per-pen `ManagedPenEndpoint` + `BlindConnectProxy`.
    pub async fn start(config: DaemonConfig) -> anyhow::Result<Self> {
        hogman_net::ensure_crypto_provider();
        cleanup_retired_admin_files(&config.state_dir);
        super::sync_loop::sweep_expired_door_keys_on_startup(
            &config.state_dir,
            ops::unix_now_secs(),
        );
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
            pen_teardown_gen: std::sync::Mutex::new(HashMap::new()),
            pending_join_tasks: std::sync::Mutex::new(HashMap::new()),
            store_watcher_task: Mutex::new(None),
            direct_hints: RwLock::new(direct_hints),
            #[cfg(unix)]
            snapshot_server: Mutex::new(snapshot_server),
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
                    let (out, _, _, _, _) = *res;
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
        let outcome = {
            let _guard = self.inner.store_lock.lock().await;
            let mut store = ClientStore::open(self.inner.config.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(self.inner.config.state_dir.join("keys"))?;
            let rec = store
                .get_pen(group_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("pen {} not found", group_id.to_hex()))?;
            // `verify_and_sync_entries` atomically persists `logs/<group_id>.json` before
            // advancing `client_state.json` pins.
            let state = store.verify_and_sync_entries(group_id, entries)?;
            evaluate_local_state_transition(
                &mut store,
                &keychain,
                &rec,
                &state,
                self.inner.config.allow_insecure_http,
            )?
        };

        if (outcome.revoked || outcome.frozen || outcome.pending_delete)
            && outcome.layer0_revocation_confirmed
        {
            self.inner.teardown_pen(group_id, true, false).await;
            self.inner.publish_snapshots().await;
        } else {
            self.inner.refresh_from_store().await?;
        }
        Ok(outcome)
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

        #[cfg(unix)]
        {
            let ipc = self.snapshot_server.lock().await.take();
            if let Some(srv) = ipc {
                srv.shutdown().await;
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
