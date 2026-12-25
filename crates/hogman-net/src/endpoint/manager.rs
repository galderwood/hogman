use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use dashmap::DashMap;
use tokio::sync::{Mutex, OwnedMutexGuard};
use url::Url;

use super::managed::{ManagedPenEndpoint, PenEndpointConfig};
use crate::transport::PenId;
use crate::{NetError, Result};

/// Lazy per-active-pen `iroh::Endpoint` manager.
///
/// Only active pens allocate sockets and memory; inactive pens hold zero runtime state.
/// Per-`pen_id` activation and deactivation are strictly serialized via `pen_locks` so a
/// concurrent `deactivate_pen` cannot race `activate_pen` and leak an endpoint or allow
/// duplicate same-`EndpointId` endpoints to displace one another without shutdown.
#[derive(Default)]
pub struct PenEndpointManager {
    active: Arc<DashMap<PenId, Arc<ManagedPenEndpoint>>>,
    /// Per-pen async serialization locks, pruned on guard drop strictly when no other
    /// caller holds or awaits the lock (`Arc::strong_count == 3` under `pen_locks`).
    pen_locks: StdMutex<HashMap<PenId, Arc<Mutex<()>>>>,
    /// Monotonic shutdown fence set by [`Self::shutdown_all`] so no new pen endpoint can
    /// ever bind after manager shutdown begins.
    closed: AtomicBool,
}

struct PenLockGuard<'a> {
    mgr: &'a PenEndpointManager,
    pen_id: PenId,
    lock: Arc<Mutex<()>>,
    guard: Option<OwnedMutexGuard<()>>,
}

impl Drop for PenLockGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.mgr.pen_locks.lock().expect("pen_locks mutex poisoned");
        // Strong refs while guarded: (1) map entry, (2) self.lock, (3) self.guard.
        // Only remove from `map` when no other caller holds or awaits this lock.
        let can_prune = map
            .get(&self.pen_id)
            .is_some_and(|entry| Arc::ptr_eq(entry, &self.lock) && Arc::strong_count(entry) == 3);
        if can_prune {
            map.remove(&self.pen_id);
            // Release the async mutex while still holding `map` so any subsequent caller
            // inserting a fresh lock strictly observes this critical section as complete.
            self.guard.take();
            drop(map);
        } else {
            drop(map);
            self.guard.take();
        }
    }
}

impl fmt::Debug for PenEndpointManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenEndpointManager")
            .field("active_count", &self.active.len())
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish()
    }
}

impl PenEndpointManager {
    /// Creates an empty lazy endpoint manager.
    pub fn new() -> Self {
        Self::default()
    }

    async fn acquire_pen_lock(&self, pen_id: PenId) -> PenLockGuard<'_> {
        let lock = {
            let mut map = self.pen_locks.lock().expect("pen_locks mutex poisoned");
            Arc::clone(
                map.entry(pen_id)
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let guard = Arc::clone(&lock).lock_owned().await;
        PenLockGuard {
            mgr: self,
            pen_id,
            lock,
            guard: Some(guard),
        }
    }

    /// Returns an already-active pen endpoint or lazily binds a new one.
    ///
    /// Concurrent activation and deactivation calls for the same `pen_id` are strictly
    /// serialized so at most one live `iroh::Endpoint` ever exists per pen and any
    /// displaced stale endpoint is always shut down cleanly.
    pub async fn activate_pen(&self, config: PenEndpointConfig) -> Result<Arc<ManagedPenEndpoint>> {
        self.activate_pen_with_pause(
            config,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn activate_pen_paused(
        &self,
        config: PenEndpointConfig,
        entered: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<Arc<ManagedPenEndpoint>> {
        self.activate_pen_with_pause(config, Some((entered, release)))
            .await
    }

    async fn activate_pen_with_pause(
        &self,
        config: PenEndpointConfig,
        #[cfg(test)] pause_before_bind: Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    ) -> Result<Arc<ManagedPenEndpoint>> {
        let pen_id = config.pen_id;
        let _pen_guard = self.acquire_pen_lock(pen_id).await;

        if self.closed.load(Ordering::SeqCst) {
            return Err(NetError::Closed);
        }

        if let Some(existing) = self.active.get(&pen_id)
            && !existing.endpoint().is_closed()
        {
            return Ok(existing.clone());
        }

        #[cfg(test)]
        if let Some((entered, release)) = pause_before_bind {
            let _ = entered.send(());
            let _ = release.await;
        }

        if self.closed.load(Ordering::SeqCst) {
            return Err(NetError::Closed);
        }

        let active_ref = self.active.clone();
        let on_revoked: Arc<dyn Fn(PenId) + Send + Sync> = Arc::new(move |id| {
            // Only remove the revoked/closed instance so a stale monitor can never evict a
            // newly activated replacement endpoint.
            active_ref.remove_if(&id, |_, ep| ep.is_revoked() || ep.endpoint().is_closed());
        });

        let managed = ManagedPenEndpoint::bind_internal(config, Some(on_revoked)).await?;
        if let Some(displaced) = self.active.insert(pen_id, managed.clone()) {
            displaced.shutdown().await;
        }
        Ok(managed)
    }

    /// Looks up a currently active pen endpoint without starting one.
    pub fn get_active(&self, pen_id: &PenId) -> Option<Arc<ManagedPenEndpoint>> {
        self.active.get(pen_id).map(|e| e.clone())
    }

    /// Returns all currently active pen IDs.
    pub fn active_pen_ids(&self) -> Vec<PenId> {
        self.active.iter().map(|e| *e.key()).collect()
    }

    /// Reconciles the allowed relay URLs on an active pen endpoint.
    pub async fn sync_pen_relays(&self, pen_id: &PenId, allowed_urls: Vec<Url>) -> Result<()> {
        let Some(ep) = self.get_active(pen_id) else {
            return Err(NetError::Closed);
        };
        ep.sync_allowed_relays(allowed_urls).await
    }

    /// Hot-swaps the accepted ALPN protocols on an active pen endpoint without rebinding.
    pub fn set_pen_alpns(&self, pen_id: &PenId, alpns: Vec<Vec<u8>>) -> Result<()> {
        let Some(ep) = self.get_active(pen_id) else {
            return Err(NetError::Closed);
        };
        ep.set_alpns(alpns)
    }

    /// Deactivates and closes a single pen endpoint, releasing its sockets and memory.
    ///
    /// Serializes with any in-flight `activate_pen` for `pen_id` so a concurrent activation
    /// cannot outlive teardown and leave a leaked endpoint behind.
    pub async fn deactivate_pen(&self, pen_id: &PenId) -> bool {
        let _pen_guard = self.acquire_pen_lock(*pen_id).await;
        let removed = self.active.remove(pen_id).map(|(_, ep)| ep);
        if let Some(ep) = removed {
            ep.shutdown().await;
            true
        } else {
            false
        }
    }

    /// Notifies every active pen endpoint of a network interface transition.
    pub async fn notify_network_change_all(&self) {
        let endpoints: Vec<Arc<ManagedPenEndpoint>> =
            self.active.iter().map(|e| e.value().clone()).collect();
        for ep in endpoints {
            ep.endpoint().network_change().await;
        }
    }

    /// Gracefully closes all active and in-flight pen endpoints and fences off future activations.
    pub async fn shutdown_all(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let mut ids: BTreeSet<PenId> = self.active.iter().map(|e| *e.key()).collect();
        {
            let map = self.pen_locks.lock().expect("pen_locks mutex poisoned");
            ids.extend(map.keys().copied());
        }
        for id in ids {
            let _ = self.deactivate_pen(&id).await;
        }
    }

    #[cfg(test)]
    pub(super) fn pen_lock_count(&self) -> usize {
        self.pen_locks
            .lock()
            .expect("pen_locks mutex poisoned")
            .len()
    }
}
