use std::fmt;
use std::sync::Arc;

use dashmap::DashMap;
use tokio::sync::Mutex;
use url::Url;

use super::managed::{ManagedPenEndpoint, PenEndpointConfig};
use crate::transport::PenId;
use crate::{NetError, Result};

/// Lazy per-active-pen `iroh::Endpoint` manager.
///
/// Only active pens allocate sockets and memory; inactive pens hold zero runtime state.
#[derive(Default)]
pub struct PenEndpointManager {
    active: Arc<DashMap<PenId, Arc<ManagedPenEndpoint>>>,
    init_locks: DashMap<PenId, Arc<Mutex<()>>>,
}

impl fmt::Debug for PenEndpointManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenEndpointManager")
            .field("active_count", &self.active.len())
            .finish()
    }
}

impl PenEndpointManager {
    /// Creates an empty lazy endpoint manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns an already-active pen endpoint or lazily binds a new one.
    ///
    /// Concurrent activation calls for the same `pen_id` are serialized so only a single
    /// `iroh::Endpoint` is ever created per pen.
    pub async fn activate_pen(&self, config: PenEndpointConfig) -> Result<Arc<ManagedPenEndpoint>> {
        let pen_id = config.pen_id;
        if let Some(existing) = self.active.get(&pen_id)
            && !existing.endpoint().is_closed()
        {
            return Ok(existing.clone());
        }

        let lock = self
            .init_locks
            .entry(pen_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;

        if let Some(existing) = self.active.get(&pen_id)
            && !existing.endpoint().is_closed()
        {
            return Ok(existing.clone());
        }

        let active_ref = self.active.clone();
        let on_revoked: Arc<dyn Fn(PenId) + Send + Sync> = Arc::new(move |id| {
            active_ref.remove(&id);
        });

        let managed = ManagedPenEndpoint::bind_internal(config, Some(on_revoked)).await?;
        self.active.insert(pen_id, managed.clone());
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

    /// Deactivates and closes a single pen endpoint, releasing its sockets and memory.
    pub async fn deactivate_pen(&self, pen_id: &PenId) -> bool {
        let removed = self.active.remove(pen_id).map(|(_, ep)| ep);
        self.init_locks.remove(pen_id);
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

    /// Gracefully closes all active pen endpoints.
    pub async fn shutdown_all(&self) {
        let ids = self.active_pen_ids();
        for id in ids {
            let _ = self.deactivate_pen(&id).await;
        }
    }
}
