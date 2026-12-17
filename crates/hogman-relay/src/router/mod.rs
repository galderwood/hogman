//! Zero-fork per-`GroupID` `RelayedStream<S>` router, strict V3 WebSocket upgrade
//! handler, `WsBytesFramed` pong-flood workaround, rate limiters, and outer `hyper`
//! HTTP(S) server with per-IP connection caps.

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use dashmap::DashMap;
use iroh_relay::KeyCache;
use iroh_relay::protos::relay::{Datagrams, RelayToClientMsg};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::acl::{AclStore, AclTable};
use crate::metrics::RelayMetrics;
use crate::{GroupId, PeerId, PlanTier};

mod framing;
mod http_server;
mod quota;
mod session;

#[cfg(test)]
mod tests;

pub use framing::{HogmanWsStream, RelayIo};
pub use http_server::{
    AdminHttpServer, MAX_ADMIN_CONCURRENT_CONNECTIONS, RelayHttpConfig, RelayHttpServer,
    build_admin_tls_config,
};
pub use quota::{MIN_PAID_RESERVE_PERCENT, RouterConfig, TierRateLimits};

use quota::{AdmissionState, RollingByteWindow};

/// Number of striped per-`PeerId` locks serializing admission, registration, eviction, and kicks.
const PEER_LOCK_STRIPES: usize = 256;

#[derive(Debug, Clone)]
struct ForwardedPacket {
    src: PeerId,
    datagrams: Datagrams,
}

#[derive(Debug, Clone)]
struct PeerHandle {
    conn_id: u64,
    tier: PlanTier,
    packet_tx: mpsc::Sender<ForwardedPacket>,
    control_tx: mpsc::Sender<RelayToClientMsg>,
    cancel: CancellationToken,
    abort_handle: AbortHandle,
    slot_released: Arc<AtomicBool>,
}

impl PeerHandle {
    fn force_disconnect(&self) {
        self.cancel.cancel();
        self.abort_handle.abort();
    }
}

/// Core per-`GroupID` routing engine directly over `iroh_relay::server::streams::RelayedStream`.
pub struct RelayRouter {
    config: RouterConfig,
    acl_store: Arc<AclStore>,
    metrics: Arc<RelayMetrics>,
    key_cache: KeyCache,
    next_conn_id: AtomicU64,
    /// Striped per-`PeerId` locks serializing admission, registration, eviction, kicks, and exit.
    /// Strict lock hierarchy: `AclStore::apply_lock` -> `peer_locks[stripe]` -> `admission_lock` -> `DashMap`.
    peer_locks: Box<[Mutex<()>; PEER_LOCK_STRIPES]>,
    /// Strict per-GroupID routing isolation: `GroupId -> (PeerId -> active PeerHandle)`.
    groups: DashMap<GroupId, DashMap<PeerId, PeerHandle>>,
    /// O(1) reverse lookup `PeerId -> (GroupId, conn_id)` for instant ACL kicks & eviction.
    peer_index: DashMap<PeerId, (GroupId, u64)>,
    /// Per-GroupID reverse delivery tracking so `EndpointGone` never crosses GroupID boundaries.
    sent_to: DashMap<(GroupId, PeerId), HashSet<PeerId>>,
    /// Per-GroupID rolling byte windows.
    pen_windows: DashMap<GroupId, Arc<RollingByteWindow>>,
    /// Serializes connection-admission counter checks and in-flight tracking so Free/Paid caps cannot race.
    admission_lock: Mutex<AdmissionState>,
}

impl fmt::Debug for RelayRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRouter")
            .field("active_groups", &self.groups.len())
            .field("active_peers", &self.peer_index.len())
            .field("max_total_connections", &self.config.max_total_connections)
            .field("max_free_connections", &self.config.max_free_connections())
            .finish()
    }
}

impl RelayRouter {
    /// Creates a new [`RelayRouter`] and wires its instant-disconnect revocation and
    /// full-snapshot reconciliation hooks into `acl_store`.
    pub fn new(
        config: RouterConfig,
        acl_store: Arc<AclStore>,
        metrics: Arc<RelayMetrics>,
    ) -> Arc<Self> {
        let key_cache = KeyCache::new(config.key_cache_capacity);
        let peer_locks: Box<[Mutex<()>; PEER_LOCK_STRIPES]> =
            Box::new(std::array::from_fn(|_| Mutex::new(())));
        let router = Arc::new(Self {
            config,
            acl_store: acl_store.clone(),
            metrics,
            key_cache,
            next_conn_id: AtomicU64::new(1),
            peer_locks,
            groups: DashMap::new(),
            peer_index: DashMap::new(),
            sent_to: DashMap::new(),
            pen_windows: DashMap::new(),
            admission_lock: Mutex::new(AdmissionState::default()),
        });

        let weak = Arc::downgrade(&router);
        acl_store.register_revocation_hook(Arc::new(move |revoked| {
            if let Some(r) = weak.upgrade() {
                r.kick_peers(revoked);
            }
        }));

        let weak_reconcile = Arc::downgrade(&router);
        acl_store.register_reconcile_hook(Arc::new(move |table| {
            if let Some(r) = weak_reconcile.upgrade() {
                r.reconcile_connected_peers(table);
            }
        }));

        router
    }

    #[inline]
    fn lock_peer(&self, peer_id: &PeerId) -> MutexGuard<'_, ()> {
        self.peer_locks[usize::from(peer_id[0])]
            .lock()
            .expect("peer lock poisoned")
    }

    /// Returns the number of active non-empty `GroupId` buckets (for assertions/metrics).
    pub fn active_group_count(&self) -> usize {
        self.groups.len()
    }

    /// Returns the total number of active peer connections.
    pub fn active_peer_count(&self) -> usize {
        self.peer_index.len()
    }

    /// Returns the number of reverse `sent_to` tracking entries (for leak assertions).
    pub fn sent_to_entry_count(&self) -> usize {
        self.sent_to.len()
    }

    /// Returns `true` when global concurrent relay capacity is currently exhausted.
    /// Used by `handle_ws_upgrade` to return HTTP `503 Service Unavailable` with
    /// `Retry-After` BEFORE running the V3 relay auth handshake (`#4322 #2`).
    pub fn is_total_capacity_full(&self) -> bool {
        let total = self
            .metrics
            .connections_active
            .load(Ordering::Relaxed)
            .max(0) as usize;
        total >= self.config.max_total_connections
    }

    /// Returns the currently accumulated rolling-window byte count for `group_id`
    /// (persists across empty-group reaps until the rolling window naturally expires).
    pub fn pen_window_bytes(&self, group_id: &GroupId) -> u64 {
        self.pen_windows
            .get(group_id)
            .map_or(0, |w| w.current_total(Instant::now()))
    }

    /// Returns the number of retained per-pen rolling byte windows.
    pub fn pen_window_count(&self) -> usize {
        self.pen_windows.len()
    }

    /// Lazily prunes expired rolling byte windows for inactive groups so memory remains
    /// bounded while active/non-expired byte caps persist across empty-group reaps.
    pub fn prune_expired_pen_windows(&self) {
        let now = Instant::now();
        self.pen_windows.retain(|group_id, window| {
            self.groups.contains_key(group_id) || !window.is_expired(now)
        });
    }

    /// Reconciles ALL currently connected peers in `peer_index` against `table`,
    /// immediately kicking any peer that is no longer active, changed `GroupId`,
    /// or was downgraded from `Paid` to `Free`.
    pub fn reconcile_connected_peers(&self, table: &AclTable) {
        let connected: Vec<PeerId> = self.peer_index.iter().map(|e| *e.key()).collect();
        for peer_id in connected {
            let _peer_guard = self.lock_peer(&peer_id);
            let Some(idx) = self.peer_index.get(&peer_id) else {
                continue;
            };
            let (group_id, conn_id) = *idx.value();
            drop(idx);

            let connected_tier = self.groups.get(&group_id).and_then(|map| {
                map.get(&peer_id)
                    .filter(|h| h.conn_id == conn_id)
                    .map(|h| h.tier)
            });
            let Some(tier) = connected_tier else {
                continue;
            };

            let still_valid = match table.get_active(&peer_id) {
                Some(new_acl) => {
                    new_acl.group_id == group_id
                        && !(tier == PlanTier::Paid && new_acl.tier == PlanTier::Free)
                }
                None => false,
            };
            if !still_valid {
                self.kick_peer_locked(peer_id, true);
            }
        }
    }

    /// Immediately disconnects and drops any active WebSockets for `peers` (ACL revocation delta).
    pub fn kick_peers(&self, peers: &[PeerId]) {
        for &peer_id in peers {
            let _peer_guard = self.lock_peer(&peer_id);
            self.kick_peer_locked(peer_id, true);
        }
    }

    fn kick_peer_locked(&self, peer_id: PeerId, count_revocation: bool) {
        let Some((_, (group_id, conn_id))) = self.peer_index.remove(&peer_id) else {
            return;
        };
        let mut removed_handle: Option<PeerHandle> = None;
        let group_reaped = self
            .groups
            .remove_if_mut(&group_id, |_, map| {
                if let Some((_, h)) = map.remove_if(&peer_id, |_, h| h.conn_id == conn_id) {
                    removed_handle = Some(h);
                }
                map.is_empty()
            })
            .is_some();

        if group_reaped {
            // Keep `pen_windows[group_id]` intact across empty-group reaps so disconnect +
            // reconnect cannot reset the per-pen rolling byte cap (`#4322` Low).
            self.sent_to.retain(|(g, _), _| *g != group_id);
            self.metrics.groups_active.fetch_sub(1, Ordering::Relaxed);
        }

        if let Some(handle) = removed_handle {
            self.release_or_transfer_slot_locked(
                peer_id,
                handle.conn_id,
                handle.tier,
                &handle.slot_released,
            );
            handle.force_disconnect();
            if count_revocation {
                self.notify_peer_gone_in_group(group_id, peer_id);
                self.metrics
                    .revocation_kicks_total
                    .fetch_add(1, Ordering::Relaxed);
                debug!(peer = %hex::encode(&peer_id[..4]), "kicked revoked peer immediately");
            } else {
                self.sent_to.remove(&(group_id, peer_id));
            }
        }
    }

    /// Gracefully closes all active peer connections.
    pub fn shutdown_all(&self) {
        let all_peers: Vec<PeerId> = self.peer_index.iter().map(|e| *e.key()).collect();
        for peer_id in all_peers {
            let _peer_guard = self.lock_peer(&peer_id);
            self.kick_peer_locked(peer_id, false);
        }
        self.sent_to.clear();
    }

    fn notify_peer_gone_in_group(&self, group_id: GroupId, gone_peer: PeerId) {
        let Some((_, recipients)) = self.sent_to.remove(&(group_id, gone_peer)) else {
            return;
        };
        let Ok(gone_endpoint_id) = self.key_cache.key_from_slice(&gone_peer) else {
            return;
        };
        let Some(group_map) = self.groups.get(&group_id) else {
            return;
        };
        for dst in recipients {
            if let Some(peer) = group_map.get(&dst) {
                let _ = peer
                    .control_tx
                    .try_send(RelayToClientMsg::EndpointGone(gone_endpoint_id));
            }
        }
    }

    fn forward_within_group(
        &self,
        group_id: GroupId,
        src: PeerId,
        dst: PeerId,
        datagrams: Datagrams,
    ) {
        let Some(group_map) = self.groups.get(&group_id) else {
            self.metrics
                .packets_dropped_cross_group_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(dst_peer) = group_map.get(&dst) else {
            // Destination is offline or belongs to a DIFFERENT GroupID -> drop silently (zero leak).
            self.metrics
                .packets_dropped_cross_group_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let bytes_len = datagrams.contents.len() as u64;
        match dst_peer
            .packet_tx
            .try_send(ForwardedPacket { src, datagrams })
        {
            Ok(()) => {
                self.sent_to
                    .entry((group_id, src))
                    .or_default()
                    .insert(dst);
                self.metrics
                    .packets_forwarded_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bytes_forwarded_total
                    .fetch_add(bytes_len, Ordering::Relaxed);
            }
            Err(_) => {
                self.metrics
                    .packets_dropped_queue_full_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
