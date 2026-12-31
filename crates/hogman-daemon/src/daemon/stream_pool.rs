//! Unified per-pen collision-free `ALPN_STREAM` connection pool (`PenStreamPool`),
//! sleep/wake invalidation hook ([`SleepWakeDetector`]), and narrow in-memory `dial.sock`
//! adapters ([`DaemonApiStreamDialer`], [`DaemonApiEphemeralStreamHost`]).
//!
//! Used uniformly by `dial.sock`, persistent `ConnectSupervisor` (TCP/HTTP-identity), and
//! ephemeral `ipc.sock` `StreamDial` (TCP stdio/bind). UDP and TCP+UDP services stay on their
//! dedicated 1-connection-per-service direct-only `StreamUdpTunnel` path (`Wave 4A`).
//!
//! Security & compile-time isolation invariants (`#5608`):
//! - ZERO store lock, ZERO disk I/O, ZERO keychain access, ZERO Ed25519 re-verification on the
//!   hot dial path — authorizes strictly from in-memory `active_pens` and `RunningPen.routes`.
//! - Pool keys strictly by `(Ed25519PublicKey, String /* service */, bool /* allow_relay */)`
//!   so two services with distinct `allow_relay` policies on the same host never collide via
//!   `hostd`'s `ConnectionPolicyState` (`Sec P0-2`).
//! - Capped at `MAX_API_DIAL_CACHED_CONNS_PER_PEN = 64` using LRU-idle eviction strictly among
//!   slots with `active_streams == 0` (busy slots are NEVER evicted; if all 64 slots are busy,
//!   an uncached one-shot connection is opened under the same permits and revocation registry,
//!   `Sec P0-4`).
//! - Decoupled pen-scoped `active_peer_cancels` revocation registry watched by a single pen-scoped
//!   `routes_rx` watcher and drained in `shutdown_all()` / `RunningPen::drop`; atomic check-and-
//!   register under `active_peer_cancels` -> `routes.read()` closes the mid-connect/mid-bind
//!   TOCTOU window (`Sec P0-3`).
//! - Single-flight connect runs in an independent pool-owned task (waiters capped at `16`/peer)
//!   so one caller's short `timeout_ms` never aborts another caller's healthy holepunch (`Sec P1-3`).
//! - Detects host sleep/wake jumps (`> 15 s` wall-vs-monotonic divergence) to notify
//!   `endpoint.network_change()` and drop stale idle pooled connections (`RT-6`).

#![forbid(unsafe_code)]
#![cfg_attr(not(unix), allow(dead_code))]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use iroh::endpoint::VarInt;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use hogman_api_server::api_traits::{
    AcceptedApiEphemeralStream, ApiBoxFuture, ApiEphemeralStreamHost, ApiListenParams,
    ApiRegisteredEphemeralListener,
};
use hogman_dag::{Ed25519PublicKey, GroupId};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::transport::PeerEndpointAddr;

use crate::state::validate_control_plane_url;
use crate::stream_forward::{
    StreamClientConnection, StreamConnectError, StreamOpenError, build_stream_bind_preamble,
};

use super::api_dial::{
    API_DIAL_DEFAULT_DIRECT_TIMEOUT_MS, API_DIAL_DEFAULT_RELAY_TIMEOUT_MS, API_DIAL_MAX_TIMEOUT_MS,
    API_DIAL_UNIFORM_DENIED_MESSAGE, ApiDialError, ApiDialErrorCode, ApiDialParams, ApiDialTarget,
    ApiStreamDialer, OpenedApiStream, TokenBucketRateLimiter,
};
use super::developer_api_config::DeveloperApiConfig;
use super::ephemeral_stream::{
    EphemeralDialError, EphemeralListenerReceiver, EphemeralRegisterError,
};
use super::resolver::LivePenRouteTable;
use super::runtime::DaemonInner;

/// Maximum cached idle/active QUIC connections retained per pen in [`PenStreamPool`] (`Sec P0-4`).
pub const MAX_API_DIAL_CACHED_CONNS_PER_PEN: usize = 64;

/// Idle duration after which an unused cached pooled QUIC connection is closed (`5 min`).
pub const API_DIAL_IDLE_CONN_CLOSE_AFTER: Duration = Duration::from_secs(300);

/// Maximum concurrent callers waiting on in-flight QUIC connects for the same peer (`Sec P1-3`).
pub const MAX_API_DIAL_CONNECT_WAITERS_PER_PEER: usize = 16;

/// Initial negative-connect backoff duration after an unreachable peer connect failure (`250 ms`).
pub const API_DIAL_NEGATIVE_BACKOFF_INITIAL_MS: u64 = 250;

/// Hard ceiling on negative-connect backoff duration (`2 s`, `DX P1-1`).
pub const API_DIAL_NEGATIVE_BACKOFF_MAX_MS: u64 = 2_000;

/// Tighter per-peer burst budget for unpooled QUIC connection handshakes.
pub const API_DIAL_PEER_CONNECT_BURST: u64 = 16;

/// Steady per-peer refill rate for unpooled QUIC connection handshakes (connects/sec).
pub const API_DIAL_PEER_CONNECT_REFILL_PER_SEC: u64 = 4;

/// Wall-clock vs monotonic-clock jump threshold triggering `endpoint.network_change()` (`15 s`, `RT-6`).
pub const CONNECT_SLEEP_WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(15);

const POOL_IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const POOL_STREAM_ABORT_CODE: u32 = 1;

/// Detects host sleep/wake jumps by comparing wall-clock [`SystemTime`] against monotonic
/// [`Instant`] elapsed intervals (`> 15 s` divergence -> call `endpoint.network_change()`, `RT-6`).
#[derive(Debug, Clone)]
pub struct SleepWakeDetector {
    last_mono: Instant,
    last_wall: SystemTime,
    threshold: Duration,
}

impl Default for SleepWakeDetector {
    fn default() -> Self {
        Self::new(CONNECT_SLEEP_WAKE_JUMP_THRESHOLD)
    }
}

impl SleepWakeDetector {
    pub fn new(threshold: Duration) -> Self {
        Self {
            last_mono: Instant::now(),
            last_wall: SystemTime::now(),
            threshold,
        }
    }

    /// Checks whether a sleep/wake clock jump exceeding `threshold` occurred since the previous
    /// observation and advances the stored baseline.
    pub fn check_jumped(&mut self, now_mono: Instant, now_wall: SystemTime) -> bool {
        let mono_elapsed = now_mono.saturating_duration_since(self.last_mono);
        let jumped = match now_wall.duration_since(self.last_wall) {
            Ok(wall_elapsed) => wall_elapsed.abs_diff(mono_elapsed) > self.threshold,
            Err(backwards) => backwards.duration() > self.threshold,
        };
        self.last_mono = now_mono;
        self.last_wall = now_wall;
        jumped
    }
}

/// Pool key strictly isolating `(peer_id, service, allow_relay)` (`Sec P0-2`).
pub(crate) type PenStreamPoolKey = (Ed25519PublicKey, String, bool);

/// Typed error returned by [`PenStreamPool`] distinguishing local Layer-0 revocation from
/// uniform remote `StreamBindAck::Denied` (`RT-2`) and direct-path vs handshake timeouts (`FRIC-024`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PenStreamError {
    BadRequest(String),
    Forbidden(String),
    LocalDenied(String),
    RemoteDenied,
    DirectRequired {
        message: String,
        retry_after_ms: Option<u64>,
    },
    Timeout(String),
    Unavailable {
        message: String,
        retry_after_ms: Option<u64>,
    },
    RateLimited {
        message: String,
        retry_after_ms: u64,
    },
}

impl PenStreamError {
    pub(crate) fn into_api_dial_error(self) -> ApiDialError {
        match self {
            Self::BadRequest(m) => ApiDialError::bad_request(m),
            Self::Forbidden(m) => ApiDialError::forbidden(m),
            Self::LocalDenied(m) => ApiDialError::denied(m),
            Self::RemoteDenied => ApiDialError::remote_denied(),
            Self::DirectRequired {
                message,
                retry_after_ms: Some(ms),
            } => ApiDialError::with_retry_after_ms(ApiDialErrorCode::DirectRequired, message, ms),
            Self::DirectRequired {
                message,
                retry_after_ms: None,
            } => ApiDialError::direct_required(message),
            Self::Timeout(m) => ApiDialError::timeout(m),
            Self::Unavailable {
                message,
                retry_after_ms: Some(ms),
            } => ApiDialError::with_retry_after_ms(ApiDialErrorCode::Unavailable, message, ms),
            Self::Unavailable {
                message,
                retry_after_ms: None,
            } => ApiDialError::unavailable(message),
            Self::RateLimited {
                message,
                retry_after_ms,
            } => ApiDialError::rate_limited(message, retry_after_ms),
        }
    }
}

impl fmt::Display for PenStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m)
            | Self::Forbidden(m)
            | Self::LocalDenied(m)
            | Self::DirectRequired { message: m, .. }
            | Self::Timeout(m)
            | Self::Unavailable { message: m, .. }
            | Self::RateLimited { message: m, .. } => f.write_str(m),
            Self::RemoteDenied => f.write_str(API_DIAL_UNIFORM_DENIED_MESSAGE),
        }
    }
}

/// Configurable tuning knobs for [`PenStreamPool`] (production defaults match v4 §4.4–§4.5).
#[derive(Debug, Clone, Copy)]
pub(crate) struct PenStreamPoolConfig {
    pub max_cached_conns: usize,
    pub idle_close_after: Duration,
    pub idle_sweep_interval: Duration,
    pub max_connect_waiters_per_peer: usize,
    pub negative_backoff_initial_ms: u64,
    pub negative_backoff_max_ms: u64,
    pub peer_connect_burst: u64,
    pub peer_connect_refill_per_sec: u64,
    pub sleep_wake_threshold: Duration,
}

impl Default for PenStreamPoolConfig {
    fn default() -> Self {
        Self {
            max_cached_conns: MAX_API_DIAL_CACHED_CONNS_PER_PEN,
            idle_close_after: API_DIAL_IDLE_CONN_CLOSE_AFTER,
            idle_sweep_interval: POOL_IDLE_SWEEP_INTERVAL,
            max_connect_waiters_per_peer: MAX_API_DIAL_CONNECT_WAITERS_PER_PEER,
            negative_backoff_initial_ms: API_DIAL_NEGATIVE_BACKOFF_INITIAL_MS,
            negative_backoff_max_ms: API_DIAL_NEGATIVE_BACKOFF_MAX_MS,
            peer_connect_burst: API_DIAL_PEER_CONNECT_BURST,
            peer_connect_refill_per_sec: API_DIAL_PEER_CONNECT_REFILL_PER_SEC,
            sleep_wake_threshold: CONNECT_SLEEP_WAKE_JUMP_THRESHOLD,
        }
    }
}

struct PoolConnSlot {
    conn: Arc<StreamClientConnection>,
    active_streams: AtomicUsize,
    last_idle_since: StdMutex<Option<Instant>>,
    cached: AtomicBool,
}

impl PoolConnSlot {
    fn new(conn: Arc<StreamClientConnection>, cached: bool) -> Self {
        Self {
            conn,
            active_streams: AtomicUsize::new(0),
            last_idle_since: StdMutex::new(Some(Instant::now())),
            cached: AtomicBool::new(cached),
        }
    }

    fn is_healthy(&self) -> bool {
        !self.conn.direct_loss_token().is_cancelled()
            && self.conn.connection().close_reason().is_none()
    }
}

struct SlotStreamGuard {
    slot: Arc<PoolConnSlot>,
}

impl SlotStreamGuard {
    fn acquire(slot: Arc<PoolConnSlot>) -> Self {
        slot.active_streams.fetch_add(1, Ordering::AcqRel);
        *slot
            .last_idle_since
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        Self { slot }
    }
}

impl Drop for SlotStreamGuard {
    fn drop(&mut self) {
        let prev = self.slot.active_streams.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            *self
                .slot
                .last_idle_since
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
            if !self.slot.cached.load(Ordering::Acquire) {
                self.slot.conn.close(b"stream_pool_uncached_done");
            }
        }
    }
}

struct PeerCancelEntry {
    token: CancellationToken,
    active_streams: usize,
    generation: u64,
}

struct PeerCancelGuard {
    pool: Weak<PenStreamPool>,
    peer_id: Ed25519PublicKey,
    generation: u64,
}

impl Drop for PeerCancelGuard {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut cancels = pool
            .active_peer_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cancels.get_mut(&self.peer_id)
            && entry.generation == self.generation
        {
            entry.active_streams = entry.active_streams.saturating_sub(1);
            if entry.active_streams == 0 {
                cancels.remove(&self.peer_id);
            }
        }
    }
}

struct PoolStreamCompositeGuard {
    _slot_guard: SlotStreamGuard,
    _peer_cancel_guard: PeerCancelGuard,
}

#[derive(Clone)]
struct InFlightConnectOk {
    slot: Arc<PoolConnSlot>,
    _pin: Arc<SlotStreamGuard>,
}

#[derive(Debug, Clone)]
struct ConnectFailure {
    code: ApiDialErrorCode,
    message: String,
}

impl ConnectFailure {
    fn into_pool_error(self) -> PenStreamError {
        match self.code {
            ApiDialErrorCode::Denied => PenStreamError::LocalDenied(self.message),
            ApiDialErrorCode::DirectRequired => PenStreamError::DirectRequired {
                message: self.message,
                retry_after_ms: None,
            },
            ApiDialErrorCode::Timeout => PenStreamError::Timeout(self.message),
            _ => PenStreamError::Unavailable {
                message: self.message,
                retry_after_ms: None,
            },
        }
    }
}

struct InFlightConnect {
    result_rx: watch::Receiver<Option<Result<InFlightConnectOk, ConnectFailure>>>,
    cancel: CancellationToken,
}

#[derive(Debug, Clone)]
struct NegativeBackoffEntry {
    consecutive_failures: u32,
    next_retry_after: Instant,
    last_code: ApiDialErrorCode,
}

struct PeerWaiterGuard {
    pool: Weak<PenStreamPool>,
    peer_id: Ed25519PublicKey,
}

impl Drop for PeerWaiterGuard {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut waiters = pool
            .peer_connect_waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = waiters.get_mut(&self.peer_id) {
            if *count <= 1 {
                waiters.remove(&self.peer_id);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Unified per-pen collision-free `ALPN_STREAM` connection pool and TOCTOU-free revocation
/// registry owned by [`super::runtime::RunningPen`].
pub(crate) struct PenStreamPool {
    group_id: GroupId,
    pen_slug: String,
    local_device_pubkey: Ed25519PublicKey,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    routes_version: watch::Sender<u64>,
    pen_cancel: CancellationToken,
    allow_insecure_http: bool,
    config: PenStreamPoolConfig,
    cache: StdMutex<HashMap<PenStreamPoolKey, Arc<PoolConnSlot>>>,
    in_flight_connects: StdMutex<HashMap<PenStreamPoolKey, InFlightConnect>>,
    peer_connect_waiters: StdMutex<HashMap<Ed25519PublicKey, usize>>,
    peer_connect_limiters: StdMutex<HashMap<Ed25519PublicKey, Arc<TokenBucketRateLimiter>>>,
    negative_backoff: StdMutex<HashMap<(Ed25519PublicKey, bool), NegativeBackoffEntry>>,
    active_peer_cancels: StdMutex<HashMap<Ed25519PublicKey, PeerCancelEntry>>,
    next_cancel_gen: AtomicU64,
    sleep_detector: StdMutex<SleepWakeDetector>,
    watcher_task: StdMutex<Option<JoinHandle<()>>>,
}

impl PenStreamPool {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        group_id: GroupId,
        pen_slug: String,
        local_device_pubkey: Ed25519PublicKey,
        endpoint: Arc<ManagedPenEndpoint>,
        routes: Arc<RwLock<LivePenRouteTable>>,
        routes_version: watch::Sender<u64>,
        pen_cancel: CancellationToken,
        allow_insecure_http: bool,
    ) -> Arc<Self> {
        Self::new_with_config(
            group_id,
            pen_slug,
            local_device_pubkey,
            endpoint,
            routes,
            routes_version,
            pen_cancel,
            allow_insecure_http,
            PenStreamPoolConfig::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_config(
        group_id: GroupId,
        pen_slug: String,
        local_device_pubkey: Ed25519PublicKey,
        endpoint: Arc<ManagedPenEndpoint>,
        routes: Arc<RwLock<LivePenRouteTable>>,
        routes_version: watch::Sender<u64>,
        pen_cancel: CancellationToken,
        allow_insecure_http: bool,
        config: PenStreamPoolConfig,
    ) -> Arc<Self> {
        let mut routes_rx = routes_version.subscribe();
        let pool = Arc::new(Self {
            group_id,
            pen_slug,
            local_device_pubkey,
            endpoint,
            routes,
            routes_version,
            pen_cancel: pen_cancel.clone(),
            allow_insecure_http,
            config,
            cache: StdMutex::new(HashMap::new()),
            in_flight_connects: StdMutex::new(HashMap::new()),
            peer_connect_waiters: StdMutex::new(HashMap::new()),
            peer_connect_limiters: StdMutex::new(HashMap::new()),
            negative_backoff: StdMutex::new(HashMap::new()),
            active_peer_cancels: StdMutex::new(HashMap::new()),
            next_cancel_gen: AtomicU64::new(1),
            sleep_detector: StdMutex::new(SleepWakeDetector::new(config.sleep_wake_threshold)),
            watcher_task: StdMutex::new(None),
        });

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak_pool = Arc::downgrade(&pool);
            let sweep_interval = config.idle_sweep_interval.max(Duration::from_millis(50));
            let task = handle.spawn(async move {
                let mut idle_tick = tokio::time::interval(sweep_interval);
                idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                idle_tick.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = pen_cancel.cancelled() => {
                            if let Some(p) = weak_pool.upgrade() {
                                p.drain_runtime_state(b"pen_revoked");
                            }
                            break;
                        }
                        changed = routes_rx.changed() => {
                            let Some(p) = weak_pool.upgrade() else {
                                break;
                            };
                            if changed.is_err() {
                                p.drain_runtime_state(b"pen_revoked");
                                break;
                            }
                            let (local_active, active_hosts) = {
                                let tbl = p.routes.read().expect("route table lock poisoned");
                                (
                                    tbl.active_members.contains(&p.local_device_pubkey),
                                    tbl.active_hosts.clone(),
                                )
                            };
                            p.revoke_inactive_peers(local_active, &active_hosts);
                            // Route updates may supply fresh addresses/relays; clear negative backoff.
                            p.negative_backoff
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clear();
                        }
                        _ = idle_tick.tick() => {
                            let Some(p) = weak_pool.upgrade() else {
                                break;
                            };
                            p.check_sleep_wake_and_invalidate().await;
                            p.evict_expired_idle_conns(Instant::now());
                        }
                    }
                }
            });
            *pool.watcher_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(task);
        }

        pool
    }

    /// Cancels all active peer tokens, cancels all in-flight connects, closes all cached
    /// connections, and stops the pen-scoped watcher task (safe to call from `Drop`).
    pub(crate) fn shutdown_all(&self) {
        if let Some(task) = self
            .watcher_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            task.abort();
        }
        self.drain_runtime_state(b"pen_revoked");
    }

    /// Checks whether the host experienced a sleep/wake clock jump (`> threshold`). If so,
    /// notifies `endpoint.network_change()` and closes all idle pooled connections while leaving
    /// active in-flight streams undisturbed (`RT-6`).
    pub(crate) async fn check_sleep_wake_and_invalidate(&self) -> bool {
        self.check_sleep_wake_with_clock(Instant::now(), SystemTime::now())
            .await
    }

    async fn check_sleep_wake_with_clock(&self, now_mono: Instant, now_wall: SystemTime) -> bool {
        let jumped = self
            .sleep_detector
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_jumped(now_mono, now_wall);
        if jumped {
            info!(
                pen = %self.pen_slug,
                "detected wall-clock jump > {}s (sleep/wake); notifying endpoint network_change and evicting idle pooled connections",
                self.config.sleep_wake_threshold.as_secs()
            );
            self.endpoint.endpoint().network_change().await;
            self.evict_all_idle_conns(b"network change after sleep/wake");
            self.negative_backoff
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        jumped
    }

    fn evict_all_idle_conns(&self, reason: &[u8]) {
        let evicted: Vec<Arc<StreamClientConnection>> = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let idle_keys: Vec<PenStreamPoolKey> = cache
                .iter()
                .filter_map(|(k, slot)| {
                    if slot.active_streams.load(Ordering::Acquire) == 0 {
                        Some(k.clone())
                    } else {
                        None
                    }
                })
                .collect();
            let mut out = Vec::with_capacity(idle_keys.len());
            for key in idle_keys {
                if let Some(slot) = cache.remove(&key) {
                    slot.cached.store(false, Ordering::Release);
                    out.push(Arc::clone(&slot.conn));
                }
            }
            out
        };
        for conn in evicted {
            conn.close(reason);
        }
    }

    /// Evicts a specific `(peer_id, service, allow_relay)` cache slot (if present) and closes its
    /// underlying QUIC connection.
    pub(crate) fn evict_key(&self, key: &PenStreamPoolKey, reason: &[u8]) {
        let removed = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
        if let Some(slot) = removed {
            slot.cached.store(false, Ordering::Release);
            slot.conn.close(reason);
        }
    }

    /// Evicts both direct-only and relayed cached connections for `(peer_id, service)`.
    pub(crate) fn evict_peer_service(&self, peer_id: Ed25519PublicKey, service: &str, reason: &[u8]) {
        self.evict_key(&(peer_id, service.to_owned(), false), reason);
        self.evict_key(&(peer_id, service.to_owned(), true), reason);
    }

    /// Returns `true` when `key` currently has a healthy cached QUIC connection in the pool.
    pub(crate) fn has_healthy_cached_conn(&self, key: &PenStreamPoolKey) -> bool {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.get(key).is_some_and(|slot| slot.is_healthy())
    }

    /// Clears negative-connect backoff entries for `peer_id` (invoked when direct hints update).
    pub(crate) fn clear_negative_backoff(&self, peer_id: Ed25519PublicKey) {
        let mut backoff = self
            .negative_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        backoff.remove(&(peer_id, false));
        backoff.remove(&(peer_id, true));
    }

    fn drain_runtime_state(&self, reason: &[u8]) {
        let cancel_tokens: Vec<CancellationToken> = {
            let mut cancels = self
                .active_peer_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cancels.drain().map(|(_, e)| e.token).collect()
        };
        for tok in cancel_tokens {
            tok.cancel();
        }

        let connect_cancels: Vec<CancellationToken> = {
            let mut in_flight = self
                .in_flight_connects
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            in_flight.drain().map(|(_, c)| c.cancel).collect()
        };
        for tok in connect_cancels {
            tok.cancel();
        }

        let conns: Vec<Arc<StreamClientConnection>> = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache
                .drain()
                .map(|(_, slot)| {
                    slot.cached.store(false, Ordering::Release);
                    Arc::clone(&slot.conn)
                })
                .collect()
        };
        for conn in conns {
            conn.close(reason);
        }
    }

    fn revoke_inactive_peers(&self, local_active: bool, active_hosts: &HashSet<Ed25519PublicKey>) {
        let cancel_tokens: Vec<CancellationToken> = {
            let mut cancels = self
                .active_peer_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let to_remove: Vec<Ed25519PublicKey> = cancels
                .keys()
                .copied()
                .filter(|pk| !local_active || !active_hosts.contains(pk))
                .collect();
            let mut out = Vec::with_capacity(to_remove.len());
            for pk in to_remove {
                if let Some(entry) = cancels.remove(&pk) {
                    out.push(entry.token);
                }
            }
            out
        };
        for tok in cancel_tokens {
            tok.cancel();
        }

        let connect_cancels: Vec<CancellationToken> = {
            let mut in_flight = self
                .in_flight_connects
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let to_remove: Vec<PenStreamPoolKey> = in_flight
                .keys()
                .filter(|(pk, _, _)| !local_active || !active_hosts.contains(pk))
                .cloned()
                .collect();
            let mut out = Vec::with_capacity(to_remove.len());
            for key in to_remove {
                if let Some(entry) = in_flight.remove(&key) {
                    out.push(entry.cancel);
                }
            }
            out
        };
        for tok in connect_cancels {
            tok.cancel();
        }

        let conns: Vec<Arc<StreamClientConnection>> = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let to_remove: Vec<PenStreamPoolKey> = cache
                .keys()
                .filter(|(pk, _, _)| !local_active || !active_hosts.contains(pk))
                .cloned()
                .collect();
            let mut out = Vec::with_capacity(to_remove.len());
            for key in to_remove {
                if let Some(slot) = cache.remove(&key) {
                    slot.cached.store(false, Ordering::Release);
                    out.push(Arc::clone(&slot.conn));
                }
            }
            out
        };
        for conn in conns {
            conn.close(b"peer_revoked");
        }
    }

    fn evict_expired_idle_conns(&self, now: Instant) {
        let expired: Vec<Arc<StreamClientConnection>> = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let to_evict: Vec<PenStreamPoolKey> = cache
                .iter()
                .filter_map(|(k, slot)| {
                    if slot.active_streams.load(Ordering::Acquire) == 0 {
                        let dead = !slot.is_healthy();
                        let idle_too_long = slot
                            .last_idle_since
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_some_and(|since| {
                                now.saturating_duration_since(since) >= self.config.idle_close_after
                            });
                        if dead || idle_too_long {
                            return Some(k.clone());
                        }
                    }
                    None
                })
                .collect();
            let mut out = Vec::with_capacity(to_evict.len());
            for key in to_evict {
                if let Some(slot) = cache.remove(&key) {
                    slot.cached.store(false, Ordering::Release);
                    out.push(Arc::clone(&slot.conn));
                }
            }
            out
        };
        for conn in expired {
            conn.close(b"stream_pool_idle_timeout");
        }

        // Prune expired negative-connect backoff records so the map stays bounded.
        let mut backoff = self
            .negative_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        backoff.retain(|_, entry| {
            now.saturating_duration_since(entry.next_retry_after) < Duration::from_secs(60)
        });
    }

    fn resolve_peer_addr_and_gossip(
        &self,
        peer_id: Ed25519PublicKey,
        extra_direct_hints: &[SocketAddr],
    ) -> Result<(PeerEndpointAddr, Vec<Vec<u8>>), PenStreamError> {
        if peer_id == self.local_device_pubkey {
            return Err(PenStreamError::BadRequest(
                "cannot dial local device peer_id".to_owned(),
            ));
        }
        let (local_active, peer_active_host, relays, route_direct, gossip) = {
            let tbl = self.routes.read().expect("route table lock poisoned");
            (
                tbl.active_members.contains(&self.local_device_pubkey),
                tbl.active_members.contains(&peer_id) && tbl.active_hosts.contains(&peer_id),
                tbl.allowed_relay_urls.clone(),
                tbl.direct_addrs.get(&peer_id).cloned().unwrap_or_default(),
                tbl.recent_gossip_cbor.clone(),
            )
        };
        if !local_active {
            return Err(PenStreamError::Forbidden(
                "local device is not an active member of this pen".to_owned(),
            ));
        }
        if !peer_active_host {
            return Err(PenStreamError::LocalDenied(
                "peer is not an active host in this pen".to_owned(),
            ));
        }

        let mut peer_addr = PeerEndpointAddr::new(*peer_id.as_bytes());
        let mut seen = Vec::new();
        for addr in route_direct
            .into_iter()
            .chain(extra_direct_hints.iter().copied())
        {
            if !seen.contains(&addr) {
                seen.push(addr);
                peer_addr = peer_addr.with_direct_addr(addr);
            }
        }
        for relay in relays {
            if validate_control_plane_url("relay", &relay, self.allow_insecure_http).is_ok() {
                peer_addr = peer_addr.with_relay_url(relay);
            }
        }
        Ok((peer_addr, gossip))
    }

    fn is_peer_still_active_host(&self, peer_id: Ed25519PublicKey) -> bool {
        if self.pen_cancel.is_cancelled() {
            return false;
        }
        let tbl = self.routes.read().expect("route table lock poisoned");
        tbl.active_members.contains(&self.local_device_pubkey)
            && tbl.active_members.contains(&peer_id)
            && tbl.active_hosts.contains(&peer_id)
    }

    async fn wait_until_peer_inactive(
        &self,
        peer_id: Ed25519PublicKey,
        routes_rx: &mut watch::Receiver<u64>,
    ) {
        loop {
            if !self.is_peer_still_active_host(peer_id) {
                return;
            }
            if routes_rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// Atomically verifies `!pen_cancel && !caller_cancel && !direct_loss && active_hosts`
    /// under `active_peer_cancels` -> `routes.read()` and registers an active stream cancellation
    /// handle (`Sec P0-3` + `Sec P0-4`).
    fn register_active_stream_if_authorized(
        self: &Arc<Self>,
        peer_id: Ed25519PublicKey,
        caller_cancel: &CancellationToken,
        direct_loss_cancel: &CancellationToken,
    ) -> Option<(CancellationToken, PeerCancelGuard)> {
        let mut cancels = self
            .active_peer_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.pen_cancel.is_cancelled()
            || caller_cancel.is_cancelled()
            || direct_loss_cancel.is_cancelled()
        {
            return None;
        }
        {
            let tbl = self.routes.read().expect("route table lock poisoned");
            if !tbl.active_members.contains(&self.local_device_pubkey)
                || !tbl.active_members.contains(&peer_id)
                || !tbl.active_hosts.contains(&peer_id)
            {
                return None;
            }
        }
        let entry = cancels.entry(peer_id).or_insert_with(|| {
            let generation = self.next_cancel_gen.fetch_add(1, Ordering::Relaxed);
            PeerCancelEntry {
                token: CancellationToken::new(),
                active_streams: 0,
                generation,
            }
        });
        entry.active_streams = entry.active_streams.saturating_add(1);
        let tok = entry.token.clone();
        let generation = entry.generation;
        Some((
            tok,
            PeerCancelGuard {
                pool: Arc::downgrade(self),
                peer_id,
                generation,
            },
        ))
    }

    fn try_borrow_cached_slot(&self, key: &PenStreamPoolKey) -> (Option<SlotStreamGuard>, bool) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = cache.get(key) {
            if slot.is_healthy() {
                return (Some(SlotStreamGuard::acquire(Arc::clone(slot))), false);
            }
            if let Some(dead) = cache.remove(key) {
                dead.cached.store(false, Ordering::Release);
            }
            return (None, true);
        }
        (None, false)
    }

    fn evict_slot_if_same(&self, key: &PenStreamPoolKey, slot: &Arc<PoolConnSlot>, reason: &[u8]) {
        let removed = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.get(key).is_some_and(|cur| Arc::ptr_eq(cur, slot)) {
                cache.remove(key)
            } else {
                None
            }
        };
        if let Some(evicted) = removed {
            evicted.cached.store(false, Ordering::Release);
            evicted.conn.close(reason);
        }
    }

    /// Inserts `slot` into `self.cache` respecting `max_cached_conns` using LRU-idle eviction
    /// strictly among `active_streams == 0` slots (`Sec P0-4`), returning an initial pinning
    /// [`SlotStreamGuard`] held while the single-flight connect delivers the slot to waiters.
    fn cache_or_pin_new_slot(
        &self,
        key: &PenStreamPoolKey,
        new_conn: Arc<StreamClientConnection>,
    ) -> (Arc<PoolConnSlot>, Arc<SlotStreamGuard>) {
        let (slot, pin, evicted_conn) = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let mut evicted_conn: Option<Arc<StreamClientConnection>> = None;

            if let Some(existing) = cache.remove(key) {
                existing.cached.store(false, Ordering::Release);
                if existing.active_streams.load(Ordering::Acquire) == 0 {
                    evicted_conn = Some(Arc::clone(&existing.conn));
                }
            }

            let can_cache = if cache.len() < self.config.max_cached_conns {
                true
            } else {
                // LRU-idle eviction strictly among `active_streams == 0` slots — NEVER evict
                // a busy slot!
                let victim_key = cache
                    .iter()
                    .filter(|(_, s)| s.active_streams.load(Ordering::Acquire) == 0)
                    .min_by_key(|(_, s)| {
                        s.last_idle_since
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .unwrap_or_else(Instant::now)
                    })
                    .map(|(k, _)| k.clone());
                if let Some(vk) = victim_key {
                    if let Some(victim) = cache.remove(&vk) {
                        victim.cached.store(false, Ordering::Release);
                        evicted_conn = Some(Arc::clone(&victim.conn));
                    }
                    true
                } else {
                    false
                }
            };

            let slot = Arc::new(PoolConnSlot::new(new_conn, can_cache));
            let pin = Arc::new(SlotStreamGuard::acquire(Arc::clone(&slot)));
            if can_cache {
                cache.insert(key.clone(), Arc::clone(&slot));
            }
            (slot, pin, evicted_conn)
        };

        if let Some(evicted) = evicted_conn {
            evicted.close(b"stream_pool_cache_lru_evicted");
        }
        (slot, pin)
    }

    fn try_acquire_peer_waiter(
        self: &Arc<Self>,
        peer_id: Ed25519PublicKey,
    ) -> Option<PeerWaiterGuard> {
        let mut waiters = self
            .peer_connect_waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = waiters.entry(peer_id).or_insert(0);
        if *entry >= self.config.max_connect_waiters_per_peer {
            return None;
        }
        *entry += 1;
        Some(PeerWaiterGuard {
            pool: Arc::downgrade(self),
            peer_id,
        })
    }

    fn check_peer_connect_rate_limit(&self, peer_id: Ed25519PublicKey) -> Result<(), u64> {
        let limiter = {
            let mut map = self
                .peer_connect_limiters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::clone(map.entry(peer_id).or_insert_with(|| {
                Arc::new(TokenBucketRateLimiter::new(
                    self.config.peer_connect_burst,
                    self.config.peer_connect_refill_per_sec,
                ))
            }))
        };
        limiter.check_and_take()
    }

    fn check_negative_backoff(
        &self,
        peer_id: Ed25519PublicKey,
        allow_relay: bool,
    ) -> Result<(), PenStreamError> {
        let now = Instant::now();
        let map = self
            .negative_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get(&(peer_id, allow_relay))
            && now < entry.next_retry_after
        {
            let rem_ms = entry
                .next_retry_after
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, self.config.negative_backoff_max_ms as u128)
                as u64;
            return Err(match entry.last_code {
                ApiDialErrorCode::DirectRequired => PenStreamError::DirectRequired {
                    message: "recent peer connect failed; retry after backoff".to_owned(),
                    retry_after_ms: Some(rem_ms),
                },
                _ => PenStreamError::Unavailable {
                    message: "recent peer connect failed; retry after backoff".to_owned(),
                    retry_after_ms: Some(rem_ms),
                },
            });
        }
        Ok(())
    }

    fn record_connect_failure(
        &self,
        peer_id: Ed25519PublicKey,
        allow_relay: bool,
        code: ApiDialErrorCode,
    ) {
        let mut map = self
            .negative_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = map
            .entry((peer_id, allow_relay))
            .or_insert_with(|| NegativeBackoffEntry {
                consecutive_failures: 0,
                next_retry_after: Instant::now(),
                last_code: code,
            });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let shift = entry.consecutive_failures.saturating_sub(1).min(4);
        let backoff_ms = self
            .config
            .negative_backoff_initial_ms
            .saturating_mul(1u64 << shift)
            .min(self.config.negative_backoff_max_ms);
        entry.next_retry_after = Instant::now() + Duration::from_millis(backoff_ms);
        entry.last_code = code;
    }

    fn clear_connect_failure(&self, peer_id: Ed25519PublicKey, allow_relay: bool) {
        self.negative_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(peer_id, allow_relay));
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_single_flight(
        self: &Arc<Self>,
        key: PenStreamPoolKey,
        peer_addr: PeerEndpointAddr,
        caller_timeout: Duration,
        caller_deadline: tokio::time::Instant,
        bypass_backoff: bool,
        caller_cancel: &CancellationToken,
        routes_rx: &mut watch::Receiver<u64>,
    ) -> Result<SlotStreamGuard, PenStreamError> {
        let peer_id = key.0;
        let allow_relay = key.2;

        let _waiter_guard = self.try_acquire_peer_waiter(peer_id).ok_or_else(|| {
            PenStreamError::RateLimited {
                message: "too many concurrent connects waiting for peer".to_owned(),
                retry_after_ms: 100,
            }
        })?;

        let default_budget = Duration::from_millis(if allow_relay {
            API_DIAL_DEFAULT_RELAY_TIMEOUT_MS
        } else {
            API_DIAL_DEFAULT_DIRECT_TIMEOUT_MS
        });
        let connect_budget = caller_timeout
            .max(default_budget)
            .min(Duration::from_millis(API_DIAL_MAX_TIMEOUT_MS));

        // Check whether an independent single-flight connect is ALREADY running for `key`.
        let mut result_rx = {
            let in_flight = self
                .in_flight_connects
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = in_flight.get(&key) {
                existing.result_rx.clone()
            } else {
                drop(in_flight);
                if !bypass_backoff {
                    self.check_negative_backoff(peer_id, allow_relay)?;
                }
                if let Err(retry_after_ms) = self.check_peer_connect_rate_limit(peer_id) {
                    return Err(PenStreamError::RateLimited {
                        message: "peer connection handshake rate limit exceeded".to_owned(),
                        retry_after_ms,
                    });
                }

                let mut in_flight = self
                    .in_flight_connects
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = in_flight.get(&key) {
                    existing.result_rx.clone()
                } else {
                    let (result_tx, result_rx) =
                        watch::channel::<Option<Result<InFlightConnectOk, ConnectFailure>>>(None);
                    let slot_cancel = self.pen_cancel.child_token();
                    in_flight.insert(
                        key.clone(),
                        InFlightConnect {
                            result_rx: result_rx.clone(),
                            cancel: slot_cancel.clone(),
                        },
                    );
                    drop(in_flight);

                    // Independent single-flight connect future: NEVER cancelled by an individual
                    // caller's short `timeout_ms` (`Sec P1-3` / `DX P1-1`).
                    let pool_bg = Arc::clone(self);
                    let key_bg = key.clone();

                    tokio::spawn(async move {
                        let mut bg_routes_rx = pool_bg.routes_version.subscribe();
                        let connect_outcome = tokio::select! {
                            biased;
                            _ = slot_cancel.cancelled() => Err(ConnectFailure {
                                code: ApiDialErrorCode::Denied,
                                message: "peer is not an active host in this pen".to_owned(),
                            }),
                            _ = pool_bg.wait_until_peer_inactive(peer_id, &mut bg_routes_rx) => Err(ConnectFailure {
                                code: ApiDialErrorCode::Denied,
                                message: "peer is not an active host in this pen".to_owned(),
                            }),
                            res = StreamClientConnection::connect_typed_with_timeout(
                                &pool_bg.endpoint,
                                &peer_addr,
                                allow_relay,
                                connect_budget,
                            ) => match res {
                                Ok(conn) => Ok(conn),
                                Err(StreamConnectError::DirectRequired(msg)) => Err(ConnectFailure {
                                    code: ApiDialErrorCode::DirectRequired,
                                    message: msg,
                                }),
                                Err(StreamConnectError::Timeout(msg)) => Err(ConnectFailure {
                                    code: ApiDialErrorCode::Timeout,
                                    message: msg,
                                }),
                                Err(StreamConnectError::Transport(msg)) => Err(ConnectFailure {
                                    code: ApiDialErrorCode::Unavailable,
                                    message: msg,
                                }),
                            },
                        };

                        let published = match connect_outcome {
                            Ok(new_conn) => {
                                let new_conn = Arc::new(new_conn);
                                // Sec P0-3: verify authority strictly BEFORE caching `new_conn`.
                                if slot_cancel.is_cancelled()
                                    || !pool_bg.is_peer_still_active_host(peer_id)
                                {
                                    new_conn.close(b"peer_revoked");
                                    Err(ConnectFailure {
                                        code: ApiDialErrorCode::Denied,
                                        message: "peer is not an active host in this pen"
                                            .to_owned(),
                                    })
                                } else {
                                    let (slot, pin) = pool_bg
                                        .cache_or_pin_new_slot(&key_bg, Arc::clone(&new_conn));
                                    // Re-check once after cache insertion so a microsecond-race
                                    // revocation cannot leave a revoked peer cached.
                                    if slot_cancel.is_cancelled()
                                        || !pool_bg.is_peer_still_active_host(peer_id)
                                    {
                                        pool_bg.evict_slot_if_same(&key_bg, &slot, b"peer_revoked");
                                        drop(pin);
                                        new_conn.close(b"peer_revoked");
                                        Err(ConnectFailure {
                                            code: ApiDialErrorCode::Denied,
                                            message: "peer is not an active host in this pen"
                                                .to_owned(),
                                        })
                                    } else {
                                        pool_bg.clear_connect_failure(peer_id, allow_relay);
                                        Ok(InFlightConnectOk { slot, _pin: pin })
                                    }
                                }
                            }
                            Err(fail) => {
                                if !matches!(fail.code, ApiDialErrorCode::Denied) {
                                    let backoff_code = match fail.code {
                                        ApiDialErrorCode::DirectRequired => {
                                            ApiDialErrorCode::DirectRequired
                                        }
                                        _ => ApiDialErrorCode::Unavailable,
                                    };
                                    pool_bg.record_connect_failure(
                                        peer_id,
                                        allow_relay,
                                        backoff_code,
                                    );
                                }
                                debug!(
                                    pen = %pool_bg.pen_slug,
                                    peer_id = %peer_id.to_hex(),
                                    code = fail.code.as_str(),
                                    err = %fail.message,
                                    "stream pool single-flight QUIC connect failed"
                                );
                                Err(fail)
                            }
                        };

                        pool_bg
                            .in_flight_connects
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&key_bg);
                        let _ = result_tx.send(Some(published));
                    });

                    result_rx
                }
            }
        };

        // When `caller_timeout >= connect_budget`, add a small 250ms slack so the inner
        // `connect_typed_with_timeout` completes first and delivers its exact `DirectRequired` vs
        // `Timeout` ("handshake timed out") classification rather than racing the waiter deadline.
        let wait_deadline = if caller_timeout >= connect_budget {
            caller_deadline + Duration::from_millis(250)
        } else {
            caller_deadline
        };

        // Wait up to `wait_deadline` without aborting the independent connect task (`Sec P1-3`).
        let wait_outcome = tokio::select! {
            biased;
            _ = caller_cancel.cancelled() => {
                return Err(PenStreamError::Unavailable {
                    message: "stream dial cancelled".to_owned(),
                    retry_after_ms: None,
                });
            }
            _ = self.pen_cancel.cancelled() => {
                return Err(PenStreamError::LocalDenied("pen stopped or revoked".to_owned()));
            }
            _ = self.wait_until_peer_inactive(peer_id, routes_rx) => {
                return Err(PenStreamError::LocalDenied("peer is not an active host in this pen".to_owned()));
            }
            res = tokio::time::timeout_at(wait_deadline, result_rx.wait_for(|v| v.is_some())) => {
                match res {
                    Ok(Ok(guard)) => guard.clone().expect("wait_for guaranteed Some"),
                    Ok(Err(_)) => return Err(PenStreamError::Unavailable {
                        message: "connect task cancelled".to_owned(),
                        retry_after_ms: None,
                    }),
                    Err(_) => return Err(PenStreamError::Timeout("timed out connecting to peer (handshake timed out)".to_owned())),
                }
            }
        };

        match wait_outcome {
            Ok(connected) => Ok(SlotStreamGuard::acquire(Arc::clone(&connected.slot))),
            Err(fail) => Err(fail.into_pool_error()),
        }
    }

    /// Ensures a healthy pooled QUIC connection exists for `(peer_id, service, allow_relay)`
    /// without opening a bi-stream, returning `relayed: bool` (used by `ipc.sock` `--bind`
    /// sessions to verify reachability and report relay status before printing the bind address).
    pub(crate) async fn ensure_connected(
        self: &Arc<Self>,
        peer_id: Ed25519PublicKey,
        service: String,
        allow_relay: bool,
        timeout: Duration,
        extra_direct_hints: Vec<SocketAddr>,
        caller_cancel: CancellationToken,
    ) -> Result<bool, PenStreamError> {
        self.check_sleep_wake_and_invalidate().await;
        let caller_deadline = tokio::time::Instant::now() + timeout;
        let mut routes_rx = self.routes_version.subscribe();
        let (peer_addr, _gossip) =
            self.resolve_peer_addr_and_gossip(peer_id, &extra_direct_hints)?;
        let key: PenStreamPoolKey = (peer_id, service, allow_relay);

        let (cached_guard, had_dead_cached) = self.try_borrow_cached_slot(&key);
        if let Some(slot_guard) = cached_guard {
            return Ok(slot_guard.slot.conn.is_relayed());
        }

        let slot_guard = self
            .connect_single_flight(
                key,
                peer_addr,
                timeout,
                caller_deadline,
                had_dead_cached,
                &caller_cancel,
                &mut routes_rx,
            )
            .await?;
        Ok(slot_guard.slot.conn.is_relayed())
    }

    /// Opens a bound `ALPN_STREAM` bi-stream to `(peer_id, service, allow_relay)` bounded by
    /// `timeout`, mapping errors directly to [`ApiDialError`] for `dial.sock`.
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        peer_id: Ed25519PublicKey,
        service: String,
        allow_relay: bool,
        timeout: Duration,
        extra_direct_hints: Vec<SocketAddr>,
        caller_cancel: CancellationToken,
    ) -> Result<OpenedApiStream, ApiDialError> {
        self.open_stream_typed(
            peer_id,
            service,
            allow_relay,
            timeout,
            extra_direct_hints,
            caller_cancel,
        )
        .await
        .map_err(PenStreamError::into_api_dial_error)
    }

    /// Opens a bound `ALPN_STREAM` bi-stream to `(peer_id, service, allow_relay)` bounded by
    /// `timeout`, reusing a healthy pooled connection or connecting single-flight, and performing
    /// atomic TOCTOU-free revocation registration strictly before returning.
    pub(crate) async fn open_stream_typed(
        self: &Arc<Self>,
        peer_id: Ed25519PublicKey,
        service: String,
        allow_relay: bool,
        timeout: Duration,
        extra_direct_hints: Vec<SocketAddr>,
        caller_cancel: CancellationToken,
    ) -> Result<OpenedApiStream, PenStreamError> {
        self.check_sleep_wake_and_invalidate().await;
        let caller_deadline = tokio::time::Instant::now() + timeout;
        let mut routes_rx = self.routes_version.subscribe();

        let (_peer_addr, gossip_cbor) =
            self.resolve_peer_addr_and_gossip(peer_id, &extra_direct_hints)?;
        let preamble = build_stream_bind_preamble(&service, &gossip_cbor)
            .map_err(|err| PenStreamError::BadRequest(err.to_string()))?;

        let key: PenStreamPoolKey = (peer_id, service.clone(), allow_relay);

        // 1. Fast path: try an existing healthy cached QUIC connection for `(peer_id, service, allow_relay)`.
        let (cached_guard, mut had_dead_cached) = self.try_borrow_cached_slot(&key);
        if let Some(slot_guard) = cached_guard {
            let open_res = tokio::select! {
                biased;
                _ = caller_cancel.cancelled() => {
                    return Err(PenStreamError::Unavailable {
                        message: "stream dial cancelled".to_owned(),
                        retry_after_ms: None,
                    });
                }
                _ = self.pen_cancel.cancelled() => {
                    return Err(PenStreamError::LocalDenied("pen stopped or revoked".to_owned()));
                }
                _ = self.wait_until_peer_inactive(peer_id, &mut routes_rx) => {
                    return Err(PenStreamError::LocalDenied("peer is not an active host in this pen".to_owned()));
                }
                res = tokio::time::timeout_at(
                    caller_deadline,
                    slot_guard.slot.conn.open_bound_stream_typed(&preamble),
                ) => match res {
                    Ok(r) => r,
                    Err(_) => return Err(PenStreamError::Timeout("timed out opening stream".to_owned())),
                },
            };

            match open_res {
                Ok((mut send, mut recv)) => {
                    let direct_loss_cancel = slot_guard.slot.conn.direct_loss_token();
                    let Some((peer_cancel, peer_cancel_guard)) = self
                        .register_active_stream_if_authorized(
                            peer_id,
                            &caller_cancel,
                            &direct_loss_cancel,
                        )
                    else {
                        let _ = send.reset(VarInt::from_u32(POOL_STREAM_ABORT_CODE));
                        let _ = recv.stop(VarInt::from_u32(POOL_STREAM_ABORT_CODE));
                        return Err(PenStreamError::LocalDenied(
                            "peer is not an active host in this pen".to_owned(),
                        ));
                    };
                    let relayed = slot_guard.slot.conn.is_relayed();
                    return Ok(OpenedApiStream {
                        pen_slug: self.pen_slug.clone(),
                        group_id: self.group_id,
                        peer_id,
                        service: Some(service),
                        relayed,
                        send,
                        recv,
                        ephemeral_conn: None,
                        cancel: peer_cancel,
                        direct_loss_cancel,
                        _guard: Box::new(PoolStreamCompositeGuard {
                            _slot_guard: slot_guard,
                            _peer_cancel_guard: peer_cancel_guard,
                        }),
                    });
                }
                Err(StreamOpenError::Denied(_)) => {
                    // Uniform anti-oracle; keep healthy cached QUIC conn (`RT-2`).
                    return Err(PenStreamError::RemoteDenied);
                }
                Err(StreamOpenError::DirectLoss(_)) => {
                    self.evict_slot_if_same(&key, &slot_guard.slot, b"direct path lost");
                    drop(slot_guard);
                    had_dead_cached = true;
                }
                Err(StreamOpenError::Transport(_)) => {
                    self.evict_slot_if_same(&key, &slot_guard.slot, b"transport error");
                    drop(slot_guard);
                    had_dead_cached = true;
                }
            }
        }

        // 2. Connect path (single-flight, independent of caller timeout, 1 transparent reconnect
        //    if we just evicted a dead cached connection).
        let (peer_addr, gossip_cbor) =
            self.resolve_peer_addr_and_gossip(peer_id, &extra_direct_hints)?;
        let preamble = build_stream_bind_preamble(&service, &gossip_cbor)
            .map_err(|err| PenStreamError::BadRequest(err.to_string()))?;

        let slot_guard = self
            .connect_single_flight(
                key.clone(),
                peer_addr,
                timeout,
                caller_deadline,
                had_dead_cached,
                &caller_cancel,
                &mut routes_rx,
            )
            .await?;

        // 3. Open bound stream on the freshly connected QUIC connection.
        let open_res = tokio::select! {
            biased;
            _ = caller_cancel.cancelled() => {
                return Err(PenStreamError::Unavailable {
                    message: "stream dial cancelled".to_owned(),
                    retry_after_ms: None,
                });
            }
            _ = self.pen_cancel.cancelled() => {
                return Err(PenStreamError::LocalDenied("pen stopped or revoked".to_owned()));
            }
            _ = self.wait_until_peer_inactive(peer_id, &mut routes_rx) => {
                return Err(PenStreamError::LocalDenied("peer is not an active host in this pen".to_owned()));
            }
            res = tokio::time::timeout_at(
                caller_deadline,
                slot_guard.slot.conn.open_bound_stream_typed(&preamble),
            ) => match res {
                Ok(r) => r,
                Err(_) => return Err(PenStreamError::Timeout("timed out opening stream".to_owned())),
            },
        };

        match open_res {
            Ok((mut send, mut recv)) => {
                let direct_loss_cancel = slot_guard.slot.conn.direct_loss_token();
                let Some((peer_cancel, peer_cancel_guard)) = self
                    .register_active_stream_if_authorized(
                        peer_id,
                        &caller_cancel,
                        &direct_loss_cancel,
                    )
                else {
                    let _ = send.reset(VarInt::from_u32(POOL_STREAM_ABORT_CODE));
                    let _ = recv.stop(VarInt::from_u32(POOL_STREAM_ABORT_CODE));
                    self.evict_slot_if_same(&key, &slot_guard.slot, b"peer_revoked");
                    return Err(PenStreamError::LocalDenied(
                        "peer is not an active host in this pen".to_owned(),
                    ));
                };
                let relayed = slot_guard.slot.conn.is_relayed();
                Ok(OpenedApiStream {
                    pen_slug: self.pen_slug.clone(),
                    group_id: self.group_id,
                    peer_id,
                    service: Some(service),
                    relayed,
                    send,
                    recv,
                    ephemeral_conn: None,
                    cancel: peer_cancel,
                    direct_loss_cancel,
                    _guard: Box::new(PoolStreamCompositeGuard {
                        _slot_guard: slot_guard,
                        _peer_cancel_guard: peer_cancel_guard,
                    }),
                })
            }
            Err(StreamOpenError::Denied(_)) => Err(PenStreamError::RemoteDenied),
            Err(StreamOpenError::DirectLoss(msg)) => {
                self.evict_slot_if_same(&key, &slot_guard.slot, b"direct path lost");
                Err(PenStreamError::DirectRequired {
                    message: msg,
                    retry_after_ms: None,
                })
            }
            Err(StreamOpenError::Transport(msg)) => {
                self.evict_slot_if_same(&key, &slot_guard.slot, b"transport error");
                Err(PenStreamError::Unavailable {
                    message: msg,
                    retry_after_ms: None,
                })
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn cached_len(&self) -> usize {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[cfg(test)]
    fn active_peer_cancels_len(&self) -> usize {
        self.active_peer_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

/// Narrow production [`ApiStreamDialer`] holding only `Weak<DaemonInner>` and calling one narrow
/// in-memory `DaemonInner` helper (zero disk I/O, zero store lock, zero keychain).
pub(crate) struct DaemonApiStreamDialer {
    inner: Weak<DaemonInner>,
    config: DeveloperApiConfig,
}

impl DaemonApiStreamDialer {
    pub(crate) fn new(inner: Weak<DaemonInner>, config: DeveloperApiConfig) -> Self {
        Self { inner, config }
    }
}

fn map_ephemeral_dial_err(err: EphemeralDialError) -> ApiDialError {
    match err {
        EphemeralDialError::DirectRequired(m) => ApiDialError::direct_required(m),
        EphemeralDialError::Timeout(m) => ApiDialError::timeout(m),
        EphemeralDialError::Denied(_) => ApiDialError::remote_denied(),
        EphemeralDialError::Revoked(m) => ApiDialError::denied(m),
        EphemeralDialError::Unavailable(m) => ApiDialError::unavailable(m),
        EphemeralDialError::BadRequest(m) => ApiDialError::bad_request(m),
    }
}

impl ApiStreamDialer for DaemonApiStreamDialer {
    fn dial_stream<'a>(
        &'a self,
        params: ApiDialParams,
        server_cancel: CancellationToken,
    ) -> ApiBoxFuture<'a, Result<OpenedApiStream, ApiDialError>> {
        Box::pin(async move {
            let Some(inner) = self.inner.upgrade() else {
                return Err(ApiDialError::unavailable("daemon is shutting down"));
            };
            match params.target {
                ApiDialTarget::Service(service) => {
                    let (pool, extra_direct_hints) = inner
                        .resolve_api_dial_target(&params.pen, params.peer_id, &self.config)
                        .await?;
                    pool.open_stream(
                        params.peer_id,
                        service,
                        params.allow_relay,
                        params.timeout,
                        extra_direct_hints,
                        server_cancel,
                    )
                    .await
                }
                ApiDialTarget::Ephemeral(token) => {
                    let (gid, _slug, _router) = inner
                        .resolve_api_ephemeral_pen(&params.pen, &self.config)
                        .await?;
                    let opened = inner
                        .dial_ephemeral_stream(
                            gid,
                            params.peer_id,
                            token,
                            params.allow_relay,
                            params.timeout,
                            server_cancel,
                        )
                        .await
                        .map_err(map_ephemeral_dial_err)?;
                    let ephemeral_conn = opened._conn_guard.connection().clone();
                    Ok(OpenedApiStream {
                        pen_slug: opened.pen_slug,
                        group_id: opened.group_id,
                        peer_id: opened.peer_id,
                        service: None,
                        relayed: opened.relayed,
                        send: opened.send,
                        recv: opened.recv,
                        ephemeral_conn: Some(ephemeral_conn),
                        cancel: opened.cancel,
                        direct_loss_cancel: opened.direct_loss_cancel,
                        _guard: Box::new(opened._conn_guard),
                    })
                }
            }
        })
    }
}

/// Narrow production [`ApiEphemeralStreamHost`] holding only `Weak<DaemonInner>` (zero
/// disk I/O, zero store lock, zero keychain; preserves `#5608` and `RT-15`).
pub(crate) struct DaemonApiEphemeralStreamHost {
    inner: Weak<DaemonInner>,
    config: DeveloperApiConfig,
}

impl DaemonApiEphemeralStreamHost {
    pub(crate) fn new(inner: Weak<DaemonInner>, config: DeveloperApiConfig) -> Self {
        Self { inner, config }
    }
}

impl ApiEphemeralStreamHost for DaemonApiEphemeralStreamHost {
    fn register_ephemeral_listener<'a>(
        &'a self,
        params: ApiListenParams,
        server_cancel: CancellationToken,
    ) -> ApiBoxFuture<'a, Result<ApiRegisteredEphemeralListener, ApiDialError>> {
        Box::pin(async move {
            let Some(inner) = self.inner.upgrade() else {
                return Err(ApiDialError::unavailable("daemon is shutting down"));
            };
            let (gid, pen_slug, router) = inner
                .resolve_api_ephemeral_pen(&params.pen, &self.config)
                .await?;
            let allowed_set: HashSet<Ed25519PublicKey> = params.allowed_peers.into_iter().collect();
            let reg = router
                .register_ephemeral_listener(allowed_set, params.direct_only, params.ttl, 1)
                .map_err(|err| match err {
                    EphemeralRegisterError::InvalidParams(m) => ApiDialError::bad_request(m),
                    EphemeralRegisterError::PenCapReached
                    | EphemeralRegisterError::GlobalCapReached => {
                        ApiDialError::rate_limited(err.to_string(), 100)
                    }
                    EphemeralRegisterError::PenUnavailable(m) => ApiDialError::denied(m),
                    EphemeralRegisterError::Internal(m) => ApiDialError::unavailable(m),
                })?;

            let EphemeralListenerReceiver::Single(raw_rx) = reg.receiver else {
                return Err(ApiDialError::unavailable(
                    "unexpected listener receiver mode",
                ));
            };
            let (api_tx, api_rx) = tokio::sync::oneshot::channel();
            let listener_cancel = reg.cancel.clone();
            tokio::spawn(async move {
                let res = tokio::select! {
                    biased;
                    _ = server_cancel.cancelled() => Err(ApiDialError::unavailable("daemon shutting down")),
                    _ = listener_cancel.cancelled() => Err(ApiDialError::timeout("ephemeral listener expired or cancelled")),
                    got = raw_rx => match got {
                        Ok(acc) => Ok(AcceptedApiEphemeralStream {
                            peer_id: acc.remote_peer.peer_id,
                            handle: acc.remote_peer.handle,
                            device_name: acc.remote_peer.device_name,
                            member_id: acc.remote_peer.member_id,
                            relayed: acc.remote_peer.relayed,
                            conn: acc.conn.inner().clone(),
                            send: acc.send,
                            recv: acc.recv,
                            cancel: acc.cancel,
                            _guard: Box::new((acc.window_adjuster, acc._active_guard, acc.conn)),
                        }),
                        Err(_) => Err(ApiDialError::timeout("ephemeral listener expired or closed")),
                    },
                };
                let _ = api_tx.send(res);
            });

            Ok(ApiRegisteredEphemeralListener {
                pen_slug,
                group_id: gid,
                listener_id: hex::encode(reg.listener_id),
                token: reg.token,
                expires_at_unix: reg.expires_at_unix,
                accept_rx: api_rx,
                _guard: Box::new(reg.guard),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{ALPN_STREAM, Ed25519SecretKey};
    use hogman_net::endpoint::PenEndpointConfig;
    use hogman_net::stream::{StreamBindAck, StreamBindPreamble};

    async fn bind_loopback_ep(
        pen_id: [u8; 32],
        key_bytes: [u8; 32],
        alpns: Vec<Vec<u8>>,
    ) -> Arc<ManagedPenEndpoint> {
        hogman_net::ensure_crypto_provider();
        let mut cfg = PenEndpointConfig::new(pen_id, key_bytes, Vec::new());
        cfg.allow_relay_disabled = true;
        cfg.https_probes = false;
        cfg.alpns = alpns;
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        ManagedPenEndpoint::bind(cfg).await.expect("bind ep")
    }

    #[test]
    fn sleep_wake_detector_flags_wall_clock_jumps_over_threshold() {
        let mut det = SleepWakeDetector::new(Duration::from_secs(15));
        let t0_mono = det.last_mono;
        let t0_wall = det.last_wall;

        // Normal 5s tick -> no jump.
        assert!(!det.check_jumped(
            t0_mono + Duration::from_secs(5),
            t0_wall + Duration::from_secs(5),
        ));

        // Sleep/wake: monotonic moved 1s, wall-clock jumped 60s -> detected!
        assert!(det.check_jumped(
            t0_mono + Duration::from_secs(6),
            t0_wall + Duration::from_secs(65),
        ));

        // Subsequent normal tick -> no jump.
        assert!(!det.check_jumped(
            t0_mono + Duration::from_secs(11),
            t0_wall + Duration::from_secs(70),
        ));
    }

    #[tokio::test]
    async fn pen_stream_pool_lru_idle_eviction_never_evicts_busy_and_revocation_cancels_uncached() {
        let gid = GroupId::generate().unwrap();
        let client_sk = Ed25519SecretKey::generate().unwrap();
        let server_sk = Ed25519SecretKey::generate().unwrap();
        let client_pk = client_sk.public_key();
        let server_pk = server_sk.public_key();

        let server_ep = bind_loopback_ep(
            *gid.as_bytes(),
            *server_sk.as_bytes(),
            vec![ALPN_STREAM.to_vec()],
        )
        .await;
        let client_ep =
            bind_loopback_ep(*gid.as_bytes(), *client_sk.as_bytes(), Vec::new()).await;

        let srv_cancel = CancellationToken::new();
        let srv_cancel_bg = srv_cancel.clone();
        let srv_ep_bg = Arc::clone(&server_ep);
        let srv_task = tokio::spawn(async move {
            loop {
                let inc = tokio::select! {
                    biased;
                    _ = srv_cancel_bg.cancelled() => break,
                    acc = srv_ep_bg.endpoint().accept() => match acc {
                        Some(i) => i,
                        None => break,
                    }
                };
                let c_bg = srv_cancel_bg.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else {
                        return;
                    };
                    loop {
                        let bi = tokio::select! {
                            biased;
                            _ = c_bg.cancelled() => break,
                            res = conn.accept_bi() => match res {
                                Ok(pair) => pair,
                                Err(_) => break,
                            }
                        };
                        let (mut send, mut recv) = bi;
                        tokio::spawn(async move {
                            if StreamBindPreamble::read_from(&mut recv).await.is_ok()
                                && StreamBindAck::ok().write_to(&mut send).await.is_ok()
                            {
                                let _ = recv.read_to_end(1024).await;
                            }
                        });
                    }
                });
            }
        });

        let mut table = LivePenRouteTable::default();
        table.active_members.insert(client_pk);
        table.active_members.insert(server_pk);
        table.active_hosts.insert(server_pk);
        table.set_direct_addrs(server_pk, server_ep.bound_sockets());
        let routes = Arc::new(RwLock::new(table));
        let (routes_version, _rx) = watch::channel(0u64);
        let pen_cancel = CancellationToken::new();

        // Tiny pool cap of 2 to test LRU-idle eviction + uncached busy fallback!
        let pool = PenStreamPool::new_with_config(
            gid,
            "lab".to_owned(),
            client_pk,
            Arc::clone(&client_ep),
            Arc::clone(&routes),
            routes_version.clone(),
            pen_cancel.clone(),
            true,
            PenStreamPoolConfig {
                max_cached_conns: 2,
                idle_close_after: Duration::from_secs(60),
                idle_sweep_interval: Duration::from_secs(60),
                ..PenStreamPoolConfig::default()
            },
        );

        let server_cancel = CancellationToken::new();
        // Open 2 active streams on distinct services -> fills both cache slots (both BUSY).
        let s1 = pool
            .open_stream(
                server_pk,
                "svc-one".to_owned(),
                false,
                Duration::from_secs(5),
                Vec::new(),
                server_cancel.clone(),
            )
            .await
            .expect("open svc-one");
        let s2 = pool
            .open_stream(
                server_pk,
                "svc-two".to_owned(),
                false,
                Duration::from_secs(5),
                Vec::new(),
                server_cancel.clone(),
            )
            .await
            .expect("open svc-two");
        assert_eq!(pool.cached_len(), 2);

        // Open 3rd distinct service while BOTH cached slots are busy -> MUST NOT evict busy slots,
        // opens uncached one-shot connection registered in `active_peer_cancels`!
        let s3 = pool
            .open_stream(
                server_pk,
                "svc-three".to_owned(),
                false,
                Duration::from_secs(5),
                Vec::new(),
                server_cancel.clone(),
            )
            .await
            .expect("open svc-three uncached");
        assert_eq!(pool.cached_len(), 2, "busy slots must never be evicted");
        assert!(!s1.cancel.is_cancelled());
        assert!(!s2.cancel.is_cancelled());
        assert!(!s3.cancel.is_cancelled());
        assert_eq!(pool.active_peer_cancels_len(), 1);

        // Drop s1 so `svc-one` becomes idle; sleep/wake invalidation MUST evict idle `svc-one`
        // while keeping busy `svc-two` intact!
        drop(s1);
        let (base_mono, base_wall) = {
            let det = pool.sleep_detector.lock().unwrap();
            (det.last_mono, det.last_wall)
        };
        assert!(
            pool.check_sleep_wake_with_clock(
                base_mono + Duration::from_secs(1),
                base_wall + Duration::from_secs(60),
            )
            .await,
            "wall-clock jump > 15s must trigger sleep/wake invalidation"
        );
        assert_eq!(
            pool.cached_len(),
            1,
            "sleep/wake must evict idle svc-one while preserving busy svc-two"
        );
        assert!(
            !pool.has_healthy_cached_conn(&(server_pk, "svc-one".to_owned(), false)),
            "idle svc-one must be evicted on sleep/wake"
        );
        assert!(
            pool.has_healthy_cached_conn(&(server_pk, "svc-two".to_owned(), false)),
            "busy svc-two must survive sleep/wake"
        );

        // Open `svc-four` (fills second slot) then drop `s2` and open `svc-five` to verify
        // LRU-idle eviction picks idle `svc-two` while keeping busy `svc-four`.
        let s4 = pool
            .open_stream(
                server_pk,
                "svc-four".to_owned(),
                false,
                Duration::from_secs(5),
                Vec::new(),
                server_cancel.clone(),
            )
            .await
            .expect("open svc-four");
        assert_eq!(pool.cached_len(), 2);
        drop(s2);
        let s5 = pool
            .open_stream(
                server_pk,
                "svc-five".to_owned(),
                false,
                Duration::from_secs(5),
                Vec::new(),
                server_cancel.clone(),
            )
            .await
            .expect("open svc-five evicting idle svc-two");
        assert_eq!(pool.cached_len(), 2);

        // Now demote `server_pk` in `routes` and bump `routes_version`: ALL active streams
        // (BOTH cached `s4`, `s5` AND uncached one-shot `s3`!) MUST be cancelled immediately!
        routes.write().unwrap().active_hosts.remove(&server_pk);
        routes_version.send_modify(|v| *v = v.wrapping_add(1));

        tokio::time::timeout(Duration::from_secs(2), async {
            s3.cancel.cancelled().await;
            s4.cancel.cancelled().await;
            s5.cancel.cancelled().await;
        })
        .await
        .expect("revocation must immediately cancel both cached and uncached active streams");

        // Cached connections for revoked peer must also be drained.
        assert_eq!(pool.cached_len(), 0);

        drop((s3, s4, s5));
        pool.shutdown_all();
        srv_cancel.cancel();
        let _ = srv_task.await;
        client_ep.shutdown().await;
        server_ep.shutdown().await;
    }

    #[tokio::test]
    async fn pen_stream_pool_negative_backoff_caps_at_2000ms_and_waiter_cap_enforced() {
        let gid = GroupId::generate().unwrap();
        let client_sk = Ed25519SecretKey::generate().unwrap();
        let peer_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let client_ep =
            bind_loopback_ep(*gid.as_bytes(), *client_sk.as_bytes(), Vec::new()).await;

        let mut table = LivePenRouteTable::default();
        table.active_members.insert(client_sk.public_key());
        table.active_members.insert(peer_pk);
        table.active_hosts.insert(peer_pk);
        let routes = Arc::new(RwLock::new(table));
        let (routes_version, _rx) = watch::channel(0u64);
        let pen_cancel = CancellationToken::new();

        let pool = PenStreamPool::new_with_config(
            gid,
            "lab".to_owned(),
            client_sk.public_key(),
            Arc::clone(&client_ep),
            routes,
            routes_version,
            pen_cancel,
            true,
            PenStreamPoolConfig {
                max_connect_waiters_per_peer: 2,
                ..PenStreamPoolConfig::default()
            },
        );

        // 1. Negative-connect backoff progression: 250 -> 500 -> 1000 -> 2000 -> 2000 (capped!).
        for attempt in 1..=6u32 {
            pool.record_connect_failure(peer_pk, false, ApiDialErrorCode::Unavailable);
            let err = pool
                .check_negative_backoff(peer_pk, false)
                .expect_err("backoff must reject immediately after failure")
                .into_api_dial_error();
            assert_eq!(err.code, ApiDialErrorCode::Unavailable);
            let retry_ms = err
                .retry_after_ms
                .expect("backoff rejection must include retry_after_ms");
            assert!(
                (1..=API_DIAL_NEGATIVE_BACKOFF_MAX_MS).contains(&retry_ms),
                "attempt {attempt}: retry_after_ms={retry_ms} must be in 1..=2000"
            );
            if attempt >= 4 {
                assert!(
                    retry_ms > 1000 && retry_ms <= API_DIAL_NEGATIVE_BACKOFF_MAX_MS,
                    "attempt {attempt}: expected backoff capped at 2000ms, got {retry_ms}ms"
                );
            }
        }
        // Independent `allow_relay = true` key is unaffected by `allow_relay = false` backoff.
        assert!(pool.check_negative_backoff(peer_pk, true).is_ok());

        // 2. Per-peer connect waiter cap enforced fail-closed and released on drop.
        let w1 = pool.try_acquire_peer_waiter(peer_pk).expect("waiter 1");
        let w2 = pool.try_acquire_peer_waiter(peer_pk).expect("waiter 2");
        assert!(
            pool.try_acquire_peer_waiter(peer_pk).is_none(),
            "3rd waiter must be rejected when max_connect_waiters_per_peer == 2"
        );
        drop(w1);
        let w3 = pool
            .try_acquire_peer_waiter(peer_pk)
            .expect("slot freed after waiter drop");
        drop((w2, w3));

        pool.shutdown_all();
        client_ep.shutdown().await;
    }
}
