//! Daemon-owned per-pen inbound QUIC accept & ALPN demultiplexing router ([`PenInboundRouter`]).
//!
//! Architecture & security equivalence with [`hogman_hostd::HostdServer::run`]:
//! - Owns the single `endpoint.endpoint().accept()` loop and the single `endpoint.set_alpns(...)`
//!   writer for an active `RunningPen` on `DaemonInner`'s bounded 2-thread `inbound_runtime`.
//! - **Default-OFF posture**: on idle non-host (`is_host = false`) devices, `active_alpns == []`
//!   and any unsolicited incoming QUIC packet hits `incoming.refuse()` immediately before TLS/PQ/CBOR.
//! - Computes the live deterministic ALPN union atomically:
//!   `active_alpns = hosting_alpns ∪ ({ALPN_STREAM} if pen_eligible && !ephemeral_streams.is_empty())`
//!   (strictly empty whenever `!pen_eligible`).
//! - Enforces 100% security parity with `HostdServer::run`:
//!   1. `incoming.refuse()` immediately when `active_alpns.is_empty()` or when packet-1 ALPNs
//!      are visible and none match `active_alpns` (never accept-then-close for inactive ALPNs).
//!   2. Global per-pen `inbound_conn_sem` (`try_acquire_owned`) BEFORE spawning/accepting.
//!   3. Per-ALPN `ServerConfig`s (`ALPN_WEB`, `ALPN_STREAM`, `ALPN_REVOCATION_PUSH`) and cached
//!      2-packet PQ (`X25519MLKEM768`) union `ServerConfig` strictly clamped to
//!      `ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES` (`256 KiB`) with datagram receive buffers disabled
//!      unless `any_stream_allows_udp()` is `true`.
//!   4. Post-handshake ALPN re-check + zero hosting dispatch when embedded `HostdServer` is off.
//!   5. Ephemeral `ALPN_STREAM` peer-authenticated single-stream dispatch on both host and non-host
//!      devices (Layer-0 active member check, 256-bit CSPRNG token `blake3` + `ct_eq`, strict
//!      `allowed_peers`, direct-only barrier + `DirectPathGuard`, immediate revocation teardown).
//!   6. Lifecycle safety:
//!      - `hogman server disable` (`is_host: true -> false`) removes hosting ALPNs WITHOUT
//!        stopping `PenInboundRouter` or killing active ephemeral `ALPN_STREAM` connections.
//!      - `kick` (`RevokeDevice`) and `RotateOwner` immediately cancel active ephemeral
//!        connections and pending listeners.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use hogman_desktop_platform::ephemeral_stream::VerifiedRemotePeer;
use hogman_dag::{ALPN_STREAM, ALPN_WEB, Ed25519PublicKey, GroupId};
use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, HOSTD_CLOSE_CODE_REVOKED};
use hogman_hostd::{DEFAULT_MAX_INBOUND_CONNECTIONS, HostdServer};
use hogman_net::direct::{DirectLossReason, is_direct_selected, watch_direct_only};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::stream::{
    EphemeralStreamToken, StreamBindAck, StreamBindPreamble, StreamBindTarget,
    endpoint_default_transport_config, endpoint_stream_fallback_transport_config,
    enforce_stream_direct_only, server_stream_transport_config,
    spawn_stream_path_window_adjuster,
};
use hogman_net::transport::{IrohPeerConnection, NetRecvStream, NetSendStream};
use iroh::endpoint::VarInt;
use zeroize::Zeroizing;

use super::ephemeral_stream::{
    AcceptedEphemeralStream, ClaimedEphemeralDelivery, EPHEMERAL_ACCEPT_BI_TIMEOUT,
    EPHEMERAL_ACCEPT_CLAIM_TIMEOUT, EPHEMERAL_CLOSE_CODE_DISABLED,
    EPHEMERAL_DIRECT_BARRIER_TIMEOUT, EPHEMERAL_PREAMBLE_READ_TIMEOUT, EphemeralAbortOnDrop,
    EphemeralIncomingNotification, EphemeralListenerReceiver, EphemeralRegisterError,
    EphemeralStreamTable, MAX_CONCURRENT_EPHEMERAL_CONNS_PER_PEER, MAX_EPHEMERAL_LISTENERS_GLOBAL,
};
use super::hosting::SelfDialSlot;
use super::resolver::LivePenRouteTable;

/// Default global cap on concurrent inbound QUIC connections per pen (matches `HostdServer`).
pub const DEFAULT_PEN_MAX_INBOUND_CONNECTIONS: usize = DEFAULT_MAX_INBOUND_CONNECTIONS;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PqUnionCacheKey {
    alpns: Vec<Vec<u8>>,
    any_allow_relay: bool,
    any_allows_udp: bool,
    has_stream_listeners: bool,
}

#[derive(Debug)]
struct InboundRouterState {
    has_ephemeral_streams: bool,
    pen_eligible: bool,
    hosting_alpns: Vec<Vec<u8>>,
    active_alpns: Vec<Vec<u8>>,
    pq_union_cache: Option<(PqUnionCacheKey, Arc<iroh::endpoint::ServerConfig>)>,
}

impl InboundRouterState {
    fn compute_active_alpns(&self) -> Vec<Vec<u8>> {
        if !self.pen_eligible {
            return Vec::new();
        }
        let mut alpns = Vec::with_capacity(self.hosting_alpns.len() + 1);
        for proto in &self.hosting_alpns {
            if !alpns.iter().any(|existing| existing == proto) {
                alpns.push(proto.clone());
            }
        }
        if self.has_ephemeral_streams
            && !alpns.iter().any(|existing| existing.as_slice() == ALPN_STREAM)
        {
            alpns.push(ALPN_STREAM.to_vec());
        }
        alpns
    }
}

struct ActiveEphemeralConn {
    peer_pubkey: Ed25519PublicKey,
    conn: IrohPeerConnection,
    cancel: CancellationToken,
}

struct StreamServerConfigs {
    direct: Arc<iroh::endpoint::ServerConfig>,
    direct_udp: Arc<iroh::endpoint::ServerConfig>,
    relayed: Arc<iroh::endpoint::ServerConfig>,
    relayed_udp: Arc<iroh::endpoint::ServerConfig>,
}

impl StreamServerConfigs {
    fn build(endpoint: &ManagedPenEndpoint) -> Self {
        let ep = endpoint.endpoint();
        let make = |allow_relay: bool, allows_udp: bool| {
            Arc::new(
                ep.create_server_config_builder(vec![ALPN_STREAM.to_vec()])
                    .set_transport_config(server_stream_transport_config(allow_relay, allows_udp))
                    .build(),
            )
        };
        Self {
            direct: make(false, false),
            direct_udp: make(false, true),
            relayed: make(true, false),
            relayed_udp: make(true, true),
        }
    }

    fn select(&self, any_allow_relay: bool, any_allows_udp: bool) -> Arc<iroh::endpoint::ServerConfig> {
        match (any_allow_relay, any_allows_udp) {
            (false, false) => Arc::clone(&self.direct),
            (false, true) => Arc::clone(&self.direct_udp),
            (true, false) => Arc::clone(&self.relayed),
            (true, true) => Arc::clone(&self.relayed_udp),
        }
    }
}

/// RAII handle returned by [`PenInboundRouter::register_ephemeral_listener`].
///
/// Dropping this guard immediately unregisters the listener from `EphemeralStreamTable`,
/// cancels any unclaimed listener state, releases its daemon-wide permit, and removes
/// `ALPN_STREAM` from `active_alpns` if no other persistent or ephemeral stream listener remains.
pub struct EphemeralListenerGuard {
    router: Arc<PenInboundRouter>,
    listener_id: [u8; 16],
}

impl fmt::Debug for EphemeralListenerGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralListenerGuard")
            .field("group_id", &self.router.group_id.to_hex())
            .field("listener_id", &hex::encode(self.listener_id))
            .finish()
    }
}

impl Drop for EphemeralListenerGuard {
    fn drop(&mut self) {
        self.router.unregister_ephemeral_listener(self.listener_id);
    }
}

/// Full registration bundle returned by [`PenInboundRouter::register_ephemeral_listener`].
pub struct RegisteredEphemeralListener {
    pub listener_id: [u8; 16],
    pub token: EphemeralStreamToken,
    pub accept_secret: Option<Zeroizing<[u8; 32]>>,
    pub expires_at_unix: i64,
    pub cancel: CancellationToken,
    pub receiver: EphemeralListenerReceiver,
    pub guard: EphemeralListenerGuard,
}

impl fmt::Debug for RegisteredEphemeralListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredEphemeralListener")
            .field("listener_id", &hex::encode(self.listener_id))
            .field("token", &self.token)
            .field("has_accept_secret", &self.accept_secret.is_some())
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

struct ActiveEphemeralConnGuard {
    router: Arc<PenInboundRouter>,
    conn_id: u64,
    peer_pubkey: Ed25519PublicKey,
}

impl Drop for ActiveEphemeralConnGuard {
    fn drop(&mut self) {
        self.router.active_ephemeral_conns.remove(&self.conn_id);
        let mut per_peer = self
            .router
            .per_peer_ephemeral_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = per_peer.get_mut(&self.peer_pubkey) {
            if *count <= 1 {
                per_peer.remove(&self.peer_pubkey);
            } else {
                *count -= 1;
            }
        }
    }
}

struct PerPeerEphemeralCountOnlyGuard {
    router: Arc<PenInboundRouter>,
    peer_pubkey: Ed25519PublicKey,
    transferred: bool,
}

impl Drop for PerPeerEphemeralCountOnlyGuard {
    fn drop(&mut self) {
        if self.transferred {
            return;
        }
        let mut per_peer = self
            .router
            .per_peer_ephemeral_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = per_peer.get_mut(&self.peer_pubkey) {
            if *count <= 1 {
                per_peer.remove(&self.peer_pubkey);
            } else {
                *count -= 1;
            }
        }
    }
}

enum Packet1AlpnPeek {
    Matched(Vec<u8>),
    Unmatched,
    Unavailable,
}

/// Daemon-owned per-pen inbound QUIC accept & ALPN demultiplexing router.
pub struct PenInboundRouter {
    group_id: GroupId,
    local_device_pubkey: Ed25519PublicKey,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    host_slot: SelfDialSlot,
    state: Mutex<InboundRouterState>,
    stream_server_configs: StreamServerConfigs,
    ephemeral_streams: Arc<EphemeralStreamTable>,
    global_ephemeral_budget: Arc<Semaphore>,
    inbound_conn_sem: Arc<Semaphore>,
    max_inbound_connections: usize,
    active_ephemeral_conns: DashMap<u64, ActiveEphemeralConn>,
    per_peer_ephemeral_counts: Mutex<HashMap<Ed25519PublicKey, usize>>,
    next_ephemeral_conn_id: AtomicU64,
    host_changed_notify: Arc<Notify>,
    inbound_runtime: Option<tokio::runtime::Handle>,
    cancel: CancellationToken,
    loop_task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for PenInboundRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_alpns = self.active_alpns();
        f.debug_struct("PenInboundRouter")
            .field("group_id", &self.group_id.to_hex())
            .field("active_alpns_count", &active_alpns.len())
            .field("active_ephemeral_listeners", &self.ephemeral_streams.len())
            .field("active_ephemeral_conns", &self.active_ephemeral_conns.len())
            .field("max_inbound_connections", &self.max_inbound_connections)
            .finish()
    }
}

impl PenInboundRouter {
    /// Starts a new [`PenInboundRouter`] with a standalone daemon-wide ephemeral listener budget
    /// (convenience constructor for tests and single-pen harnesses).
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        group_id: GroupId,
        local_device_pubkey: Ed25519PublicKey,
        endpoint: Arc<ManagedPenEndpoint>,
        routes: Arc<RwLock<LivePenRouteTable>>,
        routes_version_rx: watch::Receiver<u64>,
        host_slot: SelfDialSlot,
        inbound_runtime: Option<tokio::runtime::Handle>,
        cancel: CancellationToken,
        max_inbound_connections: usize,
    ) -> Arc<Self> {
        Self::start_with_ephemeral_budget(
            group_id,
            local_device_pubkey,
            endpoint,
            routes,
            routes_version_rx,
            host_slot,
            inbound_runtime,
            cancel,
            max_inbound_connections,
            Arc::new(Semaphore::new(MAX_EPHEMERAL_LISTENERS_GLOBAL)),
        )
    }

    /// Starts a new [`PenInboundRouter`] owning `endpoint.endpoint().accept()` on
    /// `inbound_runtime` (or `Handle::current()` if `None`), sharing `global_ephemeral_budget`
    /// across all active pens in `DaemonInner`.
    ///
    /// Starts with `ephemeral_streams = []` and `hosting_alpns = []` ->
    /// `endpoint.set_alpns(Vec::new())` (strictly OFF by default).
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_ephemeral_budget(
        group_id: GroupId,
        local_device_pubkey: Ed25519PublicKey,
        endpoint: Arc<ManagedPenEndpoint>,
        routes: Arc<RwLock<LivePenRouteTable>>,
        routes_version_rx: watch::Receiver<u64>,
        host_slot: SelfDialSlot,
        inbound_runtime: Option<tokio::runtime::Handle>,
        cancel: CancellationToken,
        max_inbound_connections: usize,
        global_ephemeral_budget: Arc<Semaphore>,
    ) -> Arc<Self> {
        let max_conns = max_inbound_connections.max(1);
        let stream_server_configs = StreamServerConfigs::build(&endpoint);

        let (initial_members, initial_owner_epoch) = {
            let guard = routes.read().expect("route table lock poisoned");
            (guard.active_members.clone(), guard.owner_epoch)
        };
        let initial_eligible = initial_members.contains(&local_device_pubkey);

        let _ = endpoint.set_alpns(Vec::new());

        let router = Arc::new(Self {
            group_id,
            local_device_pubkey,
            endpoint,
            routes,
            host_slot,
            state: Mutex::new(InboundRouterState {
                has_ephemeral_streams: false,
                pen_eligible: initial_eligible,
                hosting_alpns: Vec::new(),
                active_alpns: Vec::new(),
                pq_union_cache: None,
            }),
            stream_server_configs,
            ephemeral_streams: Arc::new(EphemeralStreamTable::new()),
            global_ephemeral_budget,
            inbound_conn_sem: Arc::new(Semaphore::new(max_conns)),
            max_inbound_connections: max_conns,
            active_ephemeral_conns: DashMap::new(),
            per_peer_ephemeral_counts: Mutex::new(HashMap::new()),
            next_ephemeral_conn_id: AtomicU64::new(1),
            host_changed_notify: Arc::new(Notify::new()),
            inbound_runtime,
            cancel,
            loop_task: Mutex::new(None),
        });

        let task_router = Arc::clone(&router);
        let spawn_handle = router.runtime_handle();
        let handle = spawn_handle.spawn(async move {
            task_router
                .run_loop(routes_version_rx, initial_members, initial_owner_epoch)
                .await;
        });
        *router
            .loop_task
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
        router
    }

    fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.inbound_runtime
            .clone()
            .unwrap_or_else(tokio::runtime::Handle::current)
    }

    /// Returns the currently advertised ALPN union on this pen's endpoint.
    pub fn active_alpns(&self) -> Vec<Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_alpns
            .clone()
    }

    /// Returns the count of currently active ephemeral `ALPN_STREAM` listeners on this pen.
    pub fn active_ephemeral_listener_count(&self) -> usize {
        self.ephemeral_streams.len()
    }

    /// Returns the count of currently active inbound ephemeral `ALPN_STREAM` connections on this pen.
    pub fn active_ephemeral_connection_count(&self) -> usize {
        self.active_ephemeral_conns.len()
    }

    /// Registers a new ephemeral peer-authenticated `ALPN_STREAM` listener on this pen
    /// (works on non-host `is_host = false` devices!), immediately advertising `ALPN_STREAM`
    /// and returning an RAII [`RegisteredEphemeralListener`] whose drop unregisters & clears
    /// `ALPN_STREAM` if idle.
    pub fn register_ephemeral_listener(
        self: &Arc<Self>,
        allowed_peers: HashSet<Ed25519PublicKey>,
        direct_only: bool,
        ttl: Duration,
        max_connections: u8,
    ) -> Result<RegisteredEphemeralListener, EphemeralRegisterError> {
        if self.cancel.is_cancelled() {
            return Err(EphemeralRegisterError::PenUnavailable(
                "pen router is stopped".to_owned(),
            ));
        }
        let pen_eligible = {
            let guard = self.routes.read().expect("route table lock poisoned");
            guard.active_members.contains(&self.local_device_pubkey)
        };
        if !pen_eligible {
            return Err(EphemeralRegisterError::PenUnavailable(
                "local device is not an active member of this pen".to_owned(),
            ));
        }
        if allowed_peers.contains(&self.local_device_pubkey) && allowed_peers.len() == 1 {
            return Err(EphemeralRegisterError::InvalidParams(
                "ephemeral listener cannot allow only the local device".to_owned(),
            ));
        }

        let reg = self.ephemeral_streams.register(
            allowed_peers,
            direct_only,
            ttl,
            max_connections,
            &self.global_ephemeral_budget,
        )?;

        self.sync_ephemeral_alpns_now();

        // Spawn deterministic TTL reaper so idle expired listeners drop `ALPN_STREAM`
        // immediately when `expires_at` elapses even without further IPC traffic.
        let router_weak = Arc::downgrade(self);
        let listener_id = reg.listener_id;
        let cancel_tok = reg.cancel.clone();
        let router_cancel = self.cancel.clone();
        let expires_at = tokio::time::Instant::from_std(reg.expires_at);
        self.runtime_handle().spawn(async move {
            tokio::select! {
                biased;
                _ = cancel_tok.cancelled() => {}
                _ = router_cancel.cancelled() => {}
                _ = tokio::time::sleep_until(expires_at) => {
                    if let Some(router) = router_weak.upgrade() {
                        router.unregister_ephemeral_listener(listener_id);
                    }
                }
            }
        });

        Ok(RegisteredEphemeralListener {
            listener_id: reg.listener_id,
            token: reg.token,
            accept_secret: reg.accept_secret,
            expires_at_unix: reg.expires_at_unix,
            cancel: reg.cancel,
            receiver: reg.receiver,
            guard: EphemeralListenerGuard {
                router: Arc::clone(self),
                listener_id: reg.listener_id,
            },
        })
    }

    /// Claims a pending `max_connections > 1` ephemeral stream using `(listener_id, conn_id, accept_secret)`
    /// and promotes its QUIC receive window (`16 MiB` direct / `256 KiB` relayed).
    pub fn claim_ephemeral_accept(
        &self,
        listener_id: [u8; 16],
        conn_id: [u8; 16],
        accept_secret: &[u8; 32],
    ) -> Result<AcceptedEphemeralStream, &'static str> {
        let mut stream =
            self.ephemeral_streams
                .take_pending_claim(listener_id, conn_id, accept_secret)?;
        stream.promote_receive_window();
        Ok(stream)
    }

    /// Waits until all unclaimed pending multi-connection streams for `listener_id` have been
    /// claimed or expired.
    pub async fn wait_ephemeral_pending_claims_drained(&self, listener_id: [u8; 16]) {
        self.ephemeral_streams
            .wait_pending_claims_drained(listener_id)
            .await;
    }

    fn unregister_ephemeral_listener(&self, listener_id: [u8; 16]) {
        let _ = self.ephemeral_streams.unregister(listener_id);
        self.sync_ephemeral_alpns_now();
    }

    fn sync_ephemeral_alpns_now(&self) {
        let has_ephemeral = !self.ephemeral_streams.is_empty();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.has_ephemeral_streams = has_ephemeral;
        let _ = self.apply_alpns_locked(&mut st);
    }

    /// Returns the count of currently available global inbound QUIC connection permits.
    pub fn available_inbound_connection_permits(&self) -> usize {
        self.inbound_conn_sem.available_permits()
    }

    /// Attaches an active embedded [`HostdServer`] to this router, synchronously pushing the
    /// live `hosting_alpns ∪ ephemeral_stream_alpn` union onto `endpoint.set_alpns(...)` and
    /// waking the background loop to subscribe to `host.subscribe_hosting_alpns()`.
    pub fn attach_embedded_host(&self, host: Arc<HostdServer>, host_cancel: CancellationToken) {
        let hosting_alpns = host.desired_hosting_alpns();
        self.host_slot
            .store(Arc::new(Some((host, host_cancel))));
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.hosting_alpns = hosting_alpns;
            let _ = self.apply_alpns_locked(&mut st);
        }
        self.host_changed_notify.notify_one();
    }

    /// Detaches any embedded [`HostdServer`] and synchronously removes hosting ALPNs from
    /// `endpoint.set_alpns(...)` **WITHOUT** stopping `PenInboundRouter` or killing active
    /// `ALPN_SEND` connections (preserving `hogman server disable` continuity).
    pub fn clear_embedded_host(&self) {
        self.host_slot.store(Arc::new(None));
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.hosting_alpns.clear();
            let _ = self.apply_alpns_locked(&mut st);
        }
        self.host_changed_notify.notify_one();
    }

    /// Synchronously refreshes desired hosting ALPNs from the currently attached embedded
    /// [`HostdServer`] (if any) and applies the updated ALPN union to `endpoint.set_alpns(...)`.
    pub fn sync_hosting_alpns_now(&self) {
        let hosting_alpns = self.read_live_hosting_alpns();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.hosting_alpns = hosting_alpns;
        let _ = self.apply_alpns_locked(&mut st);
    }

    /// Synchronous best-effort shutdown (suitable for `Drop`).
    pub fn shutdown_sync(&self) {
        self.cancel.cancel();
        self.host_slot.store(Arc::new(None));
        self.ephemeral_streams.cancel_all();
        self.close_all_ephemeral_conns(HOSTD_CLOSE_CODE_REVOKED, b"pen router stopped");
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pen_eligible = false;
            st.has_ephemeral_streams = false;
            st.hosting_alpns.clear();
            st.active_alpns.clear();
            st.pq_union_cache = None;
            let _ = self.endpoint.set_alpns(Vec::new());
        }
        if let Ok(mut guard) = self.loop_task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }

    /// Graceful async shutdown closing all active ephemeral `ALPN_STREAM` connections,
    /// clearing ALPNs, and awaiting bounded termination of the accept loop.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        self.host_slot.store(Arc::new(None));
        self.ephemeral_streams.cancel_all();
        self.close_all_ephemeral_conns(HOSTD_CLOSE_CODE_REVOKED, b"pen router stopped");
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pen_eligible = false;
            st.has_ephemeral_streams = false;
            st.hosting_alpns.clear();
            st.active_alpns.clear();
            st.pq_union_cache = None;
            let _ = self.endpoint.set_alpns(Vec::new());
        }
        let task = self
            .loop_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut handle) = task
            && tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }

    fn read_live_hosting_alpns(&self) -> Vec<Vec<u8>> {
        let guard = self.host_slot.load();
        match guard.as_ref() {
            Some((host, host_cancel)) if !host_cancel.is_cancelled() => {
                host.desired_hosting_alpns()
            }
            _ => Vec::new(),
        }
    }

    fn apply_alpns_locked(&self, st: &mut InboundRouterState) -> hogman_net::Result<()> {
        let desired = if self.cancel.is_cancelled() {
            Vec::new()
        } else {
            st.compute_active_alpns()
        };
        if st.active_alpns != desired || self.endpoint.alpns() != desired {
            let res = self.endpoint.set_alpns(desired.clone());
            st.active_alpns = desired;
            st.pq_union_cache = None;
            return res;
        }
        Ok(())
    }

    fn close_ephemeral_conns_for_peer(&self, peer_pk: &Ed25519PublicKey, code: u32, reason: &[u8]) {
        for entry in self.active_ephemeral_conns.iter() {
            if &entry.value().peer_pubkey == peer_pk {
                entry.value().conn.close(code, reason);
                entry.value().cancel.cancel();
            }
        }
    }

    fn close_all_ephemeral_conns(&self, code: u32, reason: &[u8]) {
        for entry in self.active_ephemeral_conns.iter() {
            entry.value().conn.close(code, reason);
            entry.value().cancel.cancel();
        }
    }

    fn mark_pen_unavailable(&self, close_reason: &[u8]) {
        self.ephemeral_streams.cancel_all();
        self.close_all_ephemeral_conns(HOSTD_CLOSE_CODE_REVOKED, close_reason);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pen_eligible = false;
            st.has_ephemeral_streams = false;
            st.active_alpns.clear();
            st.pq_union_cache = None;
            let _ = self.endpoint.set_alpns(Vec::new());
        }
    }

    fn is_peer_authorized_in_routes(&self, peer_pk: &Ed25519PublicKey) -> bool {
        if *peer_pk == self.local_device_pubkey {
            return false;
        }
        let guard = self.routes.read().expect("route table lock poisoned");
        guard.active_members.contains(&self.local_device_pubkey)
            && guard.active_members.contains(peer_pk)
    }

    fn handle_authority_update(
        &self,
        prev_active_members: &mut HashSet<Ed25519PublicKey>,
        prev_owner_epoch: &mut u64,
    ) {
        let (new_active_members, new_owner_epoch) = {
            let guard = self.routes.read().expect("route table lock poisoned");
            (guard.active_members.clone(), guard.owner_epoch)
        };
        let now_eligible = new_active_members.contains(&self.local_device_pubkey);

        if !now_eligible {
            self.mark_pen_unavailable(b"pen unavailable");
        } else {
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.pen_eligible {
                    st.pen_eligible = true;
                    let _ = self.apply_alpns_locked(&mut st);
                }
            }

            // Collect peers removed from active_members (from prior snapshot OR live active conns).
            let mut revoked_peers: HashSet<Ed25519PublicKey> = prev_active_members
                .difference(&new_active_members)
                .copied()
                .collect();
            for entry in self.active_ephemeral_conns.iter() {
                let pk = entry.value().peer_pubkey;
                if !new_active_members.contains(&pk) {
                    revoked_peers.insert(pk);
                }
            }
            for peer_pk in revoked_peers {
                self.close_ephemeral_conns_for_peer(
                    &peer_pk,
                    HOSTD_CLOSE_CODE_REVOKED,
                    b"peer revoked from pen",
                );
            }

            if *prev_owner_epoch > 0 && new_owner_epoch > *prev_owner_epoch {
                self.ephemeral_streams.cancel_all();
                self.close_all_ephemeral_conns(HOSTD_CLOSE_CODE_REVOKED, b"owner rotated");
                self.sync_ephemeral_alpns_now();
            }
        }

        *prev_active_members = new_active_members;
        *prev_owner_epoch = new_owner_epoch;
    }

    async fn run_loop(
        self: Arc<Self>,
        mut routes_version_rx: watch::Receiver<u64>,
        mut prev_active_members: HashSet<Ed25519PublicKey>,
        mut prev_owner_epoch: u64,
    ) {
        let mut hosting_alpns_rx: Option<watch::Receiver<Vec<Vec<u8>>>> =
            self.subscribe_current_host_alpns();
        let spawn_rt = self.runtime_handle();

        loop {
            let incoming_opt = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                res = routes_version_rx.changed() => {
                    match res {
                        Ok(()) => {
                            self.handle_authority_update(&mut prev_active_members, &mut prev_owner_epoch);
                            continue;
                        }
                        Err(_) => {
                            warn!(
                                group_id = %self.group_id.to_hex(),
                                "authority route-table watch closed; failing closed and stopping inbound router"
                            );
                            self.mark_pen_unavailable(b"authority feed closed");
                            self.cancel.cancel();
                            break;
                        }
                    }
                }
                _ = self.host_changed_notify.notified() => {
                    hosting_alpns_rx = self.subscribe_current_host_alpns();
                    self.sync_hosting_alpns_now();
                    continue;
                }
                changed = wait_hosting_alpns_changed(&mut hosting_alpns_rx) => {
                    if changed {
                        self.sync_hosting_alpns_now();
                    } else {
                        hosting_alpns_rx = None;
                        self.sync_hosting_alpns_now();
                    }
                    continue;
                }
                inc = self.endpoint.endpoint().accept() => inc,
            };

            let Some(incoming) = incoming_opt else {
                break;
            };

            // Fast fail-closed reject BEFORE TLS/PQ/CBOR or spawning a task when ZERO ALPNs
            // are active (default non-host / send-disabled posture).
            if self.is_active_alpns_empty() {
                incoming.refuse();
                continue;
            }

            let Ok(conn_permit) = Arc::clone(&self.inbound_conn_sem).try_acquire_owned() else {
                warn!(
                    group_id = %self.group_id.to_hex(),
                    limit = self.max_inbound_connections,
                    "global inbound QUIC connection limit reached; refusing incoming connection"
                );
                incoming.refuse();
                continue;
            };

            let router = Arc::clone(&self);
            let conn_cancel = self.cancel.child_token();
            spawn_rt.spawn(async move {
                if conn_cancel.is_cancelled() {
                    incoming.refuse();
                    return;
                }
                let accepting = match router.accept_incoming_with_per_alpn_config(incoming) {
                    Ok(Some(acc)) => acc,
                    Ok(None) => return,
                    Err(err) => {
                        debug!(%err, "incoming QUIC accept setup failed");
                        return;
                    }
                };
                let conn = tokio::select! {
                    biased;
                    _ = conn_cancel.cancelled() => return,
                    res = accepting => match res {
                        Ok(c) => IrohPeerConnection::new(c),
                        Err(err) => {
                            debug!(%err, "incoming QUIC handshake failed");
                            return;
                        }
                    },
                };
                router
                    .dispatch_accepted_connection(conn, conn_cancel, conn_permit)
                    .await;
            });
        }

        // Cleanup on loop exit.
        self.ephemeral_streams.cancel_all();
        self.close_all_ephemeral_conns(HOSTD_CLOSE_CODE_REVOKED, b"pen router stopped");
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pen_eligible = false;
        st.has_ephemeral_streams = false;
        st.active_alpns.clear();
        st.pq_union_cache = None;
        let _ = self.endpoint.set_alpns(Vec::new());
    }

    fn subscribe_current_host_alpns(&self) -> Option<watch::Receiver<Vec<Vec<u8>>>> {
        let guard = self.host_slot.load();
        (**guard)
            .as_ref()
            .filter(|(_, cancel)| !cancel.is_cancelled())
            .map(|(host, _)| host.subscribe_hosting_alpns())
    }

    fn is_active_alpns_empty(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_alpns
            .is_empty()
    }

    fn get_or_build_pq_union_config(
        &self,
        active_alpns: &[Vec<u8>],
        any_allow_relay: bool,
        any_allows_udp: bool,
        has_stream_listeners: bool,
    ) -> Arc<iroh::endpoint::ServerConfig> {
        let key = PqUnionCacheKey {
            alpns: active_alpns.to_vec(),
            any_allow_relay,
            any_allows_udp,
            has_stream_listeners,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ref cached_key, ref cached_cfg)) = st.pq_union_cache
            && *cached_key == key
        {
            return Arc::clone(cached_cfg);
        }

        let transport_cfg = if any_allow_relay || any_allows_udp || has_stream_listeners {
            endpoint_stream_fallback_transport_config(any_allow_relay, any_allows_udp)
        } else {
            endpoint_default_transport_config()
        };

        let cfg = Arc::new(
            self.endpoint
                .endpoint()
                .create_server_config_builder(active_alpns.to_vec())
                .set_transport_config(transport_cfg)
                .build(),
        );
        st.pq_union_cache = Some((key, Arc::clone(&cfg)));
        cfg
    }

    fn accept_incoming_with_per_alpn_config(
        &self,
        incoming: iroh::endpoint::Incoming,
    ) -> std::result::Result<Option<iroh::endpoint::Accepting>, iroh::endpoint::ConnectionError>
    {
        let active_alpns = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active_alpns.clone()
        };
        if active_alpns.is_empty() {
            incoming.refuse();
            return Ok(None);
        }

        let peek = match incoming.decrypt() {
            Some(decrypted) => match decrypted.alpns() {
                Some(alpn_iter) => {
                    let mut offered = Vec::new();
                    let mut parse_ok = true;
                    for item in alpn_iter {
                        match item {
                            Ok(proto) => offered.push(proto),
                            Err(_) => {
                                parse_ok = false;
                                break;
                            }
                        }
                    }
                    if !parse_ok || offered.is_empty() {
                        Packet1AlpnPeek::Unavailable
                    } else if let Some(matched) = active_alpns
                        .iter()
                        .find(|srv| offered.iter().any(|cli| cli.as_ref() == srv.as_slice()))
                    {
                        Packet1AlpnPeek::Matched(matched.clone())
                    } else {
                        Packet1AlpnPeek::Unmatched
                    }
                }
                None => Packet1AlpnPeek::Unavailable,
            },
            None => Packet1AlpnPeek::Unavailable,
        };

        let host_guard = self.host_slot.load();
        let active_host = (**host_guard)
            .as_ref()
            .filter(|(h, c)| !c.is_cancelled() && !h.acl().is_stopped());

        match peek {
            Packet1AlpnPeek::Unmatched => {
                // Never accept-then-close for an inactive ALPN!
                incoming.refuse();
                Ok(None)
            }
            Packet1AlpnPeek::Matched(alpn) => {
                if alpn.as_slice() == ALPN_STREAM {
                    let host_has_stream = active_host.is_some_and(|(h, _)| {
                        h.desired_hosting_alpns()
                            .iter()
                            .any(|a| a.as_slice() == ALPN_STREAM)
                    });
                    let has_ephemeral = !self.ephemeral_streams.is_empty();
                    if !host_has_stream && !has_ephemeral {
                        incoming.refuse();
                        return Ok(None);
                    }
                    let any_allow_relay =
                        active_host.is_some_and(|(h, _)| h.any_stream_allows_relay())
                            || self.ephemeral_streams.any_allow_relay();
                    let any_allows_udp =
                        active_host.is_some_and(|(h, _)| h.any_stream_allows_udp());
                    let cfg = self
                        .stream_server_configs
                        .select(any_allow_relay, any_allows_udp);
                    incoming.accept_with(cfg).map(Some)
                } else if let Some((host, _)) = active_host
                    && let Some(cfg) = host.server_config_for_alpn(&alpn)
                {
                    incoming.accept_with(cfg).map(Some)
                } else {
                    incoming.refuse();
                    Ok(None)
                }
            }
            Packet1AlpnPeek::Unavailable => {
                // Multi-packet PQ ClientHello (`X25519MLKEM768`): accept using a cached
                // multi-ALPN union `ServerConfig` scoped strictly to `active_alpns` and
                // fail-closed to `256 KiB` initial connection `receive_window`.
                let any_allow_relay =
                    active_host.is_some_and(|(h, _)| h.any_stream_allows_relay())
                        || self.ephemeral_streams.any_allow_relay();
                let any_allows_udp =
                    active_host.is_some_and(|(h, _)| h.any_stream_allows_udp());
                let has_stream_listeners =
                    active_host.is_some_and(|(h, _)| h.has_stream_listeners())
                        || !self.ephemeral_streams.is_empty();
                let union_cfg = self.get_or_build_pq_union_config(
                    &active_alpns,
                    any_allow_relay,
                    any_allows_udp,
                    has_stream_listeners,
                );
                incoming.accept_with(union_cfg).map(Some)
            }
        }
    }

    async fn dispatch_accepted_connection(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        cancel: CancellationToken,
        conn_permit: OwnedSemaphorePermit,
    ) {
        if cancel.is_cancelled() {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"router stopped");
            return;
        }
        let alpn = conn.alpn().to_vec();
        let alpn_is_active = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active_alpns.iter().any(|allowed| allowed == &alpn)
        };
        if !alpn_is_active {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"alpn disabled");
            return;
        }

        match alpn.as_slice() {
            ALPN_WEB | ALPN_REVOCATION_PUSH => {
                let _conn_permit = conn_permit;
                let host_opt = {
                    let guard = self.host_slot.load();
                    (**guard).clone()
                };
                let Some((host, host_cancel)) = host_opt else {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"hosting disabled");
                    return;
                };
                if host_cancel.is_cancelled() || host.acl().is_stopped() {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"hosting stopped");
                    return;
                }
                if !host
                    .desired_hosting_alpns()
                    .iter()
                    .any(|allowed| allowed == &alpn)
                {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"alpn disabled");
                    return;
                }
                let routed_cancel = host_cancel.child_token();
                host.dispatch_routed_connection(conn, routed_cancel).await;
            }
            ALPN_STREAM => {
                self.dispatch_stream_connection(conn, cancel, conn_permit)
                    .await;
            }
            other => {
                warn!(
                    alpn = %String::from_utf8_lossy(other),
                    "rejecting inbound connection with unsupported ALPN"
                );
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"unsupported ALPN");
            }
        }
    }

    async fn dispatch_stream_connection(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        router_cancel: CancellationToken,
        conn_permit: OwnedSemaphorePermit,
    ) {
        let has_ephemeral = !self.ephemeral_streams.is_empty();
        let host_opt = {
            let guard = self.host_slot.load();
            (**guard).clone().filter(|(h, c)| {
                !c.is_cancelled()
                    && !h.acl().is_stopped()
                    && h.desired_hosting_alpns()
                        .iter()
                        .any(|allowed| allowed.as_slice() == ALPN_STREAM)
            })
        };

        // 1. Fast path: zero ephemeral listeners active -> route directly to HostdServer.
        if !has_ephemeral {
            let Some((host, host_cancel)) = host_opt else {
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"alpn disabled");
                return;
            };
            let routed_cancel = host_cancel.child_token();
            host.dispatch_routed_connection(conn, routed_cancel).await;
            return;
        }

        // 2. Ephemeral-only OR mixed persistent host + ephemeral:
        //    Verify Layer-0 active membership first (no `is_host` check!), enforce bounded
        //    `5 s` `accept_bi` + `5 s` preamble timeout while connection stays clamped at
        //    fail-closed `256 KiB` initial receive window.
        let peer_pk = Ed25519PublicKey(conn.remote_peer_id());
        if !self.is_peer_authorized_in_routes(&peer_pk) {
            debug!(
                group_id = %self.group_id.to_hex(),
                peer = %hex::encode(peer_pk.as_bytes()),
                "rejecting ALPN_STREAM connection from unauthorized or revoked peer"
            );
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"peer not authorized");
            return;
        }

        let accept_res = tokio::select! {
            biased;
            _ = router_cancel.cancelled() => {
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"router stopped");
                return;
            }
            res = tokio::time::timeout(EPHEMERAL_ACCEPT_BI_TIMEOUT, conn.accept_bi()) => res,
        };
        let (mut send, mut recv) = match accept_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                debug!(%err, "ALPN_STREAM accept_bi ended before first preamble");
                return;
            }
            Err(_) => {
                debug!("ALPN_STREAM accept_bi timed out waiting for first preamble");
                conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"preamble timeout");
                return;
            }
        };

        let preamble_res = tokio::select! {
            biased;
            _ = router_cancel.cancelled() => {
                send_uniform_denied_and_close(&conn, &mut send, &mut recv).await;
                return;
            }
            res = StreamBindPreamble::read_from_with_timeout(
                &mut recv,
                EPHEMERAL_PREAMBLE_READ_TIMEOUT,
            ) => res,
        };
        let preamble = match preamble_res {
            Ok(p) => p,
            Err(err) => {
                debug!(%err, "ALPN_STREAM first preamble rejected fail-closed");
                send_uniform_denied_and_close(&conn, &mut send, &mut recv).await;
                return;
            }
        };

        match preamble.target {
            StreamBindTarget::Named(_) => {
                // Mixed host + ephemeral: hand `(conn, send, recv, preamble)` to HostdServer.
                // Ephemeral-only (non-host): reject uniformly with StreamBindAck::denied().
                let Some((host, host_cancel)) = host_opt else {
                    send_uniform_denied_and_close(&conn, &mut send, &mut recv).await;
                    return;
                };
                if host_cancel.is_cancelled() || host.acl().is_stopped() {
                    send_uniform_denied_and_close(&conn, &mut send, &mut recv).await;
                    return;
                }
                let routed_cancel = host_cancel.child_token();
                host.dispatch_routed_stream_with_first_preamble(
                    conn,
                    send,
                    recv,
                    preamble,
                    routed_cancel,
                )
                .await;
            }
            StreamBindTarget::Ephemeral(token) => {
                // Connection is now immutably bound to this single ephemeral bi-stream.
                self.dispatch_ephemeral_bi_stream(
                    conn,
                    peer_pk,
                    send,
                    recv,
                    token,
                    router_cancel,
                    conn_permit,
                )
                .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_ephemeral_bi_stream(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        peer_pk: Ed25519PublicKey,
        mut send: NetSendStream,
        mut recv: NetRecvStream,
        token: EphemeralStreamToken,
        router_cancel: CancellationToken,
        conn_permit: OwnedSemaphorePermit,
    ) {
        // 1. Per-peer inbound ephemeral connection cap (8) BEFORE claiming token.
        let peer_cap_reached = {
            let mut per_peer = self
                .per_peer_ephemeral_counts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let count = per_peer.entry(peer_pk).or_insert(0);
            if *count >= MAX_CONCURRENT_EPHEMERAL_CONNS_PER_PEER {
                true
            } else {
                *count += 1;
                false
            }
        };
        if peer_cap_reached {
            warn!(
                group_id = %self.group_id.to_hex(),
                peer = %hex::encode(peer_pk.as_bytes()),
                limit = MAX_CONCURRENT_EPHEMERAL_CONNS_PER_PEER,
                "per-peer inbound ephemeral ALPN_STREAM connection cap reached"
            );
            send_uniform_denied_and_close(&conn, &mut send, &mut recv).await;
            return;
        }
        let mut pre_reg_count_guard = PerPeerEphemeralCountOnlyGuard {
            router: Arc::clone(self),
            peer_pubkey: peer_pk,
            transferred: false,
        };

        // 2. Atomically validate token (`blake3` + `ct_eq`), `!expired`, `allowed_peers`,
        //    and consume slot BEFORE ack (removing single-use entry immediately).
        let Some(claimed) = self.ephemeral_streams.claim_inbound_slot(&token, &peer_pk) else {
            send_uniform_denied_and_close(&conn, &mut send, &mut recv).await;
            return;
        };
        if claimed.table_became_empty_or_removed {
            self.sync_ephemeral_alpns_now();
        }

        // 3. Register in `active_ephemeral_conns` BEFORE re-checking Layer-0 `active_members`
        //    and BEFORE `enforce_stream_direct_only(5 s)` (race-free revocation!).
        let conn_id = self.next_ephemeral_conn_id.fetch_add(1, Ordering::Relaxed);
        let eph_cancel = router_cancel.child_token();
        self.active_ephemeral_conns.insert(
            conn_id,
            ActiveEphemeralConn {
                peer_pubkey: peer_pk,
                conn: conn.clone(),
                cancel: eph_cancel.clone(),
            },
        );
        pre_reg_count_guard.transferred = true;
        drop(pre_reg_count_guard);
        let active_guard = ActiveEphemeralConnGuard {
            router: Arc::clone(self),
            conn_id,
            peer_pubkey: peer_pk,
        };

        if eph_cancel.is_cancelled()
            || claimed.listener_cancel.is_cancelled()
            || !self.is_peer_authorized_in_routes(&peer_pk)
        {
            send_uniform_denied_and_close(&conn, &mut send, &mut recv).await;
            return;
        }

        // 4. Enforce direct-only barrier + DirectPathGuard BEFORE ack & window promotion.
        let mut _direct_watch_guard: Option<EphemeralAbortOnDrop> = None;
        if claimed.direct_only {
            let barrier = tokio::select! {
                biased;
                _ = eph_cancel.cancelled() => {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"ephemeral cancelled");
                    return;
                }
                _ = claimed.listener_cancel.cancelled() => {
                    conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"listener cancelled");
                    return;
                }
                res = enforce_stream_direct_only(conn.inner(), EPHEMERAL_DIRECT_BARRIER_TIMEOUT) => res,
            };
            if let Err(err) = barrier {
                debug!(
                    group_id = %self.group_id.to_hex(),
                    peer = %hex::encode(peer_pk.as_bytes()),
                    %err,
                    "ephemeral ALPN_STREAM failed direct-only barrier"
                );
                return;
            }
            let direct_guard = watch_direct_only(conn.inner().clone());
            if !is_direct_selected(conn.inner()) {
                conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"direct path required");
                return;
            }
            let (loss_rx, watch_abort) = direct_guard.into_parts();
            let loss_cancel = eph_cancel.clone();
            let loss_conn = conn.clone();
            let watch_task = self.runtime_handle().spawn(async move {
                let _inner_abort = EphemeralAbortOnDrop(watch_abort);
                let _reason: Result<DirectLossReason, _> = loss_rx.await;
                loss_cancel.cancel();
                loss_conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"direct path lost");
            });
            _direct_watch_guard = Some(EphemeralAbortOnDrop(watch_task.abort_handle()));
        }

        // 5. Re-check Layer-0 authorization after direct barrier (closes mid-barrier kick TOCTOU).
        if eph_cancel.is_cancelled() || !self.is_peer_authorized_in_routes(&peer_pk) {
            send_uniform_denied_and_close(&conn, &mut send, &mut recv).await;
            return;
        }

        // 5b. For `direct_only` ephemeral listeners, pin `send` strictly to the selected direct IP
        //     path (`StreamAffinity::Sticky(direct_path_id)`) BEFORE writing `StreamBindAck::ok()`
        //     in both `Single` and `Multi` delivery modes.
        if claimed.direct_only
            && let Err(err) =
                crate::stream_forward::pin_daemon_net_send_to_direct_path(&conn, &send)
        {
            debug!(
                group_id = %self.group_id.to_hex(),
                peer = %hex::encode(peer_pk.as_bytes()),
                %err,
                "ephemeral ALPN_STREAM direct-only send stream pin failed; closing"
            );
            let _ = send.reset(EPHEMERAL_CLOSE_CODE_DISABLED);
            let _ = recv.stop(EPHEMERAL_CLOSE_CODE_DISABLED);
            conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"direct path required");
            return;
        }

        // 6. Resolve VerifiedRemotePeer from in-memory LivePenRouteTable.
        let relayed = !is_direct_selected(conn.inner());
        let remote_peer: VerifiedRemotePeer = {
            let tbl = self.routes.read().expect("route table lock poisoned");
            tbl.lookup_verified_peer(peer_pk, relayed)
        };

        // 7. Deliver to local IPC listener.
        let raw_send = send.into_inner();
        let raw_recv = recv.into_inner();
        struct CompositeEphemeralGuard {
            _active: ActiveEphemeralConnGuard,
            _direct_watch: Option<EphemeralAbortOnDrop>,
            _conn_permit: OwnedSemaphorePermit,
        }
        let composite_guard = Box::new(CompositeEphemeralGuard {
            _active: active_guard,
            _direct_watch: _direct_watch_guard,
            _conn_permit: conn_permit,
        });

        match claimed.delivery {
            ClaimedEphemeralDelivery::Single(oneshot_tx) => {
                if oneshot_tx.is_closed() {
                    let mut s = raw_send;
                    let mut r = raw_recv;
                    let _ = StreamBindAck::denied().write_to(&mut s).await;
                    let _ = s.finish();
                    let _ = r.stop(VarInt::from_u32(1));
                    conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"listener closed");
                    return;
                }
                // Promote receive window (`16 MiB` direct / `256 KiB` relayed) right before ok ack!
                let adjuster = EphemeralAbortOnDrop(spawn_stream_path_window_adjuster(
                    conn.inner().clone(),
                ));
                let mut s = raw_send;
                if let Err(err) = StreamBindAck::ok().write_to(&mut s).await {
                    debug!(%err, "failed writing ephemeral ALPN_STREAM ok ack");
                    conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"ack write failed");
                    return;
                }
                let accepted = AcceptedEphemeralStream {
                    remote_peer,
                    conn: conn.clone(),
                    send: s,
                    recv: raw_recv,
                    cancel: eph_cancel,
                    window_adjuster: Some(adjuster),
                    _active_guard: composite_guard,
                };
                if let Err(undelivered) = oneshot_tx.send(accepted) {
                    undelivered.abort_stream();
                }
            }
            ClaimedEphemeralDelivery::Multi {
                listener_id,
                notify_tx,
            } => {
                let Ok(pending_conn_id) = EphemeralStreamTable::generate_conn_id() else {
                    conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"rng error");
                    return;
                };
                let mut s = raw_send;
                if let Err(err) = StreamBindAck::ok().write_to(&mut s).await {
                    debug!(%err, "failed writing multi ephemeral ALPN_STREAM ok ack");
                    conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"ack write failed");
                    return;
                }
                // Keep rx window at 256 KiB until `ephemeral_stream_accept` claims it within 10 s!
                let accepted = AcceptedEphemeralStream {
                    remote_peer: remote_peer.clone(),
                    conn: conn.clone(),
                    send: s,
                    recv: raw_recv,
                    cancel: eph_cancel,
                    window_adjuster: None,
                    _active_guard: composite_guard,
                };
                if !self
                    .ephemeral_streams
                    .insert_pending_claim(listener_id, pending_conn_id, accepted)
                {
                    return;
                }
                if notify_tx
                    .send(EphemeralIncomingNotification {
                        conn_id: pending_conn_id,
                        remote_peer,
                    })
                    .await
                    .is_err()
                {
                    self.ephemeral_streams
                        .expire_pending_claim(listener_id, pending_conn_id);
                    return;
                }

                // Enforce 10 s claim timeout so unclaimed pending streams cannot linger.
                let table_bg = Arc::clone(&self.ephemeral_streams);
                self.runtime_handle().spawn(async move {
                    tokio::time::sleep(EPHEMERAL_ACCEPT_CLAIM_TIMEOUT).await;
                    table_bg.expire_pending_claim(listener_id, pending_conn_id);
                });
            }
        }
    }
}

async fn send_uniform_denied_and_close(
    conn: &IrohPeerConnection,
    send: &mut NetSendStream,
    recv: &mut NetRecvStream,
) {
    let _ = StreamBindAck::denied().write_to(send).await;
    let _ = send.finish();
    let _ = recv.stop(1);
    // Allow peer a brief moment to read the uniform StreamBindAck::Denied frame before
    // tearing down the QUIC connection so CONNECTION_CLOSE doesn't race the ack frame.
    let _ = tokio::time::timeout(Duration::from_millis(500), conn.inner().closed()).await;
    conn.close(EPHEMERAL_CLOSE_CODE_DISABLED, b"stream denied");
}

async fn wait_hosting_alpns_changed(
    rx_opt: &mut Option<watch::Receiver<Vec<Vec<u8>>>>,
) -> bool {
    match rx_opt.as_mut() {
        Some(rx) => rx.changed().await.is_ok(),
        None => std::future::pending::<bool>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::VerifiedAuthorityRoutes;
    use crate::stream_forward::direct_pin_test_hooks;
    use arc_swap::ArcSwap;
    use hogman_dag::test_support::DagFixture;
    use hogman_net::direct::selected_direct_path_id;
    use hogman_net::endpoint::{CaRootMode, PenEndpointConfig};
    use hogman_net::stream::{connect_stream_direct, exchange_stream_bind};

    async fn bind_loopback_ep(
        group_id: GroupId,
        sk: &hogman_dag::Ed25519SecretKey,
    ) -> Arc<ManagedPenEndpoint> {
        let mut cfg = PenEndpointConfig::new(*group_id.as_bytes(), *sk.as_bytes(), Vec::new());
        cfg.allow_relay_disabled = true;
        cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cfg.alpns = Vec::new();
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        ManagedPenEndpoint::bind(cfg).await.unwrap()
    }

    #[tokio::test]
    async fn t51_ephemeral_inbound_router_n10_pins_direct_only_send_half_and_fails_closed_while_relayed_unpinned()
    {
        hogman_net::ensure_crypto_provider();
        let mut fx = DagFixture::new_pen_with_options("t51n10", false, false);
        let client_dev = fx.add_device(false);
        let client_pk = client_dev.sk.public_key();
        let recv_pk = fx.initial_device_sk.public_key();

        let recv_ep = bind_loopback_ep(fx.group_id, &fx.initial_device_sk).await;
        let client_ep = bind_loopback_ep(fx.group_id, &client_dev.sk).await;

        let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
            Vec::new(),
            Vec::new(),
            VerifiedAuthorityRoutes::from_authority_state(&fx.state),
            HashMap::new(),
        )));
        let (_routes_tx, routes_rx) = watch::channel(0u64);
        let host_slot: SelfDialSlot = Arc::new(ArcSwap::from_pointee(None));
        let router = PenInboundRouter::start(
            fx.group_id,
            recv_pk,
            Arc::clone(&recv_ep),
            routes,
            routes_rx,
            host_slot,
            None,
            CancellationToken::new(),
            8,
        );
        let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();

        // 1. Direct-only ephemeral listener (`direct_only = true`, hogman send data direction):
        //    router MUST pin server send half before StreamBindAck::ok() and deliver payload.
        let reg_direct = router
            .register_ephemeral_listener(HashSet::from([client_pk]), true, Duration::from_secs(30), 1)
            .expect("register direct_only ephemeral listener");
        let EphemeralListenerReceiver::Single(accept_rx_direct) = reg_direct.receiver else {
            panic!("expected Single receiver for max_connections=1");
        };

        let (cli_conn_d, _cli_guard_d) =
            connect_stream_direct(client_ep.endpoint(), recv_addr.clone(), Duration::from_secs(5))
                .await
                .expect("client direct connect for direct_only ephemeral");
        let (mut cli_send_d, mut cli_recv_d) = cli_conn_d.open_bi().await.unwrap();
        let ack_d = exchange_stream_bind(
            &mut cli_send_d,
            &mut cli_recv_d,
            &StreamBindPreamble::new_ephemeral(reg_direct.token.clone()),
        )
        .await
        .expect("direct_only ephemeral bind must succeed");
        assert!(ack_d.is_ok());

        let mut accepted_d = tokio::time::timeout(Duration::from_secs(5), accept_rx_direct)
            .await
            .expect("ephemeral accept timeout")
            .expect("ephemeral accepted");
        let srv_conn_d_id = accepted_d.conn.inner().stable_id();
        let srv_send_d_id = u64::from(accepted_d.send.id());
        let expected_srv_path_id = selected_direct_path_id(accepted_d.conn.inner())
            .expect("server ephemeral conn must have direct PathId");

        let srv_pins_d = direct_pin_test_hooks::pins_for_conn(srv_conn_d_id, client_pk.0);
        assert_eq!(
            srv_pins_d.len(),
            1,
            "N10: direct_only ephemeral router must record exactly 1 server send-half pin, got {srv_pins_d:?}"
        );
        assert_eq!(srv_pins_d[0].conn_stable_id, srv_conn_d_id);
        assert_eq!(srv_pins_d[0].remote_peer_id, client_pk.0);
        assert_eq!(srv_pins_d[0].stream_id, srv_send_d_id);
        assert_eq!(srv_pins_d[0].path_id, expected_srv_path_id);

        accepted_d
            .send
            .write_all(b"n10-ephemeral-file-bytes")
            .await
            .unwrap();
        accepted_d.send.finish().unwrap();
        let got_d = cli_recv_d.read_to_end(1024).await.unwrap();
        assert_eq!(got_d, b"n10-ephemeral-file-bytes");

        cli_conn_d.close(VarInt::from_u32(0), b"done");
        drop(accepted_d);
        drop(reg_direct.guard);

        // 2. Direct-only fail-closed check: forcing pin failure for this client's server conn
        //    MUST reset/stop stream and close connection with EPHEMERAL_CLOSE_CODE_DISABLED,
        //    never writing StreamBindAck::ok() or delivering to the listener!
        let reg_fail = router
            .register_ephemeral_listener(HashSet::from([client_pk]), true, Duration::from_secs(30), 1)
            .expect("register second direct_only ephemeral listener");
        let EphemeralListenerReceiver::Single(mut accept_rx_fail) = reg_fail.receiver else {
            panic!("expected Single receiver");
        };
        {
            let _fail_guard = direct_pin_test_hooks::ForcePinFailGuard::for_remote_peer(client_pk.0);
            let (cli_conn_f, _cli_guard_f) = connect_stream_direct(
                client_ep.endpoint(),
                recv_addr.clone(),
                Duration::from_secs(5),
            )
            .await
            .expect("client direct connect for fail-closed ephemeral");
            let (mut cli_send_f, mut cli_recv_f) = cli_conn_f.open_bi().await.unwrap();
            let bind_err = exchange_stream_bind(
                &mut cli_send_f,
                &mut cli_recv_f,
                &StreamBindPreamble::new_ephemeral(reg_fail.token.clone()),
            )
            .await
            .expect_err("N10: forced direct-pin failure must fail closed without ack");
            assert!(!bind_err.to_string().is_empty());

            let close_err = tokio::time::timeout(Duration::from_secs(3), cli_conn_f.closed())
                .await
                .expect("router must close conn on forced direct-pin failure");
            assert!(
                matches!(
                    close_err,
                    iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                        if c.error_code == VarInt::from_u32(EPHEMERAL_CLOSE_CODE_DISABLED)
                ),
                "N10: expected EPHEMERAL_CLOSE_CODE_DISABLED close, got {close_err:?}"
            );
            assert!(
                accept_rx_fail.try_recv().is_err(),
                "N10: failed direct-pin ephemeral stream must never be delivered to listener"
            );
        }
        drop(reg_fail.guard);

        // 3. Relay-allowed ephemeral counterfactual (`direct_only = false`):
        //    records 0 server send-half pins and still succeeds even when ForcePinFailGuard is armed!
        let reg_relayed = router
            .register_ephemeral_listener(
                HashSet::from([client_pk]),
                false,
                Duration::from_secs(30),
                1,
            )
            .expect("register direct_only=false ephemeral listener");
        let EphemeralListenerReceiver::Single(accept_rx_relayed) = reg_relayed.receiver else {
            panic!("expected Single receiver");
        };
        let _relayed_guard =
            direct_pin_test_hooks::ForcePinFailGuard::for_remote_peer(client_pk.0);
        let (cli_conn_r, _cli_guard_r) =
            connect_stream_direct(client_ep.endpoint(), recv_addr, Duration::from_secs(5))
                .await
                .expect("client connect for direct_only=false ephemeral");
        let (mut cli_send_r, mut cli_recv_r) = cli_conn_r.open_bi().await.unwrap();
        let ack_r = exchange_stream_bind(
            &mut cli_send_r,
            &mut cli_recv_r,
            &StreamBindPreamble::new_ephemeral(reg_relayed.token.clone()),
        )
        .await
        .expect("direct_only=false ephemeral bind must succeed without pinning");
        assert!(ack_r.is_ok());

        let mut accepted_r = tokio::time::timeout(Duration::from_secs(5), accept_rx_relayed)
            .await
            .expect("relayed ephemeral accept timeout")
            .expect("relayed ephemeral accepted");
        let srv_conn_r_id = accepted_r.conn.inner().stable_id();
        assert!(
            direct_pin_test_hooks::pins_for_conn(srv_conn_r_id, client_pk.0).is_empty(),
            "N10: direct_only=false ephemeral router must record 0 server send-half pins"
        );
        accepted_r
            .send
            .write_all(b"n10-ephemeral-relayed-ok")
            .await
            .unwrap();
        accepted_r.send.finish().unwrap();
        let got_r = cli_recv_r.read_to_end(1024).await.unwrap();
        assert_eq!(got_r, b"n10-ephemeral-relayed-ok");

        cli_conn_r.close(VarInt::from_u32(0), b"done");
        drop(accepted_r);
        drop(reg_relayed.guard);
        router.shutdown().await;
        client_ep.shutdown().await;
        recv_ep.shutdown().await;
    }
}
