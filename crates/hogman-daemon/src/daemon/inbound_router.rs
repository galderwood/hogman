//! Daemon-owned per-pen inbound QUIC accept & ALPN demultiplexing router ([`PenInboundRouter`]).
//!
//! Architecture & security equivalence with [`hogman_hostd::HostdServer::run`]:
//! - Owns the single `endpoint.endpoint().accept()` loop and the single `endpoint.set_alpns(...)`
//!   writer for an active `RunningPen` on `DaemonInner`'s bounded 2-thread `inbound_runtime`.
//! - **`ALPN_SEND` is strictly OFF by default** (`send_persistent_enabled = false`,
//!   `ephemeral_receive_count = 0`): on non-host devices, `active_alpns == []` and any
//!   unsolicited incoming QUIC packet hits `incoming.refuse()` immediately before TLS/PQ/CBOR.
//! - Computes the live deterministic ALPN union atomically:
//!   `active_alpns = hosting_alpns ∪ ({ALPN_SEND} if pen_eligible && (send_persistent_enabled || ephemeral_receive_count > 0))`
//!   (strictly empty whenever `!pen_eligible`).
//! - Enforces 100% security parity with `HostdServer::run`:
//!   1. `incoming.refuse()` immediately when `active_alpns.is_empty()` or when packet-1 ALPNs
//!      are visible and none match `active_alpns` (never accept-then-close for inactive ALPNs).
//!   2. Global per-pen `inbound_conn_sem` (`try_acquire_owned`) BEFORE spawning/accepting.
//!   3. Per-ALPN `ServerConfig`s (`ALPN_WEB`, `ALPN_STREAM`, `ALPN_REVOCATION_PUSH`,
//!      `ALPN_SEND`) and cached 2-packet PQ (`X25519MLKEM768`) union `ServerConfig` strictly
//!      clamped to `ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES` (`256 KiB`) with datagram receive
//!      buffers disabled unless `any_stream_allows_udp()` is `true`.
//!   4. Post-handshake ALPN re-check + zero hosting dispatch when embedded `HostdServer` is off.
//!   5. `ALPN_SEND` Layer-0 `AuthorityState` ACL (ZERO `is_host` check!) + per-peer connection
//!      cap + [`hogman_net::send::enforce_send_direct_only`] (`5 s` direct barrier +
//!      `DirectPathGuard`) BEFORE reading even the `16 KiB` `TransferOffer`.
//!   6. Lifecycle safety:
//!      - `hogman server disable` (`is_host: true -> false`) removes hosting ALPNs WITHOUT
//!        stopping `PenInboundRouter` or killing active `ALPN_SEND` connections.
//!      - `kick` (`RevokeDevice`) and `RotateOwner` immediately cancel active `ALPN_SEND`
//!        connections and notify [`SendConnectionHandler`] hooks.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use dashmap::DashMap;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use hogman_dag::{ALPN_SEND, ALPN_STREAM, ALPN_WEB, AuthorityState, Ed25519PublicKey, GroupId};
use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, HOSTD_CLOSE_CODE_REVOKED};
use hogman_hostd::{DEFAULT_MAX_INBOUND_CONNECTIONS, HostdServer};
use hogman_net::direct::{DIRECT_BARRIER_TIMEOUT, DirectPathGuard};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::send::{
    DeclineReason, OfferDecision, SEND_CLOSE_CODE_DISABLED, SEND_CLOSE_CODE_REVOKED, TransferOffer,
    enforce_send_direct_only, send_server_transport_config,
};
use hogman_net::stream::{
    endpoint_default_transport_config, endpoint_stream_fallback_transport_config,
};
use hogman_net::transport::IrohPeerConnection;

use super::hosting::SelfDialSlot;
use super::resolver::LivePenRouteTable;

/// Default global cap on concurrent inbound QUIC connections per pen (matches `HostdServer`).
pub const DEFAULT_PEN_MAX_INBOUND_CONNECTIONS: usize = DEFAULT_MAX_INBOUND_CONNECTIONS;

/// Hard per-peer cap on concurrent inbound `ALPN_SEND` QUIC connections before handler dispatch.
pub const MAX_CONCURRENT_SEND_CONNS_PER_PEER: usize = 4;

const DEFAULT_DECLINE_OFFER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Pure Layer-0 [`AuthorityState`] peer authorization predicate for `ALPN_SEND`
/// (**ZERO `is_host` check**).
///
/// Authorizes `peer_pk` iff:
/// - the pen is neither frozen nor pending deletion,
/// - `peer_pk != local_pk`,
/// - both `local_pk` and `peer_pk` are present in `state.active_devices()`,
/// - neither is in `state.revoked_pubkeys()`, AND
/// - both satisfy `dev.key_alg >= state.min_sig_alg()`.
pub fn is_send_peer_authorized_in_state(
    state: &AuthorityState,
    local_pk: &Ed25519PublicKey,
    peer_pk: &Ed25519PublicKey,
) -> bool {
    !state.is_frozen()
        && !state.is_pending_delete()
        && peer_pk != local_pk
        && !state.revoked_pubkeys().contains(local_pk)
        && !state.revoked_pubkeys().contains(peer_pk)
        && state
            .active_devices()
            .get(local_pk)
            .is_some_and(|d| d.key_alg >= state.min_sig_alg())
        && state
            .active_devices()
            .get(peer_pk)
            .is_some_and(|d| d.key_alg >= state.min_sig_alg())
}

/// Authenticated, direct-only inbound `ALPN_SEND` connection passed to
/// [`SendConnectionHandler::handle_send_connection`].
///
/// The connection's QUIC receive window remains clamped at fail-closed `256 KiB`
/// (`ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES`) until explicit recipient consent invokes
/// [`hogman_net::send::promote_send_receive_window`].
#[derive(Debug)]
pub struct InboundSendContext {
    pub group_id: GroupId,
    pub peer_pubkey: Ed25519PublicKey,
    pub conn: IrohPeerConnection,
    pub direct_guard: DirectPathGuard,
    pub cancel: CancellationToken,
}

/// Pluggable handler for authenticated, direct-only `ALPN_SEND` connections and Layer-0
/// revocation/rotation lifecycle notifications (implemented by `PenTransferManager` in PR 2).
pub trait SendConnectionHandler: fmt::Debug + Send + Sync + 'static {
    /// Handles one authenticated, direct-only `ALPN_SEND` connection.
    fn handle_send_connection(
        self: Arc<Self>,
        ctx: InboundSendContext,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>>;

    /// Invoked immediately when Layer-0 `AuthorityState` removes `peer_pubkey` from
    /// active members (`RevokeDevice` / `kick` or `RotateOwner` revoking devices).
    fn on_peer_revoked(&self, group_id: GroupId, peer_pubkey: Ed25519PublicKey) {
        let _ = (group_id, peer_pubkey);
    }

    /// Invoked immediately when Layer-0 `AuthorityState` advances `owner_epoch` (`RotateOwner`).
    fn on_owner_rotated(&self, group_id: GroupId, new_owner_epoch: u64) {
        let _ = (group_id, new_owner_epoch);
    }

    /// Invoked immediately when the local pen becomes ineligible (local device revoked,
    /// pen frozen, or pen pending deletion).
    fn on_pen_unavailable(&self, group_id: GroupId) {
        let _ = group_id;
    }
}

/// Default PR 1 fail-closed [`SendConnectionHandler`]: reads and validates an incoming
/// `TransferOffer` (`<= 16 KiB`) if the sender opens the control bi-stream, responds with
/// `OfferDecision::Decline { UserDeclined }` (or `InvalidOffer`), and closes cleanly.
#[derive(Debug, Default)]
pub struct DecliningSendHandler;

impl SendConnectionHandler for DecliningSendHandler {
    fn handle_send_connection(
        self: Arc<Self>,
        ctx: InboundSendContext,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let _guard = ctx.direct_guard;
            let accept_res = tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => {
                    ctx.conn.close(SEND_CLOSE_CODE_REVOKED, b"send cancelled");
                    return;
                }
                res = tokio::time::timeout(
                    DEFAULT_DECLINE_OFFER_READ_TIMEOUT,
                    ctx.conn.inner().accept_bi(),
                ) => res,
            };
            let Ok(Ok((mut send, mut recv))) = accept_res else {
                ctx.conn.close(SEND_CLOSE_CODE_DISABLED, b"no offer");
                return;
            };
            let decision = match tokio::time::timeout(
                DEFAULT_DECLINE_OFFER_READ_TIMEOUT,
                TransferOffer::read_from(&mut recv),
            )
            .await
            {
                Ok(Ok(_offer)) => OfferDecision::Decline {
                    reason: DeclineReason::UserDeclined,
                },
                Ok(Err(_)) | Err(_) => OfferDecision::Decline {
                    reason: DeclineReason::InvalidOffer,
                },
            };
            let _ = decision.write_to(&mut send).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(1), ctx.conn.inner().closed()).await;
            ctx.conn.close(SEND_CLOSE_CODE_DISABLED, b"offer declined");
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PqUnionCacheKey {
    alpns: Vec<Vec<u8>>,
    any_allow_relay: bool,
    any_allows_udp: bool,
    has_stream_listeners: bool,
    send_enabled: bool,
    has_non_send_hosting: bool,
}

#[derive(Debug)]
struct InboundRouterState {
    send_persistent_enabled: bool,
    ephemeral_receive_count: usize,
    pen_eligible: bool,
    hosting_alpns: Vec<Vec<u8>>,
    active_alpns: Vec<Vec<u8>>,
    pq_union_cache: Option<(PqUnionCacheKey, Arc<iroh::endpoint::ServerConfig>)>,
}

impl InboundRouterState {
    fn is_send_enabled(&self) -> bool {
        self.pen_eligible && (self.send_persistent_enabled || self.ephemeral_receive_count > 0)
    }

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
        if (self.send_persistent_enabled || self.ephemeral_receive_count > 0)
            && !alpns.iter().any(|existing| existing.as_slice() == ALPN_SEND)
        {
            alpns.push(ALPN_SEND.to_vec());
        }
        alpns
    }
}

struct ActiveSendConn {
    peer_pubkey: Ed25519PublicKey,
    conn: IrohPeerConnection,
    cancel: CancellationToken,
}

enum Packet1AlpnPeek {
    Matched(Vec<u8>),
    Unmatched,
    Unavailable,
}

/// RAII guard returned by [`PenInboundRouter::acquire_ephemeral_receive`].
///
/// While alive, advertises `ALPN_SEND` on the pen endpoint; dropping the guard immediately
/// decrements the ephemeral refcount and removes `ALPN_SEND` if persistent send receive is off.
pub struct EphemeralReceiveGuard {
    router: Arc<PenInboundRouter>,
}

impl fmt::Debug for EphemeralReceiveGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralReceiveGuard")
            .field("group_id", &self.router.group_id.to_hex())
            .finish()
    }
}

impl Drop for EphemeralReceiveGuard {
    fn drop(&mut self) {
        self.router.release_ephemeral_receive();
    }
}

struct ActiveSendConnGuard {
    router: Arc<PenInboundRouter>,
    conn_id: u64,
    peer_pubkey: Ed25519PublicKey,
}

impl Drop for ActiveSendConnGuard {
    fn drop(&mut self) {
        self.router.active_send_conns.remove(&self.conn_id);
        let mut per_peer = self
            .router
            .per_peer_send_counts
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

/// Daemon-owned per-pen inbound QUIC accept & ALPN demultiplexing router.
pub struct PenInboundRouter {
    group_id: GroupId,
    local_device_pubkey: Ed25519PublicKey,
    endpoint: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    host_slot: SelfDialSlot,
    state: Mutex<InboundRouterState>,
    send_server_config: Arc<iroh::endpoint::ServerConfig>,
    inbound_conn_sem: Arc<Semaphore>,
    max_inbound_connections: usize,
    send_direct_barrier_timeout: Duration,
    send_handler: ArcSwap<Arc<dyn SendConnectionHandler>>,
    active_send_conns: DashMap<u64, ActiveSendConn>,
    per_peer_send_counts: Mutex<HashMap<Ed25519PublicKey, usize>>,
    next_send_conn_id: AtomicU64,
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
            .field("send_enabled", &self.is_send_enabled())
            .field("active_send_conns", &self.active_send_conns.len())
            .field("max_inbound_connections", &self.max_inbound_connections)
            .finish()
    }
}

impl PenInboundRouter {
    /// Starts a new [`PenInboundRouter`] owning `endpoint.endpoint().accept()` on
    /// `inbound_runtime` (or `Handle::current()` if `None`).
    ///
    /// Starts with `send_persistent_enabled = false`, `ephemeral_receive_count = 0`, and
    /// `hosting_alpns = []` -> `endpoint.set_alpns(Vec::new())` (strictly OFF by default).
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
        send_handler: Arc<dyn SendConnectionHandler>,
    ) -> Arc<Self> {
        let max_conns = max_inbound_connections.max(1);
        let send_server_config = Arc::new(
            endpoint
                .endpoint()
                .create_server_config_builder(vec![ALPN_SEND.to_vec()])
                .set_transport_config(send_server_transport_config())
                .build(),
        );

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
                send_persistent_enabled: false,
                ephemeral_receive_count: 0,
                pen_eligible: initial_eligible,
                hosting_alpns: Vec::new(),
                active_alpns: Vec::new(),
                pq_union_cache: None,
            }),
            send_server_config,
            inbound_conn_sem: Arc::new(Semaphore::new(max_conns)),
            max_inbound_connections: max_conns,
            send_direct_barrier_timeout: DIRECT_BARRIER_TIMEOUT,
            send_handler: ArcSwap::from_pointee(send_handler),
            active_send_conns: DashMap::new(),
            per_peer_send_counts: Mutex::new(HashMap::new()),
            next_send_conn_id: AtomicU64::new(1),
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

    /// Replaces the pluggable [`SendConnectionHandler`] atomically.
    pub fn set_send_handler(&self, handler: Arc<dyn SendConnectionHandler>) {
        self.send_handler.store(Arc::new(handler));
    }

    /// Returns the currently advertised ALPN union on this pen's endpoint.
    pub fn active_alpns(&self) -> Vec<Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_alpns
            .clone()
    }

    /// Returns `true` iff `ALPN_SEND` is currently active on this pen.
    pub fn is_send_enabled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_send_enabled()
    }

    /// Returns the count of currently active inbound `ALPN_SEND` connections.
    pub fn active_send_connection_count(&self) -> usize {
        self.active_send_conns.len()
    }

    /// Returns the count of currently available global inbound QUIC connection permits.
    pub fn available_inbound_connection_permits(&self) -> usize {
        self.inbound_conn_sem.available_permits()
    }

    /// Sets persistent `ALPN_SEND` opt-in (`hogman receive enable` / `disable`) and
    /// atomically updates `endpoint.set_alpns(...)`.
    pub fn set_send_persistent_enabled(&self, enabled: bool) -> hogman_net::Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.send_persistent_enabled = enabled;
        self.apply_alpns_locked(&mut st)
    }

    /// Acquires an ephemeral foreground `hogman receive` registration (`ALPN_SEND`),
    /// immediately advertising `ALPN_SEND` until the returned [`EphemeralReceiveGuard`] drops.
    pub fn acquire_ephemeral_receive(self: &Arc<Self>) -> EphemeralReceiveGuard {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.ephemeral_receive_count = st.ephemeral_receive_count.saturating_add(1);
            let _ = self.apply_alpns_locked(&mut st);
        }
        EphemeralReceiveGuard {
            router: Arc::clone(self),
        }
    }

    fn release_ephemeral_receive(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.ephemeral_receive_count = st.ephemeral_receive_count.saturating_sub(1);
        let _ = self.apply_alpns_locked(&mut st);
    }

    /// Attaches an active embedded [`HostdServer`] to this router, synchronously pushing the
    /// live `hosting_alpns ∪ send_alpn` union onto `endpoint.set_alpns(...)` and waking the
    /// background loop to subscribe to `host.subscribe_hosting_alpns()`.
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
        self.close_all_send_conns(SEND_CLOSE_CODE_REVOKED, b"pen router stopped");
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pen_eligible = false;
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

    /// Graceful async shutdown closing all active `ALPN_SEND` connections, clearing ALPNs,
    /// and awaiting bounded termination of the accept loop.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        self.host_slot.store(Arc::new(None));
        self.close_all_send_conns(SEND_CLOSE_CODE_REVOKED, b"pen router stopped");
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pen_eligible = false;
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

    fn close_send_conns_for_peer(&self, peer_pk: &Ed25519PublicKey, code: u32, reason: &[u8]) {
        for entry in self.active_send_conns.iter() {
            if &entry.value().peer_pubkey == peer_pk {
                entry.value().conn.close(code, reason);
                entry.value().cancel.cancel();
            }
        }
    }

    fn close_all_send_conns(&self, code: u32, reason: &[u8]) {
        for entry in self.active_send_conns.iter() {
            entry.value().conn.close(code, reason);
            entry.value().cancel.cancel();
        }
    }

    fn mark_pen_unavailable(&self, close_reason: &[u8]) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pen_eligible = false;
            st.active_alpns.clear();
            st.pq_union_cache = None;
            let _ = self.endpoint.set_alpns(Vec::new());
        }
        self.close_all_send_conns(SEND_CLOSE_CODE_REVOKED, close_reason);
        let handler: Arc<dyn SendConnectionHandler> = Arc::clone(&**self.send_handler.load());
        handler.on_pen_unavailable(self.group_id);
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

            let handler: Arc<dyn SendConnectionHandler> = Arc::clone(&**self.send_handler.load());

            // Collect peers removed from active_members (from prior snapshot OR live active conns).
            let mut revoked_peers: HashSet<Ed25519PublicKey> = prev_active_members
                .difference(&new_active_members)
                .copied()
                .collect();
            for entry in self.active_send_conns.iter() {
                let pk = entry.value().peer_pubkey;
                if !new_active_members.contains(&pk) {
                    revoked_peers.insert(pk);
                }
            }
            for peer_pk in revoked_peers {
                self.close_send_conns_for_peer(
                    &peer_pk,
                    SEND_CLOSE_CODE_REVOKED,
                    b"peer revoked from pen",
                );
                handler.on_peer_revoked(self.group_id, peer_pk);
            }

            if *prev_owner_epoch > 0 && new_owner_epoch > *prev_owner_epoch {
                self.close_all_send_conns(SEND_CLOSE_CODE_REVOKED, b"owner rotated");
                handler.on_owner_rotated(self.group_id, new_owner_epoch);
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
                let _conn_permit = conn_permit;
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
                router.dispatch_accepted_connection(conn, conn_cancel).await;
            });
        }

        // Cleanup on loop exit.
        self.close_all_send_conns(SEND_CLOSE_CODE_REVOKED, b"pen router stopped");
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pen_eligible = false;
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
        send_enabled: bool,
    ) -> Arc<iroh::endpoint::ServerConfig> {
        let has_non_send_hosting = active_alpns.iter().any(|a| a.as_slice() != ALPN_SEND);
        let key = PqUnionCacheKey {
            alpns: active_alpns.to_vec(),
            any_allow_relay,
            any_allows_udp,
            has_stream_listeners,
            send_enabled,
            has_non_send_hosting,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ref cached_key, ref cached_cfg)) = st.pq_union_cache
            && *cached_key == key
        {
            return Arc::clone(cached_cfg);
        }

        let transport_cfg = if send_enabled && !has_non_send_hosting {
            send_server_transport_config()
        } else if any_allow_relay || any_allows_udp || has_stream_listeners || send_enabled {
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
        let (active_alpns, send_enabled) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (st.active_alpns.clone(), st.is_send_enabled())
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
                if alpn.as_slice() == ALPN_SEND {
                    if !send_enabled {
                        incoming.refuse();
                        return Ok(None);
                    }
                    incoming
                        .accept_with(Arc::clone(&self.send_server_config))
                        .map(Some)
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
                    active_host.is_some_and(|(h, _)| h.any_stream_allows_relay());
                let any_allows_udp =
                    active_host.is_some_and(|(h, _)| h.any_stream_allows_udp());
                let has_stream_listeners =
                    active_host.is_some_and(|(h, _)| h.has_stream_listeners());
                let union_cfg = self.get_or_build_pq_union_config(
                    &active_alpns,
                    any_allow_relay,
                    any_allows_udp,
                    has_stream_listeners,
                    send_enabled,
                );
                incoming.accept_with(union_cfg).map(Some)
            }
        }
    }

    async fn dispatch_accepted_connection(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        cancel: CancellationToken,
    ) {
        if cancel.is_cancelled() {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"router stopped");
            return;
        }
        let alpn = conn.alpn().to_vec();
        let (alpn_is_active, send_enabled) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.active_alpns.iter().any(|allowed| allowed == &alpn),
                st.is_send_enabled(),
            )
        };
        if !alpn_is_active {
            if alpn.as_slice() == ALPN_SEND {
                conn.close(SEND_CLOSE_CODE_DISABLED, b"send disabled");
            } else {
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"alpn disabled");
            }
            return;
        }

        match alpn.as_slice() {
            ALPN_WEB | ALPN_STREAM | ALPN_REVOCATION_PUSH => {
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
            ALPN_SEND => {
                if !send_enabled {
                    conn.close(SEND_CLOSE_CODE_DISABLED, b"send disabled");
                    return;
                }
                self.dispatch_send_connection(conn, cancel).await;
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

    async fn dispatch_send_connection(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        router_cancel: CancellationToken,
    ) {
        let peer_pk = Ed25519PublicKey(conn.remote_peer_id());

        // 1. Pre-dispatch Layer-0 AuthorityState ACL (ZERO `is_host` check!).
        if !self.is_peer_authorized_in_routes(&peer_pk) {
            debug!(
                group_id = %self.group_id.to_hex(),
                peer = %hex::encode(peer_pk.as_bytes()),
                "rejecting ALPN_SEND connection from unauthorized or revoked peer"
            );
            conn.close(SEND_CLOSE_CODE_REVOKED, b"peer not authorized");
            return;
        }

        // 2. Per-peer inbound ALPN_SEND connection limit BEFORE registering/barrier.
        {
            let mut per_peer = self
                .per_peer_send_counts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let count = per_peer.entry(peer_pk).or_insert(0);
            if *count >= MAX_CONCURRENT_SEND_CONNS_PER_PEER {
                warn!(
                    group_id = %self.group_id.to_hex(),
                    peer = %hex::encode(peer_pk.as_bytes()),
                    limit = MAX_CONCURRENT_SEND_CONNS_PER_PEER,
                    "per-peer ALPN_SEND inbound connection cap reached"
                );
                conn.close(SEND_CLOSE_CODE_DISABLED, b"peer connection limit");
                return;
            }
            *count += 1;
        }

        // 3. Register active connection BEFORE barrier & re-check ACL (race-free revocation!).
        let conn_id = self.next_send_conn_id.fetch_add(1, Ordering::Relaxed);
        let send_cancel = router_cancel.child_token();
        self.active_send_conns.insert(
            conn_id,
            ActiveSendConn {
                peer_pubkey: peer_pk,
                conn: conn.clone(),
                cancel: send_cancel.clone(),
            },
        );
        let _active_guard = ActiveSendConnGuard {
            router: Arc::clone(self),
            conn_id,
            peer_pubkey: peer_pk,
        };

        if !self.is_peer_authorized_in_routes(&peer_pk) || !self.is_send_enabled() {
            conn.close(SEND_CLOSE_CODE_REVOKED, b"peer not authorized");
            return;
        }

        // 4. Enforce direct-only barrier + DirectPathGuard BEFORE reading even the 16 KiB offer!
        let direct_guard = tokio::select! {
            biased;
            _ = send_cancel.cancelled() => {
                conn.close(SEND_CLOSE_CODE_REVOKED, b"send cancelled");
                return;
            }
            res = enforce_send_direct_only(conn.inner(), self.send_direct_barrier_timeout) => {
                match res {
                    Ok(g) => g,
                    Err(err) => {
                        debug!(
                            group_id = %self.group_id.to_hex(),
                            peer = %hex::encode(peer_pk.as_bytes()),
                            %err,
                            "ALPN_SEND failed direct-only barrier"
                        );
                        return;
                    }
                }
            }
        };

        // 5. Re-check authorization after direct barrier before handing off to handler.
        if send_cancel.is_cancelled() || !self.is_peer_authorized_in_routes(&peer_pk) {
            conn.close(SEND_CLOSE_CODE_REVOKED, b"peer revoked");
            return;
        }

        let handler: Arc<dyn SendConnectionHandler> = Arc::clone(&**self.send_handler.load());
        handler
            .handle_send_connection(InboundSendContext {
                group_id: self.group_id,
                peer_pubkey: peer_pk,
                conn,
                direct_guard,
                cancel: send_cancel,
            })
            .await;
    }
}

async fn wait_hosting_alpns_changed(
    rx_opt: &mut Option<watch::Receiver<Vec<Vec<u8>>>>,
) -> bool {
    match rx_opt.as_mut() {
        Some(rx) => rx.changed().await.is_ok(),
        None => std::future::pending::<bool>().await,
    }
}
