//! Local TCP and UDP game port tunnel client wrapping `hogman-net`'s Direct-Only
//! `ALPN_GAME` barrier, `DirectPathGuard`, reconnect helper, and 6-byte UDP framer.
//!
//! Contracts enforced (V2 Blueprint Section 4.2.2):
//! - Reuses the pen's existing [`ManagedPenEndpoint`] (NEVER spawns a second `iroh::Endpoint`).
//! - Opens a dedicated `ALPN_GAME` connection via [`connect_game_direct_only`] enforcing the
//!   authoritative 5 s Direct-Path Barrier (fails closed with 0 game bytes relayed if direct
//!   P2P connectivity cannot be established).
//! - Continuously monitors the connection with [`watch_direct_only`] (`DirectPathGuard`); on
//!   direct-path loss, tears down immediately and optionally re-punches via
//!   [`reconnect_game_direct_only`].
//! - Fragments outbound UDP game datagrams (e.g. 1300 B Valheim/Bedrock packets) using
//!   `hogman_net::game::UdpFragmenter` (6-byte header `[u32 msg_id][u8 idx][u8 total]`) and
//!   reassembles inbound QUIC datagrams using `hogman_net::game::UdpReassembler`.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::Connection;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::game::{
    DirectLossReason, DirectPathGuard, UdpFragmenter, UdpReassembler, connect_game_direct_only,
    reconnect_game_direct_only, watch_direct_only,
};
use hogman_net::preamble::send_game_bind_control;
use hogman_net::transport::PeerEndpointAddr;
use hogman_net::{NetError, Result};

use crate::net_bind::bind_exclusive_loopback;
use crate::peer_uid::{verify_loopback_tcp_peer_uid_async, verify_loopback_udp_peer_uid_async};

/// Default fallback QUIC `max_datagram_size` if peer does not report one explicitly.
const FALLBACK_MAX_DATAGRAM_SIZE: usize = 1200;

/// Default idle timeout before the UDP reply-address lock releases for a new verified
/// same-UID local client (`#4322 #6`).
pub const DEFAULT_UDP_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// TTL for negatively cached local UDP senders that failed UID verification (`#4324`).
pub const UDP_UID_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);

/// Maximum number of negatively cached unverified UDP `SocketAddr` entries (`#4324`).
pub const UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES: usize = 256;

/// Transport protocols forwarded by [`GameClientTunnel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameProtocol {
    Tcp,
    Udp,
    TcpAndUdp,
}

/// Configuration for a local direct-only game port tunnel.
#[derive(Debug, Clone)]
pub struct GameTunnelConfig {
    /// Target game share FQDN sent in the `HGMG` `GameBindPreamble` control stream.
    pub share_fqdn: String,
    /// Remote game host `iroh` addressing info.
    pub host_addr: PeerEndpointAddr,
    /// Which local listener(s) to bind (`Tcp`, `Udp`, or `TcpAndUdp`).
    pub protocol: GameProtocol,
    /// Local loopback TCP port (`0` selects an ephemeral port).
    pub local_tcp_port: u16,
    /// Local loopback UDP port (`0` selects an ephemeral port).
    pub local_udp_port: u16,
    /// Automatically call `reconnect_game_direct_only` when the direct path drops.
    pub auto_reconnect: bool,
    /// Optional explicit loopback UDP client address to lock replies to (if `None`, locks
    /// to the first verified same-UID local client until idle timeout).
    pub client_addr: Option<SocketAddr>,
    /// Idle timeout before the UDP reply lock resets to accept a new verified same-UID client.
    pub udp_client_idle_timeout: Duration,
}

/// Atomic telemetry counters for a running [`GameClientTunnel`].
#[derive(Debug, Default)]
pub struct GameTunnelStats {
    pub tcp_streams_opened: AtomicU64,
    pub udp_tx_datagrams: AtomicU64,
    pub udp_tx_fragments: AtomicU64,
    pub udp_rx_datagrams: AtomicU64,
    pub udp_rx_framing_errors: AtomicU64,
    pub udp_rejected_senders: AtomicU64,
    pub direct_reconnects: AtomicU64,
}

/// Snapshot of [`GameTunnelStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GameTunnelStatsSnapshot {
    pub tcp_streams_opened: u64,
    pub udp_tx_datagrams: u64,
    pub udp_tx_fragments: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_framing_errors: u64,
    pub udp_rejected_senders: u64,
    pub direct_reconnects: u64,
}

impl GameTunnelStats {
    /// Captures a point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> GameTunnelStatsSnapshot {
        GameTunnelStatsSnapshot {
            tcp_streams_opened: self.tcp_streams_opened.load(Ordering::Relaxed),
            udp_tx_datagrams: self.udp_tx_datagrams.load(Ordering::Relaxed),
            udp_tx_fragments: self.udp_tx_fragments.load(Ordering::Relaxed),
            udp_rx_datagrams: self.udp_rx_datagrams.load(Ordering::Relaxed),
            udp_rx_framing_errors: self.udp_rx_framing_errors.load(Ordering::Relaxed),
            udp_rejected_senders: self.udp_rejected_senders.load(Ordering::Relaxed),
            direct_reconnects: self.direct_reconnects.load(Ordering::Relaxed),
        }
    }
}

/// Decision returned by [`UdpReplyLock::check_sender`] before forwarding a local UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpLockCheck {
    /// Sender matches the active locked client address (already UID-verified).
    AcceptLocked,
    /// No active lock (or idle timeout elapsed / first packet for explicit client):
    /// caller MUST verify peer UID via `verify_loopback_udp_peer_uid` before calling
    /// [`UdpReplyLock::commit_verified_sender`].
    RequiresUidVerification,
    /// Sender does not match the currently locked active client (or explicit `client_addr`);
    /// MUST drop datagram and never overwrite the reply target.
    DropLocked { locked: SocketAddr },
}

/// Reply-address lock for the local UDP game forwarder (`#4322 #6`).
///
/// Prevents a second local process/port from hijacking inbound game server replies by
/// locking onto the first verified same-UID client address (or an explicit `client_addr`)
/// and rejecting packets from other source ports until `idle_timeout` elapses.
#[derive(Debug, Clone)]
pub struct UdpReplyLock {
    explicit_client: Option<SocketAddr>,
    pinned_client: Option<SocketAddr>,
    last_activity: Option<Instant>,
    idle_timeout: Duration,
}

impl UdpReplyLock {
    /// Creates a new [`UdpReplyLock`].
    pub fn new(explicit_client: Option<SocketAddr>, idle_timeout: Duration) -> Self {
        Self {
            explicit_client,
            pinned_client: None,
            last_activity: None,
            idle_timeout,
        }
    }

    /// Explicitly clears `pinned_client` once `idle_timeout` has elapsed so server->client
    /// datagrams can NEVER be routed to a stale/expired address (`#4324`).
    fn expire_if_idle(&mut self, now: Instant) {
        if let Some(last) = self.last_activity
            && now.saturating_duration_since(last) >= self.idle_timeout
        {
            self.pinned_client = None;
            self.last_activity = None;
        }
    }

    /// Evaluates an incoming datagram from `src` at timestamp `now`.
    pub fn check_sender(&mut self, src: SocketAddr, now: Instant) -> UdpLockCheck {
        self.expire_if_idle(now);

        if let Some(expected) = self.explicit_client {
            if src != expected {
                return UdpLockCheck::DropLocked { locked: expected };
            }
            if self.pinned_client == Some(expected) {
                self.last_activity = Some(now);
                return UdpLockCheck::AcceptLocked;
            }
            return UdpLockCheck::RequiresUidVerification;
        }

        if let Some(pinned) = self.pinned_client {
            if src == pinned {
                self.last_activity = Some(now);
                return UdpLockCheck::AcceptLocked;
            }
            return UdpLockCheck::DropLocked { locked: pinned };
        }

        UdpLockCheck::RequiresUidVerification
    }

    /// Commits `src` as the locked reply target AFTER `verify_loopback_udp_peer_uid` succeeded.
    pub fn commit_verified_sender(&mut self, src: SocketAddr, now: Instant) {
        self.pinned_client = Some(src);
        self.last_activity = Some(now);
    }

    /// Returns the active verified reply address at `now`, explicitly clearing expired state
    /// and returning `None` when idle or unverified (`#4324`).
    pub fn active_reply_addr(&mut self, now: Instant) -> Option<SocketAddr> {
        self.expire_if_idle(now);
        self.pinned_client
    }

    /// Returns the currently verified locked reply destination without mutating, or `None`
    /// if no sender has passed UID verification (or after idle expiry cleared the lock).
    pub fn reply_target(&self) -> Option<SocketAddr> {
        self.pinned_client
    }
}

/// Bounded TTL negative cache for failed local UDP peer UID verifications (`#4324`).
///
/// Prevents an unprivileged local process flooding UDP datagrams from forcing `sysctl` /
/// `/proc/net/udp` lookups on every packet.
#[derive(Debug, Clone)]
pub struct UdpNegativeUidCache {
    entries: HashMap<SocketAddr, Instant>,
    ttl: Duration,
    max_entries: usize,
}

impl UdpNegativeUidCache {
    /// Creates a new negative UID-verification cache with the given `ttl` and `max_entries` cap.
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    /// Returns `true` iff `addr` is negatively cached and still within `ttl`.
    pub fn is_negatively_cached(&mut self, addr: SocketAddr, now: Instant) -> bool {
        if let Some(&failed_at) = self.entries.get(&addr) {
            if now.saturating_duration_since(failed_at) < self.ttl {
                return true;
            }
            self.entries.remove(&addr);
        }
        false
    }

    /// Records a failed UID verification for `addr` at `now`, reaping expired entries and
    /// evicting the oldest entry if the cache has reached `max_entries`.
    pub fn record_failure(&mut self, addr: SocketAddr, now: Instant) {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&addr) {
            let ttl = self.ttl;
            self.entries
                .retain(|_, &mut t| now.saturating_duration_since(t) < ttl);
            if self.entries.len() >= self.max_entries
                && let Some((&oldest_addr, _)) = self.entries.iter().min_by_key(|(_, t)| **t)
            {
                self.entries.remove(&oldest_addr);
            }
        }
        self.entries.insert(addr, now);
    }

    /// Removes `addr` from the negative cache.
    pub fn clear(&mut self, addr: SocketAddr) {
        self.entries.remove(&addr);
    }

    /// Returns the number of currently stored negative cache entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Evaluates an inbound local UDP sender against `reply_lock`, `neg_cache`, and an async
/// UID verifier, returning `Ok(())` when authorized or `Err(reason)` when dropped.
async fn authorize_udp_sender_with_verifier<F, Fut>(
    reply_lock: &RwLock<UdpReplyLock>,
    neg_cache: &mut UdpNegativeUidCache,
    src: SocketAddr,
    now: Instant,
    verifier: F,
) -> std::result::Result<(), &'static str>
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<(), String>>,
{
    let check = reply_lock.write().await.check_sender(src, now);
    match check {
        UdpLockCheck::AcceptLocked => Ok(()),
        UdpLockCheck::DropLocked { .. } => Err("non-locked sender"),
        UdpLockCheck::RequiresUidVerification => {
            if neg_cache.is_negatively_cached(src, now) {
                return Err("negatively cached unverified sender");
            }
            if verifier(src).await.is_err() {
                neg_cache.record_failure(src, now);
                return Err("peer UID verification failed");
            }
            neg_cache.clear(src);
            reply_lock.write().await.commit_verified_sender(src, now);
            Ok(())
        }
    }
}

/// Fragments `payload` via `UdpFragmenter` (6-byte header) and sends every fragment as a
/// QUIC datagram on `conn`. Returns the number of fragments transmitted.
pub fn send_fragmented_udp(
    conn: &Connection,
    fragmenter: &mut UdpFragmenter,
    payload: &[u8],
) -> Result<usize> {
    let mds = conn
        .max_datagram_size()
        .unwrap_or(FALLBACK_MAX_DATAGRAM_SIZE);
    let fragments = fragmenter.fragment(payload, mds)?;
    let count = fragments.len();
    for frame in fragments {
        conn.send_datagram(frame)
            .map_err(|err| NetError::Connection(format!("game send_datagram failed: {err}")))?;
    }
    Ok(count)
}

/// Reads QUIC datagrams from `conn` and feeds them into `UdpReassembler` until one
/// complete application UDP datagram is assembled.
pub async fn recv_reassembled_udp(
    conn: &Connection,
    reassembler: &mut UdpReassembler,
    stats: Option<&GameTunnelStats>,
) -> Result<Bytes> {
    loop {
        let raw = conn
            .read_datagram()
            .await
            .map_err(|err| NetError::Connection(format!("game read_datagram failed: {err}")))?;
        match reassembler.push_now(raw) {
            Ok(Some(full_payload)) => return Ok(full_payload),
            Ok(None) => continue,
            Err(err) => {
                if let Some(st) = stats {
                    st.udp_rx_framing_errors.fetch_add(1, Ordering::Relaxed);
                }
                debug!(%err, "dropped malformed/incomplete game UDP fragment");
            }
        }
    }
}

/// Running local TCP/UDP game port tunnel backed by a dedicated Direct-Only `ALPN_GAME`
/// QUIC connection on an existing per-pen [`ManagedPenEndpoint`].
pub struct GameClientTunnel {
    share_fqdn: String,
    local_tcp_addr: Option<SocketAddr>,
    local_udp_addr: Option<SocketAddr>,
    stats: Arc<GameTunnelStats>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl fmt::Debug for GameClientTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GameClientTunnel")
            .field("share_fqdn", &self.share_fqdn)
            .field("local_tcp_addr", &self.local_tcp_addr)
            .field("local_udp_addr", &self.local_udp_addr)
            .field("stats", &self.stats.snapshot())
            .finish()
    }
}

impl GameClientTunnel {
    /// Connects to the game host strictly over a direct P2P `ALPN_GAME` path (failing closed
    /// with 0 game bytes relayed if direct connectivity cannot be established), sends the
    /// `HGMG` [`hogman_net::preamble::GameBindPreamble`] control stream to authorize the
    /// target share FQDN, and starts the requested local TCP and/or UDP forwarders.
    pub async fn start(
        endpoint: Arc<ManagedPenEndpoint>,
        config: GameTunnelConfig,
    ) -> Result<Self> {
        let target_addr = config.host_addr.to_iroh_addr()?;
        let initial_conn = connect_game_direct_only(endpoint.endpoint(), target_addr.clone()).await?;
        let initial_guard: DirectPathGuard = watch_direct_only(initial_conn.clone());
        if let Err(err) = send_game_bind_control(&initial_conn, &config.share_fqdn).await {
            initial_guard.abort();
            initial_conn.close(0u32.into(), b"game bind rejected");
            return Err(err);
        }

        let tcp_listener = match config.protocol {
            GameProtocol::Tcp | GameProtocol::TcpAndUdp => {
                Some(bind_exclusive_loopback(config.local_tcp_port)?)
            }
            GameProtocol::Udp => None,
        };
        let local_tcp_addr = tcp_listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()?;

        let udp_socket = match config.protocol {
            GameProtocol::Udp | GameProtocol::TcpAndUdp => {
                let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, config.local_udp_port));
                Some(Arc::new(UdpSocket::bind(bind).await?))
            }
            GameProtocol::Tcp => None,
        };
        let local_udp_addr = udp_socket
            .as_ref()
            .map(|s| s.local_addr())
            .transpose()?;

        let (conn_tx, conn_rx) = watch::channel(Some(initial_conn));
        let stats = Arc::new(GameTunnelStats::default());
        let cancel = CancellationToken::new();
        let mut tasks = Vec::new();

        // 1. Direct-path monitor + reconnect supervisor task.
        let sup_cancel = cancel.clone();
        let sup_endpoint = endpoint.clone();
        let sup_stats = stats.clone();
        let sup_auto_reconnect = config.auto_reconnect;
        let sup_share = config.share_fqdn.clone();
        tasks.push(tokio::spawn(async move {
            let mut guard = initial_guard;
            loop {
                let (loss_rx, guard_abort) = guard.into_parts();
                let loss_reason = tokio::select! {
                    biased;
                    _ = sup_cancel.cancelled() => {
                        guard_abort.abort();
                        break;
                    }
                    reason = loss_rx => {
                        guard_abort.abort();
                        reason.ok()
                    }
                };

                let Some(reason) = loss_reason else {
                    break;
                };
                warn!(
                    ?reason,
                    "ALPN_GAME direct path lost; clearing active game connection"
                );
                debug!(
                    share = %sup_share,
                    ?reason,
                    "ALPN_GAME direct path lost for share"
                );

                let prev = conn_tx.borrow().clone();
                let _ = conn_tx.send(None);

                if !sup_auto_reconnect
                    || matches!(reason, DirectLossReason::ConnectionClosed)
                    || sup_cancel.is_cancelled()
                {
                    break;
                }

                match reconnect_game_direct_only(
                    sup_endpoint.endpoint(),
                    target_addr.clone(),
                    prev.as_ref(),
                )
                .await
                {
                    Ok(fresh_conn) => {
                        let fresh_guard = watch_direct_only(fresh_conn.clone());
                        if let Err(err) = send_game_bind_control(&fresh_conn, &sup_share).await {
                            fresh_guard.abort();
                            fresh_conn.close(0u32.into(), b"game bind rejected");
                            warn!(%err, "direct-only game reconnect bind failed closed");
                            debug!(share = %sup_share, %err, "direct-only game reconnect bind failure details");
                            break;
                        }
                        sup_stats.direct_reconnects.fetch_add(1, Ordering::Relaxed);
                        debug!(share = %sup_share, "re-established direct-only ALPN_GAME connection");
                        guard = fresh_guard;
                        let _ = conn_tx.send(Some(fresh_conn));
                    }
                    Err(err) => {
                        warn!(%err, "direct-only game reconnect failed closed");
                        debug!(share = %sup_share, %err, "direct-only game reconnect failure details");
                        break;
                    }
                }
            }
        }));

        // 2. Local TCP game forwarder (e.g. Minecraft TCP).
        if let Some(listener) = tcp_listener {
            let tcp_rx = conn_rx.clone();
            let tcp_stats = stats.clone();
            let tcp_cancel = cancel.clone();
            tasks.push(tokio::spawn(async move {
                run_tcp_game_forwarder(listener, tcp_rx, tcp_stats, tcp_cancel).await;
            }));
        }

        // 3. Local UDP game forwarder with 6-byte UdpFragmenter / UdpReassembler (e.g. Valheim/Bedrock).
        if let Some(udp_sock) = udp_socket {
            let udp_rx = conn_rx;
            let udp_stats = stats.clone();
            let udp_cancel = cancel.clone();
            let explicit_client = config.client_addr;
            let idle_timeout = if config.udp_client_idle_timeout.is_zero() {
                DEFAULT_UDP_CLIENT_IDLE_TIMEOUT
            } else {
                config.udp_client_idle_timeout
            };
            tasks.push(tokio::spawn(async move {
                run_udp_game_forwarder(
                    udp_sock,
                    udp_rx,
                    udp_stats,
                    udp_cancel,
                    explicit_client,
                    idle_timeout,
                )
                .await;
            }));
        }

        Ok(Self {
            share_fqdn: config.share_fqdn,
            local_tcp_addr,
            local_udp_addr,
            stats,
            cancel,
            tasks,
        })
    }

    /// Returns the bound local TCP game tunnel address, if TCP forwarding is enabled.
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.local_tcp_addr
    }

    /// Returns the bound local UDP game tunnel address, if UDP forwarding is enabled.
    pub fn local_udp_addr(&self) -> Option<SocketAddr> {
        self.local_udp_addr
    }

    /// Returns a snapshot of current game tunnel counters.
    pub fn stats(&self) -> GameTunnelStatsSnapshot {
        self.stats.snapshot()
    }

    /// Gracefully stops the game tunnel and all forwarding tasks.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for GameClientTunnel {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn run_tcp_game_forwarder(
    listener: TcpListener,
    conn_rx: watch::Receiver<Option<Connection>>,
    stats: Arc<GameTunnelStats>,
    cancel: CancellationToken,
) {
    let Ok(local_addr) = listener.local_addr() else {
        return;
    };
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (mut local_tcp, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(%err, "local TCP game accept error");
                        continue;
                    }
                };
                let _ = local_tcp.set_nodelay(true);

                let Some(conn) = conn_rx.borrow().clone() else {
                    debug!("no active direct ALPN_GAME connection; dropping local TCP client");
                    continue;
                };

                let task_cancel = cancel.clone();
                let task_stats = stats.clone();
                tokio::spawn(async move {
                    // Verify local loopback TCP peer UID BEFORE forwarding any game traffic (#4322 #6).
                    if let Err(err) = verify_loopback_tcp_peer_uid_async(peer, local_addr).await {
                        debug!(%peer, %err, "local TCP game forwarder rejected peer UID");
                        return;
                    }

                    let (mut send, mut recv) = match conn.open_bi().await {
                        Ok(streams) => streams,
                        Err(err) => {
                            debug!(%err, "ALPN_GAME open_bi failed");
                            return;
                        }
                    };
                    task_stats.tcp_streams_opened.fetch_add(1, Ordering::Relaxed);
                    let (mut tcp_read, mut tcp_write) = local_tcp.split();

                    let c2s = tokio::io::copy(&mut tcp_read, &mut send);
                    let s2c = tokio::io::copy(&mut recv, &mut tcp_write);
                    tokio::select! {
                        _ = task_cancel.cancelled() => {}
                        _ = async {
                            let _ = tokio::join!(c2s, s2c);
                        } => {}
                    }
                });
            }
        }
    }
}

async fn run_udp_game_forwarder(
    socket: Arc<UdpSocket>,
    mut conn_rx: watch::Receiver<Option<Connection>>,
    stats: Arc<GameTunnelStats>,
    cancel: CancellationToken,
    explicit_client: Option<SocketAddr>,
    idle_timeout: Duration,
) {
    let Ok(local_udp_addr) = socket.local_addr() else {
        return;
    };
    let reply_lock: Arc<RwLock<UdpReplyLock>> =
        Arc::new(RwLock::new(UdpReplyLock::new(explicit_client, idle_timeout)));

    // Outbound task: local UDP socket -> peer UID + reply-lock check -> UdpFragmenter -> QUIC datagrams.
    let tx_socket = socket.clone();
    let tx_conn_rx = conn_rx.clone();
    let tx_reply_lock = reply_lock.clone();
    let tx_stats = stats.clone();
    let tx_cancel = cancel.clone();
    let tx_task = tokio::spawn(async move {
        let mut fragmenter = UdpFragmenter::new();
        let mut neg_cache = UdpNegativeUidCache::new(
            UDP_UID_NEGATIVE_CACHE_TTL,
            UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
        );
        let mut buf = vec![0u8; hogman_net::UDP_FRAME_MAX_PAYLOAD + 64];
        loop {
            tokio::select! {
                biased;
                _ = tx_cancel.cancelled() => break,
                res = tx_socket.recv_from(&mut buf) => {
                    let (n, src) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            debug!(%err, "local UDP recv_from error");
                            continue;
                        }
                    };

                    let now = Instant::now();
                    if let Err(reason) = authorize_udp_sender_with_verifier(
                        &tx_reply_lock,
                        &mut neg_cache,
                        src,
                        now,
                        |peer_src| verify_loopback_udp_peer_uid_async(local_udp_addr, peer_src),
                    )
                    .await
                    {
                        tx_stats.udp_rejected_senders.fetch_add(1, Ordering::Relaxed);
                        debug!(%src, reason, "dropped local UDP datagram");
                        continue;
                    }

                    let Some(conn) = tx_conn_rx.borrow().clone() else {
                        continue;
                    };
                    match send_fragmented_udp(&conn, &mut fragmenter, &buf[..n]) {
                        Ok(frags) => {
                            tx_stats.udp_tx_datagrams.fetch_add(1, Ordering::Relaxed);
                            tx_stats.udp_tx_fragments.fetch_add(frags as u64, Ordering::Relaxed);
                        }
                        Err(err) => {
                            debug!(%err, "failed sending fragmented game UDP datagram");
                        }
                    }
                }
            }
        }
    });

    // Inbound loop: QUIC datagrams -> UdpReassembler -> locked local UDP client socket.
    let mut reassembler = UdpReassembler::new();
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let maybe_conn = conn_rx.borrow().clone();
        let Some(conn) = maybe_conn else {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                changed = conn_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
            }
            continue;
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            changed = conn_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            payload_res = recv_reassembled_udp(&conn, &mut reassembler, Some(&stats)) => {
                match payload_res {
                    Ok(payload) => {
                        stats.udp_rx_datagrams.fetch_add(1, Ordering::Relaxed);
                        if let Some(dst) = reply_lock.write().await.active_reply_addr(Instant::now())
                        {
                            let _ = socket.send_to(&payload, dst).await;
                        }
                    }
                    Err(err) => {
                        debug!(%err, "inbound game datagram stream ended; awaiting reconnect or shutdown");
                        let _ = conn_rx.changed().await;
                    }
                }
            }
        }
    }

    tx_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_reply_lock_prevents_hijack_while_active_and_re_verifies_after_idle_timeout() {
        let idle = Duration::from_secs(30);
        let mut lock = UdpReplyLock::new(None, idle);
        let client_a = SocketAddr::from((Ipv4Addr::LOCALHOST, 40001));
        let hijacker_b = SocketAddr::from((Ipv4Addr::LOCALHOST, 40002));
        let t0 = Instant::now();

        // First packet from client A requires UID verification before locking.
        assert_eq!(
            lock.check_sender(client_a, t0),
            UdpLockCheck::RequiresUidVerification
        );
        assert_eq!(lock.reply_target(), None);

        // Once UID verified, client A is locked.
        lock.commit_verified_sender(client_a, t0);
        assert_eq!(lock.reply_target(), Some(client_a));
        assert_eq!(
            lock.check_sender(client_a, t0 + Duration::from_secs(5)),
            UdpLockCheck::AcceptLocked
        );

        // Hijacker B from another local port MUST be dropped while session is active,
        // and reply_target MUST remain pinned to client A!
        assert_eq!(
            lock.check_sender(hijacker_b, t0 + Duration::from_secs(10)),
            UdpLockCheck::DropLocked { locked: client_a }
        );
        assert_eq!(lock.reply_target(), Some(client_a));

        // After idle timeout elapses (30s past last activity at t0+5s -> t0+36s),
        // the expired lock MUST be cleared so server->client replies return None
        // (dropped instead of replying to a stale address) and any sender requires fresh UID verification!
        assert_eq!(lock.active_reply_addr(t0 + Duration::from_secs(36)), None);
        assert_eq!(lock.reply_target(), None);
        assert_eq!(
            lock.check_sender(hijacker_b, t0 + Duration::from_secs(36)),
            UdpLockCheck::RequiresUidVerification
        );
        assert_eq!(lock.active_reply_addr(t0 + Duration::from_secs(36)), None);

        // Explicit client_addr lock rejects all other ports unconditionally even after idle timeout,
        // and NEVER returns an unverified explicit_client address for server->client replies!
        let mut explicit_lock = UdpReplyLock::new(Some(client_a), idle);
        assert_eq!(
            explicit_lock.active_reply_addr(t0),
            None,
            "unverified explicit client_addr must not receive server->client replies"
        );
        assert_eq!(
            explicit_lock.check_sender(hijacker_b, t0 + Duration::from_secs(120)),
            UdpLockCheck::DropLocked { locked: client_a }
        );
        assert_eq!(
            explicit_lock.check_sender(client_a, t0),
            UdpLockCheck::RequiresUidVerification
        );
        explicit_lock.commit_verified_sender(client_a, t0);
        assert_eq!(
            explicit_lock.active_reply_addr(t0 + Duration::from_secs(5)),
            Some(client_a)
        );
        // Once explicit_lock expires past idle_timeout, active_reply_addr MUST clear and return None!
        assert_eq!(
            explicit_lock.active_reply_addr(t0 + Duration::from_secs(35)),
            None
        );
        assert_eq!(explicit_lock.reply_target(), None);
    }

    #[tokio::test]
    async fn negative_uid_cache_throttles_repeated_unverified_udp_flood_and_bounds_entries() {
        use std::sync::atomic::AtomicUsize;

        let reply_lock = RwLock::new(UdpReplyLock::new(None, Duration::from_secs(30)));
        let mut neg_cache = UdpNegativeUidCache::new(
            UDP_UID_NEGATIVE_CACHE_TTL,
            UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
        );
        let attacker = SocketAddr::from((Ipv4Addr::LOCALHOST, 55555));
        let verifier_calls = Arc::new(AtomicUsize::new(0));
        let t0 = Instant::now();

        // Simulate a 50-packet UDP flood from an unverified local user within the 5s negative TTL.
        for i in 0..50u64 {
            let calls = Arc::clone(&verifier_calls);
            let res = authorize_udp_sender_with_verifier(
                &reply_lock,
                &mut neg_cache,
                attacker,
                t0 + Duration::from_millis(i * 10),
                move |_| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err("UID mismatch".to_owned())
                },
            )
            .await;
            assert!(res.is_err());
        }
        assert_eq!(
            verifier_calls.load(Ordering::SeqCst),
            1,
            "negative UID cache MUST prevent repeated sysctl/UID checks during 5s TTL"
        );
        assert_eq!(reply_lock.write().await.active_reply_addr(t0), None);

        // Once TTL expires (t0 + 6s), a fresh check is permitted and re-caches on failure.
        let calls = Arc::clone(&verifier_calls);
        assert!(
            authorize_udp_sender_with_verifier(
                &reply_lock,
                &mut neg_cache,
                attacker,
                t0 + Duration::from_secs(6),
                move |_| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err("UID mismatch".to_owned())
                },
            )
            .await
            .is_err()
        );
        assert_eq!(verifier_calls.load(Ordering::SeqCst), 2);

        // Verify cache enforces its 256-entry hard capacity bound under multi-port floods.
        for port in 20_000u16..20_400u16 {
            let src = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            neg_cache.record_failure(src, t0 + Duration::from_secs(7));
        }
        assert!(
            neg_cache.len() <= UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
            "negative UID cache size {} exceeded cap {}",
            neg_cache.len(),
            UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES
        );
    }
}
