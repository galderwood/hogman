//! Local TCP and UDP game port tunnel client wrapping `hogman-net`'s Direct-Only
//! `ALPN_GAME` barrier, `DirectPathGuard`, reconnect helper, 6-byte UDP framer,
//! and fail-closed Layer-0 `is_host_active` verification (`C4`, `#4371`, `#4375`).

mod udp_lock;

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::Connection;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{RwLock, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use hogman_dag::{AuthorityState, Ed25519PublicKey};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::game::{
    DirectLossReason, DirectPathGuard, UdpFragmenter, UdpReassembler, connect_game_direct_only,
    reconnect_game_direct_only, watch_direct_only,
};
use hogman_net::preamble::send_game_bind_control;
use hogman_net::transport::PeerEndpointAddr;
use hogman_net::{NetError, Result};

use crate::net_bind::{bind_exclusive_loopback, bind_exclusive_loopback_udp};
use crate::peer_uid::{verify_loopback_tcp_peer_uid_async, verify_loopback_udp_peer_uid_async};

use udp_lock::authorize_udp_sender_with_verifier;
pub use udp_lock::{
    DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
    UDP_UID_NEGATIVE_CACHE_TTL, UdpLockCheck, UdpNegativeUidCache, UdpReplyLock,
};

/// Default fallback QUIC `max_datagram_size` if peer does not report one explicitly.
const FALLBACK_MAX_DATAGRAM_SIZE: usize = 1200;

/// Maximum concurrent local TCP game streams forwarded per [`GameClientTunnel`]
/// (matching `hogman-hostd`'s `DEFAULT_MAX_GAME_TCP_STREAMS`).
pub const DEFAULT_MAX_GAME_TCP_STREAMS: usize = 64;

/// Grace timeout awaited by [`GameClientTunnel::shutdown`] before aborting lingering tasks.
const GAME_TUNNEL_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Default interval between live Layer-0 `is_host_active` checks for an active [`GameClientTunnel`].
pub const DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Live host-activity verification callback invoked periodically during the lifetime of a
/// [`GameClientTunnel`] AND immediately before every direct-only reconnect attempt (`L3`).
///
/// Returning `Ok(false)` or `Err(_)` fails closed: the tunnel immediately closes its active
/// `ALPN_GAME` QUIC connection, stops local TCP/UDP forwarders, and refuses reconnect.
pub type HostActivityChecker = Arc<dyn Fn() -> std::result::Result<bool, String> + Send + Sync>;

/// Live host-activity enforcement configuration attached to a [`GameClientTunnel`].
#[derive(Clone)]
pub struct LiveHostActivityMonitor {
    /// Callback returning `Ok(true)` iff the remote game host is still an active server
    /// (`is_host == true`) in an unfrozen, non-quarantined pen.
    pub check_host_active: HostActivityChecker,
    /// How often to re-verify host authority while the tunnel remains open.
    pub check_interval: Duration,
}

impl fmt::Debug for LiveHostActivityMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveHostActivityMonitor")
            .field("check_interval", &self.check_interval)
            .finish()
    }
}

async fn check_live_host_activity(
    monitor: &LiveHostActivityMonitor,
) -> std::result::Result<(), String> {
    let checker = Arc::clone(&monitor.check_host_active);
    match tokio::task::spawn_blocking(move || checker()).await {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => {
            Err("remote game host is no longer an active server (is_host=true)".to_owned())
        }
        Ok(Err(err)) => Err(format!("live host-activity check failed closed: {err}")),
        Err(err) => Err(format!(
            "live host-activity check task failed closed: {err}"
        )),
    }
}

/// Transport protocols forwarded by [`GameClientTunnel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameProtocol {
    Tcp,
    Udp,
    TcpAndUdp,
}

impl From<hogman_dag::GameProtocol> for GameProtocol {
    fn from(v: hogman_dag::GameProtocol) -> Self {
        match v {
            hogman_dag::GameProtocol::Tcp => Self::Tcp,
            hogman_dag::GameProtocol::Udp => Self::Udp,
            hogman_dag::GameProtocol::TcpUdp => Self::TcpAndUdp,
        }
    }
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
    /// Optional advisory local loopback port (`>= 1024`) from a verified `SignedHostShares`
    /// game share entry: attempted on `127.0.0.1` when the corresponding explicit port is `0`,
    /// falling back cleanly to an ephemeral loopback port (`127.0.0.1:0`) on `AddrInUse` (`#4420`).
    pub advisory_default_port: Option<u16>,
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

/// Verifies against a Genesis-pinned Layer-0 [`AuthorityState`] that `peer_pubkey` is
/// currently an active, non-revoked server (`is_host == true`, `key_alg >= min_sig_alg`)
/// in an unfrozen pen before dialing `ALPN_GAME` (`C4`, `#4371`, `#4375`).
pub fn verify_game_host_active(
    state: &AuthorityState,
    peer_pubkey: &Ed25519PublicKey,
) -> Result<()> {
    if state.is_frozen() {
        return Err(NetError::Connection(
            "refusing ALPN_GAME dial: pen is frozen due to active-epoch equivocation".to_owned(),
        ));
    }
    if state.is_pending_delete() {
        return Err(NetError::Connection(
            "refusing ALPN_GAME dial: pen is pending deletion".to_owned(),
        ));
    }
    if !state.is_host_active(peer_pubkey) {
        return Err(NetError::Connection(format!(
            "refusing ALPN_GAME dial: peer {} is not an active server (is_host=true) in verified Layer-0 authority state",
            peer_pubkey.to_hex()
        )));
    }
    Ok(())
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
    /// Verifies `config.host_addr.peer_id` against `authority_state` (`is_host_active` +
    /// unfrozen pen) BEFORE dialing `ALPN_GAME` (`C4`, `#4371`, `#4375`), then starts
    /// the Direct-Only game tunnel with optional live [`LiveHostActivityMonitor`] enforcement
    /// for the entire lifetime of the tunnel and before every reconnect (`L3`).
    pub async fn start_verified(
        endpoint: Arc<ManagedPenEndpoint>,
        config: GameTunnelConfig,
        authority_state: &AuthorityState,
        monitor: Option<LiveHostActivityMonitor>,
    ) -> Result<Self> {
        Self::start_verified_with_on_bound(endpoint, config, authority_state, monitor, |_, _| {})
            .await
    }

    /// Like [`Self::start_verified`], invoking `on_bound(local_tcp_addr, local_udp_addr)`
    /// synchronously after binding the local loopback listeners and BEFORE spawning the
    /// TCP/UDP accept/recv loops (so callers such as `daemon/ipc` can register bound
    /// loopback ports in `DialGuard` before any local traffic can be accepted).
    pub async fn start_verified_with_on_bound<F>(
        endpoint: Arc<ManagedPenEndpoint>,
        config: GameTunnelConfig,
        authority_state: &AuthorityState,
        monitor: Option<LiveHostActivityMonitor>,
        on_bound: F,
    ) -> Result<Self>
    where
        F: FnOnce(Option<SocketAddr>, Option<SocketAddr>),
    {
        let peer_pk = Ed25519PublicKey(config.host_addr.peer_id);
        verify_game_host_active(authority_state, &peer_pk)?;
        Self::start_inner(endpoint, config, monitor, on_bound).await
    }

    /// Connects to the game host strictly over a direct P2P `ALPN_GAME` path (failing closed
    /// with 0 game bytes relayed if direct connectivity cannot be established), sends the
    /// `HGMG` [`hogman_net::preamble::GameBindPreamble`] control stream to authorize the
    /// target share FQDN, and starts the requested local TCP and/or UDP forwarders.
    pub async fn start(
        endpoint: Arc<ManagedPenEndpoint>,
        config: GameTunnelConfig,
    ) -> Result<Self> {
        Self::start_inner(endpoint, config, None, |_, _| {}).await
    }

    async fn start_inner<F>(
        endpoint: Arc<ManagedPenEndpoint>,
        config: GameTunnelConfig,
        monitor: Option<LiveHostActivityMonitor>,
        on_bound: F,
    ) -> Result<Self>
    where
        F: FnOnce(Option<SocketAddr>, Option<SocketAddr>),
    {
        if let Some(ca) = config.client_addr
            && !ca.ip().is_loopback()
        {
            return Err(NetError::Connection(format!(
                "refusing non-loopback game --client-addr {ca}; loopback (127.0.0.1 / ::1) ONLY"
            )));
        }
        if let Some(ref mon) = monitor
            && let Err(reason) = check_live_host_activity(mon).await
        {
            return Err(NetError::Connection(format!(
                "refusing ALPN_GAME dial: {reason}"
            )));
        }

        let target_addr = config.host_addr.to_iroh_addr()?;
        let initial_conn =
            connect_game_direct_only(endpoint.endpoint(), target_addr.clone()).await?;
        let initial_guard: DirectPathGuard = watch_direct_only(initial_conn.clone());
        if let Err(err) = send_game_bind_control(&initial_conn, &config.share_fqdn).await {
            initial_guard.abort();
            initial_conn.close(0u32.into(), b"game bind rejected");
            return Err(err);
        }

        struct BoundGameListeners {
            tcp_listener: Option<TcpListener>,
            local_tcp_addr: Option<SocketAddr>,
            udp_socket: Option<Arc<UdpSocket>>,
            local_udp_addr: Option<SocketAddr>,
        }

        let bind_res = (|| -> std::io::Result<BoundGameListeners> {
            let tcp_listener = match config.protocol {
                GameProtocol::Tcp | GameProtocol::TcpAndUdp => {
                    Some(bind_loopback_tcp_with_advisory(
                        config.local_tcp_port,
                        config.advisory_default_port,
                    )?)
                }
                GameProtocol::Udp => None,
            };
            let local_tcp_addr = tcp_listener
                .as_ref()
                .map(TcpListener::local_addr)
                .transpose()?;

            let udp_socket = match config.protocol {
                GameProtocol::Udp | GameProtocol::TcpAndUdp => {
                    Some(Arc::new(bind_loopback_udp_with_advisory_sync(
                        config.local_udp_port,
                        config.advisory_default_port,
                    )?))
                }
                GameProtocol::Tcp => None,
            };
            let local_udp_addr = udp_socket.as_ref().map(|s| s.local_addr()).transpose()?;
            Ok(BoundGameListeners {
                tcp_listener,
                local_tcp_addr,
                udp_socket,
                local_udp_addr,
            })
        })();

        let BoundGameListeners {
            tcp_listener,
            local_tcp_addr,
            udp_socket,
            local_udp_addr,
        } = match bind_res {
            Ok(bound) => bound,
            Err(err) => {
                initial_guard.abort();
                initial_conn.close(0u32.into(), b"local game listener bind failed");
                return Err(err.into());
            }
        };

        // Invoke caller hook synchronously AFTER sockets bind and BEFORE spawning any
        // accept/recv loops (no `.await` between here and returning `Ok(Self)`).
        on_bound(local_tcp_addr, local_udp_addr);

        let (conn_tx, conn_rx) = watch::channel(Some(initial_conn));
        let stats = Arc::new(GameTunnelStats::default());
        let cancel = CancellationToken::new();
        let mut tasks = Vec::new();

        // 1. Direct-path monitor + live host-activity watchdog + reconnect supervisor task.
        let sup_cancel = cancel.clone();
        let sup_endpoint = endpoint.clone();
        let sup_stats = stats.clone();
        let sup_auto_reconnect = config.auto_reconnect;
        let sup_share = config.share_fqdn.clone();
        let sup_monitor = monitor;
        tasks.push(tokio::spawn(async move {
            let mut guard = initial_guard;
            let mut host_check_ticker = sup_monitor.as_ref().map(|mon| {
                let mut ticker =
                    tokio::time::interval(mon.check_interval.max(Duration::from_millis(20)));
                ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
                ticker
            });
            if let Some(ref mut ticker) = host_check_ticker {
                // Consume the immediate initial tick (already verified before dialing).
                ticker.tick().await;
            }

            'outer: loop {
                let (mut loss_rx, guard_abort) = guard.into_parts();
                let loss_reason = loop {
                    tokio::select! {
                        biased;
                        _ = sup_cancel.cancelled() => {
                            guard_abort.abort();
                            if let Some(conn) = conn_tx.borrow().clone() {
                                conn.close(0u32.into(), b"game tunnel closed");
                            }
                            let _ = conn_tx.send(None);
                            break 'outer;
                        }
                        _ = async {
                            match host_check_ticker.as_mut() {
                                Some(ticker) => {
                                    ticker.tick().await;
                                }
                                None => std::future::pending::<()>().await,
                            }
                        } => {
                            if let Some(ref mon) = sup_monitor {
                                let check_res = tokio::select! {
                                    biased;
                                    _ = sup_cancel.cancelled() => {
                                        guard_abort.abort();
                                        if let Some(conn) = conn_tx.borrow().clone() {
                                            conn.close(0u32.into(), b"game tunnel closed");
                                        }
                                        let _ = conn_tx.send(None);
                                        break 'outer;
                                    }
                                    res = check_live_host_activity(mon) => res,
                                };
                                if let Err(reason) = check_res {
                                    warn!(
                                        %reason,
                                        "ALPN_GAME host authority revoked/inactive; tearing down active game tunnel"
                                    );
                                    debug!(share = %sup_share, %reason, "ALPN_GAME live host-activity failure details");
                                    guard_abort.abort();
                                    if let Some(conn) = conn_tx.borrow().clone() {
                                        conn.close(0u32.into(), b"host authority revoked");
                                    }
                                    let _ = conn_tx.send(None);
                                    sup_cancel.cancel();
                                    break 'outer;
                                }
                            }
                        }
                        reason = &mut loss_rx => {
                            guard_abort.abort();
                            break reason.ok();
                        }
                    }
                };

                let Some(reason) = loss_reason else {
                    break;
                };
                let prev = conn_tx.borrow().clone();
                let _ = conn_tx.send(None);
                warn!(
                    ?reason,
                    close_reason = ?prev.as_ref().and_then(|c| c.close_reason()),
                    "ALPN_GAME direct path lost; clearing active game connection"
                );
                debug!(
                    share = %sup_share,
                    ?reason,
                    "ALPN_GAME direct path lost for share"
                );

                if !sup_auto_reconnect
                    || matches!(reason, DirectLossReason::ConnectionClosed)
                    || sup_cancel.is_cancelled()
                {
                    if let Some(conn) = prev {
                        conn.close(0u32.into(), b"game tunnel closed");
                    }
                    sup_cancel.cancel();
                    break;
                }

                // Re-verify live host authority fail-closed IMMEDIATELY before every reconnect!
                if let Some(ref mon) = sup_monitor {
                    let check_res = tokio::select! {
                        biased;
                        _ = sup_cancel.cancelled() => {
                            if let Some(conn) = prev {
                                conn.close(0u32.into(), b"game tunnel closed");
                            }
                            break;
                        }
                        res = check_live_host_activity(mon) => res,
                    };
                    if let Err(deny_reason) = check_res {
                        warn!(
                            reason = %deny_reason,
                            "refusing ALPN_GAME reconnect: remote host is no longer an active server"
                        );
                        if let Some(conn) = prev {
                            conn.close(0u32.into(), b"host authority revoked");
                        }
                        sup_cancel.cancel();
                        break;
                    }
                }

                let reconnect_res = tokio::select! {
                    biased;
                    _ = sup_cancel.cancelled() => {
                        if let Some(conn) = prev {
                            conn.close(0u32.into(), b"game tunnel closed");
                        }
                        break;
                    }
                    res = reconnect_game_direct_only(
                        sup_endpoint.endpoint(),
                        target_addr.clone(),
                        prev.as_ref(),
                    ) => res,
                };
                match reconnect_res {
                    Ok(fresh_conn) => {
                        let fresh_guard = watch_direct_only(fresh_conn.clone());
                        let bind_res = tokio::select! {
                            biased;
                            _ = sup_cancel.cancelled() => {
                                fresh_guard.abort();
                                fresh_conn.close(0u32.into(), b"game tunnel closed");
                                break;
                            }
                            res = send_game_bind_control(&fresh_conn, &sup_share) => res,
                        };
                        if let Err(err) = bind_res {
                            fresh_guard.abort();
                            fresh_conn.close(0u32.into(), b"game bind rejected");
                            warn!(%err, "direct-only game reconnect bind failed closed");
                            debug!(share = %sup_share, %err, "direct-only game reconnect bind failure details");
                            sup_cancel.cancel();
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
                        sup_cancel.cancel();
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

    /// Returns `true` once the game tunnel has shut down (either explicitly, on direct-path
    /// termination, or because live host-activity verification failed closed).
    pub fn is_closed(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Resolves once the game tunnel closes (for example when the remote host is demoted or
    /// revoked in verified Layer-0 authority state).
    pub async fn closed(&self) {
        self.cancel.cancelled().await;
    }

    /// Gracefully stops the game tunnel and all forwarding tasks with a bounded grace period.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        let deadline = tokio::time::Instant::now() + GAME_TUNNEL_SHUTDOWN_GRACE;
        for mut task in self.tasks.drain(..) {
            if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

impl Drop for GameClientTunnel {
    fn drop(&mut self) {
        self.cancel.cancel();
        for task in self.tasks.drain(..) {
            task.abort();
        }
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
    let stream_sem = Arc::new(Semaphore::new(DEFAULT_MAX_GAME_TCP_STREAMS));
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

                let Ok(permit) = Arc::clone(&stream_sem).try_acquire_owned() else {
                    debug!(
                        limit = DEFAULT_MAX_GAME_TCP_STREAMS,
                        "local TCP game forwarder reached concurrent stream limit; dropping client"
                    );
                    continue;
                };

                let Some(conn) = conn_rx.borrow().clone() else {
                    debug!("no active direct ALPN_GAME connection; dropping local TCP client");
                    continue;
                };

                let task_cancel = cancel.clone();
                let task_stats = stats.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let uid_res = tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => return,
                        res = verify_loopback_tcp_peer_uid_async(peer, local_addr) => res,
                    };
                    if let Err(err) = uid_res {
                        debug!(reason = %err, "local TCP game forwarder rejected peer UID");
                        return;
                    }

                    let open_res = tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => return,
                        res = conn.open_bi() => res,
                    };
                    let (mut send, recv) = match open_res {
                        Ok(streams) => streams,
                        Err(err) => {
                            debug!(%err, "ALPN_GAME open_bi failed");
                            return;
                        }
                    };
                    task_stats.tcp_streams_opened.fetch_add(1, Ordering::Relaxed);
                    let (tcp_read, mut tcp_write) = local_tcp.split();
                    let mut tcp_buf_read = tokio::io::BufReader::with_capacity(64 * 1024, tcp_read);
                    let mut quic_buf_read = tokio::io::BufReader::with_capacity(64 * 1024, recv);

                    let c2s = tokio::io::copy_buf(&mut tcp_buf_read, &mut send);
                    let s2c = tokio::io::copy_buf(&mut quic_buf_read, &mut tcp_write);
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
    let reply_lock: Arc<RwLock<UdpReplyLock>> = Arc::new(RwLock::new(UdpReplyLock::new(
        explicit_client,
        idle_timeout,
    )));

    let tx_socket = socket.clone();
    let tx_conn_rx = conn_rx.clone();
    let tx_reply_lock = reply_lock.clone();
    let tx_stats = stats.clone();
    let tx_cancel = cancel.clone();
    let _tx_task_guard = AbortOnDrop(tokio::spawn(async move {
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
                        debug!(reason = %reason, "dropped local UDP datagram");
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
    }));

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
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break,
                            changed = conn_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[inline]
fn is_advisory_bind_fallback_error(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
    )
}

/// Binds a strict loopback-only (`127.0.0.1`) TCP listener.
///
/// - If `explicit_port != 0`, binds strictly to `127.0.0.1:<explicit_port>` (propagating errors).
/// - Otherwise if `advisory_port` is `Some(p)` with `p >= 1024`, attempts `127.0.0.1:<p>` and
///   falls back cleanly to an ephemeral `127.0.0.1:0` port on `AddrInUse` or `PermissionDenied`
///   (`#4420`).
pub fn bind_loopback_tcp_with_advisory(
    explicit_port: u16,
    advisory_port: Option<u16>,
) -> std::io::Result<TcpListener> {
    if explicit_port != 0 {
        return bind_exclusive_loopback(explicit_port);
    }
    if let Some(dp) = advisory_port.filter(|&p| p >= 1024) {
        match bind_exclusive_loopback(dp) {
            Ok(listener) => return Ok(listener),
            Err(err) if is_advisory_bind_fallback_error(err.kind()) => {
                debug!(
                    advisory_port = dp,
                    error_kind = ?err.kind(),
                    "advisory game TCP default_port unavailable on 127.0.0.1; falling back to ephemeral port"
                );
            }
            Err(err) => return Err(err),
        }
    }
    bind_exclusive_loopback(0)
}

fn bind_loopback_udp_with_advisory_sync(
    explicit_port: u16,
    advisory_port: Option<u16>,
) -> std::io::Result<UdpSocket> {
    if explicit_port != 0 {
        return bind_exclusive_loopback_udp(explicit_port);
    }
    if let Some(dp) = advisory_port.filter(|&p| p >= 1024) {
        match bind_exclusive_loopback_udp(dp) {
            Ok(sock) => return Ok(sock),
            Err(err) if is_advisory_bind_fallback_error(err.kind()) => {
                debug!(
                    advisory_port = dp,
                    error_kind = ?err.kind(),
                    "advisory game UDP default_port unavailable on 127.0.0.1; falling back to ephemeral port"
                );
            }
            Err(err) => return Err(err),
        }
    }
    bind_exclusive_loopback_udp(0)
}

/// Binds a strict loopback-only (`127.0.0.1`) UDP socket hardened against local port hijacking
/// (`SO_EXCLUSIVEADDRUSE` on Windows, `SO_REUSEADDR=false` on Unix), with advisory `default_port`
/// fallback to ephemeral `127.0.0.1:0` on `AddrInUse` or `PermissionDenied` (`#4420`).
pub async fn bind_loopback_udp_with_advisory(
    explicit_port: u16,
    advisory_port: Option<u16>,
) -> std::io::Result<UdpSocket> {
    bind_loopback_udp_with_advisory_sync(explicit_port, advisory_port)
}
