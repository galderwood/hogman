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

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use iroh::endpoint::Connection;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::game::{
    DirectLossReason, DirectPathGuard, UdpFragmenter, UdpReassembler, connect_game_direct_only,
    reconnect_game_direct_only, watch_direct_only,
};
use hogman_net::preamble::send_game_bind_control;
use hogman_net::transport::PeerEndpointAddr;
use hogman_net::{NetError, Result};

use crate::net_bind::bind_exclusive_loopback;

/// Default fallback QUIC `max_datagram_size` if peer does not report one explicitly.
const FALLBACK_MAX_DATAGRAM_SIZE: usize = 1200;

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
}

/// Atomic telemetry counters for a running [`GameClientTunnel`].
#[derive(Debug, Default)]
pub struct GameTunnelStats {
    pub tcp_streams_opened: AtomicU64,
    pub udp_tx_datagrams: AtomicU64,
    pub udp_tx_fragments: AtomicU64,
    pub udp_rx_datagrams: AtomicU64,
    pub udp_rx_framing_errors: AtomicU64,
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
            direct_reconnects: self.direct_reconnects.load(Ordering::Relaxed),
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
                    share = %sup_share,
                    ?reason,
                    "ALPN_GAME direct path lost; clearing active game connection"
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
                            warn!(share = %sup_share, %err, "direct-only game reconnect bind failed closed");
                            break;
                        }
                        sup_stats.direct_reconnects.fetch_add(1, Ordering::Relaxed);
                        info!(share = %sup_share, "re-established direct-only ALPN_GAME connection");
                        guard = fresh_guard;
                        let _ = conn_tx.send(Some(fresh_conn));
                    }
                    Err(err) => {
                        warn!(share = %sup_share, %err, "direct-only game reconnect failed closed");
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
            tasks.push(tokio::spawn(async move {
                run_udp_game_forwarder(udp_sock, udp_rx, udp_stats, udp_cancel).await;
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
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (mut local_tcp, _peer) = match accepted {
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
) {
    let last_client_addr: Arc<RwLock<Option<SocketAddr>>> = Arc::new(RwLock::new(None));

    // Outbound task: local UDP socket -> UdpFragmenter -> QUIC datagrams.
    let tx_socket = socket.clone();
    let tx_conn_rx = conn_rx.clone();
    let tx_last_client = last_client_addr.clone();
    let tx_stats = stats.clone();
    let tx_cancel = cancel.clone();
    let tx_task = tokio::spawn(async move {
        let mut fragmenter = UdpFragmenter::new();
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
                    *tx_last_client.write().await = Some(src);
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

    // Inbound loop: QUIC datagrams -> UdpReassembler -> local UDP client socket.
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
                        if let Some(dst) = *last_client_addr.read().await {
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
