//! Direct-Only UDP and TCP+UDP local loopback tunnel over unified `ALPN_STREAM`
//! (`StreamBindMode::UdpDatagram` control bind + 6-byte UDP framer + optional
//! `StreamBindMode::TcpStream` bi-streams on the same dedicated QUIC connection).
//!
//! Security & transport contracts:
//! - Strictly Direct-Only (`connect_stream_udp_direct`, `256 KiB` stream/conn/send windows,
//!   `32 KiB` datagram send / `256 KiB` datagram recv, `1 s` keepalive, `5 s` idle timeout).
//! - Carries Layer-0 `gossip_entries` inside `StreamBindPreamble` (`HGMS`) on initial bind
//!   and every direct-path reconnect.
//! - Protects local loopback sockets with `SO_EXCLUSIVEADDRUSE` (Windows) / `SO_REUSEADDR=false`
//!   (Unix), [`UdpReplyLock`], [`UdpNegativeUidCache`], per-accept TCP UID verification,
//!   raw HTTP-prefix rejection on loopback TCP, and synchronous `on_bound(tcp, udp)` callback
//!   into `DialGuard` BEFORE spawning accept/recv loops.
//! - Periodic [`LiveHostActivityMonitor`] checks + immediate pre-reconnect re-verification (`C4`/`L3`).

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{Connection, VarInt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{RwLock, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use hogman_dag::{AuthorityState, Ed25519PublicKey, StreamProto};
use hogman_net::direct::{DirectLossReason, DirectPathGuard};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::stream::{
    STREAM_DIRECT_BARRIER_TIMEOUT, StreamBindPreamble, UdpFragmenter, UdpReassembler,
    connect_stream_udp_direct, exchange_stream_bind, send_stream_udp_bind_control,
    splice_quic_and_stream,
};
use hogman_net::transport::PeerEndpointAddr;
use hogman_net::{NetError, Result};

use crate::net_bind::{bind_exclusive_loopback, bind_exclusive_loopback_udp};
use crate::peer_uid::{verify_loopback_tcp_peer_uid_async, verify_loopback_udp_peer_uid_async};

use super::udp_lock::{
    DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
    UDP_UID_NEGATIVE_CACHE_TTL, UdpNegativeUidCache, UdpReplyLock,
    authorize_udp_sender_with_verifier,
};
use super::{
    RAW_TCP_PREFIX_INSPECT_TIMEOUT, RawTcpInspectOutcome, STREAM_ABORT_CODE,
    build_stream_bind_preamble, build_stream_udp_bind_preamble, inspect_raw_tcp_initial_bytes,
};

/// Default fallback QUIC `max_datagram_size` if peer does not report one explicitly.
const FALLBACK_MAX_DATAGRAM_SIZE: usize = 1200;

/// Maximum concurrent local TCP streams forwarded per `TcpUdp` [`StreamUdpTunnel`].
pub const DEFAULT_MAX_UDP_TUNNEL_TCP_STREAMS: usize = 64;

/// Grace timeout awaited by [`StreamUdpTunnel::shutdown`] before aborting lingering tasks.
const UDP_TUNNEL_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// Default interval between live Layer-0 `is_host_active` checks for an active [`StreamUdpTunnel`].
pub const DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL: Duration = Duration::from_secs(5);

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Live host-activity verification callback invoked periodically during the lifetime of a
/// [`StreamUdpTunnel`] AND immediately before every direct-only reconnect attempt (`L3`).
///
/// Returning `Ok(false)` or `Err(_)` fails closed: the tunnel immediately closes its active
/// `ALPN_STREAM` QUIC connection, stops local TCP/UDP forwarders, and refuses reconnect.
pub type HostActivityChecker = Arc<dyn Fn() -> std::result::Result<bool, String> + Send + Sync>;

/// Live host-activity enforcement configuration attached to a [`StreamUdpTunnel`].
#[derive(Clone)]
pub struct LiveHostActivityMonitor {
    /// Callback returning `Ok(true)` iff the remote host is still an active server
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
            Err("remote stream host is no longer an active server (is_host=true)".to_owned())
        }
        Ok(Err(err)) => Err(format!("live host-activity check failed closed: {err}")),
        Err(err) => Err(format!(
            "live host-activity check task failed closed: {err}"
        )),
    }
}

/// Configuration for a local Direct-Only UDP / TCP+UDP tunnel over unified `ALPN_STREAM`.
#[derive(Debug, Clone)]
pub struct StreamUdpTunnelConfig {
    /// Target `ALPN_STREAM` service slug sent in `StreamBindPreamble`.
    pub service: String,
    /// Optional serialized Layer-0 gossip entries carried in `StreamBindPreamble`.
    pub gossip_entries_cbor: Vec<Vec<u8>>,
    /// Remote host `iroh` addressing info.
    pub host_addr: PeerEndpointAddr,
    /// Protocol to forward (`StreamProto::Udp` or `StreamProto::TcpUdp`).
    pub proto: StreamProto,
    /// Local loopback TCP port (`0` selects an ephemeral port; ignored for `StreamProto::Udp`).
    pub local_tcp_port: u16,
    /// Local loopback UDP port (`0` selects an ephemeral port).
    pub local_udp_port: u16,
    /// Optional advisory local loopback port (`>= 1024`) from verified `SignedHostShares`:
    /// attempted on `127.0.0.1` when the corresponding explicit port is `0`, falling back
    /// cleanly to an ephemeral loopback port (`127.0.0.1:0`) on `AddrInUse`/`PermissionDenied`.
    pub advisory_default_port: Option<u16>,
    /// Automatically re-establish a Direct-Only `ALPN_STREAM` connection without unbinding
    /// local loopback ports when the direct path drops (`RelayFallback`).
    pub auto_reconnect: bool,
    /// Optional explicit loopback UDP client address to lock replies to (if `None`, locks
    /// to the first verified same-UID local client until idle timeout).
    pub client_addr: Option<SocketAddr>,
    /// Idle timeout before the UDP reply lock resets to accept a new verified same-UID client.
    pub udp_client_idle_timeout: Duration,
}

/// Atomic telemetry counters for a running [`StreamUdpTunnel`].
#[derive(Debug, Default)]
pub struct StreamUdpTunnelStats {
    pub tcp_streams_opened: AtomicU64,
    pub udp_tx_datagrams: AtomicU64,
    pub udp_tx_fragments: AtomicU64,
    pub udp_rx_datagrams: AtomicU64,
    pub udp_rx_framing_errors: AtomicU64,
    pub udp_rejected_senders: AtomicU64,
    pub direct_reconnects: AtomicU64,
}

/// Snapshot of [`StreamUdpTunnelStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamUdpTunnelStatsSnapshot {
    pub tcp_streams_opened: u64,
    pub udp_tx_datagrams: u64,
    pub udp_tx_fragments: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_framing_errors: u64,
    pub udp_rejected_senders: u64,
    pub direct_reconnects: u64,
}

impl StreamUdpTunnelStats {
    /// Captures a point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> StreamUdpTunnelStatsSnapshot {
        StreamUdpTunnelStatsSnapshot {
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
/// in an unfrozen pen before dialing `ALPN_STREAM` (`C4`, `#4371`, `#4375`).
pub fn verify_stream_host_active(
    state: &AuthorityState,
    peer_pubkey: &Ed25519PublicKey,
) -> Result<()> {
    if state.is_frozen() {
        return Err(NetError::Connection(
            "refusing ALPN_STREAM dial: pen is frozen due to active-epoch equivocation".to_owned(),
        ));
    }
    if state.is_pending_delete() {
        return Err(NetError::Connection(
            "refusing ALPN_STREAM dial: pen is pending deletion".to_owned(),
        ));
    }
    if !state.is_host_active(peer_pubkey) {
        return Err(NetError::Connection(format!(
            "refusing ALPN_STREAM dial: peer {} is not an active server (is_host=true) in verified Layer-0 authority state",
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
            .map_err(|err| NetError::Connection(format!("stream UDP send_datagram failed: {err}")))?;
    }
    Ok(count)
}

/// Reads QUIC datagrams from `conn` and feeds them into `UdpReassembler` until one
/// complete application UDP datagram is assembled.
pub async fn recv_reassembled_udp(
    conn: &Connection,
    reassembler: &mut UdpReassembler,
    stats: Option<&StreamUdpTunnelStats>,
) -> Result<Bytes> {
    loop {
        let raw = conn
            .read_datagram()
            .await
            .map_err(|err| NetError::Connection(format!("stream UDP read_datagram failed: {err}")))?;
        match reassembler.push_now(raw) {
            Ok(Some(full_payload)) => return Ok(full_payload),
            Ok(None) => continue,
            Err(err) => {
                if let Some(st) = stats {
                    st.udp_rx_framing_errors.fetch_add(1, Ordering::Relaxed);
                }
                debug!(%err, "dropped malformed/incomplete stream UDP fragment");
            }
        }
    }
}

/// Running local Direct-Only UDP or TCP+UDP tunnel backed by a single dedicated
/// `ALPN_STREAM` QUIC connection on an existing per-pen [`ManagedPenEndpoint`].
pub struct StreamUdpTunnel {
    service: String,
    local_tcp_addr: Option<SocketAddr>,
    local_udp_addr: Option<SocketAddr>,
    stats: Arc<StreamUdpTunnelStats>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl fmt::Debug for StreamUdpTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamUdpTunnel")
            .field("service", &self.service)
            .field("local_tcp_addr", &self.local_tcp_addr)
            .field("local_udp_addr", &self.local_udp_addr)
            .field("stats", &self.stats.snapshot())
            .finish()
    }
}

impl StreamUdpTunnel {
    /// Verifies `config.host_addr.peer_id` against `authority_state` (`is_host_active` +
    /// unfrozen pen) BEFORE dialing `ALPN_STREAM` (`C4`, `#4371`, `#4375`), then starts
    /// the Direct-Only UDP / TCP+UDP tunnel with optional live [`LiveHostActivityMonitor`]
    /// enforcement for the entire lifetime of the tunnel and before every reconnect (`L3`).
    pub async fn start_verified(
        endpoint: Arc<ManagedPenEndpoint>,
        config: StreamUdpTunnelConfig,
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
        config: StreamUdpTunnelConfig,
        authority_state: &AuthorityState,
        monitor: Option<LiveHostActivityMonitor>,
        on_bound: F,
    ) -> Result<Self>
    where
        F: FnOnce(Option<SocketAddr>, Option<SocketAddr>),
    {
        let peer_pk = Ed25519PublicKey(config.host_addr.peer_id);
        verify_stream_host_active(authority_state, &peer_pk)?;
        Self::start_inner(endpoint, config, monitor, on_bound).await
    }

    /// Connects to the host strictly over a Direct-Only `ALPN_STREAM` path (failing closed
    /// with 0 bytes relayed if direct connectivity cannot be established), performs the
    /// `StreamBindMode::UdpDatagram` control bind handshake, and starts local loopback UDP
    /// (and optional TCP for `StreamProto::TcpUdp`) forwarders.
    pub async fn start(
        endpoint: Arc<ManagedPenEndpoint>,
        config: StreamUdpTunnelConfig,
    ) -> Result<Self> {
        Self::start_inner(endpoint, config, None, |_, _| {}).await
    }

    async fn start_inner<F>(
        endpoint: Arc<ManagedPenEndpoint>,
        config: StreamUdpTunnelConfig,
        monitor: Option<LiveHostActivityMonitor>,
        on_bound: F,
    ) -> Result<Self>
    where
        F: FnOnce(Option<SocketAddr>, Option<SocketAddr>),
    {
        if !config.proto.allows_udp() {
            return Err(NetError::Connection(
                "StreamUdpTunnel requires StreamProto::Udp or StreamProto::TcpUdp".to_owned(),
            ));
        }
        if let Some(ca) = config.client_addr
            && !ca.ip().is_loopback()
        {
            return Err(NetError::Connection(format!(
                "refusing non-loopback --client-addr {ca}; loopback (127.0.0.1 / ::1) ONLY"
            )));
        }
        if let Some(ref mon) = monitor
            && let Err(reason) = check_live_host_activity(mon).await
        {
            return Err(NetError::Connection(format!(
                "refusing ALPN_STREAM dial: {reason}"
            )));
        }

        let udp_preamble =
            build_stream_udp_bind_preamble(&config.service, &config.gossip_entries_cbor)
                .map_err(|err| NetError::Connection(format!("invalid UDP bind preamble: {err}")))?;
        let tcp_preamble =
            build_stream_bind_preamble(&config.service, &config.gossip_entries_cbor)
                .map_err(|err| NetError::Connection(format!("invalid TCP bind preamble: {err}")))?;

        let target_addr = config.host_addr.to_iroh_addr()?;
        let (initial_conn, initial_guard) = connect_stream_udp_direct(
            endpoint.endpoint(),
            target_addr.clone(),
            STREAM_DIRECT_BARRIER_TIMEOUT,
        )
        .await?;

        if let Err(err) = send_stream_udp_bind_control(&initial_conn, &udp_preamble).await {
            initial_guard.abort();
            initial_conn.close(0u32.into(), b"stream udp bind rejected");
            return Err(err);
        }

        struct BoundListeners {
            tcp_listener: Option<TcpListener>,
            local_tcp_addr: Option<SocketAddr>,
            udp_socket: Arc<UdpSocket>,
            local_udp_addr: SocketAddr,
        }

        let bind_res = (|| -> std::io::Result<BoundListeners> {
            let tcp_listener = if config.proto.allows_tcp() {
                Some(bind_loopback_tcp_with_advisory(
                    config.local_tcp_port,
                    config.advisory_default_port,
                )?)
            } else {
                None
            };
            let local_tcp_addr = tcp_listener
                .as_ref()
                .map(TcpListener::local_addr)
                .transpose()?;

            let udp_socket = Arc::new(bind_loopback_udp_with_advisory_sync(
                config.local_udp_port,
                config.advisory_default_port,
            )?);
            let local_udp_addr = udp_socket.local_addr()?;
            Ok(BoundListeners {
                tcp_listener,
                local_tcp_addr,
                udp_socket,
                local_udp_addr,
            })
        })();

        let BoundListeners {
            tcp_listener,
            local_tcp_addr,
            udp_socket,
            local_udp_addr,
        } = match bind_res {
            Ok(bound) => bound,
            Err(err) => {
                initial_guard.abort();
                initial_conn.close(0u32.into(), b"local udp listener bind failed");
                return Err(err.into());
            }
        };

        // Invoke caller hook synchronously AFTER sockets bind and BEFORE spawning any
        // accept/recv loops (no `.await` between here and returning `Ok(Self)`).
        on_bound(local_tcp_addr, Some(local_udp_addr));

        let (conn_tx, conn_rx) = watch::channel(Some(initial_conn));
        let stats = Arc::new(StreamUdpTunnelStats::default());
        let cancel = CancellationToken::new();
        let mut tasks = Vec::new();

        // 1. Direct-path monitor + live host-activity watchdog + reconnect supervisor task.
        let sup_cancel = cancel.clone();
        let sup_endpoint = endpoint.clone();
        let sup_stats = stats.clone();
        let sup_auto_reconnect = config.auto_reconnect;
        let sup_service = config.service.clone();
        let sup_udp_preamble = udp_preamble;
        let sup_monitor = monitor;
        tasks.push(tokio::spawn(async move {
            let mut guard: DirectPathGuard = initial_guard;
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
                                conn.close(0u32.into(), b"stream udp tunnel closed");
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
                                            conn.close(0u32.into(), b"stream udp tunnel closed");
                                        }
                                        let _ = conn_tx.send(None);
                                        break 'outer;
                                    }
                                    res = check_live_host_activity(mon) => res,
                                };
                                if let Err(reason) = check_res {
                                    warn!(
                                        %reason,
                                        "ALPN_STREAM host authority revoked/inactive; tearing down active UDP tunnel"
                                    );
                                    debug!(service = %sup_service, %reason, "ALPN_STREAM live host-activity failure details");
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
                    "ALPN_STREAM UDP direct path lost; clearing active connection"
                );
                debug!(
                    service = %sup_service,
                    ?reason,
                    "ALPN_STREAM UDP direct path lost for service"
                );

                if !sup_auto_reconnect
                    || matches!(reason, DirectLossReason::ConnectionClosed)
                    || sup_cancel.is_cancelled()
                {
                    if let Some(conn) = prev {
                        conn.close(0u32.into(), b"stream udp tunnel closed");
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
                                conn.close(0u32.into(), b"stream udp tunnel closed");
                            }
                            break;
                        }
                        res = check_live_host_activity(mon) => res,
                    };
                    if let Err(deny_reason) = check_res {
                        warn!(
                            reason = %deny_reason,
                            "refusing ALPN_STREAM UDP reconnect: remote host is no longer an active server"
                        );
                        if let Some(conn) = prev {
                            conn.close(0u32.into(), b"host authority revoked");
                        }
                        sup_cancel.cancel();
                        break;
                    }
                }

                if let Some(conn) = prev {
                    conn.close(0u32.into(), b"reconnecting direct udp path");
                }

                let reconnect_res = tokio::select! {
                    biased;
                    _ = sup_cancel.cancelled() => break,
                    res = connect_stream_udp_direct(
                        sup_endpoint.endpoint(),
                        target_addr.clone(),
                        STREAM_DIRECT_BARRIER_TIMEOUT,
                    ) => res,
                };
                match reconnect_res {
                    Ok((fresh_conn, fresh_guard)) => {
                        let bind_res = tokio::select! {
                            biased;
                            _ = sup_cancel.cancelled() => {
                                fresh_guard.abort();
                                fresh_conn.close(0u32.into(), b"stream udp tunnel closed");
                                break;
                            }
                            res = send_stream_udp_bind_control(&fresh_conn, &sup_udp_preamble) => res,
                        };
                        if let Err(err) = bind_res {
                            fresh_guard.abort();
                            fresh_conn.close(0u32.into(), b"stream udp bind rejected");
                            warn!(%err, "direct-only stream UDP reconnect bind failed closed");
                            debug!(service = %sup_service, %err, "direct-only stream UDP reconnect bind failure details");
                            sup_cancel.cancel();
                            break;
                        }
                        sup_stats.direct_reconnects.fetch_add(1, Ordering::Relaxed);
                        debug!(service = %sup_service, "re-established direct-only ALPN_STREAM UDP connection");
                        guard = fresh_guard;
                        let _ = conn_tx.send(Some(fresh_conn));
                    }
                    Err(err) => {
                        warn!(%err, "direct-only stream UDP reconnect failed closed");
                        debug!(service = %sup_service, %err, "direct-only stream UDP reconnect failure details");
                        sup_cancel.cancel();
                        break;
                    }
                }
            }
        }));

        // 2. Optional local TCP forwarder for `StreamProto::TcpUdp` (opens `TcpStream` bi-streams
        //    on the same dedicated Direct-Only `ALPN_STREAM` QUIC connection).
        if let Some(listener) = tcp_listener {
            let tcp_rx = conn_rx.clone();
            let tcp_stats = stats.clone();
            let tcp_cancel = cancel.clone();
            tasks.push(tokio::spawn(async move {
                run_tcp_udp_companion_forwarder(
                    listener,
                    tcp_rx,
                    tcp_preamble,
                    tcp_stats,
                    tcp_cancel,
                )
                .await;
            }));
        }

        // 3. Local UDP forwarder with 6-byte UdpFragmenter / UdpReassembler & UdpReplyLock.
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
            run_udp_stream_forwarder(
                udp_socket,
                udp_rx,
                udp_stats,
                udp_cancel,
                explicit_client,
                idle_timeout,
            )
            .await;
        }));

        Ok(Self {
            service: config.service,
            local_tcp_addr,
            local_udp_addr: Some(local_udp_addr),
            stats,
            cancel,
            tasks,
        })
    }

    /// Returns the bound local TCP tunnel address (`Some` for `TcpUdp`, `None` for `Udp`).
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.local_tcp_addr
    }

    /// Returns the bound local UDP tunnel address.
    pub fn local_udp_addr(&self) -> Option<SocketAddr> {
        self.local_udp_addr
    }

    /// Returns a snapshot of current UDP tunnel counters.
    pub fn stats(&self) -> StreamUdpTunnelStatsSnapshot {
        self.stats.snapshot()
    }

    /// Returns `true` once the tunnel has shut down (either explicitly, on direct-path
    /// termination, or because live host-activity verification failed closed).
    pub fn is_closed(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Resolves once the tunnel closes (for example when the remote host is demoted or
    /// revoked in verified Layer-0 authority state).
    pub async fn closed(&self) {
        self.cancel.cancelled().await;
    }

    /// Gracefully stops the tunnel and all forwarding tasks with a bounded grace period.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        let deadline = tokio::time::Instant::now() + UDP_TUNNEL_SHUTDOWN_GRACE;
        for mut task in self.tasks.drain(..) {
            if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

impl Drop for StreamUdpTunnel {
    fn drop(&mut self) {
        self.cancel.cancel();
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

async fn run_tcp_udp_companion_forwarder(
    listener: TcpListener,
    conn_rx: watch::Receiver<Option<Connection>>,
    tcp_preamble: StreamBindPreamble,
    stats: Arc<StreamUdpTunnelStats>,
    cancel: CancellationToken,
) {
    let Ok(local_addr) = listener.local_addr() else {
        return;
    };
    let stream_sem = Arc::new(Semaphore::new(DEFAULT_MAX_UDP_TUNNEL_TCP_STREAMS));
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (local_tcp, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(%err, "local TcpUdp TCP accept error");
                        continue;
                    }
                };
                let _ = local_tcp.set_nodelay(true);

                let Ok(permit) = Arc::clone(&stream_sem).try_acquire_owned() else {
                    debug!(
                        limit = DEFAULT_MAX_UDP_TUNNEL_TCP_STREAMS,
                        "local TcpUdp TCP forwarder reached concurrent stream limit; dropping client"
                    );
                    continue;
                };

                let Some(conn) = conn_rx.borrow().clone() else {
                    debug!("no active direct ALPN_STREAM connection; dropping local TCP client");
                    continue;
                };

                let task_cancel = cancel.clone();
                let task_stats = stats.clone();
                let preamble_clone = tcp_preamble.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let uid_res = tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => return,
                        res = verify_loopback_tcp_peer_uid_async(peer, local_addr) => res,
                    };
                    if let Err(err) = uid_res {
                        debug!(reason = %err, "local TcpUdp TCP forwarder rejected peer UID");
                        return;
                    }

                    let (mut local_read, local_write) = local_tcp.into_split();

                    // Raw HTTP/h2c prefix guard before touching the remote peer (consistent with
                    // raw TCP `LocalBindForwarder`).
                    let initial_bytes = match tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => return,
                        res = inspect_raw_tcp_initial_bytes(&mut local_read, RAW_TCP_PREFIX_INSPECT_TIMEOUT) => res,
                    } {
                        RawTcpInspectOutcome::Allowed(bytes) => bytes,
                        RawTcpInspectOutcome::EmptyEof
                        | RawTcpInspectOutcome::BlockedHttpPrefix
                        | RawTcpInspectOutcome::TimedOut
                        | RawTcpInspectOutcome::IoError(_) => return,
                    };

                    let open_res = tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => return,
                        res = conn.open_bi() => res,
                    };
                    let (mut send, mut recv) = match open_res {
                        Ok(streams) => streams,
                        Err(err) => {
                            debug!(%err, "ALPN_STREAM TcpUdp open_bi failed");
                            return;
                        }
                    };
                    if let Err(err) = super::pin_daemon_raw_send_to_direct_path(&conn, &send) {
                        debug!(%err, "ALPN_STREAM TcpUdp direct-path stream pin failed");
                        let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
                        let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
                        return;
                    }
                    let ack_res = tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => {
                            let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
                            let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
                            return;
                        }
                        res = exchange_stream_bind(&mut send, &mut recv, &preamble_clone) => res,
                    };
                    match ack_res {
                        Ok(ack) if ack.is_ok() => {}
                        _ => {
                            let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
                            let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
                            return;
                        }
                    }

                    task_stats.tcp_streams_opened.fetch_add(1, Ordering::Relaxed);
                    splice_quic_and_stream(
                        send,
                        recv,
                        local_read,
                        local_write,
                        initial_bytes,
                        task_cancel,
                    )
                    .await;
                });
            }
        }
    }
}

async fn run_udp_stream_forwarder(
    socket: Arc<UdpSocket>,
    mut conn_rx: watch::Receiver<Option<Connection>>,
    stats: Arc<StreamUdpTunnelStats>,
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
                            debug!(%err, "failed sending fragmented stream UDP datagram");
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
                        debug!(%err, "inbound stream UDP datagram loop ended; awaiting reconnect or shutdown");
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
pub(super) fn is_advisory_bind_fallback_error(kind: std::io::ErrorKind) -> bool {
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
                    "advisory stream TCP default_port unavailable on 127.0.0.1; falling back to ephemeral port"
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
                    "advisory stream UDP default_port unavailable on 127.0.0.1; falling back to ephemeral port"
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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hogman_net::stream::{
        StreamBindAck, StreamBindMode, StreamBindPreamble, server_stream_transport_config,
    };

    use super::*;

    #[test]
    fn c4_verify_stream_host_active_rejects_personal_device_and_revoked_server() {
        use hogman_dag::{
            AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
            RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
            encrypt_directory, sign_device_pop, wrap_gmk,
        };

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk1 = Gmk::generate().unwrap();

        // Genesis device: SERVER (is_host = true).
        let srv_sk = Ed25519SecretKey::generate().unwrap();
        let srv_kem = HybridKemKeyPair::generate().unwrap();
        let srv_ek = srv_kem.public_key().unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: srv_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: srv_ek.clone(),
                initial_device_pop: sign_device_pop(&srv_sk, &group_id, &srv_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &srv_ek,
                    &group_id,
                    1,
                    1,
                    &srv_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        // Add a PERSONAL DEVICE (is_host = false).
        let laptop_sk = Ed25519SecretKey::generate().unwrap();
        let laptop_kem = HybridKemKeyPair::generate().unwrap();
        let laptop_ek = laptop_kem.public_key().unwrap();
        let add_laptop = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: laptop_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: laptop_ek.clone(),
                device_pop: sign_device_pop(&laptop_sk, &group_id, &laptop_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(
                    &gmk1,
                    &laptop_ek,
                    &group_id,
                    1,
                    1,
                    &laptop_sk.public_key(),
                )
                .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_laptop, None).unwrap();

        // Active SERVER passes; active PERSONAL DEVICE and unknown peer fail closed!
        verify_stream_host_active(&state, &srv_sk.public_key()).expect("active server allowed");
        let err_personal = verify_stream_host_active(&state, &laptop_sk.public_key())
            .expect_err("personal device (is_host=false) MUST fail closed for ALPN_STREAM");
        assert!(err_personal.to_string().contains("not an active server"));
        let unknown_pk = Ed25519SecretKey::generate().unwrap().public_key();
        assert!(verify_stream_host_active(&state, &unknown_pk).is_err());

        // Revoke the server -> MUST now fail closed!
        let gmk2 = Gmk::generate().unwrap();
        let revoke_srv = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: srv_sk.public_key(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &group_id,
                    1,
                    2,
                    3,
                    &sk_owner.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(revoke_srv, None).unwrap();

        assert!(
            verify_stream_host_active(&state, &srv_sk.public_key()).is_err(),
            "revoked server MUST fail closed for ALPN_STREAM"
        );
    }

    #[tokio::test]
    async fn l3_stream_udp_tunnel_tears_down_promptly_when_host_activity_flips_false_and_refuses_reconnect()
    {
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        use hogman_dag::{
            ALPN_STREAM, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
            SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
            sign_device_pop, wrap_gmk,
        };
        use hogman_net::endpoint::PenEndpointConfig;
        use hogman_net::stream::enforce_stream_direct_only;

        hogman_net::ensure_crypto_provider();

        let host_seed = [0x33u8; 32];
        let srv_sk = Ed25519SecretKey::from_bytes(host_seed);
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk1 = Gmk::generate().unwrap();
        let srv_kem = HybridKemKeyPair::generate().unwrap();
        let srv_ek = srv_kem.public_key().unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: srv_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: srv_ek.clone(),
                initial_device_pop: sign_device_pop(&srv_sk, &group_id, &srv_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &srv_ek,
                    &group_id,
                    1,
                    1,
                    &srv_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let authority_state = AuthorityState::from_genesis(genesis).unwrap();

        let pen_id = *group_id.as_bytes();
        let mut host_cfg = PenEndpointConfig::new(pen_id, host_seed, Vec::new());
        host_cfg.allow_relay_disabled = true;
        host_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
        host_cfg.alpns = vec![ALPN_STREAM.to_vec()];
        let host_ep = ManagedPenEndpoint::bind(host_cfg)
            .await
            .expect("bind host endpoint");

        let mut client_cfg = PenEndpointConfig::new(pen_id, [0x44u8; 32], Vec::new());
        client_cfg.allow_relay_disabled = true;
        client_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
        let client_ep = ManagedPenEndpoint::bind(client_cfg)
            .await
            .expect("bind client endpoint");

        let host_addr = host_ep.local_addr();
        let host_conn_closed = Arc::new(tokio::sync::Notify::new());
        let host_conn_closed_tx = Arc::clone(&host_conn_closed);
        let host_ep_clone = host_ep.clone();
        let host_task = tokio::spawn(async move {
            let incoming = host_ep_clone.endpoint().accept().await.expect("incoming");
            let srv_cfg = Arc::new(
                host_ep_clone
                    .endpoint()
                    .create_server_config_builder(vec![ALPN_STREAM.to_vec()])
                    .set_transport_config(server_stream_transport_config(false, true))
                    .build(),
            );
            let conn = incoming
                .accept_with(srv_cfg)
                .expect("accept_with")
                .await
                .expect("accept conn");
            enforce_stream_direct_only(&conn, STREAM_DIRECT_BARRIER_TIMEOUT)
                .await
                .expect("host direct-only barrier");
            {
                let (mut ack_send, mut bind_recv) = conn.accept_bi().await.expect("bind stream");
                let bind = StreamBindPreamble::read_from(&mut bind_recv)
                    .await
                    .expect("read HGMS UDP bind preamble");
                assert_eq!(bind.service(), Some("valheim"));
                assert_eq!(bind.mode, StreamBindMode::UdpDatagram);
                StreamBindAck::ok()
                    .write_to(&mut ack_send)
                    .await
                    .expect("write bind ack");
                ack_send.finish().expect("finish bind ack");
            }

            // Echo one TcpStream bi-stream while host is active.
            if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let tcp_bind = StreamBindPreamble::read_from(&mut recv)
                    .await
                    .expect("read HGMS TCP bind preamble");
                assert_eq!(tcp_bind.service(), Some("valheim"));
                assert_eq!(tcp_bind.mode, StreamBindMode::TcpStream);
                StreamBindAck::ok().write_to(&mut send).await.unwrap();
                let mut buf = [0u8; 4];
                if recv.read_exact(&mut buf).await.is_ok() {
                    let _ = send.write_all(&buf).await;
                    let _ = send.finish();
                }
            }

            conn.closed().await;
            host_conn_closed_tx.notify_one();
        });

        let host_active = Arc::new(AtomicBool::new(true));
        let checker_flag = Arc::clone(&host_active);
        let monitor = LiveHostActivityMonitor {
            check_host_active: Arc::new(move || Ok(checker_flag.load(Ordering::SeqCst))),
            check_interval: Duration::from_millis(25),
        };

        let tunnel = StreamUdpTunnel::start_verified(
            client_ep.clone(),
            StreamUdpTunnelConfig {
                service: "valheim".to_owned(),
                gossip_entries_cbor: Vec::new(),
                host_addr: host_addr.clone(),
                proto: StreamProto::TcpUdp,
                local_tcp_port: 0,
                local_udp_port: 0,
                advisory_default_port: None,
                auto_reconnect: true,
                client_addr: None,
                udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
            },
            &authority_state,
            Some(monitor.clone()),
        )
        .await
        .expect("verified stream UDP tunnel starts while host is active");

        // 1. Traffic flows cleanly while host_active == true.
        let tcp_addr = tunnel.local_tcp_addr().expect("tcp addr");
        {
            let mut s = TcpStream::connect(tcp_addr)
                .await
                .expect("connect local tcp");
            s.write_all(b"ping").await.unwrap();
            let mut reply = [0u8; 4];
            s.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ping");
        }
        assert!(!tunnel.is_closed());

        // 2. Simulate live host demotion (is_host: true -> false) / kick!
        host_active.store(false, Ordering::SeqCst);

        // Tunnel MUST tear itself down promptly, close the QUIC connection, and NOT reconnect!
        tokio::time::timeout(Duration::from_secs(2), tunnel.closed())
            .await
            .expect("L3: StreamUdpTunnel MUST tear down promptly when host becomes inactive");
        assert!(tunnel.is_closed());
        assert_eq!(
            tunnel.stats().direct_reconnects,
            0,
            "L3: inactive host MUST NEVER trigger a direct reconnect"
        );
        tokio::time::timeout(Duration::from_secs(2), host_conn_closed.notified())
            .await
            .expect("L3: underlying iroh QUIC connection MUST close when host becomes inactive");

        // Pre-reconnect / redial live check MUST fail closed immediately!
        assert!(
            check_live_host_activity(&monitor).await.is_err(),
            "live host-activity check must fail closed while host is inactive"
        );
        let redial_err = StreamUdpTunnel::start_verified(
            client_ep.clone(),
            StreamUdpTunnelConfig {
                service: "valheim".to_owned(),
                gossip_entries_cbor: Vec::new(),
                host_addr,
                proto: StreamProto::Udp,
                local_tcp_port: 0,
                local_udp_port: 0,
                advisory_default_port: None,
                auto_reconnect: true,
                client_addr: None,
                udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
            },
            &authority_state,
            Some(monitor),
        )
        .await
        .expect_err("L3: start_verified MUST refuse reconnect/redial when live monitor is false");
        assert!(
            redial_err
                .to_string()
                .contains("no longer an active server"),
            "unexpected redial error: {redial_err}"
        );

        tunnel.shutdown().await;
        let _ = host_task.await;
        client_ep.shutdown().await;
        host_ep.shutdown().await;
    }

    #[tokio::test]
    async fn advisory_stream_port_fallback_handles_addr_in_use_and_permission_denied() {
        use std::io::ErrorKind;

        assert!(is_advisory_bind_fallback_error(ErrorKind::AddrInUse));
        assert!(is_advisory_bind_fallback_error(ErrorKind::PermissionDenied));
        assert!(!is_advisory_bind_fallback_error(
            ErrorKind::AddrNotAvailable
        ));
        assert!(!is_advisory_bind_fallback_error(ErrorKind::InvalidInput));

        // Occupy a loopback TCP port and verify advisory bind falls back cleanly to ephemeral,
        // while explicit port propagates AddrInUse.
        let occupied_tcp = bind_exclusive_loopback(0).unwrap();
        let busy_tcp = occupied_tcp.local_addr().unwrap().port();
        let fallback_tcp = bind_loopback_tcp_with_advisory(0, Some(busy_tcp)).unwrap();
        assert_ne!(fallback_tcp.local_addr().unwrap().port(), busy_tcp);
        assert_eq!(
            bind_loopback_tcp_with_advisory(busy_tcp, None)
                .unwrap_err()
                .kind(),
            ErrorKind::AddrInUse
        );
        drop(fallback_tcp);
        drop(occupied_tcp);

        // Occupy a loopback UDP port and verify advisory bind falls back cleanly to ephemeral.
        let occupied_udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let busy_udp = occupied_udp.local_addr().unwrap().port();
        let fallback_udp = bind_loopback_udp_with_advisory(0, Some(busy_udp))
            .await
            .unwrap();
        assert_ne!(fallback_udp.local_addr().unwrap().port(), busy_udp);
        drop(fallback_udp);
        drop(occupied_udp);
    }

    #[tokio::test]
    async fn stream_udp_tunnel_on_bound_fast_cancel_and_drop_aborts_tasks() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        use hogman_dag::{
            ALPN_STREAM, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
            SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
            sign_device_pop, wrap_gmk,
        };
        use hogman_net::endpoint::PenEndpointConfig;
        use hogman_net::stream::enforce_stream_direct_only;

        hogman_net::ensure_crypto_provider();

        let host_seed = [0x71u8; 32];
        let srv_sk = Ed25519SecretKey::from_bytes(host_seed);
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk1 = Gmk::generate().unwrap();
        let srv_kem = HybridKemKeyPair::generate().unwrap();
        let srv_ek = srv_kem.public_key().unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: srv_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: srv_ek.clone(),
                initial_device_pop: sign_device_pop(&srv_sk, &group_id, &srv_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &srv_ek,
                    &group_id,
                    1,
                    1,
                    &srv_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let authority_state = AuthorityState::from_genesis(genesis).unwrap();

        let pen_id = *group_id.as_bytes();
        let mut host_cfg = PenEndpointConfig::new(pen_id, host_seed, Vec::new());
        host_cfg.allow_relay_disabled = true;
        host_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
        host_cfg.alpns = vec![ALPN_STREAM.to_vec()];
        let host_ep = ManagedPenEndpoint::bind(host_cfg).await.unwrap();

        let mut client_cfg = PenEndpointConfig::new(pen_id, [0x72u8; 32], Vec::new());
        client_cfg.allow_relay_disabled = true;
        client_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
        let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

        let host_bg = host_ep.clone();
        let host_task = tokio::spawn(async move {
            let incoming = host_bg.endpoint().accept().await.expect("incoming");
            let srv_cfg = Arc::new(
                host_bg
                    .endpoint()
                    .create_server_config_builder(vec![ALPN_STREAM.to_vec()])
                    .set_transport_config(server_stream_transport_config(false, true))
                    .build(),
            );
            let conn = incoming
                .accept_with(srv_cfg)
                .unwrap()
                .await
                .unwrap();
            enforce_stream_direct_only(&conn, STREAM_DIRECT_BARRIER_TIMEOUT).await.unwrap();
            let (mut ack_send, mut bind_recv) = conn.accept_bi().await.unwrap();
            let _ = StreamBindPreamble::read_from(&mut bind_recv).await.unwrap();
            StreamBindAck::ok().write_to(&mut ack_send).await.unwrap();
            ack_send.finish().unwrap();
            conn.closed().await;
        });

        let first_call = Arc::new(AtomicBool::new(true));
        let slow_entered = Arc::new(tokio::sync::Notify::new());
        let slow_entered_tx = Arc::clone(&slow_entered);
        let monitor = LiveHostActivityMonitor {
            check_host_active: Arc::new(move || {
                if first_call.swap(false, AtomicOrdering::SeqCst) {
                    return Ok(true);
                }
                slow_entered_tx.notify_one();
                std::thread::sleep(Duration::from_secs(10));
                Ok(true)
            }),
            check_interval: Duration::from_millis(20),
        };

        let mut bound_tcp = None;
        let mut bound_udp = None;
        let tunnel = StreamUdpTunnel::start_verified_with_on_bound(
            client_ep.clone(),
            StreamUdpTunnelConfig {
                service: "mcsrv".to_owned(),
                gossip_entries_cbor: Vec::new(),
                host_addr: host_ep.local_addr(),
                proto: StreamProto::TcpUdp,
                local_tcp_port: 0,
                local_udp_port: 0,
                advisory_default_port: None,
                auto_reconnect: true,
                client_addr: None,
                udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
            },
            &authority_state,
            Some(monitor),
            |tcp, udp| {
                bound_tcp = tcp;
                bound_udp = udp;
            },
        )
        .await
        .expect("start_verified_with_on_bound");

        assert_eq!(bound_tcp, tunnel.local_tcp_addr());
        assert_eq!(bound_udp, tunnel.local_udp_addr());
        let tcp_port = bound_tcp.expect("tcp addr").port();
        let udp_port = bound_udp.expect("udp addr").port();

        tokio::time::timeout(Duration::from_secs(2), slow_entered.notified())
            .await
            .expect("supervisor entered slow host check");

        let drop_start = Instant::now();
        drop(tunnel);

        let mut rebind_ok = false;
        for _ in 0..40 {
            if bind_exclusive_loopback(tcp_port).is_ok()
                && bind_exclusive_loopback_udp(udp_port).is_ok()
            {
                rebind_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            rebind_ok,
            "dropping StreamUdpTunnel must abort forwarder tasks and release local TCP/UDP ports promptly"
        );
        assert!(
            drop_start.elapsed() < Duration::from_secs(2),
            "StreamUdpTunnel drop cleanup took too long: {:?}",
            drop_start.elapsed()
        );

        host_task.abort();
        client_ep.shutdown().await;
        host_ep.shutdown().await;
    }

    #[tokio::test]
    async fn t51_tcp_udp_companion_forwarder_n12_pins_send_half_and_fails_closed() {
        use std::net::Ipv4Addr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        use hogman_dag::{ALPN_STREAM, Ed25519SecretKey};
        use hogman_net::direct::selected_direct_path_id;
        use hogman_net::endpoint::{CaRootMode, PenEndpointConfig};
        use hogman_net::stream::{
            StreamBindAck, enforce_stream_direct_only, server_stream_transport_config,
        };

        hogman_net::ensure_crypto_provider();

        let pen_id = [0x92u8; 32];
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let client_sk = Ed25519SecretKey::generate().unwrap();
        let mut host_cfg = PenEndpointConfig::new(pen_id, *host_sk.as_bytes(), Vec::new());
        host_cfg.allow_relay_disabled = true;
        host_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        host_cfg.alpns = vec![ALPN_STREAM.to_vec()];
        host_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
        let host_ep = ManagedPenEndpoint::bind(host_cfg).await.unwrap();

        let mut client_cfg = PenEndpointConfig::new(pen_id, *client_sk.as_bytes(), Vec::new());
        client_cfg.allow_relay_disabled = true;
        client_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        client_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
        let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

        let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel::<()>();
        let host_bg = Arc::clone(&host_ep);
        let host_task = tokio::spawn(async move {
            let incoming = host_bg.endpoint().accept().await.expect("incoming");
            let srv_cfg = Arc::new(
                host_bg
                    .endpoint()
                    .create_server_config_builder(vec![ALPN_STREAM.to_vec()])
                    .set_transport_config(server_stream_transport_config(false, true))
                    .build(),
            );
            let conn = incoming.accept_with(srv_cfg).unwrap().await.unwrap();
            enforce_stream_direct_only(&conn, STREAM_DIRECT_BARRIER_TIMEOUT)
                .await
                .unwrap();
            let _ = srv_ready_tx.send(());

            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                tokio::spawn(async move {
                    if StreamBindPreamble::read_from(&mut recv).await.is_err() {
                        return;
                    }
                    if StreamBindAck::ok().write_to(&mut send).await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 4096];
                    while let Ok(Some(n)) = recv.read(&mut buf).await {
                        if send.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = send.finish();
                });
            }
        });

        let (client_conn, _direct_guard) = connect_stream_udp_direct(
            client_ep.endpoint(),
            host_ep.endpoint().addr(),
            STREAM_DIRECT_BARRIER_TIMEOUT,
        )
        .await
        .expect("direct ALPN_STREAM UDP connect");
        srv_ready_rx.await.unwrap();

        let client_conn_id = client_conn.stable_id();
        let client_remote_peer_id = *client_conn.remote_id().as_bytes();
        let expected_path_id = selected_direct_path_id(&client_conn)
            .expect("client_conn must have selected direct PathId");

        let listener = bind_exclusive_loopback(0).unwrap();
        let local_tcp_addr = listener.local_addr().unwrap();
        let (_conn_tx, conn_rx) = watch::channel(Some(client_conn.clone()));
        let stats = Arc::new(StreamUdpTunnelStats::default());
        let cancel = CancellationToken::new();

        let fwd_task = tokio::spawn(run_tcp_udp_companion_forwarder(
            listener,
            conn_rx,
            StreamBindPreamble::new("mcsrv").unwrap(),
            Arc::clone(&stats),
            cancel.clone(),
        ));

        // 1. Happy path: companion TCP stream MUST pin its send half before StreamBindPreamble
        //    and splice payload bidirectionally.
        let mut tcp1 = TcpStream::connect(local_tcp_addr).await.unwrap();
        tcp1.write_all(b"n12-tcpudp-ping").await.unwrap();
        let mut echo1 = [0u8; 15];
        tokio::time::timeout(Duration::from_secs(5), tcp1.read_exact(&mut echo1))
            .await
            .expect("companion echo timeout")
            .unwrap();
        assert_eq!(&echo1, b"n12-tcpudp-ping");
        drop(tcp1);

        let pins = crate::stream_forward::direct_pin_test_hooks::pins_for_conn(
            client_conn_id,
            client_remote_peer_id,
        );
        assert_eq!(
            pins.len(),
            1,
            "N12: TcpUdp companion forwarder must record exactly 1 direct pin, got {pins:?}"
        );
        assert_eq!(pins[0].conn_stable_id, client_conn_id);
        assert_eq!(pins[0].remote_peer_id, client_remote_peer_id);
        assert_eq!(pins[0].path_id, expected_path_id);
        assert_eq!(stats.tcp_streams_opened.load(Ordering::Relaxed), 1);

        // 2. Fail-closed path: forcing pin failure for `client_conn_id` MUST reset/abort the
        //    companion stream without sending StreamBindPreamble or opening a forwarded stream.
        {
            let _fail_guard =
                crate::stream_forward::direct_pin_test_hooks::ForcePinFailGuard::for_conn(
                    client_conn_id,
                    client_remote_peer_id,
                );
            let mut tcp2 = TcpStream::connect(local_tcp_addr).await.unwrap();
            tcp2.write_all(b"n12-tcpudp-fail").await.unwrap();
            let mut buf2 = Vec::new();
            let read_res =
                tokio::time::timeout(Duration::from_secs(5), tcp2.read_to_end(&mut buf2))
                    .await
                    .expect("N12: forced pin failure must close local TCP socket promptly");
            assert!(
                match read_res {
                    Ok(0) => true,
                    Err(_) => buf2.is_empty(),
                    Ok(_) => false,
                },
                "N12: forced pin failure must return 0 echoed bytes, got res={read_res:?} buf={buf2:?}"
            );
        }
        assert_eq!(
            stats.tcp_streams_opened.load(Ordering::Relaxed),
            1,
            "N12: failed direct-pin companion stream must never increment tcp_streams_opened"
        );
        assert_eq!(
            crate::stream_forward::direct_pin_test_hooks::pins_for_conn(
                client_conn_id,
                client_remote_peer_id,
            )
            .len(),
            1,
            "N12: failed pin attempt must not record a successful pin"
        );

        cancel.cancel();
        let _ = fwd_task.await;
        client_conn.close(VarInt::from_u32(0), b"done");
        host_task.abort();
        client_ep.shutdown().await;
        host_ep.shutdown().await;
    }
}
