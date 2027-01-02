//! Shared hardened client-side `ALPN_STREAM` transport (TCP, HTTP-identity, UDP, and TCP+UDP),
//! raw byte splicing, browser CSRF / DNS-rebinding guards, and local TCP / UDP / Unix socket
//! forwarders.
//!
//! Used by both daemon-coordinated `ipc.sock` `StreamDial` sessions and standalone
//! `hogman connect` sessions so security invariants are enforced identically in both paths:
//! - One dedicated `ALPN_STREAM` QUIC connection per service session (never pooling
//!   `direct_only` and `--allow-relay` services, or bulk TCP with low-latency UDP).
//! - Unconditional first-bytes HTTP/h2c prefix guard (`GET `, `POST `, `PUT `, `DELETE `,
//!   `HEAD `, `OPTIONS `, `PATCH `, `CONNECT `, `TRACE `, `PRI `) in raw `--bind` TCP mode
//!   before touching the remote peer.
//! - Explicit `--http` HTTP/1.1 request head validator (`<= 16 KiB`, `5 s` read timeout,
//!   single loopback `Host:<bound_port>`, absent `Origin`, absent or `none` `Sec-Fetch-Site`,
//!   strict single `Content-Length` or `Transfer-Encoding: chunked` framing, `Connection: close`
//!   hardening) failing closed with `400 Bad Request` / `403 Forbidden` before dialing remote,
//!   and unconditionally half-closing client→remote (`send.finish()`) after the declared single
//!   request body so pipelined/keep-alive second requests can never reach upstream.
//! - Direct-Only UDP / TCP+UDP tunneling over `ALPN_STREAM` (`StreamBindMode::UdpDatagram`,
//!   6-byte UDP framer, `UdpReplyLock`, `UdpNegativeUidCache`, `SO_EXCLUSIVEADDRUSE`, and
//!   optional seamless direct-path auto-reconnect).
//! - Hardened Unix domain socket forwarder (`DialGuard`, verified `0700` owner-only parent
//!   WITHOUT mutating parent permissions, refuse overwriting live sockets/symlinks/non-sockets,
//!   `0600` staged atomic bind, `peer_cred()` UID check on every `accept()`, `(dev, ino)`-checked
//!   unlink on teardown/drop).

#![forbid(unsafe_code)]

mod http;
mod udp;
mod udp_lock;

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::bail;
use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
#[cfg(unix)]
use tokio::io::AsyncWrite;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::debug;

#[cfg(unix)]
use hogman_hostd::ssrf::DialGuard;
use hogman_hostd::ssrf::unmap_ip;
use hogman_net::direct::{
    DirectLossReason, is_direct_selected, pin_send_stream_to_direct_path,
};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::stream::{
    MAX_STREAM_PREAMBLE_BYTES, STREAM_DIRECT_BARRIER_TIMEOUT, STREAM_RELAYED_CONNECT_TIMEOUT,
    StreamBindMode, StreamBindPreamble, connect_stream_direct,
    connect_stream_relayed_with_timeout, exchange_stream_bind,
};
use hogman_net::transport::PeerEndpointAddr;

use crate::peer_uid::verify_loopback_tcp_peer_uid;

pub use hogman_net::stream::{graceful_ephemeral_drain_and_close, splice_quic_and_stream};
pub(crate) use http::{
    HTTP_400_BAD_REQUEST_RESPONSE, HTTP_403_FORBIDDEN_RESPONSE,
    HTTP_503_SERVICE_UNAVAILABLE_RESPONSE,
};
pub use http::{
    HTTP_MODE_BODY_READ_TIMEOUT, HTTP_MODE_HEAD_READ_TIMEOUT, HttpHeadInspectOutcome,
    HttpHostPolicy, MAX_HTTP_MODE_HEAD_BYTES, MAX_HTTP_MODE_HEADERS,
    read_and_validate_http1_head, splice_quic_and_http1_stream,
};
pub use udp::{
    DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL, DEFAULT_MAX_UDP_TUNNEL_TCP_STREAMS, HostActivityChecker,
    LiveHostActivityMonitor, StreamUdpTunnel, StreamUdpTunnelConfig, StreamUdpTunnelStats,
    StreamUdpTunnelStatsSnapshot, bind_loopback_tcp_with_advisory, bind_loopback_udp_with_advisory,
    recv_reassembled_udp, send_fragmented_udp, verify_stream_host_active,
};
pub use udp_lock::{
    DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
    UDP_UID_NEGATIVE_CACHE_TTL, UdpLockCheck, UdpNegativeUidCache, UdpReplyLock,
};

/// Maximum concurrent local TCP or Unix connections forwarded over one `StreamDial` `--bind`
/// (`2x` headroom over `MAX_STREAM_MAX_PER_PEER = 64` for closing/draining tasks, `PERF-004`).
pub const MAX_LOCAL_STREAM_FORWARD_CONNS: usize = 128;

/// Copy buffer size per direction during raw bidirectional stream splicing (`64 KiB`, `PERF-006`).
#[cfg(unix)]
pub(super) const SPLICE_BUF_BYTES: usize = 64 * 1024;

/// Maximum time to inspect initial bytes in raw `--bind` TCP mode before forwarding (`5 s`).
pub const RAW_TCP_PREFIX_INSPECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Application QUIC reset/stop code used when cancelling a stream due to teardown or policy.
pub(super) const STREAM_ABORT_CODE: u32 = 1;

/// Exact case-sensitive HTTP/1.x and h2c (`PRI `) method prefixes blocked unconditionally on
/// raw `--bind` loopback TCP listeners to stop same-UID browser cross-protocol smuggling.
pub const HTTP_FORBIDDEN_PREFIXES: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"PRI ",
];

/// Typed error returned by [`StreamClientConnection::connect_typed_with_timeout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamConnectError {
    /// Direct P2P path was required (`allow_relay == false`) and the post-handshake QNT
    /// direct-path barrier timed out or the direct path dropped before use.
    DirectRequired(String),
    /// Connect or QUIC/relay handshake timed out before completing (before QNT started).
    Timeout(String),
    /// Underlying QUIC, address, or transport failure.
    Transport(String),
}

impl StreamConnectError {
    /// Returns the canonical fixed `last_error_reason` token for `ConnectSupervisor` state
    /// reporting (`"direct_loss"`, `"relay_handshake_timeout"`, or `"remote_closed"`).
    pub const fn dial_error_reason(&self) -> &'static str {
        match self {
            Self::DirectRequired(_) => "direct_loss",
            Self::Timeout(_) => "relay_handshake_timeout",
            Self::Transport(_) => "remote_closed",
        }
    }
}

impl fmt::Display for StreamConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirectRequired(msg) | Self::Timeout(msg) | Self::Transport(msg) => {
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for StreamConnectError {}

/// Typed error returned by [`StreamClientConnection::open_bound_stream_typed`] so
/// persistent `ConnectSupervisor` can distinguish uniform remote `StreamBindAck::Denied`
/// (`RT-2`: keep cached QUIC conn, record `"stream_denied"`) from QUIC transport errors
/// (`RT-6`: drop cached conn & execute 1 transparent reconnect).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamOpenError {
    /// Remote peer explicitly returned uniform `StreamBindAck::Denied`.
    Denied(String),
    /// Direct P2P path was lost on a `direct_only` connection.
    DirectLoss(String),
    /// QUIC connection or stream I/O error before receiving a valid bind ack.
    Transport(String),
}

impl fmt::Display for StreamOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied(msg) | Self::DirectLoss(msg) | Self::Transport(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for StreamOpenError {}

/// Returns `true` iff a raw QUIC/connect/bind error indicates the target host does not have an
/// active listener for the requested service or denied this device:
/// - TLS alert 120 (`no_application_protocol` / `peer doesn't support any known protocol` / `error 120` / `0x178`)
/// - Idle-host QUIC `CONNECTION_REFUSED` (`aborted by peer: the server refused to accept a new connection` / `CONNECTION_REFUSED`) when the host has 0 active listeners (`endpoint.alpns() == []`)
/// - Uniform `StreamBindAck::Denied` (`remote peer denied stream connection` / `stream_denied`).
pub fn is_unadvertised_or_denied_listener_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("peer doesn't support any known protocol")
        || lower.contains("no_application_protocol")
        || lower.contains("no application protocol")
        || lower.contains("error 120")
        || lower.contains("crypto_error(120)")
        || lower.contains("crypto(120)")
        || lower.contains("crypto error 120")
        || lower.contains("crypto_error 0x78")
        || lower.contains("0x178")
        || lower.contains("the server refused to accept a new connection")
        || lower.contains("connection_refused")
        || lower.contains("remote peer denied stream connection")
        || lower.contains("remote peer denied stream bind")
        || lower.contains("streambindack")
        || lower.contains("stream_denied")
}

struct AbortHandleOnDrop(AbortHandle);

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Dedicated outbound `ALPN_STREAM` QUIC connection opened for a single `StreamDial` session.
pub struct StreamClientConnection {
    conn: Connection,
    direct_only: bool,
    relayed: bool,
    direct_loss_cancel: CancellationToken,
    _direct_watch_abort: Option<AbortHandleOnDrop>,
}

impl fmt::Debug for StreamClientConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamClientConnection")
            .field("direct_only", &self.direct_only)
            .field("relayed", &self.relayed)
            .field("direct_lost", &self.direct_loss_cancel.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl StreamClientConnection {
    /// Opens a dedicated `ALPN_STREAM` QUIC connection (`direct_only` by default; clamped
    /// `256 KiB` windows when `allow_relay == true`).
    pub async fn connect(
        endpoint: &ManagedPenEndpoint,
        peer_addr: &PeerEndpointAddr,
        allow_relay: bool,
    ) -> anyhow::Result<Self> {
        Self::connect_typed(endpoint, peer_addr, allow_relay)
            .await
            .map_err(anyhow::Error::new)
    }

    /// Opens a dedicated `ALPN_STREAM` QUIC connection using default timeouts, returning a
    /// typed [`StreamConnectError`].
    pub async fn connect_typed(
        endpoint: &ManagedPenEndpoint,
        peer_addr: &PeerEndpointAddr,
        allow_relay: bool,
    ) -> Result<Self, StreamConnectError> {
        let timeout = if allow_relay {
            STREAM_RELAYED_CONNECT_TIMEOUT
        } else {
            STREAM_DIRECT_BARRIER_TIMEOUT
        };
        Self::connect_typed_with_timeout(endpoint, peer_addr, allow_relay, timeout).await
    }

    /// Opens a dedicated `ALPN_STREAM` QUIC connection bounded by `timeout`, returning a typed
    /// [`StreamConnectError`] distinguishing direct-only path failures, relay/QUIC handshake
    /// timeouts, and transport errors.
    pub async fn connect_typed_with_timeout(
        endpoint: &ManagedPenEndpoint,
        peer_addr: &PeerEndpointAddr,
        allow_relay: bool,
        timeout: Duration,
    ) -> Result<Self, StreamConnectError> {
        let iroh_addr = peer_addr
            .to_iroh_addr()
            .map_err(|err| StreamConnectError::Transport(err.to_string()))?;
        let direct_loss_cancel = CancellationToken::new();

        if allow_relay {
            let conn = connect_stream_relayed_with_timeout(endpoint.endpoint(), iroh_addr, timeout)
                .await
                .map_err(|err| match err {
                    hogman_net::NetError::HandshakeTimeout => StreamConnectError::Timeout(format!(
                        "stream relay/QUIC handshake timed out after {} ms",
                        timeout.as_millis()
                    )),
                    other => {
                        let msg = other.to_string();
                        if msg.contains("timed out") {
                            StreamConnectError::Timeout(msg)
                        } else {
                            StreamConnectError::Transport(msg)
                        }
                    }
                })?;
            let relayed = !is_direct_selected(&conn);
            return Ok(Self {
                conn,
                direct_only: false,
                relayed,
                direct_loss_cancel,
                _direct_watch_abort: None,
            });
        }

        let (conn, direct_guard) = connect_stream_direct(endpoint.endpoint(), iroh_addr, timeout)
            .await
            .map_err(|err| match err {
                hogman_net::NetError::DirectPathRequired => StreamConnectError::DirectRequired(
                    "direct-only path barrier timed out (zero stream bytes relayed; ensure remote peer is online and listening)"
                        .to_owned(),
                ),
                hogman_net::NetError::HandshakeTimeout => StreamConnectError::Timeout(format!(
                    "stream relay/QUIC handshake timed out before direct-path barrier started (after {} ms; check relay reachability and whether remote peer is online)",
                    timeout.as_millis()
                )),
                other => StreamConnectError::Transport(other.to_string()),
            })?;
        let (loss_rx, watch_abort) = direct_guard.into_parts();
        let loss_cancel = direct_loss_cancel.clone();
        let watch_task = tokio::spawn(async move {
            let _inner = AbortHandleOnDrop(watch_abort);
            let _reason: Result<DirectLossReason, _> = loss_rx.await;
            loss_cancel.cancel();
        });

        if direct_loss_cancel.is_cancelled() || !is_direct_selected(&conn) {
            watch_task.abort();
            conn.close(VarInt::from_u32(STREAM_ABORT_CODE), b"direct path lost");
            return Err(StreamConnectError::DirectRequired(
                "direct peer-to-peer path required for listener (set direct_only = false in hogman.toml on the listening host to permit relay)"
                    .to_owned(),
            ));
        }

        Ok(Self {
            conn,
            direct_only: true,
            relayed: false,
            direct_loss_cancel,
            _direct_watch_abort: Some(AbortHandleOnDrop(watch_task.abort_handle())),
        })
    }

    /// Returns `true` iff this connection is currently traversing `hogman-relay`.
    pub const fn is_relayed(&self) -> bool {
        self.relayed
    }

    /// Returns the underlying `iroh` QUIC [`Connection`].
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Returns the cancellation token fired immediately if a direct-only path is lost.
    pub fn direct_loss_token(&self) -> CancellationToken {
        self.direct_loss_cancel.clone()
    }

    /// Opens one fresh `ALPN_STREAM` bidirectional stream, exchanges `StreamBindPreamble`,
    /// and verifies `StreamBindAck::is_ok()`, distinguishing uniform remote `Denied` from
    /// QUIC transport / direct-loss errors (`RT-2`, `RT-6`).
    pub async fn open_bound_stream_typed(
        &self,
        preamble: &StreamBindPreamble,
    ) -> Result<(SendStream, RecvStream), StreamOpenError> {
        if self.direct_loss_cancel.is_cancelled() {
            return Err(StreamOpenError::DirectLoss(
                "direct P2P path lost".to_owned(),
            ));
        }
        let (mut send, mut recv) = self.conn.open_bi().await.map_err(|err| {
            if self.direct_loss_cancel.is_cancelled() {
                StreamOpenError::DirectLoss(format!("direct P2P path lost: {err}"))
            } else {
                StreamOpenError::Transport(format!("failed opening stream channel: {err}"))
            }
        })?;
        if self.direct_only
            && let Err(err) = pin_daemon_raw_send_to_direct_path(&self.conn, &send)
        {
            let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
            let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
            return Err(StreamOpenError::DirectLoss(format!(
                "direct P2P path required before stream bind: {err}"
            )));
        }
        let ack = match exchange_stream_bind(&mut send, &mut recv, preamble).await {
            Ok(ack) => ack,
            Err(err) => {
                let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
                let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
                return if self.direct_loss_cancel.is_cancelled() {
                    Err(StreamOpenError::DirectLoss(format!(
                        "direct P2P path lost during bind exchange: {err}"
                    )))
                } else {
                    Err(StreamOpenError::Transport(format!(
                        "stream handshake failed: {err}"
                    )))
                };
            }
        };
        if !ack.is_ok() {
            let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
            let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
            let target_desc = match &preamble.target {
                hogman_net::stream::StreamBindTarget::Named(svc) => format!("service '{svc}'"),
                hogman_net::stream::StreamBindTarget::Ephemeral(_) => {
                    "ephemeral stream".to_owned()
                }
            };
            return Err(StreamOpenError::Denied(format!(
                "remote peer denied stream connection for {target_desc} (unknown target, peer not allowlisted, concurrency limit, or upstream unavailable)"
            )));
        }
        Ok((send, recv))
    }

    /// Opens one fresh `ALPN_STREAM` bidirectional stream, exchanges `StreamBindPreamble`,
    /// and verifies `StreamBindAck::is_ok()`.
    pub async fn open_bound_stream(
        &self,
        preamble: &StreamBindPreamble,
    ) -> anyhow::Result<(SendStream, RecvStream)> {
        self.open_bound_stream_typed(preamble)
            .await
            .map_err(anyhow::Error::new)
    }

    /// Closes this dedicated QUIC connection cleanly.
    pub fn close(&self, reason: &[u8]) {
        self.conn.close(VarInt::from_u32(0), reason);
    }
}

/// Builds a [`StreamBindPreamble`] (`TcpStream` mode) for `service` carrying as many newest
/// gossip entries as fit strictly within [`MAX_STREAM_PREAMBLE_BYTES`] (`8 KiB`, `D-56`).
pub fn build_stream_bind_preamble(
    service: &str,
    gossip_entries_cbor: &[Vec<u8>],
) -> anyhow::Result<StreamBindPreamble> {
    build_stream_bind_preamble_with_mode(service, gossip_entries_cbor, StreamBindMode::TcpStream)
}

/// Builds a [`StreamBindPreamble`] (`UdpDatagram` mode) for `service` carrying as many newest
/// gossip entries as fit strictly within [`MAX_STREAM_PREAMBLE_BYTES`] (`8 KiB`, `D-56`).
pub fn build_stream_udp_bind_preamble(
    service: &str,
    gossip_entries_cbor: &[Vec<u8>],
) -> anyhow::Result<StreamBindPreamble> {
    build_stream_bind_preamble_with_mode(service, gossip_entries_cbor, StreamBindMode::UdpDatagram)
}

fn build_stream_bind_preamble_with_mode(
    service: &str,
    gossip_entries_cbor: &[Vec<u8>],
    mode: StreamBindMode,
) -> anyhow::Result<StreamBindPreamble> {
    if !gossip_entries_cbor.is_empty() {
        for start in 0..gossip_entries_cbor.len() {
            let slice = gossip_entries_cbor[start..].to_vec();
            if let Ok(candidate) = StreamBindPreamble::with_gossip_and_mode(service, slice, mode)
                && candidate
                    .to_wire_bytes()
                    .is_ok_and(|wire| wire.len() <= MAX_STREAM_PREAMBLE_BYTES)
            {
                return Ok(candidate);
            }
        }
    }
    Ok(StreamBindPreamble::with_gossip_and_mode(
        service,
        Vec::new(),
        mode,
    )?)
}

pub(super) struct ResetSendOnAbort {
    pub(super) send: SendStream,
    pub(super) abort_flag: Arc<AtomicBool>,
}

impl Drop for ResetSendOnAbort {
    fn drop(&mut self) {
        if self.abort_flag.load(Ordering::Acquire) {
            let _ = self.send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
        }
    }
}

pub(super) struct StopRecvOnAbort {
    pub(super) recv: RecvStream,
    pub(super) abort_flag: Arc<AtomicBool>,
}

impl Drop for StopRecvOnAbort {
    fn drop(&mut self) {
        if self.abort_flag.load(Ordering::Acquire) {
            let _ = self.recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
        }
    }
}

pub(super) fn is_write_stopped_io_err(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<iroh::endpoint::WriteError>())
        .is_some_and(|w| matches!(w, iroh::endpoint::WriteError::Stopped(_)))
}

/// Client-side raw stdio splice over an `ipc.sock` Unix stream after reading `{"ok":true}\n`.
///
/// Guarantees:
/// - Writes `buffered_prefix` (any remote banner bytes read into `BufReader` alongside the JSON
///   ack line) to `stdout` and flushes BEFORE entering raw bidirectional copy.
/// - Half-closes `write_half` cleanly on `stdin` EOF without cutting off remote replies.
/// - Exits cleanly without hanging on idle `stdin` if the daemon fully closes `ipc.sock`
///   (remote server disconnect, `hogman kick`, or daemon shutdown).
#[cfg(unix)]
pub async fn splice_unix_and_stdio<R, W>(
    mut read_half: tokio::net::unix::OwnedReadHalf,
    mut write_half: tokio::net::unix::OwnedWriteHalf,
    buffered_prefix: Vec<u8>,
    mut stdin: R,
    mut stdout: W,
    cancel: CancellationToken,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    if !buffered_prefix.is_empty() {
        stdout.write_all(&buffered_prefix).await?;
        stdout.flush().await?;
    }

    let peer_fully_closed = CancellationToken::new();
    let peer_closed_for_stdin = peer_fully_closed.clone();
    let cancel_for_stdin = cancel.clone();
    let cancel_for_stdout = cancel.clone();

    let sock_to_stdout = async move {
        struct CancelOnDrop(CancellationToken);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }
        let _peer_closed_guard = CancelOnDrop(peer_fully_closed);
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_for_stdout.cancelled() => return Ok::<(), io::Error>(()),
                res = read_half.read(&mut buf) => res?,
            };
            if n == 0 {
                let _ = stdout.flush().await;
                let _ = stdout.shutdown().await;
                break;
            }
            stdout.write_all(&buf[..n]).await?;
            stdout.flush().await?;
        }
        // Remote write half hit EOF. If the daemon closed the whole socket (revocation,
        // daemon shutdown, or full remote close), detect `is_write_closed()` so an idle
        // `stdin` reader does not hang forever, while still allowing upload-only sinks where
        // the daemon keeps the client->remote direction open.
        loop {
            tokio::select! {
                biased;
                _ = cancel_for_stdout.cancelled() => break,
                ready_res = read_half.as_ref().ready(tokio::io::Interest::WRITABLE) => {
                    match ready_res {
                        Ok(ready) if ready.is_write_closed() => {
                            break;
                        }
                        Ok(_) => {
                            tokio::select! {
                                biased;
                                _ = cancel_for_stdout.cancelled() => break,
                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                            }
                        }
                        Err(_) => {
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    };

    let stdin_to_sock = async move {
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_for_stdin.cancelled() => return Ok::<(), io::Error>(()),
                _ = peer_closed_for_stdin.cancelled() => return Ok::<(), io::Error>(()),
                res = stdin.read(&mut buf) => res?,
            };
            if n == 0 {
                let _ = write_half.shutdown().await;
                return Ok(());
            }
            if let Err(err) = write_half.write_all(&buf[..n]).await {
                if err.kind() == io::ErrorKind::BrokenPipe
                    || err.kind() == io::ErrorKind::ConnectionReset
                {
                    return Ok(());
                }
                return Err(err);
            }
        }
    };

    let (out_res, in_res) = tokio::join!(sock_to_stdout, stdin_to_sock);
    out_res?;
    in_res?;
    Ok(())
}

/// Outcome of inspecting leading bytes on a raw `--bind` loopback TCP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawTcpInspectOutcome {
    /// Leading bytes are non-HTTP and safe to forward to the remote peer.
    Allowed(Vec<u8>),
    /// Client closed immediately with zero bytes sent.
    EmptyEof,
    /// Leading bytes matched a forbidden HTTP/h2c prefix (`GET `, `POST `, `PRI `, etc.).
    BlockedHttpPrefix,
    /// Timed out waiting for non-ambiguous initial bytes.
    TimedOut,
    /// I/O error reading initial bytes.
    IoError(String),
}

/// Inspects the leading bytes arriving from a local TCP client BEFORE dialing the remote
/// peer, blocking any HTTP/1.x or h2c (`PRI `) request prefix unconditionally (handling
/// short/trickled reads cleanly up to 8 bytes or EOF).
pub async fn inspect_raw_tcp_initial_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> RawTcpInspectOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::with_capacity(64);
    let mut tmp = [0u8; 4096];

    loop {
        let read_res = tokio::time::timeout_at(deadline, reader.read(&mut tmp)).await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return RawTcpInspectOutcome::IoError(err.to_string()),
            Err(_) => return RawTcpInspectOutcome::TimedOut,
        };
        if n == 0 {
            if buf.is_empty() {
                return RawTcpInspectOutcome::EmptyEof;
            }
            return RawTcpInspectOutcome::Allowed(buf);
        }
        buf.extend_from_slice(&tmp[..n]);

        if HTTP_FORBIDDEN_PREFIXES
            .iter()
            .any(|prefix| buf.starts_with(prefix))
        {
            return RawTcpInspectOutcome::BlockedHttpPrefix;
        }

        let could_still_match = HTTP_FORBIDDEN_PREFIXES
            .iter()
            .any(|prefix| prefix.len() > buf.len() && prefix.starts_with(&buf));
        if !could_still_match {
            return RawTcpInspectOutcome::Allowed(buf);
        }
    }
}

/// RAII cleanup guard for a bound local Unix domain socket forwarder that unlinks the socket
/// path on drop ONLY if the path still refers to the exact `(dev, ino)` socket owned by
/// `expected_uid`.
#[cfg(unix)]
pub struct HardenedUnixSocketGuard {
    path: PathBuf,
    expected_uid: u32,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl HardenedUnixSocketGuard {
    /// Returns the bound Unix socket filesystem path owned by this guard.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
impl fmt::Debug for HardenedUnixSocketGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HardenedUnixSocketGuard")
            .field("path", &self.path)
            .field("expected_uid", &self.expected_uid)
            .finish()
    }
}

#[cfg(unix)]
impl Drop for HardenedUnixSocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.uid() == self.expected_uid
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn check_bind_unix_target_not_live(path: &Path, expected_uid: u32) -> anyhow::Result<bool> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => bail!(
            "failed inspecting bind Unix socket '{}': {err}",
            path.display()
        ),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to bind Unix socket at symlink '{}'",
                    path.display()
                );
            }
            if !meta.file_type().is_socket() {
                bail!(
                    "refusing to overwrite existing non-socket path '{}'",
                    path.display()
                );
            }
            if meta.uid() != expected_uid {
                bail!(
                    "refusing to overwrite Unix socket '{}' owned by uid {} (expected uid {expected_uid})",
                    path.display(),
                    meta.uid()
                );
            }
            // Probe liveness without unlinking first: ONLY a same-UID socket returning
            // ECONNREFUSED is provably stale; any live socket or ambiguous error fails closed.
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => bail!(
                    "refusing to overwrite live Unix socket '{}'",
                    path.display()
                ),
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => Ok(true),
                Err(err) => bail!(
                    "refusing to overwrite existing Unix socket '{}' whose liveness could not be disproved: {err}",
                    path.display()
                ),
            }
        }
    }
}

/// Binds a hardened `0600` Unix domain socket at `path` for `hogman connect --bind /path.sock`.
#[cfg(unix)]
pub fn bind_hardened_stream_unix_listener(
    path: &Path,
    dial_guard: &DialGuard,
) -> anyhow::Result<(tokio::net::UnixListener, u32, HardenedUnixSocketGuard)> {
    bind_hardened_stream_unix_listener_inner(path, dial_guard, false)
}

/// Like [`bind_hardened_stream_unix_listener`], for callers (`ConnectSupervisor` and daemon
/// `handle_stream_dial`) that have ALREADY exclusively registered `path` in
/// `dial_guard.try_register_forbidden_unix_path` before binding (`RT-5`).
#[cfg(unix)]
pub fn bind_hardened_stream_unix_listener_pre_registered(
    path: &Path,
    dial_guard: &DialGuard,
) -> anyhow::Result<(tokio::net::UnixListener, u32, HardenedUnixSocketGuard)> {
    bind_hardened_stream_unix_listener_inner(path, dial_guard, true)
}

#[cfg(unix)]
fn bind_hardened_stream_unix_listener_inner(
    path: &Path,
    dial_guard: &DialGuard,
    pre_registered: bool,
) -> anyhow::Result<(tokio::net::UnixListener, u32, HardenedUnixSocketGuard)> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    use hogman_hostd::unix_sock::{
        UnixSocketAccessMode, validate_unix_socket_path, verify_unix_socket_parent_nofollow,
    };

    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("bind Unix socket path must be valid UTF-8"))?;
    let validated = validate_unix_socket_path(raw)?;
    if pre_registered {
        dial_guard.check_unix_socket_path_static(&validated)?;
    } else {
        dial_guard.check_unix_socket_path(&validated)?;
    }

    let parent = validated.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "bind Unix socket '{}' has no parent directory",
            validated.display()
        )
    })?;
    // Strictly verify parent directory is real, non-symlink, same-UID, and mode 0700
    // WITHOUT calling chmod/set_permissions on parent!
    verify_unix_socket_parent_nofollow(parent, UnixSocketAccessMode::PrivateOwnerOnly)?;

    let expected_uid = crate::peer_uid::current_uid()
        .map_err(|err| anyhow::anyhow!("failed determining current UID: {err}"))?;
    let _was_stale = check_bind_unix_target_not_live(&validated, expected_uid)?;

    let mut rand_suffix = [0u8; 4];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| {
            anyhow::anyhow!("OS CSPRNG failed generating socket staging directory name")
        })?;
    let stage_dir = parent.join(format!(".s-{}", hex::encode(rand_suffix)));
    std::fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
    if let Err(err) = std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)) {
        let _ = std::fs::remove_dir(&stage_dir);
        return Err(err.into());
    }

    let staged_sock = stage_dir.join("s");
    let listener_res = (|| -> anyhow::Result<tokio::net::UnixListener> {
        let listener = tokio::net::UnixListener::bind(&staged_sock)?;
        std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600))?;
        let _ = check_bind_unix_target_not_live(&validated, expected_uid)?;
        std::fs::rename(&staged_sock, &validated)?;
        Ok(listener)
    })();

    let listener = match listener_res {
        Ok(l) => {
            let _ = std::fs::remove_dir(&stage_dir);
            l
        }
        Err(err) => {
            let _ = std::fs::remove_file(&staged_sock);
            let _ = std::fs::remove_dir(&stage_dir);
            return Err(err);
        }
    };

    let bound_meta = std::fs::symlink_metadata(&validated)?;
    let guard = HardenedUnixSocketGuard {
        path: validated,
        expected_uid,
        dev: bound_meta.dev(),
        ino: bound_meta.ino(),
    };
    Ok((listener, expected_uid, guard))
}

/// Bound remote `ALPN_STREAM` bi-stream returned by a [`LocalStreamOpener`] to
/// [`LocalBindForwarder`] after local peer-UID and HTTP/raw-TCP prefix checks pass (`RT-7`).
pub struct OpenedLocalForwardStream {
    pub send: SendStream,
    pub recv: RecvStream,
    /// Primary cancellation token for this stream (e.g. peer revocation or connect teardown).
    pub cancel: CancellationToken,
    /// Optional secondary cancellation token (e.g. direct-path loss on a `direct_only` conn).
    pub direct_loss_cancel: Option<CancellationToken>,
    /// RAII guard kept alive for the full duration of the splice (e.g. pool slot + peer cancel).
    pub _guard: Box<dyn Send + Sync>,
}

impl fmt::Debug for OpenedLocalForwardStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedLocalForwardStream")
            .field("cancelled", &self.cancel.is_cancelled())
            .field(
                "direct_loss_cancelled",
                &self
                    .direct_loss_cancel
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled),
            )
            .finish_non_exhaustive()
    }
}

/// Boxed future returned by [`LocalStreamOpener::open_stream`].
pub type LocalStreamOpenFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Option<OpenedLocalForwardStream>> + Send + 'a>,
>;

/// Strategy interface decoupling local TCP/UDS listener security enforcement
/// ([`LocalBindForwarder`]) from how outbound `ALPN_STREAM` bi-streams are acquired
/// (`PenStreamPool`, `ConnectSupervisor` policy + TOFU wrapper, or test fixtures).
pub trait LocalStreamOpener: Send + Sync + 'static {
    /// Returns whether this listener currently enforces `--http` / `http_identity` mode.
    /// Evaluated per accepted client BEFORE touching the remote peer (`RT-7`).
    fn is_http_mode(&self) -> bool;

    /// Opens one bound remote `ALPN_STREAM` bi-stream after local UID and framing checks pass.
    fn open_stream<'a>(&'a self, cancel: CancellationToken) -> LocalStreamOpenFuture<'a>;
}

enum BoundLocalListener {
    Tcp {
        listener: TcpListener,
        bound_addr: SocketAddr,
    },
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        expected_uid: u32,
        _unlink_guard: HardenedUnixSocketGuard,
    },
}

enum AcceptedLocalClient {
    Tcp {
        stream: tokio::net::TcpStream,
        peer_addr: SocketAddr,
        bound_addr: SocketAddr,
    },
    #[cfg(unix)]
    Unix {
        stream: tokio::net::UnixStream,
        expected_uid: u32,
    },
}

async fn accept_local_client(listener: &BoundLocalListener) -> io::Result<AcceptedLocalClient> {
    match listener {
        BoundLocalListener::Tcp {
            listener,
            bound_addr,
        } => {
            let (stream, peer_addr) = listener.accept().await?;
            Ok(AcceptedLocalClient::Tcp {
                stream,
                peer_addr,
                bound_addr: *bound_addr,
            })
        }
        #[cfg(unix)]
        BoundLocalListener::Unix {
            listener,
            expected_uid,
            ..
        } => {
            let (stream, _addr) = listener.accept().await?;
            Ok(AcceptedLocalClient::Unix {
                stream,
                expected_uid: *expected_uid,
            })
        }
    }
}

async fn write_http_response_and_close<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    response: &[u8],
) {
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let _ = writer.write_all(response).await;
        let _ = writer.flush().await;
        let _ = writer.shutdown().await;
    })
    .await;
}

/// Unified hardened local TCP or Unix domain socket forwarder shared by `ConnectSupervisor`
/// and `ipc.sock` `StreamDial`, bridging accepted local clients onto remote `ALPN_STREAM`
/// bi-streams via a [`LocalStreamOpener`].
pub struct LocalBindForwarder {
    local_tcp_addr: Option<SocketAddr>,
    #[cfg(unix)]
    local_unix_path: Option<PathBuf>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for LocalBindForwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalBindForwarder")
            .field("local_tcp_addr", &self.local_tcp_addr)
            .finish_non_exhaustive()
    }
}

impl LocalBindForwarder {
    /// Starts a hardened loopback TCP forwarder (raw HTTP-prefix-guarded OR `--http`
    /// header-validated), invoking `on_bound(bound_addr)` synchronously BEFORE spawning the
    /// accept loop so callers register the port in `DialGuard.forbidden_self_ports` first.
    pub async fn start_tcp<F>(
        bind_addr: SocketAddr,
        advisory_default_port: Option<u16>,
        opener: Arc<dyn LocalStreamOpener>,
        external_cancel: Option<CancellationToken>,
        on_bound: F,
    ) -> anyhow::Result<Self>
    where
        F: FnOnce(SocketAddr),
    {
        let canonical_ip = unmap_ip(bind_addr.ip());
        if !canonical_ip.is_loopback() {
            bail!(
                "refusing non-loopback --bind address {bind_addr}; loopback (127.0.0.1 / ::1) ONLY"
            );
        }
        let listener = match canonical_ip {
            IpAddr::V4(_) => {
                bind_loopback_tcp_with_advisory(bind_addr.port(), advisory_default_port)?
            }
            IpAddr::V6(_) => {
                if bind_addr.port() != 0 {
                    TcpListener::bind(SocketAddr::new(canonical_ip, bind_addr.port())).await?
                } else if let Some(dp) = advisory_default_port.filter(|&p| p >= 1024) {
                    match TcpListener::bind(SocketAddr::new(canonical_ip, dp)).await {
                        Ok(l) => l,
                        Err(err) if udp::is_advisory_bind_fallback_error(err.kind()) => {
                            TcpListener::bind(SocketAddr::new(canonical_ip, 0)).await?
                        }
                        Err(err) => return Err(err.into()),
                    }
                } else {
                    TcpListener::bind(SocketAddr::new(canonical_ip, 0)).await?
                }
            }
        };
        let bound_addr = listener.local_addr()?;
        on_bound(bound_addr);

        Ok(Self::spawn_accept_loop(
            BoundLocalListener::Tcp {
                listener,
                bound_addr,
            },
            Some(bound_addr),
            #[cfg(unix)]
            None,
            opener,
            external_cancel,
        ))
    }

    /// Starts a hardened owner-only `0600` Unix domain socket forwarder inside an already-`0700`
    /// parent directory (never calling `chmod` on the parent and never clobbering a live socket).
    /// When `pre_registered` is `true`, `bind_path` has already been reserved via
    /// `dial_guard.try_register_forbidden_unix_path` (`RT-5`).
    #[cfg(unix)]
    pub fn start_unix(
        bind_path: &Path,
        dial_guard: &DialGuard,
        pre_registered: bool,
        opener: Arc<dyn LocalStreamOpener>,
        external_cancel: Option<CancellationToken>,
    ) -> anyhow::Result<Self> {
        let (listener, expected_uid, unlink_guard) = if pre_registered {
            bind_hardened_stream_unix_listener_pre_registered(bind_path, dial_guard)?
        } else {
            bind_hardened_stream_unix_listener(bind_path, dial_guard)?
        };
        let bound_path = unlink_guard.path.clone();
        Ok(Self::spawn_accept_loop(
            BoundLocalListener::Unix {
                listener,
                expected_uid,
                _unlink_guard: unlink_guard,
            },
            None,
            Some(bound_path),
            opener,
            external_cancel,
        ))
    }

    fn spawn_accept_loop(
        bound: BoundLocalListener,
        local_tcp_addr: Option<SocketAddr>,
        #[cfg(unix)] local_unix_path: Option<PathBuf>,
        opener: Arc<dyn LocalStreamOpener>,
        external_cancel: Option<CancellationToken>,
    ) -> Self {
        let cancel = external_cancel
            .map(|parent| parent.child_token())
            .unwrap_or_default();
        let task_cancel = cancel.clone();
        let sem = Arc::new(Semaphore::new(MAX_LOCAL_STREAM_FORWARD_CONNS));

        let task = tokio::spawn(async move {
            let mut active: JoinSet<()> = JoinSet::new();
            let mut next_permit: Option<tokio::sync::OwnedSemaphorePermit> = None;

            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    Some(_) = active.join_next(), if !active.is_empty() => {}
                    permit = Arc::clone(&sem).acquire_owned(), if next_permit.is_none() => {
                        match permit {
                            Ok(p) => next_permit = Some(p),
                            Err(_) => break,
                        }
                    }
                    accepted = accept_local_client(&bound), if next_permit.is_some() => {
                        let client = match accepted {
                            Ok(c) => c,
                            Err(err) => {
                                debug!(%err, "local ALPN_STREAM forwarder accept error");
                                continue;
                            }
                        };
                        let permit = next_permit.take().expect("guarded by is_some()");
                        let opener_ref = Arc::clone(&opener);
                        let conn_cancel = task_cancel.child_token();
                        active.spawn(async move {
                            let _permit = permit;
                            serve_local_client(client, opener_ref, conn_cancel).await;
                        });
                    }
                }
            }

            drop(next_permit);
            active.shutdown().await;
            drop(bound);
        });

        Self {
            local_tcp_addr,
            #[cfg(unix)]
            local_unix_path,
            cancel,
            task: Some(task),
        }
    }

    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.local_tcp_addr
    }

    #[cfg(unix)]
    pub fn local_unix_path(&self) -> Option<&Path> {
        self.local_unix_path.as_deref()
    }

    /// Cancels the accept loop and active local connections and awaits clean cleanup
    /// (including unlinking any bound Unix socket).
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
    }
}

impl Drop for LocalBindForwarder {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Handles one accepted local TCP or Unix client enforcing `RT-7` unconditionally:
/// 1. Same-UID peer verification FIRST (`verify_loopback_tcp_peer_uid` / `peer_cred`).
/// 2. Pre-dial HTTP/1.1 anti-smuggling/CSRF check (`http_mode`) OR raw-TCP HTTP/h2c prefix check.
/// 3. Acquire remote `ALPN_STREAM` bi-stream via [`LocalStreamOpener`] (`503` only in `http_mode`).
/// 4. Splice with combined cancellation until EOF or revocation/direct-loss.
async fn serve_local_client(
    client: AcceptedLocalClient,
    opener: Arc<dyn LocalStreamOpener>,
    conn_cancel: CancellationToken,
) {
    let http_mode = opener.is_http_mode();

    match client {
        AcceptedLocalClient::Tcp {
            stream,
            peer_addr,
            bound_addr,
        } => {
            let _ = stream.set_nodelay(true);
            let uid_ok = tokio::task::spawn_blocking(move || {
                verify_loopback_tcp_peer_uid(peer_addr, bound_addr)
            })
            .await
            .is_ok_and(|res| res.is_ok());
            if !uid_ok {
                debug!(%peer_addr, %bound_addr, "rejected loopback ALPN_STREAM TCP peer");
                return;
            }
            let (local_read, local_write) = stream.into_split();
            inspect_and_splice_local_stream(
                local_read,
                local_write,
                http_mode,
                Some(bound_addr.port()),
                opener,
                conn_cancel,
            )
            .await;
        }
        #[cfg(unix)]
        AcceptedLocalClient::Unix {
            stream,
            expected_uid,
        } => {
            let peer_ok = stream
                .peer_cred()
                .is_ok_and(|cred| cred.uid() == expected_uid);
            if !peer_ok {
                debug!("rejected local ALPN_STREAM Unix peer with mismatched UID");
                return;
            }
            let (local_read, local_write) = stream.into_split();
            inspect_and_splice_local_stream(
                local_read,
                local_write,
                http_mode,
                None,
                opener,
                conn_cancel,
            )
            .await;
        }
    }
}

async fn inspect_and_splice_local_stream<R, W>(
    mut local_read: R,
    mut local_write: W,
    http_mode: bool,
    tcp_bound_port: Option<u16>,
    opener: Arc<dyn LocalStreamOpener>,
    conn_cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    enum LocalClientStart {
        Raw(Vec<u8>),
        Http1(Vec<u8>),
    }

    let start = if http_mode {
        let policy = match tcp_bound_port {
            Some(port) => HttpHostPolicy::LoopbackPort(port),
            None => HttpHostPolicy::UnixSocket,
        };
        let outcome = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => return,
            res = read_and_validate_http1_head(
                &mut local_read,
                policy,
                HTTP_MODE_HEAD_READ_TIMEOUT,
            ) => res,
        };
        match outcome {
            HttpHeadInspectOutcome::Allowed(prefix) => LocalClientStart::Http1(prefix),
            HttpHeadInspectOutcome::EmptyEof => return,
            HttpHeadInspectOutcome::BadRequest(reason) => {
                debug!(reason, "rejected malformed/ambiguous --http request before remote dial");
                write_http_response_and_close(&mut local_write, HTTP_400_BAD_REQUEST_RESPONSE)
                    .await;
                return;
            }
            HttpHeadInspectOutcome::Forbidden(reason) => {
                debug!(reason, "blocked local --http request before remote dial");
                write_http_response_and_close(&mut local_write, HTTP_403_FORBIDDEN_RESPONSE).await;
                return;
            }
        }
    } else if tcp_bound_port.is_some() {
        let outcome = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => return,
            res = inspect_raw_tcp_initial_bytes(&mut local_read, RAW_TCP_PREFIX_INSPECT_TIMEOUT) => res,
        };
        match outcome {
            RawTcpInspectOutcome::Allowed(bytes) => LocalClientStart::Raw(bytes),
            RawTcpInspectOutcome::EmptyEof
            | RawTcpInspectOutcome::BlockedHttpPrefix
            | RawTcpInspectOutcome::TimedOut
            | RawTcpInspectOutcome::IoError(_) => return,
        }
    } else {
        LocalClientStart::Raw(Vec::new())
    };

    let Some(opened) = opener.open_stream(conn_cancel.clone()).await else {
        if http_mode && !conn_cancel.is_cancelled() {
            write_http_response_and_close(&mut local_write, HTTP_503_SERVICE_UNAVAILABLE_RESPONSE)
                .await;
        }
        return;
    };

    let combined_cancel = conn_cancel.child_token();
    let watch_cancel = combined_cancel.clone();
    let peer_cancel = opened.cancel;
    let direct_loss = opened.direct_loss_cancel;
    let bridge_task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = watch_cancel.cancelled() => {}
            _ = peer_cancel.cancelled() => watch_cancel.cancel(),
            _ = async {
                match direct_loss {
                    Some(tok) => tok.cancelled().await,
                    None => std::future::pending().await,
                }
            } => watch_cancel.cancel(),
        }
    });

    let _guard = opened._guard;
    match start {
        LocalClientStart::Raw(initial_bytes) => {
            splice_quic_and_stream(
                opened.send,
                opened.recv,
                local_read,
                local_write,
                initial_bytes,
                combined_cancel,
            )
            .await;
        }
        LocalClientStart::Http1(prefix) => {
            splice_quic_and_http1_stream(
                opened.send,
                opened.recv,
                local_read,
                local_write,
                prefix,
                combined_cancel,
            )
            .await;
        }
    }
    bridge_task.abort();
}

#[inline]
pub(crate) fn pin_daemon_raw_send_to_direct_path(
    conn: &Connection,
    send: &SendStream,
) -> hogman_net::Result<hogman_net::direct::PathId> {
    #[cfg(test)]
    if direct_pin_test_hooks::is_forced_non_direct(conn.stable_id(), *conn.remote_id().as_bytes()) {
        let _ = hogman_net::direct::block_send_stream(send);
        return Err(hogman_net::NetError::DirectPathRequired);
    }
    let path_id = pin_send_stream_to_direct_path(conn, send)?;
    #[cfg(test)]
    direct_pin_test_hooks::record_pin(
        conn.stable_id(),
        *conn.remote_id().as_bytes(),
        u64::from(send.id()),
        path_id,
    );
    Ok(path_id)
}

#[inline]
pub(crate) fn pin_daemon_net_send_to_direct_path(
    conn: &hogman_net::transport::IrohPeerConnection,
    send: &hogman_net::transport::NetSendStream,
) -> hogman_net::Result<hogman_net::direct::PathId> {
    #[cfg(test)]
    if direct_pin_test_hooks::is_forced_non_direct(conn.inner().stable_id(), conn.remote_peer_id())
    {
        let _ = send.block_sending();
        return Err(hogman_net::NetError::DirectPathRequired);
    }
    let path_id = send.pin_to_direct_path(conn)?;
    #[cfg(test)]
    direct_pin_test_hooks::record_pin(
        conn.inner().stable_id(),
        conn.remote_peer_id(),
        send.stream_id(),
        path_id,
    );
    Ok(path_id)
}

#[cfg(test)]
pub(crate) mod direct_pin_test_hooks {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Mutex, OnceLock};

    use hogman_net::direct::PathId;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct RecordedDirectPin {
        pub(crate) conn_stable_id: usize,
        pub(crate) remote_peer_id: [u8; 32],
        pub(crate) stream_id: u64,
        pub(crate) path_id: PathId,
    }

    #[derive(Default)]
    struct HookState {
        pins_by_conn: HashMap<(usize, [u8; 32]), Vec<RecordedDirectPin>>,
        forced_non_direct_conns: HashSet<(usize, [u8; 32])>,
        forced_non_direct_peers: HashSet<[u8; 32]>,
    }

    fn state() -> &'static Mutex<HookState> {
        static STATE: OnceLock<Mutex<HookState>> = OnceLock::new();
        STATE.get_or_init(|| Mutex::new(HookState::default()))
    }

    pub(crate) fn is_forced_non_direct(conn_stable_id: usize, remote_peer_id: [u8; 32]) -> bool {
        let guard = state()
            .lock()
            .expect("daemon direct_pin_test_hooks lock poisoned");
        guard
            .forced_non_direct_conns
            .contains(&(conn_stable_id, remote_peer_id))
            || guard.forced_non_direct_peers.contains(&remote_peer_id)
    }

    pub(crate) fn record_pin(
        conn_stable_id: usize,
        remote_peer_id: [u8; 32],
        stream_id: u64,
        path_id: PathId,
    ) {
        state()
            .lock()
            .expect("daemon direct_pin_test_hooks lock poisoned")
            .pins_by_conn
            .entry((conn_stable_id, remote_peer_id))
            .or_default()
            .push(RecordedDirectPin {
                conn_stable_id,
                remote_peer_id,
                stream_id,
                path_id,
            });
    }

    pub(crate) fn pins_for_conn(
        conn_stable_id: usize,
        remote_peer_id: [u8; 32],
    ) -> Vec<RecordedDirectPin> {
        state()
            .lock()
            .expect("daemon direct_pin_test_hooks lock poisoned")
            .pins_by_conn
            .get(&(conn_stable_id, remote_peer_id))
            .cloned()
            .unwrap_or_default()
    }

    enum ForceTarget {
        Conn(usize, [u8; 32]),
        RemotePeer([u8; 32]),
    }

    pub(crate) struct ForcePinFailGuard {
        target: ForceTarget,
    }

    impl ForcePinFailGuard {
        pub(crate) fn for_conn(conn_stable_id: usize, remote_peer_id: [u8; 32]) -> Self {
            state()
                .lock()
                .expect("daemon direct_pin_test_hooks lock poisoned")
                .forced_non_direct_conns
                .insert((conn_stable_id, remote_peer_id));
            Self {
                target: ForceTarget::Conn(conn_stable_id, remote_peer_id),
            }
        }

        pub(crate) fn for_remote_peer(remote_peer_id: [u8; 32]) -> Self {
            state()
                .lock()
                .expect("daemon direct_pin_test_hooks lock poisoned")
                .forced_non_direct_peers
                .insert(remote_peer_id);
            Self {
                target: ForceTarget::RemotePeer(remote_peer_id),
            }
        }
    }

    impl Drop for ForcePinFailGuard {
        fn drop(&mut self) {
            if let Ok(mut guard) = state().lock() {
                match self.target {
                    ForceTarget::Conn(id, peer) => {
                        guard.forced_non_direct_conns.remove(&(id, peer));
                    }
                    ForceTarget::RemotePeer(peer) => {
                        guard.forced_non_direct_peers.remove(&peer);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn raw_tcp_prefix_guard_blocks_all_http_and_h2c_prefixes_including_trickled_reads() {
        for &prefix in HTTP_FORBIDDEN_PREFIXES {
            // Single-chunk HTTP request
            let mut req = prefix.to_vec();
            req.extend_from_slice(b"/ HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n");
            let mut slice = req.as_slice();
            assert_eq!(
                inspect_raw_tcp_initial_bytes(&mut slice, Duration::from_secs(1)).await,
                RawTcpInspectOutcome::BlockedHttpPrefix,
                "single-chunk prefix {:?} must be blocked",
                String::from_utf8_lossy(prefix)
            );

            // 1-byte-at-a-time trickled write over duplex
            let (mut writer, mut reader) = tokio::io::duplex(64);
            let p_owned = prefix.to_vec();
            let feed = tokio::spawn(async move {
                for &b in &p_owned {
                    writer.write_all(&[b]).await.unwrap();
                    tokio::task::yield_now().await;
                }
                let _ = writer.write_all(b"/path").await;
            });
            assert_eq!(
                inspect_raw_tcp_initial_bytes(&mut reader, Duration::from_secs(1)).await,
                RawTcpInspectOutcome::BlockedHttpPrefix,
                "trickled prefix {:?} must be blocked",
                String::from_utf8_lossy(prefix)
            );
            let _ = feed.await;
        }
    }

    #[tokio::test]
    async fn raw_tcp_prefix_guard_allows_binary_ssh_postgres_and_diverging_short_streams() {
        // 1-byte binary ping (never waits for 8 bytes!)
        let (mut w, mut r) = tokio::io::duplex(64);
        w.write_all(&[0x00]).await.unwrap();
        assert_eq!(
            inspect_raw_tcp_initial_bytes(&mut r, Duration::from_secs(1)).await,
            RawTcpInspectOutcome::Allowed(vec![0x00])
        );

        // Postgres SSLRequest startup bytes
        let pg = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
        let mut pg_slice = pg.as_slice();
        assert_eq!(
            inspect_raw_tcp_initial_bytes(&mut pg_slice, Duration::from_secs(1)).await,
            RawTcpInspectOutcome::Allowed(pg.to_vec())
        );

        // SSH client banner
        let ssh = b"SSH-2.0-OpenSSH_9.6\r\n";
        let mut ssh_slice = ssh.as_slice();
        assert_eq!(
            inspect_raw_tcp_initial_bytes(&mut ssh_slice, Duration::from_secs(1)).await,
            RawTcpInspectOutcome::Allowed(ssh.to_vec())
        );

        // Diverges after partial prefix match (`GETX` or `GX` or lowercase `get `)
        for allowed in [b"GETX".as_slice(), b"GX", b"get / HTTP/1.1", b"GE"] {
            let mut s = allowed;
            assert_eq!(
                inspect_raw_tcp_initial_bytes(&mut s, Duration::from_secs(1)).await,
                RawTcpInspectOutcome::Allowed(allowed.to_vec()),
                "non-HTTP payload {:?} must be allowed",
                String::from_utf8_lossy(allowed)
            );
        }

        // Empty EOF
        let mut empty: &[u8] = b"";
        assert_eq!(
            inspect_raw_tcp_initial_bytes(&mut empty, Duration::from_secs(1)).await,
            RawTcpInspectOutcome::EmptyEof
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hardened_unix_bind_checks_0700_without_chmod_refuses_live_socket_and_unlinks_cleanly()
    {
        use std::os::unix::fs::PermissionsExt;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let root = std::env::temp_dir().join(format!("hm-sf-uds-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dial_guard = DialGuard::new().with_forbidden_unix_prefixes(vec![state_dir.clone()]);

        // 1. Non-0700 parent dir rejected WITHOUT mutating its permissions!
        let loose_dir = root.join("loose");
        std::fs::create_dir_all(&loose_dir).unwrap();
        std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = bind_hardened_stream_unix_listener(&loose_dir.join("app.sock"), &dial_guard)
            .unwrap_err();
        assert!(
            err.to_string().contains("0700") || err.to_string().contains("permissions"),
            "unexpected loose-dir error: {err:#}"
        );
        let mode_after = std::fs::symlink_metadata(&loose_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_after, 0o755,
            "bind MUST NEVER chmod/mutate the parent directory"
        );

        // 2. DialGuard-blocked state_dir rejected fail-closed!
        assert!(
            bind_hardened_stream_unix_listener(&state_dir.join("sneaky.sock"), &dial_guard)
                .is_err()
        );

        // 3. Existing LIVE Unix socket rejected without clobbering it!
        let priv_dir = root.join("priv");
        std::fs::create_dir_all(&priv_dir).unwrap();
        std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let live_path = priv_dir.join("live.sock");
        let live_listener = tokio::net::UnixListener::bind(&live_path).unwrap();
        let live_err = bind_hardened_stream_unix_listener(&live_path, &dial_guard).unwrap_err();
        assert!(
            live_err.to_string().contains("live Unix socket"),
            "expected live-socket refusal, got: {live_err:#}"
        );
        let connect_ok = tokio::net::UnixStream::connect(&live_path).await;
        assert!(connect_ok.is_ok(), "live socket must remain untouched");
        drop(live_listener);

        // 4. Stale same-UID socket (ECONNREFUSED) replaced cleanly with mode 0600 and unlinked on drop!
        let (listener, uid, guard) =
            bind_hardened_stream_unix_listener(&live_path, &dial_guard).expect("replace stale");
        assert_eq!(uid, crate::peer_uid::current_uid().unwrap());
        let sock_mode = std::fs::symlink_metadata(&live_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);
        drop(listener);
        drop(guard);
        assert!(
            !live_path.exists(),
            "dropping HardenedUnixSocketGuard must unlink the bound socket"
        );

        // 5. Existing regular file rejected without clobbering!
        let reg_file = priv_dir.join("regular.txt");
        std::fs::write(&reg_file, b"keep-me").unwrap();
        assert!(bind_hardened_stream_unix_listener(&reg_file, &dial_guard).is_err());
        assert_eq!(std::fs::read(&reg_file).unwrap(), b"keep-me");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn perf004_tcp_http_forwarder_handles_high_concurrency_and_returns_503_on_denied() {
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::ensure_crypto_provider;
        use hogman_net::stream::{StreamBindAck, StreamBindPreamble};
        use tokio::io::AsyncReadExt;

        const {
            assert!(
                MAX_LOCAL_STREAM_FORWARD_CONNS >= 128,
                "MAX_LOCAL_STREAM_FORWARD_CONNS must stay >= 128 for C=32..64 bursts (PERF-004)"
            );
        }

        ensure_crypto_provider();
        let pen_id = [0x61; 32];

        let mut srv_cfg = PenEndpointConfig::new(pen_id, [11u8; 32], Vec::new());
        srv_cfg.allow_relay_disabled = true;
        srv_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        srv_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        srv_cfg.alpns = vec![hogman_dag::ALPN_STREAM.to_vec()];

        let mut cli_cfg = PenEndpointConfig::new(pen_id, [12u8; 32], Vec::new());
        cli_cfg.allow_relay_disabled = true;
        cli_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

        let srv_ep = ManagedPenEndpoint::bind(srv_cfg).await.unwrap();
        let cli_ep = ManagedPenEndpoint::bind(cli_cfg).await.unwrap();
        let srv_addr = srv_ep.local_addr();

        let srv_cancel = CancellationToken::new();
        let srv_cancel_c = srv_cancel.clone();
        let srv_ep_c = srv_ep.clone();
        let srv_task = tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    _ = srv_cancel_c.cancelled() => break,
                    inc = srv_ep_c.endpoint().accept() => match inc {
                        Some(inc) => inc,
                        None => break,
                    }
                };
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let conn_cancel = srv_cancel_c.clone();
                tokio::spawn(async move {
                    loop {
                        let bi = tokio::select! {
                            _ = conn_cancel.cancelled() => break,
                            res = conn.accept_bi() => match res {
                                Ok(pair) => pair,
                                Err(_) => break,
                            }
                        };
                        tokio::spawn(async move {
                            let (mut send, mut recv) = bi;
                            let Ok(preamble) = StreamBindPreamble::read_from_with_timeout(
                                &mut recv,
                                Duration::from_secs(5),
                            )
                            .await
                            else {
                                return;
                            };
                            if preamble.service() == Some("deny-svc") {
                                let _ = StreamBindAck::denied().write_to(&mut send).await;
                                let _ = send.finish();
                                return;
                            }
                            let _ = StreamBindAck::ok().write_to(&mut send).await;
                            let _ = recv.read_to_end(64 * 1024).await;
                            let _ = send
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await;
                            let _ = send.finish();
                        });
                    }
                });
            }
        });

        struct StaticConnOpener {
            conn: Arc<StreamClientConnection>,
            preamble: StreamBindPreamble,
            http_mode: bool,
        }
        impl LocalStreamOpener for StaticConnOpener {
            fn is_http_mode(&self) -> bool {
                self.http_mode
            }
            fn open_stream<'a>(&'a self, cancel: CancellationToken) -> LocalStreamOpenFuture<'a> {
                Box::pin(async move {
                    let direct_loss = self.conn.direct_loss_token();
                    let bound = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return None,
                        _ = direct_loss.cancelled() => return None,
                        res = self.conn.open_bound_stream(&self.preamble) => res.ok()?,
                    };
                    Some(OpenedLocalForwardStream {
                        send: bound.0,
                        recv: bound.1,
                        cancel: CancellationToken::new(),
                        direct_loss_cancel: Some(direct_loss),
                        _guard: Box::new(()),
                    })
                })
            }
        }

        let conn_ok = StreamClientConnection::connect(&cli_ep, &srv_addr, false)
            .await
            .expect("connect ok");
        let fwd_ok = LocalBindForwarder::start_tcp(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(StaticConnOpener {
                conn: Arc::new(conn_ok),
                preamble: StreamBindPreamble::new("ok-svc").unwrap(),
                http_mode: true,
            }),
            None,
            |_| {},
        )
        .await
        .expect("start_tcp ok");
        let addr_ok = fwd_ok.local_tcp_addr().unwrap();

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..48usize {
            tasks.spawn(async move {
                let mut tcp = tokio::net::TcpStream::connect(addr_ok).await.unwrap();
                let req = format!(
                    "GET /ping/{i} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    addr_ok.port()
                );
                tcp.write_all(req.as_bytes()).await.unwrap();
                let mut resp = Vec::new();
                tcp.read_to_end(&mut resp).await.unwrap();
                String::from_utf8_lossy(&resp).into_owned()
            });
        }
        let mut ok_count = 0usize;
        while let Some(res) = tasks.join_next().await {
            let resp = res.expect("client task");
            assert!(
                resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("\r\n\r\nok"),
                "expected 200 OK, got: {resp:?}"
            );
            ok_count += 1;
        }
        assert_eq!(ok_count, 48);
        fwd_ok.shutdown().await;

        let conn_deny = StreamClientConnection::connect(&cli_ep, &srv_addr, false)
            .await
            .expect("connect deny");
        let fwd_deny = LocalBindForwarder::start_tcp(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(StaticConnOpener {
                conn: Arc::new(conn_deny),
                preamble: StreamBindPreamble::new("deny-svc").unwrap(),
                http_mode: true,
            }),
            None,
            |_| {},
        )
        .await
        .expect("start_tcp deny");
        let addr_deny = fwd_deny.local_tcp_addr().unwrap();
        let mut tcp = tokio::net::TcpStream::connect(addr_deny).await.unwrap();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr_deny.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tcp.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 503 Service Unavailable"),
            "expected HTTP 503 on Denied bind, got: {resp_str:?}"
        );
        fwd_deny.shutdown().await;

        srv_cancel.cancel();
        let _ = srv_task.await;
        cli_ep.shutdown().await;
        srv_ep.shutdown().await;
    }

    #[tokio::test]
    async fn dx_p0_1_stop_sending_early_413_response_is_not_truncated_and_releases_permit() {
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::ensure_crypto_provider;
        use hogman_net::stream::{StreamBindAck, StreamBindPreamble};
        use tokio::io::AsyncReadExt;

        ensure_crypto_provider();
        let pen_id = [0x62; 32];

        let mut srv_cfg = PenEndpointConfig::new(pen_id, [21u8; 32], Vec::new());
        srv_cfg.allow_relay_disabled = true;
        srv_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        srv_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        srv_cfg.alpns = vec![hogman_dag::ALPN_STREAM.to_vec()];

        let mut cli_cfg = PenEndpointConfig::new(pen_id, [22u8; 32], Vec::new());
        cli_cfg.allow_relay_disabled = true;
        cli_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

        let srv_ep = ManagedPenEndpoint::bind(srv_cfg).await.unwrap();
        let cli_ep = ManagedPenEndpoint::bind(cli_cfg).await.unwrap();
        let srv_addr = srv_ep.local_addr();

        let body_413 = "payload exceeds 64 KiB limit — full early error body must arrive intact!\n"
            .repeat(64);
        let full_413_response = format!(
            "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body_413.len(),
            body_413
        );
        let expected_413 = full_413_response.clone();

        let srv_cancel = CancellationToken::new();
        let srv_cancel_c = srv_cancel.clone();
        let srv_ep_c = srv_ep.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep_c.endpoint().accept().await.expect("incoming");
            let conn = incoming.await.expect("accept");
            for _ in 0..2 {
                let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
                let resp = full_413_response.clone();
                tokio::spawn(async move {
                    let _preamble = StreamBindPreamble::read_from_with_timeout(
                        &mut recv,
                        Duration::from_secs(5),
                    )
                    .await
                    .expect("preamble");
                    StreamBindAck::ok().write_to(&mut send).await.expect("ack");

                    let mut prefix = [0u8; 64];
                    let _ = recv.read(&mut prefix).await;
                    let _ = recv.stop(VarInt::from_u32(0));
                    send.write_all(resp.as_bytes()).await.expect("write 413");
                    send.finish().expect("finish 413");
                });
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), srv_cancel_c.cancelled()).await;
        });

        let cli_conn = Arc::new(
            StreamClientConnection::connect(&cli_ep, &srv_addr, false)
                .await
                .expect("connect"),
        );
        let preamble = StreamBindPreamble::new("upload-svc").unwrap();

        {
            let (send, recv) = cli_conn.open_bound_stream(&preamble).await.unwrap();
            let (client_side, splice_side) = tokio::io::duplex(256 * 1024);
            let (splice_read, splice_write) = tokio::io::split(splice_side);
            let splice_cancel = CancellationToken::new();
            let splice_task = tokio::spawn(splice_quic_and_stream(
                send,
                recv,
                splice_read,
                splice_write,
                b"POST /upload HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 1048576\r\n\r\n"
                    .to_vec(),
                splice_cancel,
            ));

            let (mut client_read, _client_write_held_open) = tokio::io::split(client_side);
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), client_read.read_to_end(&mut got))
                .await
                .expect("client must read complete 413 to EOF even while holding write side open")
                .expect("read_to_end ok");
            assert_eq!(
                String::from_utf8(got).unwrap(),
                expected_413,
                "early 413 response MUST NOT be truncated on STOP_SENDING"
            );
            let completed = tokio::time::timeout(Duration::from_secs(3), splice_task)
                .await
                .expect("splice_quic_and_stream must exit promptly after STOP_SENDING + response EOF (no permit leak)")
                .expect("splice task ok");
            assert!(completed, "STOP_SENDING + response EOF splice must complete cleanly");
        }

        {
            let (send, recv) = cli_conn.open_bound_stream(&preamble).await.unwrap();
            let (client_side, splice_side) = tokio::io::duplex(256 * 1024);
            let (splice_read, splice_write) = tokio::io::split(splice_side);
            let mut prefix =
                b"POST /upload HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n"
                    .to_vec();
            prefix.extend(std::iter::repeat_n(b'X', 256));
            let splice_task = tokio::spawn(splice_quic_and_http1_stream(
                send,
                recv,
                splice_read,
                splice_write,
                prefix,
                CancellationToken::new(),
            ));

            let (mut client_read, _client_write_held_open) = tokio::io::split(client_side);
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), client_read.read_to_end(&mut got))
                .await
                .expect("HTTP client must read complete 413 to EOF")
                .expect("read_to_end ok");
            assert_eq!(
                String::from_utf8(got).unwrap(),
                expected_413,
                "early 413 response in --http mode MUST NOT be truncated on STOP_SENDING"
            );
            tokio::time::timeout(Duration::from_secs(3), splice_task)
                .await
                .expect("splice_quic_and_http1_stream must exit promptly after STOP_SENDING + response EOF")
                .expect("splice task ok");
        }

        srv_cancel.cancel();
        cli_conn.close(b"done");
        let _ = srv_task.await;
        cli_ep.shutdown().await;
        srv_ep.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sec_p1_4_unix_socket_http_mode_forwarder_enforces_host_and_returns_503_on_denied() {
        use std::os::unix::fs::PermissionsExt;

        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::ensure_crypto_provider;
        use hogman_net::stream::{StreamBindAck, StreamBindPreamble};

        ensure_crypto_provider();
        let pen_id = [0x63; 32];
        let mut srv_cfg = PenEndpointConfig::new(pen_id, [31u8; 32], Vec::new());
        srv_cfg.allow_relay_disabled = true;
        srv_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        srv_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        srv_cfg.alpns = vec![hogman_dag::ALPN_STREAM.to_vec()];

        let mut cli_cfg = PenEndpointConfig::new(pen_id, [32u8; 32], Vec::new());
        cli_cfg.allow_relay_disabled = true;
        cli_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

        let srv_ep = ManagedPenEndpoint::bind(srv_cfg).await.unwrap();
        let cli_ep = ManagedPenEndpoint::bind(cli_cfg).await.unwrap();
        let srv_addr = srv_ep.local_addr();

        let remote_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let remote_hits_c = Arc::clone(&remote_hits);
        let srv_cancel = CancellationToken::new();
        let srv_cancel_c = srv_cancel.clone();
        let srv_ep_c = srv_ep.clone();
        let srv_task = tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    _ = srv_cancel_c.cancelled() => break,
                    inc = srv_ep_c.endpoint().accept() => match inc {
                        Some(inc) => inc,
                        None => break,
                    }
                };
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let hits = Arc::clone(&remote_hits_c);
                let conn_cancel = srv_cancel_c.clone();
                tokio::spawn(async move {
                    loop {
                        let bi = tokio::select! {
                            _ = conn_cancel.cancelled() => break,
                            res = conn.accept_bi() => match res {
                                Ok(pair) => pair,
                                Err(_) => break,
                            }
                        };
                        let hits_i = Arc::clone(&hits);
                        tokio::spawn(async move {
                            let (mut send, mut recv) = bi;
                            let Ok(preamble) = StreamBindPreamble::read_from_with_timeout(
                                &mut recv,
                                Duration::from_secs(5),
                            )
                            .await
                            else {
                                return;
                            };
                            hits_i.fetch_add(1, Ordering::SeqCst);
                            if preamble.service() == Some("deny-uds") {
                                let _ = StreamBindAck::denied().write_to(&mut send).await;
                                let _ = send.finish();
                                return;
                            }
                            let _ = StreamBindAck::ok().write_to(&mut send).await;
                            let _ = recv.read_to_end(64 * 1024).await;
                            let _ = send
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nuds-ok",
                                )
                                .await;
                            let _ = send.finish();
                        });
                    }
                });
            }
        });

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-uds-http-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dg = DialGuard::new();

        struct StaticUnixOpener {
            conn: Arc<StreamClientConnection>,
            preamble: StreamBindPreamble,
            http_mode: bool,
        }
        impl LocalStreamOpener for StaticUnixOpener {
            fn is_http_mode(&self) -> bool {
                self.http_mode
            }
            fn open_stream<'a>(&'a self, cancel: CancellationToken) -> LocalStreamOpenFuture<'a> {
                Box::pin(async move {
                    let direct_loss = self.conn.direct_loss_token();
                    let bound = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return None,
                        _ = direct_loss.cancelled() => return None,
                        res = self.conn.open_bound_stream(&self.preamble) => res.ok()?,
                    };
                    Some(OpenedLocalForwardStream {
                        send: bound.0,
                        recv: bound.1,
                        cancel: CancellationToken::new(),
                        direct_loss_cancel: Some(direct_loss),
                        _guard: Box::new(()),
                    })
                })
            }
        }

        let conn_ok = Arc::new(
            StreamClientConnection::connect(&cli_ep, &srv_addr, false)
                .await
                .unwrap(),
        );
        let sock_ok = dir.join("ok.sock");
        let fwd_ok = LocalBindForwarder::start_unix(
            &sock_ok,
            &dg,
            false,
            Arc::new(StaticUnixOpener {
                conn: Arc::clone(&conn_ok),
                preamble: StreamBindPreamble::new("ok-uds").unwrap(),
                http_mode: true,
            }),
            None,
        )
        .unwrap();

        {
            let mut u = tokio::net::UnixStream::connect(&sock_ok).await.unwrap();
            u.write_all(b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            u.read_to_end(&mut resp).await.unwrap();
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403 Forbidden"),
                "got: {:?}",
                String::from_utf8_lossy(&resp)
            );
            assert_eq!(remote_hits.load(Ordering::SeqCst), 0);
        }

        {
            let mut u = tokio::net::UnixStream::connect(&sock_ok).await.unwrap();
            u.write_all(b"GET /api/tags HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            u.read_to_end(&mut resp).await.unwrap();
            let s = String::from_utf8_lossy(&resp);
            assert!(
                s.starts_with("HTTP/1.1 200 OK") && s.ends_with("\r\n\r\nuds-ok"),
                "got: {s:?}"
            );
            assert_eq!(remote_hits.load(Ordering::SeqCst), 1);
        }
        fwd_ok.shutdown().await;

        let sock_deny = dir.join("deny.sock");
        let fwd_deny = LocalBindForwarder::start_unix(
            &sock_deny,
            &dg,
            false,
            Arc::new(StaticUnixOpener {
                conn: Arc::clone(&conn_ok),
                preamble: StreamBindPreamble::new("deny-uds").unwrap(),
                http_mode: true,
            }),
            None,
        )
        .unwrap();
        {
            let mut u = tokio::net::UnixStream::connect(&sock_deny).await.unwrap();
            u.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:11434\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            u.read_to_end(&mut resp).await.unwrap();
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 503 Service Unavailable"),
                "got: {:?}",
                String::from_utf8_lossy(&resp)
            );
        }
        fwd_deny.shutdown().await;

        srv_cancel.cancel();
        conn_ok.close(b"done");
        let _ = srv_task.await;
        cli_ep.shutdown().await;
        srv_ep.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fric024_stream_connect_error_classifies_handshake_timeout_distinctly_from_direct_loss() {
        assert_eq!(
            StreamConnectError::DirectRequired("barrier".to_owned()).dial_error_reason(),
            "direct_loss"
        );
        assert_eq!(
            StreamConnectError::Timeout("handshake".to_owned()).dial_error_reason(),
            "relay_handshake_timeout"
        );
        assert_eq!(
            StreamConnectError::Transport("reset".to_owned()).dial_error_reason(),
            "remote_closed"
        );
    }

    #[tokio::test]
    async fn fric024_direct_connect_to_unreachable_peer_classifies_as_relay_handshake_timeout() {
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

        hogman_net::ensure_crypto_provider();
        let pen_id = [0x91; 32];
        let mut cli_cfg = PenEndpointConfig::new(pen_id, [0x91; 32], Vec::new());
        cli_cfg.allow_relay_disabled = true;
        cli_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let cli_ep = ManagedPenEndpoint::bind(cli_cfg).await.unwrap();

        let mut ghost_cfg = PenEndpointConfig::new(pen_id, [0x92; 32], Vec::new());
        ghost_cfg.allow_relay_disabled = true;
        ghost_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        ghost_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let ghost_ep = ManagedPenEndpoint::bind(ghost_cfg).await.unwrap();
        let ghost_addrs = ghost_ep.bound_sockets();
        let ghost_id = *ghost_ep.endpoint().id().as_bytes();
        ghost_ep.shutdown().await;

        let mut peer_addr = PeerEndpointAddr::new(ghost_id);
        for a in ghost_addrs {
            peer_addr = peer_addr.with_direct_addr(a);
        }

        let err = StreamClientConnection::connect_typed_with_timeout(
            &cli_ep,
            &peer_addr,
            false,
            Duration::from_millis(200),
        )
        .await
        .expect_err("unreachable direct peer must fail");

        assert!(
            matches!(err, StreamConnectError::Timeout(_)),
            "expected StreamConnectError::Timeout for pre-QNT handshake timeout, got {err:?}"
        );
        assert_eq!(err.dial_error_reason(), "relay_handshake_timeout");

        cli_ep.shutdown().await;
    }

    #[test]
    fn idle_host_connection_refused_matches_unadvertised_or_denied_listener_error() {
        for raw in [
            "hogman-stream/1 handshake failed: connection lost: connection aborted by peer: the server refused to accept a new connection",
            "aborted by peer: the server refused to accept a new connection",
            "hogman-stream/1 handshake failed: TransportErrorCode::CONNECTION_REFUSED",
        ] {
            assert!(
                is_unadvertised_or_denied_listener_error(raw),
                "idle-host CONNECTION_REFUSED variant must match: {raw}"
            );
        }

        for non_match in [
            "Connection refused (os error 61)",
            "direct-only path barrier timed out",
            "connection lost: timed out",
        ] {
            assert!(
                !is_unadvertised_or_denied_listener_error(non_match),
                "unrelated error must not match unadvertised listener detector: {non_match}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run038_splice_unix_and_stdio_shuts_down_stdout_on_remote_eof_for_openssh_and_preserves_upload_sink()
    {
        use tokio::net::UnixStream;

        // Part A: OpenSSH `ProxyCommand` `UnixStream::pair()` TCP `sshd` scenario (daemon ONLY
        // half-closes `ipc.sock` via `shutdown(Write)`, NO `STOP_SENDING` yet). `splice_unix_and_stdio`
        // must immediately call `stdout.shutdown()`, delivering EOF to the OpenSSH peer so it
        // closes its write side and the whole splice tears down in < 500 ms.
        {
            let (ipc_daemon, ipc_cli) = UnixStream::pair().expect("ipc unix pair");
            let (mut ipc_d_read, mut ipc_d_write) = ipc_daemon.into_split();
            let (ipc_c_read, ipc_c_write) = ipc_cli.into_split();

            let (ssh_peer, proxy_stdio) = UnixStream::pair().expect("openssh socketpair");
            let (mut ssh_read, ssh_write) = ssh_peer.into_split();
            let (proxy_stdin, proxy_stdout) = proxy_stdio.into_split();

            let daemon_task = tokio::spawn(async move {
                ipc_d_write.write_all(b"SSH-2.0-sshd\r\n").await.unwrap();
                ipc_d_write.flush().await.unwrap();
                // Half-close write half ONLY (exact TCP `sshd` FIN behavior — keep read half open).
                ipc_d_write.shutdown().await.unwrap();
                let mut client_tail = Vec::new();
                ipc_d_read.read_to_end(&mut client_tail).await.unwrap();
                assert!(client_tail.is_empty());
                // Now drop both halves so `is_write_closed()` fires on the CLI side.
                drop(ipc_d_write);
                drop(ipc_d_read);
            });

            let splice_task = tokio::spawn(splice_unix_and_stdio(
                ipc_c_read,
                ipc_c_write,
                Vec::new(),
                proxy_stdin,
                proxy_stdout,
                CancellationToken::new(),
            ));

            // OpenSSH peer sees EOF immediately because `splice_unix_and_stdio` called `stdout.shutdown()`!
            let mut banner = Vec::new();
            tokio::time::timeout(Duration::from_millis(500), ssh_read.read_to_end(&mut banner))
                .await
                .expect("OpenSSH peer must see stdout EOF within 500 ms on remote half-close")
                .unwrap();
            assert_eq!(banner, b"SSH-2.0-sshd\r\n");

            // OpenSSH reacts to remote EOF by closing its write side.
            drop(ssh_write);
            drop(ssh_read);

            tokio::time::timeout(Duration::from_millis(500), daemon_task)
                .await
                .expect("daemon side must finish within 500 ms")
                .unwrap();
            tokio::time::timeout(Duration::from_millis(500), splice_task)
                .await
                .expect("splice_unix_and_stdio must unwind within 500 ms")
                .unwrap()
                .unwrap();
        }

        // Part B: Upload-only half-close sink preserved! Remote sends header + `shutdown(Write)`
        // ONLY; client observes stdout EOF, waits past the 50 ms readiness poll, THEN uploads
        // payload over stdin and closes stdin.
        {
            let (ipc_daemon, ipc_cli) = UnixStream::pair().expect("ipc unix pair");
            let (mut ipc_d_read, mut ipc_d_write) = ipc_daemon.into_split();
            let (ipc_c_read, ipc_c_write) = ipc_cli.into_split();

            let (ssh_peer, proxy_stdio) = UnixStream::pair().expect("stdio socketpair");
            let (mut peer_read, mut peer_write) = ssh_peer.into_split();
            let (proxy_stdin, proxy_stdout) = proxy_stdio.into_split();

            let daemon_task = tokio::spawn(async move {
                ipc_d_write.write_all(b"SINK-READY\n").await.unwrap();
                ipc_d_write.flush().await.unwrap();
                ipc_d_write.shutdown().await.unwrap();
                let mut uploaded = Vec::new();
                ipc_d_read.read_to_end(&mut uploaded).await.unwrap();
                drop(ipc_d_write);
                drop(ipc_d_read);
                uploaded
            });

            let splice_task = tokio::spawn(splice_unix_and_stdio(
                ipc_c_read,
                ipc_c_write,
                Vec::new(),
                proxy_stdin,
                proxy_stdout,
                CancellationToken::new(),
            ));

            let mut header = Vec::new();
            tokio::time::timeout(Duration::from_millis(500), peer_read.read_to_end(&mut header))
                .await
                .expect("upload sink header + stdout EOF must arrive within 500 ms")
                .unwrap();
            assert_eq!(header, b"SINK-READY\n");

            tokio::time::sleep(Duration::from_millis(120)).await;
            peer_write
                .write_all(b"post-eof-upload-payload-12345")
                .await
                .unwrap();
            peer_write.shutdown().await.unwrap();
            drop(peer_write);
            drop(peer_read);

            let uploaded = tokio::time::timeout(Duration::from_secs(1), daemon_task)
                .await
                .expect("daemon must receive full upload")
                .unwrap();
            assert_eq!(uploaded, b"post-eof-upload-payload-12345");
            tokio::time::timeout(Duration::from_secs(1), splice_task)
                .await
                .expect("upload sink splice must finish cleanly")
                .unwrap()
                .unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run038_e2e_hostd_uds_full_close_unwinds_daemon_and_stdio_with_idle_stdin() {
        use std::os::unix::fs::PermissionsExt;

        use hogman_dag::test_support::DagFixture;
        use hogman_dag::{ALPN_STREAM, Ed25519SecretKey};
        use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, AllowedPeers};
        use hogman_hostd::config::HostdConfig;
        use hogman_hostd::http_proxy::ShareCertResolver;
        use hogman_hostd::ssrf::UpstreamPolicy;
        use hogman_hostd::stream_host::{StreamHostRegistry, StreamServiceSpec, StreamTarget};
        use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::stream::{StreamBindAck, StreamBindPreamble, exchange_stream_bind};
        use tokio::net::{UnixListener, UnixStream};

        hogman_net::ensure_crypto_provider();
        let mut fx = DagFixture::new_pen_with_options("r038pen", true, false);
        let peer1 = fx.add_device(false);

        let mk_ep = |sk: &Ed25519SecretKey, alpns: Vec<Vec<u8>>| {
            let group_id = *fx.group_id.as_bytes();
            let sk_bytes = *sk.as_bytes();
            async move {
                let mut cfg = PenEndpointConfig::new(group_id, sk_bytes, Vec::new());
                cfg.allow_relay_disabled = true;
                cfg.https_probes = false;
                cfg.ca_mode = CaRootMode::Embedded {
                    extra_roots: Vec::new(),
                };
                cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
                cfg.alpns = alpns;
                ManagedPenEndpoint::bind(cfg).await.unwrap()
            }
        };

        let host_ep = mk_ep(
            &fx.initial_device_sk,
            vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()],
        )
        .await;
        let cli_ep = mk_ep(&peer1.sk, Vec::new()).await;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let base = std::path::PathBuf::from("/tmp").join(format!("hm-r038-dmn-{}", hex::encode(rnd)));
        let run_dir = base.join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = run_dir.join("backend.sock");

        let ln = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let close_gate = Arc::new(tokio::sync::Notify::new());
        let close_gate_bg = Arc::clone(&close_gate);
        let backend = tokio::spawn(async move {
            let (mut sock, _) = ln.accept().await.unwrap();
            close_gate_bg.notified().await;
            let _ = sock.write_all(b"backend-denied\r\n").await;
            let _ = sock.flush().await;
            drop(sock);
        });

        let registry = StreamHostRegistry::new();
        let dial_guard = DialGuard::new();
        let _reg = registry
            .register(
                StreamServiceSpec::new(
                    "ssh-uds",
                    StreamTarget::UnixSocket(sock_path.clone()),
                    AllowedPeers::AllPenMembers,
                )
                .with_concurrency_for_test(1, 1),
                &dial_guard,
            )
            .unwrap();

        let hostd_cfg = HostdConfig {
            group_id: fx.group_id,
            pen_slug: "r038pen".to_owned(),
            pen_apex: "p.example".to_owned(),
            pinned_genesis_hash: Some(fx.state.genesis_hash()),
            pinned_pk_owner: Some(fx.owner_sk.public_key()),
            min_owner_epoch: 1,
            allowed_relay_urls: Vec::new(),
            allow_relay_disabled: true,
            allow_insecure_http: true,
            bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            acme_storage_dir: None,
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            upstream_policy: UpstreamPolicy::default(),
            shares: Vec::new(),
            shares_file: None,
            cert_status_file: None,
            max_streams_per_peer: 8,
            max_requests_per_share: 8,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 5_000,
        };
        let mut opts = EmbeddedHostdOptions::new(
            Arc::clone(&host_ep),
            Ed25519SecretKey::from_bytes(*fx.initial_device_sk.as_bytes()),
        );
        opts.dial_guard = dial_guard;
        opts.stream_registry = Some(Arc::clone(&registry));
        let server =
            HostdServer::start_embedded(hostd_cfg, fx.state.clone(), ShareCertResolver::new(), opts)
                .await
                .unwrap();

        let host_cancel = CancellationToken::new();
        let run_srv = Arc::clone(&server);
        let run_cancel = host_cancel.clone();
        let host_task = tokio::spawn(async move { run_srv.run(run_cancel).await });

        let (cli_conn, _direct_guard) = hogman_net::stream::connect_stream_direct(
            cli_ep.endpoint(),
            server.local_addr().to_iroh_addr().unwrap(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let (mut send, mut recv) = cli_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("ssh-uds").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        close_gate.notify_one();

        // Wire real `splice_quic_and_stream` <-> Unix `ipc.sock` <-> `splice_unix_and_stdio`
        // with an idle stdin that NEVER closes!
        let (ipc_daemon, ipc_cli) = UnixStream::pair().unwrap();
        let (ipc_d_read, ipc_d_write) = ipc_daemon.into_split();
        let (ipc_c_read, ipc_c_write) = ipc_cli.into_split();
        let (_idle_stdin_tx, idle_stdin_rx) = tokio::io::duplex(64);
        let mut stdout_buf = Vec::new();

        let daemon_splice = tokio::spawn(splice_quic_and_stream(
            send,
            recv,
            ipc_d_read,
            ipc_d_write,
            Vec::new(),
            CancellationToken::new(),
        ));

        tokio::time::timeout(
            Duration::from_secs(1),
            splice_unix_and_stdio(
                ipc_c_read,
                ipc_c_write,
                Vec::new(),
                idle_stdin_rx,
                &mut stdout_buf,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("splice_unix_and_stdio must exit within 1 s despite idle stdin")
        .unwrap();

        let daemon_clean = tokio::time::timeout(Duration::from_secs(1), daemon_splice)
            .await
            .expect("daemon splice_quic_and_stream must exit within 1 s")
            .unwrap();
        assert!(daemon_clean);
        assert_eq!(stdout_buf, b"backend-denied\r\n");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while registry.get("ssh-uds").unwrap().active_streams() != 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        cli_conn.close(0u32.into(), b"done");
        host_cancel.cancel();
        host_task.await.unwrap().unwrap();
        backend.await.unwrap();
        cli_ep.shutdown().await;
        host_ep.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn t51_stream_client_connection_direct_only_pins_without_premature_fin_and_allow_relay_unpinned()
    {
        use std::collections::HashSet;

        use hogman_dag::Ed25519SecretKey;
        use hogman_dag::test_support::DagFixture;
        use hogman_hostd::acl::AllowedPeers;
        use hogman_hostd::config::HostdConfig;
        use hogman_hostd::http_proxy::ShareCertResolver;
        use hogman_hostd::ssrf::{DialGuard, UpstreamPolicy};
        use hogman_hostd::stream_host::{StreamHostRegistry, StreamServiceSpec, StreamTarget};
        use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        hogman_net::ensure_crypto_provider();
        let mut fx = DagFixture::new_pen_with_options("t51pen", true, false);
        let client_dev = fx.add_device(false);
        let client_sk = client_dev.sk;

        // Simple loopback TCP echo backend.
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mut host_ep_cfg = PenEndpointConfig::new(
            *fx.group_id.as_bytes(),
            *fx.initial_device_sk.as_bytes(),
            Vec::new(),
        );
        host_ep_cfg.allow_relay_disabled = true;
        host_ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        host_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let host_ep = ManagedPenEndpoint::bind(host_ep_cfg).await.unwrap();

        let mut cli_ep_cfg = PenEndpointConfig::new(
            *fx.group_id.as_bytes(),
            *client_sk.as_bytes(),
            Vec::new(),
        );
        cli_ep_cfg.allow_relay_disabled = true;
        cli_ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cli_ep_cfg.alpns = Vec::new();
        cli_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let cli_ep = ManagedPenEndpoint::bind(cli_ep_cfg).await.unwrap();

        let dial_guard = DialGuard::default();
        let registry = StreamHostRegistry::new();
        let mut allowed = HashSet::new();
        allowed.insert(client_sk.public_key());

        let _direct_reg = registry
            .register(
                StreamServiceSpec::new(
                    "direct-echo",
                    StreamTarget::LoopbackAddr(echo_addr),
                    AllowedPeers::Explicit(allowed.clone()),
                ),
                &dial_guard,
            )
            .unwrap();
        let mut relayed_spec = StreamServiceSpec::new(
            "relayed-echo",
            StreamTarget::LoopbackAddr(echo_addr),
            AllowedPeers::Explicit(allowed),
        );
        relayed_spec.direct_only = false;
        let _relayed_reg = registry.register(relayed_spec, &dial_guard).unwrap();

        let hostd_cfg = HostdConfig {
            group_id: fx.group_id,
            pen_slug: "t51pen".to_owned(),
            pen_apex: "p.example".to_owned(),
            pinned_genesis_hash: Some(fx.state.genesis_hash()),
            pinned_pk_owner: Some(fx.owner_sk.public_key()),
            min_owner_epoch: 1,
            allowed_relay_urls: Vec::new(),
            allow_relay_disabled: true,
            allow_insecure_http: true,
            bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            acme_storage_dir: None,
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            upstream_policy: UpstreamPolicy::default(),
            shares: Vec::new(),
            shares_file: None,
            cert_status_file: None,
            max_streams_per_peer: 8,
            max_requests_per_share: 8,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 5_000,
        };
        let mut opts = EmbeddedHostdOptions::new(
            Arc::clone(&host_ep),
            Ed25519SecretKey::from_bytes(*fx.initial_device_sk.as_bytes()),
        );
        opts.dial_guard = dial_guard;
        opts.stream_registry = Some(Arc::clone(&registry));
        let server =
            HostdServer::start_embedded(hostd_cfg, fx.state.clone(), ShareCertResolver::new(), opts)
                .await
                .unwrap();

        let host_cancel = CancellationToken::new();
        let run_srv = Arc::clone(&server);
        let run_cancel = host_cancel.clone();
        let host_task = tokio::spawn(async move { run_srv.run(run_cancel).await });
        let host_peer_addr = server.local_addr();

        // 1. Direct-only connection (`allow_relay == false` -> `direct_only == true`):
        //    pins send stream on both client and hostd without premature FIN across multiple chunks.
        let direct_conn = StreamClientConnection::connect(&cli_ep, &host_peer_addr, false)
            .await
            .expect("direct_only connect");
        assert!(direct_conn.direct_only);
        let direct_conn_id = direct_conn.connection().stable_id();
        let direct_remote_peer_id = *direct_conn.connection().remote_id().as_bytes();
        let expected_direct_path_id =
            hogman_net::direct::selected_direct_path_id(direct_conn.connection())
                .expect("direct_conn must have selected direct PathId");
        let (mut send_d, mut recv_d) = direct_conn
            .open_bound_stream(&StreamBindPreamble::new("direct-echo").unwrap())
            .await
            .expect("direct_only open_bound_stream");
        let send_d_id = u64::from(send_d.id());
        let direct_pins =
            direct_pin_test_hooks::pins_for_conn(direct_conn_id, direct_remote_peer_id);
        assert_eq!(
            direct_pins.len(),
            1,
            "N8: direct_only StreamClientConnection must record exactly 1 client send-half pin, got {direct_pins:?}"
        );
        assert_eq!(direct_pins[0].conn_stable_id, direct_conn_id);
        assert_eq!(direct_pins[0].remote_peer_id, direct_remote_peer_id);
        assert_eq!(direct_pins[0].stream_id, send_d_id);
        assert_eq!(direct_pins[0].path_id, expected_direct_path_id);

        let chunk1 = vec![0x41u8; 8192];
        let chunk2 = vec![0x42u8; 8192];
        send_d.write_all(&chunk1).await.unwrap();
        let mut echo1 = vec![0u8; chunk1.len()];
        recv_d.read_exact(&mut echo1).await.unwrap();
        assert_eq!(echo1, chunk1);
        send_d.write_all(&chunk2).await.unwrap();
        send_d.finish().unwrap();
        let echo2 = recv_d.read_to_end(16 * 1024).await.unwrap();
        assert_eq!(echo2, chunk2);

        // 1b. N8 fail-closed check: forcing direct-pin failure on `direct_conn` MUST fail
        //     `open_bound_stream_typed` with `StreamOpenError::DirectLoss` and record no new pin!
        {
            let _fail_guard = direct_pin_test_hooks::ForcePinFailGuard::for_conn(
                direct_conn_id,
                direct_remote_peer_id,
            );
            let open_err = direct_conn
                .open_bound_stream_typed(&StreamBindPreamble::new("direct-echo").unwrap())
                .await
                .expect_err("N8: forced direct-pin failure must fail closed with DirectLoss");
            assert!(
                matches!(open_err, StreamOpenError::DirectLoss(_)),
                "N8: expected StreamOpenError::DirectLoss, got {open_err:?}"
            );
        }
        assert_eq!(
            direct_pin_test_hooks::pins_for_conn(direct_conn_id, direct_remote_peer_id).len(),
            1,
            "N8: failed pin attempt must not record a successful pin"
        );
        direct_conn.close(b"done");

        // 2. Relay-allowed connection (`allow_relay == true` -> `direct_only == false`):
        //    remains unpinned even when currently on a direct loopback path and still succeeds
        //    even when ForcePinFailGuard is armed for its connection!
        let relayed_conn = StreamClientConnection::connect(&cli_ep, &host_peer_addr, true)
            .await
            .expect("allow_relay connect");
        assert!(
            !relayed_conn.direct_only,
            "allow_relay == true must NOT set direct_only even when currently on direct path"
        );
        let relayed_conn_id = relayed_conn.connection().stable_id();
        let relayed_remote_peer_id = *relayed_conn.connection().remote_id().as_bytes();
        let _relayed_fail_guard = direct_pin_test_hooks::ForcePinFailGuard::for_conn(
            relayed_conn_id,
            relayed_remote_peer_id,
        );
        let (mut send_r, mut recv_r) = relayed_conn
            .open_bound_stream(&StreamBindPreamble::new("relayed-echo").unwrap())
            .await
            .expect("allow_relay open_bound_stream");
        send_r.write_all(b"unpinned-ok").await.unwrap();
        send_r.finish().unwrap();
        let echo_r = recv_r.read_to_end(1024).await.unwrap();
        assert_eq!(echo_r, b"unpinned-ok");
        assert!(
            direct_pin_test_hooks::pins_for_conn(relayed_conn_id, relayed_remote_peer_id)
                .is_empty(),
            "N8: allow_relay == true must record 0 client send-half pins"
        );
        relayed_conn.close(b"done");

        host_cancel.cancel();
        host_task.await.unwrap().unwrap();
        echo_task.abort();
        cli_ep.shutdown().await;
        host_ep.shutdown().await;
    }
}
