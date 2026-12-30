//! Shared hardened client-side `ALPN_STREAM` transport, raw byte splicing, browser
//! CSRF / DNS-rebinding guards, and local TCP / Unix socket forwarders.
//!
//! Used by both daemon-coordinated `ipc.sock` `StreamDial` sessions and standalone
//! `hogman dial` sessions so security invariants are enforced identically in both paths:
//! - One dedicated `ALPN_STREAM` QUIC connection per dial session (never pooling
//!   `direct_only` and `--allow-relay` services).
//! - Unconditional first-bytes HTTP/h2c prefix guard (`GET `, `POST `, `PUT `, `DELETE `,
//!   `HEAD `, `OPTIONS `, `PATCH `, `CONNECT `, `TRACE `, `PRI `) in raw `--bind` TCP mode
//!   before touching the remote peer.
//! - Explicit `--http` HTTP/1.1 request head validator (`<= 16 KiB`, `5 s` read timeout,
//!   single loopback `Host:<bound_port>`, absent `Origin`, absent or `none` `Sec-Fetch-Site`,
//!   strict single `Content-Length` or `Transfer-Encoding: chunked` framing, `Connection: close`
//!   hardening) failing closed with `400 Bad Request` / `403 Forbidden` before dialing remote,
//!   and unconditionally half-closing client→remote (`send.finish()`) after the declared single
//!   request body so pipelined/keep-alive second requests can never reach upstream.
//! - Hardened Unix domain socket forwarder (`DialGuard`, verified `0700` owner-only parent
//!   WITHOUT mutating parent permissions, refuse overwriting live sockets/symlinks/non-sockets,
//!   `0600` staged atomic bind, `peer_cred()` UID check on every `accept()`, `(dev, ino)`-checked
//!   unlink on teardown/drop).

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::bail;
use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::debug;

#[cfg(unix)]
use hogman_hostd::ssrf::DialGuard;
use hogman_hostd::ssrf::unmap_ip;
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::game::{DirectLossReason, is_direct_selected};
use hogman_net::stream::{
    MAX_STREAM_PREAMBLE_BYTES, STREAM_DIRECT_BARRIER_TIMEOUT, STREAM_RELAYED_CONNECT_TIMEOUT,
    StreamBindPreamble, connect_stream_direct, connect_stream_relayed_with_timeout,
    exchange_stream_bind,
};
use hogman_net::transport::PeerEndpointAddr;

use crate::peer_uid::verify_loopback_tcp_peer_uid;

/// Maximum concurrent local TCP or Unix connections forwarded over one `StreamDial` `--bind`
/// (`2x` headroom over `MAX_STREAM_MAX_PER_PEER = 64` for closing/draining tasks, `PERF-004`).
pub const MAX_LOCAL_STREAM_FORWARD_CONNS: usize = 128;

/// Copy buffer size per direction during raw bidirectional stream splicing (`64 KiB`, `PERF-006`).
const SPLICE_BUF_BYTES: usize = 64 * 1024;

/// Maximum time to inspect initial bytes in raw `--bind` TCP mode before forwarding (`5 s`).
pub const RAW_TCP_PREFIX_INSPECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum HTTP/1.1 request head size (including `\r\n\r\n`) accepted in `--http` mode (`16 KiB`).
pub const MAX_HTTP_MODE_HEAD_BYTES: usize = 16 * 1024;

/// Maximum time to read the complete HTTP/1.1 request head in `--http` mode (`5 s`).
pub const HTTP_MODE_HEAD_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of HTTP/1.1 request headers accepted in `--http` mode (`100`).
pub const MAX_HTTP_MODE_HEADERS: usize = 100;

/// Bounded per-read idle timeout while forwarding an HTTP/1.1 request body in `--http` mode (`30 s`).
pub const HTTP_MODE_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum HTTP/1.1 chunk-size line length (including `\r\n`) accepted in `--http` mode (`4 KiB`).
pub const MAX_HTTP_CHUNK_LINE_BYTES: usize = 4 * 1024;

/// Maximum total HTTP/1.1 chunked trailer section size (including final `\r\n`) in `--http` mode (`16 KiB`).
pub const MAX_HTTP_CHUNK_TRAILER_BYTES: usize = 16 * 1024;

/// Application QUIC reset/stop code used when cancelling a stream due to teardown or policy.
const STREAM_ABORT_CODE: u32 = 1;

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

pub(crate) const HTTP_400_BAD_REQUEST_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub(crate) const HTTP_403_FORBIDDEN_RESPONSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub(crate) const HTTP_503_SERVICE_UNAVAILABLE_RESPONSE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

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
    /// Returns the canonical fixed `last_error_reason` token for `DialSupervisor` state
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
/// persistent `DialSupervisor` can distinguish uniform remote `StreamBindAck::Denied`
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
        || lower.contains("remote peer denied stream connection")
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
    relayed: bool,
    direct_loss_cancel: CancellationToken,
    _direct_watch_abort: Option<AbortHandleOnDrop>,
}

impl fmt::Debug for StreamClientConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamClientConnection")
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
            return Err(StreamOpenError::Denied(format!(
                "remote peer denied stream connection for service '{}' (unknown service, peer not allowlisted, concurrency limit, or upstream unavailable)",
                preamble.service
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

/// Builds a [`StreamBindPreamble`] for `service` carrying as many newest gossip entries as
/// fit strictly within [`MAX_STREAM_PREAMBLE_BYTES`] (`8 KiB`, `D-56`).
pub fn build_stream_bind_preamble(
    service: &str,
    gossip_entries_cbor: &[Vec<u8>],
) -> anyhow::Result<StreamBindPreamble> {
    if !gossip_entries_cbor.is_empty() {
        for start in 0..gossip_entries_cbor.len() {
            let slice = gossip_entries_cbor[start..].to_vec();
            if let Ok(candidate) = StreamBindPreamble::with_gossip(service, slice)
                && candidate
                    .to_wire_bytes()
                    .is_ok_and(|wire| wire.len() <= MAX_STREAM_PREAMBLE_BYTES)
            {
                return Ok(candidate);
            }
        }
    }
    Ok(StreamBindPreamble::new(service)?)
}

struct ResetSendOnAbort {
    send: SendStream,
    abort_flag: Arc<AtomicBool>,
}

impl Drop for ResetSendOnAbort {
    fn drop(&mut self) {
        if self.abort_flag.load(Ordering::Acquire) {
            let _ = self.send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
        }
    }
}

struct StopRecvOnAbort {
    recv: RecvStream,
    abort_flag: Arc<AtomicBool>,
}

impl Drop for StopRecvOnAbort {
    fn drop(&mut self) {
        if self.abort_flag.load(Ordering::Acquire) {
            let _ = self.recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
        }
    }
}

fn is_write_stopped_io_err(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<iroh::endpoint::WriteError>())
        .is_some_and(|w| matches!(w, iroh::endpoint::WriteError::Stopped(_)))
}

/// Splices a bound `ALPN_STREAM` QUIC bi-stream `(send, recv)` with an arbitrary local
/// `(local_read, local_write)` pair, optionally flushing `initial_client_bytes` to `send`
/// first, propagating half-closes cleanly, and aborting immediately on `cancel`.
pub async fn splice_quic_and_stream<R, W>(
    mut send: SendStream,
    recv: RecvStream,
    mut local_read: R,
    mut local_write: W,
    initial_client_bytes: Vec<u8>,
    cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut send_already_stopped = false;
    if !initial_client_bytes.is_empty() {
        enum InitialWriteOutcome {
            Ok,
            Stopped,
            Fatal,
        }
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => InitialWriteOutcome::Fatal,
            res = send.write_all(&initial_client_bytes) => match res {
                Ok(()) => InitialWriteOutcome::Ok,
                Err(iroh::endpoint::WriteError::Stopped(_)) => InitialWriteOutcome::Stopped,
                Err(_) => InitialWriteOutcome::Fatal,
            },
        };
        match outcome {
            InitialWriteOutcome::Ok => {}
            InitialWriteOutcome::Stopped => {
                // Peer sent STOP_SENDING early (e.g. HTTP 413/400/401/502): keep `recv` alive so
                // `quic_to_local` drains the full error response to EOF + shutdown.
                send_already_stopped = true;
            }
            InitialWriteOutcome::Fatal => {
                let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
                let mut recv = recv;
                let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
                return;
            }
        }
    }

    let abort_flag = Arc::new(AtomicBool::new(false));
    let io_err_cancel = CancellationToken::new();

    let mut send_guard = ResetSendOnAbort {
        send,
        abort_flag: Arc::clone(&abort_flag),
    };
    let mut recv_guard = StopRecvOnAbort {
        recv,
        abort_flag: Arc::clone(&abort_flag),
    };

    let io_err_a = io_err_cancel.clone();
    let quic_to_local = async move {
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_a.cancelled() => return,
                res = recv_guard.recv.read(&mut buf) => res,
            };
            match read_res {
                Ok(None) => {
                    let _ = local_write.flush().await;
                    let _ = local_write.shutdown().await;
                    return;
                }
                Ok(Some(n)) => {
                    if local_write.write_all(&buf[..n]).await.is_err() {
                        io_err_a.cancel();
                        return;
                    }
                    let _ = local_write.flush().await;
                }
                Err(_) => {
                    io_err_a.cancel();
                    return;
                }
            }
        }
    };

    let io_err_b = io_err_cancel.clone();
    let local_to_quic = async move {
        if send_already_stopped {
            return;
        }
        let stopped = send_guard.send.stopped();
        tokio::pin!(stopped);
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_b.cancelled() => return,
                stop_res = &mut stopped => {
                    match stop_res {
                        Ok(_) => {
                            // Peer sent STOP_SENDING (e.g. early HTTP 413/400/401/502) or stream
                            // finished cleanly: exit local_to_quic WITHOUT cancelling io_err_b so
                            // quic_to_local drains the complete response to EOF and releases permits.
                            return;
                        }
                        Err(_) => {
                            io_err_b.cancel();
                            return;
                        }
                    }
                }
                res = local_read.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    let _ = send_guard.send.finish();
                    return;
                }
                Ok(n) => {
                    match send_guard.send.write_all(&buf[..n]).await {
                        Ok(()) => {}
                        Err(iroh::endpoint::WriteError::Stopped(_)) => {
                            // Peer sent STOP_SENDING: exit cleanly without cancelling quic_to_local!
                            return;
                        }
                        Err(_) => {
                            io_err_b.cancel();
                            return;
                        }
                    }
                }
                Err(_) => {
                    io_err_b.cancel();
                    return;
                }
            }
        }
    };

    {
        let copy_both = async move {
            tokio::join!(quic_to_local, local_to_quic);
        };
        tokio::pin!(copy_both);

        let completed_cleanly = tokio::select! {
            biased;
            _ = cancel.cancelled() => false,
            _ = &mut copy_both => !io_err_cancel.is_cancelled(),
        };

        if !completed_cleanly {
            abort_flag.store(true, Ordering::Release);
        }
    }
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
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_for_stdout.cancelled() => return Ok::<(), io::Error>(()),
                res = read_half.read(&mut buf) => res?,
            };
            if n == 0 {
                let _ = stdout.flush().await;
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
                            peer_fully_closed.cancel();
                            break;
                        }
                        Ok(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        Err(_) => {
                            peer_fully_closed.cancel();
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

/// Declared HTTP/1.1 request body framing parsed during `--http` head validation (`#5644`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http1BodyFraming {
    /// Neither `Content-Length` nor `Transfer-Encoding` present (0-byte request body).
    Empty,
    /// Unambiguous `Content-Length: N` body length.
    ContentLength(u64),
    /// Single `Transfer-Encoding: chunked` body (no `Content-Length`).
    Chunked,
}

/// Validated HTTP/1.1 request head together with its declared body framing and any body bytes
/// already read past `\r\n\r\n` from the local TCP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHttp1Request {
    /// Hardened HTTP/1.1 request head ending with `Connection: close\r\n\r\n`.
    pub head: Vec<u8>,
    /// Declared body framing used to enforce unconditional single-request client→remote half-close.
    pub framing: Http1BodyFraming,
    /// Trailing bytes already read past `\r\n\r\n` belonging to this request's body (empty for
    /// [`Http1BodyFraming::Empty`] / [`Http1BodyFraming::ContentLength(0)`], and clamped to at most
    /// `N` bytes for [`Http1BodyFraming::ContentLength(N)`] so pipelined requests are discarded).
    pub buffered_body: Vec<u8>,
}

/// Rejection category returned by `--http` request head validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpHeadReject {
    /// Ambiguous or malformed HTTP/1.1 request framing (`400 Bad Request`).
    BadRequest(&'static str),
    /// Security policy violation (`Host`, `Origin`, `Sec-Fetch-Site`, method, header syntax; `403 Forbidden`).
    Forbidden(&'static str),
}

/// Outcome of reading and validating an HTTP/1.1 request head in explicit `--http` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpHeadInspectOutcome {
    /// Request head passed strict `Host` / `Origin` / `Sec-Fetch-Site` and framing validation.
    Allowed(ValidatedHttp1Request),
    /// Client closed cleanly before sending any bytes.
    EmptyEof,
    /// Request failed HTTP/1.1 framing validation (`400 Bad Request`) without dialing remote.
    BadRequest(&'static str),
    /// Request failed policy validation (`403 Forbidden`) without dialing remote.
    Forbidden(&'static str),
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// `Host` header authority policy enforced in explicit `--http` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpHostPolicy {
    /// Loopback TCP forwarder bound to a specific port (`127.0.0.1:<port>`, `[::1]:<port>`,
    /// `localhost:<port>`).
    LoopbackPort(u16),
    /// Local Unix socket forwarder restricting `Host` strictly to loopback/localhost authority
    /// (`localhost`, `127.0.0.1`, `[::1]`, with optional `:1..=65535`).
    UnixSocket,
}

impl HttpHostPolicy {
    /// Returns `true` iff `val` satisfies this `Host` authority policy.
    pub fn is_allowed_host(self, val: &str) -> bool {
        if !val.is_ascii() {
            return false;
        }
        let lower = val.to_ascii_lowercase();
        match self {
            Self::LoopbackPort(bound_port) => {
                let expected_v4 = format!("127.0.0.1:{bound_port}");
                let expected_v6 = format!("[::1]:{bound_port}");
                let expected_lh = format!("localhost:{bound_port}");
                lower == expected_v4 || lower == expected_v6 || lower == expected_lh
            }
            Self::UnixSocket => is_allowed_unix_socket_host_header(&lower),
        }
    }
}

fn is_valid_strict_port(raw_port: &str) -> bool {
    !raw_port.is_empty()
        && raw_port.len() <= 5
        && !raw_port.starts_with('0')
        && raw_port.bytes().all(|b| b.is_ascii_digit())
        && raw_port.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn is_allowed_unix_socket_host_header(lower_ascii: &str) -> bool {
    for base in ["localhost", "127.0.0.1", "[::1]"] {
        if lower_ascii == base {
            return true;
        }
        if let Some(rest) = lower_ascii.strip_prefix(base)
            && let Some(port) = rest.strip_prefix(':')
        {
            return is_valid_strict_port(port);
        }
    }
    false
}

/// Strictly validates a raw HTTP/1.1 request head (`head_without_terminator`, without trailing
/// `\r\n\r\n`) against explicit `--http` browser CSRF, DNS-rebinding, and request-smuggling
/// rules, returning `(hardened_head, body_framing)`.
///
/// Aligned with `stream_host_http.rs`: requires origin-form `target.starts_with('/')`, strictly
/// ASCII bytes (`< 0x7F`), rejects `Upgrade` / `Connection: upgrade`, caps headers at `100`,
/// rejects ambiguous `Transfer-Encoding` + `Content-Length` dual headers, duplicate conflicting
/// `Content-Length` headers, and any `Transfer-Encoding` other than a single `chunked` coding
/// fail-closed before dialing the remote peer (`#5644`, `Sec P1-4`).
pub fn validate_http1_request_head(
    head_without_terminator: &[u8],
    host_policy: HttpHostPolicy,
) -> Result<(Vec<u8>, Http1BodyFraming), HttpHeadReject> {
    if head_without_terminator.is_empty() {
        return Err(HttpHeadReject::Forbidden("empty HTTP request head"));
    }
    if head_without_terminator.contains(&0) {
        return Err(HttpHeadReject::Forbidden("NUL byte in HTTP request head"));
    }
    if head_without_terminator.iter().any(|&b| b >= 0x7F) {
        return Err(HttpHeadReject::Forbidden(
            "non-ASCII or DEL byte in HTTP request head",
        ));
    }
    let head_str = std::str::from_utf8(head_without_terminator)
        .map_err(|_| HttpHeadReject::Forbidden("non-UTF-8 HTTP request head"))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(HttpHeadReject::Forbidden("missing HTTP request line"))?;
    if request_line.contains('\r') || request_line.contains('\n') {
        return Err(HttpHeadReject::Forbidden(
            "bare CR/LF in HTTP request line",
        ));
    }

    let mut req_parts = request_line.split(' ');
    let method = req_parts
        .next()
        .ok_or(HttpHeadReject::Forbidden("missing HTTP method"))?;
    let target = req_parts
        .next()
        .ok_or(HttpHeadReject::Forbidden("missing HTTP target"))?;
    let version = req_parts
        .next()
        .ok_or(HttpHeadReject::Forbidden("missing HTTP version"))?;
    if req_parts.next().is_some() {
        return Err(HttpHeadReject::Forbidden("malformed HTTP request line"));
    }
    if method.is_empty()
        || !method.bytes().all(is_http_tchar)
        || method == "PRI"
        || method == "CONNECT"
    {
        return Err(HttpHeadReject::Forbidden(
            "forbidden or invalid HTTP method",
        ));
    }
    // Require strict origin-form request target starting with '/' (blocks absolute-form
    // `http://...`, authority-form, and asterisk-form `*` Host bypasses).
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(HttpHeadReject::Forbidden("invalid HTTP request target"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpHeadReject::Forbidden("unsupported HTTP version"));
    }

    let mut header_count: usize = 0;
    let mut host_count: usize = 0;
    let mut sec_fetch_site_count: usize = 0;
    let mut content_length: Option<u64> = None;
    let mut transfer_encoding_count: usize = 0;
    let mut kept_headers: Vec<&str> = Vec::new();

    for line in lines {
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HTTP_MODE_HEADERS {
            return Err(HttpHeadReject::BadRequest("too many HTTP headers"));
        }
        if line.is_empty() {
            return Err(HttpHeadReject::Forbidden("empty line inside HTTP headers"));
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(HttpHeadReject::Forbidden(
                "bare CR/LF in HTTP header line",
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpHeadReject::Forbidden(
                "obs-fold header continuation is forbidden",
            ));
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(HttpHeadReject::Forbidden("malformed HTTP header line"));
        };
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err(HttpHeadReject::Forbidden("invalid HTTP header name"));
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b >= 0x7F) {
            return Err(HttpHeadReject::Forbidden(
                "control or non-ASCII character in HTTP header value",
            ));
        }

        if name.eq_ignore_ascii_case("host") {
            host_count = host_count.saturating_add(1);
            if host_count > 1 {
                return Err(HttpHeadReject::Forbidden("duplicate Host header"));
            }
            if !host_policy.is_allowed_host(val) {
                return Err(HttpHeadReject::Forbidden(
                    "Host header does not match allowed loopback authority",
                ));
            }
        } else if name.eq_ignore_ascii_case("upgrade") {
            return Err(HttpHeadReject::Forbidden("Upgrade header is forbidden"));
        } else if name.eq_ignore_ascii_case("origin") {
            return Err(HttpHeadReject::Forbidden("Origin header is forbidden"));
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            sec_fetch_site_count = sec_fetch_site_count.saturating_add(1);
            if sec_fetch_site_count > 1 {
                return Err(HttpHeadReject::Forbidden(
                    "duplicate Sec-Fetch-Site header",
                ));
            }
            if !val.eq_ignore_ascii_case("none") {
                return Err(HttpHeadReject::Forbidden(
                    "Sec-Fetch-Site must be absent or none",
                ));
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            for part in val.split(',') {
                let item = part.trim_matches([' ', '\t']);
                if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HttpHeadReject::BadRequest("invalid Content-Length header"));
                }
                let parsed = item
                    .parse::<u64>()
                    .map_err(|_| HttpHeadReject::BadRequest("Content-Length overflow"))?;
                match content_length {
                    None => content_length = Some(parsed),
                    Some(prev) if prev == parsed => {}
                    Some(_) => {
                        return Err(HttpHeadReject::BadRequest(
                            "conflicting duplicate Content-Length headers",
                        ));
                    }
                }
            }
            // Re-emitted below as a single canonical `Content-Length` header.
            continue;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if version != "HTTP/1.1" {
                return Err(HttpHeadReject::BadRequest(
                    "Transfer-Encoding is only valid in HTTP/1.1",
                ));
            }
            transfer_encoding_count = transfer_encoding_count.saturating_add(1);
            if transfer_encoding_count > 1 {
                return Err(HttpHeadReject::BadRequest(
                    "duplicate Transfer-Encoding header is forbidden",
                ));
            }
            if !val.eq_ignore_ascii_case("chunked") {
                return Err(HttpHeadReject::BadRequest(
                    "unsupported Transfer-Encoding (only single chunked is allowed)",
                ));
            }
            // Re-emitted below as a single canonical `Transfer-Encoding: chunked` header.
            continue;
        } else if name.eq_ignore_ascii_case("connection") {
            if val
                .split(',')
                .any(|tok| tok.trim_matches([' ', '\t']).eq_ignore_ascii_case("upgrade"))
            {
                return Err(HttpHeadReject::Forbidden(
                    "Connection: upgrade is forbidden",
                ));
            }
            // Replaced with unconditional `Connection: close` below to reinforce single-request
            // framing alongside the unconditional client→remote QUIC FIN half-close.
            continue;
        } else if name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            // Replaced with unconditional `Connection: close` below to reinforce single-request
            // framing alongside the unconditional client→remote QUIC FIN half-close.
            continue;
        }

        kept_headers.push(line);
    }

    if host_count != 1 {
        return Err(HttpHeadReject::Forbidden("missing Host header"));
    }
    if transfer_encoding_count > 0 && content_length.is_some() {
        return Err(HttpHeadReject::BadRequest(
            "ambiguous Transfer-Encoding and Content-Length headers",
        ));
    }

    let framing = if transfer_encoding_count == 1 {
        Http1BodyFraming::Chunked
    } else if let Some(n) = content_length {
        Http1BodyFraming::ContentLength(n)
    } else {
        Http1BodyFraming::Empty
    };

    let mut out = Vec::with_capacity(head_without_terminator.len() + 64);
    out.extend_from_slice(request_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for hdr in kept_headers {
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    match framing {
        Http1BodyFraming::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        Http1BodyFraming::ContentLength(n) => {
            out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
        }
        Http1BodyFraming::Empty => {}
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok((out, framing))
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Reads up to [`MAX_HTTP_MODE_HEAD_BYTES`] (`16 KiB`) within `timeout` (`5 s`) and validates
/// the HTTP/1.1 request head and declared body framing for explicit `--http` mode.
pub async fn read_and_validate_http1_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    host_policy: HttpHostPolicy,
    timeout: Duration,
) -> HttpHeadInspectOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            let head_end = pos + 4;
            if head_end > MAX_HTTP_MODE_HEAD_BYTES {
                return HttpHeadInspectOutcome::Forbidden("HTTP request head exceeds 16 KiB");
            }
            let head = &buf[..pos];
            let trailing = &buf[head_end..];
            return match validate_http1_request_head(head, host_policy) {
                Ok((hardened, framing)) => {
                    let buffered_body = match framing {
                        Http1BodyFraming::Empty | Http1BodyFraming::ContentLength(0) => Vec::new(),
                        Http1BodyFraming::ContentLength(n) => {
                            let take = (trailing.len() as u64).min(n) as usize;
                            trailing[..take].to_vec()
                        }
                        Http1BodyFraming::Chunked => trailing.to_vec(),
                    };
                    HttpHeadInspectOutcome::Allowed(ValidatedHttp1Request {
                        head: hardened,
                        framing,
                        buffered_body,
                    })
                }
                Err(HttpHeadReject::BadRequest(reason)) => {
                    HttpHeadInspectOutcome::BadRequest(reason)
                }
                Err(HttpHeadReject::Forbidden(reason)) => HttpHeadInspectOutcome::Forbidden(reason),
            };
        }

        if buf.len() >= MAX_HTTP_MODE_HEAD_BYTES {
            return HttpHeadInspectOutcome::Forbidden("HTTP request head exceeds 16 KiB");
        }

        let max_read = (MAX_HTTP_MODE_HEAD_BYTES - buf.len()).min(tmp.len());
        let read_res = tokio::time::timeout_at(deadline, reader.read(&mut tmp[..max_read])).await;
        match read_res {
            Ok(Ok(0)) => {
                return if buf.is_empty() {
                    HttpHeadInspectOutcome::EmptyEof
                } else {
                    HttpHeadInspectOutcome::Forbidden("truncated HTTP request head")
                };
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return HttpHeadInspectOutcome::Forbidden("HTTP read error"),
            Err(_) => return HttpHeadInspectOutcome::Forbidden("HTTP request head read timed out"),
        }
    }
}

struct PrefixedReader<'a, R> {
    buf: Vec<u8>,
    pos: usize,
    inner: &'a mut R,
    read_timeout: Duration,
}

impl<'a, R: AsyncRead + Unpin> PrefixedReader<'a, R> {
    fn new(buffered: Vec<u8>, inner: &'a mut R, read_timeout: Duration) -> Self {
        Self {
            buf: buffered,
            pos: 0,
            inner,
            read_timeout,
        }
    }

    async fn read_inner_bounded(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        tokio::time::timeout(self.read_timeout, self.inner.read(dst))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP/1.1 request body read timed out",
                )
            })?
    }

    fn compact_if_needed(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 4096 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// Reads one CRLF-terminated line (returning the bytes before `\r\n` and the total wire
    /// length including `\r\n`), rejecting lines longer than `max_wire_bytes`, premature EOF,
    /// bare LF, bare CR, or NUL bytes.
    async fn read_crlf_line(&mut self, max_wire_bytes: usize) -> io::Result<(Vec<u8>, usize)> {
        if max_wire_bytes < 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 chunk framing exceeded maximum line/trailer size",
            ));
        }

        let mut tmp = [0u8; 4096];
        loop {
            let unconsumed = self.buf.len() - self.pos;
            let search_len = unconsumed.min(max_wire_bytes);
            if let Some(rel_lf) = self.buf[self.pos..self.pos + search_len]
                .iter()
                .position(|&b| b == b'\n')
            {
                if rel_lf == 0 || self.buf[self.pos + rel_lf - 1] != b'\r' {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bare LF in HTTP/1.1 chunked framing",
                    ));
                }
                let line = self.buf[self.pos..self.pos + rel_lf - 1].to_vec();
                if line.contains(&b'\r') || line.contains(&0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bare CR or NUL in HTTP/1.1 chunked framing",
                    ));
                }
                let wire_len = rel_lf + 1;
                self.pos += wire_len;
                self.compact_if_needed();
                return Ok((line, wire_len));
            }

            if unconsumed >= max_wire_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 chunk framing exceeded maximum line/trailer size",
                ));
            }

            let to_read = (max_wire_bytes - unconsumed).min(tmp.len());
            let n = self.read_inner_bounded(&mut tmp[..to_read]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF inside HTTP/1.1 chunked framing",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_exact_2(&mut self) -> io::Result<[u8; 2]> {
        let mut out = [0u8; 2];
        let mut filled = 0;
        if self.pos < self.buf.len() {
            let take = (2 - filled).min(self.buf.len() - self.pos);
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            filled += take;
            self.compact_if_needed();
        }
        while filled < 2 {
            let n = self.read_inner_bounded(&mut out[filled..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading HTTP/1.1 chunk CRLF terminator",
                ));
            }
            filled += n;
        }
        Ok(out)
    }

    async fn copy_exact<W: AsyncWrite + Unpin>(
        &mut self,
        mut remaining: u64,
        writer: &mut W,
    ) -> io::Result<()> {
        if remaining > 0 && self.pos < self.buf.len() {
            let avail = self.buf.len() - self.pos;
            let take = remaining.min(avail as u64) as usize;
            writer
                .write_all(&self.buf[self.pos..self.pos + take])
                .await?;
            self.pos += take;
            remaining -= take as u64;
            self.compact_if_needed();
        }
        if remaining > 0 {
            let mut scratch = vec![0u8; SPLICE_BUF_BYTES];
            while remaining > 0 {
                let to_read = remaining.min(scratch.len() as u64) as usize;
                let n = self.read_inner_bounded(&mut scratch[..to_read]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading declared HTTP/1.1 request body",
                    ));
                }
                writer.write_all(&scratch[..n]).await?;
                remaining -= n as u64;
            }
        }
        Ok(())
    }
}

fn parse_chunk_size_line(line: &[u8]) -> io::Result<u64> {
    let line_str = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 chunk size line"))?;
    let size_part = match line_str.split_once(';') {
        Some((before_ext, ext)) => {
            if ext
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "control character in HTTP/1.1 chunk extension",
                ));
            }
            before_ext.trim_end_matches([' ', '\t'])
        }
        None => line_str,
    };
    if size_part.is_empty()
        || size_part.len() > 32
        || !size_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP/1.1 chunk size",
        ));
    }
    u64::from_str_radix(size_part, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP/1.1 chunk size overflow"))
}

fn validate_chunk_trailer_line(line: &[u8]) -> io::Result<()> {
    let line_str = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 chunk trailer line"))?;
    if line_str.starts_with(' ') || line_str.starts_with('\t') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "obs-fold continuation in HTTP/1.1 chunk trailer is forbidden",
        ));
    }
    let Some((name, raw_val)) = line_str.split_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP/1.1 chunk trailer line",
        ));
    };
    if name.is_empty() || !name.bytes().all(is_http_tchar) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP/1.1 chunk trailer header name",
        ));
    }
    if name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("origin")
        || name.eq_ignore_ascii_case("sec-fetch-site")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "forbidden framing/security header in HTTP/1.1 chunk trailer",
        ));
    }
    let val = raw_val.trim_matches([' ', '\t']);
    if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control character in HTTP/1.1 chunk trailer value",
        ));
    }
    Ok(())
}

/// Forwards a single validated HTTP/1.1 request (head + exact declared body framing) to `writer`,
/// stopping strictly at the end of the declared body so any pipelined trailing bytes are ignored,
/// enforcing [`HTTP_MODE_BODY_READ_TIMEOUT`] per body read to prevent body slowloris (`Sec P1-4`).
pub async fn forward_http1_request<R, W>(
    writer: &mut W,
    local_read: &mut R,
    validated: ValidatedHttp1Request,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_http1_request_with_timeout(writer, local_read, validated, HTTP_MODE_BODY_READ_TIMEOUT)
        .await
}

/// Like [`forward_http1_request`], with an explicit per-read body idle timeout (useful in tests).
pub async fn forward_http1_request_with_timeout<R, W>(
    writer: &mut W,
    local_read: &mut R,
    validated: ValidatedHttp1Request,
    body_read_timeout: Duration,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    writer.write_all(&validated.head).await?;

    match validated.framing {
        Http1BodyFraming::Empty | Http1BodyFraming::ContentLength(0) => Ok(()),
        Http1BodyFraming::ContentLength(len) => {
            let mut reader =
                PrefixedReader::new(validated.buffered_body, local_read, body_read_timeout);
            reader.copy_exact(len, writer).await
        }
        Http1BodyFraming::Chunked => {
            let mut reader =
                PrefixedReader::new(validated.buffered_body, local_read, body_read_timeout);
            loop {
                let (size_line, _) = reader.read_crlf_line(MAX_HTTP_CHUNK_LINE_BYTES).await?;
                let chunk_size = parse_chunk_size_line(&size_line)?;
                if chunk_size == 0 {
                    writer.write_all(b"0\r\n").await?;
                    let mut remaining_trailer_budget = MAX_HTTP_CHUNK_TRAILER_BYTES;
                    loop {
                        let (trailer_line, wire_len) =
                            reader.read_crlf_line(remaining_trailer_budget).await?;
                        remaining_trailer_budget =
                            remaining_trailer_budget.saturating_sub(wire_len);
                        if trailer_line.is_empty() {
                            writer.write_all(b"\r\n").await?;
                            return Ok(());
                        }
                        validate_chunk_trailer_line(&trailer_line)?;
                        writer.write_all(&trailer_line).await?;
                        writer.write_all(b"\r\n").await?;
                    }
                }

                let header = format!("{chunk_size:x}\r\n");
                writer.write_all(header.as_bytes()).await?;
                reader.copy_exact(chunk_size, writer).await?;
                let crlf = reader.read_exact_2().await?;
                if &crlf != b"\r\n" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing CRLF after HTTP/1.1 chunk payload",
                    ));
                }
                writer.write_all(b"\r\n").await?;
            }
        }
    }
}

/// Splices a single validated `--http` HTTP/1.1 request over a bound `ALPN_STREAM` QUIC bi-stream,
/// unconditionally half-closing client→remote (`send.finish()`) immediately after the declared
/// request body ends while continuing to stream the complete remote→client response to EOF (`#5644`).
pub async fn splice_quic_and_http1_stream<R, W>(
    send: SendStream,
    recv: RecvStream,
    mut local_read: R,
    mut local_write: W,
    validated: ValidatedHttp1Request,
    cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let abort_flag = Arc::new(AtomicBool::new(false));
    let io_err_cancel = CancellationToken::new();

    let mut send_guard = ResetSendOnAbort {
        send,
        abort_flag: Arc::clone(&abort_flag),
    };
    let mut recv_guard = StopRecvOnAbort {
        recv,
        abort_flag: Arc::clone(&abort_flag),
    };

    let io_err_a = io_err_cancel.clone();
    let quic_to_local = async move {
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_a.cancelled() => return,
                res = recv_guard.recv.read(&mut buf) => res,
            };
            match read_res {
                Ok(None) => {
                    let _ = local_write.flush().await;
                    let _ = local_write.shutdown().await;
                    return;
                }
                Ok(Some(n)) => {
                    if local_write.write_all(&buf[..n]).await.is_err() {
                        io_err_a.cancel();
                        return;
                    }
                    let _ = local_write.flush().await;
                }
                Err(_) => {
                    io_err_a.cancel();
                    return;
                }
            }
        }
    };

    let io_err_b = io_err_cancel.clone();
    let local_to_quic = async move {
        let stopped = send_guard.send.stopped();
        tokio::pin!(stopped);
        let fwd_res = tokio::select! {
            biased;
            _ = io_err_b.cancelled() => return,
            stop_res = &mut stopped => {
                match stop_res {
                    Ok(_) => {
                        // Peer sent STOP_SENDING (e.g. early HTTP 413/400/401/502): exit cleanly
                        // without cancelling io_err_b so quic_to_local drains the error response!
                        return;
                    }
                    Err(_) => {
                        io_err_b.cancel();
                        return;
                    }
                }
            }
            res = forward_http1_request(&mut send_guard.send, &mut local_read, validated) => res,
        };
        match fwd_res {
            Ok(()) => {
                // Unconditionally half-close client→remote immediately after the declared
                // HTTP/1.1 request body so keep-alive / pipelined 2nd requests can never reach
                // the upstream server even if it ignores `Connection: close`.
                let _ = send_guard.send.finish();
            }
            Err(err) if is_write_stopped_io_err(&err) => {
                // Peer sent STOP_SENDING while writing request body; exit cleanly without
                // cancelling io_err_b so quic_to_local drains the early HTTP error response.
            }
            Err(_) => {
                io_err_b.cancel();
            }
        }
    };

    {
        let copy_both = async move {
            tokio::join!(quic_to_local, local_to_quic);
        };
        tokio::pin!(copy_both);

        let completed_cleanly = tokio::select! {
            biased;
            _ = cancel.cancelled() => false,
            _ = &mut copy_both => !io_err_cancel.is_cancelled(),
        };

        if !completed_cleanly {
            abort_flag.store(true, Ordering::Release);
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

/// Binds a hardened `0600` Unix domain socket at `path` for `hogman dial --bind /path.sock`:
/// 1. Validates `path` via [`hogman_hostd::sidecar::validate_unix_socket_path`] and
///    [`DialGuard::check_unix_socket_path`] (blocking `<state_dir>`, system sockets, symlinks).
/// 2. Verifies the existing parent directory is a real directory owned by `current_uid()` with
///    strict mode `0700` (`mode & 0o077 == 0`) WITHOUT calling `chmod` / `set_permissions` on it.
/// 3. Fails closed if `path` already exists and is a live socket, symlink, non-socket, or
///    foreign-owned (only replaces a genuinely stale same-UID socket returning `ECONNREFUSED`).
/// 4. Stages inside an ephemeral `0700` subdir under the verified parent, sets socket mode
///    `0600`, atomically renames into `path`, and returns `(listener, expected_uid, unlink_guard)`.
#[cfg(unix)]
pub fn bind_hardened_stream_unix_listener(
    path: &Path,
    dial_guard: &DialGuard,
) -> anyhow::Result<(tokio::net::UnixListener, u32, HardenedUnixSocketGuard)> {
    bind_hardened_stream_unix_listener_inner(path, dial_guard, false)
}

/// Like [`bind_hardened_stream_unix_listener`], for callers (`DialSupervisor` and daemon
/// `handle_stream_dial`) that have ALREADY exclusively registered `path` in
/// `dial_guard.try_register_forbidden_unix_path` before binding (`RT-5`).
///
/// Still enforces `validate_unix_socket_path`, static `DialGuard` rules (system sockets,
/// `/run/user`, `$SSH_AUTH_SOCK`, `<state_dir>`), `0700` owner-only parent directory without
/// `chmod`, live-socket refusal, and atomic `0600` staged rename.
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

    use hogman_hostd::sidecar::{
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

/// Active local TCP or Unix domain socket forwarder bridging accepted local clients onto
/// fresh `ALPN_STREAM` bi-streams over one dedicated [`StreamClientConnection`].
pub struct StreamLocalForwarder {
    local_tcp_addr: Option<SocketAddr>,
    #[cfg(unix)]
    local_unix_path: Option<PathBuf>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for StreamLocalForwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamLocalForwarder")
            .field("local_tcp_addr", &self.local_tcp_addr)
            .finish_non_exhaustive()
    }
}

impl StreamLocalForwarder {
    /// Starts a hardened loopback TCP forwarder (raw HTTP-prefix-guarded OR explicit `--http`
    /// header-validated), invoking `on_bound(bound_addr)` synchronously BEFORE spawning the
    /// accept loop so callers register the port in `DialGuard.forbidden_self_ports` first.
    pub async fn start_tcp<F>(
        bind_addr: SocketAddr,
        http_mode: bool,
        stream_conn: Arc<StreamClientConnection>,
        preamble: StreamBindPreamble,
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
        let listener = TcpListener::bind(SocketAddr::new(canonical_ip, bind_addr.port())).await?;
        let bound_addr = listener.local_addr()?;
        on_bound(bound_addr);

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let sem = Arc::new(Semaphore::new(MAX_LOCAL_STREAM_FORWARD_CONNS));

        let task = tokio::spawn(async move {
            let mut active: JoinSet<()> = JoinSet::new();
            let direct_loss = stream_conn.direct_loss_token();
            let mut next_permit: Option<tokio::sync::OwnedSemaphorePermit> = None;

            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    _ = direct_loss.cancelled() => break,
                    _ = stream_conn.connection().closed() => break,
                    Some(_) = active.join_next(), if !active.is_empty() => {}
                    permit = Arc::clone(&sem).acquire_owned(), if next_permit.is_none() => {
                        match permit {
                            Ok(p) => next_permit = Some(p),
                            Err(_) => break,
                        }
                    }
                    accepted = listener.accept(), if next_permit.is_some() => {
                        let (stream, peer_addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "local ALPN_STREAM TCP forwarder accept error");
                                continue;
                            }
                        };
                        let permit = next_permit.take().expect("guarded by is_some()");
                        let conn_ref = Arc::clone(&stream_conn);
                        let preamble_clone = preamble.clone();
                        let conn_cancel = task_cancel.child_token();
                        let conn_direct_loss = direct_loss.clone();
                        active.spawn(async move {
                            let _permit = permit;
                            handle_local_tcp_client(
                                stream,
                                peer_addr,
                                bound_addr,
                                http_mode,
                                conn_ref,
                                preamble_clone,
                                conn_cancel,
                                conn_direct_loss,
                            )
                            .await;
                        });
                    }
                }
            }

            drop(next_permit);
            active.shutdown().await;
        });

        Ok(Self {
            local_tcp_addr: Some(bound_addr),
            #[cfg(unix)]
            local_unix_path: None,
            cancel,
            task: Some(task),
        })
    }

    /// Starts a hardened owner-only `0600` Unix domain socket forwarder inside an already-`0700`
    /// parent directory (never calling `chmod` on the parent and never clobbering a live socket).
    #[cfg(unix)]
    pub fn start_unix(
        bind_path: &Path,
        dial_guard: &DialGuard,
        http_mode: bool,
        stream_conn: Arc<StreamClientConnection>,
        preamble: StreamBindPreamble,
    ) -> anyhow::Result<Self> {
        let (listener, expected_uid, unlink_guard) =
            bind_hardened_stream_unix_listener(bind_path, dial_guard)?;
        Ok(Self::from_bound_unix(
            listener,
            expected_uid,
            unlink_guard,
            http_mode,
            stream_conn,
            preamble,
        ))
    }

    /// Like [`Self::start_unix`], when `bind_path` has already been exclusively reserved via
    /// `dial_guard.try_register_forbidden_unix_path` before binding (`RT-5`).
    #[cfg(unix)]
    pub fn start_unix_pre_registered(
        bind_path: &Path,
        dial_guard: &DialGuard,
        http_mode: bool,
        stream_conn: Arc<StreamClientConnection>,
        preamble: StreamBindPreamble,
    ) -> anyhow::Result<Self> {
        let (listener, expected_uid, unlink_guard) =
            bind_hardened_stream_unix_listener_pre_registered(bind_path, dial_guard)?;
        Ok(Self::from_bound_unix(
            listener,
            expected_uid,
            unlink_guard,
            http_mode,
            stream_conn,
            preamble,
        ))
    }

    #[cfg(unix)]
    fn from_bound_unix(
        listener: tokio::net::UnixListener,
        expected_uid: u32,
        unlink_guard: HardenedUnixSocketGuard,
        http_mode: bool,
        stream_conn: Arc<StreamClientConnection>,
        preamble: StreamBindPreamble,
    ) -> Self {
        let bound_path = unlink_guard.path.clone();

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let sem = Arc::new(Semaphore::new(MAX_LOCAL_STREAM_FORWARD_CONNS));

        let task = tokio::spawn(async move {
            let _unlink_guard = unlink_guard;
            let mut active: JoinSet<()> = JoinSet::new();
            let direct_loss = stream_conn.direct_loss_token();
            let mut next_permit: Option<tokio::sync::OwnedSemaphorePermit> = None;

            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    _ = direct_loss.cancelled() => break,
                    _ = stream_conn.connection().closed() => break,
                    Some(_) = active.join_next(), if !active.is_empty() => {}
                    permit = Arc::clone(&sem).acquire_owned(), if next_permit.is_none() => {
                        match permit {
                            Ok(p) => next_permit = Some(p),
                            Err(_) => break,
                        }
                    }
                    accepted = listener.accept(), if next_permit.is_some() => {
                        let (stream, _addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "local ALPN_STREAM Unix forwarder accept error");
                                continue;
                            }
                        };
                        let peer_ok = stream
                            .peer_cred()
                            .is_ok_and(|cred| cred.uid() == expected_uid);
                        if !peer_ok {
                            debug!("rejected local ALPN_STREAM Unix peer with mismatched UID");
                            drop(stream);
                            continue;
                        }
                        let permit = next_permit.take().expect("guarded by is_some()");
                        let conn_ref = Arc::clone(&stream_conn);
                        let preamble_clone = preamble.clone();
                        let conn_cancel = task_cancel.child_token();
                        let conn_direct_loss = direct_loss.clone();
                        active.spawn(async move {
                            let _permit = permit;
                            let (mut local_read, mut local_write) = stream.into_split();

                            let validated_http = if http_mode {
                                let outcome = tokio::select! {
                                    biased;
                                    _ = conn_cancel.cancelled() => return,
                                    _ = conn_direct_loss.cancelled() => return,
                                    res = read_and_validate_http1_head(
                                        &mut local_read,
                                        HttpHostPolicy::UnixSocket,
                                        HTTP_MODE_HEAD_READ_TIMEOUT,
                                    ) => res,
                                };
                                match outcome {
                                    HttpHeadInspectOutcome::Allowed(v) => Some(v),
                                    HttpHeadInspectOutcome::EmptyEof => return,
                                    HttpHeadInspectOutcome::BadRequest(reason) => {
                                        debug!(reason, "rejected malformed/ambiguous --http UDS request before remote dial");
                                        let _ = tokio::time::timeout(Duration::from_secs(1), async {
                                            let _ = local_write.write_all(HTTP_400_BAD_REQUEST_RESPONSE).await;
                                            let _ = local_write.flush().await;
                                            let _ = local_write.shutdown().await;
                                        })
                                        .await;
                                        return;
                                    }
                                    HttpHeadInspectOutcome::Forbidden(reason) => {
                                        debug!(reason, "blocked local --http UDS request before remote dial");
                                        let _ = tokio::time::timeout(Duration::from_secs(1), async {
                                            let _ = local_write.write_all(HTTP_403_FORBIDDEN_RESPONSE).await;
                                            let _ = local_write.flush().await;
                                            let _ = local_write.shutdown().await;
                                        })
                                        .await;
                                        return;
                                    }
                                }
                            } else {
                                None
                            };

                            let combined_cancel = conn_cancel.child_token();
                            let watch_loss = combined_cancel.clone();
                            let loss_bridge = tokio::spawn(async move {
                                conn_direct_loss.cancelled().await;
                                watch_loss.cancel();
                            });
                            let bound = tokio::select! {
                                biased;
                                _ = combined_cancel.cancelled() => {
                                    loss_bridge.abort();
                                    return;
                                }
                                res = conn_ref.open_bound_stream(&preamble_clone) => res,
                            };
                            let Ok((send, recv)) = bound else {
                                if http_mode && !combined_cancel.is_cancelled() {
                                    let _ = tokio::time::timeout(Duration::from_secs(1), async {
                                        let _ = local_write
                                            .write_all(HTTP_503_SERVICE_UNAVAILABLE_RESPONSE)
                                            .await;
                                        let _ = local_write.flush().await;
                                        let _ = local_write.shutdown().await;
                                    })
                                    .await;
                                }
                                loss_bridge.abort();
                                return;
                            };
                            if let Some(validated) = validated_http {
                                splice_quic_and_http1_stream(
                                    send,
                                    recv,
                                    local_read,
                                    local_write,
                                    validated,
                                    combined_cancel,
                                )
                                .await;
                            } else {
                                splice_quic_and_stream(
                                    send,
                                    recv,
                                    local_read,
                                    local_write,
                                    Vec::new(),
                                    combined_cancel,
                                )
                                .await;
                            }
                            loss_bridge.abort();
                        });
                    }
                }
            }

            drop(next_permit);
            active.shutdown().await;
        });

        Self {
            local_tcp_addr: None,
            local_unix_path: Some(bound_path),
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

impl Drop for StreamLocalForwarder {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_local_tcp_client(
    stream: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    bound_addr: SocketAddr,
    http_mode: bool,
    stream_conn: Arc<StreamClientConnection>,
    preamble: StreamBindPreamble,
    conn_cancel: CancellationToken,
    conn_direct_loss: CancellationToken,
) {
    let _ = stream.set_nodelay(true);

    // 1. Strict same-UID loopback verification on EVERY accept().
    let uid_res =
        tokio::task::spawn_blocking(move || verify_loopback_tcp_peer_uid(peer_addr, bound_addr))
            .await;
    match uid_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            debug!(%peer_addr, %bound_addr, %err, "rejected loopback ALPN_STREAM TCP peer");
            return;
        }
        Err(err) => {
            debug!(%err, "loopback peer UID verification task panicked");
            return;
        }
    }

    let (mut local_read, mut local_write) = stream.into_split();

    // 2. Inspect leading bytes BEFORE dialing the remote peer!
    enum LocalClientStart {
        Raw(Vec<u8>),
        Http1(ValidatedHttp1Request),
    }

    let start = if http_mode {
        let outcome = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => return,
            _ = conn_direct_loss.cancelled() => return,
            res = read_and_validate_http1_head(
                &mut local_read,
                HttpHostPolicy::LoopbackPort(bound_addr.port()),
                HTTP_MODE_HEAD_READ_TIMEOUT,
            ) => res,
        };
        match outcome {
            HttpHeadInspectOutcome::Allowed(validated) => LocalClientStart::Http1(validated),
            HttpHeadInspectOutcome::EmptyEof => return,
            HttpHeadInspectOutcome::BadRequest(reason) => {
                debug!(%peer_addr, %bound_addr, reason, "rejected malformed/ambiguous --http request before remote dial");
                let _ = tokio::time::timeout(Duration::from_secs(1), async {
                    let _ = local_write.write_all(HTTP_400_BAD_REQUEST_RESPONSE).await;
                    let _ = local_write.flush().await;
                    let _ = local_write.shutdown().await;
                })
                .await;
                return;
            }
            HttpHeadInspectOutcome::Forbidden(reason) => {
                debug!(%peer_addr, %bound_addr, reason, "blocked local --http request before remote dial");
                let _ = tokio::time::timeout(Duration::from_secs(1), async {
                    let _ = local_write.write_all(HTTP_403_FORBIDDEN_RESPONSE).await;
                    let _ = local_write.flush().await;
                    let _ = local_write.shutdown().await;
                })
                .await;
                return;
            }
        }
    } else {
        let outcome = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => return,
            _ = conn_direct_loss.cancelled() => return,
            res = inspect_raw_tcp_initial_bytes(&mut local_read, RAW_TCP_PREFIX_INSPECT_TIMEOUT) => res,
        };
        match outcome {
            RawTcpInspectOutcome::Allowed(bytes) => LocalClientStart::Raw(bytes),
            RawTcpInspectOutcome::EmptyEof => return,
            RawTcpInspectOutcome::BlockedHttpPrefix => {
                debug!(
                    %peer_addr,
                    %bound_addr,
                    "blocked HTTP/h2c prefix on raw loopback TCP --bind before remote dial"
                );
                return;
            }
            RawTcpInspectOutcome::TimedOut | RawTcpInspectOutcome::IoError(_) => return,
        }
    };

    // 3. Open fresh ALPN_STREAM bi-stream and splice.
    let combined_cancel = conn_cancel.child_token();
    let watch_loss = combined_cancel.clone();
    let loss_bridge = tokio::spawn(async move {
        conn_direct_loss.cancelled().await;
        watch_loss.cancel();
    });

    let bound = tokio::select! {
        biased;
        _ = combined_cancel.cancelled() => {
            loss_bridge.abort();
            return;
        }
        res = stream_conn.open_bound_stream(&preamble) => res,
    };
    let Ok((send, recv)) = bound else {
        if http_mode && !combined_cancel.is_cancelled() {
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                let _ = local_write
                    .write_all(HTTP_503_SERVICE_UNAVAILABLE_RESPONSE)
                    .await;
                let _ = local_write.flush().await;
                let _ = local_write.shutdown().await;
            })
            .await;
        }
        loss_bridge.abort();
        return;
    };

    match start {
        LocalClientStart::Raw(initial_bytes) => {
            splice_quic_and_stream(
                send,
                recv,
                local_read,
                local_write,
                initial_bytes,
                combined_cancel,
            )
            .await;
        }
        LocalClientStart::Http1(validated) => {
            splice_quic_and_http1_stream(
                send,
                recv,
                local_read,
                local_write,
                validated,
                combined_cancel,
            )
            .await;
        }
    }
    loss_bridge.abort();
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

    #[tokio::test]
    async fn http_mode_validator_enforces_host_origin_sec_fetch_site_and_bounds() {
        let port: u16 = 11434;

        // Valid Host forms without Origin/Sec-Fetch-Site, and with Sec-Fetch-Site: none.
        for valid in [
            format!("GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: [::1]:{port}\r\nSec-Fetch-Site: none\r\n\r\n"),
            format!(
                "POST /api/generate HTTP/1.1\r\nHost: LOCALHOST:{port}\r\nSec-Fetch-Site: NONE\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\nBODY"
            ),
        ] {
            let mut slice = valid.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await;
            match outcome {
                HttpHeadInspectOutcome::Allowed(validated) => {
                    let s = String::from_utf8_lossy(&validated.head);
                    assert!(
                        s.contains("Connection: close\r\n\r\n"),
                        "hardened head must enforce Connection: close: {s:?}"
                    );
                    assert!(
                        !s.to_ascii_lowercase().contains("keep-alive"),
                        "keep-alive must be stripped: {s:?}"
                    );
                    if valid.ends_with("BODY") {
                        assert_eq!(validated.framing, Http1BodyFraming::ContentLength(4));
                        assert_eq!(validated.buffered_body, b"BODY");
                    } else {
                        assert_eq!(validated.framing, Http1BodyFraming::Empty);
                        assert!(validated.buffered_body.is_empty());
                    }
                }
                other => panic!("expected Allowed for {valid:?}, got {other:?}"),
            }
        }

        // Reject evil Host, wrong port, missing Host, duplicate Host, Origin,
        // Sec-Fetch-Site cross-site/same-site/same-origin, h2c PRI, obs-fold, bare LF.
        let rejected = [
            "GET / HTTP/1.1\r\nHost: evil.example:11434\r\n\r\n".to_owned(),
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n".to_owned(),
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_owned(),
            "GET / HTTP/1.1\r\nUser-Agent: curl\r\n\r\n".to_owned(),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: evil.example:{port}\r\n\r\n"
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\n\r\n"
            ),
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin:\r\n\r\n"),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\n\r\n"
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-site\r\n\r\n"
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\n\r\n"
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: none\r\nSec-Fetch-Site: same-origin\r\n\r\n"
            ),
            format!("PRI * HTTP/2.0\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n folded: value\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\nOrigin: http://evil\r\n\r\n"),
        ];
        for bad in &rejected {
            let mut slice = bad.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::Forbidden(_)),
                "expected Forbidden for {bad:?}, got {outcome:?}"
            );
        }

        // Oversize (> 16 KiB) header rejected fail-closed!
        let mut oversized = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: ");
        oversized.push_str(&"A".repeat(MAX_HTTP_MODE_HEAD_BYTES));
        oversized.push_str("\r\n\r\n");
        let mut slice = oversized.as_bytes();
        assert!(matches!(
            read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await,
            HttpHeadInspectOutcome::Forbidden(_)
        ));
    }

    #[tokio::test]
    async fn http_mode_rejects_ambiguous_framing_headers_fail_closed() {
        let port: u16 = 11434;
        let bad_framing = [
            // Dual Transfer-Encoding + Content-Length (CL.TE / TE.CL smuggling)
            format!(
                "POST /smuggle HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
            ),
            format!(
                "POST /smuggle HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ),
            // Duplicate conflicting Content-Length headers
            format!(
                "POST /dup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
            ),
            format!(
                "POST /dup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5, 10\r\n\r\nhello"
            ),
            // Invalid Content-Length syntax
            format!("POST /badcl HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: +5\r\n\r\n"),
            format!("POST /badcl HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: -1\r\n\r\n"),
            format!("POST /badcl HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: abc\r\n\r\n"),
            format!("POST /badcl HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length:\r\n\r\n"),
            // Unsupported or duplicate Transfer-Encoding
            format!(
                "POST /te HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
            ),
            format!(
                "POST /te HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"
            ),
            format!(
                "POST /te HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: identity\r\n\r\n"
            ),
            format!(
                "POST /te HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            // Transfer-Encoding is forbidden in HTTP/1.0
            format!(
                "POST /te10 HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
        ];

        for bad in &bad_framing {
            let mut slice = bad.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::BadRequest(_)),
                "expected BadRequest for {bad:?}, got {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn http_mode_forwards_exact_single_request_and_drops_pipelined_second_request() {
        let port: u16 = 11434;

        // 1. GET with pipelined 2nd request in the SAME TCP write (client never closes write half).
        {
            let (mut client_tx, mut client_rx) = tokio::io::duplex(4096);
            client_tx
                .write_all(
                    format!(
                        "GET /first HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n\
                         GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let validated = match read_and_validate_http1_head(
                &mut client_rx,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            {
                HttpHeadInspectOutcome::Allowed(v) => v,
                other => panic!("expected Allowed, got {other:?}"),
            };
            assert_eq!(validated.framing, Http1BodyFraming::Empty);
            assert!(validated.buffered_body.is_empty());

            let (mut upstream_tx, mut upstream_rx) = tokio::io::duplex(4096);
            forward_http1_request(&mut upstream_tx, &mut client_rx, validated)
                .await
                .unwrap();
            upstream_tx.shutdown().await.unwrap();

            let mut received = Vec::new();
            upstream_rx.read_to_end(&mut received).await.unwrap();
            let got = String::from_utf8(received).unwrap();
            assert_eq!(
                got,
                format!("GET /first HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            );
            assert!(!got.contains("/evil"));
            drop(client_tx);
        }

        // 2. POST with Content-Length (split across two writes) + pipelined 2nd request.
        {
            let (mut client_tx, mut client_rx) = tokio::io::duplex(4096);
            client_tx
                .write_all(
                    format!(
                        "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 10\r\n\r\n1234"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let validated = match read_and_validate_http1_head(
                &mut client_rx,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            {
                HttpHeadInspectOutcome::Allowed(v) => v,
                other => panic!("expected Allowed, got {other:?}"),
            };
            assert_eq!(validated.framing, Http1BodyFraming::ContentLength(10));
            assert_eq!(validated.buffered_body, b"1234");

            client_tx
                .write_all(
                    format!(
                        "567890GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let (mut upstream_tx, mut upstream_rx) = tokio::io::duplex(4096);
            forward_http1_request(&mut upstream_tx, &mut client_rx, validated)
                .await
                .unwrap();
            upstream_tx.shutdown().await.unwrap();

            let mut received = Vec::new();
            upstream_rx.read_to_end(&mut received).await.unwrap();
            let got = String::from_utf8(received).unwrap();
            assert_eq!(
                got,
                format!(
                    "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 10\r\nConnection: close\r\n\r\n1234567890"
                )
            );
            assert!(!got.contains("/evil"));
            drop(client_tx);
        }

        // 3. POST with Transfer-Encoding: chunked (multi-chunk + extension + pipelined 2nd request).
        {
            let (mut client_tx, mut client_rx) = tokio::io::duplex(4096);
            client_tx
                .write_all(
                    format!(
                        "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: CHUNKED\r\n\r\n\
                         5;ext=1\r\nhello\r\n6\r\n world\r\n0;done=1\r\n\r\n\
                         GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let validated = match read_and_validate_http1_head(
                &mut client_rx,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            {
                HttpHeadInspectOutcome::Allowed(v) => v,
                other => panic!("expected Allowed, got {other:?}"),
            };
            assert_eq!(validated.framing, Http1BodyFraming::Chunked);

            let (mut upstream_tx, mut upstream_rx) = tokio::io::duplex(4096);
            forward_http1_request(&mut upstream_tx, &mut client_rx, validated)
                .await
                .unwrap();
            upstream_tx.shutdown().await.unwrap();

            let mut received = Vec::new();
            upstream_rx.read_to_end(&mut received).await.unwrap();
            let got = String::from_utf8(received).unwrap();
            assert_eq!(
                got,
                format!(
                    "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                     5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                )
            );
            assert!(!got.contains("/evil"));
            drop(client_tx);
        }

        // 4. Malformed chunked framing (bare LF, oversized chunk line, forbidden Host trailer) fails closed.
        for bad_chunked in [
            b"5\nhello\r\n0\r\n\r\n".to_vec(),
            b"5\r\nhelloXX0\r\n\r\n".to_vec(),
            b"0\r\nHost: evil.example\r\n\r\n".to_vec(),
            {
                let mut v = vec![b'a'; MAX_HTTP_CHUNK_LINE_BYTES + 16];
                v.extend_from_slice(b"\r\n");
                v
            },
        ] {
            let mut empty_tail: &[u8] = b"";
            let validated = ValidatedHttp1Request {
                head: format!(
                    "POST /bad HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                framing: Http1BodyFraming::Chunked,
                buffered_body: bad_chunked,
            };
            let mut sink = Vec::new();
            assert!(
                forward_http1_request(&mut sink, &mut empty_tail, validated)
                    .await
                    .is_err(),
                "malformed chunked stream must fail closed"
            );
        }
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
        // Live listener still accepts connections cleanly!
        let connect_ok = tokio::net::UnixStream::connect(&live_path).await;
        assert!(connect_ok.is_ok(), "live socket must remain untouched");
        drop(live_listener);

        // 4. Now that live_listener is dropped, `live_path` is a stale same-UID socket
        //    (ECONNREFUSED) -> bind replaces it cleanly with mode 0600 and unlinks on drop!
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
        use hogman_net::transport::PenTransport;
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
                            if preamble.service == "deny-svc" {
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

        // 1. Burst C=48 concurrent HTTP/1.1 requests through ephemeral `--http` TCP forwarder:
        //    all 48 must receive `200 OK` with zero premature EOFs.
        let conn_ok = StreamClientConnection::connect(&cli_ep, &srv_addr, false)
            .await
            .expect("connect ok");
        let fwd_ok = StreamLocalForwarder::start_tcp(
            "127.0.0.1:0".parse().unwrap(),
            true,
            Arc::new(conn_ok),
            StreamBindPreamble::new("ok-svc").unwrap(),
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

        // 2. When remote denies bind in ephemeral `--http` mode, return clean `503` (not raw EOF).
        let conn_deny = StreamClientConnection::connect(&cli_ep, &srv_addr, false)
            .await
            .expect("connect deny");
        let fwd_deny = StreamLocalForwarder::start_tcp(
            "127.0.0.1:0".parse().unwrap(),
            true,
            Arc::new(conn_deny),
            StreamBindPreamble::new("deny-svc").unwrap(),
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
        use hogman_net::transport::PenTransport;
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

                    // Read only a small prefix, then immediately send STOP_SENDING(0) and write
                    // the full early 413 response + FIN (simulating stream_host_http or backend
                    // rejecting an oversized body before reading it all).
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

        // 1. Direct `splice_quic_and_stream` test (client does NOT close local_read while server
        //    sends STOP_SENDING + 413 response — splice must finish cleanly without hanging and
        //    return the COMPLETE untruncated 413 response!).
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

            // Keep client write half OPEN (stalled uploader) while reading the early 413 response!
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
            // Splice task MUST exit promptly (releasing any caller semaphore permit)!
            tokio::time::timeout(Duration::from_secs(3), splice_task)
                .await
                .expect("splice_quic_and_stream must exit promptly after STOP_SENDING + response EOF (no permit leak)")
                .expect("splice task ok");
        }

        // 2. `--http` `splice_quic_and_http1_stream` test (client trickles a huge Content-Length
        //    body while server sends STOP_SENDING + 413 -> full 413 arrives untruncated and task exits).
        {
            let (send, recv) = cli_conn.open_bound_stream(&preamble).await.unwrap();
            let (client_side, splice_side) = tokio::io::duplex(256 * 1024);
            let (splice_read, splice_write) = tokio::io::split(splice_side);
            let validated = ValidatedHttp1Request {
                head: b"POST /upload HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n"
                    .to_vec(),
                framing: Http1BodyFraming::ContentLength(1_048_576),
                buffered_body: vec![b'X'; 256],
            };
            let splice_task = tokio::spawn(splice_quic_and_http1_stream(
                send,
                recv,
                splice_read,
                splice_write,
                validated,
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

    #[tokio::test]
    async fn sec_p1_4_http_host_policy_unix_socket_alignment_and_body_timeout() {
        // 1. HttpHostPolicy::UnixSocket accepts strictly loopback/localhost authorities.
        for valid_host in [
            "localhost",
            "LOCALHOST",
            "localhost:11434",
            "127.0.0.1",
            "127.0.0.1:8080",
            "[::1]",
            "[::1]:65535",
            "localhost:1",
        ] {
            let req = format!("GET /api/tags HTTP/1.1\r\nHost: {valid_host}\r\n\r\n");
            let mut slice = req.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::Allowed(_)),
                "expected Allowed for UDS Host {valid_host:?}, got {outcome:?}"
            );
        }

        for bad_host in [
            "evil.example",
            "evil.example:8080",
            "127.0.0.2",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:080",
            "localhost:",
            "localhost.",
            "::1",
            "[::ffff:127.0.0.1]",
            "user@localhost",
            "localhost/foo",
        ] {
            let req = format!("GET / HTTP/1.1\r\nHost: {bad_host}\r\n\r\n");
            let mut slice = req.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::Forbidden(_)),
                "expected Forbidden for UDS Host {bad_host:?}, got {outcome:?}"
            );
        }

        // 2. Origin-form target, ASCII-only, Upgrade / Connection: upgrade, and 100-header cap.
        for bad_req in [
            b"GET http://localhost/api/tags HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Note: caf\xc3\xa9\r\n\r\n".to_vec(),
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n".to_vec(),
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\n\r\n"
                .to_vec(),
        ] {
            let mut slice = bad_req.as_slice();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::Forbidden(_)),
                "expected Forbidden for {:?}, got {outcome:?}",
                String::from_utf8_lossy(&bad_req)
            );
        }

        // 100 headers allowed (1 Host + 99 custom), 101 headers rejected!
        let mut ok_100 = String::from("GET / HTTP/1.1\r\nHost: localhost\r\n");
        for i in 0..99 {
            ok_100.push_str(&format!("X-H{i}: v\r\n"));
        }
        ok_100.push_str("\r\n");
        let mut slice = ok_100.as_bytes();
        assert!(matches!(
            read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await,
            HttpHeadInspectOutcome::Allowed(_)
        ));

        let mut bad_101 = String::from("GET / HTTP/1.1\r\nHost: localhost\r\n");
        for i in 0..100 {
            bad_101.push_str(&format!("X-H{i}: v\r\n"));
        }
        bad_101.push_str("\r\n");
        let mut slice = bad_101.as_bytes();
        assert!(matches!(
            read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await,
            HttpHeadInspectOutcome::BadRequest(_)
        ));

        // 3. Body slowloris timeout in `forward_http1_request_with_timeout`.
        let (_client_tx_stalled, mut client_rx) = tokio::io::duplex(4096);
        let validated = ValidatedHttp1Request {
            head: b"POST /slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
                .to_vec(),
            framing: Http1BodyFraming::ContentLength(100),
            buffered_body: Vec::new(),
        };
        let mut sink = Vec::new();
        let err = forward_http1_request_with_timeout(
            &mut sink,
            &mut client_rx,
            validated,
            Duration::from_millis(80),
        )
        .await
        .expect_err("stalled body read must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sec_p1_4_unix_socket_http_mode_forwarder_enforces_host_and_returns_503_on_denied() {
        use std::os::unix::fs::PermissionsExt;

        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::ensure_crypto_provider;
        use hogman_net::stream::{StreamBindAck, StreamBindPreamble};
        use hogman_net::transport::PenTransport;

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
                            if preamble.service == "deny-uds" {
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

        let conn_ok = Arc::new(
            StreamClientConnection::connect(&cli_ep, &srv_addr, false)
                .await
                .unwrap(),
        );
        let sock_ok = dir.join("ok.sock");
        let fwd_ok = StreamLocalForwarder::start_unix(
            &sock_ok,
            &dg,
            true,
            Arc::clone(&conn_ok),
            StreamBindPreamble::new("ok-uds").unwrap(),
        )
        .unwrap();

        // 1. Evil Host MUST return 403 WITHOUT hitting remote!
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

        // 2. Valid localhost Host succeeds and reaches remote!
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

        // 3. Denied remote bind in UDS `--http` mode returns clean 503!
        let sock_deny = dir.join("deny.sock");
        let fwd_deny = StreamLocalForwarder::start_unix(
            &sock_deny,
            &dg,
            true,
            Arc::clone(&conn_ok),
            StreamBindPreamble::new("deny-uds").unwrap(),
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
}
