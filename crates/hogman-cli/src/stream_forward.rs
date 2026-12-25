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
//!   `Connection: close` hardening) failing closed with `403 Forbidden` before dialing remote.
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
    MAX_STREAM_PREAMBLE_BYTES, STREAM_DIRECT_BARRIER_TIMEOUT, StreamBindPreamble,
    connect_stream_direct, connect_stream_relayed, exchange_stream_bind,
};
use hogman_net::transport::PeerEndpointAddr;

use crate::peer_uid::verify_loopback_tcp_peer_uid;

/// Maximum concurrent local TCP or Unix connections forwarded over one `StreamDial` `--bind`.
pub const MAX_LOCAL_STREAM_FORWARD_CONNS: usize = 32;

/// Copy buffer size per direction during raw bidirectional stream splicing (`32 KiB`).
const SPLICE_BUF_BYTES: usize = 32 * 1024;

/// Maximum time to inspect initial bytes in raw `--bind` TCP mode before forwarding (`5 s`).
pub const RAW_TCP_PREFIX_INSPECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum HTTP/1.1 request head size (including `\r\n\r\n`) accepted in `--http` mode (`16 KiB`).
pub const MAX_HTTP_MODE_HEAD_BYTES: usize = 16 * 1024;

/// Maximum time to read the complete HTTP/1.1 request head in `--http` mode (`5 s`).
pub const HTTP_MODE_HEAD_READ_TIMEOUT: Duration = Duration::from_secs(5);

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

const HTTP_403_FORBIDDEN_RESPONSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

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
        let iroh_addr = peer_addr.to_iroh_addr()?;
        let direct_loss_cancel = CancellationToken::new();

        if allow_relay {
            let conn = connect_stream_relayed(endpoint.endpoint(), iroh_addr).await?;
            let relayed = !is_direct_selected(&conn);
            return Ok(Self {
                conn,
                relayed,
                direct_loss_cancel,
                _direct_watch_abort: None,
            });
        }

        let (conn, direct_guard) = connect_stream_direct(
            endpoint.endpoint(),
            iroh_addr,
            STREAM_DIRECT_BARRIER_TIMEOUT,
        )
        .await?;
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
            bail!("direct P2P path required for ALPN_STREAM (pass --allow-relay to permit relay)");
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
    /// and verifies `StreamBindAck::is_ok()`.
    pub async fn open_bound_stream(
        &self,
        preamble: &StreamBindPreamble,
    ) -> anyhow::Result<(SendStream, RecvStream)> {
        if self.direct_loss_cancel.is_cancelled() {
            bail!("direct P2P path lost");
        }
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|err| anyhow::anyhow!("failed opening ALPN_STREAM bi-stream: {err}"))?;
        let ack = match exchange_stream_bind(&mut send, &mut recv, preamble).await {
            Ok(ack) => ack,
            Err(err) => {
                let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
                let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
                return Err(anyhow::anyhow!("ALPN_STREAM bind exchange failed: {err}"));
            }
        };
        if !ack.is_ok() {
            let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
            let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
            bail!(
                "remote peer denied ALPN_STREAM bind for service '{}' (unknown service, peer not allowlisted, concurrency limit, or upstream unavailable)",
                preamble.service
            );
        }
        Ok((send, recv))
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
    if !initial_client_bytes.is_empty() {
        let write_initial = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            res = send.write_all(&initial_client_bytes) => res.map_err(|e| io::Error::other(e.to_string())),
        };
        if write_initial.is_err() {
            let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
            let mut recv = recv;
            let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
            return;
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
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_b.cancelled() => return,
                res = local_read.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    let _ = send_guard.send.finish();
                    return;
                }
                Ok(n) => {
                    if send_guard.send.write_all(&buf[..n]).await.is_err() {
                        io_err_b.cancel();
                        return;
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

/// Outcome of reading and validating an HTTP/1.1 request head in explicit `--http` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpHeadInspectOutcome {
    /// Request head passed strict `Host` / `Origin` / `Sec-Fetch-Site` validation; contains
    /// the hardened request head (with `Connection: close`) plus any already-read body bytes.
    Allowed(Vec<u8>),
    /// Client closed cleanly before sending any bytes.
    EmptyEof,
    /// Request failed validation and must be rejected with `403 Forbidden` without dialing remote.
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

fn is_allowed_loopback_host_header(val: &str, bound_port: u16) -> bool {
    let lower = val.to_ascii_lowercase();
    let expected_v4 = format!("127.0.0.1:{bound_port}");
    let expected_v6 = format!("[::1]:{bound_port}");
    let expected_lh = format!("localhost:{bound_port}");
    lower == expected_v4 || lower == expected_v6 || lower == expected_lh
}

/// Strictly validates a raw HTTP/1.1 request head (`head_without_terminator`, without trailing
/// `\r\n\r\n`) against explicit `--http` browser CSRF & DNS-rebinding rules, returning a
/// hardened head buffer (enforcing `Connection: close` so keep-alive connections cannot
/// smuggle a second unchecked browser request).
pub fn validate_http1_request_head(
    head_without_terminator: &[u8],
    bound_port: u16,
) -> Result<Vec<u8>, &'static str> {
    if head_without_terminator.is_empty() {
        return Err("empty HTTP request head");
    }
    if head_without_terminator.contains(&0) {
        return Err("NUL byte in HTTP request head");
    }
    let head_str =
        std::str::from_utf8(head_without_terminator).map_err(|_| "non-UTF-8 HTTP request head")?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().ok_or("missing HTTP request line")?;
    if request_line.contains('\r') || request_line.contains('\n') {
        return Err("bare CR/LF in HTTP request line");
    }

    let mut req_parts = request_line.split(' ');
    let method = req_parts.next().ok_or("missing HTTP method")?;
    let target = req_parts.next().ok_or("missing HTTP target")?;
    let version = req_parts.next().ok_or("missing HTTP version")?;
    if req_parts.next().is_some() {
        return Err("malformed HTTP request line");
    }
    if method.is_empty()
        || !method.bytes().all(is_http_tchar)
        || method == "PRI"
        || method == "CONNECT"
    {
        return Err("forbidden or invalid HTTP method");
    }
    if target.is_empty() || target.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("invalid HTTP request target");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("unsupported HTTP version");
    }

    let mut host_count: usize = 0;
    let mut sec_fetch_site_count: usize = 0;
    let mut kept_headers: Vec<&str> = Vec::new();

    for line in lines {
        if line.is_empty() {
            return Err("empty line inside HTTP headers");
        }
        if line.contains('\r') || line.contains('\n') {
            return Err("bare CR/LF in HTTP header line");
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("obs-fold header continuation is forbidden");
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err("malformed HTTP header line");
        };
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err("invalid HTTP header name");
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
            return Err("control character in HTTP header value");
        }

        if name.eq_ignore_ascii_case("host") {
            host_count = host_count.saturating_add(1);
            if host_count > 1 {
                return Err("duplicate Host header");
            }
            if !is_allowed_loopback_host_header(val, bound_port) {
                return Err("Host header does not match bound loopback address");
            }
        } else if name.eq_ignore_ascii_case("origin") {
            return Err("Origin header is forbidden");
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            sec_fetch_site_count = sec_fetch_site_count.saturating_add(1);
            if sec_fetch_site_count > 1 {
                return Err("duplicate Sec-Fetch-Site header");
            }
            if !val.eq_ignore_ascii_case("none") {
                return Err("Sec-Fetch-Site must be absent or none");
            }
        } else if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive")
        {
            // Replaced with unconditional `Connection: close` below to block keep-alive
            // second-request smuggling after a `Sec-Fetch-Site: none` top-level navigation.
            continue;
        }

        kept_headers.push(line);
    }

    if host_count != 1 {
        return Err("missing Host header");
    }

    let mut out = Vec::with_capacity(head_without_terminator.len() + 24);
    out.extend_from_slice(request_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for hdr in kept_headers {
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(out)
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Reads up to [`MAX_HTTP_MODE_HEAD_BYTES`] (`16 KiB`) within `timeout` (`5 s`) and validates
/// the HTTP/1.1 request head for explicit `--http` mode.
pub async fn read_and_validate_http1_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    bound_port: u16,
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
            let body_prefix = &buf[head_end..];
            return match validate_http1_request_head(head, bound_port) {
                Ok(mut hardened) => {
                    hardened.extend_from_slice(body_prefix);
                    HttpHeadInspectOutcome::Allowed(hardened)
                }
                Err(reason) => HttpHeadInspectOutcome::Forbidden(reason),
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
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    use hogman_hostd::sidecar::{
        UnixSocketAccessMode, validate_unix_socket_path, verify_unix_socket_parent_nofollow,
    };

    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("bind Unix socket path must be valid UTF-8"))?;
    let validated = validate_unix_socket_path(raw)?;
    dial_guard.check_unix_socket_path(&validated)?;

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

            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    _ = direct_loss.cancelled() => break,
                    _ = stream_conn.connection().closed() => break,
                    Some(_) = active.join_next(), if !active.is_empty() => {}
                    accepted = listener.accept() => {
                        let (stream, peer_addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "local ALPN_STREAM TCP forwarder accept error");
                                continue;
                            }
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            debug!(
                                limit = MAX_LOCAL_STREAM_FORWARD_CONNS,
                                "local ALPN_STREAM TCP forwarder saturated; dropping connection"
                            );
                            drop(stream);
                            continue;
                        };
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
        stream_conn: Arc<StreamClientConnection>,
        preamble: StreamBindPreamble,
    ) -> anyhow::Result<Self> {
        let (listener, expected_uid, unlink_guard) =
            bind_hardened_stream_unix_listener(bind_path, dial_guard)?;
        let bound_path = unlink_guard.path.clone();

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let sem = Arc::new(Semaphore::new(MAX_LOCAL_STREAM_FORWARD_CONNS));

        let task = tokio::spawn(async move {
            let _unlink_guard = unlink_guard;
            let mut active: JoinSet<()> = JoinSet::new();
            let direct_loss = stream_conn.direct_loss_token();

            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    _ = direct_loss.cancelled() => break,
                    _ = stream_conn.connection().closed() => break,
                    Some(_) = active.join_next(), if !active.is_empty() => {}
                    accepted = listener.accept() => {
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
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            debug!(
                                limit = MAX_LOCAL_STREAM_FORWARD_CONNS,
                                "local ALPN_STREAM Unix forwarder saturated; dropping connection"
                            );
                            drop(stream);
                            continue;
                        };
                        let conn_ref = Arc::clone(&stream_conn);
                        let preamble_clone = preamble.clone();
                        let conn_cancel = task_cancel.child_token();
                        let conn_direct_loss = direct_loss.clone();
                        active.spawn(async move {
                            let _permit = permit;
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
                                loss_bridge.abort();
                                return;
                            };
                            let (local_read, local_write) = stream.into_split();
                            splice_quic_and_stream(
                                send,
                                recv,
                                local_read,
                                local_write,
                                Vec::new(),
                                combined_cancel,
                            )
                            .await;
                            loss_bridge.abort();
                        });
                    }
                }
            }

            active.shutdown().await;
        });

        Ok(Self {
            local_tcp_addr: None,
            local_unix_path: Some(bound_path),
            cancel,
            task: Some(task),
        })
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
    let initial_bytes = if http_mode {
        let outcome = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => return,
            _ = conn_direct_loss.cancelled() => return,
            res = read_and_validate_http1_head(
                &mut local_read,
                bound_addr.port(),
                HTTP_MODE_HEAD_READ_TIMEOUT,
            ) => res,
        };
        match outcome {
            HttpHeadInspectOutcome::Allowed(bytes) => bytes,
            HttpHeadInspectOutcome::EmptyEof => return,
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
            RawTcpInspectOutcome::Allowed(bytes) => bytes,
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

    // 3. Open fresh ALPN_STREAM bi-stream and splice with buffered initial bytes first.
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
        loss_bridge.abort();
        return;
    };

    splice_quic_and_stream(
        send,
        recv,
        local_read,
        local_write,
        initial_bytes,
        combined_cancel,
    )
    .await;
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
            let outcome =
                read_and_validate_http1_head(&mut slice, port, Duration::from_secs(1)).await;
            match outcome {
                HttpHeadInspectOutcome::Allowed(out) => {
                    let s = String::from_utf8_lossy(&out);
                    assert!(
                        s.contains("Connection: close\r\n\r\n"),
                        "hardened head must enforce Connection: close: {s:?}"
                    );
                    assert!(
                        !s.to_ascii_lowercase().contains("keep-alive"),
                        "keep-alive must be stripped: {s:?}"
                    );
                    if valid.ends_with("BODY") {
                        assert!(s.ends_with("BODY"), "body prefix must be preserved: {s:?}");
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
            let outcome =
                read_and_validate_http1_head(&mut slice, port, Duration::from_secs(1)).await;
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
            read_and_validate_http1_head(&mut slice, port, Duration::from_secs(1)).await,
            HttpHeadInspectOutcome::Forbidden(_)
        ));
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
}
