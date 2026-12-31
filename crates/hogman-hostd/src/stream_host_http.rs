//! Strict HTTP/1.1 identity bridge for `ALPN_STREAM` listeners registered with
//! `http_identity = true`.
//!
//! Security & transport invariants (`#5776` v3.1, `#5778`, `#5781`):
//! - Zero changes to `ALPN_STREAM` wire framing or `StreamBindPreamble` / `StreamBindAck`.
//! - Strict pre-dial raw HTTP/1.1 head validation BEFORE handing bytes to `hyper`:
//!   rejects `CONNECT`, `Upgrade` / `Connection: upgrade`, non-origin-form URIs (absolute-form,
//!   authority-form, asterisk-form), dual `Content-Length` + `Transfer-Encoding`, multiple or
//!   comma-separated `Content-Length`, any `Transfer-Encoding` other than a single `"chunked"`
//!   token, `obs-fold`, bare CR/LF, NUL, and control/non-ASCII header bytes with `400 Bad Request`
//!   and ZERO upstream connections dialed.
//! - D-56 per-request body cap (`max_body_bytes`): declared `Content-Length > max_body_bytes`
//!   returns `413 Payload Too Large` before dialing upstream; chunked bodies are counted while
//!   streaming and aborted immediately without truncation (`413 Payload Too Large`) if exceeded.
//! - Inbound chunked trailers (`Frame::trailers`) are unconditionally dropped and never
//!   forwarded to upstream.
//! - Header sanitization order (strictly preserved):
//!   1. `http_proxy::strip_hop_by_hop_headers(&mut req_headers, false)`
//!   2. `ssrf::strip_untrusted_ingress_headers(&mut req_headers)`
//!   3. Overwrite `Host` (`"localhost"` for UDS, `addr.to_string()` for loopback TCP), set
//!      `Connection: close`, and inject ONLY the 4 `GMK`-free headers:
//!      `X-Hogman-Peer-Id`, `X-Hogman-Group-Id`, `X-Hogman-Service`, `X-Hogman-Scope: root`.
//! - `hyper::server::conn::http1::Builder::new()` configured with `.half_close(true)`,
//!   `.keep_alive(false)`, `TokioTimer`, `10 s` header read timeout, `64 KiB` max buffer,
//!   `100` max headers, and NO `.with_upgrades()` on either server or client.
//! - Per-request upstream dial re-checks `DialGuard` (and `O_NOFOLLOW` + `SO_PEERCRED`
//!   `PrivateOwnerOnly` for Unix sockets), enforces `upstream_dial_timeout` and
//!   `upstream_response_header_timeout`, rejects upstream `101 Switching Protocols` with
//!   `502 Bad Gateway`, strips hop-by-hop response headers, and forces `Connection: close`.
//! - Unified cancellation (`host_cancel`, `service_cancel`, `acl_cancel`, `direct_loss_cancel`,
//!   and activity-resetting `idle_timeout`) wired with explicit waker registration into
//!   `CancellableIrohBiStream`, request body, response body, and upstream connection task.
//! - Logging emits ONLY the `peer_id` prefix and HTTP status — NEVER request headers or bodies.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hogman_dag::{Ed25519PublicKey, GroupId};
use hogman_net::stream_http::{
    Http1HeadError, Http1PrevalidateOutcome, Http1PrevalidatePolicy, PrefixedIo,
    read_and_prevalidate_http1_head,
};
use hogman_net::transport::{NetRecvStream, NetSendStream};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::AbortHandle;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tracing::{debug, warn};

use crate::acl::HOSTD_CLOSE_CODE_REVOKED;
use crate::folder::{HostdBody, full_body};
use crate::http_proxy::{CancellableIrohBiStream, strip_hop_by_hop_headers};
use crate::ssrf::{DialGuard, strip_untrusted_ingress_headers};
use crate::stream_host::{
    AbortHandleOnDrop, LiveStreamService, StreamTarget, record_activity,
    validate_stream_loopback_target, wait_for_idle_timeout,
};
use crate::{HostdError, Result};

/// Bounded HTTP/1.1 request header read timeout (`10 s`).
pub(crate) const HTTP_IDENTITY_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum HTTP/1.1 parser buffer size (`64 KiB`).
const HTTP_IDENTITY_MAX_BUF_SIZE: usize = 64 * 1024;

/// Maximum number of HTTP/1.1 request headers accepted (`100`).
const HTTP_IDENTITY_MAX_HEADERS: usize = 100;

/// Number of raw `Ed25519PublicKey` bytes logged as a hex prefix (`6` bytes = `12` hex chars).
const PEER_LOG_PREFIX_BYTES: usize = 6;

trait UpstreamIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> UpstreamIo for T {}
type BoxedUpstreamIo = Box<dyn UpstreamIo>;

#[inline]
fn peer_id_prefix(peer: &Ed25519PublicKey) -> String {
    hex::encode(&peer.as_bytes()[..PEER_LOG_PREFIX_BYTES])
}

fn map_head_error_to_http_status(err: Http1HeadError) -> (StatusCode, &'static str) {
    match err {
        Http1HeadError::BadFraming(_) | Http1HeadError::PolicyRejected(_) => {
            (StatusCode::BAD_REQUEST, "malformed HTTP/1.1 request head\n")
        }
        Http1HeadError::TooManyHeaders => (
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "too many HTTP headers\n",
        ),
        Http1HeadError::HeadTooLarge => (
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "HTTP request headers too large\n",
        ),
        Http1HeadError::HeadTimeout => (
            StatusCode::REQUEST_TIMEOUT,
            "HTTP request header read timed out\n",
        ),
        Http1HeadError::PayloadTooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds max_body_bytes\n",
        ),
    }
}

/// Strictly validates raw HTTP/1.1 request head bytes (excluding the terminating `\r\n\r\n`)
/// via [`hogman_net::stream_http::validate_raw_http1_head`] BEFORE handing bytes to `hyper`.
#[cfg(test)]
pub(crate) fn validate_raw_http1_request_head(
    head_without_terminator: &[u8],
    max_body_bytes: u64,
) -> std::result::Result<(), (StatusCode, &'static str)> {
    let policy = Http1PrevalidatePolicy::host_identity(HTTP_IDENTITY_MAX_BUF_SIZE, max_body_bytes);
    hogman_net::stream_http::validate_raw_http1_head(head_without_terminator, &policy)
        .map_err(map_head_error_to_http_status)
}

async fn write_raw_http1_error_and_close<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: StatusCode,
    body: &str,
    cancel: &CancellationToken,
) {
    let reason = status.canonical_reason().unwrap_or("Error");
    let raw = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        status.as_u16(),
        body.len()
    );
    let _ = tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(()),
        res = tokio::time::timeout(Duration::from_secs(2), async {
            writer.write_all(raw.as_bytes()).await?;
            writer.flush().await?;
            writer.shutdown().await
        }) => res.unwrap_or(Ok(())),
    };
}

/// Defense-in-depth validation on parsed `hyper` [`Request`] headers/URI/method.
fn validate_parsed_http1_request<B>(
    req: &Request<B>,
    max_body_bytes: u64,
) -> std::result::Result<(), (StatusCode, &'static str)> {
    if req.version() != Version::HTTP_11 {
        return Err((
            StatusCode::BAD_REQUEST,
            "only HTTP/1.1 requests are supported\n",
        ));
    }
    if req.method() == Method::CONNECT {
        return Err((StatusCode::BAD_REQUEST, "CONNECT method is forbidden\n"));
    }
    let uri = req.uri();
    if uri.scheme().is_some()
        || uri.authority().is_some()
        || !uri
            .path_and_query()
            .is_some_and(|pq| pq.as_str().starts_with('/'))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "HTTP request target must be origin-form starting with '/'\n",
        ));
    }
    if req.headers().contains_key(header::UPGRADE) {
        return Err((
            StatusCode::BAD_REQUEST,
            "HTTP Upgrade requests are not permitted\n",
        ));
    }
    for conn_val in req.headers().get_all(header::CONNECTION) {
        let Ok(s) = conn_val.to_str() else {
            return Err((StatusCode::BAD_REQUEST, "invalid Connection header\n"));
        };
        if s.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "Connection: upgrade is not permitted\n",
            ));
        }
    }

    let mut cl_count = 0usize;
    let mut declared_cl: Option<u64> = None;
    for cl_val in req.headers().get_all(header::CONTENT_LENGTH) {
        cl_count += 1;
        if cl_count > 1 {
            return Err((
                StatusCode::BAD_REQUEST,
                "multiple Content-Length headers are forbidden\n",
            ));
        }
        let Ok(s) = cl_val.to_str() else {
            return Err((StatusCode::BAD_REQUEST, "invalid Content-Length header\n"));
        };
        let trimmed = s.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err((StatusCode::BAD_REQUEST, "invalid Content-Length header\n"));
        }
        let parsed = trimmed
            .parse::<u64>()
            .map_err(|_| (StatusCode::BAD_REQUEST, "Content-Length overflow\n"))?;
        declared_cl = Some(parsed);
    }

    let mut te_count = 0usize;
    for te_val in req.headers().get_all(header::TRANSFER_ENCODING) {
        te_count += 1;
        if te_count > 1 {
            return Err((
                StatusCode::BAD_REQUEST,
                "multiple Transfer-Encoding headers are forbidden\n",
            ));
        }
        let Ok(s) = te_val.to_str() else {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid Transfer-Encoding header\n",
            ));
        };
        if !s.trim().eq_ignore_ascii_case("chunked") {
            return Err((
                StatusCode::BAD_REQUEST,
                "unsupported Transfer-Encoding (only single 'chunked' is allowed)\n",
            ));
        }
    }

    if cl_count > 0 && te_count > 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Content-Length and Transfer-Encoding cannot both be present\n",
        ));
    }

    if let Some(cl) = declared_cl
        && cl > max_body_bytes
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds max_body_bytes\n",
        ));
    }

    Ok(())
}

/// Wraps a [`CancellableIrohBiStream`] with activity-timestamp tracking (for resetting idle
/// timeouts on live SSE/streaming I/O) and explicit waker registration on `stream_cancel`.
struct ActivityTrackingBiStream<S> {
    inner: S,
    started: tokio::time::Instant,
    last_activity_ms: Arc<AtomicU64>,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<S: fmt::Debug> fmt::Debug for ActivityTrackingBiStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivityTrackingBiStream")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S> ActivityTrackingBiStream<S> {
    fn new(
        inner: S,
        started: tokio::time::Instant,
        last_activity_ms: Arc<AtomicU64>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            inner,
            started,
            last_activity_ms,
            cancel_fut: Box::pin(cancel.cancelled_owned()),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrackingBiStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            // Delegate so `CancellableIrohBiStream` triggers `send.reset()` + `recv.stop()`.
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            record_activity(self.started, &self.last_activity_ms);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrackingBiStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            record_activity(self.started, &self.last_activity_ms);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            return Pin::new(&mut self.inner).poll_flush(cx);
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            return Pin::new(&mut self.inner).poll_shutdown(cx);
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Wraps an inbound client HTTP/1.1 request body (`Incoming`) to:
/// 1. Register waker on `stream_cancel` so cancellation aborts immediately.
/// 2. Unconditionally drop ALL `Frame::trailers` (never forwarded to upstream).
/// 3. Enforce D-56 `max_body_bytes`: if actual streamed bytes exceed `max_body_bytes`,
///    immediately sets `overflowed = true`, aborts the upstream connection (preventing any
///    partial/truncated body from completing), and errors fail-closed.
struct BoundedTrailerDroppingRequestBody {
    inner: Incoming,
    max_body_bytes: u64,
    bytes_seen: u64,
    overflowed: Arc<AtomicBool>,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
    upstream_abort: AbortHandle,
}

impl Body for BoundedTrailerDroppingRequestBody {
    type Data = Bytes;
    type Error = HostdError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            if self.cancel_fut.as_mut().poll(cx).is_ready() {
                self.upstream_abort.abort();
                return Poll::Ready(Some(Err(HostdError::Forbidden(
                    "stream cancelled mid-request".to_owned(),
                ))));
            }

            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Some(Err(HostdError::Upstream(format!(
                        "client request body error: {err}"
                    )))));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    if frame.is_trailers() {
                        // Drop ALL inbound chunked trailers unconditionally!
                        continue;
                    }
                    if let Some(data) = frame.data_ref() {
                        let next = self.bytes_seen.saturating_add(data.len() as u64);
                        if next > self.max_body_bytes {
                            self.overflowed.store(true, Ordering::Release);
                            self.upstream_abort.abort();
                            return Poll::Ready(Some(Err(HostdError::Protocol(
                                "request body exceeded max_body_bytes".to_owned(),
                            ))));
                        }
                        self.bytes_seen = next;
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Wraps an upstream HTTP/1.1 response body (`Incoming`) with explicit waker registration
/// on `stream_cancel` so an idle SSE stream tears down instantaneously on `acl_cancel`,
/// `direct_loss`, `service_cancel`, `host_cancel`, or `idle_timeout`.
struct StreamCancellableResponseBody {
    inner: Incoming,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
    _conn_abort: AbortHandleOnDrop,
}

impl Body for StreamCancellableResponseBody {
    type Data = Bytes;
    type Error = HostdError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(HostdError::Forbidden(
                "stream cancelled mid-response".to_owned(),
            ))));
        }
        Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map_err(|err| HostdError::Upstream(format!("upstream response body error: {err}")))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn identity_text_response(status: StatusCode, msg: &'static str) -> Response<HostdBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, msg.len().to_string())
        .header(header::CONNECTION, "close")
        .body(full_body(msg))
        .expect("identity error response")
}

/// Shared execution context for one accepted `http_identity` stream.
struct HttpIdentityContext {
    peer: Ed25519PublicKey,
    peer_prefix: String,
    group_id: GroupId,
    service: Arc<LiveStreamService>,
    dial_guard: DialGuard,
    upstream_dial_timeout: Duration,
    upstream_response_header_timeout: Duration,
    stream_cancel: CancellationToken,
}

/// Serves one accepted `ALPN_STREAM` bidirectional stream in strict HTTP/1.1 identity mode
/// over [`CancellableIrohBiStream`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_http_identity_stream(
    send: NetSendStream,
    recv: NetRecvStream,
    peer: Ed25519PublicKey,
    group_id: GroupId,
    service: Arc<LiveStreamService>,
    dial_guard: DialGuard,
    upstream_dial_timeout: Duration,
    upstream_response_header_timeout: Duration,
    host_cancel: CancellationToken,
    service_cancel: CancellationToken,
    acl_cancel: CancellationToken,
    direct_loss_cancel: CancellationToken,
) {
    let stream_cancel = CancellationToken::new();
    let bi_stream = CancellableIrohBiStream::new(
        send,
        recv,
        stream_cancel.clone(),
        HOSTD_CLOSE_CODE_REVOKED,
    );

    serve_http_identity_io(
        bi_stream,
        stream_cancel,
        peer,
        group_id,
        service,
        dial_guard,
        upstream_dial_timeout,
        upstream_response_header_timeout,
        host_cancel,
        service_cancel,
        acl_cancel,
        direct_loss_cancel,
    )
    .await;
}

/// Generic inner driver for strict HTTP/1.1 identity bridging over any cancellable stream
/// (`CancellableIrohBiStream` in production, or `CancellableStream<DuplexStream>` in unit tests).
#[allow(clippy::too_many_arguments)]
async fn serve_http_identity_io<S>(
    bi_stream: S,
    stream_cancel: CancellationToken,
    peer: Ed25519PublicKey,
    group_id: GroupId,
    service: Arc<LiveStreamService>,
    dial_guard: DialGuard,
    upstream_dial_timeout: Duration,
    upstream_response_header_timeout: Duration,
    host_cancel: CancellationToken,
    service_cancel: CancellationToken,
    acl_cancel: CancellationToken,
    direct_loss_cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let started = tokio::time::Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let idle_timeout = service.idle_timeout();

    // Unify all 5 cancellation triggers into a single `stream_cancel` token.
    let cancel_driver_token = stream_cancel.clone();
    let activity_for_idle = Arc::clone(&last_activity_ms);
    let cancel_driver = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = cancel_driver_token.cancelled() => {}
            _ = host_cancel.cancelled() => cancel_driver_token.cancel(),
            _ = service_cancel.cancelled() => cancel_driver_token.cancel(),
            _ = acl_cancel.cancelled() => cancel_driver_token.cancel(),
            _ = direct_loss_cancel.cancelled() => cancel_driver_token.cancel(),
            _ = wait_for_idle_timeout(started, activity_for_idle, idle_timeout) => {
                cancel_driver_token.cancel();
            }
        }
    });
    let _cancel_driver_guard = AbortHandleOnDrop(cancel_driver.abort_handle());

    let peer_prefix = peer_id_prefix(&peer);

    let mut tracked_stream = ActivityTrackingBiStream::new(
        bi_stream,
        started,
        Arc::clone(&last_activity_ms),
        stream_cancel.clone(),
    );

    // 1. Pre-validate raw HTTP/1.1 request head via `hogman_net::stream_http` BEFORE hyper can
    //    normalize/drop CL+TE, duplicate Content-Length, non-chunked TE, obs-fold, or invalid bytes.
    let policy =
        Http1PrevalidatePolicy::host_identity(HTTP_IDENTITY_MAX_BUF_SIZE, service.max_body_bytes());
    let raw_prefix = match read_and_prevalidate_http1_head(
        &mut tracked_stream,
        &policy,
        HTTP_IDENTITY_HEADER_READ_TIMEOUT,
        &stream_cancel,
    )
    .await
    {
        Http1PrevalidateOutcome::Valid(buf) => buf,
        Http1PrevalidateOutcome::EmptyEof | Http1PrevalidateOutcome::Cancelled => return,
        Http1PrevalidateOutcome::Rejected(err) => {
            let (status, body) = map_head_error_to_http_status(err);
            debug!(
                peer = %peer_prefix,
                status = status.as_u16(),
                "ALPN_STREAM HTTP identity pre-validation rejected request"
            );
            write_raw_http1_error_and_close(&mut tracked_stream, status, body, &stream_cancel)
                .await;
            return;
        }
    };

    let ctx = Arc::new(HttpIdentityContext {
        peer,
        peer_prefix,
        group_id,
        service,
        dial_guard,
        upstream_dial_timeout,
        upstream_response_header_timeout,
        stream_cancel: stream_cancel.clone(),
    });

    let prefixed_io = PrefixedIo::new(raw_prefix, tracked_stream);
    let svc_ctx = Arc::clone(&ctx);
    let svc = service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&svc_ctx);
        async move {
            Ok::<Response<HostdBody>, std::convert::Infallible>(
                handle_http_identity_request(req, ctx).await,
            )
        }
    });

    // Strict single-request HTTP/1.1 server:
    // - `.half_close(true)` is critical for `hogman dial --http`, which calls `send.finish()`
    //   right after the request body.
    // - `.keep_alive(false)` enforces strictly 1 HTTP/1.1 request per QUIC bi-stream.
    // - NO `.with_upgrades()`.
    let conn = server_http1::Builder::new()
        .half_close(true)
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP_IDENTITY_HEADER_READ_TIMEOUT)
        .max_buf_size(HTTP_IDENTITY_MAX_BUF_SIZE)
        .max_headers(HTTP_IDENTITY_MAX_HEADERS)
        .serve_connection(TokioIo::new(prefixed_io), svc);

    tokio::select! {
        biased;
        _ = stream_cancel.cancelled() => {
            // Dropping `conn` drops `ActivityTrackingBiStream` -> `CancellableIrohBiStream`,
            // firing `send.reset()` + `recv.stop()` immediately!
        }
        res = conn => {
            if res.is_err() {
                debug!(
                    peer = %ctx.peer_prefix,
                    "ALPN_STREAM HTTP identity server connection ended with error"
                );
            }
        }
    }
}

async fn handle_http_identity_request(
    client_req: Request<Incoming>,
    ctx: Arc<HttpIdentityContext>,
) -> Response<HostdBody> {
    if ctx.stream_cancel.is_cancelled() {
        return log_and_return(
            &ctx,
            identity_text_response(StatusCode::FORBIDDEN, "access revoked\n"),
        );
    }

    // Defense-in-depth validation on the parsed hyper Request before touching upstream.
    if let Err((status, msg)) =
        validate_parsed_http1_request(&client_req, ctx.service.max_body_bytes())
    {
        return log_and_return(&ctx, identity_text_response(status, msg));
    }

    let method = client_req.method().clone();
    let path_and_query = client_req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    // Exact header sanitization & identity injection pipeline order (DO NOT REORDER):
    // 1. Strip all hop-by-hop headers (including Connection-listed tokens, TE, Trailer, Transfer-Encoding, Upgrade).
    // 2. Strip all untrusted ingress headers (X-Hogman-*, X_Hogman_*, X-Forwarded-*, Forwarded, X-Real-IP, Remote-User, X-WEBAUTH-*, etc.).
    // 3. Overwrite Host, set Connection: close, and inject ONLY the 4 GMK-free headers.
    let mut upstream_headers = client_req.headers().clone();
    strip_hop_by_hop_headers(&mut upstream_headers, false);
    strip_untrusted_ingress_headers(&mut upstream_headers);

    let upstream_host = match ctx.service.target() {
        StreamTarget::UnixSocket(_) => "localhost".to_owned(),
        StreamTarget::LoopbackAddr(addr) => addr.to_string(),
    };
    let Ok(host_hv) = HeaderValue::from_str(&upstream_host) else {
        return log_and_return(
            &ctx,
            identity_text_response(StatusCode::BAD_GATEWAY, "invalid upstream host\n"),
        );
    };
    upstream_headers.insert(header::HOST, host_hv);
    upstream_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    upstream_headers.insert(
        HeaderName::from_static("x-hogman-peer-id"),
        HeaderValue::from_str(&ctx.peer.to_hex()).expect("64-hex peer id"),
    );
    upstream_headers.insert(
        HeaderName::from_static("x-hogman-group-id"),
        HeaderValue::from_str(&ctx.group_id.to_hex()).expect("64-hex group id"),
    );
    upstream_headers.insert(
        HeaderName::from_static("x-hogman-service"),
        HeaderValue::from_str(ctx.service.service()).expect("validated service slug"),
    );
    upstream_headers.insert(
        HeaderName::from_static("x-hogman-scope"),
        HeaderValue::from_static("root"),
    );

    // Re-verify DialGuard (+ O_NOFOLLOW + SO_PEERCRED for Unix sockets) and dial upstream.
    let upstream_io = match dial_verified_upstream(&ctx).await {
        Ok(io) => io,
        Err(HostdError::Ssrf(_)) => {
            return log_and_return(
                &ctx,
                identity_text_response(StatusCode::FORBIDDEN, "upstream blocked by policy\n"),
            );
        }
        Err(HostdError::Forbidden(_)) => {
            return log_and_return(
                &ctx,
                identity_text_response(StatusCode::FORBIDDEN, "access denied\n"),
            );
        }
        Err(HostdError::Upstream(msg)) if msg.contains("timed out") => {
            return log_and_return(
                &ctx,
                identity_text_response(StatusCode::GATEWAY_TIMEOUT, "upstream dial timed out\n"),
            );
        }
        Err(_) => {
            return log_and_return(
                &ctx,
                identity_text_response(StatusCode::BAD_GATEWAY, "upstream unavailable\n"),
            );
        }
    };

    // HTTP/1.1 client handshake (NO `.with_upgrades()`).
    let handshake_res = tokio::select! {
        biased;
        _ = ctx.stream_cancel.cancelled() => {
            return log_and_return(
                &ctx,
                identity_text_response(StatusCode::FORBIDDEN, "access revoked\n"),
            );
        }
        res = tokio::time::timeout(
            ctx.upstream_dial_timeout,
            hyper::client::conn::http1::Builder::new().handshake(TokioIo::new(upstream_io)),
        ) => res,
    };

    let (mut sender, conn) = match handshake_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(_)) => {
            return log_and_return(
                &ctx,
                identity_text_response(StatusCode::BAD_GATEWAY, "upstream handshake failed\n"),
            );
        }
        Err(_) => {
            return log_and_return(
                &ctx,
                identity_text_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream handshake timed out\n",
                ),
            );
        }
    };

    // Drive upstream HTTP/1.1 connection without upgrade support, wired to `stream_cancel`.
    let conn_cancel = ctx.stream_cancel.clone();
    let conn_task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => {}
            _ = conn => {}
        }
    });
    let conn_abort = conn_task.abort_handle();

    let body_overflowed = Arc::new(AtomicBool::new(false));
    let req_body = BoundedTrailerDroppingRequestBody {
        inner: client_req.into_body(),
        max_body_bytes: ctx.service.max_body_bytes(),
        bytes_seen: 0,
        overflowed: Arc::clone(&body_overflowed),
        cancel_fut: Box::pin(ctx.stream_cancel.clone().cancelled_owned()),
        upstream_abort: conn_abort.clone(),
    };

    let mut up_req_builder = Request::builder()
        .method(method)
        .uri(&path_and_query)
        .version(Version::HTTP_11);
    if let Some(h) = up_req_builder.headers_mut() {
        *h = upstream_headers;
    }
    let up_req = match up_req_builder.body(req_body) {
        Ok(r) => r,
        Err(_) => {
            conn_abort.abort();
            return log_and_return(
                &ctx,
                identity_text_response(StatusCode::BAD_REQUEST, "invalid upstream request\n"),
            );
        }
    };

    let send_task = tokio::spawn(async move { sender.send_request(up_req).await });
    let send_abort = send_task.abort_handle();

    let up_resp = tokio::select! {
        biased;
        _ = ctx.stream_cancel.cancelled() => {
            send_abort.abort();
            conn_abort.abort();
            return log_and_return(
                &ctx,
                identity_text_response(StatusCode::FORBIDDEN, "access revoked\n"),
            );
        }
        res = tokio::time::timeout(ctx.upstream_response_header_timeout, send_task) => match res {
            Ok(Ok(Ok(r))) => r,
            Ok(Ok(Err(_))) | Ok(Err(_)) => {
                conn_abort.abort();
                if body_overflowed.load(Ordering::Acquire) {
                    return log_and_return(
                        &ctx,
                        identity_text_response(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "request body exceeds max_body_bytes\n",
                        ),
                    );
                }
                if ctx.stream_cancel.is_cancelled() {
                    return log_and_return(
                        &ctx,
                        identity_text_response(StatusCode::FORBIDDEN, "access revoked\n"),
                    );
                }
                return log_and_return(
                    &ctx,
                    identity_text_response(StatusCode::BAD_GATEWAY, "upstream error\n"),
                );
            }
            Err(_) => {
                send_abort.abort();
                conn_abort.abort();
                if body_overflowed.load(Ordering::Acquire) {
                    return log_and_return(
                        &ctx,
                        identity_text_response(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "request body exceeds max_body_bytes\n",
                        ),
                    );
                }
                return log_and_return(
                    &ctx,
                    identity_text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream response timed out\n",
                    ),
                );
            }
        },
    };

    if body_overflowed.load(Ordering::Acquire) {
        conn_abort.abort();
        return log_and_return(
            &ctx,
            identity_text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds max_body_bytes\n",
            ),
        );
    }

    let status = up_resp.status();
    if status == StatusCode::SWITCHING_PROTOCOLS {
        conn_abort.abort();
        warn!(
            peer = %ctx.peer_prefix,
            status = StatusCode::BAD_GATEWAY.as_u16(),
            "rejected unexpected upstream 101 Switching Protocols on ALPN_STREAM HTTP identity bridge"
        );
        return log_and_return(
            &ctx,
            identity_text_response(
                StatusCode::BAD_GATEWAY,
                "unexpected upstream protocol switch\n",
            ),
        );
    }

    let mut resp_headers = up_resp.headers().clone();
    strip_hop_by_hop_headers(&mut resp_headers, false);
    resp_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));

    let body = StreamCancellableResponseBody {
        inner: up_resp.into_body(),
        cancel_fut: Box::pin(ctx.stream_cancel.clone().cancelled_owned()),
        _conn_abort: AbortHandleOnDrop(conn_abort),
    }
    .boxed();

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = resp_headers;
    }
    let resp = builder.body(body).expect("proxied identity response build");
    log_and_return(&ctx, resp)
}

#[inline]
fn log_and_return(ctx: &HttpIdentityContext, resp: Response<HostdBody>) -> Response<HostdBody> {
    let code = resp.status().as_u16();
    debug!(
        peer = %ctx.peer_prefix,
        status = code,
        "ALPN_STREAM HTTP identity response"
    );
    resp
}

async fn dial_verified_upstream(ctx: &HttpIdentityContext) -> Result<BoxedUpstreamIo> {
    if ctx.service.allowed_peers().is_all() {
        return Err(HostdError::Forbidden(
            "http_identity is forbidden with allow = \"all\"".to_owned(),
        ));
    }
    match ctx.service.target() {
        StreamTarget::LoopbackAddr(addr) => {
            let validated = validate_stream_loopback_target(
                ctx.service.service(),
                *addr,
                ctx.service.allowed_peers(),
                &ctx.dial_guard,
            )?;
            let tcp = tokio::select! {
                biased;
                _ = ctx.stream_cancel.cancelled() => {
                    return Err(HostdError::Forbidden("stream cancelled".to_owned()));
                }
                res = tokio::time::timeout(ctx.upstream_dial_timeout, TcpStream::connect(validated)) => {
                    match res {
                        Ok(Ok(stream)) => {
                            let _ = stream.set_nodelay(true);
                            stream
                        }
                        Ok(Err(err)) => {
                            return Err(HostdError::Upstream(format!("TCP connect failed: {err}")));
                        }
                        Err(_) => {
                            return Err(HostdError::Upstream("TCP connect timed out".to_owned()));
                        }
                    }
                }
            };
            Ok(Box::new(tcp))
        }
        StreamTarget::UnixSocket(path) => {
            #[cfg(unix)]
            {
                use crate::unix_sock::{
                    UnixPeerCredPolicy, UnixSocketAccessMode, connect_verified_unix_socket,
                };

                ctx.dial_guard.check_unix_socket_path(path)?;
                let uid = crate::config::current_effective_uid()?;
                let cred_policy = UnixPeerCredPolicy::exact_uid(uid);

                let unix = tokio::select! {
                    biased;
                    _ = ctx.stream_cancel.cancelled() => {
                        return Err(HostdError::Forbidden("stream cancelled".to_owned()));
                    }
                    res = tokio::time::timeout(
                        ctx.upstream_dial_timeout,
                        connect_verified_unix_socket(
                            path,
                            UnixSocketAccessMode::PrivateOwnerOnly,
                            &cred_policy,
                        ),
                    ) => {
                        match res {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(err)) => return Err(err),
                            Err(_) => {
                                return Err(HostdError::Upstream(
                                    "Unix socket connect timed out".to_owned(),
                                ));
                            }
                        }
                    }
                };
                Ok(Box::new(unix))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(HostdError::Sidecar(
                    "Unix domain sockets are not supported on this platform".to_owned(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use hogman_dag::Ed25519SecretKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::http_proxy::CancellableStream;
    use crate::stream_host::{StreamHostRegistry, StreamServiceSpec};

    #[test]
    fn raw_head_validator_rejects_all_smuggling_and_malformed_cases() {
        let cap = 1024;
        let bad_400_cases = [
            // CL + TE
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked".as_slice(),
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 0",
            // Duplicate identical & differing CL, comma-separated CL
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 6",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5, 5",
            // Non-chunked TE / compound TE / duplicate TE
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked, chunked",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            // obs-fold (SP and HTAB)
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\r\n b",
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\r\n\tb",
            // Control chars / invalid header bytes / space before colon / bare LF
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\x01b",
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\x7fb",
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo : bar",
            b"GET /x HTTP/1.1\nHost: localhost",
            // CONNECT / Upgrade / Connection: upgrade
            b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443",
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket",
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade",
            // Non-origin-form URIs
            b"GET http://evil.example/x HTTP/1.1\r\nHost: evil.example",
            b"OPTIONS * HTTP/1.1\r\nHost: localhost",
            // Missing or duplicate Host
            b"GET /x HTTP/1.1",
            b"GET /x HTTP/1.1\r\nHost: a\r\nHost: b",
        ];

        for raw in bad_400_cases {
            let err = validate_raw_http1_request_head(raw, cap)
                .expect_err(&format!("must reject {:?}", String::from_utf8_lossy(raw)));
            assert_eq!(
                err.0,
                StatusCode::BAD_REQUEST,
                "expected 400 for {:?}",
                String::from_utf8_lossy(raw)
            );
        }

        // Declared Content-Length > max_body_bytes -> 413 Payload Too Large.
        let oversize = b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1025";
        let err = validate_raw_http1_request_head(oversize, cap).unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);

        // Valid GET, POST CL, POST chunked succeed.
        assert!(validate_raw_http1_request_head(b"GET /ok?a=1 HTTP/1.1\r\nHost: localhost", cap).is_ok());
        assert!(
            validate_raw_http1_request_head(
                b"POST /ok HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1024",
                cap
            )
            .is_ok()
        );
        assert!(
            validate_raw_http1_request_head(
                b"POST /ok HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: CHUNKED",
                cap
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn direct_loss_cancel_tears_down_idle_sse_stream_immediately() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sse_server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n\
                      d\r\ndata: hello\n\n\r\n",
                )
                .await;
            let _ = sock.flush().await;
            // Hold open indefinitely to simulate an idle SSE stream.
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let peer = Ed25519SecretKey::generate().unwrap().public_key();
        let group_id = GroupId([0xABu8; 32]);
        let dial_guard = DialGuard::new();
        let registry = StreamHostRegistry::new();
        let mut spec = StreamServiceSpec::new(
            "sse-direct-loss",
            StreamTarget::LoopbackAddr(addr),
            crate::acl::AllowedPeers::Explicit(HashSet::from([peer])),
        );
        spec.http_identity = true;
        let _reg = registry.register(spec, &dial_guard).unwrap();
        let live = registry.get("sse-direct-loss").unwrap();

        let (mut client_io, server_io) = tokio::io::duplex(8192);
        let stream_cancel = CancellationToken::new();
        let cancellable =
            CancellableStream::new(server_io, stream_cancel.clone(), HOSTD_CLOSE_CODE_REVOKED);
        let direct_loss_cancel = CancellationToken::new();

        let bridge_task = tokio::spawn(serve_http_identity_io(
            cancellable,
            stream_cancel,
            peer,
            group_id,
            live,
            dial_guard,
            Duration::from_secs(5),
            Duration::from_secs(5),
            CancellationToken::new(),
            CancellationToken::new(),
            CancellationToken::new(),
            direct_loss_cancel.clone(),
        ));

        client_io
            .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        // Wait until first SSE event arrives.
        let mut got = Vec::new();
        let mut tmp = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(2), async {
            while !String::from_utf8_lossy(&got).contains("data: hello") {
                let n = client_io.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF before first SSE event");
                got.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .expect("timed out waiting for first SSE event");

        // Fire `direct_loss_cancel` while SSE stream is completely idle -> MUST abort < 1s!
        let started = tokio::time::Instant::now();
        direct_loss_cancel.cancel();

        let end_res = tokio::time::timeout(Duration::from_secs(1), client_io.read(&mut tmp))
            .await
            .expect("direct_loss_cancel must tear down idle SSE stream within 1s");
        assert!(
            matches!(end_res, Ok(0) | Err(_)),
            "expected EOF/abort after direct_loss_cancel, got {end_res:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(1));

        tokio::time::timeout(Duration::from_secs(1), bridge_task)
            .await
            .expect("bridge task must exit cleanly")
            .unwrap();
        sse_server.abort();
    }
}
