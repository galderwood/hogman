//! Explicit `--http` HTTP/1.1 pre-validation and single-request `hyper` HTTP/1.1 bridge
//! for client-side `ALPN_STREAM` forwarders (`#5644`, `Sec P1-4`).
//!
//! All anti-smuggling, header-bound, loopback `Host`, `Origin`, and `Sec-Fetch-Site` checks
//! run via [`hogman_net::stream_http`] strictly BEFORE dialing the remote peer or handing bytes
//! to `hyper`. Once validated, `hyper::server::conn::http1` (`.keep_alive(false)`) paired with
//! `hyper::client::conn::http1` forwards the single request over the bound QUIC bi-stream,
//! unconditionally half-closing client->remote (`send.finish()`) after the request body ends
//! while draining any early error response (including `413` + `STOP_SENDING`) to EOF.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hogman_net::stream_http::{
    DEFAULT_MAX_HTTP1_HEADERS, Http1HeadError, Http1PrevalidateOutcome, Http1PrevalidatePolicy,
    PrefixedIo, read_and_prevalidate_http1_head,
};
use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use iroh::endpoint::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::{ResetSendOnAbort, StopRecvOnAbort, is_write_stopped_io_err};

pub use hogman_net::stream_http::HttpHostPolicy;

/// Maximum HTTP/1.1 request head size (including `\r\n\r\n`) accepted in `--http` mode (`16 KiB`).
pub const MAX_HTTP_MODE_HEAD_BYTES: usize = 16 * 1024;

/// Maximum time to read the complete HTTP/1.1 request head in `--http` mode (`5 s`).
pub const HTTP_MODE_HEAD_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of HTTP/1.1 request headers accepted in `--http` mode (`100`).
pub const MAX_HTTP_MODE_HEADERS: usize = DEFAULT_MAX_HTTP1_HEADERS;

/// Bounded per-read idle timeout while forwarding an HTTP/1.1 request body in `--http` mode (`30 s`).
pub const HTTP_MODE_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) const HTTP_400_BAD_REQUEST_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub(crate) const HTTP_403_FORBIDDEN_RESPONSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub(crate) const HTTP_503_SERVICE_UNAVAILABLE_RESPONSE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

type ClientBridgeBody = BoxBody<Bytes, io::Error>;

/// Outcome of reading and pre-validating an HTTP/1.1 request head in explicit `--http` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpHeadInspectOutcome {
    /// Request head passed strict `Host` / `Origin` / `Sec-Fetch-Site` and anti-smuggling checks;
    /// carries the raw prefetched bytes (`head + \r\n\r\n + any body prefix`) to replay into `hyper`.
    Allowed(Vec<u8>),
    /// Client closed cleanly before sending any bytes.
    EmptyEof,
    /// Request failed HTTP/1.1 framing validation (`400 Bad Request`) without dialing remote.
    BadRequest(&'static str),
    /// Request failed policy validation (`403 Forbidden`) without dialing remote.
    Forbidden(&'static str),
}

/// Reads up to [`MAX_HTTP_MODE_HEAD_BYTES`] (`16 KiB`) within `timeout` (`5 s`) and runs
/// [`hogman_net::stream_http::read_and_prevalidate_http1_head`] BEFORE dialing the remote peer.
pub async fn read_and_validate_http1_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    host_policy: HttpHostPolicy,
    timeout: Duration,
) -> HttpHeadInspectOutcome {
    let policy = Http1PrevalidatePolicy::client_forwarder(host_policy, MAX_HTTP_MODE_HEAD_BYTES);
    let never = CancellationToken::new();
    match read_and_prevalidate_http1_head(reader, &policy, timeout, &never).await {
        Http1PrevalidateOutcome::Valid(raw_prefix) => HttpHeadInspectOutcome::Allowed(raw_prefix),
        Http1PrevalidateOutcome::EmptyEof | Http1PrevalidateOutcome::Cancelled => {
            HttpHeadInspectOutcome::EmptyEof
        }
        Http1PrevalidateOutcome::Rejected(err) => match err {
            Http1HeadError::BadFraming(reason) => HttpHeadInspectOutcome::BadRequest(reason),
            Http1HeadError::TooManyHeaders => HttpHeadInspectOutcome::BadRequest(err.reason()),
            Http1HeadError::HeadTooLarge
            | Http1HeadError::HeadTimeout
            | Http1HeadError::PayloadTooLarge
            | Http1HeadError::PolicyRejected(_) => HttpHeadInspectOutcome::Forbidden(err.reason()),
        },
    }
}

/// Combines a split `(AsyncRead, AsyncWrite)` local socket half into a single `AsyncRead + AsyncWrite`.
struct SplitIo<R, W> {
    read: R,
    write: W,
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for SplitIo<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for SplitIo<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

/// Adapter exposing an `iroh` QUIC `(SendStream, RecvStream)` bi-stream as `AsyncRead + AsyncWrite`
/// for `hyper::client::conn::http1`:
/// - On cancellation, marks `abort_flag` so dropping resets `send` and stops `recv`.
/// - Calls `send.finish()` on flush as soon as the single request body finishes (`#5644`).
/// - Absorbs remote `STOP_SENDING` cleanly on write so early responses (e.g. `413 Payload Too Large`)
///   still drain completely to EOF without truncating the response or hanging.
struct QuicBiStreamIo {
    send_guard: ResetSendOnAbort,
    recv_guard: StopRecvOnAbort,
    abort_flag: Arc<AtomicBool>,
    finish_send_on_flush: Arc<AtomicBool>,
    send_stopped: Arc<AtomicBool>,
    wrote_any: bool,
    send_finished: bool,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl QuicBiStreamIo {
    fn new(
        send: SendStream,
        recv: RecvStream,
        abort_flag: Arc<AtomicBool>,
        finish_send_on_flush: Arc<AtomicBool>,
        send_stopped: Arc<AtomicBool>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            send_guard: ResetSendOnAbort {
                send,
                abort_flag: Arc::clone(&abort_flag),
            },
            recv_guard: StopRecvOnAbort {
                recv,
                abort_flag: Arc::clone(&abort_flag),
            },
            abort_flag,
            finish_send_on_flush,
            send_stopped,
            wrote_any: false,
            send_finished: false,
            cancel_fut: Box::pin(cancel.cancelled_owned()),
        }
    }
}

impl AsyncRead for QuicBiStreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            self.abort_flag.store(true, Ordering::Release);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "QUIC HTTP/1.1 bridge cancelled",
            )));
        }
        Pin::new(&mut self.recv_guard.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            self.abort_flag.store(true, Ordering::Release);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "QUIC HTTP/1.1 bridge cancelled",
            )));
        }
        if self.send_stopped.load(Ordering::Acquire) || self.send_finished {
            return Poll::Ready(Ok(buf.len()));
        }
        match tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.send_guard.send), cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.wrote_any = true;
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) if is_write_stopped_io_err(&err) => {
                // Remote sent STOP_SENDING (e.g. early 413/400/502). Signal the request body
                // wrapper to end cleanly so `hyper::client` can drain the complete response!
                self.send_stopped.store(true, Ordering::Release);
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(err)) => {
                self.abort_flag.store(true, Ordering::Release);
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            self.abort_flag.store(true, Ordering::Release);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "QUIC HTTP/1.1 bridge cancelled",
            )));
        }
        if self.send_stopped.load(Ordering::Acquire) || self.send_finished {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.send_guard.send).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                if self.wrote_any && self.finish_send_on_flush.load(Ordering::Acquire) {
                    let _ = self.send_guard.send.finish();
                    self.send_finished = true;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) if is_write_stopped_io_err(&err) => {
                self.send_stopped.store(true, Ordering::Release);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                self.abort_flag.store(true, Ordering::Release);
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_finished && !self.send_stopped.load(Ordering::Acquire) {
            let _ = self.send_guard.send.finish();
            self.send_finished = true;
        }
        Pin::new(&mut self.send_guard.send).poll_shutdown(cx)
    }
}

fn is_forbidden_chunk_trailer_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("origin")
        || name.eq_ignore_ascii_case("sec-fetch-site")
}

/// Request body adapter enforcing:
/// - Per-read idle timeout (`Sec P1-4` body slowloris defense)
/// - Forbidden trailer rejection (`Host`, `Content-Length`, `Transfer-Encoding`, etc.) + trailer drop
/// - Immediate half-close signaling (`finish_send_on_flush`) once the declared request body ends
/// - Clean early termination when remote sends `STOP_SENDING`.
struct BoundedTimeoutRequestBody {
    inner: Incoming,
    read_timeout: Duration,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    finish_send_on_flush: Arc<AtomicBool>,
    send_stopped: Arc<AtomicBool>,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl Body for BoundedTimeoutRequestBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            if self.cancel_fut.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "HTTP/1.1 request body cancelled",
                ))));
            }
            if self.send_stopped.load(Ordering::Acquire) {
                return Poll::Ready(None);
            }
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Ready(None) => {
                    self.sleep = None;
                    self.finish_send_on_flush.store(true, Ordering::Release);
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Ok(frame))) => {
                    self.sleep = None;
                    if let Some(trailers) = frame.trailers_ref() {
                        for name in trailers.keys() {
                            if is_forbidden_chunk_trailer_name(name.as_str()) {
                                return Poll::Ready(Some(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "forbidden framing/security header in HTTP/1.1 chunk trailer",
                                ))));
                            }
                        }
                        // Drop non-forbidden trailers rather than forwarding them upstream.
                        continue;
                    }
                    if self.inner.is_end_stream() {
                        self.finish_send_on_flush.store(true, Ordering::Release);
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(Some(Err(err))) => {
                    self.sleep = None;
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        err.to_string(),
                    ))));
                }
                Poll::Pending => {
                    let timeout = self.read_timeout;
                    let sleep = self
                        .sleep
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                    if sleep.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP/1.1 request body read timed out",
                        ))));
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        let ended = self.inner.is_end_stream() || self.send_stopped.load(Ordering::Acquire);
        if ended {
            self.finish_send_on_flush.store(true, Ordering::Release);
        }
        ended
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Response body adapter that drops the upstream `hyper::client` connection task on drop
/// and wakes promptly on cancellation.
struct CancellableUpstreamResponseBody {
    inner: Incoming,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
    conn_abort: tokio::task::AbortHandle,
}

impl Drop for CancellableUpstreamResponseBody {
    fn drop(&mut self) {
        self.conn_abort.abort();
    }
}

impl Body for CancellableUpstreamResponseBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.cancel_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "HTTP/1.1 response body cancelled",
            ))));
        }
        Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map_err(|err| io::Error::other(err.to_string()))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn empty_error_response(status: StatusCode) -> Response<ClientBridgeBody> {
    let body: ClientBridgeBody = Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(status)
        .header(header::CONNECTION, "close")
        .header(header::CONTENT_LENGTH, "0")
        .body(body)
        .expect("static error response")
}

/// Drives a single pre-validated HTTP/1.1 request between `local_io` (via
/// `hyper::server::conn::http1` with `.keep_alive(false)`) and `upstream_io` (via
/// `hyper::client::conn::http1`), enforcing `body_read_timeout` per body read and stripping
/// hop-by-hop / keep-alive headers.
async fn bridge_http1_streams_with_timeout<L, U>(
    local_io: L,
    upstream_io: U,
    body_read_timeout: Duration,
    finish_send_on_flush: Arc<AtomicBool>,
    send_stopped: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> Result<(), io::Error>
where
    L: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let upstream_slot = Arc::new(tokio::sync::Mutex::new(Some(upstream_io)));
    let body_err_flag = Arc::new(AtomicBool::new(false));
    let body_err_for_svc = Arc::clone(&body_err_flag);
    let cancel_for_svc = cancel.clone();

    let svc = service_fn(move |client_req: Request<Incoming>| {
        let upstream_slot = Arc::clone(&upstream_slot);
        let finish_send_on_flush = Arc::clone(&finish_send_on_flush);
        let send_stopped = Arc::clone(&send_stopped);
        let body_err_flag = Arc::clone(&body_err_for_svc);
        let cancel = cancel_for_svc.clone();
        async move {
            let Some(upstream_io) = upstream_slot.lock().await.take() else {
                return Ok::<Response<ClientBridgeBody>, io::Error>(empty_error_response(
                    StatusCode::BAD_REQUEST,
                ));
            };

            let (mut sender, conn) =
                match hyper::client::conn::http1::Builder::new()
                    .title_case_headers(true)
                    .handshake(TokioIo::new(upstream_io))
                    .await
                {
                    Ok(pair) => pair,
                    Err(_) => {
                        return Ok(empty_error_response(StatusCode::SERVICE_UNAVAILABLE));
                    }
                };

            let conn_cancel = cancel.clone();
            let conn_task = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = conn_cancel.cancelled() => {}
                    _ = conn => {}
                }
            });
            let conn_abort = conn_task.abort_handle();

            let method = client_req.method().clone();
            let path_and_query = client_req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_owned())
                .unwrap_or_else(|| "/".to_owned());

            let mut up_headers = client_req.headers().clone();
            up_headers.remove(header::CONNECTION);
            up_headers.remove("keep-alive");
            up_headers.remove("proxy-connection");
            up_headers.remove(header::UPGRADE);
            if up_headers.remove(header::TRANSFER_ENCODING).is_some() {
                up_headers.insert(
                    header::TRANSFER_ENCODING,
                    HeaderValue::from_static("chunked"),
                );
            }
            up_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));

            let req_body = BoundedTimeoutRequestBody {
                inner: client_req.into_body(),
                read_timeout: body_read_timeout,
                sleep: None,
                finish_send_on_flush,
                send_stopped,
                cancel_fut: Box::pin(cancel.clone().cancelled_owned()),
            };

            let mut up_req_builder = Request::builder()
                .method(method)
                .uri(&path_and_query)
                .version(Version::HTTP_11);
            if let Some(h) = up_req_builder.headers_mut() {
                *h = up_headers;
            }
            let up_req = match up_req_builder.body(req_body) {
                Ok(r) => r,
                Err(_) => {
                    conn_abort.abort();
                    return Ok(empty_error_response(StatusCode::BAD_REQUEST));
                }
            };

            let up_resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    conn_abort.abort();
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled"));
                }
                res = sender.send_request(up_req) => match res {
                    Ok(r) => r,
                    Err(err) => {
                        conn_abort.abort();
                        body_err_flag.store(true, Ordering::Release);
                        return Err(io::Error::other(err.to_string()));
                    }
                },
            };

            let status = up_resp.status();
            if status == StatusCode::SWITCHING_PROTOCOLS {
                conn_abort.abort();
                return Ok(empty_error_response(StatusCode::BAD_GATEWAY));
            }

            let mut resp_headers = up_resp.headers().clone();
            resp_headers.remove(header::CONNECTION);
            resp_headers.remove("keep-alive");
            resp_headers.remove("proxy-connection");
            resp_headers.remove(header::UPGRADE);
            resp_headers.remove(header::TRANSFER_ENCODING);
            resp_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));

            let resp_body = CancellableUpstreamResponseBody {
                inner: up_resp.into_body(),
                cancel_fut: Box::pin(cancel.clone().cancelled_owned()),
                conn_abort,
            }
            .boxed();

            let mut resp_builder = Response::builder().status(status);
            if let Some(h) = resp_builder.headers_mut() {
                *h = resp_headers;
            }
            let resp = resp_builder
                .body(resp_body)
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(resp)
        }
    });

    // Strict single-request HTTP/1.1 local server: `.keep_alive(false)` guarantees pipelined
    // second requests are never parsed or forwarded, and `.half_close(true)` accepts clients
    // that half-close right after sending their request.
    let server_conn = server_http1::Builder::new()
        .keep_alive(false)
        .half_close(true)
        .auto_date_header(false)
        .title_case_headers(true)
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP_MODE_HEAD_READ_TIMEOUT)
        .max_buf_size(MAX_HTTP_MODE_HEAD_BYTES.max(16 * 1024))
        .max_headers(MAX_HTTP_MODE_HEADERS)
        .serve_connection(TokioIo::new(local_io), svc);

    let res = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled")),
        res = server_conn => res.map_err(|e| io::Error::other(e.to_string())),
    };
    if body_err_flag.load(Ordering::Acquire) && res.is_ok() {
        return Err(io::Error::other("upstream HTTP/1.1 request failed"));
    }
    res
}

/// Bridges a single pre-validated `--http` HTTP/1.1 request over a bound `ALPN_STREAM` QUIC
/// bi-stream using `hyper::server::conn::http1` (`.keep_alive(false)`) and
/// `hyper::client::conn::http1` (`#5644`, `Sec P1-4`).
pub async fn splice_quic_and_http1_stream<R, W>(
    send: SendStream,
    recv: RecvStream,
    local_read: R,
    local_write: W,
    prevalidated_prefix: Vec<u8>,
    cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let abort_flag = Arc::new(AtomicBool::new(false));
    let finish_send_on_flush = Arc::new(AtomicBool::new(false));
    let send_stopped = Arc::new(AtomicBool::new(false));

    let local_io = PrefixedIo::new(
        prevalidated_prefix,
        SplitIo {
            read: local_read,
            write: local_write,
        },
    );
    let quic_io = QuicBiStreamIo::new(
        send,
        recv,
        Arc::clone(&abort_flag),
        Arc::clone(&finish_send_on_flush),
        Arc::clone(&send_stopped),
        cancel.clone(),
    );

    if bridge_http1_streams_with_timeout(
        local_io,
        quic_io,
        HTTP_MODE_BODY_READ_TIMEOUT,
        finish_send_on_flush,
        send_stopped,
        cancel,
    )
    .await
    .is_err()
    {
        abort_flag.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Helper that runs a full single-request local->upstream `hyper` HTTP/1.1 bridge over
    /// `tokio::io::duplex`, returning the exact bytes seen by upstream (until upstream EOF or
    /// response completion).
    async fn run_hyper_bridge_capture(
        raw_client_wire: &[u8],
        host_policy: HttpHostPolicy,
        body_timeout: Duration,
    ) -> Result<(String, String), io::Error> {
        let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
        let (mut server_read, server_write) = tokio::io::split(server_side);
        client_side.write_all(raw_client_wire).await.unwrap();
        // Intentionally hold `client_side` open (do NOT close write half) to prove single-request
        // half-close & zero pipelined 2nd-request leakage!

        let prefix = match read_and_validate_http1_head(
            &mut server_read,
            host_policy,
            Duration::from_secs(1),
        )
        .await
        {
            HttpHeadInspectOutcome::Allowed(p) => p,
            other => panic!("expected Allowed, got {other:?}"),
        };

        let (upstream_bridge_end, mut upstream_peer_end) = tokio::io::duplex(64 * 1024);
        let upstream_task = tokio::spawn(async move {
            let mut req_bytes = Vec::new();
            let mut tmp = [0u8; 4096];
            // Read until request is complete (headers + body), then respond 200 OK and close.
            loop {
                let n = tokio::time::timeout(Duration::from_millis(200), upstream_peer_end.read(&mut tmp))
                    .await;
                match n {
                    Ok(Ok(0)) => break,
                    Ok(Ok(k)) => {
                        req_bytes.extend_from_slice(&tmp[..k]);
                        // Detect complete single request in our synthetic upstream responder.
                        if let Some(pos) = hogman_net::stream_http::find_crlf_crlf(&req_bytes) {
                            let head_str = String::from_utf8_lossy(&req_bytes[..pos]).to_ascii_lowercase();
                            let body = &req_bytes[pos + 4..];
                            let complete = if head_str.contains("transfer-encoding: chunked") {
                                body.windows(5).any(|w| w == b"0\r\n\r\n")
                            } else if let Some(cl_line) = head_str
                                .lines()
                                .find(|l| l.starts_with("content-length:"))
                            {
                                let cl: usize = cl_line
                                    .split_once(':')
                                    .unwrap()
                                    .1
                                    .trim()
                                    .parse()
                                    .unwrap();
                                body.len() >= cl
                            } else {
                                true
                            };
                            if complete {
                                break;
                            }
                        }
                    }
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            let _ = upstream_peer_end
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = upstream_peer_end.shutdown().await;
            String::from_utf8_lossy(&req_bytes).into_owned()
        });

        let local_io = PrefixedIo::new(
            prefix,
            SplitIo {
                read: server_read,
                write: server_write,
            },
        );
        let bridge_res = bridge_http1_streams_with_timeout(
            local_io,
            upstream_bridge_end,
            body_timeout,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            CancellationToken::new(),
        )
        .await;

        let mut resp_bytes = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), client_side.read_to_end(&mut resp_bytes)).await;
        let captured_req = upstream_task.await.unwrap();
        bridge_res?;
        Ok((captured_req, String::from_utf8_lossy(&resp_bytes).into_owned()))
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
            let (forwarded_req, resp) = run_hyper_bridge_capture(
                valid.as_bytes(),
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            .unwrap_or_else(|e| panic!("expected bridge success for {valid:?}, got {e}"));
            let lower = forwarded_req.to_ascii_lowercase();
            assert!(
                lower.contains("connection: close\r\n"),
                "hardened hyper request must enforce Connection: close: {forwarded_req:?}"
            );
            assert!(
                !lower.contains("keep-alive"),
                "keep-alive must be stripped: {forwarded_req:?}"
            );
            if valid.ends_with("BODY") {
                assert!(forwarded_req.ends_with("BODY"), "req={forwarded_req:?}");
            }
            assert!(resp.contains("200 OK") && resp.ends_with("ok"), "resp={resp:?}");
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
            // Duplicate identical or conflicting Content-Length headers
            format!(
                "POST /dup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
            ),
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
            let wire = format!(
                "GET /first HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n\
                 GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            );
            let (got, resp) = run_hyper_bridge_capture(
                wire.as_bytes(),
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            assert!(got.starts_with("GET /first HTTP/1.1\r\n"), "got={got:?}");
            assert!(got.to_ascii_lowercase().contains("connection: close\r\n"));
            assert!(!got.contains("/evil"), "pipelined 2nd request leaked: {got:?}");
            assert!(resp.contains("200 OK"));
        }

        // 2. POST with Content-Length + pipelined 2nd request.
        {
            let wire = format!(
                "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 10\r\n\r\n\
                 1234567890GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            );
            let (got, resp) = run_hyper_bridge_capture(
                wire.as_bytes(),
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            assert!(got.starts_with("POST /submit HTTP/1.1\r\n"), "got={got:?}");
            assert!(got.ends_with("\r\n\r\n1234567890"), "got={got:?}");
            assert!(!got.contains("/evil"), "pipelined 2nd request leaked: {got:?}");
            assert!(resp.contains("200 OK"));
        }

        // 3. POST with Transfer-Encoding: chunked (multi-chunk + extension + pipelined 2nd request).
        {
            let wire = format!(
                "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: CHUNKED\r\n\r\n\
                 5;ext=1\r\nhello\r\n6\r\n world\r\n0;done=1\r\n\r\n\
                 GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            );
            let (got, resp) = run_hyper_bridge_capture(
                wire.as_bytes(),
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            assert!(got.starts_with("POST /chunked HTTP/1.1\r\n"), "got={got:?}");
            assert!(got.contains("hello") && got.contains(" world"), "got={got:?}");
            assert!(!got.contains("/evil"), "pipelined 2nd request leaked: {got:?}");
            assert!(resp.contains("200 OK"));
        }

        // 4. Malformed chunked framing (bare LF, missing CRLF, forbidden Host trailer) fails closed.
        for bad_chunked in [
            b"5\nhello\r\n0\r\n\r\n".to_vec(),
            b"5\r\nhelloXX0\r\n\r\n".to_vec(),
            b"0\r\nHost: evil.example\r\n\r\n".to_vec(),
        ] {
            let mut wire = format!(
                "POST /bad HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
            )
            .into_bytes();
            wire.extend_from_slice(&bad_chunked);
            assert!(
                run_hyper_bridge_capture(
                    &wire,
                    HttpHostPolicy::LoopbackPort(port),
                    Duration::from_millis(200),
                )
                .await
                .is_err(),
                "malformed chunked stream must fail closed"
            );
        }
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

        // 3. Body slowloris timeout in `bridge_http1_streams_with_timeout`.
        let (_client_tx_stalled, server_side) = tokio::io::duplex(4096);
        let (server_read, server_write) = tokio::io::split(server_side);
        let prefix =
            b"POST /slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n".to_vec();
        let (upstream_bridge, mut upstream_peer) = tokio::io::duplex(4096);
        let drain_up = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = upstream_peer.read_to_end(&mut buf).await;
        });
        let local_io = PrefixedIo::new(
            prefix,
            SplitIo {
                read: server_read,
                write: server_write,
            },
        );
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            bridge_http1_streams_with_timeout(
                local_io,
                upstream_bridge,
                Duration::from_millis(80),
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("body slowloris timeout must fire promptly");
        assert!(res.is_err(), "stalled body read must fail closed");
        drain_up.abort();
    }
}
