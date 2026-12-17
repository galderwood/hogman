//! Hardened public HTTP/1.1 listener, connection bounding, and idle timeout stream (`#4324`).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::{Service as HyperService, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{
    DEFAULT_MAX_PUBLIC_CONNECTIONS, DEFAULT_PUBLIC_HEADER_READ_TIMEOUT, DEFAULT_PUBLIC_IDLE_TIMEOUT,
};

/// TCP stream holding a bounded connection semaphore permit released immediately on drop.
pub struct PermittedTcpStream {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
}

impl fmt::Debug for PermittedTcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermittedTcpStream")
            .field("peer_addr", &self.inner.peer_addr().ok())
            .finish_non_exhaustive()
    }
}

impl AsyncRead for PermittedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PermittedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Connection info extractor for [`BoundedTcpListener`] with `axum::serve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicConnectInfo(pub SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, BoundedTcpListener>>
    for PublicConnectInfo
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, BoundedTcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

/// Bounded concurrent-connection TCP listener implementing [`axum::serve::Listener`] (`#4322 #10`).
pub struct BoundedTcpListener {
    listener: TcpListener,
    conn_sem: Arc<Semaphore>,
}

impl fmt::Debug for BoundedTcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedTcpListener")
            .field("local_addr", &self.listener.local_addr().ok())
            .field("available_permits", &self.conn_sem.available_permits())
            .finish()
    }
}

impl BoundedTcpListener {
    /// Wraps `listener` with a hard concurrency cap of `max_connections` (at least `1`).
    pub fn new(listener: TcpListener, max_connections: usize) -> Self {
        Self {
            listener,
            conn_sem: Arc::new(Semaphore::new(max_connections.max(1))),
        }
    }

    /// Returns the currently available connection permits (useful in tests/metrics).
    pub fn available_permits(&self) -> usize {
        self.conn_sem.available_permits()
    }
}

impl axum::serve::Listener for BoundedTcpListener {
    type Io = PermittedTcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let permit = self
                .conn_sem
                .clone()
                .acquire_owned()
                .await
                .expect("public connection semaphore is never closed");
            match self.listener.accept().await {
                Ok((tcp, addr)) => {
                    let _ = tcp.set_nodelay(true);
                    return (
                        PermittedTcpStream {
                            inner: tcp,
                            _permit: permit,
                        },
                        addr,
                    );
                }
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// Transport-level hardening configuration for [`PublicHttpServer`] (`#4324`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicServerConfig {
    /// Maximum concurrent public TCP connections accepted (semaphore-bounded).
    pub max_connections: usize,
    /// HTTP/1.1 header-read timeout (bounds slowloris initial headers AND idle keep-alive sockets).
    pub header_read_timeout: Duration,
    /// Socket I/O idle timeout (reset on every non-empty read or write; must exceed SSE keep-alive).
    pub idle_timeout: Duration,
}

impl Default for PublicServerConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_PUBLIC_CONNECTIONS,
            header_read_timeout: DEFAULT_PUBLIC_HEADER_READ_TIMEOUT,
            idle_timeout: DEFAULT_PUBLIC_IDLE_TIMEOUT,
        }
    }
}

/// `AsyncRead` / `AsyncWrite` wrapper enforcing a shared per-connection I/O idle timeout.
///
/// Every non-empty read OR write resets the shared deadline and immediately re-arms the
/// timer with the active task waker, so healthy SSE streams emitting keep-alive comments
/// every `15 s` remain open indefinitely while completely stalled/half-open sockets fail
/// with `io::ErrorKind::TimedOut` and release their permits.
pub(super) struct IdleTimeoutStream<T> {
    inner: T,
    idle_timeout: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<T> IdleTimeoutStream<T> {
    pub(super) fn new(inner: T, idle_timeout: Duration) -> Self {
        let dur = if idle_timeout.is_zero() {
            DEFAULT_PUBLIC_IDLE_TIMEOUT
        } else {
            idle_timeout
        };
        Self {
            inner,
            idle_timeout: dur,
            sleep: Box::pin(tokio::time::sleep(dur)),
        }
    }

    fn reset_and_arm(&mut self, cx: &mut Context<'_>) {
        self.sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + self.idle_timeout);
        let _ = self.sleep.as_mut().poll(cx);
    }

    fn poll_idle_expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.sleep.as_mut().poll(cx).is_ready()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleTimeoutStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.reset_and_arm(cx);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "public HTTP connection idle timeout exceeded",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.reset_and_arm(cx);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "public HTTP connection write idle timeout exceeded",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "public HTTP connection flush idle timeout exceeded",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Hardened public HTTP/1.1 server with bounded concurrency semaphore, `TokioTimer`-backed
/// `header_read_timeout`, and per-socket idle timeout (`#4324`).
pub struct PublicHttpServer {
    local_addr: SocketAddr,
    conn_sem: Arc<Semaphore>,
    active_conns: Arc<AtomicUsize>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for PublicHttpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicHttpServer")
            .field("local_addr", &self.local_addr)
            .field("active_connections", &self.active_connections())
            .field("available_permits", &self.conn_sem.available_permits())
            .finish()
    }
}

impl Drop for PublicHttpServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl PublicHttpServer {
    /// Spawns the hardened public HTTP/1.1 server on an already-bound [`TcpListener`].
    pub fn spawn_with_listener(
        listener: TcpListener,
        router: Router,
        config: PublicServerConfig,
    ) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let conn_sem = Arc::new(Semaphore::new(config.max_connections.max(1)));
        let loop_sem = Arc::clone(&conn_sem);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let loop_active = Arc::clone(&active_conns);
        let header_read_timeout = if config.header_read_timeout.is_zero() {
            DEFAULT_PUBLIC_HEADER_READ_TIMEOUT
        } else {
            config.header_read_timeout
        };
        let idle_timeout = if config.idle_timeout.is_zero() {
            DEFAULT_PUBLIC_IDLE_TIMEOUT
        } else {
            config.idle_timeout
        };

        let task = tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    p = loop_sem.clone().acquire_owned() => match p {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };

                let accepted = tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, peer_addr)) = accepted else {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                };
                let _ = tcp.set_nodelay(true);

                loop_active.fetch_add(1, Ordering::AcqRel);
                let active_guard = ActiveConnGuard(Arc::clone(&loop_active));
                let router_clone = router.clone();
                let conn_cancel = loop_cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _active_guard = active_guard;
                    let io = TokioIo::new(IdleTimeoutStream::new(tcp, idle_timeout));
                    let router_svc = TowerToHyperService::new(router_clone);
                    let svc = service_fn(move |mut req: http::Request<Incoming>| {
                        req.extensions_mut()
                            .insert(ConnectInfo(PublicConnectInfo(peer_addr)));
                        HyperService::call(&router_svc, req)
                    });

                    let mut builder = http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_read_timeout);

                    let conn = builder.serve_connection(io, svc);
                    tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => {}
                        _ = conn => {}
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            conn_sem,
            active_conns,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the bound local socket address.
    #[inline]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the exact count of currently active public TCP connections.
    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }

    /// Returns the currently available connection semaphore permits.
    pub fn available_permits(&self) -> usize {
        self.conn_sem.available_permits()
    }

    /// Stops accepting new connections, cancels active connection tasks, and awaits loop exit.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}
