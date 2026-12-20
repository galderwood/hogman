use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use hogman_net::transport::{NetRecvStream, NetSendStream};
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;

use crate::HostdError;

/// Trait allowing [`CancellableStream`] to signal transport-level stream reset/stop
/// immediately upon revocation.
pub trait StreamResetHook: Send + Sync + 'static {
    fn on_reset(&self, error_code: u32);
}

/// Combined bidirectional `iroh` stream (`NetSendStream` + `NetRecvStream`) wired
/// directly to a [`CancellationToken`] so revocation immediately calls
/// `send.reset(code)` and `recv.stop(code)`.
pub struct CancellableIrohBiStream {
    send: NetSendStream,
    recv: NetRecvStream,
    cancel: CancellationToken,
    reset_code: u32,
    reset_fired: Arc<AtomicBool>,
    hook: Option<Arc<dyn StreamResetHook>>,
}

impl fmt::Debug for CancellableIrohBiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellableIrohBiStream")
            .field("reset_code", &self.reset_code)
            .field("reset_fired", &self.reset_fired.load(Ordering::Acquire))
            .finish()
    }
}

impl CancellableIrohBiStream {
    /// Wraps an accepted `iroh` bidirectional stream pair with instant reset-on-cancel.
    pub fn new(
        send: NetSendStream,
        recv: NetRecvStream,
        cancel: CancellationToken,
        reset_code: u32,
    ) -> Self {
        Self {
            send,
            recv,
            cancel,
            reset_code,
            reset_fired: Arc::new(AtomicBool::new(false)),
            hook: None,
        }
    }

    /// Attaches an optional observer hook notified when `reset()` / `stop()` fires.
    pub fn with_reset_hook(mut self, hook: Arc<dyn StreamResetHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Returns a shared flag set to `true` once `send.reset()` / `recv.stop()` has fired.
    pub fn reset_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.reset_fired)
    }

    fn trigger_reset(&mut self) {
        if !self.reset_fired.swap(true, Ordering::AcqRel) {
            let _ = self.send.reset(self.reset_code);
            let _ = self.recv.stop(self.reset_code);
            if let Some(ref h) = self.hook {
                h.on_reset(self.reset_code);
            }
        }
    }
}

impl Drop for CancellableIrohBiStream {
    fn drop(&mut self) {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
        }
    }
}

impl AsyncRead for CancellableIrohBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for CancellableIrohBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Generic cancellable stream wrapper for loopback / `TcpStream` / `DuplexStream` tests.
pub struct CancellableStream<S> {
    inner: S,
    cancel: CancellationToken,
    reset_code: u32,
    reset_fired: Arc<AtomicBool>,
    hook: Option<Arc<dyn StreamResetHook>>,
}

impl<S: fmt::Debug> fmt::Debug for CancellableStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellableStream")
            .field("reset_fired", &self.reset_fired.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl<S> CancellableStream<S> {
    /// Wraps any async stream with cancellation enforcement and an optional reset hook.
    pub fn new(inner: S, cancel: CancellationToken, reset_code: u32) -> Self {
        Self {
            inner,
            cancel,
            reset_code,
            reset_fired: Arc::new(AtomicBool::new(false)),
            hook: None,
        }
    }

    /// Attaches a hook invoked immediately when cancelled.
    pub fn with_reset_hook(mut self, hook: Arc<dyn StreamResetHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    fn fire_hook(&self) {
        if !self.reset_fired.swap(true, Ordering::AcqRel)
            && let Some(ref h) = self.hook
        {
            h.on_reset(self.reset_code);
        }
    }
}

impl<S> Drop for CancellableStream<S> {
    fn drop(&mut self) {
        if self.cancel.is_cancelled() {
            self.fire_hook();
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CancellableStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.fire_hook();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CancellableStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cancel.is_cancelled() {
            self.fire_hook();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.fire_hook();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.fire_hook();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// RAII drop guard cancelling a [`CancellationToken`] when dropped.
pub(super) struct CancelOnDrop(pub(super) CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// RAII counter tracking live revocation-bridge tasks.
pub(super) struct BridgeTaskCounterGuard(Arc<AtomicUsize>);

impl BridgeTaskCounterGuard {
    pub(super) fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for BridgeTaskCounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) trait UpstreamIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> UpstreamIo for T {}
pub(super) type BoxedUpstreamIo = Box<dyn UpstreamIo>;

pub(super) struct CancellableIncomingBody {
    pub(super) inner: Incoming,
    pub(super) cancel: CancellationToken,
    pub(super) conn_abort: tokio::task::AbortHandle,
    pub(super) _share_permit: OwnedSemaphorePermit,
}

impl hyper::body::Body for CancellableIncomingBody {
    type Data = Bytes;
    type Error = HostdError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if self.cancel.is_cancelled() {
            self.conn_abort.abort();
            return Poll::Ready(Some(Err(HostdError::Forbidden(
                "stream revoked mid-response".to_owned(),
            ))));
        }
        Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map_err(|err| HostdError::Upstream(format!("upstream response body error: {err}")))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}
