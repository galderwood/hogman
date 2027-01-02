use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use hogman_net::direct::PathId;
use hogman_net::transport::{NetRecvStream, NetSendStream};
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;

use crate::HostdError;

/// Non-closing handle allowing HTTP/1.1 `direct_only` `503` responses to stop the incoming
/// QUIC receive direction (`STOP_SENDING`) immediately without draining the request body
/// and without interrupting flushing of the outbound `503` response + `FIN`.
#[derive(Clone)]
pub(crate) struct RecvStopHandle {
    stop_fn: Arc<dyn Fn(u32) + Send + Sync>,
}

impl fmt::Debug for RecvStopHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvStopHandle").finish_non_exhaustive()
    }
}

impl RecvStopHandle {
    pub(crate) fn new<F>(f: F) -> Self
    where
        F: Fn(u32) + Send + Sync + 'static,
    {
        Self {
            stop_fn: Arc::new(f),
        }
    }

    pub(crate) fn stop_recv(&self, error_code: u32) {
        (self.stop_fn)(error_code);
    }
}

/// Side-handle for mutating the QUIC send stream affinity (`Sticky(path_id)` / `Block`)
/// of a [`CancellableIrohBiStream`] without ever cloning `noq::SendStream` (whose `Drop`
/// calls `finish()`). Holds only a `Weak` reference so `CancellableIrohBiStream` remains
/// the sole strong owner of `NetSendStream`.
#[derive(Clone)]
pub(crate) struct SendAffinityHandle {
    pin_fn: Arc<dyn Fn(PathId) -> hogman_net::Result<()> + Send + Sync>,
    block_fn: Arc<dyn Fn() + Send + Sync>,
}

impl fmt::Debug for SendAffinityHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendAffinityHandle").finish_non_exhaustive()
    }
}

impl SendAffinityHandle {
    #[cfg(test)]
    pub(crate) fn new<P, B>(pin_fn: P, block_fn: B) -> Self
    where
        P: Fn(PathId) -> hogman_net::Result<()> + Send + Sync + 'static,
        B: Fn() + Send + Sync + 'static,
    {
        Self {
            pin_fn: Arc::new(pin_fn),
            block_fn: Arc::new(block_fn),
        }
    }

    pub(crate) fn pin_to_path(&self, path_id: PathId) -> hogman_net::Result<()> {
        (self.pin_fn)(path_id)
    }

    pub(crate) fn block(&self) {
        (self.block_fn)();
    }
}

/// Trait allowing [`CancellableStream`] to signal transport-level stream reset/stop
/// immediately upon revocation.
pub trait StreamResetHook: Send + Sync + 'static {
    fn on_reset(&self, error_code: u32);
}

/// Combined bidirectional `iroh` stream (`NetSendStream` + `NetRecvStream`) wired
/// directly to a [`CancellationToken`] so revocation immediately calls
/// `send.reset(code)` and `recv.stop(code)`.
pub struct CancellableIrohBiStream {
    send: Arc<Mutex<NetSendStream>>,
    recv: Arc<Mutex<NetRecvStream>>,
    cancel: CancellationToken,
    reset_code: Arc<AtomicU32>,
    reset_fired: Arc<AtomicBool>,
    recv_stopped: Arc<AtomicBool>,
    hook: Option<Arc<dyn StreamResetHook>>,
}

impl fmt::Debug for CancellableIrohBiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellableIrohBiStream")
            .field("reset_code", &self.reset_code.load(Ordering::Acquire))
            .field("reset_fired", &self.reset_fired.load(Ordering::Acquire))
            .field("recv_stopped", &self.recv_stopped.load(Ordering::Acquire))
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
            send: Arc::new(Mutex::new(send)),
            recv: Arc::new(Mutex::new(recv)),
            cancel,
            reset_code: Arc::new(AtomicU32::new(reset_code)),
            reset_fired: Arc::new(AtomicBool::new(false)),
            recv_stopped: Arc::new(AtomicBool::new(false)),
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

    /// Returns the shared atomic reset/stop error code slot used when `trigger_reset` fires.
    pub(crate) fn reset_code_slot(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.reset_code)
    }

    /// Returns a non-closing handle that sends `STOP_SENDING(code)` on the incoming QUIC
    /// receive stream immediately while keeping `send` open to flush an HTTP/1.1 `503` + `FIN`.
    pub(crate) fn recv_stop_handle(&self) -> RecvStopHandle {
        let recv = Arc::clone(&self.recv);
        let recv_stopped = Arc::clone(&self.recv_stopped);
        RecvStopHandle::new(move |code| {
            if !recv_stopped.swap(true, Ordering::AcqRel) {
                let mut guard = recv.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.stop(code);
            }
        })
    }

    /// Returns a weak side-handle for pinning (`Sticky(path_id)`) or blocking (`Block`) the
    /// underlying QUIC send stream without cloning `noq::SendStream` or extending its lifetime.
    pub(crate) fn send_affinity_handle(&self) -> SendAffinityHandle {
        let send_for_pin = Arc::downgrade(&self.send);
        let send_for_block = Arc::downgrade(&self.send);
        SendAffinityHandle {
            pin_fn: Arc::new(move |path_id| {
                let Some(send) = send_for_pin.upgrade() else {
                    return Err(hogman_net::NetError::Closed);
                };
                let guard = send.lock().unwrap_or_else(|e| e.into_inner());
                guard.pin_to_path(path_id)
            }),
            block_fn: Arc::new(move || {
                if let Some(send) = send_for_block.upgrade() {
                    let guard = send.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = guard.block_sending();
                }
            }),
        }
    }

    fn trigger_reset(&mut self) {
        if !self.reset_fired.swap(true, Ordering::AcqRel) {
            let code = self.reset_code.load(Ordering::Acquire);
            {
                let mut guard = self.send.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.reset(code);
            }
            if !self.recv_stopped.swap(true, Ordering::AcqRel) {
                let mut guard = self.recv.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.stop(code);
            }
            if let Some(ref h) = self.hook {
                h.on_reset(code);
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
        if self.recv_stopped.load(Ordering::Acquire) {
            // Incoming QUIC recv was explicitly stopped with STOP_SENDING while flushing
            // an HTTP/1.1 `503` response + `Connection: close`; surface clean read EOF so
            // TLS/hyper finishes writing the 503 response cleanly (request body is never
            // read; bounded by QUIC/HTTP2 flow control).
            return Poll::Ready(Ok(()));
        }
        let mut guard = self.recv.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *guard).poll_read(cx, buf)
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
        let mut guard = self.send.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        let mut guard = self.send.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        let mut guard = self.send.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

/// Generic cancellable stream wrapper for loopback / `TcpStream` / `DuplexStream` tests.
pub struct CancellableStream<S> {
    inner: S,
    cancel: CancellationToken,
    reset_code: Arc<AtomicU32>,
    reset_fired: Arc<AtomicBool>,
    recv_stopped: Arc<AtomicBool>,
    #[cfg(test)]
    recv_stop_code: Arc<AtomicU32>,
    hook: Option<Arc<dyn StreamResetHook>>,
}

impl<S: fmt::Debug> fmt::Debug for CancellableStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellableStream")
            .field("reset_code", &self.reset_code.load(Ordering::Acquire))
            .field("reset_fired", &self.reset_fired.load(Ordering::Acquire))
            .field("recv_stopped", &self.recv_stopped.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl<S> CancellableStream<S> {
    /// Wraps any async stream with cancellation enforcement and an optional reset hook.
    pub fn new(inner: S, cancel: CancellationToken, reset_code: u32) -> Self {
        Self {
            inner,
            cancel,
            reset_code: Arc::new(AtomicU32::new(reset_code)),
            reset_fired: Arc::new(AtomicBool::new(false)),
            recv_stopped: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            recv_stop_code: Arc::new(AtomicU32::new(0)),
            hook: None,
        }
    }

    /// Attaches a hook invoked immediately when cancelled.
    pub fn with_reset_hook(mut self, hook: Arc<dyn StreamResetHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    pub(crate) fn reset_code_slot(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.reset_code)
    }

    #[cfg(test)]
    pub(crate) fn recv_stop_handle(&self) -> RecvStopHandle {
        let stopped = Arc::clone(&self.recv_stopped);
        let code_slot = Arc::clone(&self.recv_stop_code);
        RecvStopHandle::new(move |code| {
            code_slot.store(code, Ordering::Release);
            stopped.store(true, Ordering::Release);
        })
    }

    #[cfg(test)]
    pub(crate) fn recv_stop_code_slot(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.recv_stop_code)
    }

    fn fire_hook(&self) {
        if !self.reset_fired.swap(true, Ordering::AcqRel)
            && let Some(ref h) = self.hook
        {
            h.on_reset(self.reset_code.load(Ordering::Acquire));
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
        if self.recv_stopped.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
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
