//! Transport stream (`RelayIo`), RFC 6455 WebSocket framing (`HogmanWsStream`),
//! pong-flood mitigation, control-frame byte/rate accounting, and `Sec-WebSocket-Accept`.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream};
use iroh_relay::ExportKeyingMaterial;
use iroh_relay::protos::streams::StreamError;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::quota::{RollingByteWindow, TokenBucket};
use crate::metrics::RelayMetrics;

/// Maximum WebSocket frame payload length accepted (matches `iroh-relay` `MAX_FRAME_SIZE`).
pub(super) const MAX_WS_FRAME_SIZE: usize = 1024 * 1024;

/// RFC 6455 §5.5 maximum payload size for WebSocket control frames (Ping/Pong/Close).
const MAX_WS_CONTROL_PAYLOAD_BYTES: usize = 125;

/// RFC 6455 §1.3 WebSocket GUID.
const WS_ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Underlying TCP or TLS stream passed into `hyper` and recovered on WebSocket upgrade.
pub enum RelayIo {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl fmt::Debug for RelayIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("RelayIo::Plain(..)"),
            Self::Tls(_) => f.write_str("RelayIo::Tls(..)"),
        }
    }
}

impl RelayIo {
    pub(super) fn disable_nagle(&self) {
        let tcp = match self {
            Self::Plain(s) => s,
            Self::Tls(tls) => tls.get_ref().0,
        };
        let _ = tcp.set_nodelay(true);
    }
}

impl ExportKeyingMaterial for RelayIo {
    fn export_keying_material<T: AsMut<[u8]>>(
        &self,
        output: T,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Option<T> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(tls) => tls
                .get_ref()
                .1
                .export_keying_material(output, label, context)
                .ok(),
        }
    }
}

impl AsyncRead for RelayIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// WebSocket byte-frame adapter over `tokio_websockets::WebSocketStream<T>` replicating
/// `iroh-relay`'s `WsBytesFramed` pong-flood workaround (`has_queued_pong` + dual waker),
/// enforcing RFC 6455 control frame size/rate caps, and tracking exact received WebSocket
/// payload bytes (including Ping/Pong control frames).
pub struct HogmanWsStream<T> {
    io: tokio_websockets::WebSocketStream<T>,
    has_queued_pong: bool,
    stream_waker: Option<Waker>,
    sink_waker: Option<Waker>,
    last_rx_frame_bytes: Arc<AtomicU64>,
    control_rx_bytes: Arc<AtomicU64>,
    ws_control_ping_bucket: TokenBucket,
    pen_window: Option<Arc<RollingByteWindow>>,
    metrics: Option<Arc<RelayMetrics>>,
}

impl<T> fmt::Debug for HogmanWsStream<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HogmanWsStream")
            .field("has_queued_pong", &self.has_queued_pong)
            .finish_non_exhaustive()
    }
}

impl<T> HogmanWsStream<T> {
    /// Wraps a server-side `tokio_websockets::WebSocketStream<T>`.
    pub fn new(io: tokio_websockets::WebSocketStream<T>) -> (Self, Arc<AtomicU64>) {
        let last_rx_frame_bytes = Arc::new(AtomicU64::new(0));
        let control_rx_bytes = Arc::new(AtomicU64::new(0));
        (
            Self {
                io,
                has_queued_pong: false,
                stream_waker: None,
                sink_waker: None,
                last_rx_frame_bytes: last_rx_frame_bytes.clone(),
                control_rx_bytes,
                ws_control_ping_bucket: TokenBucket::new(10, 2.0),
                pen_window: None,
                metrics: None,
            },
            last_rx_frame_bytes,
        )
    }

    /// Returns the shared counter of WebSocket control frame bytes received since last drain.
    pub(crate) fn control_rx_bytes(&self) -> Arc<AtomicU64> {
        self.control_rx_bytes.clone()
    }

    /// Attaches per-pen byte accounting, metrics, and configured WS Ping/Pong rate limits.
    pub(super) fn configure_control_accounting(
        &mut self,
        pen_window: Arc<RollingByteWindow>,
        metrics: Arc<RelayMetrics>,
        ping_burst: u32,
        ping_per_sec: f64,
    ) {
        self.pen_window = Some(pen_window);
        self.metrics = Some(metrics);
        self.ws_control_ping_bucket = TokenBucket::new(u64::from(ping_burst.max(1)), ping_per_sec);
    }

    /// Sends an RFC 6455 WebSocket Close frame (e.g. `1013` Try Again Later) and shuts
    /// down the WebSocket cleanly without emitting an `Access::Deny` auth rejection.
    pub(super) async fn close_with_status(&mut self, code: tokio_websockets::CloseCode, reason: &str)
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let _ = self
            .io
            .send(tokio_websockets::Message::close(Some(code), reason))
            .await;
        let _ = self.io.close().await;
    }
}

fn register_write(own: &mut Option<Waker>, other: Option<&Waker>, cx: &Context<'_>) -> Waker {
    *own = Some(cx.waker().clone());
    match other {
        Some(other) if !other.will_wake(cx.waker()) => {
            Waker::from(Arc::new(TwoWakers(cx.waker().clone(), other.clone())))
        }
        _ => cx.waker().clone(),
    }
}

struct TwoWakers(Waker, Waker);

impl Wake for TwoWakers {
    fn wake(self: Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

impl<T: ExportKeyingMaterial + AsyncRead + AsyncWrite + Unpin> ExportKeyingMaterial
    for HogmanWsStream<T>
{
    fn export_keying_material<O: AsMut<[u8]>>(
        &self,
        output: O,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Option<O> {
        self.io
            .get_ref()
            .export_keying_material(output, label, context)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Stream for HogmanWsStream<T> {
    type Item = std::result::Result<Bytes, StreamError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            // Replicate iroh-relay's pong-flood mitigation: flush any queued WebSocket pong
            // before polling for another incoming frame so a ping flood cannot grow memory.
            if self.has_queued_pong {
                let this = &mut *self;
                let waker = register_write(&mut this.stream_waker, this.sink_waker.as_ref(), cx);
                let res = std::task::ready!(
                    Pin::new(&mut this.io).poll_flush(&mut Context::from_waker(&waker))
                );
                self.has_queued_pong = false;
                if let Err(err) = res {
                    return Poll::Ready(Some(Err(StreamError::from_std(err))));
                }
            }

            match std::task::ready!(Pin::new(&mut self.io).poll_next(cx)) {
                None => return Poll::Ready(None),
                Some(Err(err)) => return Poll::Ready(Some(Err(StreamError::from_std(err)))),
                Some(Ok(msg)) => {
                    if msg.is_close() {
                        return Poll::Ready(None);
                    }
                    if msg.is_ping() || msg.is_pong() {
                        let payload_len = msg.as_payload().len();
                        if payload_len > MAX_WS_CONTROL_PAYLOAD_BYTES {
                            return Poll::Ready(Some(Err(StreamError::from_std(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "websocket control frame payload exceeds RFC 6455 125-byte cap",
                            )))));
                        }
                        let now = Instant::now();
                        let frame_bytes = (payload_len + 2) as u64;
                        self.control_rx_bytes
                            .fetch_add(frame_bytes, Ordering::Relaxed);
                        if let Some(ref pen_window) = self.pen_window {
                            pen_window.record_unconditional(frame_bytes, now);
                        }
                        if !self.ws_control_ping_bucket.try_consume(1, now) {
                            if let Some(ref metrics) = self.metrics {
                                metrics.pings_dropped_total.fetch_add(1, Ordering::Relaxed);
                            }
                            return Poll::Ready(Some(Err(StreamError::from_std(io::Error::other(
                                "websocket ping/pong control frame rate limit exceeded",
                            )))));
                        }
                        self.has_queued_pong |= msg.is_ping();
                        continue;
                    }
                    if !msg.is_binary() {
                        return Poll::Ready(Some(Err(StreamError::from_std(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "websocket message of unsupported type",
                        )))));
                    }
                    let payload: Bytes = msg.into_payload().into();
                    self.last_rx_frame_bytes
                        .store(payload.len() as u64, Ordering::Relaxed);
                    return Poll::Ready(Some(Ok(payload)));
                }
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Sink<Bytes> for HogmanWsStream<T> {
    type Error = StreamError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        let this = &mut *self;
        let waker = register_write(&mut this.sink_waker, this.stream_waker.as_ref(), cx);
        Pin::new(&mut this.io)
            .poll_ready(&mut Context::from_waker(&waker))
            .map_err(StreamError::from_std)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> std::result::Result<(), Self::Error> {
        let msg = tokio_websockets::Message::binary(tokio_websockets::Payload::from(item));
        Pin::new(&mut self.io)
            .start_send(msg)
            .map_err(StreamError::from_std)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        let this = &mut *self;
        let waker = register_write(&mut this.sink_waker, this.stream_waker.as_ref(), cx);
        Pin::new(&mut this.io)
            .poll_flush(&mut Context::from_waker(&waker))
            .map_err(StreamError::from_std)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        let this = &mut *self;
        let waker = register_write(&mut this.sink_waker, this.stream_waker.as_ref(), cx);
        Pin::new(&mut this.io)
            .poll_close(&mut Context::from_waker(&waker))
            .map_err(StreamError::from_std)
    }
}

/// Computes RFC 6455 §1.3 `Sec-WebSocket-Accept = Base64(SHA-1(key || GUID))`.
pub(crate) fn derive_ws_accept_key(client_key: &[u8]) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_ACCEPT_GUID.len());
    input.extend_from_slice(client_key);
    input.extend_from_slice(WS_ACCEPT_GUID);
    let digest = sha1_digest(&input);
    base64_encode(&digest)
}

/// Pure-Rust FIPS 180-4 SHA-1 used exclusively for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
