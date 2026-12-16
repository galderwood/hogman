//! Zero-fork per-`GroupID` `RelayedStream<S>` router, strict V3 WebSocket upgrade
//! handler, `WsBytesFramed` pong-flood workaround, rate limiters, and outer `hyper`
//! HTTP(S) server with per-IP connection caps.

use std::collections::HashSet;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use iroh_relay::http::{
    CLIENT_AUTH_HEADER, ProtocolVersion, RELAY_PROBE_RELATIVE_PATH, RELAY_RELATIVE_PATH,
};
use iroh_relay::protos::handshake::{self, RelayUrls};
use iroh_relay::protos::relay::{
    ClientToRelayMsg, Datagrams, PER_CLIENT_SEND_QUEUE_DEPTH, RelayToClientMsg, Status,
};
use iroh_relay::protos::streams::StreamError;
use iroh_relay::server::Access;
use iroh_relay::server::streams::RelayedStream;
use iroh_relay::{ExportKeyingMaterial, KeyCache, MAX_PACKET_SIZE, PingTracker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{AbortHandle, JoinHandle};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

use crate::acl::{AclPushAuth, AclStore, handle_admin_request};
use crate::metrics::RelayMetrics;
use crate::{GroupId, PeerId, PlanTier, RelayError, Result};

/// Maximum WebSocket frame payload length accepted (matches `iroh-relay` `MAX_FRAME_SIZE`).
const MAX_WS_FRAME_SIZE: usize = 1024 * 1024;

/// RFC 6455 §1.3 WebSocket GUID.
const WS_ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Minimum percentage of global connection capacity strictly reserved for Paid pens.
pub const MIN_PAID_RESERVE_PERCENT: u8 = 30;

/// Number of sliding sub-buckets inside each per-pen rolling byte window.
const ROLLING_SUB_BUCKETS: usize = 10;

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
    fn disable_nagle(&self) {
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
/// `iroh-relay`'s `WsBytesFramed` pong-flood workaround (`has_queued_pong` + dual waker)
/// and tracking exact received WebSocket payload bytes.
pub struct HogmanWsStream<T> {
    io: tokio_websockets::WebSocketStream<T>,
    has_queued_pong: bool,
    stream_waker: Option<Waker>,
    sink_waker: Option<Waker>,
    last_rx_frame_bytes: Arc<AtomicU64>,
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
        (
            Self {
                io,
                has_queued_pong: false,
                stream_waker: None,
                sink_waker: None,
                last_rx_frame_bytes: last_rx_frame_bytes.clone(),
            },
            last_rx_frame_bytes,
        )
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
                let res =
                    std::task::ready!(Pin::new(&mut this.io).poll_flush(&mut Context::from_waker(&waker)));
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

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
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

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        let this = &mut *self;
        let waker = register_write(&mut this.sink_waker, this.stream_waker.as_ref(), cx);
        Pin::new(&mut this.io)
            .poll_flush(&mut Context::from_waker(&waker))
            .map_err(StreamError::from_std)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        let this = &mut *self;
        let waker = register_write(&mut this.sink_waker, this.stream_waker.as_ref(), cx);
        Pin::new(&mut this.io)
            .poll_close(&mut Context::from_waker(&waker))
            .map_err(StreamError::from_std)
    }
}

/// Per-tier rate-limiting parameters (per-device token bucket + per-pen rolling byte cap).
#[derive(Debug, Clone, Copy)]
pub struct TierRateLimits {
    /// Sustained per-device bytes/sec allowed across all WS payload bytes.
    pub device_bytes_per_sec: u64,
    /// Burst ceiling for the per-device token bucket.
    pub device_burst_bytes: u64,
    /// Rolling byte budget shared across all devices in one pen (`GroupID`).
    pub pen_rolling_byte_cap: u64,
    /// Duration of the rolling window for `pen_rolling_byte_cap`.
    pub pen_rolling_window: Duration,
}

impl TierRateLimits {
    /// Default conservative Free-tier limits.
    pub fn default_free() -> Self {
        Self {
            device_bytes_per_sec: 2 * 1024 * 1024, // 2 MiB/s
            device_burst_bytes: 512 * 1024,        // 512 KiB burst
            pen_rolling_byte_cap: 100 * 1024 * 1024, // 100 MiB / 60 s
            pen_rolling_window: Duration::from_secs(60),
        }
    }

    /// Default generous Paid-tier limits.
    pub fn default_paid() -> Self {
        Self {
            device_bytes_per_sec: 25 * 1024 * 1024, // 25 MiB/s
            device_burst_bytes: 4 * 1024 * 1024,    // 4 MiB burst
            pen_rolling_byte_cap: 1024 * 1024 * 1024, // 1 GiB / 60 s
            pen_rolling_window: Duration::from_secs(60),
        }
    }
}

/// Configuration for [`RelayRouter`].
#[derive(Debug, Clone)]
pub struct RouterConfig {
    /// Canonical public relay URL(s) verified by `handshake::serverside_url_bound` (V3).
    pub relay_urls: RelayUrls,
    /// Global active WebSocket connection cap.
    pub max_total_connections: usize,
    /// Percentage of `max_total_connections` strictly reserved for `PlanTier::Paid` (`>= 30`).
    pub paid_reserve_percent: u8,
    pub free_limits: TierRateLimits,
    pub paid_limits: TierRateLimits,
    /// Server-to-client keepalive ping interval.
    pub ping_interval: Duration,
    /// Server-to-client pong timeout (fed into `PingTracker`).
    pub ping_timeout: Duration,
    /// Write timeout for outbound WebSocket frames.
    pub write_timeout: Duration,
    /// Handshake/auth completion timeout after WebSocket upgrade.
    pub establish_timeout: Duration,
    /// Per-connection burst limit for `ClientToRelayMsg::Ping`.
    pub client_ping_burst: u32,
    /// Per-connection sustained rate (pings/sec) for `ClientToRelayMsg::Ping`.
    pub client_ping_per_sec: f64,
    /// Public-key decode LRU cache capacity.
    pub key_cache_capacity: usize,
    /// Bounded outbound datagram queue depth per peer.
    pub send_queue_depth: usize,
}

impl RouterConfig {
    /// Builds a hardened V3-only [`RouterConfig`] from one or more canonical relay URL strings.
    pub fn new(relay_url_strs: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut parsed = Vec::new();
        for raw in relay_url_strs {
            let url = raw
                .parse()
                .map_err(|err| RelayError::Config(format!("invalid relay URL '{raw}': {err}")))?;
            parsed.push(url);
        }
        let relay_urls = RelayUrls::new(parsed)
            .map_err(|err| RelayError::Config(format!("invalid relay_urls: {err}")))?;
        Ok(Self {
            relay_urls,
            max_total_connections: 10_000,
            paid_reserve_percent: MIN_PAID_RESERVE_PERCENT,
            free_limits: TierRateLimits::default_free(),
            paid_limits: TierRateLimits::default_paid(),
            ping_interval: Duration::from_secs(15),
            ping_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            establish_timeout: Duration::from_secs(15),
            client_ping_burst: 10,
            client_ping_per_sec: 2.0,
            key_cache_capacity: 4096,
            send_queue_depth: PER_CLIENT_SEND_QUEUE_DEPTH,
        })
    }

    /// Maximum concurrent Free-tier connections allowed while reserving `>= 30%` for Paid.
    pub fn max_free_connections(&self) -> usize {
        let pct = usize::from(self.paid_reserve_percent.clamp(MIN_PAID_RESERVE_PERCENT, 100));
        let reserved_for_paid = (self.max_total_connections.saturating_mul(pct)).div_ceil(100);
        self.max_total_connections.saturating_sub(reserved_for_paid)
    }
}

/// Simple token bucket used for per-device byte shaping and per-connection Ping caps.
#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    max_burst: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(max_burst: u64, refill_per_sec: f64) -> Self {
        let max_burst = (max_burst.max(1)) as f64;
        Self {
            tokens: max_burst,
            max_burst,
            refill_per_sec: refill_per_sec.max(0.1),
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.max_burst);
            self.last_refill = now;
        }
    }

    /// Charges `cost` unconditionally (used for control frames so ALL WS bytes are counted).
    fn charge_unconditional(&mut self, cost: u64, now: Instant) {
        self.refill(now);
        self.tokens = (self.tokens - cost as f64).max(0.0);
    }

    /// Attempts to consume `cost` tokens. Returns `true` if allowed, `false` if throttled.
    fn try_consume(&mut self, cost: u64, now: Instant) -> bool {
        self.refill(now);
        let cost_f = cost as f64;
        if self.tokens >= cost_f {
            self.tokens -= cost_f;
            true
        } else {
            false
        }
    }
}

/// Per-pen (`GroupID`) rolling byte cap across all devices in the pen.
#[derive(Debug)]
struct RollingByteWindow {
    inner: Mutex<RollingWindowState>,
}

#[derive(Debug)]
struct RollingWindowState {
    buckets: [u64; ROLLING_SUB_BUCKETS],
    bucket_len: Duration,
    cursor: usize,
    cursor_started_at: Instant,
    total: u64,
}

impl RollingByteWindow {
    fn new(window: Duration) -> Self {
        let bucket_len = (window / (ROLLING_SUB_BUCKETS as u32)).max(Duration::from_millis(10));
        Self {
            inner: Mutex::new(RollingWindowState {
                buckets: [0; ROLLING_SUB_BUCKETS],
                bucket_len,
                cursor: 0,
                cursor_started_at: Instant::now(),
                total: 0,
            }),
        }
    }

    fn advance(state: &mut RollingWindowState, now: Instant) {
        let elapsed = now.saturating_duration_since(state.cursor_started_at);
        let steps = (elapsed.as_nanos() / state.bucket_len.as_nanos()) as usize;
        if steps == 0 {
            return;
        }
        if steps >= ROLLING_SUB_BUCKETS {
            state.buckets = [0; ROLLING_SUB_BUCKETS];
            state.total = 0;
            state.cursor = 0;
            state.cursor_started_at = now;
            return;
        }
        for _ in 0..steps {
            state.cursor = (state.cursor + 1) % ROLLING_SUB_BUCKETS;
            state.total = state.total.saturating_sub(state.buckets[state.cursor]);
            state.buckets[state.cursor] = 0;
        }
        state.cursor_started_at += state.bucket_len * (steps as u32);
    }

    /// Always records WS payload bytes (e.g. Ping/Pong) so ALL WS payload bytes are accounted.
    fn record_unconditional(&self, bytes: u64, now: Instant) {
        let mut st = self.inner.lock().expect("poisoned");
        Self::advance(&mut st, now);
        let idx = st.cursor;
        st.buckets[idx] = st.buckets[idx].saturating_add(bytes);
        st.total = st.total.saturating_add(bytes);
    }

    /// Records `bytes` if within `cap`; returns `false` when the pen rolling byte cap is exceeded.
    fn try_consume(&self, bytes: u64, cap: u64, now: Instant) -> bool {
        let mut st = self.inner.lock().expect("poisoned");
        Self::advance(&mut st, now);
        if st.total.saturating_add(bytes) > cap {
            return false;
        }
        let idx = st.cursor;
        st.buckets[idx] = st.buckets[idx].saturating_add(bytes);
        st.total = st.total.saturating_add(bytes);
        true
    }
}

#[derive(Debug, Clone)]
struct ForwardedPacket {
    src: PeerId,
    datagrams: Datagrams,
}

#[derive(Debug, Clone)]
struct PeerHandle {
    conn_id: u64,
    tier: PlanTier,
    packet_tx: mpsc::Sender<ForwardedPacket>,
    control_tx: mpsc::Sender<RelayToClientMsg>,
    cancel: CancellationToken,
    abort_handle: AbortHandle,
    slot_released: Arc<AtomicBool>,
}

impl PeerHandle {
    fn force_disconnect(&self) {
        self.cancel.cancel();
        self.abort_handle.abort();
    }
}

/// Core per-`GroupID` routing engine directly over `iroh_relay::server::streams::RelayedStream`.
pub struct RelayRouter {
    config: RouterConfig,
    acl_store: Arc<AclStore>,
    metrics: Arc<RelayMetrics>,
    key_cache: KeyCache,
    next_conn_id: AtomicU64,
    /// Strict per-GroupID routing isolation: `GroupId -> (PeerId -> active PeerHandle)`.
    groups: DashMap<GroupId, DashMap<PeerId, PeerHandle>>,
    /// O(1) reverse lookup `PeerId -> (GroupId, conn_id)` for instant ACL kicks & eviction.
    peer_index: DashMap<PeerId, (GroupId, u64)>,
    /// Per-GroupID reverse delivery tracking so `EndpointGone` never crosses GroupID boundaries.
    sent_to: DashMap<(GroupId, PeerId), HashSet<PeerId>>,
    /// Per-GroupID rolling byte windows.
    pen_windows: DashMap<GroupId, Arc<RollingByteWindow>>,
    /// Serializes connection-admission counter checks so Free/Paid caps cannot race.
    admission_lock: Mutex<()>,
}

impl fmt::Debug for RelayRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRouter")
            .field("active_groups", &self.groups.len())
            .field("active_peers", &self.peer_index.len())
            .field("max_total_connections", &self.config.max_total_connections)
            .field("max_free_connections", &self.config.max_free_connections())
            .finish()
    }
}

impl RelayRouter {
    /// Creates a new [`RelayRouter`] and wires its instant-disconnect revocation hook into `acl_store`.
    pub fn new(
        config: RouterConfig,
        acl_store: Arc<AclStore>,
        metrics: Arc<RelayMetrics>,
    ) -> Arc<Self> {
        let key_cache = KeyCache::new(config.key_cache_capacity);
        let router = Arc::new(Self {
            config,
            acl_store: acl_store.clone(),
            metrics,
            key_cache,
            next_conn_id: AtomicU64::new(1),
            groups: DashMap::new(),
            peer_index: DashMap::new(),
            sent_to: DashMap::new(),
            pen_windows: DashMap::new(),
            admission_lock: Mutex::new(()),
        });

        let weak = Arc::downgrade(&router);
        acl_store.register_revocation_hook(Arc::new(move |revoked| {
            if let Some(r) = weak.upgrade() {
                r.kick_peers(revoked);
            }
        }));

        router
    }

    /// Returns the number of active non-empty `GroupId` buckets (for assertions/metrics).
    pub fn active_group_count(&self) -> usize {
        self.groups.len()
    }

    /// Returns the total number of active peer connections.
    pub fn active_peer_count(&self) -> usize {
        self.peer_index.len()
    }

    /// Immediately disconnects and drops any active WebSockets for `peers` (ACL revocation delta).
    pub fn kick_peers(&self, peers: &[PeerId]) {
        for &peer_id in peers {
            let Some((_, (group_id, conn_id))) = self.peer_index.remove(&peer_id) else {
                continue;
            };
            let mut removed_handle: Option<PeerHandle> = None;
            let group_reaped = self
                .groups
                .remove_if_mut(&group_id, |_, map| {
                    if let Some((_, h)) = map.remove_if(&peer_id, |_, h| h.conn_id == conn_id) {
                        removed_handle = Some(h);
                    }
                    map.is_empty()
                })
                .is_some();

            if group_reaped {
                self.pen_windows.remove(&group_id);
                self.metrics.groups_active.fetch_sub(1, Ordering::Relaxed);
            }

            if let Some(handle) = removed_handle {
                self.release_slot_metrics(&handle);
                handle.force_disconnect();
                self.notify_peer_gone_in_group(group_id, peer_id);
                self.metrics
                    .revocation_kicks_total
                    .fetch_add(1, Ordering::Relaxed);
                debug!(peer = %hex::encode(&peer_id[..4]), "kicked revoked peer immediately");
            }
        }
    }

    /// Gracefully closes all active peer connections.
    pub fn shutdown_all(&self) {
        let all_peers: Vec<PeerId> = self.peer_index.iter().map(|e| *e.key()).collect();
        for peer_id in all_peers {
            if let Some((_, (group_id, conn_id))) = self.peer_index.remove(&peer_id) {
                let mut handle_opt = None;
                let group_reaped = self
                    .groups
                    .remove_if_mut(&group_id, |_, map| {
                        if let Some((_, h)) = map.remove_if(&peer_id, |_, h| h.conn_id == conn_id) {
                            handle_opt = Some(h);
                        }
                        map.is_empty()
                    })
                    .is_some();
                if group_reaped {
                    self.pen_windows.remove(&group_id);
                    self.metrics.groups_active.fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(h) = handle_opt {
                    self.release_slot_metrics(&h);
                    h.force_disconnect();
                }
            }
        }
    }

    /// Completes the V3 URL-bound handshake, authorizes against `ArcSwap` ACL + Free-pool
    /// reserve cap, atomically replaces any prior socket for `EndpointId`, and runs the
    /// `RelayedStream<HogmanWsStream<RelayIo>>` routing actor.
    pub async fn accept_upgraded(
        self: &Arc<Self>,
        io: RelayIo,
        client_auth_header: Option<HeaderValue>,
    ) -> Result<()> {
        self.accept_upgraded_with_guard(io, client_auth_header, None)
            .await
    }

    async fn accept_upgraded_with_guard(
        self: &Arc<Self>,
        io: RelayIo,
        client_auth_header: Option<HeaderValue>,
        tcp_guards: Option<TcpConnGuards>,
    ) -> Result<()> {
        io.disable_nagle();
        let ws = tokio_websockets::ServerBuilder::new()
            .limits(tokio_websockets::Limits::default().max_payload_len(Some(MAX_WS_FRAME_SIZE)))
            .serve(io);
        let (mut ws_framed, last_rx_frame_bytes) = HogmanWsStream::new(ws);

        // 1. V3 URL-bound Ed25519 challenge-response (or TLS exporter fast-path).
        let auth = tokio::time::timeout(
            self.config.establish_timeout,
            handshake::serverside_url_bound(
                &mut ws_framed,
                client_auth_header,
                &self.config.relay_urls,
            ),
        )
        .await
        .map_err(|_| RelayError::Config("handshake timed out".into()))?
        .map_err(|err| RelayError::Config(format!("V3 relay handshake failed: {err}")))?;

        let peer_id: PeerId = *auth.client_key.as_bytes();

        // 2. Authorize against lock-free ArcSwap ACL table.
        let Some(acl) = self.acl_store.lookup_active(&peer_id) else {
            self.metrics.auth_denied_total.fetch_add(1, Ordering::Relaxed);
            let _ = auth
                .authorize_if(
                    Access::Deny {
                        reason: Some("peer revoked or unauthorized".to_string()),
                    },
                    &mut ws_framed,
                )
                .await;
            return Err(RelayError::UnauthorizedPeer);
        };

        // 3. Enforce Free-pool connection cap reserving >= 30% strictly for Paid pens.
        let slot_released = Arc::new(AtomicBool::new(false));
        let admitted = self.try_admit_capacity(peer_id, acl.tier);
        if !admitted {
            self.metrics.auth_denied_total.fetch_add(1, Ordering::Relaxed);
            let _ = auth
                .authorize_if(
                    Access::Deny {
                        reason: Some("relay capacity reserved for paid pens".to_string()),
                    },
                    &mut ws_framed,
                )
                .await;
            return Err(RelayError::UnauthorizedPeer);
        }

        // 4. Confirm authorization to the client before entering relay frame loop.
        if let Err(err) = auth.authorize_if(Access::Allow, &mut ws_framed).await {
            self.decrement_tier_counters(acl.tier);
            return Err(RelayError::Config(format!("failed sending auth confirm: {err}")));
        }

        // 5. Wrap directly in public `iroh_relay::server::streams::RelayedStream<S>`!
        let relayed_stream = RelayedStream::new(ws_framed, self.key_cache.clone());

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (packet_tx, packet_rx) = mpsc::channel(self.config.send_queue_depth);
        let (control_tx, control_rx) = mpsc::channel(64);
        let cancel = CancellationToken::new();

        let limits = match acl.tier {
            PlanTier::Free => self.config.free_limits,
            PlanTier::Paid => self.config.paid_limits,
        };
        let pen_window = self
            .pen_windows
            .entry(acl.group_id)
            .or_insert_with(|| Arc::new(RollingByteWindow::new(limits.pen_rolling_window)))
            .clone();

        let router_clone = self.clone();
        let actor_cancel = cancel.clone();
        let actor_released = slot_released.clone();
        let task = tokio::spawn(async move {
            let _tcp_guards = tcp_guards;
            router_clone
                .run_peer_actor(PeerActorArgs {
                    group_id: acl.group_id,
                    peer_id,
                    conn_id,
                    tier: acl.tier,
                    limits,
                    pen_window,
                    stream: relayed_stream,
                    last_rx_frame_bytes,
                    packet_rx,
                    control_rx,
                    cancel: actor_cancel,
                    slot_released: actor_released,
                })
                .await;
        });

        let handle = PeerHandle {
            conn_id,
            tier: acl.tier,
            packet_tx,
            control_tx,
            cancel,
            abort_handle: task.abort_handle(),
            slot_released,
        };

        // 6. Atomically register & immediately evict any prior active WS for `peer_id`.
        self.register_peer_atomic(acl.group_id, peer_id, handle);
        self.metrics.accepts_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn try_admit_capacity(&self, peer_id: PeerId, tier: PlanTier) -> bool {
        let _guard = self.admission_lock.lock().expect("poisoned");

        // Reconnecting an already-connected peer replaces its own socket atomically (net 0 slots
        // unless transitioning Free->Paid or Paid->Free, which we still bound safely).
        let replacing_existing = self.peer_index.contains_key(&peer_id);

        let total = self.metrics.connections_active.load(Ordering::Relaxed).max(0) as usize;
        let free = self
            .metrics
            .connections_free_active
            .load(Ordering::Relaxed)
            .max(0) as usize;

        if !replacing_existing {
            if total >= self.config.max_total_connections {
                return false;
            }
            if tier == PlanTier::Free && free >= self.config.max_free_connections() {
                return false;
            }
        }

        self.metrics.connections_active.fetch_add(1, Ordering::Relaxed);
        match tier {
            PlanTier::Free => {
                self.metrics
                    .connections_free_active
                    .fetch_add(1, Ordering::Relaxed);
            }
            PlanTier::Paid => {
                self.metrics
                    .connections_paid_active
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }

    fn decrement_tier_counters(&self, tier: PlanTier) {
        self.metrics.connections_active.fetch_sub(1, Ordering::Relaxed);
        match tier {
            PlanTier::Free => {
                self.metrics
                    .connections_free_active
                    .fetch_sub(1, Ordering::Relaxed);
            }
            PlanTier::Paid => {
                self.metrics
                    .connections_paid_active
                    .fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn release_slot_metrics(&self, handle: &PeerHandle) {
        if !handle.slot_released.swap(true, Ordering::AcqRel) {
            self.decrement_tier_counters(handle.tier);
            self.metrics.disconnects_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn register_peer_atomic(&self, group_id: GroupId, peer_id: PeerId, new_handle: PeerHandle) {
        let new_conn_id = new_handle.conn_id;

        // If peer was previously in a DIFFERENT group, evict it there first.
        if let Some(prev) = self.peer_index.get(&peer_id) {
            let (old_group, old_conn_id) = *prev.value();
            drop(prev);
            if old_group != group_id {
                let mut evicted = None;
                let reaped = self
                    .groups
                    .remove_if_mut(&old_group, |_, map| {
                        if let Some((_, h)) = map.remove_if(&peer_id, |_, h| h.conn_id == old_conn_id) {
                            evicted = Some(h);
                        }
                        map.is_empty()
                    })
                    .is_some();
                if reaped {
                    self.pen_windows.remove(&old_group);
                    self.metrics.groups_active.fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(old) = evicted {
                    self.release_slot_metrics(&old);
                    old.force_disconnect();
                    self.metrics.evictions_total.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let mut is_new_group = false;
        let replaced = {
            let group_map = self.groups.entry(group_id).or_insert_with(|| {
                is_new_group = true;
                DashMap::new()
            });
            group_map.insert(peer_id, new_handle)
        };
        if is_new_group {
            self.metrics.groups_active.fetch_add(1, Ordering::Relaxed);
        }

        self.peer_index.insert(peer_id, (group_id, new_conn_id));

        // Atomic 1-WS eviction: immediately cancel & abort old socket — zero lingering inactive sockets!
        if let Some(old_handle) = replaced {
            self.release_slot_metrics(&old_handle);
            old_handle.force_disconnect();
            self.metrics.evictions_total.fetch_add(1, Ordering::Relaxed);
            debug!(peer = %hex::encode(&peer_id[..4]), "atomically evicted prior WS for EndpointId");
        }
    }

    fn unregister_peer(
        &self,
        group_id: GroupId,
        peer_id: PeerId,
        conn_id: u64,
        tier: PlanTier,
        slot_released: &AtomicBool,
    ) {
        if !slot_released.swap(true, Ordering::AcqRel) {
            self.decrement_tier_counters(tier);
            self.metrics.disconnects_total.fetch_add(1, Ordering::Relaxed);
        }

        let mut was_active = false;
        self.peer_index
            .remove_if(&peer_id, |_, (g, c)| *g == group_id && *c == conn_id);

        let group_reaped = self
            .groups
            .remove_if_mut(&group_id, |_, map| {
                if map.remove_if(&peer_id, |_, h| h.conn_id == conn_id).is_some() {
                    was_active = true;
                }
                map.is_empty()
            })
            .is_some();

        if group_reaped {
            self.pen_windows.remove(&group_id);
            self.metrics.groups_active.fetch_sub(1, Ordering::Relaxed);
        }

        if was_active {
            self.notify_peer_gone_in_group(group_id, peer_id);
        }
    }

    fn notify_peer_gone_in_group(&self, group_id: GroupId, gone_peer: PeerId) {
        let Some((_, recipients)) = self.sent_to.remove(&(group_id, gone_peer)) else {
            return;
        };
        let Ok(gone_endpoint_id) = self.key_cache.key_from_slice(&gone_peer) else {
            return;
        };
        let Some(group_map) = self.groups.get(&group_id) else {
            return;
        };
        for dst in recipients {
            if let Some(peer) = group_map.get(&dst) {
                let _ = peer
                    .control_tx
                    .try_send(RelayToClientMsg::EndpointGone(gone_endpoint_id));
            }
        }
    }

    fn forward_within_group(&self, group_id: GroupId, src: PeerId, dst: PeerId, datagrams: Datagrams) {
        let Some(group_map) = self.groups.get(&group_id) else {
            self.metrics
                .packets_dropped_cross_group_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(dst_peer) = group_map.get(&dst) else {
            // Destination is offline or belongs to a DIFFERENT GroupID -> drop silently (zero leak).
            self.metrics
                .packets_dropped_cross_group_total
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let bytes_len = datagrams.contents.len() as u64;
        match dst_peer
            .packet_tx
            .try_send(ForwardedPacket { src, datagrams })
        {
            Ok(()) => {
                self.sent_to.entry((group_id, src)).or_default().insert(dst);
                self.metrics
                    .packets_forwarded_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bytes_forwarded_total
                    .fetch_add(bytes_len, Ordering::Relaxed);
            }
            Err(_) => {
                self.metrics
                    .packets_dropped_queue_full_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn run_peer_actor(&self, args: PeerActorArgs) {
        let PeerActorArgs {
            group_id,
            peer_id,
            conn_id,
            tier,
            limits,
            pen_window,
            mut stream,
            last_rx_frame_bytes,
            mut packet_rx,
            mut control_rx,
            cancel,
            slot_released,
        } = args;

        let mut ping_tracker = PingTracker::new(self.config.ping_timeout);
        let mut ping_interval = tokio::time::interval(self.config.ping_interval);
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_interval.tick().await;

        let mut device_bucket =
            TokenBucket::new(limits.device_burst_bytes, limits.device_bytes_per_sec as f64);
        let mut client_ping_bucket = TokenBucket::new(
            u64::from(self.config.client_ping_burst),
            self.config.client_ping_per_sec,
        );
        let mut rate_limit_notified = false;
        let write_timeout = self.config.write_timeout;

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    trace!("peer actor cancelled");
                    break;
                }
                // Always keep reading inbound frames — NEVER pause reads during rate limiting
                // so ClientToRelayMsg::Pong responses are processed without interruption.
                maybe_msg = stream.next() => {
                    let Some(res) = maybe_msg else {
                        break;
                    };
                    let msg = match res {
                        Ok(m) => m,
                        Err(err) => {
                            debug!(%err, "peer stream recv error");
                            break;
                        }
                    };
                    let now = Instant::now();
                    let raw_ws_bytes = last_rx_frame_bytes.load(Ordering::Relaxed);
                    ping_interval.reset();

                    match msg {
                        ClientToRelayMsg::Pong(data) => {
                            // Always count ALL WS payload bytes, but NEVER block or drop Pong!
                            device_bucket.charge_unconditional(raw_ws_bytes, now);
                            pen_window.record_unconditional(raw_ws_bytes, now);
                            ping_tracker.pong_received(data);
                        }
                        ClientToRelayMsg::Ping(data) => {
                            device_bucket.charge_unconditional(raw_ws_bytes, now);
                            pen_window.record_unconditional(raw_ws_bytes, now);
                            if client_ping_bucket.try_consume(1, now) {
                                if write_frame(&mut stream, RelayToClientMsg::Pong(data), write_timeout).await.is_err() {
                                    break;
                                }
                            } else {
                                self.metrics.pings_dropped_total.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        ClientToRelayMsg::Datagrams { dst_endpoint_id, datagrams } => {
                            // Count ALL WS payload bytes (frame header + 32B key + ECN/batch + payload).
                            let frame_bytes = raw_ws_bytes.max(
                                (34 + if datagrams.segment_size.is_some() { 2 } else { 0 } + datagrams.contents.len()) as u64
                            );
                            let device_ok = device_bucket.try_consume(frame_bytes, now);
                            let pen_ok = if device_ok {
                                pen_window.try_consume(frame_bytes, limits.pen_rolling_byte_cap, now)
                            } else {
                                false
                            };

                            if device_ok && pen_ok {
                                let dst: PeerId = *dst_endpoint_id.as_bytes();
                                self.forward_within_group(group_id, peer_id, dst, datagrams);
                            } else {
                                self.metrics.packets_rate_limited_total.fetch_add(1, Ordering::Relaxed);
                                self.metrics.bytes_rate_limited_total.fetch_add(frame_bytes, Ordering::Relaxed);
                                if !rate_limit_notified {
                                    rate_limit_notified = true;
                                    if write_frame(
                                        &mut stream,
                                        RelayToClientMsg::Status(Status::RateLimited),
                                        write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                maybe_pkt = packet_rx.recv() => {
                    let Some(pkt) = maybe_pkt else {
                        break;
                    };
                    if pkt.datagrams.contents.len() + 36 > MAX_PACKET_SIZE {
                        continue;
                    }
                    let Ok(src_id) = self.key_cache.key_from_slice(&pkt.src) else {
                        continue;
                    };
                    if write_frame(
                        &mut stream,
                        RelayToClientMsg::Datagrams {
                            remote_endpoint_id: src_id,
                            datagrams: pkt.datagrams,
                        },
                        write_timeout,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                maybe_ctrl = control_rx.recv() => {
                    let Some(ctrl) = maybe_ctrl else {
                        break;
                    };
                    if write_frame(&mut stream, ctrl, write_timeout).await.is_err() {
                        break;
                    }
                }
                _ = ping_tracker.timeout() => {
                    debug!("peer keepalive pong timed out");
                    break;
                }
                _ = ping_interval.tick() => {
                    let data = ping_tracker.new_ping();
                    if write_frame(&mut stream, RelayToClientMsg::Ping(data), write_timeout).await.is_err() {
                        break;
                    }
                }
            }
        }

        self.unregister_peer(group_id, peer_id, conn_id, tier, &slot_released);
    }
}

struct PeerActorArgs {
    group_id: GroupId,
    peer_id: PeerId,
    conn_id: u64,
    tier: PlanTier,
    limits: TierRateLimits,
    pen_window: Arc<RollingByteWindow>,
    stream: RelayedStream<HogmanWsStream<RelayIo>>,
    last_rx_frame_bytes: Arc<AtomicU64>,
    packet_rx: mpsc::Receiver<ForwardedPacket>,
    control_rx: mpsc::Receiver<RelayToClientMsg>,
    cancel: CancellationToken,
    slot_released: Arc<AtomicBool>,
}

async fn write_frame(
    stream: &mut RelayedStream<HogmanWsStream<RelayIo>>,
    msg: RelayToClientMsg,
    timeout: Duration,
) -> std::result::Result<(), ()> {
    tokio::time::timeout(timeout, async {
        stream.send(msg).await.map_err(|_| ())?;
        stream.flush().await.map_err(|_| ())
    })
    .await
    .map_err(|_| ())?
}

/// Configuration for the outer `hyper` HTTP(S) relay listener.
pub struct RelayHttpConfig {
    pub bind_addr: SocketAddr,
    pub tls_config: Option<Arc<rustls::ServerConfig>>,
    pub max_tcp_connections: usize,
    pub max_conns_per_ip: usize,
    pub header_read_timeout: Duration,
    /// Optional toggle to also serve `/metrics` on the relay listener.
    pub expose_metrics: bool,
}

impl fmt::Debug for RelayHttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHttpConfig")
            .field("bind_addr", &self.bind_addr)
            .field("tls_enabled", &self.tls_config.is_some())
            .field("max_tcp_connections", &self.max_tcp_connections)
            .field("max_conns_per_ip", &self.max_conns_per_ip)
            .field("expose_metrics", &self.expose_metrics)
            .finish()
    }
}

impl RelayHttpConfig {
    /// Creates a hardened default HTTP/HTTPS relay listener config.
    pub fn new(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            tls_config: None,
            max_tcp_connections: 12_000,
            max_conns_per_ip: 64,
            header_read_timeout: Duration::from_secs(10),
            expose_metrics: false,
        }
    }
}

/// Running outer `hyper` HTTP(S) server serving `/relay` (strict V3 WS), `/ping`, and `/generate_204`.
pub struct RelayHttpServer {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for RelayHttpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHttpServer")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl Drop for RelayHttpServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl RelayHttpServer {
    /// Binds and spawns the outer HTTP(S) relay server using a newly bound listener.
    pub async fn spawn(
        config: RelayHttpConfig,
        router: Arc<RelayRouter>,
        metrics: Arc<RelayMetrics>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(config.bind_addr).await?;
        Self::spawn_with_listener(listener, config, router, metrics)
    }

    /// Spawns the outer HTTP(S) relay server on a pre-bound `TcpListener` (handy when the
    /// ephemeral local port must be known up front to construct V3 `RelayUrls`).
    pub fn spawn_with_listener(
        listener: TcpListener,
        config: RelayHttpConfig,
        router: Arc<RelayRouter>,
        metrics: Arc<RelayMetrics>,
    ) -> Result<Self> {
        let local_addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let tls_acceptor = config.tls_config.map(TlsAcceptor::from);
        let global_permits = Arc::new(Semaphore::new(config.max_tcp_connections.max(1)));
        let per_ip: Arc<DashMap<IpAddr, usize>> = Arc::new(DashMap::new());
        let max_per_ip = config.max_conns_per_ip.max(1);
        let header_timeout = config.header_read_timeout;
        let expose_metrics = config.expose_metrics;

        info!(%local_addr, tls = tls_acceptor.is_some(), "hogman-relay HTTP server listening");

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (tcp, peer_addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(%err, "relay TCP accept error");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };

                        let Ok(global_permit) = global_permits.clone().try_acquire_owned() else {
                            metrics.tcp_rejected_ip_cap_total.fetch_add(1, Ordering::Relaxed);
                            drop(tcp);
                            continue;
                        };
                        let Some(ip_guard) = TcpIpGuard::try_acquire(per_ip.clone(), peer_addr.ip(), max_per_ip) else {
                            metrics.tcp_rejected_ip_cap_total.fetch_add(1, Ordering::Relaxed);
                            drop(global_permit);
                            drop(tcp);
                            continue;
                        };

                        let acceptor = tls_acceptor.clone();
                        let conn_router = router.clone();
                        let conn_metrics = metrics.clone();
                        let conn_cancel = loop_cancel.clone();
                        let conn_guards = Arc::new(Mutex::new(Some(TcpConnGuards {
                            _global_permit: global_permit,
                            _ip_guard: ip_guard,
                        })));

                        tokio::spawn(async move {
                            let _ = tcp.set_nodelay(true);

                            let io = match acceptor {
                                Some(acc) => {
                                    match tokio::time::timeout(header_timeout, acc.accept(tcp)).await {
                                        Ok(Ok(tls)) => RelayIo::Tls(Box::new(tls)),
                                        _ => return,
                                    }
                                }
                                None => RelayIo::Plain(tcp),
                            };

                            let svc_guards = conn_guards.clone();
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let r = conn_router.clone();
                                let m = conn_metrics.clone();
                                let g = svc_guards.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        handle_relay_http_request(req, r, m, expose_metrics, g),
                                    )
                                }
                            });

                            let conn = http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(header_timeout)
                                .serve_connection(TokioIo::new(io), svc)
                                .with_upgrades();

                            tokio::select! {
                                _ = conn_cancel.cancelled() => {}
                                _ = conn => {}
                            }
                            drop(conn_guards);
                        });
                    }
                }
            }
            router.shutdown_all();
        });

        Ok(Self {
            local_addr,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully shuts down the HTTP(S) relay server and all connected clients.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

fn handle_relay_http_request(
    mut req: Request<Incoming>,
    router: Arc<RelayRouter>,
    metrics: Arc<RelayMetrics>,
    expose_metrics: bool,
    conn_guards: Arc<Mutex<Option<TcpConnGuards>>>,
) -> Response<Full<Bytes>> {
    let trimmed_path = req.uri().path().trim_start_matches('/');
    match (req.method(), trimmed_path) {
        (&Method::GET, path) if path == RELAY_PROBE_RELATIVE_PATH => Response::builder()
            .status(StatusCode::OK)
            .header(ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .body(Full::new(Bytes::new()))
            .expect("valid /ping response"),
        (&Method::GET, "generate_204") => {
            let mut builder = Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header(ACCESS_CONTROL_ALLOW_ORIGIN, "*");
            if let Some(challenge) = req
                .headers()
                .get("x-iroh-challenge")
                .and_then(|v| v.to_str().ok())
                .filter(|s| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'))
            {
                builder = builder.header("x-iroh-response", format!("response {challenge}"));
            }
            builder
                .body(Full::new(Bytes::new()))
                .expect("valid /generate_204 response")
        }
        (&Method::GET, "metrics") if expose_metrics => Response::builder()
            .status(StatusCode::OK)
            .header(
                http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )
            .body(Full::new(Bytes::from(metrics.render_prometheus())))
            .expect("valid /metrics response"),
        (&Method::GET, path)
            if path == RELAY_RELATIVE_PATH
                || path.ends_with(&format!("/{RELAY_RELATIVE_PATH}")) =>
        {
            handle_ws_upgrade(&mut req, router, metrics, conn_guards)
        }
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"Not Found")))
            .expect("valid 404 response"),
    }
}

fn handle_ws_upgrade(
    req: &mut Request<Incoming>,
    router: Arc<RelayRouter>,
    metrics: Arc<RelayMetrics>,
    conn_guards: Arc<Mutex<Option<TcpConnGuards>>>,
) -> Response<Full<Bytes>> {
    // Validate Upgrade: websocket
    let Some(upgrade_val) = req.headers().get(UPGRADE).and_then(|v| v.to_str().ok()) else {
        return plain_error(StatusCode::BAD_REQUEST, "missing Upgrade header");
    };
    if !upgrade_val.eq_ignore_ascii_case("websocket") {
        return plain_error(StatusCode::BAD_REQUEST, "Upgrade header must be websocket");
    }

    // Validate Sec-WebSocket-Version: 13
    let Some(ws_ver) = req
        .headers()
        .get(SEC_WEBSOCKET_VERSION)
        .and_then(|v| v.to_str().ok())
    else {
        return plain_error(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Version");
    };
    if ws_ver.trim() != "13" {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(SEC_WEBSOCKET_VERSION, "13")
            .body(Full::new(Bytes::from_static(b"unsupported websocket version")))
            .expect("valid 400");
    }

    // Validate Sec-WebSocket-Key
    let Some(ws_key) = req.headers().get(SEC_WEBSOCKET_KEY).cloned() else {
        return plain_error(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key");
    };

    // Strict >= ProtocolVersion::V3 negotiation: reject < V3 with 426 Upgrade Required!
    let mut offered = Vec::new();
    for val in req.headers().get_all(SEC_WEBSOCKET_PROTOCOL) {
        let Ok(s) = val.to_str() else {
            return plain_error(StatusCode::BAD_REQUEST, "non-ASCII Sec-WebSocket-Protocol");
        };
        for token in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            offered.push(token);
        }
    }

    let selected = offered
        .iter()
        .filter_map(|tok| ProtocolVersion::match_from_str(tok))
        .filter(|v| *v >= ProtocolVersion::V3)
        .max();

    let Some(protocol_version) = selected else {
        metrics
            .protocol_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        return Response::builder()
            .status(StatusCode::UPGRADE_REQUIRED)
            .header(UPGRADE, "websocket")
            .header(SEC_WEBSOCKET_PROTOCOL, ProtocolVersion::V3.to_header_value())
            .body(Full::new(Bytes::from_static(
                b"relay protocol v3 or newer is required",
            )))
            .expect("valid 426 response");
    };

    let accept_key = derive_ws_accept_key(ws_key.as_bytes());
    let client_auth_header = req.headers().get(CLIENT_AUTH_HEADER).cloned();
    let on_upgrade = hyper::upgrade::on(req);
    let transferred_guards = conn_guards.lock().expect("poisoned").take();

    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => match upgraded.downcast::<TokioIo<RelayIo>>() {
                Ok(parts) => {
                    let io = parts.io.into_inner();
                    if !parts.read_buf.is_empty() {
                        debug!("dropping upgraded relay connection with unexpected pre-buffered bytes");
                        return;
                    }
                    if let Err(err) = router
                        .accept_upgraded_with_guard(io, client_auth_header, transferred_guards)
                        .await
                    {
                        debug!(%err, "relay peer session rejected");
                    }
                }
                Err(_) => {
                    warn!("failed downcasting hyper upgraded stream to RelayIo");
                }
            },
            Err(err) => {
                debug!(%err, "hyper websocket upgrade failed");
            }
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, "websocket")
        .header(CONNECTION, "upgrade")
        .header(SEC_WEBSOCKET_ACCEPT, accept_key)
        .header(SEC_WEBSOCKET_PROTOCOL, protocol_version.to_header_value())
        .body(Full::new(Bytes::new()))
        .expect("valid 101 response")
}

fn plain_error(status: StatusCode, msg: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::from_static(msg.as_bytes())))
        .expect("valid error response")
}

/// Running internal admin HTTP(S) server serving `POST /internal/acl`,
/// `GET /internal/acl/status`, and `GET /metrics`.
pub struct AdminHttpServer {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for AdminHttpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminHttpServer")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl Drop for AdminHttpServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AdminHttpServer {
    /// Spawns the internal admin server (plain HTTP or TLS/mTLS when `tls_config` is `Some`).
    pub async fn spawn(
        bind_addr: SocketAddr,
        tls_config: Option<Arc<rustls::ServerConfig>>,
        acl_store: Arc<AclStore>,
        auth: Arc<AclPushAuth>,
        metrics: Arc<RelayMetrics>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let tls_acceptor = tls_config.map(TlsAcceptor::from);

        info!(%local_addr, tls = tls_acceptor.is_some(), "hogman-relay admin/metrics server listening");

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { continue };
                        let acceptor = tls_acceptor.clone();
                        let acl = acl_store.clone();
                        let auth = auth.clone();
                        let m = metrics.clone();
                        let c = loop_cancel.clone();
                        tokio::spawn(async move {
                            match acceptor {
                                Some(acc) => {
                                    let Ok(tls) = acc.accept(tcp).await else { return };
                                    let peer_certs = tls
                                        .get_ref()
                                        .1
                                        .peer_certificates()
                                        .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect::<Vec<_>>());
                                    let svc = service_fn(move |req| {
                                        handle_admin_request(req, acl.clone(), auth.clone(), m.clone(), peer_certs.clone())
                                            .map_ok_infallible()
                                    });
                                    let conn = http1::Builder::new()
                                        .timer(TokioTimer::new())
                                        .header_read_timeout(Duration::from_secs(10))
                                        .serve_connection(TokioIo::new(tls), svc);
                                    tokio::select! {
                                        _ = c.cancelled() => {}
                                        _ = conn => {}
                                    }
                                }
                                None => {
                                    let svc = service_fn(move |req| {
                                        handle_admin_request(req, acl.clone(), auth.clone(), m.clone(), None)
                                            .map_ok_infallible()
                                    });
                                    let conn = http1::Builder::new()
                                        .timer(TokioTimer::new())
                                        .header_read_timeout(Duration::from_secs(10))
                                        .serve_connection(TokioIo::new(tcp), svc);
                                    tokio::select! {
                                        _ = c.cancelled() => {}
                                        _ = conn => {}
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully shuts down the admin server.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

trait MapOkInfallible: std::future::Future + Sized {
    async fn map_ok_infallible(self) -> std::result::Result<Self::Output, Infallible> {
        Ok(self.await)
    }
}

impl<F: std::future::Future> MapOkInfallible for F {}

struct TcpConnGuards {
    _global_permit: OwnedSemaphorePermit,
    _ip_guard: TcpIpGuard,
}

struct TcpIpGuard {
    map: Arc<DashMap<IpAddr, usize>>,
    ip: IpAddr,
}

impl TcpIpGuard {
    fn try_acquire(map: Arc<DashMap<IpAddr, usize>>, ip: IpAddr, limit: usize) -> Option<Self> {
        let mut entry = map.entry(ip).or_insert(0);
        if *entry >= limit {
            return None;
        }
        *entry += 1;
        drop(entry);
        Some(Self { map, ip })
    }
}

impl Drop for TcpIpGuard {
    fn drop(&mut self) {
        self.map.remove_if_mut(&self.ip, |_, count| {
            *count = count.saturating_sub(1);
            *count == 0
        });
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
    for chunk in padded.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_websocket_accept_vector() {
        assert_eq!(
            derive_ws_accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn free_pool_cap_always_reserves_at_least_30_percent_for_paid() {
        let mut cfg = RouterConfig::new(["https://relay.example.com".to_string()]).unwrap();
        cfg.max_total_connections = 100;
        cfg.paid_reserve_percent = 30;
        assert_eq!(cfg.max_free_connections(), 70);

        // Even if caller sets paid_reserve_percent < 30, clamp enforces >= 30%.
        cfg.paid_reserve_percent = 5;
        assert_eq!(cfg.max_free_connections(), 70);

        cfg.max_total_connections = 10;
        cfg.paid_reserve_percent = 30;
        assert_eq!(cfg.max_free_connections(), 7);
    }

    #[test]
    fn rolling_byte_window_enforces_cap_and_expires() {
        let win = RollingByteWindow::new(Duration::from_millis(200));
        let t0 = Instant::now();
        assert!(win.try_consume(600, 1000, t0));
        assert!(win.try_consume(400, 1000, t0));
        assert!(!win.try_consume(1, 1000, t0));

        // After full rolling window elapses, capacity recovers.
        let t1 = t0 + Duration::from_millis(250);
        assert!(win.try_consume(900, 1000, t1));
    }

    #[tokio::test]
    async fn hogman_ws_stream_flushes_ping_flood_before_yielding_binary() {
        use tokio::io::AsyncWriteExt;

        let (server_io, mut client_io) = tokio::io::duplex(2048);
        let ws = tokio_websockets::ServerBuilder::new().serve(server_io);
        let (mut framed, last_bytes) = HogmanWsStream::new(ws);

        // Send 20 masked WebSocket Ping frames followed by a masked binary frame "ok".
        // Client-to-server frames must be masked per RFC 6455 (mask key = [0,0,0,0]).
        let mut raw = Vec::new();
        for _ in 0..20 {
            raw.extend_from_slice(&[0x89, 0x80, 0x00, 0x00, 0x00, 0x00]);
        }
        raw.extend_from_slice(&[0x82, 0x82, 0x00, 0x00, 0x00, 0x00, b'o', b'k']);

        let drain_task = tokio::spawn(async move {
            client_io.write_all(&raw).await.unwrap();
            let _ = tokio::io::copy(&mut client_io, &mut tokio::io::sink()).await;
        });

        let payload = tokio::time::timeout(Duration::from_secs(2), framed.next())
            .await
            .expect("pong-flood workaround should not stall")
            .expect("binary frame")
            .expect("ok payload");
        assert_eq!(payload.as_ref(), b"ok");
        assert_eq!(last_bytes.load(Ordering::Relaxed), 2);
        drain_task.abort();
    }
}
