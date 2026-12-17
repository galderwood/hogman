//! Public Client / `hostd` HTTP API (`axum`) for `hogman-registry`:
//! - Strict Ed25519 request-proof authentication (`verify_strict`, ±120 s skew, single-use nonce cache)
//! - Owner Priority Write Lane for `pk_owner` / `pk_recovery` mutations
//! - Linear log serialization (`409 Conflict` with current head on sequence mismatch)
//! - Self-only `1.15 KB` `WrappedGmk` fetches, out-of-line `CheckpointBlob` fetches
//! - Overwritten out-of-log `RevocationAck` receipts
//! - Domain-separated 2-step `submit_token` invites (registry never sees `bind_key`)
//! - Live `<1s` Server-Sent Events (SSE) watch stream (zero cloud kill-switch)

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, FromRequestParts, OriginalUri, Path, Query, Request, State,
};
use axum::handler::Handler;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use futures_util::stream::{self, Stream};
use hogman_dag::{
    CanonicalCbor, CheckpointBlob, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash,
    EquivocationOutcome, GroupId, InviteId, InviteSubmission, LogOp, RevocationAck, SignedLogEntry,
    SubmitToken, SubmitTokenHash, WrapBlobKey,
};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::{Service as HyperService, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::error;

use crate::relay_sync::RelaySyncService;
pub use crate::store::{
    DEFAULT_ENTRIES_PAGE_LIMIT, EntriesResponse, MAX_ENTRIES_PAGE_BYTES, MAX_ENTRIES_PAGE_LIMIT,
};
use crate::store::{RegistryStore, WrapUpload, WritePriority};
use crate::{
    CRATE_VERSION, PlanTier, RegistryError, Result, decode_lower_hex_fixed, sha256_bytes,
    unix_now_secs,
};

/// Domain prefix signed by clients and `hostd` for Ed25519 HTTP request proofs.
pub const REQUEST_AUTH_DOMAIN: &str = "hogman-registry-auth-v2";

/// Request header carrying the caller's 64-hex Ed25519 public key.
pub const HEADER_PUBKEY: &str = "x-hogman-pubkey";

/// Request header carrying the Unix timestamp (seconds) bound into the signature.
pub const HEADER_TIMESTAMP: &str = "x-hogman-timestamp";

/// Request header carrying a single-use 16..=64 hex nonce.
pub const HEADER_NONCE: &str = "x-hogman-nonce";

/// Request header carrying the 128-hex Ed25519 signature (`verify_strict`).
pub const HEADER_SIGNATURE: &str = "x-hogman-signature";

/// Request header carrying a Step-2 invite `submit_token` (alternative to `Authorization: Bearer`).
pub const HEADER_SUBMIT_TOKEN: &str = "x-hogman-submit-token";

/// Maximum allowed clock skew for signed public HTTP requests (`±120` seconds).
pub const MAX_REQUEST_CLOCK_SKEW_SECS: i64 = 120;

/// Maximum request body size on small JSON/auth/invite/ack/GET routes (64 KiB).
pub const MAX_SMALL_BODY_BYTES: usize = 64 * 1024;

/// Maximum request body size on Genesis, entry append, and equivocation upload routes (2 MiB).
pub const MAX_LARGE_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum concurrent public TCP connections accepted by the HTTP listener.
pub const DEFAULT_MAX_PUBLIC_CONNECTIONS: usize = 2_048;

/// Default HTTP/1.1 header-read timeout on the public listener (`10 s`, `#4324`).
/// Bounds both initial slowloris header reads and idle HTTP/1.1 keep-alive sockets.
pub const DEFAULT_PUBLIC_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Default socket I/O idle timeout on the public listener (`60 s`, `#4324`).
/// Strictly exceeds the `15 s` SSE keep-alive interval so healthy `/watch` streams stay open
/// indefinitely while stalled or half-open sockets are reclaimed cleanly.
pub const DEFAULT_PUBLIC_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-request handler timeout on non-SSE public HTTP routes (30 s).
pub const DEFAULT_PUBLIC_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum concurrent SSE watch streams per pen (`503` when exceeded).
pub const DEFAULT_MAX_SSE_PER_PEN: usize = 64;

/// Default maximum concurrent SSE watch streams per verified caller public key (`503` when exceeded; `#4324`).
pub const DEFAULT_MAX_SSE_PER_CALLER: usize = 8;

/// Default maximum concurrent SSE watch streams globally (`503` when exceeded; `#4324`).
/// Strictly less than [`DEFAULT_MAX_PUBLIC_CONNECTIONS`] (`2048`), reserving 1,536 TCP slots
/// for normal API traffic even under peak SSE load.
pub const DEFAULT_MAX_SSE_GLOBAL: usize = 512;

/// Default maximum tracked unexpired auth nonces globally (fail-closed 503 when full).
pub const DEFAULT_MAX_NONCE_CACHE_ENTRIES: usize = 65_536;

/// Default maximum tracked unexpired auth nonces per caller public key (fail-closed 503 when full).
pub const DEFAULT_MAX_NONCES_PER_CALLER: usize = 1_024;

/// Default sliding window duration (seconds) for `POST /v2/pens` Genesis creation rate limiting.
pub const DEFAULT_GENESIS_RATE_WINDOW_SECS: i64 = 3_600;

/// Default maximum `POST /v2/pens` Genesis creations allowed per source IP per window.
pub const DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW: usize = 20;

/// Default maximum `POST /v2/pens` Genesis creations allowed globally per window.
pub const DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW: usize = 1_000;

/// Clock provider function type (defaults to wall-clock Unix seconds; injectable in tests).
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Public HTTP API hardening configuration (nonce quotas, Genesis rate limits, admission gate,
/// SSE concurrency caps, per-request timeout, and optional canonical authority pinning).
#[derive(Clone)]
pub struct PublicApiConfig {
    /// Maximum unexpired auth nonces tracked globally (fails closed with 503 when full).
    pub max_nonce_cache_entries: usize,
    /// Maximum unexpired auth nonces tracked per caller public key (fails closed with 503 when full).
    pub max_nonces_per_caller: usize,
    /// Sliding window length (seconds) for `POST /v2/pens` Genesis rate limiting.
    pub genesis_rate_window_secs: i64,
    /// Maximum `POST /v2/pens` Genesis requests per source IP (`/32` IPv4, `/64` IPv6) per window (`0` disables per-IP cap).
    pub genesis_max_per_ip_per_window: usize,
    /// Maximum `POST /v2/pens` Genesis requests globally per window (`0` disables global cap).
    pub genesis_max_global_per_window: usize,
    /// Optional shared Bearer admission token required on `POST /v2/pens` via
    /// `Authorization: Bearer <token>` (compared in constant time).
    pub genesis_admission_token: Option<String>,
    /// Maximum concurrent SSE watch streams per pen (`503` when exceeded).
    pub max_sse_per_pen: usize,
    /// Maximum concurrent SSE watch streams per verified caller `Ed25519PublicKey` (`503` when exceeded; `#4324`).
    pub max_sse_per_caller: usize,
    /// Maximum concurrent SSE watch streams globally (`503` when exceeded).
    pub max_sse_global: usize,
    /// Per-request handler timeout for non-SSE public routes (never applied to SSE `/watch`).
    pub request_timeout: Duration,
    /// Optional canonical public registry authority (`host` or `host:port`, normalized lowercase
    /// without default `:443`/`:80`). When `Some`, incoming `Host` MUST match and request
    /// signatures are verified strictly against this authority to prevent staging↔prod replay.
    pub public_authority: Option<String>,
}

impl Default for PublicApiConfig {
    fn default() -> Self {
        Self {
            max_nonce_cache_entries: DEFAULT_MAX_NONCE_CACHE_ENTRIES,
            max_nonces_per_caller: DEFAULT_MAX_NONCES_PER_CALLER,
            genesis_rate_window_secs: DEFAULT_GENESIS_RATE_WINDOW_SECS,
            genesis_max_per_ip_per_window: DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW,
            genesis_max_global_per_window: DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW,
            genesis_admission_token: None,
            max_sse_per_pen: DEFAULT_MAX_SSE_PER_PEN,
            max_sse_per_caller: DEFAULT_MAX_SSE_PER_CALLER,
            max_sse_global: DEFAULT_MAX_SSE_GLOBAL,
            request_timeout: DEFAULT_PUBLIC_REQUEST_TIMEOUT,
            public_authority: None,
        }
    }
}

impl fmt::Debug for PublicApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicApiConfig")
            .field("max_nonce_cache_entries", &self.max_nonce_cache_entries)
            .field("max_nonces_per_caller", &self.max_nonces_per_caller)
            .field("genesis_rate_window_secs", &self.genesis_rate_window_secs)
            .field(
                "genesis_max_per_ip_per_window",
                &self.genesis_max_per_ip_per_window,
            )
            .field(
                "genesis_max_global_per_window",
                &self.genesis_max_global_per_window,
            )
            .field(
                "has_genesis_admission_token",
                &self.genesis_admission_token.is_some(),
            )
            .field("max_sse_per_pen", &self.max_sse_per_pen)
            .field("max_sse_per_caller", &self.max_sse_per_caller)
            .field("max_sse_global", &self.max_sse_global)
            .field("request_timeout", &self.request_timeout)
            .field("public_authority", &self.public_authority)
            .finish()
    }
}

/// Shared state mounted into the public `axum` [`Router`].
#[derive(Clone)]
pub struct PublicApiState {
    pub store: Arc<RegistryStore>,
    pub relay_sync: Arc<RelaySyncService>,
    nonce_cache: Arc<NonceCache>,
    genesis_rate_limiter: Arc<GenesisRateLimiter>,
    genesis_admission_token_sha256: Option<[u8; 32]>,
    sse_tracker: Arc<SseConnectionTracker>,
    request_timeout: Duration,
    public_authority: Option<std::result::Result<String, String>>,
    clock: ClockFn,
}

impl fmt::Debug for PublicApiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicApiState")
            .field("store", &self.store)
            .field("relay_sync", &self.relay_sync)
            .field(
                "has_genesis_admission_token",
                &self.genesis_admission_token_sha256.is_some(),
            )
            .field("request_timeout", &self.request_timeout)
            .field("has_public_authority", &self.public_authority.is_some())
            .finish()
    }
}

impl PublicApiState {
    /// Constructs a new [`PublicApiState`] backed by the wall-clock Unix timer and default config.
    pub fn new(store: Arc<RegistryStore>, relay_sync: Arc<RelaySyncService>) -> Self {
        Self::with_config(store, relay_sync, PublicApiConfig::default())
    }

    /// Constructs a [`PublicApiState`] with custom [`PublicApiConfig`] and wall-clock Unix timer.
    pub fn with_config(
        store: Arc<RegistryStore>,
        relay_sync: Arc<RelaySyncService>,
        config: PublicApiConfig,
    ) -> Self {
        Self::with_config_and_clock(store, relay_sync, config, Arc::new(unix_now_secs))
    }

    /// Constructs a [`PublicApiState`] with a custom clock and default config (for deterministic time tests).
    pub fn with_clock(
        store: Arc<RegistryStore>,
        relay_sync: Arc<RelaySyncService>,
        clock: ClockFn,
    ) -> Self {
        Self::with_config_and_clock(store, relay_sync, PublicApiConfig::default(), clock)
    }

    /// Constructs a [`PublicApiState`] with both custom [`PublicApiConfig`] and custom clock.
    pub fn with_config_and_clock(
        store: Arc<RegistryStore>,
        relay_sync: Arc<RelaySyncService>,
        config: PublicApiConfig,
        clock: ClockFn,
    ) -> Self {
        let genesis_admission_token_sha256 = config
            .genesis_admission_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(|t| sha256_bytes(t.as_bytes()));
        let public_authority = config
            .public_authority
            .as_deref()
            .map(|raw| normalize_authority(raw).map_err(|e| e.to_string()));
        Self {
            store,
            relay_sync,
            nonce_cache: Arc::new(NonceCache::new(
                config.max_nonce_cache_entries,
                config.max_nonces_per_caller,
            )),
            genesis_rate_limiter: Arc::new(GenesisRateLimiter::new(
                config.genesis_rate_window_secs,
                config.genesis_max_per_ip_per_window,
                config.genesis_max_global_per_window,
            )),
            genesis_admission_token_sha256,
            sse_tracker: Arc::new(SseConnectionTracker::new(
                config.max_sse_per_pen,
                config.max_sse_per_caller,
                config.max_sse_global,
            )),
            request_timeout: if config.request_timeout.is_zero() {
                DEFAULT_PUBLIC_REQUEST_TIMEOUT
            } else {
                config.request_timeout
            },
            public_authority,
            clock,
        }
    }

    fn now_unix(&self) -> i64 {
        (self.clock)()
    }
}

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
struct IdleTimeoutStream<T> {
    inner: T,
    idle_timeout: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<T> IdleTimeoutStream<T> {
    fn new(inner: T, idle_timeout: Duration) -> Self {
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

async fn request_timeout_middleware(
    State(state): State<PublicApiState>,
    req: Request,
    next: Next,
) -> Response {
    match tokio::time::timeout(state.request_timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => json_no_store(
            StatusCode::REQUEST_TIMEOUT,
            serde_json::json!({ "error": "request timed out" }),
        ),
    }
}

/// Builds the complete public client / `hostd` HTTP [`Router`] with tight per-route body caps
/// (`64 KiB` small JSON/auth/invite/ack/GET routes, `2 MiB` Genesis/entries/equivocation routes)
/// and bounded per-request handler timeouts on non-SSE routes (`#4322 #10`).
pub fn build_public_router(state: PublicApiState) -> Router {
    let non_sse_routes = Router::new()
        .route("/healthz", get(handle_healthz))
        .route(
            "/v2/pens",
            post(handle_create_pen.layer(DefaultBodyLimit::max(MAX_LARGE_BODY_BYTES))),
        )
        .route(
            "/v2/pens/{group_id}/entries",
            post(handle_append_entry.layer(DefaultBodyLimit::max(MAX_LARGE_BODY_BYTES)))
                .get(handle_get_entries),
        )
        .route(
            "/v2/pens/{group_id}/equivocation",
            post(handle_submit_equivocation.layer(DefaultBodyLimit::max(MAX_LARGE_BODY_BYTES))),
        )
        .route(
            "/v2/pens/{group_id}/wraps/{owner_epoch}/{gmk_epoch}/{device_pubkey}",
            get(handle_get_wrap),
        )
        .route(
            "/v2/pens/{group_id}/checkpoints/{blob_hash}",
            get(handle_get_checkpoint),
        )
        .route(
            "/v2/pens/{group_id}/revocation-ack",
            put(handle_put_revocation_ack).post(handle_put_revocation_ack),
        )
        .route(
            "/v2/pens/{group_id}/revocation-acks",
            get(handle_list_revocation_acks),
        )
        .route("/v2/pens/{group_id}/invites", post(handle_register_invite))
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}",
            get(handle_get_invite),
        )
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}/submit",
            post(handle_submit_invite),
        )
        .layer(DefaultBodyLimit::max(MAX_SMALL_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_timeout_middleware,
        ));

    // Long-lived SSE watch stream intentionally omits the non-SSE request timeout middleware.
    let sse_routes = Router::new()
        .route("/v2/pens/{group_id}/watch", get(handle_watch_sse))
        .layer(DefaultBodyLimit::max(MAX_SMALL_BODY_BYTES));

    non_sse_routes.merge(sse_routes).with_state(state)
}

/// Normalizes a registry HTTP authority (`host` or `host:port`):
/// - Rejects CR/LF, internal whitespace, control characters, path/query/userinfo chars, and empty strings
/// - Trims surrounding ASCII spaces and lowercases ASCII
/// - Strips default HTTP/HTTPS ports (`:80` and `:443`)
pub fn normalize_authority(raw: &str) -> Result<String> {
    if raw.contains('\r') || raw.contains('\n') {
        return Err(RegistryError::Unauthorized(
            "authority must not contain newlines".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RegistryError::Unauthorized(
            "authority must not be empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| {
        !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
    }) {
        return Err(RegistryError::Unauthorized(
            "authority contains invalid characters".to_owned(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('[') {
        let Some(end_bracket) = lower.find(']') else {
            return Err(RegistryError::Unauthorized(
                "unterminated IPv6 bracket in authority".to_owned(),
            ));
        };
        let host_part = &lower[..=end_bracket];
        let inner_v6 = &lower[1..end_bracket];
        if inner_v6.parse::<Ipv6Addr>().is_err() {
            return Err(RegistryError::Unauthorized(
                "invalid IPv6 literal in authority".to_owned(),
            ));
        }
        let rest = &lower[end_bracket + 1..];
        if rest.is_empty() {
            return Ok(host_part.to_owned());
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(RegistryError::Unauthorized(
                "invalid suffix after IPv6 literal in authority".to_owned(),
            ));
        };
        let port = parse_authority_port(port_str)?;
        if port == 443 || port == 80 {
            return Ok(host_part.to_owned());
        }
        return Ok(format!("{host_part}:{port}"));
    }

    if lower.contains('[') || lower.contains(']') {
        return Err(RegistryError::Unauthorized(
            "unexpected bracket in authority".to_owned(),
        ));
    }

    let mut parts = lower.split(':');
    let host = parts.next().unwrap_or("");
    let port_opt = parts.next();
    if parts.next().is_some() {
        return Err(RegistryError::Unauthorized(
            "invalid multiple colons in authority".to_owned(),
        ));
    }
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return Err(RegistryError::Unauthorized(
            "invalid host in authority".to_owned(),
        ));
    }

    if let Some(port_str) = port_opt {
        let port = parse_authority_port(port_str)?;
        if port == 443 || port == 80 {
            return Ok(host.to_owned());
        }
        Ok(format!("{host}:{port}"))
    } else {
        Ok(host.to_owned())
    }
}

fn parse_authority_port(port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RegistryError::Unauthorized(
            "invalid port in authority".to_owned(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| RegistryError::Unauthorized("invalid port number in authority".to_owned()))?;
    if port == 0 {
        return Err(RegistryError::Unauthorized(
            "port 0 is invalid in authority".to_owned(),
        ));
    }
    Ok(port)
}

/// Signed request proof headers attached to authenticated public HTTP requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAuthHeaders {
    pub pubkey_hex: String,
    pub timestamp: i64,
    pub nonce_hex: String,
    pub signature_hex: String,
}

/// Computes the canonical signing transcript for a public HTTP request proof,
/// covering the normalized registry authority AND full path+query string (`#4322`).
pub fn canonical_request_auth_message(
    authority: &str,
    method: &str,
    path_and_query: &str,
    timestamp_unix: i64,
    nonce_hex: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash_hex = hex::encode(blake3::hash(body).as_bytes());
    format!(
        "{REQUEST_AUTH_DOMAIN}\n{authority}\n{method}\n{path_and_query}\n{timestamp_unix}\n{nonce_hex}\n{body_hash_hex}\n"
    )
    .into_bytes()
}

/// Signs a public HTTP request with `sk` covering `authority` and full `path_and_query`,
/// returning the headers to attach.
pub fn sign_request_auth(
    sk: &Ed25519SecretKey,
    authority: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    timestamp_unix: i64,
    nonce_hex: impl Into<String>,
) -> RequestAuthHeaders {
    let nonce_hex = nonce_hex.into();
    let normalized_authority =
        normalize_authority(authority).unwrap_or_else(|_| authority.to_owned());
    let msg = canonical_request_auth_message(
        &normalized_authority,
        method,
        path_and_query,
        timestamp_unix,
        &nonce_hex,
        body,
    );
    let sig = sk.sign(&msg);
    RequestAuthHeaders {
        pubkey_hex: sk.public_key().to_hex(),
        timestamp: timestamp_unix,
        nonce_hex,
        signature_hex: hex::encode(sig.as_bytes()),
    }
}

/// Normalizes a client IP for per-IP Genesis rate-limit bucketing (`#4322 #10`):
/// - IPv4 -> exact `/32`
/// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> IPv4 `/32`
/// - IPv6 -> `/64` prefix mask (prevents trivial `/64` host-ID rotation bypass)
pub fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return IpAddr::V4(mapped);
            }
            let segs = v6.segments();
            IpAddr::V6(Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0))
        }
    }
}

/// Concurrent SSE `/watch` stream cap tracker (per-pen, per-caller, and global) with RAII slot
/// release (`#4322 #10`, `#4324`).
struct SseConnectionTracker {
    max_per_pen: usize,
    max_per_caller: usize,
    max_global: usize,
    inner: Mutex<SseTrackerState>,
}

struct SseTrackerState {
    global: usize,
    per_pen: HashMap<GroupId, usize>,
    per_caller: HashMap<Ed25519PublicKey, usize>,
}

struct SseConnectionGuard {
    tracker: Arc<SseConnectionTracker>,
    group_id: GroupId,
    caller: Ed25519PublicKey,
}

impl Drop for SseConnectionGuard {
    fn drop(&mut self) {
        let mut guard = self.tracker.inner.lock().expect("sse tracker lock poisoned");
        guard.global = guard.global.saturating_sub(1);
        if let Some(cnt) = guard.per_pen.get_mut(&self.group_id) {
            if *cnt <= 1 {
                guard.per_pen.remove(&self.group_id);
            } else {
                *cnt -= 1;
            }
        }
        if let Some(cnt) = guard.per_caller.get_mut(&self.caller) {
            if *cnt <= 1 {
                guard.per_caller.remove(&self.caller);
            } else {
                *cnt -= 1;
            }
        }
    }
}

impl SseConnectionTracker {
    fn new(max_per_pen: usize, max_per_caller: usize, max_global: usize) -> Self {
        Self {
            max_per_pen: max_per_pen.max(1),
            max_per_caller: max_per_caller.max(1),
            max_global: max_global.max(1),
            inner: Mutex::new(SseTrackerState {
                global: 0,
                per_pen: HashMap::new(),
                per_caller: HashMap::new(),
            }),
        }
    }

    fn try_acquire(
        self: &Arc<Self>,
        group_id: GroupId,
        caller: Ed25519PublicKey,
    ) -> Result<SseConnectionGuard> {
        let mut guard = self.inner.lock().expect("sse tracker lock poisoned");
        if guard.global >= self.max_global {
            return Err(RegistryError::ServiceUnavailable(
                "global SSE watch stream limit reached; retry shortly".to_owned(),
            ));
        }
        let pen_cnt = guard.per_pen.get(&group_id).copied().unwrap_or(0);
        if pen_cnt >= self.max_per_pen {
            return Err(RegistryError::ServiceUnavailable(
                "per-pen SSE watch stream limit reached; retry shortly".to_owned(),
            ));
        }
        let caller_cnt = guard.per_caller.get(&caller).copied().unwrap_or(0);
        if caller_cnt >= self.max_per_caller {
            return Err(RegistryError::ServiceUnavailable(
                "per-caller SSE watch stream limit reached; retry shortly".to_owned(),
            ));
        }
        guard.global += 1;
        *guard.per_pen.entry(group_id).or_insert(0) += 1;
        *guard.per_caller.entry(caller).or_insert(0) += 1;
        Ok(SseConnectionGuard {
            tracker: Arc::clone(self),
            group_id,
            caller,
        })
    }
}

/// Bounded fail-closed replay-protection nonce cache for Ed25519 request proofs.
///
/// Never evicts unexpired nonces; enforces both per-caller and global active caps and
/// fails closed with `503 Service Unavailable` when capacity is saturated.
struct NonceCache {
    max_global: usize,
    max_per_caller: usize,
    inner: Mutex<NonceCacheInner>,
}

struct NonceCacheInner {
    seen: HashMap<([u8; 32], String), i64>,
    per_caller: HashMap<[u8; 32], usize>,
    order: VecDeque<(([u8; 32], String), i64)>,
}

impl NonceCacheInner {
    fn decrement_caller(&mut self, pubkey: [u8; 32]) {
        if let Some(cnt) = self.per_caller.get_mut(&pubkey) {
            if *cnt <= 1 {
                self.per_caller.remove(&pubkey);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn prune_front_expired(&mut self, expiry_cutoff: i64) {
        while let Some((_, ts)) = self.order.front() {
            if *ts < expiry_cutoff {
                if let Some((old_key, _)) = self.order.pop_front()
                    && self.seen.remove(&old_key).is_some()
                {
                    self.decrement_caller(old_key.0);
                }
            } else {
                break;
            }
        }
    }

    fn prune_all_expired(&mut self, expiry_cutoff: i64) {
        let mut retained_order = VecDeque::with_capacity(self.order.len());
        while let Some((k, ts)) = self.order.pop_front() {
            if ts < expiry_cutoff {
                if self.seen.remove(&k).is_some() {
                    self.decrement_caller(k.0);
                }
            } else if self.seen.contains_key(&k) {
                retained_order.push_back((k, ts));
            }
        }
        self.order = retained_order;
    }
}

impl NonceCache {
    fn new(max_global: usize, max_per_caller: usize) -> Self {
        Self {
            max_global: max_global.max(1),
            max_per_caller: max_per_caller.max(1),
            inner: Mutex::new(NonceCacheInner {
                seen: HashMap::new(),
                per_caller: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn check_and_insert(&self, pubkey: [u8; 32], nonce: String, now_unix: i64) -> Result<()> {
        let mut guard = self.inner.lock().expect("nonce cache lock poisoned");
        let expiry_cutoff = now_unix.saturating_sub(MAX_REQUEST_CLOCK_SKEW_SECS * 2 + 30);
        guard.prune_front_expired(expiry_cutoff);

        let key = (pubkey, nonce);
        if guard.seen.contains_key(&key) {
            return Err(RegistryError::Unauthorized(
                "replayed request auth nonce".to_owned(),
            ));
        }

        let caller_count = guard.per_caller.get(&pubkey).copied().unwrap_or(0);
        if caller_count >= self.max_per_caller || guard.seen.len() >= self.max_global {
            // Sweep any out-of-order expired entries before failing closed.
            guard.prune_all_expired(expiry_cutoff);
            let caller_count = guard.per_caller.get(&pubkey).copied().unwrap_or(0);
            if caller_count >= self.max_per_caller {
                return Err(RegistryError::ServiceUnavailable(
                    "per-caller request nonce quota exhausted; retry shortly".to_owned(),
                ));
            }
            if guard.seen.len() >= self.max_global {
                return Err(RegistryError::ServiceUnavailable(
                    "request nonce cache full; retry shortly".to_owned(),
                ));
            }
        }

        guard.seen.insert(key.clone(), now_unix);
        *guard.per_caller.entry(pubkey).or_insert(0) += 1;
        guard.order.push_back((key, now_unix));
        Ok(())
    }
}

/// Sliding-window per-IP and global rate limiter for `POST /v2/pens` Genesis submissions.
struct GenesisRateLimiter {
    window_secs: i64,
    max_per_ip: usize,
    max_global: usize,
    inner: Mutex<GenesisRateState>,
}

struct GenesisRateState {
    global: VecDeque<i64>,
    per_ip: HashMap<IpAddr, VecDeque<i64>>,
}

impl GenesisRateLimiter {
    fn new(window_secs: i64, max_per_ip: usize, max_global: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_per_ip,
            max_global,
            inner: Mutex::new(GenesisRateState {
                global: VecDeque::new(),
                per_ip: HashMap::new(),
            }),
        }
    }

    fn check_and_record(&self, ip: IpAddr, now_unix: i64) -> Result<()> {
        if self.max_per_ip == 0 && self.max_global == 0 {
            return Ok(());
        }
        let ip = normalize_rate_limit_ip(ip);
        let mut guard = self.inner.lock().expect("genesis rate limiter lock poisoned");
        let cutoff = now_unix.saturating_sub(self.window_secs);

        while let Some(&ts) = guard.global.front() {
            if ts <= cutoff {
                guard.global.pop_front();
            } else {
                break;
            }
        }
        if self.max_global > 0 && guard.global.len() >= self.max_global {
            return Err(RegistryError::TooManyRequests(
                "global Genesis creation rate limit exceeded; retry later".to_owned(),
            ));
        }

        if self.max_per_ip > 0 {
            // Bound tracked IP map size by periodically pruning idle IP buckets.
            if guard.per_ip.len() > 4_096 {
                guard.per_ip.retain(|_, q| {
                    while let Some(&ts) = q.front() {
                        if ts <= cutoff {
                            q.pop_front();
                        } else {
                            break;
                        }
                    }
                    !q.is_empty()
                });
            }
            let ip_q = guard.per_ip.entry(ip).or_default();
            while let Some(&ts) = ip_q.front() {
                if ts <= cutoff {
                    ip_q.pop_front();
                } else {
                    break;
                }
            }
            if ip_q.len() >= self.max_per_ip {
                return Err(RegistryError::TooManyRequests(
                    "per-IP Genesis creation rate limit exceeded; retry later".to_owned(),
                ));
            }
            ip_q.push_back(now_unix);
        }

        if self.max_global > 0 {
            guard.global.push_back(now_unix);
        }
        Ok(())
    }
}

/// Optional peer IP extracted from `ConnectInfo<SocketAddr>` (defaults to `0.0.0.0` in tests
/// mounted without `into_make_service_with_connect_info`).
struct PeerIp(IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for PeerIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> std::result::Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<PublicConnectInfo>>()
            .map(|ci| ci.0.0.ip())
            .or_else(|| {
                parts
                    .extensions
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|ci| ci.0.ip())
            })
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        Ok(Self(ip))
    }
}

/// Cryptographically verified Ed25519 request proof whose single-use nonce has NOT yet been
/// committed to [`NonceCache`]. Callers MUST authorize membership/pen existence BEFORE calling
/// [`record_request_nonce`].
struct VerifiedRequestAuth {
    caller: Ed25519PublicKey,
    nonce: String,
    now_unix: i64,
}

fn extract_request_authority(headers: &HeaderMap, uri: &Uri) -> Result<String> {
    let mut host_values = headers.get_all(header::HOST).iter();
    let host_from_header = match (host_values.next(), host_values.next()) {
        (Some(val), None) => {
            let s = val.to_str().map_err(|_| {
                RegistryError::Unauthorized("invalid UTF-8 in Host header".to_owned())
            })?;
            Some(normalize_authority(s)?)
        }
        (Some(_), Some(_)) => {
            return Err(RegistryError::Unauthorized(
                "duplicate Host headers are not permitted".to_owned(),
            ));
        }
        (None, _) => None,
    };

    let host_from_uri = match uri.authority() {
        Some(auth) => Some(normalize_authority(auth.as_str())?),
        None => None,
    };

    match (host_from_header, host_from_uri) {
        (Some(hdr), Some(u)) => {
            if hdr != u {
                return Err(RegistryError::Unauthorized(
                    "Host header does not match request URI authority".to_owned(),
                ));
            }
            Ok(hdr)
        }
        (Some(hdr), None) => Ok(hdr),
        (None, Some(u)) => Ok(u),
        (None, None) => Err(RegistryError::Unauthorized(
            "missing Host header / request authority".to_owned(),
        )),
    }
}

fn verify_request_signature(
    state: &PublicApiState,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    body: &[u8],
) -> Result<VerifiedRequestAuth> {
    let req_authority = extract_request_authority(headers, uri)?;
    let signed_authority = match &state.public_authority {
        Some(Ok(expected)) => {
            if req_authority != *expected {
                return Err(RegistryError::Unauthorized(
                    "request Host does not match configured registry authority".to_owned(),
                ));
            }
            expected.as_str()
        }
        Some(Err(_)) => {
            return Err(RegistryError::Unauthorized(
                "registry public_authority is misconfigured".to_owned(),
            ));
        }
        None => req_authority.as_str(),
    };

    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());

    let pk_hex = header_str(headers, HEADER_PUBKEY)?;
    let ts_str = header_str(headers, HEADER_TIMESTAMP)?;
    let nonce_hex = header_str(headers, HEADER_NONCE)?;
    let sig_hex = header_str(headers, HEADER_SIGNATURE)?;

    let pk_bytes = decode_lower_hex_fixed::<32>(pk_hex, HEADER_PUBKEY)
        .map_err(|e| RegistryError::Unauthorized(e.to_string()))?;
    let sig_bytes = decode_lower_hex_fixed::<64>(sig_hex, HEADER_SIGNATURE)
        .map_err(|e| RegistryError::Unauthorized(e.to_string()))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| RegistryError::Unauthorized("invalid x-hogman-timestamp".to_owned()))?;
    validate_nonce_hex(nonce_hex)?;

    let now = state.now_unix();
    if now.abs_diff(ts) > MAX_REQUEST_CLOCK_SKEW_SECS as u64 {
        return Err(RegistryError::Unauthorized(
            "request timestamp outside allowed ±120s skew window".to_owned(),
        ));
    }

    let pubkey = Ed25519PublicKey(pk_bytes);
    let sig = Ed25519Signature(sig_bytes);
    let msg = canonical_request_auth_message(
        signed_authority,
        method.as_str(),
        path_and_query,
        ts,
        nonce_hex,
        body,
    );
    pubkey
        .verify_strict(&msg, &sig)
        .map_err(|_| RegistryError::Unauthorized("invalid Ed25519 request proof signature".to_owned()))?;

    Ok(VerifiedRequestAuth {
        caller: pubkey,
        nonce: nonce_hex.to_owned(),
        now_unix: now,
    })
}

fn record_request_nonce(state: &PublicApiState, auth: &VerifiedRequestAuth) -> Result<()> {
    state
        .nonce_cache
        .check_and_insert(*auth.caller.as_bytes(), auth.nonce.clone(), auth.now_unix)
}

fn verify_genesis_admission_token(state: &PublicApiState, headers: &HeaderMap) -> Result<()> {
    let Some(expected_sha256) = state.genesis_admission_token_sha256 else {
        return Ok(());
    };
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            RegistryError::Unauthorized("missing Genesis admission Bearer token".to_owned())
        })?;
    let mut parts = auth.split_ascii_whitespace();
    let (Some(scheme), Some(tok), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(RegistryError::Unauthorized(
            "invalid Authorization header for Genesis admission".to_owned(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(RegistryError::Unauthorized(
            "Genesis admission requires Authorization: Bearer <token>".to_owned(),
        ));
    }
    let got_sha256 = sha256_bytes(tok.as_bytes());
    if !bool::from(got_sha256.ct_eq(&expected_sha256)) {
        return Err(RegistryError::Unauthorized(
            "invalid Genesis admission Bearer token".to_owned(),
        ));
    }
    Ok(())
}

fn validate_since_seq(since_seq: Option<u64>) -> Result<Option<u64>> {
    if let Some(s) = since_seq
        && s > i64::MAX as u64
    {
        return Err(RegistryError::BadRequest(
            "since_seq exceeds maximum supported value (i64::MAX)".to_owned(),
        ));
    }
    Ok(since_seq)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str> {
    headers
        .get(name)
        .ok_or_else(|| RegistryError::Unauthorized(format!("missing header {name}")))?
        .to_str()
        .map_err(|_| RegistryError::Unauthorized(format!("invalid UTF-8 in header {name}")))
}

fn validate_nonce_hex(nonce: &str) -> Result<()> {
    let len = nonce.len();
    if !(16..=64).contains(&len)
        || !nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RegistryError::Unauthorized(
            "x-hogman-nonce must be 16..=64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

// ---- Wire request & response structs ----

/// Request body for `POST /v2/pens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePenRequest {
    pub entry_cbor_hex: String,
    #[serde(default)]
    pub wraps: Vec<WrapUpload>,
}

/// Request body for `POST /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendEntryRequest {
    pub entry_cbor_hex: String,
    #[serde(default)]
    pub checkpoint_blob_cbor_hex: Option<String>,
    #[serde(default)]
    pub wraps: Vec<WrapUpload>,
}

/// Request body for `POST /v2/pens/{group_id}/equivocation`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitEquivocationRequest {
    pub entry_cbor_hex: String,
}

/// Success response for `POST /v2/pens` and `POST /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitResponse {
    pub group_id: String,
    pub seq: u64,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub gmk_epoch: u64,
    pub entry_hash: String,
    pub plan_tier: PlanTier,
    pub pinned_relay_url: String,
    pub allowed_relay_urls: Vec<String>,
}

/// Query string parameters for `GET /v2/pens/{group_id}/watch`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SinceSeqQuery {
    #[serde(default)]
    pub since_seq: Option<u64>,
}

/// Query string parameters for paginated `GET /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EntriesQuery {
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Request body for `POST /v2/pens/{group_id}/invites`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterInviteRequest {
    pub invite_id: String,
    pub submit_token_hash: String,
    pub ttl_secs: u64,
}

/// Optional JSON wrapper accepted on `PUT /v2/pens/{group_id}/revocation-ack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonRevocationAckBody {
    ack_cbor_hex: String,
}

/// Optional JSON wrapper accepted on `POST /v2/pens/{group_id}/invites/{invite_id}/submit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonInviteSubmitBody {
    submission_cbor_hex: String,
}

// ---- Handlers ----

async fn handle_healthz() -> Response {
    json_no_store(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "version": CRATE_VERSION }),
    )
}

async fn handle_create_pen(
    State(state): State<PublicApiState>,
    PeerIp(peer_ip): PeerIp,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = verify_genesis_admission_token(&state, &headers) {
        return error_response(err);
    }

    let auth = match verify_request_signature(&state, &headers, &Method::POST, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };

    let req: CreatePenRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => return error_response(RegistryError::BadRequest(format!("invalid JSON: {err}"))),
    };
    let entry_bytes = match hex::decode(&req.entry_cbor_hex) {
        Ok(b) => b,
        Err(err) => {
            return error_response(RegistryError::BadRequest(format!(
                "invalid entry_cbor_hex: {err}"
            )));
        }
    };
    let entry = match SignedLogEntry::from_canonical_cbor(&entry_bytes) {
        Ok(e) => e,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };
    match &entry.body.op {
        LogOp::Genesis(g) if g.pk_owner == auth.caller && entry.body.author == auth.caller => {}
        LogOp::Genesis(_) => {
            return error_response(RegistryError::Forbidden(
                "Genesis must be submitted by authenticated pk_owner".to_owned(),
            ));
        }
        _ => {
            return error_response(RegistryError::BadRequest(
                "POST /v2/pens requires a Genesis entry".to_owned(),
            ));
        }
    }

    // Validate Genesis & wraps with StrictV2Verifier BEFORE rate-limit accounting, write_gates,
    // or NonceCache so unauthenticated junk or invalid Genesis requests can NEVER consume the
    // global/per-IP Genesis rate-limit cap, leak write_gates entries, or pollute nonces (#4322 #10).
    if let Err(err) = state.store.validate_genesis_submission(&entry, &req.wraps) {
        return error_response(err);
    }
    if let Err(err) = state
        .genesis_rate_limiter
        .check_and_record(peer_ip, state.now_unix())
    {
        return error_response(err);
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let group_id = entry.body.group_id;
    let _lane = match state
        .store
        .acquire_write_lane(group_id, WritePriority::OwnerOrRecovery)
        .await
    {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    let outcome = match state.store.create_pen(entry, &req.wraps, state.now_unix()) {
        Ok(o) => o,
        Err(err) => return error_response(err),
    };

    if let Some(ref delta) = outcome.relay_delta {
        state.relay_sync.push_delta(delta).await;
    }

    json_no_store(
        StatusCode::CREATED,
        CommitResponse {
            group_id: outcome.group_id.to_hex(),
            seq: outcome.seq,
            owner_epoch: outcome.owner_epoch,
            recovery_epoch: outcome.recovery_epoch,
            gmk_epoch: outcome.gmk_epoch,
            entry_hash: outcome.entry_hash.to_hex(),
            plan_tier: outcome.plan_tier,
            pinned_relay_url: outcome.pinned_relay_url,
            allowed_relay_urls: outcome.allowed_relay_urls,
        },
    )
}

async fn handle_append_entry(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::POST, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };

    // Authorize pen existence & caller membership BEFORE recording a nonce or parsing CBOR.
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.is_recovery && !role.can_submit_standard_entry() {
        return error_response(RegistryError::Forbidden(
            "caller is not an active device, pk_owner, or pk_recovery of this pen".to_owned(),
        ));
    }

    let req: AppendEntryRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => return error_response(RegistryError::BadRequest(format!("invalid JSON: {err}"))),
    };
    let entry_bytes = match hex::decode(&req.entry_cbor_hex) {
        Ok(b) => b,
        Err(err) => {
            return error_response(RegistryError::BadRequest(format!(
                "invalid entry_cbor_hex: {err}"
            )));
        }
    };
    let entry = match SignedLogEntry::from_canonical_cbor(&entry_bytes) {
        Ok(e) => e,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };
    if entry.body.author != auth.caller {
        return error_response(RegistryError::Forbidden(
            "entry author must match authenticated caller".to_owned(),
        ));
    }

    let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));
    let priority = if is_rotate_owner {
        if !role.is_recovery {
            return error_response(RegistryError::Forbidden(
                "RotateOwner requires authenticated pk_recovery".to_owned(),
            ));
        }
        WritePriority::OwnerOrRecovery
    } else {
        if !role.can_submit_standard_entry() {
            return error_response(RegistryError::Forbidden(
                "caller is not an active device or pk_owner of this pen".to_owned(),
            ));
        }
        if role.is_owner {
            WritePriority::OwnerOrRecovery
        } else {
            WritePriority::Standard
        }
    };

    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let cp_blob = match req.checkpoint_blob_cbor_hex {
        Some(ref hex_str) => {
            let raw = match hex::decode(hex_str) {
                Ok(b) => b,
                Err(err) => {
                    return error_response(RegistryError::BadRequest(format!(
                        "invalid checkpoint_blob_cbor_hex: {err}"
                    )));
                }
            };
            match CheckpointBlob::from_canonical_cbor(&raw) {
                Ok(b) => Some(b),
                Err(err) => return error_response(RegistryError::Dag(err)),
            }
        }
        None => None,
    };

    let _lane = match state.store.acquire_write_lane(group_id, priority).await {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    let outcome = match state
        .store
        .append_entry(group_id, entry, cp_blob, &req.wraps, state.now_unix())
    {
        Ok(o) => o,
        Err(RegistryError::EquivocationFrozen {
            owner_epoch,
            equiv_seq,
            relay_delta,
            ns1_notice,
        }) => {
            state.relay_sync.push_delta(&relay_delta).await;
            state.relay_sync.fire_ns1_revokes(vec![*ns1_notice]).await;
            return json_no_store(
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": "equivocation detected; pen frozen pending RotateOwner",
                    "frozen": true,
                    "owner_epoch": owner_epoch,
                    "equiv_seq": equiv_seq,
                }),
            );
        }
        Err(err) => return error_response(err),
    };

    if let Some(ref delta) = outcome.relay_delta {
        state.relay_sync.push_delta(delta).await;
    }
    if !outcome.ns1_notices.is_empty() {
        state.relay_sync.fire_ns1_revokes(outcome.ns1_notices).await;
    }

    json_no_store(
        StatusCode::CREATED,
        CommitResponse {
            group_id: outcome.group_id.to_hex(),
            seq: outcome.seq,
            owner_epoch: outcome.owner_epoch,
            recovery_epoch: outcome.recovery_epoch,
            gmk_epoch: outcome.gmk_epoch,
            entry_hash: outcome.entry_hash.to_hex(),
            plan_tier: outcome.plan_tier,
            pinned_relay_url: outcome.pinned_relay_url,
            allowed_relay_urls: outcome.allowed_relay_urls,
        },
    )
}

async fn handle_submit_equivocation(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::POST, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.can_report_equivocation() {
        return error_response(RegistryError::Forbidden(
            "only active pen members, pk_owner, or pk_recovery may submit equivocation evidence"
                .to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let cbor_bytes = match extract_cbor_or_json_hex::<SubmitEquivocationRequest, _>(
        &headers,
        &body,
        |j| j.entry_cbor_hex,
    ) {
        Ok(b) => b,
        Err(err) => return error_response(err),
    };
    let candidate = match SignedLogEntry::from_canonical_cbor(&cbor_bytes) {
        Ok(e) => e,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };

    let priority = if role.is_owner || role.is_recovery {
        WritePriority::OwnerOrRecovery
    } else {
        WritePriority::Standard
    };
    let _lane = match state.store.acquire_write_lane(group_id, priority).await {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    match state.store.observe_equivocation(group_id, candidate) {
        Ok((EquivocationOutcome::Frozen { owner_epoch, seq }, relay_delta, ns1_notice)) => {
            if let Some(ref delta) = relay_delta {
                state.relay_sync.push_delta(delta).await;
            }
            if let Some(notice) = ns1_notice {
                state.relay_sync.fire_ns1_revokes(vec![notice]).await;
            }
            json_no_store(
                StatusCode::OK,
                serde_json::json!({
                    "outcome": "frozen",
                    "frozen": true,
                    "owner_epoch": owner_epoch,
                    "equiv_seq": seq,
                }),
            )
        }
        Ok((EquivocationOutcome::Identical, _, _)) => json_no_store(
            StatusCode::OK,
            serde_json::json!({
                "outcome": "identical",
                "frozen": false,
            }),
        ),
        Ok((
            EquivocationOutcome::IgnoredRetiredEpoch {
                retired_owner_epoch,
                seq,
            },
            _,
            _,
        )) => json_no_store(
            StatusCode::OK,
            serde_json::json!({
                "outcome": "ignored_retired_epoch",
                "frozen": false,
                "retired_owner_epoch": retired_owner_epoch,
                "seq": seq,
            }),
        ),
        Err(err) => error_response(err),
    }
}

async fn handle_get_entries(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    Query(query): Query<EntriesQuery>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let since_seq = match validate_since_seq(query.since_seq) {
        Ok(s) => s.unwrap_or(0),
        Err(err) => return error_response(err),
    };
    if let Some(0) = query.limit {
        return error_response(RegistryError::BadRequest(
            "limit must be at least 1".to_owned(),
        ));
    }
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.can_read_pen() {
        return error_response(RegistryError::Forbidden(
            "caller is not an active member, owner, or recovery key of this pen".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state
        .store
        .get_active_entries_paginated(group_id, since_seq, query.limit)
    {
        Ok(snap) => json_no_store(StatusCode::OK, snap),
        Err(err) => error_response(err),
    }
}

async fn handle_get_wrap(
    State(state): State<PublicApiState>,
    Path((group_id_hex, owner_epoch, gmk_epoch, device_pubkey_hex)): Path<(
        String,
        u64,
        u64,
        String,
    )>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let target_device = match decode_lower_hex_fixed::<32>(&device_pubkey_hex, "device_pubkey") {
        Ok(b) => Ed25519PublicKey(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    // Strictly allow a device to fetch ONLY its own 1.15 KB WrappedGmk blob while active & unfrozen!
    if !role.is_active_device || role.is_frozen || auth.caller != target_device {
        return error_response(RegistryError::Forbidden(
            "devices may fetch ONLY their own WrappedGmk blob while active".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let key = WrapBlobKey::new(group_id, owner_epoch, gmk_epoch, target_device);
    match state.store.get_wrap_blob(key) {
        Ok(bytes) => cbor_no_store(StatusCode::OK, bytes),
        Err(err) => error_response(err),
    }
}

async fn handle_get_checkpoint(
    State(state): State<PublicApiState>,
    Path((group_id_hex, blob_hash_hex)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let blob_hash = match decode_lower_hex_fixed::<32>(&blob_hash_hex, "blob_hash") {
        Ok(b) => EntryHash(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.can_read_pen() {
        return error_response(RegistryError::Forbidden(
            "caller is not authorized to read checkpoints for this pen".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state.store.get_checkpoint_blob(group_id, blob_hash) {
        Ok(bytes) => cbor_no_store(StatusCode::OK, bytes),
        Err(err) => error_response(err),
    }
}

async fn handle_put_revocation_ack(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &method, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.is_active_host || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "RevocationAck signer is not an active host of this pen".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let cbor_bytes = match extract_cbor_or_json_hex::<JsonRevocationAckBody, _>(&headers, &body, |j| {
        j.ack_cbor_hex
    }) {
        Ok(b) => b,
        Err(err) => return error_response(err),
    };
    let ack = match RevocationAck::from_canonical_cbor(&cbor_bytes) {
        Ok(a) => a,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };
    if ack.body.host_pubkey != auth.caller {
        return error_response(RegistryError::Forbidden(
            "RevocationAck host_pubkey must match authenticated caller".to_owned(),
        ));
    }

    match state
        .store
        .put_revocation_ack(group_id, &ack, state.now_unix())
    {
        Ok(()) => json_no_store(
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "host_pubkey": ack.body.host_pubkey.to_hex(),
                "owner_epoch": ack.body.owner_epoch,
                "acked_seq": ack.body.acked_seq,
            }),
        ),
        Err(err) => error_response(err),
    }
}

async fn handle_list_revocation_acks(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if (!role.is_owner && !role.is_active_host) || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "only pk_owner or active hosts may list revocation acks".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state.store.list_revocation_acks(group_id) {
        Ok(acks) => json_no_store(StatusCode::OK, serde_json::json!({ "acks": acks })),
        Err(err) => error_response(err),
    }
}

async fn handle_register_invite(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::POST, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.is_owner || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "only active pk_owner may register invites".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let req: RegisterInviteRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => return error_response(RegistryError::BadRequest(format!("invalid JSON: {err}"))),
    };
    let invite_id = match decode_lower_hex_fixed::<16>(&req.invite_id, "invite_id") {
        Ok(b) => InviteId(b),
        Err(err) => return error_response(err),
    };
    let token_hash = match decode_lower_hex_fixed::<32>(&req.submit_token_hash, "submit_token_hash")
    {
        Ok(b) => SubmitTokenHash(b),
        Err(err) => return error_response(err),
    };

    match state
        .store
        .register_invite(group_id, invite_id, token_hash, req.ttl_secs, state.now_unix())
    {
        Ok(expires_at) => json_no_store(
            StatusCode::CREATED,
            serde_json::json!({
                "ok": true,
                "invite_id": req.invite_id,
                "expires_at": expires_at,
            }),
        ),
        Err(err) => error_response(err),
    }
}

async fn handle_get_invite(
    State(state): State<PublicApiState>,
    Path((group_id_hex, invite_id_hex)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let invite_id = match decode_lower_hex_fixed::<16>(&invite_id_hex, "invite_id") {
        Ok(b) => InviteId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.is_owner || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "only active pk_owner may inspect pending invites".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state.store.get_invite(group_id, invite_id) {
        Ok(view) => json_no_store(StatusCode::OK, view),
        Err(err) => error_response(err),
    }
}

async fn handle_submit_invite(
    State(state): State<PublicApiState>,
    Path((group_id_hex, invite_id_hex)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let invite_id = match decode_lower_hex_fixed::<16>(&invite_id_hex, "invite_id") {
        Ok(b) => InviteId(b),
        Err(err) => return error_response(err),
    };

    // Extract Step-2 submit_token from Authorization: Bearer <hex64> or X-Hogman-Submit-Token.
    let token_hex = match extract_submit_token_hex(&headers) {
        Ok(h) => h,
        Err(err) => return error_response(err),
    };
    let token_bytes = match decode_lower_hex_fixed::<32>(token_hex, "submit_token") {
        Ok(b) => b,
        Err(err) => return error_response(RegistryError::Unauthorized(err.to_string())),
    };
    let submit_token = SubmitToken::from_bytes(token_bytes);

    let cbor_bytes =
        match extract_cbor_or_json_hex::<JsonInviteSubmitBody, _>(&headers, &body, |j| {
            j.submission_cbor_hex
        }) {
            Ok(b) => b,
            Err(err) => return error_response(err),
        };
    let submission = match InviteSubmission::from_canonical_cbor(&cbor_bytes) {
        Ok(s) => s,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };

    match state
        .store
        .submit_invite(group_id, invite_id, &submit_token, &submission, state.now_unix())
    {
        Ok(()) => json_no_store(StatusCode::OK, serde_json::json!({ "ok": true })),
        Err(err) => error_response(err),
    }
}

struct SseWatchStreamState {
    store: Arc<RegistryStore>,
    group_id: GroupId,
    caller: Ed25519PublicKey,
    backlog_q: VecDeque<crate::store::WatchEvent>,
    rx: tokio::sync::broadcast::Receiver<crate::store::WatchEvent>,
    auth_rx: tokio::sync::watch::Receiver<u64>,
    _sse_guard: SseConnectionGuard,
    closing: bool,
}

async fn handle_watch_sse(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    Query(query): Query<SinceSeqQuery>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let since_seq = match validate_since_seq(query.since_seq) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.can_read_pen() {
        return error_response(RegistryError::Forbidden(
            "caller is not authorized to watch this pen".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let sse_guard = match state.sse_tracker.try_acquire(group_id, auth.caller) {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    let (backlog, rx, auth_rx) = match state.store.subscribe_watch_with_auth(group_id, since_seq) {
        Ok(triple) => triple,
        Err(err) => return error_response(err),
    };

    let initial = SseWatchStreamState {
        store: state.store.clone(),
        group_id,
        caller: auth.caller,
        backlog_q: backlog.into_iter().collect(),
        rx,
        auth_rx,
        _sse_guard: sse_guard,
        closing: false,
    };

    let live_stream = stream::unfold(initial, |mut st| async move {
        if st.closing {
            return None;
        }
        let is_still_authorized = |s: &SseWatchStreamState| {
            s.store
                .inspect_caller_role(s.group_id, &s.caller)
                .is_ok_and(|r| r.can_read_pen())
        };

        while let Some(ev) = st.backlog_q.pop_front() {
            if !is_still_authorized(&st) {
                return None;
            }
            if let Ok(data) = serde_json::to_string(&ev) {
                return Some((
                    Ok::<Event, Infallible>(Event::default().event("log_entry").data(data)),
                    st,
                ));
            }
        }

        loop {
            if !is_still_authorized(&st) {
                return None;
            }
            tokio::select! {
                biased;
                changed = st.auth_rx.changed() => {
                    if changed.is_err() || !is_still_authorized(&st) {
                        return None;
                    }
                }
                recv = st.rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            if !is_still_authorized(&st) {
                                return None;
                            }
                            if let Ok(data) = serde_json::to_string(&ev) {
                                return Some((
                                    Ok::<Event, Infallible>(Event::default().event("log_entry").data(data)),
                                    st,
                                ));
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            if !is_still_authorized(&st) {
                                return None;
                            }
                            // NEVER silently drop missed entries (#4322 #4): emit an explicit
                            // `resync` event and immediately terminate the SSE stream so any
                            // subscriber reconnects and refetches via `GET /entries?since_seq=...`.
                            let data = serde_json::json!({
                                "missed": skipped,
                                "reason": "lagged",
                            })
                            .to_string();
                            st.closing = true;
                            return Some((
                                Ok::<Event, Infallible>(Event::default().event("resync").data(data)),
                                st,
                            ));
                        }
                        Err(RecvError::Closed) => return None,
                    }
                }
            }
        }
    });

    let boxed: std::pin::Pin<Box<dyn Stream<Item = std::result::Result<Event, Infallible>> + Send>> =
        Box::pin(live_stream);

    let sse = Sse::new(boxed).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    );
    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

// ---- Encoding & Error Helpers ----

fn extract_submit_token_hex(headers: &HeaderMap) -> Result<&str> {
    if let Some(val) = headers.get(HEADER_SUBMIT_TOKEN) {
        return val
            .to_str()
            .map_err(|_| RegistryError::Unauthorized("invalid X-Hogman-Submit-Token".to_owned()));
    }
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        let s = auth
            .to_str()
            .map_err(|_| RegistryError::Unauthorized("invalid Authorization header".to_owned()))?;
        let mut parts = s.split_ascii_whitespace();
        if let (Some(scheme), Some(tok), None) = (parts.next(), parts.next(), parts.next())
            && scheme.eq_ignore_ascii_case("bearer")
        {
            return Ok(tok);
        }
    }
    Err(RegistryError::Unauthorized(
        "missing Step-2 invite submit_token".to_owned(),
    ))
}

fn extract_cbor_or_json_hex<T, F>(headers: &HeaderMap, body: &[u8], extract: F) -> Result<Vec<u8>>
where
    T: for<'de> Deserialize<'de>,
    F: FnOnce(T) -> String,
{
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
    if is_json {
        let parsed: T = serde_json::from_slice(body)
            .map_err(|err| RegistryError::BadRequest(format!("invalid JSON body: {err}")))?;
        let hex_str = extract(parsed);
        hex::decode(&hex_str)
            .map_err(|err| RegistryError::BadRequest(format!("invalid CBOR hex: {err}")))
    } else {
        Ok(body.to_vec())
    }
}

fn json_no_store<T: Serialize>(status: StatusCode, value: T) -> Response {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    (
        status,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

fn cbor_no_store(status: StatusCode, bytes: Vec<u8>) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/cbor")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        bytes,
    )
        .into_response()
}

fn error_response(err: RegistryError) -> Response {
    match err {
        RegistryError::SequenceConflict {
            expected,
            got,
            head_seq,
            head_hash,
            owner_epoch,
        } => json_no_store(
            StatusCode::CONFLICT,
            serde_json::json!({
                "error": "sequence conflict",
                "expected_seq": expected,
                "got_seq": got,
                "head_seq": head_seq,
                "head_hash": head_hash.to_hex(),
                "owner_epoch": owner_epoch,
            }),
        ),
        RegistryError::PenAlreadyExists => json_no_store(
            StatusCode::CONFLICT,
            serde_json::json!({ "error": "pen already exists" }),
        ),
        RegistryError::PenNotFound => json_no_store(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "pen not found" }),
        ),
        RegistryError::PenFrozen { equiv_seq } => json_no_store(
            StatusCode::LOCKED,
            serde_json::json!({
                "error": "pen is frozen pending RotateOwner",
                "equiv_seq": equiv_seq,
            }),
        ),
        RegistryError::EquivocationFrozen {
            owner_epoch,
            equiv_seq,
            ..
        } => json_no_store(
            StatusCode::CONFLICT,
            serde_json::json!({
                "error": "equivocation detected; pen frozen pending RotateOwner",
                "frozen": true,
                "owner_epoch": owner_epoch,
                "equiv_seq": equiv_seq,
            }),
        ),
        RegistryError::PlanLimitExceeded { cap, active } => json_no_store(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": "free plan active device cap reached",
                "cap": cap,
                "active": active,
            }),
        ),
        RegistryError::Unauthorized(msg) => json_no_store(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({ "error": msg }),
        ),
        RegistryError::Forbidden(msg) => {
            json_no_store(StatusCode::FORBIDDEN, serde_json::json!({ "error": msg }))
        }
        RegistryError::NotFound(msg) => {
            json_no_store(StatusCode::NOT_FOUND, serde_json::json!({ "error": msg }))
        }
        RegistryError::Conflict(msg) => {
            json_no_store(StatusCode::CONFLICT, serde_json::json!({ "error": msg }))
        }
        RegistryError::TooManyRequests(msg) => json_no_store(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({ "error": msg }),
        ),
        RegistryError::ServiceUnavailable(msg) => json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({ "error": msg }),
        ),
        RegistryError::BadRequest(msg) | RegistryError::Billing(msg) => json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": msg }),
        ),
        RegistryError::Dag(dag_err) => match dag_err {
            hogman_dag::DagError::SequenceConflict { owner_epoch, seq } => json_no_store(
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": dag_err.to_string(),
                    "frozen": false,
                    "owner_epoch": owner_epoch,
                    "seq": seq,
                }),
            ),
            hogman_dag::DagError::Unauthorized(_) => json_no_store(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "error": dag_err.to_string() }),
            ),
            hogman_dag::DagError::Equivocation { .. }
            | hogman_dag::DagError::RollbackRejected(_) => json_no_store(
                StatusCode::CONFLICT,
                serde_json::json!({ "error": dag_err.to_string() }),
            ),
            other_dag => json_no_store(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": other_dag.to_string() }),
            ),
        },
        other => {
            error!(error = %other, "public API internal server error");
            json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": "internal server error" }),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn normalize_authority_and_rate_limit_ip_rules() {
        assert_eq!(
            normalize_authority("Registry.Hogman.Network:443").unwrap(),
            "registry.hogman.network"
        );
        assert_eq!(
            normalize_authority("registry.hogman.network:80").unwrap(),
            "registry.hogman.network"
        );
        assert_eq!(
            normalize_authority("  127.0.0.1:8080  ").unwrap(),
            "127.0.0.1:8080"
        );
        assert_eq!(normalize_authority("[::1]:443").unwrap(), "[::1]");
        assert_eq!(normalize_authority("[::1]:8443").unwrap(), "[::1]:8443");

        for bad in [
            "",
            "   ",
            "registry.example/path",
            "registry.example?q=1",
            "registry.example#frag",
            "user@registry.example",
            "registry.example\nEvil: 1",
            "registry.example\r\nEvil: 1",
            "registry.example:0",
            "registry.example:abc",
            "registry.example:99999",
            "bad host",
        ] {
            assert!(
                normalize_authority(bad).is_err(),
                "expected authority {bad:?} to be rejected"
            );
        }

        // IPv6 /64 bucketing and IPv4-mapped IPv6 normalization (#4322 #10).
        let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:1234:dead:beef:cafe:9999".parse().unwrap();
        let v6_other_net: IpAddr = "2001:db8:abcd:1235::1".parse().unwrap();
        assert_eq!(normalize_rate_limit_ip(v6_a), normalize_rate_limit_ip(v6_b));
        assert_ne!(
            normalize_rate_limit_ip(v6_a),
            normalize_rate_limit_ip(v6_other_net)
        );
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(normalize_rate_limit_ip(mapped), v4);

        // GenesisRateLimiter must bucket IPv6 host addresses within the same /64 together
        // while isolating distinct /64 prefixes, and fold IPv4-mapped IPv6 into IPv4.
        let limiter = GenesisRateLimiter::new(600, 1, 100);
        let now = 1_700_000_000;
        assert!(limiter.check_and_record(v6_a, now).is_ok());
        assert!(
            matches!(
                limiter.check_and_record(v6_b, now),
                Err(RegistryError::TooManyRequests(_))
            ),
            "second IPv6 host in same /64 must share rate-limit bucket"
        );
        assert!(
            limiter.check_and_record(v6_other_net, now).is_ok(),
            "different IPv6 /64 prefix must have independent bucket"
        );
        assert!(limiter.check_and_record(v4, now).is_ok());
        assert!(
            matches!(
                limiter.check_and_record(mapped, now),
                Err(RegistryError::TooManyRequests(_))
            ),
            "IPv4-mapped IPv6 must share bucket with IPv4 /32"
        );
    }

    #[tokio::test]
    async fn internal_500_responses_never_leak_db_or_io_error_details() {
        let db_err = RegistryError::Database(rusqlite::Error::InvalidPath(
            "/secret/internal/sqlite/path.db".into(),
        ));
        let resp = error_response(db_err);
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(text, r#"{"error":"internal server error"}"#);
        assert!(!text.contains("sqlite"));
        assert!(!text.contains("secret"));

        let io_err = RegistryError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "/var/lib/hogman-registry/private.sqlite permission denied",
        ));
        let resp2 = error_response(io_err);
        assert_eq!(resp2.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            String::from_utf8(body2.to_vec()).unwrap(),
            r#"{"error":"internal server error"}"#
        );
    }

    #[tokio::test]
    async fn idle_timeout_stream_resets_on_writes_and_times_out_when_stalled() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, server) = tokio::io::duplex(256);
        let mut wrapped = IdleTimeoutStream::new(server, Duration::from_millis(90));
        let mut peer = client;

        // Periodic keep-alive writes every 35ms MUST keep a 90ms idle-timeout stream alive for 210ms!
        for i in 0u8..6 {
            tokio::time::sleep(Duration::from_millis(35)).await;
            wrapped.write_all(&[b'k', i]).await.unwrap();
            let mut got = [0u8; 2];
            peer.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [b'k', i]);
        }

        // Once both sides go completely silent, reading MUST fail with TimedOut after ~90ms!
        let mut buf = [0u8; 16];
        let err = wrapped
            .read(&mut buf)
            .await
            .expect_err("stalled IdleTimeoutStream must fail with TimedOut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
