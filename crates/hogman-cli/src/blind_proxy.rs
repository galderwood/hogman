//! Hardened blind `CONNECT` proxy with raw-byte tee and `rustls::server::Acceptor`
//! post-quantum `ClientHello` SNI pinning (Hogman V2 Gate 3).
//!
//! Security contracts enforced:
//! - Binds one ephemeral `127.0.0.1:0` listener per active pen (hardened with Windows
//!   `SO_EXCLUSIVEADDRUSE` via `socket2`).
//! - Accepts ONLY `CONNECT <single-label>:443` matching the pen's `<pen-apex>` and exact
//!   `--<pen>.<pen-apex>` suffix, validated via `hogman_dag::names::ShareLabel` (rejecting
//!   any `.` before `.<pen-apex>`, non-443 ports, reserved share slugs, IP literals,
//!   wildcards, and all plain HTTP methods).
//! - Reads raw client TLS bytes into a bounded tee buffer (`<= 16 KiB`, `<= 16` TLS
//!   Handshake records, `5 s` timeout), handling fragmented post-quantum (~2.4 KiB)
//!   `ClientHello`s cleanly.
//! - Feeds copies of complete Handshake records into `rustls::server::Acceptor`, extracts
//!   `ClientHello::server_name()`, enforces exact case-insensitive `CONNECT host == SNI`,
//!   and ONLY THEN dials the upstream `PenTunnelDialer` and flushes the **entire raw tee
//!   buffer verbatim** (preserving any trailing / TLS 1.3 0-RTT bytes) before starting
//!   bidirectional forwarding.
//! - Transfers concurrency permits (`OwnedSemaphorePermit`) into upgraded `CONNECT` tasks
//!   and configures `TokioTimer` with `header_read_timeout`.

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use hogman_dag::ALPN_WEB;
use hogman_dag::names::{ShareLabel, validate_pen_apex, validate_pen_slug};
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::preamble::WebStreamPreamble;
use hogman_net::transport::{
    NetRecvStream, NetSendStream, PeerConnection, PeerEndpointAddr, PenTransport,
};

use crate::net_bind::bind_exclusive_loopback;

/// Required destination port for all blind `CONNECT` tunnels.
pub const BLIND_PROXY_ALLOWED_PORT: u16 = 443;

/// Hard upper bound on raw `ClientHello` tee buffer bytes (16 KiB).
pub const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;

/// Hard upper bound on TLS Handshake records allowed before `ClientHello` completes.
pub const MAX_CLIENT_HELLO_RECORDS: usize = 16;

/// Default timeout for completing the `ClientHello` SNI inspection phase (5 s).
pub const DEFAULT_CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for reading the initial HTTP `CONNECT` request headers (5 s).
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum concurrent `CONNECT` connections per pen proxy.
pub const DEFAULT_MAX_PROXY_CONNECTIONS: usize = 128;

/// TLS record content type for Handshake records (RFC 8446 §5.1).
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

/// TLS legacy record major version byte (`0x03` for TLS 1.0/1.1/1.2/1.3).
const TLS_LEGACY_MAJOR_VERSION: u8 = 0x03;

/// Errors returned by the blind `CONNECT` proxy or its `PenTunnelDialer`.
#[derive(Debug, Error)]
pub enum BlindProxyError {
    #[error("invalid proxy configuration: {0}")]
    InvalidConfig(String),

    #[error("invalid CONNECT target: {0}")]
    InvalidTarget(String),

    #[error("TLS ClientHello exceeded {max} byte limit")]
    ClientHelloTooLarge { max: usize },

    #[error("TLS ClientHello exceeded {max} TLS record limit")]
    TooManyTlsRecords { max: usize },

    #[error("TLS ClientHello timed out")]
    ClientHelloTimeout,

    #[error("invalid TLS ClientHello record: {0}")]
    InvalidTlsRecord(String),

    #[error("TLS ClientHello missing SNI extension")]
    MissingSni,

    #[error("SNI mismatch: CONNECT host {connect_host:?} != ClientHello SNI {sni:?}")]
    SniMismatch { connect_host: String, sni: String },

    #[error("upstream share tunnel dial failed: {0}")]
    UpstreamDial(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Bidirectional stream to an upstream pen host (`iroh` bi-stream or loopback test stream).
pub trait PenTunnelStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> PenTunnelStream for T {}

/// Type-erased upstream tunnel stream.
pub type BoxedPenTunnelStream = Box<dyn PenTunnelStream>;

/// Boxed `Send` future alias for [`PenTunnelDialer`].
pub type DialFuture<'a> =
    Pin<Box<dyn Future<Output = Result<BoxedPenTunnelStream, BlindProxyError>> + Send + 'a>>;

/// Abstraction for dialing an upstream tunnel for a validated V2 share FQDN.
///
/// Both real `hogman-net` `iroh::Endpoint` (`ALPN_WEB`) bi-streams and deterministic
/// loopback Gate 3 tests implement this trait directly.
pub trait PenTunnelDialer: fmt::Debug + Send + Sync + 'static {
    /// Opens an upstream bidirectional byte stream to the host serving `target` (`fqdn`).
    fn dial_share(&self, target: ShareLabel, fqdn: String) -> DialFuture<'_>;
}

/// Joins separate `hogman-net` send and receive halves into a single [`PenTunnelStream`].
pub struct JoinedBiStream {
    send: NetSendStream,
    recv: NetRecvStream,
}

impl fmt::Debug for JoinedBiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinedBiStream").finish_non_exhaustive()
    }
}

impl JoinedBiStream {
    /// Creates a bidirectional stream adapter from `(NetSendStream, NetRecvStream)`.
    pub fn new(send: NetSendStream, recv: NetRecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for JoinedBiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for JoinedBiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

/// Callback resolving a validated [`ShareLabel`] to the target host's [`PeerEndpointAddr`].
pub trait ShareHostResolver: fmt::Debug + Send + Sync + 'static {
    fn resolve_host(&self, label: &ShareLabel) -> Option<PeerEndpointAddr>;
}

/// Optional callback returning canonical CBOR Layer-0 gossip entries to attach to
/// outgoing `ALPN_WEB` [`WebStreamPreamble`] headers.
pub type GossipProvider = Arc<dyn Fn() -> Vec<Vec<u8>> + Send + Sync + 'static>;

/// Production [`PenTunnelDialer`] backed by a per-pen `hogman-net` [`ManagedPenEndpoint`].
pub struct IrohPenTunnelDialer {
    endpoint: Arc<ManagedPenEndpoint>,
    resolver: Arc<dyn ShareHostResolver>,
    gossip_provider: Option<GossipProvider>,
}

impl fmt::Debug for IrohPenTunnelDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohPenTunnelDialer")
            .field("pen_id", &self.endpoint.pen_id())
            .field("has_gossip_provider", &self.gossip_provider.is_some())
            .finish_non_exhaustive()
    }
}

impl IrohPenTunnelDialer {
    /// Constructs a new `iroh`-backed tunnel dialer for one active pen.
    pub fn new(endpoint: Arc<ManagedPenEndpoint>, resolver: Arc<dyn ShareHostResolver>) -> Self {
        Self {
            endpoint,
            resolver,
            gossip_provider: None,
        }
    }

    /// Attaches an optional Layer-0 peer gossip provider for outgoing `ALPN_WEB` streams.
    pub fn with_gossip_provider(mut self, provider: GossipProvider) -> Self {
        self.gossip_provider = Some(provider);
        self
    }
}

impl PenTunnelDialer for IrohPenTunnelDialer {
    fn dial_share(&self, target: ShareLabel, fqdn: String) -> DialFuture<'_> {
        Box::pin(async move {
            let host_addr = self.resolver.resolve_host(&target).ok_or_else(|| {
                BlindProxyError::UpstreamDial(format!(
                    "no active host registered for share '{target}'"
                ))
            })?;
            let conn = self
                .endpoint
                .connect(host_addr, ALPN_WEB)
                .await
                .map_err(|err| BlindProxyError::UpstreamDial(err.to_string()))?;
            let (mut send, recv) = conn
                .open_bi()
                .await
                .map_err(|err| BlindProxyError::UpstreamDial(err.to_string()))?;
            let gossip_entries_cbor = self
                .gossip_provider
                .as_ref()
                .map(|f| f())
                .unwrap_or_default();
            let preamble = WebStreamPreamble {
                target_fqdn: fqdn,
                gossip_entries_cbor,
            };
            preamble
                .write_to(&mut send)
                .await
                .map_err(|err| BlindProxyError::UpstreamDial(err.to_string()))?;
            Ok(Box::new(JoinedBiStream::new(send, recv)) as BoxedPenTunnelStream)
        })
    }
}

/// Configuration for one per-pen [`BlindConnectProxy`].
#[derive(Debug, Clone)]
pub struct BlindProxyConfig {
    /// Validated pen slug (`3..=20` lowercase RFC 1123, no `--`).
    pub pen_slug: String,
    /// Validated pen apex domain (e.g. `pens.example`).
    pub pen_apex: String,
    /// Maximum concurrent `CONNECT` connections (clamped to `>= 1`).
    pub max_connections: usize,
    /// Timeout for reading initial HTTP `CONNECT` headers.
    pub header_read_timeout: Duration,
    /// Timeout for reading and SNI-pinning the TLS `ClientHello`.
    pub client_hello_timeout: Duration,
    /// Maximum buffered raw `ClientHello` tee bytes (`<= 16 KiB`).
    pub max_client_hello_bytes: usize,
    /// Maximum TLS Handshake records allowed for `ClientHello` (`<= 16`).
    pub max_client_hello_records: usize,
}

impl BlindProxyConfig {
    /// Creates a hardened V2 blind proxy config for `(pen_slug, pen_apex)`.
    pub fn new(
        pen_slug: impl Into<String>,
        pen_apex: impl Into<String>,
    ) -> Result<Self, BlindProxyError> {
        let pen_slug = pen_slug.into();
        let pen_apex = pen_apex.into();
        validate_pen_slug(&pen_slug)
            .map_err(|e| BlindProxyError::InvalidConfig(e.to_string()))?;
        validate_pen_apex(&pen_apex)
            .map_err(|e| BlindProxyError::InvalidConfig(e.to_string()))?;
        Ok(Self {
            pen_slug,
            pen_apex,
            max_connections: DEFAULT_MAX_PROXY_CONNECTIONS,
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            client_hello_timeout: DEFAULT_CLIENT_HELLO_TIMEOUT,
            max_client_hello_bytes: MAX_CLIENT_HELLO_BYTES,
            max_client_hello_records: MAX_CLIENT_HELLO_RECORDS,
        })
    }
}

/// Validated blind `CONNECT` destination parsed from the HTTP request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedConnectTarget {
    pub label: ShareLabel,
    pub canonical_fqdn: String,
}

/// Strictly validates a `CONNECT` target URI against `<single-label>:443` for `(pen_slug, pen_apex)`.
///
/// Rejects:
/// - schemes, paths, queries, userinfo (`@`), IPv6 brackets, IPv4 literals, wildcards
/// - any port other than `443`
/// - any `.` before `.<pen-apex>`
/// - any pen slug not exactly matching `pen_slug` (e.g. `app--foobar.<apex>` for pen `bar`)
/// - reserved share slugs and malformed `ShareLabel` syntax
pub fn validate_pen_connect_target(
    uri: &Uri,
    pen_slug: &str,
    pen_apex: &str,
) -> Result<ValidatedConnectTarget, BlindProxyError> {
    if uri.scheme().is_some() || uri.path_and_query().is_some() {
        return Err(BlindProxyError::InvalidTarget(
            "CONNECT target must be authority-form host:443 only".to_string(),
        ));
    }
    let Some(authority) = uri.authority() else {
        return Err(BlindProxyError::InvalidTarget(
            "CONNECT target missing authority".to_string(),
        ));
    };
    let raw = authority.as_str();
    if raw.contains('@')
        || raw.contains('[')
        || raw.contains(']')
        || raw.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(BlindProxyError::InvalidTarget(
            "userinfo, brackets, and whitespace are forbidden in CONNECT authority".to_string(),
        ));
    }
    let Some((host_raw, port_raw)) = raw.rsplit_once(':') else {
        return Err(BlindProxyError::InvalidTarget(
            "CONNECT target missing explicit :443 port".to_string(),
        ));
    };
    if host_raw.contains(':') {
        return Err(BlindProxyError::InvalidTarget(
            "IP literals and extra colons are forbidden".to_string(),
        ));
    }
    let port: u16 = port_raw
        .parse()
        .map_err(|_| BlindProxyError::InvalidTarget("invalid CONNECT port".to_string()))?;
    if port != BLIND_PROXY_ALLOWED_PORT {
        return Err(BlindProxyError::InvalidTarget(format!(
            "only port {BLIND_PROXY_ALLOWED_PORT} is permitted (got {port})"
        )));
    }

    let canonical_fqdn = host_raw.to_ascii_lowercase();
    let label = ShareLabel::parse_fqdn(&canonical_fqdn, pen_apex)
        .map_err(|err| BlindProxyError::InvalidTarget(err.to_string()))?;

    let expected_suffix = format!("--{pen_slug}.{pen_apex}");
    if label.pen() != pen_slug || !canonical_fqdn.ends_with(&expected_suffix) {
        return Err(BlindProxyError::InvalidTarget(format!(
            "share host {canonical_fqdn:?} does not belong to pen {pen_slug:?}"
        )));
    }

    Ok(ValidatedConnectTarget {
        label,
        canonical_fqdn,
    })
}

/// Output of raw-byte tee + `rustls::server::Acceptor` SNI inspection.
#[derive(Debug)]
pub struct InspectedClientHello {
    /// Extracted TLS SNI hostname from the client's `ClientHello`.
    pub sni: String,
    /// Complete raw bytes read from the client (including all `ClientHello` records
    /// and any trailing / TLS 1.3 0-RTT bytes), ready to flush verbatim upstream.
    pub raw_tee_bytes: Vec<u8>,
    /// Number of TLS Handshake records parsed to complete the `ClientHello`.
    pub record_count: usize,
}

/// Reads raw client TLS bytes into a bounded tee buffer (`<= max_bytes`, `<= max_records`,
/// bounded by `timeout`), feeds complete TLS Handshake records into `rustls::server::Acceptor`,
/// verifies exact case-insensitive `CONNECT host == SNI`, and returns the full untouched
/// raw tee buffer for verbatim upstream flushing.
pub async fn inspect_and_pin_client_hello<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected_connect_host: &str,
    max_bytes: usize,
    max_records: usize,
    timeout: Duration,
) -> Result<InspectedClientHello, BlindProxyError> {
    let max_bytes = max_bytes.min(MAX_CLIENT_HELLO_BYTES);
    let max_records = max_records.min(MAX_CLIENT_HELLO_RECORDS);

    let fut = inspect_client_hello_inner(stream, expected_connect_host, max_bytes, max_records);
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| BlindProxyError::ClientHelloTimeout)?
}

async fn inspect_client_hello_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected_connect_host: &str,
    max_bytes: usize,
    max_records: usize,
) -> Result<InspectedClientHello, BlindProxyError> {
    let mut tee_buf: Vec<u8> = Vec::with_capacity(4096.min(max_bytes));
    let mut acceptor = rustls::server::Acceptor::default();
    let mut record_cursor: usize = 0;
    let mut record_count: usize = 0;
    let mut scratch = [0u8; 4096];

    loop {
        // Process as many complete TLS Handshake records as are currently available in tee_buf.
        while tee_buf.len().saturating_sub(record_cursor) >= 5 {
            let content_type = tee_buf[record_cursor];
            let legacy_major = tee_buf[record_cursor + 1];
            let payload_len =
                u16::from_be_bytes([tee_buf[record_cursor + 3], tee_buf[record_cursor + 4]])
                    as usize;

            if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
                return Err(BlindProxyError::InvalidTlsRecord(format!(
                    "expected TLS Handshake record (0x16), got 0x{content_type:02x}"
                )));
            }
            if legacy_major != TLS_LEGACY_MAJOR_VERSION {
                return Err(BlindProxyError::InvalidTlsRecord(format!(
                    "unexpected TLS record major version 0x{legacy_major:02x}"
                )));
            }
            if payload_len == 0 {
                return Err(BlindProxyError::InvalidTlsRecord(
                    "empty TLS Handshake record rejected".to_string(),
                ));
            }

            let record_end = record_cursor.saturating_add(5).saturating_add(payload_len);
            if record_end > max_bytes {
                return Err(BlindProxyError::ClientHelloTooLarge { max: max_bytes });
            }
            if record_count >= max_records {
                return Err(BlindProxyError::TooManyTlsRecords { max: max_records });
            }

            // Wait until the entire record body has arrived before feeding it to rustls.
            if tee_buf.len() < record_end {
                break;
            }

            let record_slice = &tee_buf[record_cursor..record_end];
            let mut cursor = Cursor::new(record_slice);
            while (cursor.position() as usize) < record_slice.len() {
                let n = acceptor.read_tls(&mut cursor).map_err(|err| {
                    BlindProxyError::InvalidTlsRecord(format!("rustls read_tls failed: {err}"))
                })?;
                if n == 0 {
                    return Err(BlindProxyError::InvalidTlsRecord(
                        "rustls Acceptor stalled reading Handshake record".to_string(),
                    ));
                }
            }

            record_cursor = record_end;
            record_count += 1;

            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    let sni = accepted
                        .client_hello()
                        .server_name()
                        .ok_or(BlindProxyError::MissingSni)?
                        .to_string();

                    if !sni.eq_ignore_ascii_case(expected_connect_host) {
                        return Err(BlindProxyError::SniMismatch {
                            connect_host: expected_connect_host.to_string(),
                            sni,
                        });
                    }

                    return Ok(InspectedClientHello {
                        sni,
                        raw_tee_bytes: tee_buf,
                        record_count,
                    });
                }
                Ok(None) => {
                    // Fragmented ClientHello spans multiple TLS records; continue loop.
                }
                Err((err, _alert)) => {
                    return Err(BlindProxyError::InvalidTlsRecord(format!(
                        "rustls Acceptor rejected ClientHello: {err}"
                    )));
                }
            }
        }

        // Need more bytes from the client; enforce hard <= max_bytes tee buffer cap.
        let remaining = max_bytes.saturating_sub(tee_buf.len());
        if remaining == 0 {
            return Err(BlindProxyError::ClientHelloTooLarge { max: max_bytes });
        }
        let to_read = remaining.min(scratch.len());
        let n = stream.read(&mut scratch[..to_read]).await?;
        if n == 0 {
            return Err(BlindProxyError::InvalidTlsRecord(
                "client closed connection before completing TLS ClientHello".to_string(),
            ));
        }
        tee_buf.extend_from_slice(&scratch[..n]);
    }
}

struct ProxyState {
    config: BlindProxyConfig,
    dialer: Arc<dyn PenTunnelDialer>,
}

/// Running per-pen blind `CONNECT` proxy bound to `127.0.0.1:<ephemeral>`.
pub struct BlindConnectProxy {
    local_addr: SocketAddr,
    pen_slug: String,
    pen_apex: String,
    cancel: CancellationToken,
    server_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for BlindConnectProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindConnectProxy")
            .field("local_addr", &self.local_addr)
            .field("pen_slug", &self.pen_slug)
            .field("pen_apex", &self.pen_apex)
            .finish()
    }
}

impl BlindConnectProxy {
    /// Starts the blind `CONNECT` proxy on an ephemeral `127.0.0.1:0` loopback port
    /// (using Windows `SO_EXCLUSIVEADDRUSE` via `socket2`).
    pub async fn start(
        config: BlindProxyConfig,
        dialer: Arc<dyn PenTunnelDialer>,
    ) -> Result<Self, BlindProxyError> {
        hogman_net::ensure_crypto_provider();
        validate_pen_slug(&config.pen_slug)
            .map_err(|e| BlindProxyError::InvalidConfig(e.to_string()))?;
        validate_pen_apex(&config.pen_apex)
            .map_err(|e| BlindProxyError::InvalidConfig(e.to_string()))?;

        let listener = bind_exclusive_loopback(0)?;
        let local_addr = listener.local_addr()?;
        let max_conns = config.max_connections.max(1);
        let permits = Arc::new(Semaphore::new(max_conns));
        let cancel = CancellationToken::new();

        let pen_slug = config.pen_slug.clone();
        let pen_apex = config.pen_apex.clone();
        let header_timeout = config.header_read_timeout;
        let state = Arc::new(ProxyState { config, dialer });

        let accept_cancel = cancel.clone();
        let server_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = accept_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (stream, _peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "blind proxy accept error");
                                continue;
                            }
                        };
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            debug!("blind proxy connection limit reached; dropping socket");
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let conn_state = state.clone();
                        let conn_cancel = accept_cancel.clone();
                        let conn_permit = Arc::new(Mutex::new(Some(permit)));

                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc_permit = conn_permit.clone();
                            let svc_cancel = conn_cancel.clone();
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let st = conn_state.clone();
                                let p = svc_permit.clone();
                                let c = svc_cancel.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        handle_blind_connect(req, st, p, c).await,
                                    )
                                }
                            });

                            let conn = server_http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(header_timeout)
                                .preserve_header_case(false)
                                .serve_connection(io, svc)
                                .with_upgrades();

                            tokio::select! {
                                _ = conn_cancel.cancelled() => {}
                                res = conn => {
                                    if let Err(err) = res {
                                        debug!(%err, "blind proxy HTTP/1.1 connection ended");
                                    }
                                }
                            }
                            // Drop permit if it was not transferred into an upgraded tunnel task.
                            drop(conn_permit);
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            pen_slug,
            pen_apex,
            cancel,
            server_task: Some(server_task),
        })
    }

    /// Returns the bound ephemeral loopback address (`127.0.0.1:<port>`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the ephemeral loopback TCP port.
    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Returns this proxy's pen slug.
    pub fn pen_slug(&self) -> &str {
        &self.pen_slug
    }

    /// Returns this proxy's pen apex domain.
    pub fn pen_apex(&self) -> &str {
        &self.pen_apex
    }

    /// Gracefully stops the listener and cancels active tunnels.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.server_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for BlindConnectProxy {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn handle_blind_connect(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    conn_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    cancel: CancellationToken,
) -> Response<Full<Bytes>> {
    // 1. Reject ALL plain HTTP methods (GET, POST, etc.).
    if req.method() != Method::CONNECT {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, HeaderValue::from_static("CONNECT"))
            .body(Full::new(Bytes::from_static(
                b"only CONNECT <share>--<pen>.<apex>:443 tunnels are permitted",
            )))
            .expect("valid 405 response");
    }

    // 2. Strictly validate `<single-label>:443` matching this pen's slug and apex.
    let target = match validate_pen_connect_target(
        req.uri(),
        &state.config.pen_slug,
        &state.config.pen_apex,
    ) {
        Ok(validated) => validated,
        Err(err) => {
            debug!(%err, "blind proxy rejected CONNECT target");
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Full::new(Bytes::from(err.to_string())))
                .expect("valid 403 response");
        }
    };

    // 3. Transfer the concurrency permit into the upgraded CONNECT tunnel task so the
    //    semaphore limit holds for the entire tunnel lifetime.
    let tunnel_permit = conn_permit.lock().expect("permit mutex poisoned").take();
    tokio::spawn(async move {
        let _tunnel_permit = tunnel_permit;
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(up) => up,
            Err(err) => {
                debug!(%err, "CONNECT HTTP upgrade failed");
                return;
            }
        };

        let mut client = TokioIo::new(upgraded);
        let inspected = match inspect_and_pin_client_hello(
            &mut client,
            &target.canonical_fqdn,
            state.config.max_client_hello_bytes,
            state.config.max_client_hello_records,
            state.config.client_hello_timeout,
        )
        .await
        {
            Ok(info) => info,
            Err(err) => {
                debug!(%err, target = %target.canonical_fqdn, "ClientHello SNI pinning rejected tunnel");
                return;
            }
        };

        // 4. SNI matched CONNECT host -> dial upstream pen tunnel and flush the ENTIRE
        //    raw tee buffer verbatim (preserving trailing / TLS 1.3 0-RTT bytes).
        let mut upstream = match state
            .dialer
            .dial_share(target.label, target.canonical_fqdn.clone())
            .await
        {
            Ok(stream) => stream,
            Err(err) => {
                debug!(%err, target = %target.canonical_fqdn, "upstream share dial failed");
                return;
            }
        };

        if let Err(err) = upstream.write_all(&inspected.raw_tee_bytes).await {
            debug!(%err, "failed flushing raw ClientHello tee buffer upstream");
            return;
        }
        if let Err(err) = upstream.flush().await {
            debug!(%err, "failed flushing upstream tunnel");
            return;
        }

        tokio::select! {
            _ = cancel.cancelled() => {}
            res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
                if let Err(err) = res {
                    debug!(%err, "blind CONNECT tunnel closed");
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid 200 CONNECT response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_connect_target_enforces_single_label_pen_and_port_443() {
        let ok_root = validate_pen_connect_target(
            &"photos--myfarm.pens.example:443".parse().unwrap(),
            "myfarm",
            "pens.example",
        )
        .expect("valid root share");
        assert_eq!(ok_root.canonical_fqdn, "photos--myfarm.pens.example");
        assert_eq!(ok_root.label.share(), "photos");
        assert_eq!(ok_root.label.subpen(), None);
        assert_eq!(ok_root.label.pen(), "myfarm");

        let ok_sub = validate_pen_connect_target(
            &"WIKI--DEV--MYFARM.PENS.EXAMPLE:443".parse().unwrap(),
            "myfarm",
            "pens.example",
        )
        .expect("valid subpen share");
        assert_eq!(ok_sub.canonical_fqdn, "wiki--dev--myfarm.pens.example");
        assert_eq!(ok_sub.label.subpen(), Some("dev"));

        // Reject wrong port, multi-label prefix, wrong pen, partial suffix, reserved slugs, IP literals.
        for bad in [
            "photos--myfarm.pens.example:8443",
            "photos--myfarm.pens.example:80",
            "a.photos--myfarm.pens.example:443",
            "photos--xmyfarm.pens.example:443",
            "photos--other.pens.example:443",
            "photos--myfarm.evil.example:443",
            "admin--myfarm.pens.example:443",
            "home--myfarm.pens.example:443",
            "ns1--myfarm.pens.example:443",
            "127.0.0.1:443",
            "[::1]:443",
            "user@photos--myfarm.pens.example:443",
            "https://photos--myfarm.pens.example:443/",
        ] {
            let uri: Uri = bad.parse().expect("parse test uri");
            assert!(
                validate_pen_connect_target(&uri, "myfarm", "pens.example").is_err(),
                "expected rejection for {bad}"
            );
        }
    }
}
