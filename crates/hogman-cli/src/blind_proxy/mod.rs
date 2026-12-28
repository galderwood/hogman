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

mod tunnel;

#[cfg(test)]
mod tests;

use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use hogman_dag::names::{ShareLabel, validate_pen_apex, validate_pen_slug};

use crate::net_bind::bind_exclusive_loopback;
use crate::peer_uid::verify_loopback_tcp_peer_uid_async;

pub use tunnel::{
    BoxedPenTunnelStream, DialFuture, GossipProvider, InspectedClientHello, IrohPenTunnelDialer,
    JoinedBiStream, PenTunnelDialer, PenTunnelStream, SelfDialOpener, ShareHostResolver,
    inspect_and_pin_client_hello,
};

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

/// Default timeout for dialing the upstream pen share tunnel (10 s).
pub const DEFAULT_UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum concurrent `CONNECT` connections per pen proxy.
pub const DEFAULT_MAX_PROXY_CONNECTIONS: usize = 128;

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
    /// Timeout for dialing the upstream pen share tunnel (default `10 s`).
    pub upstream_dial_timeout: Duration,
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
        validate_pen_slug(&pen_slug).map_err(|e| BlindProxyError::InvalidConfig(e.to_string()))?;
        validate_pen_apex(&pen_apex).map_err(|e| BlindProxyError::InvalidConfig(e.to_string()))?;
        Ok(Self {
            pen_slug,
            pen_apex,
            max_connections: DEFAULT_MAX_PROXY_CONNECTIONS,
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            client_hello_timeout: DEFAULT_CLIENT_HELLO_TIMEOUT,
            upstream_dial_timeout: DEFAULT_UPSTREAM_DIAL_TIMEOUT,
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
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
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
        Self::start_with_on_bound(config, dialer, |_| {}).await
    }

    /// Starts the blind `CONNECT` proxy on an ephemeral `127.0.0.1:0` loopback port,
    /// invoking `on_bound(local_addr)` synchronously **before** spawning the accept loop
    /// so callers can register the bound port in a live SSRF `DialGuard` with zero race window.
    pub async fn start_with_on_bound<F>(
        config: BlindProxyConfig,
        dialer: Arc<dyn PenTunnelDialer>,
        on_bound: F,
    ) -> Result<Self, BlindProxyError>
    where
        F: FnOnce(SocketAddr),
    {
        hogman_net::ensure_crypto_provider();
        validate_pen_slug(&config.pen_slug)
            .map_err(|e| BlindProxyError::InvalidConfig(e.to_string()))?;
        validate_pen_apex(&config.pen_apex)
            .map_err(|e| BlindProxyError::InvalidConfig(e.to_string()))?;

        let listener = bind_exclusive_loopback(0)?;
        let local_addr = listener.local_addr()?;
        on_bound(local_addr);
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
                        let (stream, peer) = match accepted {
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
                        let conn_local_addr = local_addr;

                        tokio::spawn(async move {
                            // Verify local loopback TCP peer UID BEFORE reading any HTTP/CONNECT bytes (#4322 #6).
                            if let Err(err) =
                                verify_loopback_tcp_peer_uid_async(peer, conn_local_addr).await
                            {
                                debug!(reason = %err, "blind proxy rejected local TCP peer UID");
                                drop(stream);
                                drop(conn_permit);
                                return;
                            }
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
        let upgraded = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            res = hyper::upgrade::on(req) => match res {
                Ok(up) => up,
                Err(err) => {
                    debug!(%err, "CONNECT HTTP upgrade failed");
                    return;
                }
            }
        };

        let mut client = TokioIo::new(upgraded);
        let inspected = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            res = inspect_and_pin_client_hello(
                &mut client,
                &target.canonical_fqdn,
                state.config.max_client_hello_bytes,
                state.config.max_client_hello_records,
                state.config.client_hello_timeout,
            ) => match res {
                Ok(info) => info,
                Err(err) => {
                    debug!(%err, target = %target.canonical_fqdn, "ClientHello SNI pinning rejected tunnel");
                    return;
                }
            }
        };

        // 4. SNI matched CONNECT host -> dial upstream pen tunnel (bounded by dial timeout
        //    and shutdown cancellation) and flush the ENTIRE raw tee buffer verbatim
        //    (preserving trailing / TLS 1.3 0-RTT bytes).
        let mut upstream = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            res = tokio::time::timeout(
                state.config.upstream_dial_timeout,
                state.dialer.dial_share(target.label, target.canonical_fqdn.clone()),
            ) => match res {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    debug!(%err, target = %target.canonical_fqdn, "upstream share dial failed");
                    return;
                }
                Err(_) => {
                    debug!(
                        target = %target.canonical_fqdn,
                        timeout_ms = state.config.upstream_dial_timeout.as_millis(),
                        "upstream share dial timed out"
                    );
                    return;
                }
            }
        };

        let flush_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            res = async {
                upstream.write_all(&inspected.raw_tee_bytes).await?;
                upstream.flush().await
            } => res,
        };
        if let Err(err) = flush_res {
            debug!(%err, "failed flushing raw ClientHello tee buffer upstream");
            return;
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            res = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut upstream, 64 * 1024, 64 * 1024) => {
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
