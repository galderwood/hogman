//! Authenticated `CONNECT`-only loopback corporate proxy forwarder for Hogman V2.
//!
//! Contracts implemented (V2 Blueprint Section 4.2.4):
//! - Never uses `iroh`'s `.proxy_from_env()`; instead exposes a local loopback proxy URL
//!   `http://hogman:<hex64>@127.0.0.1:<ephemeral>` backed by a 256-bit in-memory secret.
//! - Verifies `Proxy-Authorization: Basic ...` in constant time (`subtle::ConstantTimeEq`)
//!   and always strips the loopback auth header before forwarding upstream.
//! - Strict allowlist: accepts ONLY `CONNECT <configured_relay_host>:443`. Rejects all
//!   plain HTTP methods (`GET`, `POST`, etc.), all non-443 ports, all IP literals
//!   (IPv4/IPv6/numeric), loopback, RFC 1918, link-local/IMDS, and non-configured hosts.
//! - Enforces a hard concurrent socket cap (`<= 64`).
//! - Supports optional upstream explicit HTTP/Basic corporate proxy + `NO_PROXY` bypass,
//!   plus a clean [`UpstreamConnector`] extension seam for V2.1 `407` NTLM/PAC/SOCKS5.
//! - Custom `Debug` implementations mask every secret and proxy credential.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use crate::transport::BoxFuture;
use crate::{NetError, Result, redact_url};

/// Hard ceiling on concurrent sockets handled by the loopback proxy forwarder.
pub const MAX_LOOPBACK_PROXY_SOCKETS: usize = 64;

/// Fixed username embedded in the loopback proxy URL.
pub const LOOPBACK_PROXY_USERNAME: &str = "hogman";

/// Required destination port for all `CONNECT` tunnels.
pub const ALLOWED_CONNECT_PORT: u16 = 443;

/// Read timeout for the initial HTTP `CONNECT` request headers on loopback.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout when dialing upstream relay or corporate proxy.
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Timeout waiting for an HTTP `CONNECT` upgrade to complete.
const UPSTREAM_UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bidirectional stream returned by an [`UpstreamConnector`].
pub trait TunnelIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> TunnelIo for T {}

/// Type-erased tunnel stream for upstream relay / corporate proxy connections.
pub type BoxedTunnelStream = Box<dyn TunnelIo>;

/// Structured upstream dial errors, preserving `407` auth challenges for V2.1
/// NTLM/Negotiate/PAC/SOCKS5 connectors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpstreamConnectError {
    #[error("upstream proxy requires authentication (HTTP {status})")]
    ProxyAuthChallenge {
        status: u16,
        challenges: Vec<String>,
    },

    #[error("upstream proxy rejected CONNECT with HTTP {status}")]
    UpstreamRejected { status: u16 },

    #[error("destination address forbidden by egress policy: {0}")]
    ForbiddenDestination(String),

    #[error("upstream dial failed: {0}")]
    Io(String),
}

/// Extension seam for dialing an allowlisted `<relay_host>:443` tunnel.
///
/// V2.0 provides [`DirectTcpConnector`] and [`HttpUpstreamProxyConnector`] (with Basic
/// auth + `NO_PROXY` bypass). V2.1 OS PAC/WPAD, WinHTTP/SSPI, GSSAPI Negotiate/NTLM,
/// and SOCKS5 connectors implement this exact trait and drop directly into
/// [`LoopbackProxyForwarder`].
pub trait UpstreamConnector: fmt::Debug + Send + Sync + 'static {
    fn connect_tunnel(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'_, std::result::Result<BoxedTunnelStream, UpstreamConnectError>>;
}

/// In-memory 256-bit secret encoded as 64 lowercase hex characters for loopback proxy auth.
#[derive(Clone)]
pub struct ProxySecret {
    hex64: String,
    expected_basic_b64: String,
}

impl fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxySecret(<redacted>)")
    }
}

impl ProxySecret {
    /// Generates a fresh 256-bit CSPRNG secret backed by `aws-lc-rs`.
    pub fn generate() -> Result<Self> {
        let mut raw = [0u8; 32];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut raw)
            .map_err(|_| NetError::Proxy("CSPRNG failed generating proxy secret".to_string()))?;
        Ok(Self::from_raw_bytes(&raw))
    }

    /// Constructs a [`ProxySecret`] from 32 raw secret bytes.
    pub fn from_raw_bytes(raw: &[u8; 32]) -> Self {
        let hex64 = encode_lower_hex(raw);
        let userpass = format!("{LOOPBACK_PROXY_USERNAME}:{hex64}");
        let expected_basic_b64 = base64_encode(userpass.as_bytes());
        Self {
            hex64,
            expected_basic_b64,
        }
    }

    /// Builds the `http://hogman:<hex64>@127.0.0.1:<port>` URL consumed by `iroh::Builder::proxy_url`.
    pub fn build_loopback_url(&self, addr: SocketAddr) -> Url {
        let raw = format!(
            "http://{LOOPBACK_PROXY_USERNAME}:{}@{}:{}",
            self.hex64,
            addr.ip(),
            addr.port()
        );
        Url::parse(&raw).expect("loopback proxy URL is always syntactically valid")
    }

    /// Constant-time verification of a `Proxy-Authorization: Basic <b64>` header value.
    pub fn verify_proxy_authorization(&self, header_value: &str) -> bool {
        let mut parts = header_value.split_ascii_whitespace();
        let Some(scheme) = parts.next() else {
            return false;
        };
        let Some(token) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        bool::from(token.as_bytes().ct_eq(self.expected_basic_b64.as_bytes()))
    }
}

/// Optional upstream corporate proxy configuration.
#[derive(Clone, Default)]
pub enum UpstreamProxyConfig {
    /// Connect directly to the allowlisted relay host on port 443.
    #[default]
    Direct,
    /// Tunnel through an explicit HTTP corporate proxy (`http://[user:pass@]host:port`)
    /// while honoring `NO_PROXY` bypass rules.
    HttpConnect {
        proxy_url: Url,
        no_proxy: Vec<String>,
    },
}

impl fmt::Debug for UpstreamProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("UpstreamProxyConfig::Direct"),
            Self::HttpConnect {
                proxy_url,
                no_proxy,
            } => f
                .debug_struct("UpstreamProxyConfig::HttpConnect")
                .field("proxy_url", &redact_url(proxy_url))
                .field("no_proxy", no_proxy)
                .finish(),
        }
    }
}

/// Direct TCP connector enforcing SSRF / private-IP egress rejection after DNS resolution.
#[derive(Debug, Default, Clone)]
pub struct DirectTcpConnector;

impl UpstreamConnector for DirectTcpConnector {
    fn connect_tunnel(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'_, std::result::Result<BoxedTunnelStream, UpstreamConnectError>> {
        let host = host.to_string();
        Box::pin(async move {
            let addrs = tokio::time::timeout(
                UPSTREAM_DIAL_TIMEOUT,
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .map_err(|_| UpstreamConnectError::Io("DNS lookup timed out".to_string()))?
            .map_err(|err| UpstreamConnectError::Io(format!("DNS lookup failed: {err}")))?;

            let mut public_addrs = Vec::new();
            for addr in addrs {
                if is_forbidden_ip(addr.ip()) {
                    return Err(UpstreamConnectError::ForbiddenDestination(format!(
                        "resolved forbidden IP {} for {host}",
                        addr.ip()
                    )));
                }
                public_addrs.push(addr);
            }

            if public_addrs.is_empty() {
                return Err(UpstreamConnectError::Io(format!(
                    "no addresses resolved for {host}"
                )));
            }

            let mut last_err = None;
            for addr in public_addrs {
                match tokio::time::timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => {
                        let _ = stream.set_nodelay(true);
                        return Ok(Box::new(stream) as BoxedTunnelStream);
                    }
                    Ok(Err(err)) => last_err = Some(err.to_string()),
                    Err(_) => last_err = Some("TCP connect timed out".to_string()),
                }
            }
            Err(UpstreamConnectError::Io(
                last_err.unwrap_or_else(|| "connect failed".to_string()),
            ))
        })
    }
}

/// Explicit HTTP/Basic corporate proxy connector with `NO_PROXY` bypass support.
#[derive(Clone)]
pub struct HttpUpstreamProxyConnector {
    proxy_url: Url,
    no_proxy: Vec<String>,
    direct: Arc<dyn UpstreamConnector>,
}

impl fmt::Debug for HttpUpstreamProxyConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpUpstreamProxyConnector")
            .field("proxy_url", &redact_url(&self.proxy_url))
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

impl HttpUpstreamProxyConnector {
    /// Creates an HTTP upstream proxy connector using [`DirectTcpConnector`] when bypassed.
    pub fn new(proxy_url: Url, no_proxy: Vec<String>) -> Result<Self> {
        Self::with_direct_fallback(proxy_url, no_proxy, Arc::new(DirectTcpConnector))
    }

    /// Creates an HTTP upstream proxy connector with a custom direct fallback connector.
    pub fn with_direct_fallback(
        proxy_url: Url,
        no_proxy: Vec<String>,
        direct: Arc<dyn UpstreamConnector>,
    ) -> Result<Self> {
        if proxy_url.scheme() != "http" {
            return Err(NetError::Proxy(format!(
                "unsupported upstream proxy scheme '{}' (expected http)",
                proxy_url.scheme()
            )));
        }
        if proxy_url.host_str().is_none() {
            return Err(NetError::Proxy("upstream proxy URL missing host".to_string()));
        }
        Ok(Self {
            proxy_url,
            no_proxy,
            direct,
        })
    }
}

impl UpstreamConnector for HttpUpstreamProxyConnector {
    fn connect_tunnel(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'_, std::result::Result<BoxedTunnelStream, UpstreamConnectError>> {
        let host = host.to_string();
        let proxy_url = self.proxy_url.clone();
        let no_proxy = self.no_proxy.clone();
        let direct = self.direct.clone();

        Box::pin(async move {
            if should_bypass_proxy(&host, port, &no_proxy) {
                return direct.connect_tunnel(&host, port).await;
            }

            let proxy_host = proxy_url
                .host_str()
                .ok_or_else(|| UpstreamConnectError::Io("upstream proxy missing host".into()))?;
            let proxy_port = proxy_url.port_or_known_default().unwrap_or(80);

            let tcp = tokio::time::timeout(
                UPSTREAM_DIAL_TIMEOUT,
                TcpStream::connect((proxy_host, proxy_port)),
            )
            .await
            .map_err(|_| UpstreamConnectError::Io("upstream proxy dial timed out".into()))?
            .map_err(|err| UpstreamConnectError::Io(format!("upstream proxy dial failed: {err}")))?;
            let _ = tcp.set_nodelay(true);

            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|err| {
                    UpstreamConnectError::Io(format!("upstream HTTP handshake failed: {err}"))
                })?;
            tokio::spawn(async move {
                if let Err(err) = conn.with_upgrades().await {
                    debug!(%err, "upstream proxy connection task ended");
                }
            });

            let authority = format!("{host}:{port}");
            let mut req_builder = Request::builder()
                .method(Method::CONNECT)
                .uri(&authority)
                .header(header::HOST, &authority);

            // Attach ONLY upstream corporate proxy credentials (loopback secret is never forwarded).
            if let Some(auth_val) = basic_proxy_auth_header_from_url(&proxy_url) {
                req_builder = req_builder.header(header::PROXY_AUTHORIZATION, auth_val);
            }

            let req = req_builder
                .body(Empty::<Bytes>::new())
                .map_err(|err| UpstreamConnectError::Io(format!("build CONNECT failed: {err}")))?;

            let res = tokio::time::timeout(UPSTREAM_DIAL_TIMEOUT, sender.send_request(req))
                .await
                .map_err(|_| UpstreamConnectError::Io("upstream CONNECT timed out".into()))?
                .map_err(|err| {
                    UpstreamConnectError::Io(format!("upstream CONNECT request failed: {err}"))
                })?;

            if res.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                let challenges = res
                    .headers()
                    .get_all(header::PROXY_AUTHENTICATE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
                    .collect();
                return Err(UpstreamConnectError::ProxyAuthChallenge {
                    status: res.status().as_u16(),
                    challenges,
                });
            }

            if !res.status().is_success() {
                return Err(UpstreamConnectError::UpstreamRejected {
                    status: res.status().as_u16(),
                });
            }

            let upgraded =
                tokio::time::timeout(UPSTREAM_UPGRADE_TIMEOUT, hyper::upgrade::on(res))
                    .await
                    .map_err(|_| {
                        UpstreamConnectError::Io("upstream CONNECT upgrade timed out".to_string())
                    })?
                    .map_err(|err| {
                        UpstreamConnectError::Io(format!("upstream CONNECT upgrade failed: {err}"))
                    })?;
            Ok(Box::new(TokioIo::new(upgraded)) as BoxedTunnelStream)
        })
    }
}

/// Configuration for [`LoopbackProxyForwarder`].
#[derive(Clone)]
pub struct LoopbackProxyConfig {
    /// Allowed relay hostnames (DNS names only; IP literals and local names rejected).
    pub allowed_relay_hosts: Vec<String>,
    /// Optional upstream corporate proxy configuration.
    pub upstream: UpstreamProxyConfig,
    /// Hard concurrent socket cap (clamped to `<= 64`).
    pub max_concurrent_sockets: usize,
}

impl fmt::Debug for LoopbackProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackProxyConfig")
            .field("allowed_relay_hosts", &self.allowed_relay_hosts)
            .field("upstream", &self.upstream)
            .field("max_concurrent_sockets", &self.max_concurrent_sockets)
            .finish()
    }
}

impl LoopbackProxyConfig {
    /// Creates a config with direct upstream dialing and the default 64-socket cap.
    pub fn new(allowed_relay_hosts: impl IntoIterator<Item = String>) -> Self {
        Self {
            allowed_relay_hosts: allowed_relay_hosts.into_iter().collect(),
            upstream: UpstreamProxyConfig::Direct,
            max_concurrent_sockets: MAX_LOOPBACK_PROXY_SOCKETS,
        }
    }

    /// Configures an explicit upstream HTTP corporate proxy and `NO_PROXY` list.
    pub fn with_upstream_proxy(mut self, proxy_url: Url, no_proxy: Vec<String>) -> Self {
        self.upstream = UpstreamProxyConfig::HttpConnect {
            proxy_url,
            no_proxy,
        };
        self
    }

    /// Sets the concurrent socket cap (always clamped to `1..=64`).
    pub fn with_max_concurrent_sockets(mut self, max: usize) -> Self {
        self.max_concurrent_sockets = max.clamp(1, MAX_LOOPBACK_PROXY_SOCKETS);
        self
    }
}

/// Running authenticated `CONNECT`-only loopback proxy forwarder bound to `127.0.0.1:<ephemeral>`.
pub struct LoopbackProxyForwarder {
    local_addr: SocketAddr,
    secret: Arc<ProxySecret>,
    allowed_hosts: Arc<ArcSwap<BTreeSet<String>>>,
    cancel: CancellationToken,
    server_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for LoopbackProxyForwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackProxyForwarder")
            .field("local_addr", &self.local_addr)
            .field("proxy_url", &self.redacted_proxy_url())
            .field("allowed_hosts_count", &self.allowed_hosts.load().len())
            .finish()
    }
}

impl LoopbackProxyForwarder {
    /// Starts the loopback forwarder on `127.0.0.1:0` with a fresh 256-bit in-memory secret.
    pub async fn start(config: LoopbackProxyConfig) -> Result<Self> {
        let connector: Arc<dyn UpstreamConnector> = match &config.upstream {
            UpstreamProxyConfig::Direct => Arc::new(DirectTcpConnector),
            UpstreamProxyConfig::HttpConnect {
                proxy_url,
                no_proxy,
            } => Arc::new(HttpUpstreamProxyConnector::new(
                proxy_url.clone(),
                no_proxy.clone(),
            )?),
        };
        Self::start_with_connector(config, connector).await
    }

    /// Starts the loopback forwarder with a custom [`UpstreamConnector`] (e.g., V2.1
    /// SSPI/GSSAPI/SOCKS5 or a deterministic test connector).
    pub async fn start_with_connector(
        config: LoopbackProxyConfig,
        connector: Arc<dyn UpstreamConnector>,
    ) -> Result<Self> {
        let allowed_set = normalize_and_validate_allowlist(config.allowed_relay_hosts)?;
        let secret = Arc::new(ProxySecret::generate()?);
        let allowed_hosts = Arc::new(ArcSwap::from_pointee(allowed_set));
        let max_sockets = config
            .max_concurrent_sockets
            .clamp(1, MAX_LOOPBACK_PROXY_SOCKETS);
        let permits = Arc::new(Semaphore::new(max_sockets));

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let local_addr = listener.local_addr()?;
        let cancel = CancellationToken::new();

        let state = Arc::new(ForwarderState {
            secret: secret.clone(),
            allowed_hosts: allowed_hosts.clone(),
            connector,
        });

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
                                warn!(%err, "loopback proxy accept error");
                                continue;
                            }
                        };
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            debug!("loopback proxy reached concurrent socket cap; dropping connection");
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let conn_state = state.clone();
                        let conn_cancel = accept_cancel.clone();
                        let conn_permit = Arc::new(std::sync::Mutex::new(Some(permit)));
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc_permit = conn_permit.clone();
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let st = conn_state.clone();
                                let p = svc_permit.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_proxy_request(req, st, p).await,
                                    )
                                }
                            });
                            let conn = server_http1::Builder::new()
                                .keep_alive(false)
                                .timer(TokioTimer::new())
                                .header_read_timeout(HEADER_READ_TIMEOUT)
                                .preserve_header_case(false)
                                .serve_connection(io, svc)
                                .with_upgrades();
                            tokio::select! {
                                _ = conn_cancel.cancelled() => {}
                                res = conn => {
                                    if let Err(err) = res {
                                        debug!(%err, "loopback proxy connection ended");
                                    }
                                }
                            }
                            // If not transferred into an upgraded tunnel, drop permit on exit.
                            drop(conn_permit);
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            secret,
            allowed_hosts,
            cancel,
            server_task: Some(server_task),
        })
    }

    /// Returns the bound loopback socket address (`127.0.0.1:<ephemeral>`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the authenticated loopback URL to pass directly to `iroh::Builder::proxy_url`.
    ///
    /// Never log this URL directly; use [`Self::redacted_proxy_url`] for diagnostics.
    pub fn proxy_url(&self) -> Url {
        self.secret.build_loopback_url(self.local_addr)
    }

    /// Returns a credential-masked representation safe for logs and `Debug`.
    pub fn redacted_proxy_url(&self) -> String {
        redact_url(&self.proxy_url())
    }

    /// Atomically updates the strict `CONNECT` relay hostname allowlist.
    pub fn update_allowed_relay_hosts(
        &self,
        hosts: impl IntoIterator<Item = String>,
    ) -> Result<()> {
        let next = normalize_and_validate_allowlist(hosts)?;
        self.allowed_hosts.store(Arc::new(next));
        Ok(())
    }

    /// Gracefully stops the loopback forwarder listener and active tasks.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.server_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for LoopbackProxyForwarder {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct ForwarderState {
    secret: Arc<ProxySecret>,
    allowed_hosts: Arc<ArcSwap<BTreeSet<String>>>,
    connector: Arc<dyn UpstreamConnector>,
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<ForwarderState>,
    conn_permit: Arc<std::sync::Mutex<Option<OwnedSemaphorePermit>>>,
) -> Response<Full<Bytes>> {
    // 1. Constant-time Proxy-Authorization check (must happen before any egress work).
    let authed = req
        .headers()
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|val| state.secret.verify_proxy_authorization(val));

    if !authed {
        return Response::builder()
            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
            .header(
                header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"hogman-loopback\""),
            )
            .body(Full::new(Bytes::from_static(
                b"proxy authentication required",
            )))
            .expect("valid 407 response");
    }

    // 2. Reject ALL non-CONNECT HTTP methods (GET, POST, etc.).
    if req.method() != Method::CONNECT {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, HeaderValue::from_static("CONNECT"))
            .body(Full::new(Bytes::from_static(
                b"only CONNECT tunnels are permitted",
            )))
            .expect("valid 405 response");
    }

    // 3. Strictly validate `<configured_relay_host>:443` against the allowlist.
    let allowed = state.allowed_hosts.load();
    let target_host = match validate_connect_target(req.uri(), &allowed) {
        Ok(host) => host,
        Err(reason) => {
            debug!(reason, "rejected CONNECT target");
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Full::new(Bytes::from(reason)))
                .expect("valid 403 response");
        }
    };

    // 4. Dial upstream (loopback Proxy-Authorization is never forwarded).
    let mut upstream = match state
        .connector
        .connect_tunnel(&target_host, ALLOWED_CONNECT_PORT)
        .await
    {
        Ok(stream) => stream,
        Err(UpstreamConnectError::ProxyAuthChallenge { status, challenges }) => {
            let mut builder = Response::builder()
                .status(StatusCode::from_u16(status).unwrap_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED));
            for challenge in challenges {
                if let Ok(val) = HeaderValue::from_str(&challenge) {
                    builder = builder.header(header::PROXY_AUTHENTICATE, val);
                }
            }
            return builder
                .body(Full::new(Bytes::from_static(
                    b"upstream proxy authentication required",
                )))
                .expect("valid upstream 407 response");
        }
        Err(UpstreamConnectError::ForbiddenDestination(_)) => {
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Full::new(Bytes::from_static(
                    b"destination address forbidden",
                )))
                .expect("valid 403 response");
        }
        Err(UpstreamConnectError::UpstreamRejected { status }) => {
            let code = StatusCode::BAD_GATEWAY;
            return Response::builder()
                .status(code)
                .body(Full::new(Bytes::from(format!(
                    "upstream proxy rejected CONNECT (HTTP {status})"
                ))))
                .expect("valid 502 response");
        }
        Err(UpstreamConnectError::Io(_)) => {
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Full::new(Bytes::from_static(b"upstream dial failed")))
                .expect("valid 502 response");
        }
    };

    // 5. Complete HTTP CONNECT upgrade and transfer the socket permit into the tunnel task
    //    so the <= 64 concurrent socket cap holds for the entire tunnel lifetime.
    let tunnel_permit = conn_permit.lock().expect("poisoned").take();
    tokio::spawn(async move {
        let _tunnel_permit = tunnel_permit;
        match tokio::time::timeout(UPSTREAM_UPGRADE_TIMEOUT, hyper::upgrade::on(req)).await {
            Ok(Ok(upgraded)) => {
                let mut client = TokioIo::new(upgraded);
                if let Err(err) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                    debug!(%err, "CONNECT tunnel closed");
                }
            }
            Ok(Err(err)) => {
                debug!(%err, "CONNECT upgrade failed");
            }
            Err(_) => {
                debug!("CONNECT upgrade timed out");
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid 200 CONNECT response")
}

/// Validates and normalizes an allowlist of relay hostnames.
pub fn normalize_and_validate_allowlist(
    hosts: impl IntoIterator<Item = String>,
) -> Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    for raw in hosts {
        let normalized = validate_relay_hostname(&raw)
            .map_err(|reason| NetError::Proxy(format!("invalid relay host '{raw}': {reason}")))?;
        set.insert(normalized);
    }
    Ok(set)
}

/// Strictly validates a `CONNECT` target URI against `<configured_relay_host>:443`.
pub fn validate_connect_target(
    uri: &http::Uri,
    allowed_hosts: &BTreeSet<String>,
) -> std::result::Result<String, String> {
    if uri.scheme().is_some() || uri.path_and_query().is_some() {
        return Err("CONNECT target must be authority-form host:port only".to_string());
    }
    let Some(authority) = uri.authority() else {
        return Err("CONNECT target missing authority".to_string());
    };
    let raw = authority.as_str();
    if raw.contains('@') || raw.contains('[') || raw.contains(']') {
        return Err("userinfo and IPv6 literals are forbidden".to_string());
    }
    let Some((host_raw, port_raw)) = raw.rsplit_once(':') else {
        return Err("CONNECT target missing explicit port".to_string());
    };
    let port: u16 = port_raw
        .parse()
        .map_err(|_| "CONNECT target has invalid port".to_string())?;
    if port != ALLOWED_CONNECT_PORT {
        return Err(format!(
            "only port {ALLOWED_CONNECT_PORT} is allowed (got {port})"
        ));
    }

    let normalized_host = validate_relay_hostname(host_raw)?;
    if !allowed_hosts.contains(&normalized_host) {
        return Err("target host is not in configured relay allowlist".to_string());
    }
    Ok(normalized_host)
}

/// Validates that `raw` is a public DNS relay hostname (never an IP literal, loopback,
/// numeric IP obfuscation, or local/IMDS hostname).
pub fn validate_relay_hostname(raw: &str) -> std::result::Result<String, String> {
    let host = raw.trim().to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("hostname length out of bounds".to_string());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("malformed hostname dots".to_string());
    }
    // Reject all IPv4 / IPv6 literals immediately.
    if host.parse::<IpAddr>().is_ok() || host.contains(':') {
        return Err("IP literals are forbidden".to_string());
    }
    // Reject single-label names (e.g. `localhost`, decimal/hex/octal integer IPs like `0x7f000001`).
    if !host.contains('.') {
        return Err("single-label and numeric hostnames are forbidden".to_string());
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".arpa")
    {
        return Err("local/internal hostnames are forbidden".to_string());
    }

    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS label length".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS label cannot start or end with hyphen".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("DNS label contains invalid characters".to_string());
        }
        last_label = label;
    }

    // Reject all-numeric TLDs (catches octal/hex dotted IPv4 tricks like `0177.0.0.1` or `127.0.1`).
    if last_label.bytes().all(|b| b.is_ascii_digit())
        || last_label.starts_with("0x") && last_label[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("numeric IP-like hostnames are forbidden".to_string());
    }

    Ok(host)
}

/// Returns `true` if `ip` is loopback, RFC 1918 private, link-local/IMDS, ULA, CGNAT,
/// unspecified, multicast, broadcast, or an IPv4-mapped IPv6 equivalent.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            is_forbidden_ipv6(v6)
        }
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()                      // 127.0.0.0/8
        || ip.is_private()                // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()             // 169.254.0.0/16 (includes IMDS 169.254.169.254)
        || ip.is_unspecified()            // 0.0.0.0/8
        || o[0] == 0                      // 0.0.0.0/8 current network
        || ip.is_broadcast()              // 255.255.255.255
        || ip.is_multicast()              // 224.0.0.0/4
        || ip.is_documentation()          // TEST-NET ranges
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let is_nat64_well_known =
        s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_nat64_local = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001;
    let is_ipv4_compatible =
        s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_ipv4_translated =
        s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0;
    let is_6to4 = s[0] == 0x2002;
    let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
    let is_documentation = s[0] == 0x2001 && s[1] == 0x0db8;
    let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;

    ip.is_loopback()                      // ::1
        || ip.is_unspecified()            // ::
        || ip.is_multicast()              // ff00::/8
        || (s[0] & 0xfe00) == 0xfc00      // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80      // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0      // fec0::/10 deprecated site-local
        || is_nat64_well_known            // 64:ff9b::/96 NAT64 well-known prefix
        || is_nat64_local                 // 64:ff9b:1::/48 NAT64 local-use prefix
        || is_ipv4_compatible             // ::/96 deprecated IPv4-compatible
        || is_ipv4_translated             // ::ffff:0:0:0/96 IPv4-translated (SIIT)
        || is_6to4                        // 2002::/16 6to4
        || is_teredo                      // 2001::/32 Teredo
        || is_documentation               // 2001:db8::/32 documentation
        || is_discard                     // 100::/64 discard-only
}

/// Evaluates standard `NO_PROXY` rules against `(host, port)`.
///
/// If a `NO_PROXY` entry specifies an explicit `:port` suffix, it only matches
/// requests targeting that exact `port`.
pub fn should_bypass_proxy(host: &str, port: u16, no_proxy: &[String]) -> bool {
    let host = host.trim().to_ascii_lowercase();
    for raw_entry in no_proxy {
        for part in raw_entry.split(',') {
            let entry = part.trim().to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if entry == "*" {
                return true;
            }
            let (raw_host, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
                let Some((h, after)) = rest.split_once(']') else {
                    continue;
                };
                if after.is_empty() {
                    (h, None)
                } else if let Some(p_str) = after.strip_prefix(':') {
                    let Ok(p) = p_str.parse::<u16>() else {
                        continue;
                    };
                    (h, Some(p))
                } else {
                    continue;
                }
            } else if let Some((h, p_str)) = entry.rsplit_once(':') {
                if !h.contains(':') {
                    let Ok(p) = p_str.parse::<u16>() else {
                        continue;
                    };
                    (h, Some(p))
                } else {
                    (entry.as_str(), None)
                }
            } else {
                (entry.as_str(), None)
            };

            if let Some(ep) = entry_port
                && ep != port
            {
                continue;
            }
            let entry_host = raw_host.trim_start_matches('.');
            if entry_host.is_empty() {
                continue;
            }
            if host == entry_host {
                return true;
            }
            if host.len() > entry_host.len()
                && host.ends_with(entry_host)
                && host.as_bytes()[host.len() - entry_host.len() - 1] == b'.'
            {
                return true;
            }
        }
    }
    false
}

/// Builds a `Basic ...` `Proxy-Authorization` header value from a URL's userinfo, if present.
pub(crate) fn basic_proxy_auth_header_from_url(url: &Url) -> Option<HeaderValue> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let user = percent_decode(url.username().as_bytes());
    let pass = percent_decode(url.password().unwrap_or_default().as_bytes());
    let mut combined = Vec::with_capacity(user.len() + 1 + pass.len());
    combined.extend_from_slice(&user);
    combined.push(b':');
    combined.extend_from_slice(&pass);
    let encoded = base64_encode(&combined);
    let mut val = HeaderValue::from_str(&format!("Basic {encoded}")).ok()?;
    val.set_sensitive(true);
    Some(val)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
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

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(input[i + 1]), hex_nibble(input[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Test connector that pipes CONNECT tunnels for the allowlisted relay host to a local
    /// loopback echo server without relaxing any production CONNECT validation rules.
    #[derive(Debug)]
    struct LocalEchoConnector {
        echo_addr: SocketAddr,
    }

    impl UpstreamConnector for LocalEchoConnector {
        fn connect_tunnel(
            &self,
            _host: &str,
            port: u16,
        ) -> BoxFuture<'_, std::result::Result<BoxedTunnelStream, UpstreamConnectError>> {
            assert_eq!(port, ALLOWED_CONNECT_PORT);
            let addr = self.echo_addr;
            Box::pin(async move {
                let s = TcpStream::connect(addr)
                    .await
                    .map_err(|e| UpstreamConnectError::Io(e.to_string()))?;
                Ok(Box::new(s) as BoxedTunnelStream)
            })
        }
    }

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    async fn send_raw_http(addr: SocketAddr, raw: &[u8]) -> (String, TcpStream) {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(raw).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]).into_owned();
        (resp, sock)
    }

    #[tokio::test]
    async fn loopback_proxy_enforces_auth_connect_allowlist_and_masked_debug() {
        let echo_addr = spawn_echo_server().await;
        let cfg = LoopbackProxyConfig::new(["relay-1.example.com".to_string()]);
        let forwarder = LoopbackProxyForwarder::start_with_connector(
            cfg,
            Arc::new(LocalEchoConnector { echo_addr }),
        )
        .await
        .expect("start forwarder");

        let url = forwarder.proxy_url();
        assert_eq!(url.username(), LOOPBACK_PROXY_USERNAME);
        let secret_hex = url.password().expect("hex64 password");
        assert_eq!(secret_hex.len(), 64);
        assert!(secret_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        // Masked Debug MUST NOT expose the 64-hex secret anywhere!
        let dbg_str = format!("{forwarder:?}");
        assert!(
            !dbg_str.contains(secret_hex),
            "Debug leaked proxy secret: {dbg_str}"
        );
        let redacted = forwarder.redacted_proxy_url();
        assert!(!redacted.contains(secret_hex));

        let valid_auth = basic_proxy_auth_header_from_url(&url)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let addr = forwarder.local_addr();

        // 1. Valid hex64 auth + configured relay host:443 PASSES and tunnels bytes!
        let req = format!(
            "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: {valid_auth}\r\n\r\n"
        );
        let (resp, mut sock) = send_raw_http(addr, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "expected 200 CONNECT, got: {resp}"
        );
        sock.write_all(b"ping-through-tunnel").await.unwrap();
        let mut echo = [0u8; 19];
        sock.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping-through-tunnel");
        drop(sock);

        // 2. Wrong auth -> 407
        let bad_auth = base64_encode(b"hogman:0000000000000000000000000000000000000000000000000000000000000000");
        let req = format!(
            "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: Basic {bad_auth}\r\n\r\n"
        );
        let (resp, _) = send_raw_http(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 407"), "expected 407, got: {resp}");

        // Missing auth -> 407
        let (resp, _) = send_raw_http(
            addr,
            b"CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 407"), "expected 407, got: {resp}");

        // 3. Plain HTTP GET rejected (405)
        let req = format!(
            "GET http://relay-1.example.com/generate_204 HTTP/1.1\r\nHost: relay-1.example.com\r\nProxy-Authorization: {valid_auth}\r\n\r\n"
        );
        let (resp, _) = send_raw_http(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 405"), "expected 405, got: {resp}");

        // 4. Non-443 port rejected (403)
        let req = format!(
            "CONNECT relay-1.example.com:8443 HTTP/1.1\r\nHost: relay-1.example.com:8443\r\nProxy-Authorization: {valid_auth}\r\n\r\n"
        );
        let (resp, _) = send_raw_http(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 403"), "expected 403, got: {resp}");

        // 5. IP literals, loopback, RFC 1918, IMDS, and non-configured hosts rejected (403)
        for bad_target in [
            "127.0.0.1:443",
            "169.254.169.254:443",
            "10.0.0.1:443",
            "192.168.1.1:443",
            "[::1]:443",
            "localhost:443",
            "metadata.google.internal:443",
            "evil.example.com:443",
        ] {
            let req = format!(
                "CONNECT {bad_target} HTTP/1.1\r\nHost: {bad_target}\r\nProxy-Authorization: {valid_auth}\r\n\r\n"
            );
            let (resp, _) = send_raw_http(addr, req.as_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "expected 403 for {bad_target}, got: {resp}"
            );
        }

        forwarder.shutdown().await;
    }

    #[tokio::test]
    async fn upstream_proxy_strips_loopback_auth_and_honors_no_proxy() {
        // Mock corporate proxy that inspects received Proxy-Authorization header and tunnels to echo.
        let echo_addr = spawn_echo_server().await;
        let corp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let corp_addr = corp_listener.local_addr().unwrap();
        let observed_auth = Arc::new(tokio::sync::Mutex::new(None::<String>));
        let observed_clone = observed_auth.clone();

        tokio::spawn(async move {
            let (stream, _) = corp_listener.accept().await.unwrap();
            let svc = service_fn(move |req: Request<Incoming>| {
                let obs = observed_clone.clone();
                async move {
                    let auth = req
                        .headers()
                        .get(header::PROXY_AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    *obs.lock().await = auth;
                    let mut upstream = TcpStream::connect(echo_addr).await.unwrap();
                    tokio::spawn(async move {
                        let upgraded = hyper::upgrade::on(req).await.unwrap();
                        let mut client = TokioIo::new(upgraded);
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                }
            });
            let _ = server_http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });

        let upstream_url = Url::parse(&format!("http://corpuser:corppass@{corp_addr}")).unwrap();
        let cfg = LoopbackProxyConfig::new(["relay.example.com".to_string()])
            .with_upstream_proxy(upstream_url, vec!["bypass.example.com".to_string()]);
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("corppass"), "Debug leaked upstream pass!");

        let forwarder = LoopbackProxyForwarder::start(cfg).await.unwrap();
        let lb_url = forwarder.proxy_url();
        let lb_secret = lb_url.password().unwrap().to_string();
        let lb_auth = basic_proxy_auth_header_from_url(&lb_url)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let req = format!(
            "CONNECT relay.example.com:443 HTTP/1.1\r\nHost: relay.example.com:443\r\nProxy-Authorization: {lb_auth}\r\n\r\n"
        );
        let (resp, mut sock) = send_raw_http(forwarder.local_addr(), req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        sock.write_all(b"corp-ok").await.unwrap();
        let mut buf = [0u8; 7];
        sock.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"corp-ok");
        drop(sock);

        // Verify upstream received ONLY corpuser:corppass, NEVER the loopback hex64 secret!
        let upstream_hdr = observed_auth.lock().await.clone().unwrap();
        assert_eq!(
            upstream_hdr,
            format!("Basic {}", base64_encode(b"corpuser:corppass"))
        );
        assert!(!upstream_hdr.contains(&lb_secret));

        // Verify NO_PROXY rules (including port matching!)
        assert!(should_bypass_proxy(
            "relay.bypass.example.com",
            443,
            &[".bypass.example.com".to_string()]
        ));
        assert!(should_bypass_proxy(
            "bypass.example.com",
            443,
            &["bypass.example.com".to_string()]
        ));
        assert!(should_bypass_proxy(
            "bypass.example.com",
            443,
            &["bypass.example.com:443".to_string()]
        ));
        assert!(!should_bypass_proxy(
            "bypass.example.com",
            443,
            &["bypass.example.com:8080".to_string()]
        ));
        assert!(!should_bypass_proxy(
            "notbypass.example.com",
            443,
            &["bypass.example.com".to_string()]
        ));

        forwarder.shutdown().await;
    }

    #[test]
    fn forbidden_ip_checks_cover_imds_loopback_and_private_ranges() {
        assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("10.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("172.16.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("192.168.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("100.64.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::1".parse().unwrap()));
        assert!(is_forbidden_ip("fe80::1".parse().unwrap()));
        assert!(is_forbidden_ip("fd00::1".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:169.254.169.254".parse().unwrap()));
        // Transition, NAT64, 6to4, Teredo, documentation, discard, IPv4-compat/translated:
        assert!(is_forbidden_ip("64:ff9b::169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("64:ff9b:1::10.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:0:169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(is_forbidden_ip("2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap()));
        assert!(is_forbidden_ip("2001:db8::1".parse().unwrap()));
        assert!(is_forbidden_ip("100::1".parse().unwrap()));
        assert!(!is_forbidden_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_forbidden_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_forbidden_ip("2001:4860:4860::8888".parse().unwrap()));
    }

    #[tokio::test]
    async fn redteam_a_m6_407_sockets_do_not_hold_keepalive_permits() {
        let echo_addr = spawn_echo_server().await;
        let cfg = LoopbackProxyConfig::new(["relay-1.example.com".to_string()])
            .with_max_concurrent_sockets(2);
        let forwarder = LoopbackProxyForwarder::start_with_connector(
            cfg,
            Arc::new(LocalEchoConnector { echo_addr }),
        )
        .await
        .unwrap();

        let addr = forwarder.local_addr();
        let unauthed_req =
            b"CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\n\r\n";

        // Hold open client handles to 10 rejected 407 sockets; server MUST close each
        // immediately (keep_alive = false) so permits are freed and never exhausted!
        let mut held = Vec::new();
        for _ in 0..10 {
            let (resp, mut sock) = send_raw_http(addr, unauthed_req).await;
            assert!(resp.starts_with("HTTP/1.1 407"), "got: {resp}");
            // Wait until server closes socket (EOF) confirming connection ended.
            let mut eof_buf = [0u8; 16];
            let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut eof_buf))
                .await
                .expect("server must close 407 socket promptly")
                .unwrap();
            assert_eq!(n, 0, "expected EOF after 407 with keep_alive=false");
            held.push(sock);
        }

        // Legitimate authenticated CONNECT still succeeds immediately!
        let url = forwarder.proxy_url();
        let auth = basic_proxy_auth_header_from_url(&url)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let req = format!(
            "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let (resp, _sock) = send_raw_http(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        drop(held);
        forwarder.shutdown().await;
    }

    #[tokio::test]
    async fn loopback_proxy_enforces_concurrent_socket_cap() {
        let echo_addr = spawn_echo_server().await;
        let cfg = LoopbackProxyConfig::new(["relay-1.example.com".to_string()])
            .with_max_concurrent_sockets(2);
        let forwarder = LoopbackProxyForwarder::start_with_connector(
            cfg,
            Arc::new(LocalEchoConnector { echo_addr }),
        )
        .await
        .unwrap();

        let url = forwarder.proxy_url();
        let auth = basic_proxy_auth_header_from_url(&url)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let req = format!(
            "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
        );

        let (r1, _s1) = send_raw_http(forwarder.local_addr(), req.as_bytes()).await;
        assert!(r1.starts_with("HTTP/1.1 200"));
        let (r2, _s2) = send_raw_http(forwarder.local_addr(), req.as_bytes()).await;
        assert!(r2.starts_with("HTTP/1.1 200"));

        // 3rd concurrent socket exceeds cap=2 and must be dropped immediately (EOF or reset).
        let mut s3 = TcpStream::connect(forwarder.local_addr()).await.unwrap();
        let _ = s3.write_all(req.as_bytes()).await;
        let mut buf = [0u8; 64];
        let third_res = tokio::time::timeout(Duration::from_secs(2), s3.read(&mut buf))
            .await
            .expect("3rd socket should close promptly");
        assert!(
            matches!(third_res, Ok(0) | Err(_)),
            "expected dropped 3rd socket, got {third_res:?}"
        );

        forwarder.shutdown().await;
    }
}
