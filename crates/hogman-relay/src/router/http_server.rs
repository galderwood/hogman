//! Outer `hyper` HTTP(S) relay server (strict V3 WS upgrade + per-IP connection caps)
//! and internal admin HTTP(S)/mTLS server.

use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, CONNECTION, RETRY_AFTER, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use iroh_relay::http::{
    CLIENT_AUTH_HEADER, ProtocolVersion, RELAY_PROBE_RELATIVE_PATH, RELAY_RELATIVE_PATH,
};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::RelayRouter;
use super::framing::{RelayIo, derive_ws_accept_key};
use super::quota::{TcpConnGuards, TcpIpGuard};
use crate::acl::{AclPushAuth, AclStore, handle_admin_request};
use crate::metrics::RelayMetrics;
use crate::{RelayError, Result, normalize_rate_limit_ip};

/// Maximum concurrent connections accepted by [`AdminHttpServer`].
pub const MAX_ADMIN_CONCURRENT_CONNECTIONS: usize = 32;

/// Maximum TLS handshake duration on [`AdminHttpServer`].
const ADMIN_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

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
                        let Some(ip_guard) = TcpIpGuard::try_acquire(
                            per_ip.clone(),
                            normalize_rate_limit_ip(peer_addr.ip()),
                            max_per_ip,
                        ) else {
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
                                .keep_alive(false)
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
                .filter(|s| {
                    s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
                })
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

    // Total capacity exhausted: reject BEFORE WebSocket upgrade & V3 auth handshake
    // with HTTP `503 Service Unavailable` + `Retry-After` (NEVER `Access::Deny`) (`#4322 #2`).
    if router.is_total_capacity_full() {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(RETRY_AFTER, "5")
            .body(Full::new(Bytes::from_static(
                b"relay capacity limit reached",
            )))
            .expect("valid 503 response");
    }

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
        let tls_acceptor = config_tls_acceptor(tls_config);
        let permits = Arc::new(Semaphore::new(MAX_ADMIN_CONCURRENT_CONNECTIONS));

        info!(%local_addr, tls = tls_acceptor.is_some(), "hogman-relay admin/metrics server listening");

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { continue };
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            debug!("admin server reached max concurrency cap; dropping connection");
                            drop(tcp);
                            continue;
                        };
                        let acceptor = tls_acceptor.clone();
                        let acl = acl_store.clone();
                        let auth = auth.clone();
                        let m = metrics.clone();
                        let c = loop_cancel.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            match acceptor {
                                Some(acc) => {
                                    let Ok(Ok(tls)) = tokio::time::timeout(
                                        ADMIN_TLS_HANDSHAKE_TIMEOUT,
                                        acc.accept(tcp),
                                    )
                                    .await
                                    else {
                                        return;
                                    };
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
                                        .keep_alive(false)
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
                                        .keep_alive(false)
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

fn config_tls_acceptor(tls_config: Option<Arc<rustls::ServerConfig>>) -> Option<TlsAcceptor> {
    tls_config.map(TlsAcceptor::from)
}

/// Builds a `rustls::ServerConfig` for [`AdminHttpServer`], optionally enforcing
/// WebPKI client certificate authentication against `client_ca_certs`.
pub fn build_admin_tls_config(
    cert_chain: Vec<rustls_pki_types::CertificateDer<'static>>,
    private_key: rustls_pki_types::PrivateKeyDer<'static>,
    client_ca_certs: Option<Vec<rustls_pki_types::CertificateDer<'static>>>,
) -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|err| RelayError::Tls(format!("admin TLS versions failed: {err}")))?;

    let server_cfg = if let Some(ca_certs) = client_ca_certs {
        if ca_certs.is_empty() {
            return Err(RelayError::Tls(
                "admin client CA bundle must contain at least one certificate".to_owned(),
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| RelayError::Tls(format!("add admin client CA failed: {err}")))?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider,
        )
        .build()
        .map_err(|err| RelayError::Tls(format!("build admin client verifier failed: {err}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(cert_chain, private_key)
            .map_err(|err| RelayError::Tls(format!("admin mTLS cert/key failed: {err}")))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|err| RelayError::Tls(format!("admin TLS cert/key failed: {err}")))?
    };

    Ok(Arc::new(server_cfg))
}

trait MapOkInfallible: std::future::Future + Sized {
    async fn map_ok_infallible(self) -> std::result::Result<Self::Output, Infallible> {
        Ok(self.await)
    }
}

impl<F: std::future::Future> MapOkInfallible for F {}
