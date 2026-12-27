use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use super::auth::ProxySecret;
use super::connector::{
    DirectTcpConnector, HttpUpstreamProxyConnector, UPSTREAM_UPGRADE_TIMEOUT, UpstreamConnectError,
    UpstreamConnector, UpstreamProxyConfig,
};
use super::policy::{
    ALLOWED_CONNECT_PORT, normalize_and_validate_allowlist, validate_connect_target,
};
use crate::{Result, redact_url};

/// Hard ceiling on concurrent sockets handled by the loopback proxy forwarder.
pub const MAX_LOOPBACK_PROXY_SOCKETS: usize = 64;

/// Read timeout for the initial HTTP `CONNECT` request headers on loopback.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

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
                            let svc_cancel = conn_cancel.clone();
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let st = conn_state.clone();
                                let p = svc_permit.clone();
                                let c = svc_cancel.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_proxy_request(req, st, p, c).await,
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
    conn_cancel: CancellationToken,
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
            let mut builder = Response::builder().status(
                StatusCode::from_u16(status).unwrap_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED),
            );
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
    //    so the <= 64 concurrent socket cap holds for the entire tunnel lifetime and shutdown
    //    promptly cancels any upgraded tunnel.
    let tunnel_permit = conn_permit.lock().expect("poisoned").take();
    tokio::spawn(async move {
        let _tunnel_permit = tunnel_permit;
        let upgrade_res = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => return,
            res = tokio::time::timeout(UPSTREAM_UPGRADE_TIMEOUT, hyper::upgrade::on(req)) => res,
        };
        match upgrade_res {
            Ok(Ok(upgraded)) => {
                let mut client = TokioIo::new(upgraded);
                tokio::select! {
                    biased;
                    _ = conn_cancel.cancelled() => {
                        debug!("CONNECT tunnel cancelled on loopback proxy shutdown");
                    }
                    res = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut upstream, 64 * 1024, 64 * 1024) => {
                        if let Err(err) = res {
                            debug!(%err, "CONNECT tunnel closed");
                        }
                    }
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
