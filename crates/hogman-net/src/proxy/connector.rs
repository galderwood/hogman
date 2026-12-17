use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tracing::debug;
use url::Url;

use super::auth::basic_proxy_auth_header_from_url;
use super::policy::{is_forbidden_ip, should_bypass_proxy};
use crate::transport::BoxFuture;
use crate::{NetError, Result, redact_url};

/// Timeout when dialing upstream relay or corporate proxy.
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Timeout waiting for an HTTP `CONNECT` upgrade to complete.
pub(super) const UPSTREAM_UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);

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
/// [`super::LoopbackProxyForwarder`].
pub trait UpstreamConnector: fmt::Debug + Send + Sync + 'static {
    fn connect_tunnel(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'_, std::result::Result<BoxedTunnelStream, UpstreamConnectError>>;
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
