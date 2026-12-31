use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, header};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

use super::ca::{CaRootMode, build_ca_tls_config};
use crate::{PreflightError, ensure_crypto_provider};

/// Builds a `Basic ...` `Proxy-Authorization` header value from a URL's userinfo, if present.
fn basic_proxy_auth_header_from_url(url: &Url) -> Option<HeaderValue> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let user = Zeroizing::new(percent_decode(url.username().as_bytes()));
    let pass = Zeroizing::new(percent_decode(
        url.password().unwrap_or_default().as_bytes(),
    ));
    let mut combined = Zeroizing::new(Vec::with_capacity(user.len() + 1 + pass.len()));
    combined.extend_from_slice(&user);
    combined.push(b':');
    combined.extend_from_slice(&pass);
    let encoded = Zeroizing::new(base64_encode(&combined));
    let raw_hdr = Zeroizing::new(format!("Basic {}", encoded.as_str()));
    let mut val = HeaderValue::from_str(&raw_hdr).ok()?;
    val.set_sensitive(true);
    Some(val)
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

/// Successful preflight `/ping` diagnostic result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightReport {
    pub relay_url: Url,
    pub status: u16,
    pub latency: Duration,
    pub via_proxy: bool,
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn validate_preflight_proxy_scheme(proxy: &Url) -> std::result::Result<(), PreflightError> {
    let scheme = proxy.scheme();
    if scheme.eq_ignore_ascii_case("http") {
        return Ok(());
    }
    if scheme.eq_ignore_ascii_case("https") || scheme.to_ascii_lowercase().starts_with("socks") {
        return Err(PreflightError::InvalidUrl(format!(
            "HTTPS/SOCKS proxy preflight (scheme '{scheme}') is not supported without TLS-to-proxy"
        )));
    }
    Err(PreflightError::InvalidUrl(format!(
        "unsupported proxy scheme '{scheme}' for relay preflight (only http:// proxies are supported)"
    )))
}

/// Runs a preflight `GET /ping` diagnostic against `relay_url` (directly or through
/// `proxy_url`), surfacing `407 Proxy Authentication Required`, `UnknownIssuer` TLS
/// inspection failures, and proxy tunnel failures cleanly without ever logging credentials.
///
/// Loopback relay targets (`127.0.0.1`, `::1`, `localhost`) always bypass `proxy_url`.
/// Non-`http://` proxy schemes (including `https://` and `socks*://`) fail closed without
/// dialing the proxy so proxy credentials are never transmitted over plaintext TCP.
pub async fn preflight_relay_ping(
    relay_url: &Url,
    proxy_url: Option<&Url>,
    ca_mode: &CaRootMode,
    timeout: Duration,
) -> std::result::Result<PreflightReport, PreflightError> {
    ensure_crypto_provider();

    let scheme = relay_url.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(PreflightError::InvalidUrl(format!(
            "unsupported relay scheme '{scheme}'"
        )));
    }
    let relay_host = relay_url
        .host_str()
        .ok_or_else(|| PreflightError::InvalidUrl("relay URL missing host".into()))?
        .to_string();
    let relay_port = relay_url
        .port_or_known_default()
        .ok_or_else(|| PreflightError::InvalidUrl("relay URL missing port".into()))?;
    let ping_url = relay_url
        .join("ping")
        .map_err(|err| PreflightError::InvalidUrl(format!("invalid /ping join: {err}")))?;

    let effective_proxy = if is_loopback_host(&relay_host) {
        None
    } else {
        proxy_url
    };
    if let Some(proxy) = effective_proxy {
        validate_preflight_proxy_scheme(proxy)?;
    }

    let start = Instant::now();
    let fut = preflight_inner(
        relay_url,
        &ping_url,
        scheme == "https",
        &relay_host,
        relay_port,
        effective_proxy,
        ca_mode,
    );

    let status = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| PreflightError::Timeout)??;

    if status != StatusCode::OK {
        return Err(PreflightError::UnexpectedStatus {
            relay_host,
            status: status.as_u16(),
        });
    }

    Ok(PreflightReport {
        relay_url: relay_url.clone(),
        status: status.as_u16(),
        latency: start.elapsed(),
        via_proxy: effective_proxy.is_some(),
    })
}

async fn preflight_inner(
    _relay_url: &Url,
    ping_url: &Url,
    use_tls: bool,
    relay_host: &str,
    relay_port: u16,
    proxy_url: Option<&Url>,
    ca_mode: &CaRootMode,
) -> std::result::Result<StatusCode, PreflightError> {
    let tls_connector = if use_tls {
        let ca_tls =
            build_ca_tls_config(ca_mode).map_err(|err| PreflightError::TlsHandshakeFailed {
                relay_host: relay_host.to_string(),
                detail: err.to_string(),
            })?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg =
            ca_tls
                .client_config(provider)
                .map_err(|err| PreflightError::TlsHandshakeFailed {
                    relay_host: relay_host.to_string(),
                    detail: err.to_string(),
                })?;
        Some(TlsConnector::from(Arc::new(client_cfg)))
    } else {
        None
    };

    match (proxy_url, use_tls) {
        // HTTPS through HTTP CONNECT proxy
        (Some(proxy), true) => {
            validate_preflight_proxy_scheme(proxy)?;
            let proxy_host = proxy
                .host_str()
                .ok_or_else(|| PreflightError::InvalidUrl("proxy URL missing host".into()))?
                .to_string();
            let proxy_port = proxy.port_or_known_default().unwrap_or(80);
            let tcp = TcpStream::connect((proxy_host.as_str(), proxy_port))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                })?;

            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                })?;
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });

            let authority = format!("{relay_host}:{relay_port}");
            let mut req_builder = Request::builder()
                .method(Method::CONNECT)
                .uri(&authority)
                .header(header::HOST, &authority);
            if let Some(auth) = basic_proxy_auth_header_from_url(proxy) {
                req_builder = req_builder.header(header::PROXY_AUTHORIZATION, auth);
            }
            let req = req_builder
                .body(Empty::<Bytes>::new())
                .map_err(|err| PreflightError::InvalidUrl(err.to_string()))?;

            let res =
                sender
                    .send_request(req)
                    .await
                    .map_err(|err| PreflightError::ConnectFailed {
                        host: proxy_host.clone(),
                        detail: err.to_string(),
                    })?;

            if res.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                let authenticate_headers = res
                    .headers()
                    .get_all(header::PROXY_AUTHENTICATE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
                    .collect();
                return Err(PreflightError::ProxyAuthRequired {
                    proxy_host,
                    authenticate_headers,
                });
            }
            if !res.status().is_success() {
                return Err(PreflightError::ProxyConnectFailed {
                    proxy_host,
                    status: res.status().as_u16(),
                });
            }

            let upgraded =
                hyper::upgrade::on(res)
                    .await
                    .map_err(|err| PreflightError::ConnectFailed {
                        host: proxy_host,
                        detail: err.to_string(),
                    })?;
            let server_name = ServerName::try_from(relay_host.to_string()).map_err(|_| {
                PreflightError::InvalidUrl(format!("invalid TLS server name '{relay_host}'"))
            })?;
            let tls_stream = tls_connector
                .expect("tls_connector present")
                .connect(server_name, TokioIo::new(upgraded))
                .await
                .map_err(|err| classify_tls_io_error(relay_host, err))?;

            send_http1_ping(tls_stream, relay_host, ping_url.path()).await
        }
        // Plain HTTP through proxy (absolute-form GET)
        (Some(proxy), false) => {
            validate_preflight_proxy_scheme(proxy)?;
            let proxy_host = proxy
                .host_str()
                .ok_or_else(|| PreflightError::InvalidUrl("proxy URL missing host".into()))?
                .to_string();
            let proxy_port = proxy.port_or_known_default().unwrap_or(80);
            let tcp = TcpStream::connect((proxy_host.as_str(), proxy_port))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                })?;

            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let mut req_builder = Request::builder()
                .method(Method::GET)
                .uri(ping_url.as_str())
                .header(header::HOST, relay_host);
            if let Some(auth) = basic_proxy_auth_header_from_url(proxy) {
                req_builder = req_builder.header(header::PROXY_AUTHORIZATION, auth);
            }
            let req = req_builder
                .body(Empty::<Bytes>::new())
                .map_err(|err| PreflightError::InvalidUrl(err.to_string()))?;

            let res =
                sender
                    .send_request(req)
                    .await
                    .map_err(|err| PreflightError::ConnectFailed {
                        host: proxy_host.clone(),
                        detail: err.to_string(),
                    })?;
            if res.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                let authenticate_headers = res
                    .headers()
                    .get_all(header::PROXY_AUTHENTICATE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
                    .collect();
                return Err(PreflightError::ProxyAuthRequired {
                    proxy_host,
                    authenticate_headers,
                });
            }
            Ok(res.status())
        }
        // Direct HTTPS
        (None, true) => {
            let tcp = TcpStream::connect((relay_host, relay_port))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: relay_host.to_string(),
                    detail: err.to_string(),
                })?;
            let server_name = ServerName::try_from(relay_host.to_string()).map_err(|_| {
                PreflightError::InvalidUrl(format!("invalid TLS server name '{relay_host}'"))
            })?;
            let tls_stream = tls_connector
                .expect("tls_connector present")
                .connect(server_name, tcp)
                .await
                .map_err(|err| classify_tls_io_error(relay_host, err))?;
            send_http1_ping(tls_stream, relay_host, ping_url.path()).await
        }
        // Direct HTTP
        (None, false) => {
            let tcp = TcpStream::connect((relay_host, relay_port))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: relay_host.to_string(),
                    detail: err.to_string(),
                })?;
            send_http1_ping(tcp, relay_host, ping_url.path()).await
        }
    }
}

async fn send_http1_ping<IO>(
    stream: IO,
    relay_host: &str,
    path: &str,
) -> std::result::Result<StatusCode, PreflightError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|err| PreflightError::ConnectFailed {
            host: relay_host.to_string(),
            detail: err.to_string(),
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, relay_host)
        .body(Empty::<Bytes>::new())
        .map_err(|err| PreflightError::InvalidUrl(err.to_string()))?;

    let res = sender
        .send_request(req)
        .await
        .map_err(|err| PreflightError::ConnectFailed {
            host: relay_host.to_string(),
            detail: err.to_string(),
        })?;
    Ok(res.status())
}

fn classify_tls_io_error(relay_host: &str, err: std::io::Error) -> PreflightError {
    use std::error::Error as StdError;

    // Walk both `io::Error::get_ref()` and `StdError::source()` chains to find a typed
    // `rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)` before any fallback
    // (`RX-13`).
    let mut current: Option<&(dyn StdError + 'static)> = Some(&err);
    for _ in 0..16 {
        let Some(node) = current else {
            break;
        };
        if let Some(rustls_err) = node.downcast_ref::<rustls::Error>() {
            if matches!(
                rustls_err,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ) {
                return PreflightError::TlsUnknownIssuer {
                    relay_host: relay_host.to_string(),
                    detail: rustls_err.to_string(),
                };
            }
            return PreflightError::TlsHandshakeFailed {
                relay_host: relay_host.to_string(),
                detail: rustls_err.to_string(),
            };
        }
        current = node
            .downcast_ref::<std::io::Error>()
            .and_then(|io_err| io_err.get_ref().map(|e| e as &(dyn StdError + 'static)))
            .or_else(|| node.source());
    }

    let detail = err.to_string();
    PreflightError::TlsHandshakeFailed {
        relay_host: relay_host.to_string(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct WrapperErr(Box<dyn std::error::Error + Send + Sync>);

    impl std::fmt::Display for WrapperErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "wrapped tls error: {}", self.0)
        }
    }

    impl std::error::Error for WrapperErr {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self.0.as_ref())
        }
    }

    #[test]
    fn rx13_classify_tls_io_error_walks_typed_rustls_chain_and_ignores_prose() {
        let nested = std::io::Error::other(WrapperErr(Box::new(
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        )));
        assert!(matches!(
            classify_tls_io_error("relay.example", nested),
            PreflightError::TlsUnknownIssuer { .. }
        ));

        let other_cert = std::io::Error::other(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired,
        ));
        assert!(matches!(
            classify_tls_io_error("relay.example", other_cert),
            PreflightError::TlsHandshakeFailed { .. }
        ));

        // Plain prose containing "UnknownIssuer" without a typed rustls::Error must NOT match.
        let prose_only = std::io::Error::other("proxy note: UnknownIssuer / unknown issuer");
        assert!(matches!(
            classify_tls_io_error("relay.example", prose_only),
            PreflightError::TlsHandshakeFailed { .. }
        ));
    }

    #[test]
    fn basic_proxy_auth_header_from_url_encodes_percent_decoded_userinfo_as_sensitive() {
        let bare = Url::parse("http://proxy.example:8080").unwrap();
        assert!(basic_proxy_auth_header_from_url(&bare).is_none());

        let with_creds = Url::parse("http://alice%40corp:p%3Ass@proxy.example:8080").unwrap();
        let hdr = basic_proxy_auth_header_from_url(&with_creds).expect("auth header");
        assert!(hdr.is_sensitive(), "Proxy-Authorization must be marked sensitive");
        // "alice@corp:p:ss" base64 = "YWxpY2VAY29ycDpwOnNz"
        assert_eq!(hdr.to_str().unwrap(), "Basic YWxpY2VAY29ycDpwOnNz");
    }
}
