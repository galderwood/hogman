//! Per-`(pen_id, subpen_id)` loopback blind `CONNECT` PQ SNI-pinning proxy.
//!
//! Contracts enforced (Hogman V2 Blueprint Section 4.3.3 & 4.3.4):
//! - Listens strictly on `127.0.0.1:<port>` (supports exact same-port re-bind on
//!   iOS foreground resume via `SO_REUSEADDR` without `SO_REUSEPORT`).
//! - Accepts ONLY `CONNECT <single-label>:443` matching the scope's
//!   `(pen_slug, subpen_slug_opt, pen_apex)` under [`hogman_dag::ShareLabel::parse_fqdn`].
//! - Rejects non-`CONNECT` methods, non-443 ports, IP literals, wildcards,
//!   multi-label hosts, reserved share slugs, and cross-pen / cross-Sub-Pen hosts.
//! - Tees raw client bytes (`<= 16 KiB`, `<= 16` TLS records, `5 s` timeout)
//!   through [`rustls::server::Acceptor`], enforcing exact
//!   `CONNECT host == ClientHello SNI`, and flushes the entire raw buffer
//!   verbatim to the upstream `iroh` bi-stream (preserving trailing / TLS 1.3
//!   0-RTT bytes).

use std::fmt;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use hogman_dag::{ShareLabel, validate_pen_apex, validate_pen_slug, validate_subpen_slug};
use hogman_net::transport::BoxFuture;
use rustls::server::Acceptor;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{MobileError, Result};

/// Only permitted `CONNECT` destination port.
pub const ALLOWED_CONNECT_PORT: u16 = 443;

/// Maximum bytes accepted for the initial HTTP `CONNECT` request headers.
pub const MAX_CONNECT_HEADER_BYTES: usize = 8 * 1024;

/// Maximum time allowed to receive complete HTTP `CONNECT` headers.
pub const CONNECT_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum raw bytes buffered while inspecting the TLS `ClientHello` (`16 KiB`).
pub const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;

/// Maximum TLS handshake records accepted while reassembling `ClientHello`.
pub const MAX_CLIENT_HELLO_RECORDS: usize = 16;

/// Maximum wall-clock time allowed to receive the complete TLS `ClientHello`.
pub const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// Default ceiling on concurrent connections per mobile scope loopback proxy.
pub const DEFAULT_MAX_CONCURRENT_CONNS: usize = 64;

/// TLS record content type for Handshake records (RFC 8446 §5.1).
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 22;

/// Bidirectional upstream tunnel stream (typically an `iroh` `ALPN_WEB` bi-stream).
pub trait ProxyUpstreamStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> ProxyUpstreamStream for T {}

/// Type-erased upstream tunnel stream returned by [`ScopeUpstreamDialer`].
pub type BoxedUpstreamStream = Box<dyn ProxyUpstreamStream>;

/// Abstraction for opening an upstream tunnel for a validated share FQDN.
pub trait ScopeUpstreamDialer: fmt::Debug + Send + Sync + 'static {
    fn dial_share<'a>(
        &'a self,
        fqdn: &'a str,
        label: &'a ShareLabel,
    ) -> BoxFuture<'a, Result<BoxedUpstreamStream>>;
}

/// Scope-level routing and security policy for a loopback blind `CONNECT` proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeProxyPolicy {
    pub pen_slug: String,
    pub subpen_slug: Option<String>,
    pub pen_apex: String,
    pub max_concurrent_conns: usize,
    pub connect_header_timeout: Duration,
    pub client_hello_timeout: Duration,
}

impl ScopeProxyPolicy {
    /// Creates and validates a scope proxy policy for `(pen_slug, subpen_slug, pen_apex)`.
    pub fn new(
        pen_slug: impl Into<String>,
        subpen_slug: Option<String>,
        pen_apex: impl Into<String>,
    ) -> Result<Self> {
        let pen_slug = pen_slug.into();
        let pen_apex = pen_apex.into();
        validate_pen_slug(&pen_slug)?;
        if let Some(ref sp) = subpen_slug {
            validate_subpen_slug(sp)?;
        }
        validate_pen_apex(&pen_apex)?;
        Ok(Self {
            pen_slug,
            subpen_slug,
            pen_apex,
            max_concurrent_conns: DEFAULT_MAX_CONCURRENT_CONNS,
            connect_header_timeout: CONNECT_HEADER_TIMEOUT,
            client_hello_timeout: CLIENT_HELLO_TIMEOUT,
        })
    }
}

/// Detailed reason why a proxied connection was rejected before or during TLS inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyRejectReason {
    MethodNotAllowed,
    BadRequest(&'static str),
    PortNotAllowed(u16),
    IpLiteralForbidden,
    InvalidShareFqdn(String),
    ScopeViolation,
    HeaderTooLarge,
    HeaderTimeout,
    ClientHelloTooLarge,
    TooManyTlsRecords,
    ClientHelloTimeout,
    InvalidTlsClientHello(String),
    MissingSni,
    SniMismatch { connect_host: String, sni: String },
    UpstreamDialFailed(String),
    Cancelled,
}

/// Parsed and scope-validated HTTP `CONNECT` request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedConnect {
    host: String,
    label: ShareLabel,
    trailing: Vec<u8>,
}

/// Running loopback blind `CONNECT` proxy for one `(pen_id, subpen_id)` scope.
pub struct BlindConnectProxy {
    addr: SocketAddr,
    cancel: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for BlindConnectProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindConnectProxy")
            .field("addr", &self.addr)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

impl Drop for BlindConnectProxy {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

impl BlindConnectProxy {
    /// Binds a loopback listener on `127.0.0.1:<port>` (`0` for ephemeral OS port)
    /// and starts serving blind `CONNECT` tunnels.
    pub fn bind(
        port: u16,
        policy: ScopeProxyPolicy,
        dialer: Arc<dyn ScopeUpstreamDialer>,
    ) -> Result<Self> {
        let listener = bind_loopback_listener(port)
            .map_err(|err| MobileError::BindFailed { port, source: err })?;
        let addr = listener
            .local_addr()
            .map_err(|err| MobileError::BindFailed { port, source: err })?;

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let policy = Arc::new(policy);
        let permits = Arc::new(Semaphore::new(policy.max_concurrent_conns.max(1)));

        let accept_task = tokio::spawn(async move {
            run_accept_loop(listener, policy, dialer, permits, loop_cancel).await;
        });

        Ok(Self {
            addr,
            cancel,
            accept_task: Some(accept_task),
        })
    }

    /// Returns the bound loopback socket address (`127.0.0.1:<port>`).
    #[inline]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the bound loopback TCP port.
    #[inline]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Immediately cancels the listener and all active proxied connections,
    /// awaiting full socket release before returning.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
    }
}

/// Binds a TCP listener strictly on `127.0.0.1:<port>`.
///
/// On Unix, sets `SO_REUSEADDR` (never `SO_REUSEPORT`) so same-port foreground
/// resume can immediately reclaim a port whose prior connections are in
/// `TIME_WAIT`, while still failing closed with `EADDRINUSE` if another active
/// listener currently owns the port.
fn bind_loopback_listener(port: u16) -> std::io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

async fn run_accept_loop(
    listener: TcpListener,
    policy: Arc<ScopeProxyPolicy>,
    dialer: Arc<dyn ScopeUpstreamDialer>,
    permits: Arc<Semaphore>,
    cancel: CancellationToken,
) {
    let mut conns: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                break;
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _peer_addr)) => {
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            debug!("mobile scope proxy connection cap reached; dropping socket");
                            drop(stream);
                            continue;
                        };
                        let conn_policy = Arc::clone(&policy);
                        let conn_dialer = Arc::clone(&dialer);
                        let conn_cancel = cancel.child_token();
                        conns.spawn(async move {
                            let _permit = permit;
                            if let Err(reason) = handle_connection(
                                stream,
                                &conn_policy,
                                &conn_dialer,
                                conn_cancel,
                            ).await {
                                debug!(?reason, "mobile blind CONNECT connection closed/rejected");
                            }
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "mobile blind CONNECT accept error");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }

    // Drop the listening socket before draining active connection tasks so the
    // loopback port is released deterministically.
    drop(listener);
    conns.shutdown().await;
}

async fn handle_connection(
    mut stream: TcpStream,
    policy: &ScopeProxyPolicy,
    dialer: &Arc<dyn ScopeUpstreamDialer>,
    cancel: CancellationToken,
) -> std::result::Result<(), ProxyRejectReason> {
    let _ = stream.set_nodelay(true);

    let validated = match read_and_validate_connect(&mut stream, policy, &cancel).await {
        Ok(v) => v,
        Err(reason) => {
            send_connect_error(&mut stream, &reason).await;
            return Err(reason);
        }
    };

    // Tunnel established for TLS ClientHello inspection.
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || stream.flush().await.is_err()
    {
        return Err(ProxyRejectReason::Cancelled);
    }

    // Tee raw TLS bytes (<= 16 KiB / <= 16 records / 5 s) through rustls Acceptor
    // and pin CONNECT host == ClientHello SNI before dialing upstream.
    let raw_hello_buf = inspect_client_hello_and_pin_sni(
        &mut stream,
        &validated.trailing,
        &validated.host,
        policy.client_hello_timeout,
        &cancel,
    )
    .await?;

    // Dial upstream only after SNI pinning passes.
    let mut upstream = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ProxyRejectReason::Cancelled),
        res = dialer.dial_share(&validated.host, &validated.label) => {
            res.map_err(|err| ProxyRejectReason::UpstreamDialFailed(err.to_string()))?
        }
    };

    // Flush the entire raw buffer verbatim (preserving trailing / TLS 1.3 0-RTT bytes).
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ProxyRejectReason::Cancelled),
        res = upstream.write_all(&raw_hello_buf) => {
            if res.is_err() {
                return Err(ProxyRejectReason::UpstreamDialFailed("failed flushing raw ClientHello".into()));
            }
        }
    }
    if upstream.flush().await.is_err() {
        return Err(ProxyRejectReason::UpstreamDialFailed(
            "failed flushing upstream".into(),
        ));
    }

    // Transparent bidirectional byte relay until either peer closes or scope cancels.
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = stream.shutdown().await;
            let _ = upstream.shutdown().await;
            Err(ProxyRejectReason::Cancelled)
        }
        _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream) => {
            Ok(())
        }
    }
}

async fn send_connect_error(stream: &mut TcpStream, reason: &ProxyRejectReason) {
    let status = match reason {
        ProxyRejectReason::MethodNotAllowed => "405 Method Not Allowed",
        ProxyRejectReason::PortNotAllowed(_)
        | ProxyRejectReason::IpLiteralForbidden
        | ProxyRejectReason::InvalidShareFqdn(_)
        | ProxyRejectReason::ScopeViolation => "403 Forbidden",
        ProxyRejectReason::HeaderTooLarge => "431 Request Header Fields Too Large",
        ProxyRejectReason::HeaderTimeout => "408 Request Timeout",
        _ => "400 Bad Request",
    };
    let resp = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn read_and_validate_connect(
    stream: &mut TcpStream,
    policy: &ScopeProxyPolicy,
    cancel: &CancellationToken,
) -> std::result::Result<ValidatedConnect, ProxyRejectReason> {
    let deadline = Instant::now() + policy.connect_header_timeout;
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            return Err(ProxyRejectReason::HeaderTooLarge);
        }
        let max_read = (MAX_CONNECT_HEADER_BYTES - buf.len()).min(tmp.len());
        let read_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProxyRejectReason::Cancelled),
            res = tokio::time::timeout_at(deadline, stream.read(&mut tmp[..max_read])) => res,
        };
        match read_res {
            Ok(Ok(0)) => return Err(ProxyRejectReason::BadRequest("unexpected EOF in CONNECT headers")),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return Err(ProxyRejectReason::BadRequest("socket read error")),
            Err(_) => return Err(ProxyRejectReason::HeaderTimeout),
        }
    };

    let head = &buf[..header_end];
    let trailing = buf[header_end + 4..].to_vec();
    parse_and_validate_connect_head(head, policy, trailing)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_and_validate_connect_head(
    head: &[u8],
    policy: &ScopeProxyPolicy,
    trailing: Vec<u8>,
) -> std::result::Result<ValidatedConnect, ProxyRejectReason> {
    let head_str = std::str::from_utf8(head)
        .map_err(|_| ProxyRejectReason::BadRequest("CONNECT headers must be UTF-8"))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ProxyRejectReason::BadRequest("empty request"))?;
    if request_line.contains('\r') || request_line.contains('\n') {
        return Err(ProxyRejectReason::BadRequest("bare CR/LF in request line"));
    }

    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .ok_or(ProxyRejectReason::BadRequest("missing method"))?;
    let authority = parts
        .next()
        .ok_or(ProxyRejectReason::BadRequest("missing authority"))?;
    let version = parts
        .next()
        .ok_or(ProxyRejectReason::BadRequest("missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(ProxyRejectReason::BadRequest("extra tokens in request line"));
    }

    if method != "CONNECT" {
        return Err(ProxyRejectReason::MethodNotAllowed);
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ProxyRejectReason::BadRequest("unsupported HTTP version"));
    }

    let (host, label) = validate_connect_authority(authority, policy)?;

    let mut seen_host = false;
    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err(ProxyRejectReason::BadRequest("bare CR/LF in header"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ProxyRejectReason::BadRequest("malformed header line"));
        };
        if name.is_empty() || name.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
            return Err(ProxyRejectReason::BadRequest("invalid header name"));
        }
        if name.eq_ignore_ascii_case("host") {
            if seen_host {
                return Err(ProxyRejectReason::BadRequest("duplicate Host header"));
            }
            seen_host = true;
            let trimmed = value.trim_matches(|c| c == ' ' || c == '\t');
            let expected_with_port = format!("{host}:{ALLOWED_CONNECT_PORT}");
            if trimmed != expected_with_port && trimmed != host {
                return Err(ProxyRejectReason::BadRequest("Host header mismatch"));
            }
        }
    }

    Ok(ValidatedConnect {
        host,
        label,
        trailing,
    })
}

/// Validates `<single-label>.<pen-apex>:443` against the V2 share grammar and scope boundary.
pub(crate) fn validate_connect_authority(
    authority: &str,
    policy: &ScopeProxyPolicy,
) -> std::result::Result<(String, ShareLabel), ProxyRejectReason> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('[')
        || authority.contains(']')
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(ProxyRejectReason::BadRequest("malformed CONNECT authority"));
    }

    let mut split = authority.split(':');
    let host = split
        .next()
        .ok_or(ProxyRejectReason::BadRequest("missing CONNECT host"))?;
    let port_str = split
        .next()
        .ok_or(ProxyRejectReason::BadRequest("missing CONNECT port"))?;
    if split.next().is_some() {
        return Err(ProxyRejectReason::BadRequest("multiple colons in CONNECT authority"));
    }

    let port: u16 = port_str
        .parse()
        .map_err(|_| ProxyRejectReason::BadRequest("invalid CONNECT port"))?;
    if port != ALLOWED_CONNECT_PORT {
        return Err(ProxyRejectReason::PortNotAllowed(port));
    }

    if host.parse::<IpAddr>().is_ok() {
        return Err(ProxyRejectReason::IpLiteralForbidden);
    }

    let label = ShareLabel::parse_fqdn(host, &policy.pen_apex)
        .map_err(|err| ProxyRejectReason::InvalidShareFqdn(err.to_string()))?;

    if label.pen() != policy.pen_slug || label.subpen() != policy.subpen_slug.as_deref() {
        return Err(ProxyRejectReason::ScopeViolation);
    }

    Ok((host.to_owned(), label))
}

/// Tees raw TLS bytes (`<= 16 KiB` / `<= 16` records / `timeout`) through
/// [`rustls::server::Acceptor`], verifies `ClientHello SNI == expected_sni`,
/// and returns the entire raw byte buffer verbatim (including any trailing or
/// TLS 1.3 0-RTT bytes).
async fn inspect_client_hello_and_pin_sni(
    stream: &mut TcpStream,
    initial_bytes: &[u8],
    expected_sni: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> std::result::Result<Vec<u8>, ProxyRejectReason> {
    if initial_bytes.len() > MAX_CLIENT_HELLO_BYTES {
        return Err(ProxyRejectReason::ClientHelloTooLarge);
    }

    let deadline = Instant::now() + timeout;
    let mut raw_buf = Vec::with_capacity(initial_bytes.len().max(2048));
    raw_buf.extend_from_slice(initial_bytes);

    let mut acceptor = Acceptor::default();
    let mut record_cursor: usize = 0;
    let mut record_count: usize = 0;
    let mut tmp = [0u8; 4096];

    loop {
        while raw_buf.len().saturating_sub(record_cursor) >= 5 {
            let content_type = raw_buf[record_cursor];
            if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
                return Err(ProxyRejectReason::InvalidTlsClientHello(format!(
                    "expected TLS Handshake record (22), got {content_type}"
                )));
            }
            let rec_len = u16::from_be_bytes([
                raw_buf[record_cursor + 3],
                raw_buf[record_cursor + 4],
            ]) as usize;
            if rec_len == 0 {
                return Err(ProxyRejectReason::InvalidTlsClientHello(
                    "zero-length TLS Handshake record forbidden".into(),
                ));
            }
            let record_end = record_cursor
                .checked_add(5)
                .and_then(|v| v.checked_add(rec_len))
                .ok_or(ProxyRejectReason::ClientHelloTooLarge)?;
            if record_end > MAX_CLIENT_HELLO_BYTES {
                return Err(ProxyRejectReason::ClientHelloTooLarge);
            }
            if record_count + 1 > MAX_CLIENT_HELLO_RECORDS {
                return Err(ProxyRejectReason::TooManyTlsRecords);
            }
            if raw_buf.len() < record_end {
                break;
            }

            record_count += 1;
            let rec_slice = &raw_buf[record_cursor..record_end];
            let mut cursor = Cursor::new(rec_slice);
            while (cursor.position() as usize) < rec_slice.len() {
                let n = acceptor.read_tls(&mut cursor).map_err(|err| {
                    ProxyRejectReason::InvalidTlsClientHello(format!("read_tls failed: {err}"))
                })?;
                if n == 0 {
                    return Err(ProxyRejectReason::InvalidTlsClientHello(
                        "rustls Acceptor stalled reading TLS record".into(),
                    ));
                }
            }
            record_cursor = record_end;

            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    let client_hello = accepted.client_hello();
                    let sni = client_hello
                        .server_name()
                        .ok_or(ProxyRejectReason::MissingSni)?;
                    if sni != expected_sni {
                        return Err(ProxyRejectReason::SniMismatch {
                            connect_host: expected_sni.to_owned(),
                            sni: sni.to_owned(),
                        });
                    }
                    return Ok(raw_buf);
                }
                Ok(None) => continue,
                Err((err, _alert)) => {
                    return Err(ProxyRejectReason::InvalidTlsClientHello(err.to_string()));
                }
            }
        }

        if raw_buf.len() >= MAX_CLIENT_HELLO_BYTES {
            return Err(ProxyRejectReason::ClientHelloTooLarge);
        }
        let max_read = (MAX_CLIENT_HELLO_BYTES - raw_buf.len()).min(tmp.len());
        let read_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProxyRejectReason::Cancelled),
            res = tokio::time::timeout_at(deadline, stream.read(&mut tmp[..max_read])) => res,
        };
        match read_res {
            Ok(Ok(0)) => {
                return Err(ProxyRejectReason::InvalidTlsClientHello(
                    "unexpected EOF before complete ClientHello".into(),
                ));
            }
            Ok(Ok(n)) => raw_buf.extend_from_slice(&tmp[..n]),
            Ok(Err(err)) => {
                return Err(ProxyRejectReason::InvalidTlsClientHello(format!(
                    "socket read error: {err}"
                )));
            }
            Err(_) => return Err(ProxyRejectReason::ClientHelloTimeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_authority_enforces_single_label_port_443_and_scope() {
        let root = ScopeProxyPolicy::new("home", None, "pens.example").expect("root policy");
        let (host, label) =
            validate_connect_authority("app--home.pens.example:443", &root).expect("valid root");
        assert_eq!(host, "app--home.pens.example");
        assert_eq!(label.share(), "app");
        assert_eq!(label.pen(), "home");
        assert_eq!(label.subpen(), None);

        // Sub-Pen policy accepts ONLY matching Sub-Pen shares.
        let sub = ScopeProxyPolicy::new("home", Some("devs".to_owned()), "pens.example")
            .expect("subpen policy");
        let (sub_host, sub_label) =
            validate_connect_authority("docs--devs--home.pens.example:443", &sub)
                .expect("valid subpen");
        assert_eq!(sub_host, "docs--devs--home.pens.example");
        assert_eq!(sub_label.subpen(), Some("devs"));

        // Root policy rejects Sub-Pen; Sub-Pen policy rejects Root and sibling Sub-Pen.
        assert_eq!(
            validate_connect_authority("docs--devs--home.pens.example:443", &root),
            Err(ProxyRejectReason::ScopeViolation)
        );
        assert_eq!(
            validate_connect_authority("app--home.pens.example:443", &sub),
            Err(ProxyRejectReason::ScopeViolation)
        );
        assert_eq!(
            validate_connect_authority("docs--ops--home.pens.example:443", &sub),
            Err(ProxyRejectReason::ScopeViolation)
        );

        // Non-443 ports, IP literals, IPv6, multi-label, uppercase, R-LDH/xn--, wildcards.
        assert_eq!(
            validate_connect_authority("app--home.pens.example:80", &root),
            Err(ProxyRejectReason::PortNotAllowed(80))
        );
        assert_eq!(
            validate_connect_authority("127.0.0.1:443", &root),
            Err(ProxyRejectReason::IpLiteralForbidden)
        );
        assert!(matches!(
            validate_connect_authority("[::1]:443", &root),
            Err(ProxyRejectReason::BadRequest(_))
        ));
        assert!(matches!(
            validate_connect_authority("sub.app--home.pens.example:443", &root),
            Err(ProxyRejectReason::InvalidShareFqdn(_))
        ));
        assert!(matches!(
            validate_connect_authority("APP--home.pens.example:443", &root),
            Err(ProxyRejectReason::InvalidShareFqdn(_))
        ));
        assert!(matches!(
            validate_connect_authority("xn--home.pens.example:443", &root),
            Err(ProxyRejectReason::InvalidShareFqdn(_))
        ));
        assert!(matches!(
            validate_connect_authority("*.pens.example:443", &root),
            Err(ProxyRejectReason::InvalidShareFqdn(_))
        ));
    }

    #[test]
    fn connect_header_parser_enforces_method_version_and_host() {
        let policy = ScopeProxyPolicy::new("home", None, "pens.example").expect("policy");

        let ok = parse_and_validate_connect_head(
            b"CONNECT app--home.pens.example:443 HTTP/1.1\r\nHost: app--home.pens.example:443\r\nProxy-Connection: keep-alive",
            &policy,
            b"trail".to_vec(),
        )
        .expect("valid CONNECT");
        assert_eq!(ok.host, "app--home.pens.example");
        assert_eq!(ok.trailing, b"trail");

        assert_eq!(
            parse_and_validate_connect_head(
                b"POST app--home.pens.example:443 HTTP/1.1\r\nHost: app--home.pens.example:443",
                &policy,
                vec![]
            ),
            Err(ProxyRejectReason::MethodNotAllowed)
        );

        // Duplicate Host header rejected.
        assert!(matches!(
            parse_and_validate_connect_head(
                b"CONNECT app--home.pens.example:443 HTTP/1.1\r\nHost: app--home.pens.example:443\r\nHost: app--home.pens.example:443",
                &policy,
                vec![]
            ),
            Err(ProxyRejectReason::BadRequest(_))
        ));

        // Mismatched Host header rejected.
        assert!(matches!(
            parse_and_validate_connect_head(
                b"CONNECT app--home.pens.example:443 HTTP/1.1\r\nHost: evil--home.pens.example:443",
                &policy,
                vec![]
            ),
            Err(ProxyRejectReason::BadRequest(_))
        ));
    }

    #[test]
    fn scope_policy_accepts_production_p_hogpen_network_and_rejects_multilabel_prefix() {
        let root = ScopeProxyPolicy::new("pen", None, crate::DEFAULT_PEN_APEX).expect("root");
        let sub = ScopeProxyPolicy::new("pen", Some("subpen".to_owned()), crate::DEFAULT_PEN_APEX)
            .expect("sub");

        let (host, label) =
            validate_connect_authority("share--pen.p.hogpen.network:443", &root).expect("root ok");
        assert_eq!(host, "share--pen.p.hogpen.network");
        assert_eq!(label.share(), "share");
        assert_eq!(label.subpen(), None);
        assert_eq!(label.pen(), "pen");

        let (sub_host, sub_label) =
            validate_connect_authority("share--subpen--pen.p.hogpen.network:443", &sub)
                .expect("sub ok");
        assert_eq!(sub_host, "share--subpen--pen.p.hogpen.network");
        assert_eq!(sub_label.subpen(), Some("subpen"));

        // Any dot before `.p.hogpen.network` or parent domain mismatch must fail closed.
        for bad in [
            "a.share--pen.p.hogpen.network:443",
            "share--pen.sub.p.hogpen.network:443",
            "share--pen.hogpen.network:443",
            "p.hogpen.network:443",
        ] {
            assert!(
                matches!(
                    validate_connect_authority(bad, &root),
                    Err(ProxyRejectReason::InvalidShareFqdn(_))
                ),
                "expected invalid FQDN rejection for {bad}"
            );
        }
    }
}
