//! Triple-Lock HTTPS & `wss://` reverse proxy for `hogman-hostd`.
//!
//! Security contracts (V2 Blueprint Section 4.3.3 & Gate 3):
//! - Per-share single-SAN TLS termination (`rustls` + `aws-lc-rs`, SNI-selected from
//!   [`ShareCertResolver`], rejecting missing/unknown SNI during ClientHello).
//! - RFC 9113 strict Triple-Lock:
//!   `stream_target_fqdn == tls_sni == http_host == http2_authority`
//!   (rejects mismatches with `421 Misdirected Request`; rejects missing/duplicate
//!   `Host` headers with `400 Bad Request`).
//! - Pre-PSL Cookie-Tossing Guard: inspects every upstream `Set-Cookie` header (and
//!   unconditionally strips `Set-Cookie2`); strips or rejects any `Set-Cookie` whose
//!   `Domain=` attribute is wider than or different from the exact share FQDN.
//! - Response hardening: emits `Origin-Agent-Cluster: ?1` on every response and NEVER
//!   emits `Strict-Transport-Security` containing `includeSubDomains` or `preload`.
//! - Hard resource ceilings: per-peer concurrent stream cap, per-share concurrent
//!   request cap, `5 s` TLS handshake timeout, and `10 s` HTTP header read timeout
//!   (configured with `hyper_util::rt::TokioTimer`).
//! - Full HTTP/1.1 `Upgrade: websocket` (`wss://`) support transferring per-peer
//!   and per-share semaphore permits + [`SessionCancellationGuard`] into the upgraded
//!   bidirectional copy task so a live Sub-Pen or Root-Pen kick tears down active
//!   WebSockets immediately and fires `iroh` `send.reset()` / `recv.stop()`.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aws_lc_rs::digest;
use bytes::Bytes;
use dashmap::DashMap;
use hogman_acme::IssuedCertificate;
use hogman_dag::Ed25519PublicKey;
use hogman_net::ensure_crypto_provider;
use hogman_net::transport::{NetRecvStream, NetSendStream};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use crate::acl::{AclController, AclScope, HOSTD_CLOSE_CODE_REVOKED, SessionCancellationGuard};
use crate::config::{
    DEFAULT_HTTP_HEADER_TIMEOUT, DEFAULT_MAX_REQUESTS_PER_SHARE, DEFAULT_MAX_STREAMS_PER_PEER,
    DEFAULT_TLS_HANDSHAKE_TIMEOUT, SetCookieGuardMode, ShareConfig, UpstreamTarget,
    parse_spki_sha256_pin,
};
use crate::folder::{ConfinedFolderServer, HostdBody, empty_body, full_body};
use crate::sidecar::{UnixPeerCredPolicy, UnixSocketAccessMode};
use crate::ssrf::{
    DEFAULT_UPSTREAM_DIAL_TIMEOUT, IdentityHeaderConfig, IdentityScope, UpstreamPolicy,
    resolve_and_dial_tcp, sanitize_and_inject_identity_headers,
};
use crate::{HostdError, Result};

pub use hogman_net::preamble::{WEB_STREAM_PREAMBLE_MAGIC, WebStreamPreamble};

/// Single-SAN TLS certificate store and SNI resolver for `hogman-hostd`.
#[derive(Default)]
pub struct ShareCertResolver {
    certs: DashMap<String, Arc<CertifiedKey>>,
}

impl fmt::Debug for ShareCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareCertResolver")
            .field("cert_count", &self.certs.len())
            .finish()
    }
}

impl ShareCertResolver {
    /// Creates an empty single-SAN certificate resolver.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers or replaces the single-SAN certificate for `fqdn`.
    pub fn insert_cert(&self, fqdn: &str, key: Arc<CertifiedKey>) {
        self.certs.insert(fqdn.trim().to_ascii_lowercase(), key);
    }

    /// Installs a verified [`IssuedCertificate`] from `hogman-acme`.
    pub fn insert_issued(&self, issued: &IssuedCertificate) -> Result<()> {
        let key = issued.to_certified_key()?;
        self.insert_cert(&issued.fqdn, key);
        Ok(())
    }

    /// Removes the certificate for a deleted share.
    pub fn remove_cert(&self, fqdn: &str) {
        self.certs.remove(&fqdn.trim().to_ascii_lowercase());
    }

    /// Returns `true` if a certificate is loaded for `fqdn`.
    pub fn has_cert(&self, fqdn: &str) -> bool {
        self.certs.contains_key(&fqdn.trim().to_ascii_lowercase())
    }
}

impl ResolvesServerCert for ShareCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let normalized = sni.trim().to_ascii_lowercase();
        self.certs.get(&normalized).map(|entry| Arc::clone(entry.value()))
    }
}

/// Builds a `tokio_rustls::TlsAcceptor` using `aws-lc-rs` (with PQ `X25519MLKEM768`
/// enabled via workspace `rustls` features) advertising `h2` and `http/1.1`.
pub fn build_tls_acceptor(resolver: Arc<ShareCertResolver>) -> Result<TlsAcceptor> {
    ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| HostdError::Tls(format!("TLS protocol version config failed: {err}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Trait allowing [`CancellableStream`] to signal transport-level stream reset/stop
/// immediately upon revocation.
pub trait StreamResetHook: Send + Sync + 'static {
    fn on_reset(&self, error_code: u32);
}

/// Combined bidirectional `iroh` stream (`NetSendStream` + `NetRecvStream`) wired
/// directly to a [`CancellationToken`] so revocation immediately calls
/// `send.reset(code)` and `recv.stop(code)`.
pub struct CancellableIrohBiStream {
    send: NetSendStream,
    recv: NetRecvStream,
    cancel: CancellationToken,
    reset_code: u32,
    reset_fired: Arc<AtomicBool>,
    hook: Option<Arc<dyn StreamResetHook>>,
}

impl fmt::Debug for CancellableIrohBiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellableIrohBiStream")
            .field("reset_code", &self.reset_code)
            .field("reset_fired", &self.reset_fired.load(Ordering::Acquire))
            .finish()
    }
}

impl CancellableIrohBiStream {
    /// Wraps an accepted `iroh` bidirectional stream pair with instant reset-on-cancel.
    pub fn new(
        send: NetSendStream,
        recv: NetRecvStream,
        cancel: CancellationToken,
        reset_code: u32,
    ) -> Self {
        Self {
            send,
            recv,
            cancel,
            reset_code,
            reset_fired: Arc::new(AtomicBool::new(false)),
            hook: None,
        }
    }

    /// Attaches an optional observer hook notified when `reset()` / `stop()` fires.
    pub fn with_reset_hook(mut self, hook: Arc<dyn StreamResetHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Returns a shared flag set to `true` once `send.reset()` / `recv.stop()` has fired.
    pub fn reset_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.reset_fired)
    }

    fn trigger_reset(&mut self) {
        if !self.reset_fired.swap(true, Ordering::AcqRel) {
            let _ = self.send.reset(self.reset_code);
            let _ = self.recv.stop(self.reset_code);
            if let Some(ref h) = self.hook {
                h.on_reset(self.reset_code);
            }
        }
    }
}

impl Drop for CancellableIrohBiStream {
    fn drop(&mut self) {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
        }
    }
}

impl AsyncRead for CancellableIrohBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for CancellableIrohBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.trigger_reset();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Generic cancellable stream wrapper for loopback / `TcpStream` / `DuplexStream` tests.
pub struct CancellableStream<S> {
    inner: S,
    cancel: CancellationToken,
    reset_code: u32,
    reset_fired: Arc<AtomicBool>,
    hook: Option<Arc<dyn StreamResetHook>>,
}

impl<S: fmt::Debug> fmt::Debug for CancellableStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellableStream")
            .field("reset_fired", &self.reset_fired.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl<S> CancellableStream<S> {
    /// Wraps any async stream with cancellation enforcement and an optional reset hook.
    pub fn new(inner: S, cancel: CancellationToken, reset_code: u32) -> Self {
        Self {
            inner,
            cancel,
            reset_code,
            reset_fired: Arc::new(AtomicBool::new(false)),
            hook: None,
        }
    }

    /// Attaches a hook invoked immediately when cancelled.
    pub fn with_reset_hook(mut self, hook: Arc<dyn StreamResetHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    fn fire_hook(&self) {
        if !self.reset_fired.swap(true, Ordering::AcqRel)
            && let Some(ref h) = self.hook
        {
            h.on_reset(self.reset_code);
        }
    }
}

impl<S> Drop for CancellableStream<S> {
    fn drop(&mut self) {
        if self.cancel.is_cancelled() {
            self.fire_hook();
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CancellableStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.fire_hook();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CancellableStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cancel.is_cancelled() {
            self.fire_hook();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.fire_hook();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            self.fire_hook();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Outcome of RFC 9113 strict Triple-Lock verification on an incoming HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TripleLockError {
    /// Missing `Host` (HTTP/1.1), missing `:authority` (HTTP/2), duplicate `Host`, or invalid syntax.
    BadRequest(&'static str),
    /// Any mismatch across `stream_target_fqdn`, `tls_sni`, `Host`, or HTTP/2 `:authority`.
    Misdirected(&'static str),
}

impl TripleLockError {
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Misdirected(_) => StatusCode::MISDIRECTED_REQUEST,
        }
    }

    pub const fn message(&self) -> &'static str {
        match self {
            Self::BadRequest(m) | Self::Misdirected(m) => m,
        }
    }
}

/// Normalizes an authority/host value for HTTPS port 443 Triple-Lock comparison.
///
/// Rejects whitespace, userinfo (`@`), IPv6 literals, non-443 ports, empty labels,
/// wildcards, or leading/trailing dots.
fn normalize_https_host(raw: &str) -> std::result::Result<String, TripleLockError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 260 {
        return Err(TripleLockError::BadRequest("empty or overlong host"));
    }
    if s.bytes().any(|b| b.is_ascii_whitespace() || b == b'@' || b == b'/') {
        return Err(TripleLockError::BadRequest("invalid characters in host"));
    }
    if s.contains('*') || s.starts_with('[') || s.ends_with(']') {
        return Err(TripleLockError::Misdirected("wildcard or IPv6 literal host forbidden"));
    }

    let host_part = if let Some((h, port_str)) = s.rsplit_once(':') {
        if port_str != "443" {
            return Err(TripleLockError::Misdirected("non-443 port in HTTPS authority/Host"));
        }
        h
    } else {
        s
    };

    if host_part.is_empty()
        || host_part.len() > 253
        || host_part.starts_with('.')
        || host_part.ends_with('.')
        || host_part.contains("..")
    {
        return Err(TripleLockError::BadRequest("malformed hostname"));
    }

    if !host_part
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(TripleLockError::BadRequest("invalid hostname characters"));
    }

    Ok(host_part.to_ascii_lowercase())
}

/// Enforces RFC 9113 strict Triple-Lock:
/// `stream_target_fqdn == tls_sni == http_host == http2_authority`.
///
/// - Rejects duplicate `Host` headers (`400 Bad Request`).
/// - Rejects missing `Host` header on HTTP/1.x (`400 Bad Request`) or missing `:authority` on HTTP/2 (`400 Bad Request`).
/// - Rejects ANY mismatch among `stream_target_fqdn`, `tls_sni`, `Host`, and `:authority`
///   with `421 Misdirected Request`.
pub fn verify_triple_lock<B>(
    req: &Request<B>,
    stream_target_fqdn: &str,
    tls_sni: &str,
) -> std::result::Result<String, TripleLockError> {
    let norm_target = normalize_https_host(stream_target_fqdn)?;
    let norm_sni = normalize_https_host(tls_sni)?;

    // Check Host header count (strictly rejecting duplicates!).
    let mut host_iter = req.headers().get_all(header::HOST).iter();
    let first_host = host_iter.next();
    if host_iter.next().is_some() {
        return Err(TripleLockError::BadRequest("duplicate Host header"));
    }

    let norm_host = match first_host {
        Some(val) => {
            let s = val
                .to_str()
                .map_err(|_| TripleLockError::BadRequest("non-ASCII Host header"))?;
            Some(normalize_https_host(s)?)
        }
        None => None,
    };

    let norm_authority = match req.uri().authority() {
        Some(auth) => Some(normalize_https_host(auth.as_str())?),
        None => None,
    };

    match req.version() {
        Version::HTTP_2 => {
            if norm_authority.is_none() {
                return Err(TripleLockError::BadRequest(
                    "HTTP/2 request missing :authority pseudo-header",
                ));
            }
        }
        _ => {
            if norm_host.is_none() {
                return Err(TripleLockError::BadRequest(
                    "HTTP/1.x request missing Host header",
                ));
            }
        }
    }

    // 1. stream_target_fqdn == tls_sni
    if norm_target != norm_sni {
        return Err(TripleLockError::Misdirected(
            "stream_target_fqdn does not match TLS SNI",
        ));
    }

    // 2. If both :authority and Host are present, they MUST match each other.
    if let (Some(auth), Some(host)) = (&norm_authority, &norm_host)
        && auth != host
    {
        return Err(TripleLockError::Misdirected(
            "HTTP/2 :authority does not match Host header",
        ));
    }

    // 3. Host (if present) must equal TLS SNI (and stream_target).
    if let Some(host) = &norm_host
        && *host != norm_sni
    {
        return Err(TripleLockError::Misdirected(
            "HTTP Host header does not match TLS SNI",
        ));
    }

    // 4. :authority (if present) must equal TLS SNI (and stream_target).
    if let Some(auth) = &norm_authority
        && *auth != norm_sni
    {
        return Err(TripleLockError::Misdirected(
            "HTTP :authority does not match TLS SNI",
        ));
    }

    Ok(norm_sni)
}

/// Returns `true` iff a single `Set-Cookie` header value has either no `Domain=`
/// attribute (host-only cookie) OR every `Domain=` attribute strictly matches
/// `exact_share_fqdn` (blocking pre-PSL cookie tossing to `Domain=.pen-apex` or sibling shares).
pub fn is_set_cookie_domain_safe(raw_cookie: &str, exact_share_fqdn: &str) -> bool {
    let target = exact_share_fqdn.trim().to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }

    // Skip `name=value` (first `;`-delimited segment).
    for attr in raw_cookie.split(';').skip(1) {
        let trimmed = attr.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (attr_name, attr_val) = match trimmed.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (trimmed, None),
        };
        if !attr_name.eq_ignore_ascii_case("domain") {
            continue;
        }
        let Some(val) = attr_val else {
            return false;
        };
        if val.is_empty()
            || val.bytes().any(|b| b.is_ascii_whitespace())
            || val.starts_with("..")
            || val.ends_with('.')
        {
            return false;
        }
        let normalized = val.strip_prefix('.').unwrap_or(val).to_ascii_lowercase();
        if normalized != target {
            return false;
        }
    }
    true
}

/// Applies the Pre-PSL `Set-Cookie` cookie-tossing guard to an upstream response's headers.
///
/// - Unconditionally removes obsolete `Set-Cookie2` headers.
/// - In [`SetCookieGuardMode::Strip`], drops any `Set-Cookie` header whose `Domain=`
///   is wider than or different from `exact_share_fqdn`, preserving host-only and
///   exact-host cookies.
/// - In [`SetCookieGuardMode::Reject`], returns `Err` on any offending `Set-Cookie`.
pub fn enforce_set_cookie_guard(
    headers: &mut http::HeaderMap,
    exact_share_fqdn: &str,
    mode: SetCookieGuardMode,
) -> std::result::Result<usize, &'static str> {
    // Unconditionally strip obsolete Set-Cookie2 (RFC 2965).
    headers.remove("set-cookie2");

    let all_cookies: Vec<HeaderValue> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .cloned()
        .collect();
    if all_cookies.is_empty() {
        return Ok(0);
    }

    let mut kept = Vec::with_capacity(all_cookies.len());
    let mut stripped_count = 0usize;
    for val in all_cookies {
        let safe = val
            .to_str()
            .is_ok_and(|s| is_set_cookie_domain_safe(s, exact_share_fqdn));
        if safe {
            kept.push(val);
        } else {
            stripped_count += 1;
            if mode == SetCookieGuardMode::Reject {
                return Err("upstream Set-Cookie Domain attribute wider than share FQDN");
            }
            warn!(
                "stripped upstream Set-Cookie with Domain attribute wider than exact share FQDN"
            );
            debug!(
                share = %exact_share_fqdn,
                "stripped wider-domain upstream Set-Cookie for share"
            );
        }
    }

    if stripped_count > 0 {
        headers.remove(header::SET_COOKIE);
        for val in kept {
            headers.append(header::SET_COOKIE, val);
        }
    }

    Ok(stripped_count)
}

/// Applies mandatory V2 response hardening headers:
/// - Always sets `Origin-Agent-Cluster: ?1`.
/// - Sanitizes `Strict-Transport-Security` so `includeSubDomains` and `preload`
///   are NEVER emitted (preventing cross-share / `<pen-apex>` HSTS poisoning).
pub fn harden_response_headers(headers: &mut http::HeaderMap) {
    headers.insert(
        HeaderName::from_static("origin-agent-cluster"),
        HeaderValue::from_static("?1"),
    );

    let existing_hsts: Vec<HeaderValue> = headers
        .get_all(header::STRICT_TRANSPORT_SECURITY)
        .iter()
        .cloned()
        .collect();
    if existing_hsts.is_empty() {
        return;
    }

    headers.remove(header::STRICT_TRANSPORT_SECURITY);
    for val in existing_hsts {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        let safe_directives: Vec<&str> = raw
            .split(';')
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .filter(|d| {
                let name = d.split('=').next().unwrap_or("").trim();
                !name.eq_ignore_ascii_case("includesubdomains")
                    && !name.eq_ignore_ascii_case("preload")
            })
            .collect();
        if !safe_directives.is_empty()
            && let Ok(clean) = HeaderValue::from_str(&safe_directives.join("; "))
        {
            headers.append(header::STRICT_TRANSPORT_SECURITY, clean);
        }
    }
}

/// Prepared backend route stored inside [`HttpProxyServer`].
enum PreparedBackend {
    Http {
        host: String,
        port: u16,
        upstream_host_header: String,
    },
    Https {
        host: String,
        port: u16,
        upstream_host_header: String,
        server_name: ServerName<'static>,
        tls_connector: TlsConnector,
    },
    UnixSocket {
        path: std::path::PathBuf,
        upstream_host_header: String,
        access_mode: UnixSocketAccessMode,
        peer_cred_policy: UnixPeerCredPolicy,
    },
    StaticFolder(Arc<ConfinedFolderServer>),
}

struct ShareRoute {
    fqdn: String,
    scope: AclScope,
    backend: PreparedBackend,
    identity_headers: IdentityHeaderConfig,
    set_cookie_guard: SetCookieGuardMode,
    concurrency: Arc<Semaphore>,
}

/// Tuning parameters for [`HttpProxyServer`].
#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    pub upstream_policy: UpstreamPolicy,
    pub max_streams_per_peer: usize,
    pub max_requests_per_share: usize,
    pub tls_handshake_timeout: Duration,
    pub http_header_timeout: Duration,
    pub upstream_dial_timeout: Duration,
}

impl Default for HttpProxyConfig {
    fn default() -> Self {
        Self {
            upstream_policy: UpstreamPolicy::default(),
            max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
            max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            http_header_timeout: DEFAULT_HTTP_HEADER_TIMEOUT,
            upstream_dial_timeout: DEFAULT_UPSTREAM_DIAL_TIMEOUT,
        }
    }
}

/// Triple-Lock HTTPS + `wss://` reverse proxy & confined folder host.
pub struct HttpProxyServer {
    acl: Arc<AclController>,
    tls_acceptor: TlsAcceptor,
    cert_resolver: Arc<ShareCertResolver>,
    routes: DashMap<String, Arc<ShareRoute>>,
    peer_semaphores: DashMap<Ed25519PublicKey, Arc<Semaphore>>,
    config: HttpProxyConfig,
    default_upstream_roots: Arc<RootCertStore>,
    active_bridge_tasks: Arc<AtomicUsize>,
}

impl fmt::Debug for HttpProxyServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpProxyServer")
            .field("routes_count", &self.routes.len())
            .field("config", &self.config)
            .finish()
    }
}

impl HttpProxyServer {
    /// Creates a new [`HttpProxyServer`] bound to `acl`, `cert_resolver`, and local share routes.
    pub fn new(
        acl: Arc<AclController>,
        cert_resolver: Arc<ShareCertResolver>,
        config: HttpProxyConfig,
        default_upstream_roots: RootCertStore,
    ) -> Result<Arc<Self>> {
        let tls_acceptor = build_tls_acceptor(Arc::clone(&cert_resolver))?;
        Ok(Arc::new(Self {
            acl,
            tls_acceptor,
            cert_resolver,
            routes: DashMap::new(),
            peer_semaphores: DashMap::new(),
            config,
            default_upstream_roots: Arc::new(default_upstream_roots),
            active_bridge_tasks: Arc::new(AtomicUsize::new(0)),
        }))
    }

    /// Returns the number of currently active revocation-bridge tasks (zero once all
    /// HTTP and upgraded `wss://` sessions have closed).
    pub fn active_bridge_tasks(&self) -> usize {
        self.active_bridge_tasks.load(Ordering::Acquire)
    }

    /// Returns the certificate resolver for adding/rotating single-SAN certs.
    pub fn cert_resolver(&self) -> &Arc<ShareCertResolver> {
        &self.cert_resolver
    }

    /// Registers a locally configured HTTP/HTTPS/Unix/StaticFolder share route.
    ///
    /// Game shares are ignored here (handled by `game_host.rs`).
    pub fn register_share(&self, share: &ShareConfig) -> Result<()> {
        let fqdn = share.fqdn.trim().to_ascii_lowercase();
        let scope = AclScope::from(&share.scope);

        let backend = match &share.target {
            UpstreamTarget::Http { url, upstream_host } => {
                let (host, port, default_host_hdr) = extract_url_host_port(url, 80)?;
                PreparedBackend::Http {
                    host,
                    port,
                    upstream_host_header: upstream_host.clone().unwrap_or(default_host_hdr),
                }
            }
            UpstreamTarget::Https {
                url,
                upstream_host,
                upstream_ca_pem,
                upstream_cert_sha256,
                upstream_server_name,
            } => {
                let (host, port, default_host_hdr) = extract_url_host_port(url, 443)?;
                let tls_name_str = upstream_server_name.as_deref().unwrap_or(&host);
                let server_name = ServerName::try_from(tls_name_str.to_owned()).map_err(|_| {
                    HostdError::Config(format!(
                        "invalid upstream TLS server name {tls_name_str:?}"
                    ))
                })?;
                let tls_connector = build_upstream_tls_connector(
                    upstream_ca_pem.as_deref(),
                    upstream_cert_sha256.as_deref(),
                    &self.default_upstream_roots,
                )?;
                PreparedBackend::Https {
                    host,
                    port,
                    upstream_host_header: upstream_host.clone().unwrap_or(default_host_hdr),
                    server_name,
                    tls_connector,
                }
            }
            UpstreamTarget::UnixSocket {
                path,
                upstream_host,
                access_mode,
                peer_cred_policy,
            } => {
                peer_cred_policy.validate()?;
                PreparedBackend::UnixSocket {
                    path: path.clone(),
                    upstream_host_header: upstream_host.clone().unwrap_or_else(|| fqdn.clone()),
                    access_mode: *access_mode,
                    peer_cred_policy: *peer_cred_policy,
                }
            }
            UpstreamTarget::StaticFolder {
                root_dir,
                allow_directory_listing,
            } => {
                let folder = ConfinedFolderServer::open(root_dir, *allow_directory_listing)?;
                PreparedBackend::StaticFolder(Arc::new(folder))
            }
            UpstreamTarget::Game { .. } => {
                return Ok(());
            }
        };

        let route = Arc::new(ShareRoute {
            fqdn: fqdn.clone(),
            scope,
            backend,
            identity_headers: share.identity_headers,
            set_cookie_guard: share.set_cookie_guard,
            concurrency: Arc::new(Semaphore::new(self.config.max_requests_per_share)),
        });
        self.routes.insert(fqdn, route);
        Ok(())
    }

    /// Removes a share route and its certificate.
    pub fn remove_share(&self, fqdn: &str) {
        let key = fqdn.trim().to_ascii_lowercase();
        self.routes.remove(&key);
        self.cert_resolver.remove_cert(&key);
    }

    fn acquire_peer_permit(&self, peer: Ed25519PublicKey) -> Result<OwnedSemaphorePermit> {
        let sem = self
            .peer_semaphores
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(self.config.max_streams_per_peer)))
            .clone();
        sem.try_acquire_owned().map_err(|_| {
            HostdError::Forbidden("per-peer concurrent stream cap exceeded".to_owned())
        })
    }

    /// Handles one framed `ALPN_WEB` `iroh` bidirectional stream (`WebStreamPreamble`
    /// followed by single-SAN TLS + HTTP/1.1 / HTTP/2 / `wss://`).
    ///
    /// Automatically ingests any self-verifying Layer-0 gossip entries carried in the
    /// stream preamble BEFORE checking ACL, and wires revocation cancellation directly
    /// to `send.reset()` / `recv.stop()`.
    pub async fn handle_iroh_web_stream(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        send: NetSendStream,
        mut recv: NetRecvStream,
    ) -> Result<()> {
        let peer_permit = self.acquire_peer_permit(peer_pubkey)?;

        let preamble = tokio::time::timeout(
            self.config.tls_handshake_timeout,
            WebStreamPreamble::read_from(&mut recv),
        )
        .await
        .map_err(|_| HostdError::Protocol("timed out reading ALPN_WEB preamble".to_owned()))??;

        // Local-first automatic peer gossip ingestion before ACL enforcement!
        if !preamble.gossip_entries_cbor.is_empty()
            && let Err(err) = self
                .acl
                .ingest_peer_gossip_cbor(&preamble.gossip_entries_cbor)
                .await
        {
            debug!(%err, "ignored invalid peer gossip entry on ALPN_WEB preamble");
        }

        let stream_cancel = CancellationToken::new();
        let bi_stream = CancellableIrohBiStream::new(
            send,
            recv,
            stream_cancel.clone(),
            HOSTD_CLOSE_CODE_REVOKED,
        );

        self.serve_tls_stream_inner(
            peer_pubkey,
            preamble.target_fqdn,
            bi_stream,
            stream_cancel,
            peer_permit,
        )
        .await
    }

    /// Serves a raw TLS stream (e.g. loopback/Gate 3 test or pre-framed `ALPN_WEB` stream)
    /// with an explicit `stream_target_fqdn` and cancellation token bound to the stream.
    pub async fn handle_tls_stream<S>(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        stream_target_fqdn: String,
        stream: S,
        stream_cancel: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let peer_permit = self.acquire_peer_permit(peer_pubkey)?;
        self.serve_tls_stream_inner(
            peer_pubkey,
            stream_target_fqdn,
            stream,
            stream_cancel,
            peer_permit,
        )
        .await
    }

    async fn serve_tls_stream_inner<S>(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        stream_target_fqdn: String,
        stream: S,
        stream_cancel: CancellationToken,
        peer_permit: OwnedSemaphorePermit,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let norm_target = stream_target_fqdn.trim().to_ascii_lowercase();

        // Pre-ACL check for Root-Pen / known target scope BEFORE spending TLS CPU if already revoked!
        // Note: if the route exists for norm_target, register with its exact scope right now
        // (and if stream_target != SNI, Triple-Lock will still return 421 cleanly!).
        let initial_scope = self
            .routes
            .get(&norm_target)
            .map(|r| r.scope)
            .unwrap_or(AclScope::RootPen);

        // CRITICAL: Register per-(peer, scope) CancellationToken BEFORE checking ACL!
        let session_guard = match self.acl.register_and_authorize(peer_pubkey, initial_scope).await {
            Ok(g) => Arc::new(g),
            Err(err) => {
                stream_cancel.cancel();
                return Err(err);
            }
        };

        // Bridge session_guard's token into stream_cancel so any kick immediately fires
        // CancellableIrohBiStream::drop -> send.reset() + recv.stop().
        // Tied to `shared_bridge_done` so normal HTTP/WS close cancels and exits `bridge_task`
        // immediately (zero leaked tasks).
        let session_token = session_guard.token();
        let bridge_done = CancellationToken::new();
        let shared_bridge_done = Arc::new(CancelOnDrop(bridge_done.clone()));
        let bridge_cancel = stream_cancel.clone();
        let bridge_token = session_token.clone();
        let bridge_counter = BridgeTaskCounterGuard::new(Arc::clone(&self.active_bridge_tasks));
        let _bridge_task = tokio::spawn(async move {
            let _counter_guard = bridge_counter;
            tokio::select! {
                biased;
                _ = bridge_token.cancelled() => {
                    bridge_cancel.cancel();
                }
                _ = bridge_done.cancelled() => {
                    if bridge_token.is_cancelled() {
                        bridge_cancel.cancel();
                    }
                }
            }
        });

        // 1. Single-SAN TLS handshake bounded by 5 s timeout and session cancellation.
        let tls_accept = tokio::select! {
            biased;
            _ = session_token.cancelled() => {
                stream_cancel.cancel();
                return Err(HostdError::Forbidden("session revoked during TLS handshake".to_owned()));
            }
            res = tokio::time::timeout(self.config.tls_handshake_timeout, self.tls_acceptor.accept(stream)) => res,
        };

        let tls_stream = match tls_accept {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                return Err(HostdError::Tls(format!("TLS handshake failed: {err}")));
            }
            Err(_) => {
                return Err(HostdError::Tls("TLS handshake timed out".to_owned()));
            }
        };

        let Some(tls_sni_raw) = tls_stream.get_ref().1.server_name().map(str::to_owned) else {
            return Err(HostdError::Tls("TLS ClientHello missing SNI".to_owned()));
        };
        let tls_sni = tls_sni_raw.to_ascii_lowercase();
        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

        // Share peer_permit, session_guard, and bridge_done drop guard via Arc so upgraded
        // wss:// tasks keep ALL THREE alive until the WebSocket closes or is kicked!
        let shared_peer_permit = Arc::new(peer_permit);
        let server = Arc::clone(self);
        let target_for_svc = norm_target.clone();
        let sni_for_svc = tls_sni.clone();
        let guard_for_svc = Arc::clone(&session_guard);
        let permit_for_svc = Arc::clone(&shared_peer_permit);
        let bridge_for_svc = Arc::clone(&shared_bridge_done);

        let service = service_fn(move |req: Request<Incoming>| {
            let server = Arc::clone(&server);
            let target = target_for_svc.clone();
            let sni = sni_for_svc.clone();
            let guard = Arc::clone(&guard_for_svc);
            let peer_permit = Arc::clone(&permit_for_svc);
            let bridge_guard = Arc::clone(&bridge_for_svc);
            async move {
                Ok::<Response<HostdBody>, std::convert::Infallible>(
                    server
                        .handle_http_request(req, &target, &sni, guard, peer_permit, bridge_guard)
                        .await,
                )
            }
        });

        let io = TokioIo::new(tls_stream);

        if negotiated_h2 {
            let conn = server_http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .serve_connection(io, service);
            tokio::select! {
                biased;
                _ = session_token.cancelled() => {
                    // Dropping `conn` drops `tls_stream` -> triggers send.reset()/recv.stop()!
                }
                res = conn => {
                    if let Err(err) = res {
                        debug!(%err, "HTTP/2 connection ended");
                    }
                }
            }
        } else {
            // CRITICAL hyper 1.x gotcha: ALWAYS configure TokioTimer alongside header_read_timeout!
            let conn = server_http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(self.config.http_header_timeout)
                .serve_connection(io, service)
                .with_upgrades();
            tokio::select! {
                biased;
                _ = session_token.cancelled() => {
                    // Dropping `conn` drops `tls_stream` -> triggers send.reset()/recv.stop()!
                }
                res = conn => {
                    if let Err(err) = res {
                        debug!(%err, "HTTP/1.1 connection ended");
                    }
                }
            }
        }

        // Dropping `shared_bridge_done` (and `service` above) either:
        // - immediately fires `bridge_done.cancel()` if no upgraded WS task holds a clone, OR
        // - leaves `bridge_task` alive strictly until the upgraded `ws_task` exits and drops its
        //   clone of `shared_bridge_done`, ensuring zero leaked tasks!
        drop(shared_bridge_done);
        Ok(())
    }

    async fn handle_http_request(
        self: &Arc<Self>,
        req: Request<Incoming>,
        stream_target_fqdn: &str,
        tls_sni: &str,
        session_guard: Arc<SessionCancellationGuard>,
        peer_permit: Arc<OwnedSemaphorePermit>,
        bridge_done_guard: Arc<CancelOnDrop>,
    ) -> Response<HostdBody> {
        let cancel = session_guard.token();
        if cancel.is_cancelled() {
            return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
        }

        // 1. RFC 9113 strict Triple-Lock: stream_target == SNI == Host == :authority!
        let verified_fqdn = match verify_triple_lock(&req, stream_target_fqdn, tls_sni) {
            Ok(fqdn) => fqdn,
            Err(err) => {
                warn!(
                    reason = err.message(),
                    "Triple-Lock rejected HTTP request"
                );
                debug!(
                    stream_target = %stream_target_fqdn,
                    tls_sni = %tls_sni,
                    reason = err.message(),
                    "Triple-Lock rejection target details"
                );
                return hardened_text_response(
                    err.status_code(),
                    &format!("{}\n", err.message()),
                );
            }
        };

        // 2. Resolve locally configured share route.
        let Some(route) = self.routes.get(&verified_fqdn).map(|r| Arc::clone(r.value())) else {
            return hardened_text_response(StatusCode::NOT_FOUND, "share not found\n");
        };

        // 3. Ensure session_guard matches this exact route's ACL scope (defense-in-depth).
        let req_guard = if session_guard.scope() == route.scope {
            session_guard
        } else {
            match self
                .acl
                .register_and_authorize(session_guard.peer(), route.scope)
                .await
            {
                Ok(g) => Arc::new(g),
                Err(_) => {
                    return hardened_text_response(StatusCode::FORBIDDEN, "forbidden\n");
                }
            }
        };
        let req_cancel = req_guard.token();
        if req_cancel.is_cancelled() {
            return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
        }

        // 4. Acquire per-share concurrency slot.
        let Ok(share_permit) = Arc::clone(&route.concurrency).try_acquire_owned() else {
            return hardened_text_response(StatusCode::SERVICE_UNAVAILABLE, "share busy\n");
        };

        // 5. Dispatch static folder OR reverse proxy (including wss:// upgrade).
        match &route.backend {
            PreparedBackend::StaticFolder(folder) => {
                let mut resp = folder
                    .serve_request_with_permit(
                        req.method(),
                        req.uri().path(),
                        req.headers(),
                        req_cancel,
                        Some(share_permit),
                    )
                    .await;
                // Folder server never sets cookies; enforce hardening as defense-in-depth.
                let _ = enforce_set_cookie_guard(
                    resp.headers_mut(),
                    &route.fqdn,
                    SetCookieGuardMode::Strip,
                );
                harden_response_headers(resp.headers_mut());
                resp
            }
            PreparedBackend::Http { .. }
            | PreparedBackend::Https { .. }
            | PreparedBackend::UnixSocket { .. } => {
                self.proxy_to_upstream(
                    req,
                    route,
                    req_guard,
                    peer_permit,
                    share_permit,
                    bridge_done_guard,
                )
                .await
            }
        }
    }

    async fn proxy_to_upstream(
        self: &Arc<Self>,
        mut client_req: Request<Incoming>,
        route: Arc<ShareRoute>,
        session_guard: Arc<SessionCancellationGuard>,
        peer_permit: Arc<OwnedSemaphorePermit>,
        share_permit: OwnedSemaphorePermit,
        bridge_done_guard: Arc<CancelOnDrop>,
    ) -> Response<HostdBody> {
        let cancel = session_guard.token();
        let ws_client_key = extract_validated_websocket_key(&client_req);
        let is_ws_upgrade = ws_client_key.is_some();

        // Extract path + query cleanly for upstream HTTP/1.1 request line.
        let path_and_query = client_req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());

        let upstream_host_hdr = match &route.backend {
            PreparedBackend::Http {
                upstream_host_header,
                ..
            }
            | PreparedBackend::Https {
                upstream_host_header,
                ..
            }
            | PreparedBackend::UnixSocket {
                upstream_host_header,
                ..
            } => upstream_host_header.clone(),
            PreparedBackend::StaticFolder(_) => unreachable!(),
        };

        // Prepare sanitized upstream headers:
        // - Unconditionally strip X-Hogman-* and X_Hogman_* first!
        // - Inject verified identity headers only if enabled for this share.
        let mut upstream_headers = client_req.headers().clone();
        strip_hop_by_hop_headers(&mut upstream_headers, is_ws_upgrade);
        sanitize_and_inject_identity_headers(
            &mut upstream_headers,
            &session_guard.peer(),
            IdentityScope::from(route.scope),
            &route.fqdn,
            &route.identity_headers,
        );
        if let Ok(hv) = HeaderValue::from_str(&upstream_host_hdr) {
            upstream_headers.insert(header::HOST, hv);
        }

        // Dial validated local upstream (SSRF / DNS-rebinding checked inside resolve_and_dial_tcp,
        // or O_NOFOLLOW + SO_PEERCRED checked for unix://).
        let upstream_io = match self.dial_upstream_backend(&route.backend).await {
            Ok(io) => io,
            Err(HostdError::Ssrf(msg)) => {
                warn!(%msg, "blocked SSRF upstream dial");
                debug!(share = %route.fqdn, %msg, "blocked SSRF upstream dial details");
                return hardened_text_response(StatusCode::FORBIDDEN, "upstream blocked by SSRF policy\n");
            }
            Err(HostdError::Forbidden(msg)) => {
                warn!(%msg, "blocked upstream by peer cred / policy");
                debug!(share = %route.fqdn, %msg, "blocked upstream peer cred / policy details");
                return hardened_text_response(StatusCode::BAD_GATEWAY, "upstream access denied\n");
            }
            Err(err) => {
                warn!(%err, "upstream dial failed");
                debug!(share = %route.fqdn, %err, "upstream dial failure details");
                return hardened_text_response(StatusCode::BAD_GATEWAY, "upstream unavailable\n");
            }
        };

        let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(upstream_io)).await {
            Ok(pair) => pair,
            Err(err) => {
                warn!(%err, "upstream HTTP/1.1 handshake failed");
                debug!(share = %route.fqdn, %err, "upstream HTTP/1.1 handshake failure details");
                return hardened_text_response(StatusCode::BAD_GATEWAY, "upstream handshake failed\n");
            }
        };

        // Drive upstream HTTP/1.1 connection with upgrade support and wire its AbortHandle
        // directly to SessionCancellationGuard!
        let conn_task = tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        session_guard.attach_abort_handle(conn_task.abort_handle());

        if let Some(ws_client_key) = ws_client_key {
            // Capture client upgrade handle BEFORE sending empty body upstream.
            let client_upgrade = hyper::upgrade::on(&mut client_req);

            let mut up_req_builder = Request::builder()
                .method(client_req.method().clone())
                .uri(&path_and_query)
                .version(Version::HTTP_11);
            if let Some(h) = up_req_builder.headers_mut() {
                *h = upstream_headers;
            }
            let up_req = match up_req_builder.body(empty_body()) {
                Ok(r) => r,
                Err(_) => {
                    conn_task.abort();
                    return hardened_text_response(StatusCode::BAD_REQUEST, "invalid upgrade request\n");
                }
            };

            let up_resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    conn_task.abort();
                    return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
                }
                res = sender.send_request(up_req) => res,
            };

            let mut up_resp = match up_resp {
                Ok(r) => r,
                Err(err) => {
                    conn_task.abort();
                    warn!(%err, "upstream WebSocket upgrade request failed");
                    debug!(share = %route.fqdn, %err, "upstream WebSocket upgrade failure details");
                    return hardened_text_response(StatusCode::BAD_GATEWAY, "upstream upgrade failed\n");
                }
            };

            if up_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                let expected_accept = compute_websocket_accept(&ws_client_key);
                if !validate_websocket_upgrade_response(&up_resp, &expected_accept) {
                    conn_task.abort();
                    warn!("rejected invalid upstream 101 Switching Protocols response");
                    debug!(
                        share = %route.fqdn,
                        "rejected invalid upstream 101 Switching Protocols response for share"
                    );
                    return hardened_text_response(
                        StatusCode::BAD_GATEWAY,
                        "invalid upstream WebSocket upgrade response\n",
                    );
                }

                let mut resp_headers = up_resp.headers().clone();
                strip_hop_by_hop_headers(&mut resp_headers, true);
                if let Ok(accept_hv) = HeaderValue::from_str(&expected_accept) {
                    resp_headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept_hv);
                }
                if let Err(msg) =
                    enforce_set_cookie_guard(&mut resp_headers, &route.fqdn, route.set_cookie_guard)
                {
                    conn_task.abort();
                    warn!(%msg, "rejected 101 Set-Cookie");
                    debug!(share = %route.fqdn, %msg, "rejected 101 Set-Cookie for share");
                    return hardened_text_response(StatusCode::BAD_GATEWAY, "blocked upstream cookie\n");
                }
                harden_response_headers(&mut resp_headers);

                let upstream_upgrade = hyper::upgrade::on(&mut up_resp);

                // CRITICAL: Transfer peer_permit, share_permit, session_guard, AND
                // bridge_done_guard into the spawned bidirectional wss:// task so concurrency
                // caps and live-kick cancellation stay active after serve_connection().with_upgrades()
                // returns — and normal WS close immediately drops bridge_done_guard so bridge_task
                // exits cleanly with zero leaked tasks!
                let ws_guard = Arc::clone(&session_guard);
                let ws_cancel = ws_guard.token();
                let ws_task = tokio::spawn(async move {
                    let _peer_permit = peer_permit;
                    let _share_permit = share_permit;
                    let _guard = ws_guard;
                    let _bridge_done_guard = bridge_done_guard;

                    let upgrades = tokio::select! {
                        biased;
                        _ = ws_cancel.cancelled() => {
                            conn_task.abort();
                            return;
                        }
                        res = async {
                            let (c_res, u_res) = tokio::join!(client_upgrade, upstream_upgrade);
                            (c_res, u_res)
                        } => res,
                    };

                    let (Ok(c_up), Ok(u_up)) = upgrades else {
                        conn_task.abort();
                        return;
                    };

                    let mut client_io = TokioIo::new(c_up);
                    let mut upstream_io = TokioIo::new(u_up);

                    tokio::select! {
                        biased;
                        _ = ws_cancel.cancelled() => {
                            // Dropping client_io drops TlsStream<CancellableIrohBiStream>,
                            // immediately firing send.reset() + recv.stop(), and dropping
                            // upstream_io immediately closes the upstream TCP/Unix socket!
                            conn_task.abort();
                        }
                        _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io) => {
                            conn_task.abort();
                        }
                    }
                });
                session_guard.attach_abort_handle(ws_task.abort_handle());

                let mut resp_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
                if let Some(h) = resp_builder.headers_mut() {
                    *h = resp_headers;
                }
                return resp_builder
                    .body(empty_body())
                    .expect("101 Switching Protocols build");
            }

            // Upstream declined 101 upgrade -> forward its regular HTTP response cleanly,
            // moving `share_permit` into the streaming body for its entire lifetime.
            return finalize_upstream_response(
                up_resp,
                &route,
                cancel,
                conn_task.abort_handle(),
                share_permit,
            );
        }

        // Standard (non-upgrade) HTTP request forwarding.
        let _peer_permit = peer_permit;
        let _bridge_done_guard = bridge_done_guard;
        let method = client_req.method().clone();
        let req_body = client_req
            .into_body()
            .map_err(|err| HostdError::Upstream(format!("client request body error: {err}")))
            .boxed();

        let mut up_req_builder = Request::builder()
            .method(method)
            .uri(&path_and_query)
            .version(Version::HTTP_11);
        if let Some(h) = up_req_builder.headers_mut() {
            *h = upstream_headers;
        }
        let up_req = match up_req_builder.body(req_body) {
            Ok(r) => r,
            Err(_) => {
                conn_task.abort();
                return hardened_text_response(StatusCode::BAD_REQUEST, "invalid upstream request\n");
            }
        };

        let send_task = tokio::spawn(async move { sender.send_request(up_req).await });
        let send_abort = send_task.abort_handle();
        session_guard.attach_abort_handle(send_abort.clone());

        let up_resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                send_abort.abort();
                conn_task.abort();
                return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
            }
            res = send_task => match res {
                Ok(Ok(r)) => r,
                Ok(Err(err)) => {
                    conn_task.abort();
                    warn!(%err, "upstream request failed");
                    debug!(share = %route.fqdn, %err, "upstream request failure details");
                    return hardened_text_response(StatusCode::BAD_GATEWAY, "upstream error\n");
                }
                Err(_) => {
                    conn_task.abort();
                    return hardened_text_response(StatusCode::FORBIDDEN, "request aborted\n");
                }
            },
        };

        finalize_upstream_response(
            up_resp,
            &route,
            cancel,
            conn_task.abort_handle(),
            share_permit,
        )
    }

    async fn dial_upstream_backend(&self, backend: &PreparedBackend) -> Result<BoxedUpstreamIo> {
        match backend {
            PreparedBackend::Http { host, port, .. } => {
                let (tcp, _addr) = resolve_and_dial_tcp(
                    host,
                    *port,
                    &self.config.upstream_policy,
                    self.config.upstream_dial_timeout,
                )
                .await?;
                Ok(Box::new(tcp))
            }
            PreparedBackend::Https {
                host,
                port,
                server_name,
                tls_connector,
                ..
            } => {
                let (tcp, _addr) = resolve_and_dial_tcp(
                    host,
                    *port,
                    &self.config.upstream_policy,
                    self.config.upstream_dial_timeout,
                )
                .await?;
                let tls = tokio::time::timeout(
                    self.config.upstream_dial_timeout,
                    tls_connector.connect(server_name.clone(), tcp),
                )
                .await
                .map_err(|_| HostdError::Upstream("upstream TLS handshake timed out".to_owned()))?
                .map_err(|err| HostdError::Upstream(format!("upstream TLS handshake failed: {err}")))?;
                Ok(Box::new(tls))
            }
            PreparedBackend::UnixSocket {
                path,
                access_mode,
                peer_cred_policy,
                ..
            } => {
                #[cfg(unix)]
                {
                    let unix = crate::sidecar::connect_verified_unix_socket(
                        path,
                        *access_mode,
                        peer_cred_policy,
                    )
                    .await?;
                    Ok(Box::new(unix))
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, access_mode, peer_cred_policy);
                    Err(HostdError::Sidecar(
                        "unix:// upstreams are only supported on Unix".to_owned(),
                    ))
                }
            }
            PreparedBackend::StaticFolder(_) => unreachable!(),
        }
    }
}

/// RAII drop guard cancelling a [`CancellationToken`] when dropped.
struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// RAII counter tracking live revocation-bridge tasks.
struct BridgeTaskCounterGuard(Arc<AtomicUsize>);

impl BridgeTaskCounterGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for BridgeTaskCounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

trait UpstreamIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> UpstreamIo for T {}
type BoxedUpstreamIo = Box<dyn UpstreamIo>;

fn finalize_upstream_response(
    up_resp: Response<Incoming>,
    route: &ShareRoute,
    cancel: CancellationToken,
    conn_abort: tokio::task::AbortHandle,
    share_permit: OwnedSemaphorePermit,
) -> Response<HostdBody> {
    let status = up_resp.status();
    if status == StatusCode::SWITCHING_PROTOCOLS {
        conn_abort.abort();
        warn!("rejected unexpected 101 Switching Protocols on non-WebSocket request");
        debug!(
            share = %route.fqdn,
            "rejected unexpected 101 Switching Protocols for share"
        );
        return hardened_text_response(
            StatusCode::BAD_GATEWAY,
            "unexpected upstream protocol switch\n",
        );
    }
    let mut headers = up_resp.headers().clone();
    strip_hop_by_hop_headers(&mut headers, false);

    if let Err(msg) = enforce_set_cookie_guard(&mut headers, &route.fqdn, route.set_cookie_guard) {
        conn_abort.abort();
        warn!(%msg, "rejected upstream Set-Cookie");
        debug!(share = %route.fqdn, %msg, "rejected upstream Set-Cookie for share");
        return hardened_text_response(StatusCode::BAD_GATEWAY, "blocked upstream cookie\n");
    }
    harden_response_headers(&mut headers);

    let body = CancellableIncomingBody {
        inner: up_resp.into_body(),
        cancel,
        conn_abort,
        _share_permit: share_permit,
    }
    .boxed();

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    builder.body(body).expect("proxied response build")
}

struct CancellableIncomingBody {
    inner: Incoming,
    cancel: CancellationToken,
    conn_abort: tokio::task::AbortHandle,
    _share_permit: OwnedSemaphorePermit,
}

impl hyper::body::Body for CancellableIncomingBody {
    type Data = Bytes;
    type Error = HostdError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if self.cancel.is_cancelled() {
            self.conn_abort.abort();
            return Poll::Ready(Some(Err(HostdError::Forbidden(
                "stream revoked mid-response".to_owned(),
            ))));
        }
        Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map_err(|err| HostdError::Upstream(format!("upstream response body error: {err}")))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// RFC 6455 Section 1.3 WebSocket accept GUID.
const WEBSOCKET_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn decode_base64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Validates that `raw` is a canonical 24-character RFC 4648 base64 encoding of a
/// 16-byte WebSocket nonce (RFC 6455 Section 4.1).
fn is_valid_websocket_key(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 24 || bytes[22] != b'=' || bytes[23] != b'=' {
        return false;
    }
    for &b in &bytes[..22] {
        if decode_base64_sextet(b).is_none() {
            return false;
        }
    }
    // 16 bytes = 128 bits = 21*6 + 2 bits -> the 4 trailing padding bits of char 21 must be zero.
    matches!(decode_base64_sextet(bytes[21]), Some(v) if (v & 0x0f) == 0)
}

fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Computes the exact RFC 6455 `Sec-WebSocket-Accept` digest:
/// `base64(SHA-1(client_sec_ws_key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`.
fn compute_websocket_accept(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + WEBSOCKET_ACCEPT_GUID.len());
    combined.push_str(client_key);
    combined.push_str(WEBSOCKET_ACCEPT_GUID);
    let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, combined.as_bytes());
    base64_encode_standard(hash.as_ref())
}

/// Validates an inbound RFC 6455 HTTP/1.1 WebSocket upgrade request and returns its
/// validated 24-char `Sec-WebSocket-Key` on success.
///
/// Strictly requires:
/// - `GET` + `HTTP/1.1`
/// - Exactly one `Upgrade` header whose trimmed ASCII value equals `"websocket"`
///   (case-insensitive; rejects extra `Upgrade: h2c` or comma-separated lists)
/// - `Connection` header containing the token `upgrade`
/// - Exactly one valid 16-byte base64 (24-char) `Sec-WebSocket-Key` header
/// - Exactly one `Sec-WebSocket-Version: 13` header
fn extract_validated_websocket_key<B>(req: &Request<B>) -> Option<String> {
    if *req.method() != Method::GET || req.version() != Version::HTTP_11 {
        return None;
    }

    let mut upg_iter = req.headers().get_all(header::UPGRADE).iter();
    let upg_val = upg_iter.next()?.to_str().ok()?.trim();
    if upg_iter.next().is_some() || !upg_val.eq_ignore_ascii_case("websocket") {
        return None;
    }

    let has_upgrade_conn = req
        .headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")));
    if !has_upgrade_conn {
        return None;
    }

    let mut ver_iter = req.headers().get_all(header::SEC_WEBSOCKET_VERSION).iter();
    let ver_val = ver_iter.next()?.to_str().ok()?.trim();
    if ver_iter.next().is_some() || ver_val != "13" {
        return None;
    }

    let mut key_iter = req.headers().get_all(header::SEC_WEBSOCKET_KEY).iter();
    let key_val = key_iter.next()?.to_str().ok()?.trim();
    if key_iter.next().is_some() || !is_valid_websocket_key(key_val) {
        return None;
    }

    Some(key_val.to_owned())
}

#[cfg(test)]
fn is_websocket_upgrade_request<B>(req: &Request<B>) -> bool {
    extract_validated_websocket_key(req).is_some()
}

/// Strictly validates an upstream `101 Switching Protocols` response against RFC 6455:
/// - Exactly one `Upgrade` header equal to `"websocket"` (case-insensitive, single token)
/// - `Connection` header containing token `"upgrade"` (case-insensitive)
/// - Exactly one `Sec-WebSocket-Accept` header matching `expected_accept`
fn validate_websocket_upgrade_response<B>(resp: &Response<B>, expected_accept: &str) -> bool {
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        return false;
    }

    let mut upg_iter = resp.headers().get_all(header::UPGRADE).iter();
    let Some(upg_val) = upg_iter.next().and_then(|v| v.to_str().ok()).map(str::trim) else {
        return false;
    };
    if upg_iter.next().is_some() || !upg_val.eq_ignore_ascii_case("websocket") {
        return false;
    }

    let mut has_upgrade_conn = false;
    for val in resp.headers().get_all(header::CONNECTION) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        if s.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")) {
            has_upgrade_conn = true;
        }
    }
    if !has_upgrade_conn {
        return false;
    }

    let mut accept_iter = resp.headers().get_all(header::SEC_WEBSOCKET_ACCEPT).iter();
    let Some(accept_val) = accept_iter
        .next()
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    if accept_iter.next().is_some() || accept_val != expected_accept {
        return false;
    }

    true
}

fn strip_hop_by_hop_headers(headers: &mut http::HeaderMap, preserve_upgrade: bool) {
    let mut dynamic_remove: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let name = tok.trim();
                if name.is_empty() {
                    continue;
                }
                if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                    dynamic_remove.push(hn);
                }
            }
        }
    }
    for name in dynamic_remove {
        headers.remove(name);
    }

    let static_hop_by_hop = [
        header::CONNECTION,
        header::UPGRADE,
        HeaderName::from_static("http2-settings"),
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
    ];
    for name in static_hop_by_hop {
        headers.remove(name);
    }

    if preserve_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
}

fn hardened_text_response(status: StatusCode, msg: &str) -> Response<HostdBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, msg.len().to_string())
        .header("origin-agent-cluster", "?1")
        .body(full_body(msg.to_owned()))
        .expect("hardened text response")
}

fn extract_url_host_port(url: &Url, default_port: u16) -> Result<(String, u16, String)> {
    let host = url
        .host_str()
        .ok_or_else(|| HostdError::Config(format!("upstream URL {url} missing host")))?
        .to_owned();
    let port = url.port().unwrap_or(default_port);
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok((host, port, host_header))
}

fn build_upstream_tls_connector(
    upstream_ca_pem: Option<&Path>,
    upstream_cert_sha256: Option<&str>,
    default_roots: &Arc<RootCertStore>,
) -> Result<TlsConnector> {
    ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let base_builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| HostdError::Tls(format!("upstream TLS config failed: {err}")))?;

    let cfg = if let Some(pin_hex) = upstream_cert_sha256 {
        let pin = parse_spki_sha256_pin(pin_hex)?;
        let verifier = Arc::new(SpkiPinServerVerifier::new(pin));
        base_builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else if let Some(ca_path) = upstream_ca_pem {
        let file = std::fs::File::open(ca_path).map_err(|err| {
            HostdError::Config(format!(
                "failed to open upstream_ca_pem {}: {err}",
                ca_path.display()
            ))
        })?;
        let mut reader = io::BufReader::new(file);
        let mut store = RootCertStore::empty();
        for item in rustls_pemfile::certs(&mut reader) {
            let cert = item.map_err(|err| {
                HostdError::Config(format!(
                    "failed to parse PEM cert in {}: {err}",
                    ca_path.display()
                ))
            })?;
            store.add(cert).map_err(|err| {
                HostdError::Config(format!(
                    "invalid CA certificate in {}: {err}",
                    ca_path.display()
                ))
            })?;
        }
        base_builder
            .with_root_certificates(store)
            .with_no_client_auth()
    } else {
        base_builder
            .with_root_certificates(Arc::clone(default_roots))
            .with_no_client_auth()
    };

    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Leaf SPKI SHA-256 certificate verifier for LAN HTTPS upstreams with self-signed certs.
#[derive(Debug)]
struct SpkiPinServerVerifier {
    expected_spki_sha256: [u8; 32],
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl SpkiPinServerVerifier {
    fn new(expected_spki_sha256: [u8; 32]) -> Self {
        Self {
            expected_spki_sha256,
            algs: rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for SpkiPinServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let spki = extract_x509_spki_der(end_entity.as_ref())
            .ok_or_else(|| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        let got = digest::digest(&digest::SHA256, spki);
        if got.as_ref() == self.expected_spki_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Extracts the exact DER-encoded `SubjectPublicKeyInfo` TLV slice from an X.509 certificate.
fn extract_x509_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (tag, cert_body, _) = read_der_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs_body, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version
    if tbs_body.first().copied() == Some(0xA0) {
        let (_, _, rest) = read_der_tlv(tbs_body)?;
        tbs_body = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs_body)?;
        tbs_body = rest;
    }
    // Next element is SubjectPublicKeyInfo (SEQUENCE, tag 0x30); return full TLV slice!
    let (spki_tag, _, rest_after_spki) = read_der_tlv(tbs_body)?;
    if spki_tag != 0x30 {
        return None;
    }
    let spki_len = tbs_body.len() - rest_after_spki.len();
    Some(&tbs_body[..spki_len])
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (val_len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + num_bytes)?;
        let mut val = 0usize;
        for &b in len_slice {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + num_bytes)
    };
    let end = header_len.checked_add(val_len)?;
    let body = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, body, rest))
}

/// Computes the exact SPKI SHA-256 hex pin of a DER-encoded X.509 certificate (useful for tests/CLI).
pub fn spki_sha256_hex(cert_der: &[u8]) -> Option<String> {
    let spki = extract_x509_spki_der(cert_der)?;
    let digest = digest::digest(&digest::SHA256, spki);
    Some(hex::encode(digest.as_ref()))
}

/// Helper verifying loopback address formatting when dialing a fixed local socket in tests.
pub fn loopback_http_url(addr: SocketAddr) -> Url {
    Url::parse(&format!("http://{addr}")).expect("loopback http url")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triple_lock_enforces_exact_4_way_equality_and_header_rules() {
        let fqdn = "app--mypen.pens.example";

        // 1. Happy path HTTP/1.1
        let req_ok = Request::builder()
            .version(Version::HTTP_11)
            .uri("/hello")
            .header(header::HOST, fqdn)
            .body(())
            .unwrap();
        assert_eq!(verify_triple_lock(&req_ok, fqdn, fqdn), Ok(fqdn.to_owned()));

        // 2. HTTP/1.1 with explicit :443 port allowed
        let req_443 = Request::builder()
            .version(Version::HTTP_11)
            .uri("/hello")
            .header(header::HOST, "APP--MYPEN.PENS.EXAMPLE:443")
            .body(())
            .unwrap();
        assert_eq!(verify_triple_lock(&req_443, fqdn, fqdn), Ok(fqdn.to_owned()));

        // 3. SNI != Host -> 421 Misdirected Request
        let req_bad_host = Request::builder()
            .version(Version::HTTP_11)
            .uri("/hello")
            .header(header::HOST, "other--mypen.pens.example")
            .body(())
            .unwrap();
        assert_eq!(
            verify_triple_lock(&req_bad_host, fqdn, fqdn)
                .unwrap_err()
                .status_code(),
            StatusCode::MISDIRECTED_REQUEST
        );

        // 4. stream_target != SNI -> 421 Misdirected Request
        assert_eq!(
            verify_triple_lock(&req_ok, "other--mypen.pens.example", fqdn)
                .unwrap_err()
                .status_code(),
            StatusCode::MISDIRECTED_REQUEST
        );

        // 5. HTTP/2 :authority != Host -> 421 Misdirected Request
        let req_h2_mismatch = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://app--mypen.pens.example/hello")
            .header(header::HOST, "other--mypen.pens.example")
            .body(())
            .unwrap();
        assert_eq!(
            verify_triple_lock(&req_h2_mismatch, fqdn, fqdn)
                .unwrap_err()
                .status_code(),
            StatusCode::MISDIRECTED_REQUEST
        );

        // 6. HTTP/2 happy path (with matching Host and without Host)
        let req_h2_ok = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://app--mypen.pens.example/hello")
            .body(())
            .unwrap();
        assert_eq!(
            verify_triple_lock(&req_h2_ok, fqdn, fqdn),
            Ok(fqdn.to_owned())
        );

        // 7. Duplicate Host header -> 400 Bad Request
        let req_dup_host = Request::builder()
            .version(Version::HTTP_11)
            .uri("/hello")
            .header(header::HOST, fqdn)
            .header(header::HOST, fqdn)
            .body(())
            .unwrap();
        assert_eq!(
            verify_triple_lock(&req_dup_host, fqdn, fqdn)
                .unwrap_err()
                .status_code(),
            StatusCode::BAD_REQUEST
        );

        // 8. Missing Host header in HTTP/1.1 -> 400 Bad Request
        let req_no_host = Request::builder()
            .version(Version::HTTP_11)
            .uri("/hello")
            .body(())
            .unwrap();
        assert_eq!(
            verify_triple_lock(&req_no_host, fqdn, fqdn)
                .unwrap_err()
                .status_code(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn set_cookie_guard_blocks_wider_domains_and_preserves_exact_and_host_only() {
        let fqdn = "app--mypen.pens.example";
        let mut headers = http::HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("sid=abc; HttpOnly; Secure; Path=/"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("exact=1; Domain=app--mypen.pens.example; Path=/"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("toss_dot=bad; Domain=.pens.example; Path=/"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("toss_apex=bad; Domain=pens.example; Path=/"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("toss_sibling=bad; Domain=other--mypen.pens.example"),
        );
        headers.append(
            HeaderName::from_static("set-cookie2"),
            HeaderValue::from_static("legacy=1"),
        );

        let stripped =
            enforce_set_cookie_guard(&mut headers, fqdn, SetCookieGuardMode::Strip).unwrap();
        assert_eq!(stripped, 3);
        assert!(headers.get("set-cookie2").is_none());

        let remaining: Vec<&str> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(remaining.len(), 2);
        assert!(remaining[0].starts_with("sid=abc"));
        assert!(remaining[1].starts_with("exact=1"));
    }

    #[test]
    fn response_hardening_sets_oac_and_strips_hsts_subdomains_and_preload() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains; preload"),
        );
        harden_response_headers(&mut headers);

        assert_eq!(headers.get("origin-agent-cluster").unwrap(), "?1");
        let hsts = headers
            .get(header::STRICT_TRANSPORT_SECURITY)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(hsts, "max-age=31536000");
        assert!(!hsts.to_ascii_lowercase().contains("includesubdomains"));
        assert!(!hsts.to_ascii_lowercase().contains("preload"));
    }

    #[test]
    fn websocket_upgrade_validation_rejects_h2c_smuggling_and_verifies_rfc6455_accept() {
        // RFC 6455 Section 1.3 canonical test vector.
        let rfc_key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert!(is_valid_websocket_key(rfc_key));
        assert_eq!(
            compute_websocket_accept(rfc_key),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );

        // Reject malformed keys (wrong length, non-base64, non-zero pad bits, missing padding).
        assert!(!is_valid_websocket_key(""));
        assert!(!is_valid_websocket_key("short=="));
        assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZQ="));
        assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZR==")); // 'R' has non-zero low nibble
        assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25j*Q=="));

        // Valid RFC 6455 WebSocket upgrade request passes.
        let valid_req = Request::builder()
            .method(Method::GET)
            .version(Version::HTTP_11)
            .uri("/ws")
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_KEY, rfc_key)
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .body(())
            .unwrap();
        assert!(is_websocket_upgrade_request(&valid_req));

        // Smuggling attempt: Upgrade: websocket + Upgrade: h2c + HTTP2-Settings MUST be rejected!
        let dual_upgrade_req = Request::builder()
            .method(Method::GET)
            .version(Version::HTTP_11)
            .uri("/ws")
            .header(header::CONNECTION, "Upgrade, HTTP2-Settings")
            .header(header::UPGRADE, "websocket")
            .header(header::UPGRADE, "h2c")
            .header("http2-settings", "AAMAAABkAARAAAAAAAIAAAAA")
            .header(header::SEC_WEBSOCKET_KEY, rfc_key)
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .body(())
            .unwrap();
        assert!(!is_websocket_upgrade_request(&dual_upgrade_req));

        // Comma-list Upgrade: websocket, h2c MUST be rejected!
        let comma_upgrade_req = Request::builder()
            .method(Method::GET)
            .version(Version::HTTP_11)
            .uri("/ws")
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket, h2c")
            .header(header::SEC_WEBSOCKET_KEY, rfc_key)
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .body(())
            .unwrap();
        assert!(!is_websocket_upgrade_request(&comma_upgrade_req));

        // Missing or wrong Sec-WebSocket-Version MUST be rejected!
        let bad_ver_req = Request::builder()
            .method(Method::GET)
            .version(Version::HTTP_11)
            .uri("/ws")
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_KEY, rfc_key)
            .header(header::SEC_WEBSOCKET_VERSION, "8")
            .body(())
            .unwrap();
        assert!(!is_websocket_upgrade_request(&bad_ver_req));

        // strip_hop_by_hop_headers unconditionally strips Connection/Upgrade/HTTP2-Settings and
        // dynamic Connection tokens; when preserve_upgrade=true it inserts ONLY canonical headers.
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(header::CONNECTION, HeaderValue::from_static("Upgrade, X-Hogman-Peer-Id"));
        hdrs.append(header::UPGRADE, HeaderValue::from_static("websocket"));
        hdrs.append(header::UPGRADE, HeaderValue::from_static("h2c"));
        hdrs.insert(
            HeaderName::from_static("http2-settings"),
            HeaderValue::from_static("AAMAAABkAARAAAAAAAIAAAAA"),
        );
        hdrs.insert(
            HeaderName::from_static("x-hogman-peer-id"),
            HeaderValue::from_static("spoofed"),
        );

        let mut stripped_plain = hdrs.clone();
        strip_hop_by_hop_headers(&mut stripped_plain, false);
        assert!(stripped_plain.get(header::CONNECTION).is_none());
        assert!(stripped_plain.get(header::UPGRADE).is_none());
        assert!(stripped_plain.get("http2-settings").is_none());
        assert!(stripped_plain.get("x-hogman-peer-id").is_none());

        let mut stripped_ws = hdrs;
        strip_hop_by_hop_headers(&mut stripped_ws, true);
        assert_eq!(
            stripped_ws.get_all(header::CONNECTION).iter().count(),
            1
        );
        assert_eq!(stripped_ws.get(header::CONNECTION).unwrap(), "Upgrade");
        assert_eq!(stripped_ws.get_all(header::UPGRADE).iter().count(), 1);
        assert_eq!(stripped_ws.get(header::UPGRADE).unwrap(), "websocket");
        assert!(stripped_ws.get("http2-settings").is_none());
        assert!(stripped_ws.get("x-hogman-peer-id").is_none());

        // Validate 101 Switching Protocols response checks.
        let expected_accept = compute_websocket_accept(rfc_key);
        let good_101 = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_ACCEPT, &expected_accept)
            .body(())
            .unwrap();
        assert!(validate_websocket_upgrade_response(
            &good_101,
            &expected_accept
        ));

        let h2c_101 = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "h2c")
            .header(header::SEC_WEBSOCKET_ACCEPT, &expected_accept)
            .body(())
            .unwrap();
        assert!(!validate_websocket_upgrade_response(
            &h2c_101,
            &expected_accept
        ));

        let wrong_accept_101 = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_ACCEPT, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .body(())
            .unwrap();
        assert!(!validate_websocket_upgrade_response(
            &wrong_accept_101,
            &expected_accept
        ));
    }
}
