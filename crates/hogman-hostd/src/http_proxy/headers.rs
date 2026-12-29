use std::net::SocketAddr;

use http::header::{self, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Version};
use tracing::{debug, warn};
use url::Url;

use crate::config::SetCookieGuardMode;
use crate::folder::{HostdBody, full_body};
use crate::{HostdError, Result};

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

pub(crate) fn strip_hop_by_hop_headers(headers: &mut http::HeaderMap, preserve_upgrade: bool) {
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

/// Viewer-friendly static `503 Service Unavailable` body returned when a `direct_only`
/// share cannot establish a direct peer-to-peer UDP connection.
pub const DIRECT_ONLY_503_BODY: &str = "\
Direct peer-to-peer connection required.\n\n\
This share is configured by its host as direct-only and cannot be served over a relay.\n\
A direct UDP connection could not be established within 5 seconds (common behind symmetric NAT or strict firewalls).\n\
Try reloading, connecting on the same local network, or asking the host to allow relay fallback for this share.\n";

pub(super) fn hardened_text_response(status: StatusCode, msg: &str) -> Response<HostdBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, msg.len().to_string())
        .header("origin-agent-cluster", "?1")
        .body(full_body(msg.to_owned()))
        .expect("hardened text response")
}

/// Builds the hardened static `503 Service Unavailable` response for denied `direct_only`
/// `ALPN_WEB` requests.
///
/// Sets `Connection: close` strictly for HTTP/1.x (`!is_h2`); omits `Connection` on HTTP/2
/// per RFC 9113 Section 8.2.2.
pub(super) fn direct_only_503_response(is_h2: bool) -> Response<HostdBody> {
    let mut builder = Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, DIRECT_ONLY_503_BODY.len().to_string())
        .header(header::RETRY_AFTER, "5")
        .header(header::CACHE_CONTROL, "no-store")
        .header("origin-agent-cluster", "?1")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        );
    if !is_h2 {
        builder = builder.header(header::CONNECTION, "close");
    }
    builder
        .body(full_body(DIRECT_ONLY_503_BODY))
        .expect("direct_only 503 response")
}

pub(super) fn extract_url_host_port(url: &Url, default_port: u16) -> Result<(String, u16, String)> {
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

/// Helper verifying loopback address formatting when dialing a fixed local socket in tests.
pub fn loopback_http_url(addr: SocketAddr) -> Url {
    Url::parse(&format!("http://{addr}")).expect("loopback http url")
}
