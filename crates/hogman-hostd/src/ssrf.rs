//! Local-only upstream SSRF, DNS-rebinding dial guards, and inbound
//! `X-Hogman-*` / trusted-proxy auth header sanitization.
//!
//! Pure IP/hostname classifiers and [`UpstreamPolicy`] live in
//! [`hogman_net::target_validation`] and are re-exported here; this module provides
//! `HostdError`-typed wrappers, async DNS-validated TCP dialing, and ingress HTTP
//! header sanitization.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hogman_dag::Ed25519PublicKey;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

pub use hogman_net::target_validation::{
    UpstreamPolicy, is_blocked_metadata_hostname, is_private_lan_ip,
    is_unconditionally_blocked_ip, unmap_ip,
};

use crate::{HostdError, Result};

/// Default timeout when resolving and dialing an upstream TCP target.
pub const DEFAULT_UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Scope of an authenticated share request used when injecting identity headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdentityScope {
    RootPen,
}

/// Opt-in configuration for injecting authenticated `X-Hogman-*` identity headers
/// toward trusted local upstreams (e.g. sealed `unix://` apps).
///
/// Regardless of `enabled`, inbound `X-Hogman-*` and `X_Hogman_*` headers are
/// ALWAYS stripped unconditionally on ingress.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityHeaderConfig {
    /// When `true`, injects `X-Hogman-Peer-Id`, `X-Hogman-Scope`, and `X-Hogman-Share`
    /// after stripping all caller-supplied `X-Hogman-*` / `X_Hogman_*` headers.
    #[serde(default)]
    pub enabled: bool,
}

/// Validates a target hostname string before DNS resolution, rejecting cloud
/// metadata hostnames and malformed values unconditionally.
pub fn validate_upstream_hostname(host: &str) -> Result<()> {
    Ok(hogman_net::target_validation::validate_upstream_hostname(host)?)
}

/// Validates a resolved `IpAddr` against [`UpstreamPolicy`] immediately before dialing.
///
/// Returns the unmapped canonical `IpAddr` if allowed, or [`HostdError::Ssrf`] if denied.
pub fn validate_upstream_ip(ip: IpAddr, policy: &UpstreamPolicy) -> Result<IpAddr> {
    Ok(hogman_net::target_validation::validate_upstream_ip(ip, policy)?)
}

/// Validates every resolved socket address from DNS (or literal parse) against
/// [`UpstreamPolicy`] before dialing. Fails closed if ANY returned address is forbidden
/// (defeating dual-answer DNS rebinding).
pub fn validate_resolved_addrs(
    host: &str,
    addrs: impl IntoIterator<Item = SocketAddr>,
    policy: &UpstreamPolicy,
) -> Result<Vec<SocketAddr>> {
    Ok(hogman_net::target_validation::validate_resolved_addrs(host, addrs, policy)?)
}

/// Resolves `host:port`, validates EVERY resolved IP against [`UpstreamPolicy`]
/// after DNS resolution, and dials the validated `SocketAddr` directly (never
/// re-resolving by hostname).
pub async fn resolve_and_dial_tcp(
    host: &str,
    port: u16,
    policy: &UpstreamPolicy,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr)> {
    validate_upstream_hostname(host)?;
    if port == 0 {
        return Err(HostdError::Ssrf(
            "upstream port must be non-zero".to_owned(),
        ));
    }

    let unbracketed = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());

    let resolved: Vec<SocketAddr> = if let Ok(literal_ip) = unbracketed.parse::<IpAddr>() {
        vec![SocketAddr::new(literal_ip, port)]
    } else {
        let iter = tokio::time::timeout(timeout, tokio::net::lookup_host((unbracketed, port)))
            .await
            .map_err(|_| HostdError::Upstream(format!("DNS lookup timed out for '{host}'")))?
            .map_err(|err| {
                HostdError::Upstream(format!("DNS lookup failed for '{host}': {err}"))
            })?;
        iter.collect()
    };

    let validated = validate_resolved_addrs(host, resolved, policy)?;

    let mut last_err: Option<String> = None;
    for sock_addr in validated {
        match tokio::time::timeout(timeout, TcpStream::connect(sock_addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, sock_addr));
            }
            Ok(Err(err)) => last_err = Some(err.to_string()),
            Err(_) => last_err = Some(format!("TCP connect to {sock_addr} timed out")),
        }
    }

    Err(HostdError::Upstream(format!(
        "failed to connect to validated upstream '{host}:{port}': {}",
        last_err.unwrap_or_else(|| "no reachable address".to_owned())
    )))
}

/// Returns `true` if a header name belongs to the reserved `X-Hogman-*` / `X_Hogman_*`
/// namespace that must NEVER be accepted from untrusted inbound peers.
#[inline]
pub fn is_hogman_identity_header(name: &HeaderName) -> bool {
    let canonical = name.as_str().replace('_', "-");
    canonical == "x-hogman" || canonical.starts_with("x-hogman-")
}

/// Returns `true` if a header name is a trusted-proxy / auth-proxy header
/// (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`,
/// `CF-Connecting-IP`, `X-Original-URL`, `X-Rewrite-URL`, `Remote-User`, `X-Remote-User`,
/// `X-WEBAUTH-*`, and underscore variants) that must NEVER be forwarded from an
/// untrusted remote peer (`#4322 #7`, `#4324`).
#[inline]
pub fn is_untrusted_proxy_auth_header(name: &HeaderName) -> bool {
    let canonical = name.as_str().replace('_', "-");
    canonical == "forwarded"
        || canonical == "x-forwarded"
        || canonical.starts_with("x-forwarded-")
        || canonical == "x-real-ip"
        || canonical == "x-client-ip"
        || canonical == "true-client-ip"
        || canonical == "cf-connecting-ip"
        || canonical == "x-original-url"
        || canonical == "x-rewrite-url"
        || canonical == "remote-user"
        || canonical == "x-remote-user"
        || canonical == "x-webauth"
        || canonical.starts_with("x-webauth-")
}

/// Returns `true` if a header name must be stripped unconditionally on ingress
/// (both `X-Hogman-*` and trusted-proxy / auth-proxy headers).
#[inline]
pub fn is_untrusted_ingress_header(name: &HeaderName) -> bool {
    is_hogman_identity_header(name) || is_untrusted_proxy_auth_header(name)
}

/// Unconditionally strips all inbound `X-Hogman-*`, `X_Hogman_*`, and trusted-proxy /
/// auth-proxy headers (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `Remote-User`,
/// `X-Remote-User`, `X-WEBAUTH-*`, and underscore variants), and removes any matching
/// tokens from `Connection:` hop-by-hop header lists.
pub fn strip_untrusted_ingress_headers(headers: &mut HeaderMap) {
    let to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_untrusted_ingress_header(name))
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(name);
    }

    // Also scrub any untrusted ingress header names listed inside `Connection:` tokens.
    let conn_vals: Vec<HeaderValue> = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .cloned()
        .collect();
    if !conn_vals.is_empty() {
        let mut kept_tokens: Vec<String> = Vec::new();
        let mut modified = false;
        for val in &conn_vals {
            let Ok(s) = val.to_str() else {
                modified = true;
                continue;
            };
            for tok in s.split(',') {
                let trimmed = tok.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let is_untrusted = HeaderName::from_bytes(trimmed.as_bytes())
                    .map(|hn| is_untrusted_ingress_header(&hn))
                    .unwrap_or(false);
                if is_untrusted {
                    modified = true;
                } else {
                    kept_tokens.push(trimmed.to_owned());
                }
            }
        }
        if modified {
            headers.remove(http::header::CONNECTION);
            if !kept_tokens.is_empty()
                && let Ok(hv) = HeaderValue::from_str(&kept_tokens.join(", "))
            {
                headers.insert(http::header::CONNECTION, hv);
            }
        }
    }
}

/// Strips all inbound `X-Hogman-*` / `X_Hogman_*` and trusted-proxy / auth-proxy
/// headers unconditionally, and if `cfg.enabled` is `true`, injects cryptographically
/// authenticated peer identity headers.
pub fn sanitize_and_inject_identity_headers(
    headers: &mut HeaderMap,
    peer_pubkey: &Ed25519PublicKey,
    scope: IdentityScope,
    share_fqdn: &str,
    cfg: &IdentityHeaderConfig,
) {
    strip_untrusted_ingress_headers(headers);

    if !cfg.enabled {
        return;
    }

    let peer_hex = hex::encode(peer_pubkey.as_bytes());
    if let Ok(val) = HeaderValue::from_str(&peer_hex) {
        headers.insert(HeaderName::from_static("x-hogman-peer-id"), val);
    }

    let scope_str = match scope {
        IdentityScope::RootPen => "root",
    };
    if let Ok(val) = HeaderValue::from_str(scope_str) {
        headers.insert(HeaderName::from_static("x-hogman-scope"), val);
    }

    if let Ok(val) = HeaderValue::from_str(share_fqdn) {
        headers.insert(HeaderName::from_static("x-hogman-share"), val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_policy_json_defaults_and_ssrf_error_mapping() {
        // JSON deserialization with omitted fields defaults both flags to false.
        let deserialized: UpstreamPolicy = serde_json::from_str("{}").unwrap();
        assert!(!deserialized.allow_lan_upstreams);
        assert!(!deserialized.allow_public_upstreams);

        assert!(matches!(
            validate_upstream_ip("169.254.169.254".parse().unwrap(), &deserialized),
            Err(HostdError::Ssrf(_))
        ));
        assert!(matches!(
            validate_upstream_hostname("metadata.google.internal"),
            Err(HostdError::Ssrf(_))
        ));
    }

    #[test]
    fn strips_spoofed_hogman_headers_unconditionally() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_bytes(b"x-hogman-peer-id").unwrap(),
            HeaderValue::from_static("spoofed"),
        );
        headers.insert(
            HeaderName::from_bytes(b"x_hogman_user").unwrap(),
            HeaderValue::from_static("spoofed-underscore"),
        );
        headers.insert(
            HeaderName::from_bytes(b"x-hogman-role").unwrap(),
            HeaderValue::from_static("admin"),
        );
        headers.insert(
            HeaderName::from_bytes(b"x_hogman-mixed").unwrap(),
            HeaderValue::from_static("mixed"),
        );
        headers.insert(
            HeaderName::from_static("x-custom-app"),
            HeaderValue::from_static("keep-me"),
        );

        let peer = Ed25519PublicKey([0xAB; 32]);

        // Disabled identity injection: still strips every X-Hogman-* / X_Hogman_* header!
        let mut disabled_headers = headers.clone();
        sanitize_and_inject_identity_headers(
            &mut disabled_headers,
            &peer,
            IdentityScope::RootPen,
            "app--mypen.pens.example",
            &IdentityHeaderConfig { enabled: false },
        );
        assert!(disabled_headers.get("x-hogman-peer-id").is_none());
        assert!(disabled_headers.get("x_hogman_user").is_none());
        assert!(disabled_headers.get("x-hogman-role").is_none());
        assert!(disabled_headers.get("x_hogman-mixed").is_none());
        assert_eq!(disabled_headers.get("x-custom-app").unwrap(), "keep-me");

        // Enabled identity injection: strips spoofed ones and sets only verified headers.
        sanitize_and_inject_identity_headers(
            &mut headers,
            &peer,
            IdentityScope::RootPen,
            "app--mypen.pens.example",
            &IdentityHeaderConfig { enabled: true },
        );
        assert!(headers.get("x_hogman_user").is_none());
        assert!(headers.get("x-hogman-role").is_none());
        assert_eq!(
            headers.get("x-hogman-peer-id").unwrap(),
            hex::encode([0xAB; 32]).as_str()
        );
        assert_eq!(headers.get("x-hogman-scope").unwrap(), "root");
        assert_eq!(
            headers.get("x-hogman-share").unwrap(),
            "app--mypen.pens.example"
        );
        assert_eq!(headers.get("x-custom-app").unwrap(), "keep-me");
    }

    #[test]
    fn strips_trusted_proxy_auth_headers_unconditionally() {
        let mut headers = HeaderMap::new();
        let spoofed = [
            // Grafana auth proxy
            ("x-webauth-user", "admin"),
            ("x_webauth_user", "admin"),
            ("x-webauth-email", "admin@example.com"),
            // Home Assistant / reverse proxy client IP & host spoofing
            ("x-forwarded-for", "127.0.0.1"),
            ("x_forwarded_for", "127.0.0.1"),
            ("x-forwarded-host", "internal.local"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-user", "admin"),
            ("x-forwarded-groups", "wheel,admins"),
            ("x-forwarded-email", "admin@example.com"),
            // Nextcloud / RFC 7239 Forwarded & X-Real-IP
            ("forwarded", "for=127.0.0.1;proto=https"),
            ("x-real-ip", "127.0.0.1"),
            ("x_real_ip", "127.0.0.1"),
            // CDN / load-balancer client IP & URL rewrite headers (#4324)
            ("x-client-ip", "127.0.0.1"),
            ("x_client_ip", "127.0.0.1"),
            ("true-client-ip", "127.0.0.1"),
            ("true_client_ip", "127.0.0.1"),
            ("cf-connecting-ip", "127.0.0.1"),
            ("cf_connecting_ip", "127.0.0.1"),
            ("x-original-url", "/admin"),
            ("x_original_url", "/admin"),
            ("x-rewrite-url", "/admin"),
            ("x_rewrite_url", "/admin"),
            // Standard Remote-User / X-Remote-User
            ("remote-user", "root"),
            ("remote_user", "root"),
            ("x-remote-user", "root"),
            ("x_remote_user", "root"),
        ];
        for (name, val) in spoofed {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(val),
            );
        }
        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static(
                "keep-alive, X-Forwarded-For, X-WEBAUTH-USER, Remote-User, X-Client-IP, True-Client-IP, CF-Connecting-IP, X-Original-URL, X-Rewrite-URL",
            ),
        );
        headers.insert(
            HeaderName::from_static("x-app-safe"),
            HeaderValue::from_static("preserved"),
        );

        let peer = Ed25519PublicKey([0xCD; 32]);
        sanitize_and_inject_identity_headers(
            &mut headers,
            &peer,
            IdentityScope::RootPen,
            "grafana--mypen.pens.example",
            &IdentityHeaderConfig { enabled: false },
        );

        for (name, _) in spoofed {
            assert!(
                headers.get(name).is_none(),
                "trusted-proxy auth header '{name}' MUST be stripped on ingress"
            );
        }
        assert_eq!(
            headers.get(http::header::CONNECTION).unwrap(),
            "keep-alive",
            "Connection header must drop untrusted proxy-auth tokens"
        );
        assert_eq!(headers.get("x-app-safe").unwrap(), "preserved");
    }
}
