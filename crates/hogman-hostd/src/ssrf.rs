//! Local-only upstream SSRF, DNS-rebinding dial guards, and inbound
//! `X-Hogman-*` / trusted-proxy auth header sanitization.
//!
//! Security contracts (V1 parity + V2 Blueprint Section 4.3.3):
//! - Cloud metadata services (`169.254.169.254`, `169.254.0.0/16`, `fd00:ec2::/32`,
//!   `100.100.100.200`, `metadata.google.internal`, etc.) and link-local addresses
//!   are UNCONDITIONALLY blocked — even when public upstreams are explicitly opted in.
//! - By default only loopback (`127.0.0.1`, `::1`) upstreams are allowed
//!   (`allow_lan_upstreams = false`, `allow_public_upstreams = false`); LAN and
//!   publicly routable upstreams require explicit local configuration opt-in.
//! - Every hostname is resolved first and EVERY returned IP is validated *after* DNS
//!   resolution immediately prior to dialing the validated `SocketAddr` directly,
//!   defeating TOCTOU / dual-answer DNS rebinding.
//! - All inbound `X-Hogman-*` / `X_Hogman_*` AND trusted-proxy / auth-proxy headers
//!   (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `Remote-User`, `X-Remote-User`,
//!   `X-WEBAUTH-*`, plus underscore variants) are stripped unconditionally on ingress
//!   before optional injection of cryptographically verified peer identity headers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hogman_dag::{Ed25519PublicKey, SubPenId};
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::{HostdError, Result};

/// Default timeout when resolving and dialing an upstream TCP target.
pub const DEFAULT_UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Local-only upstream egress policy enforced on every reverse-proxy and game dial.
///
/// Never configurable from the remote Layer-0/1 authority log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPolicy {
    /// Explicitly opt in to dialing RFC 1918 / IPv6 ULA LAN addresses in addition to loopback.
    /// Defaults to `false` (loopback `127.0.0.1` / `::1` only unless explicitly opted in).
    #[serde(default)]
    pub allow_lan_upstreams: bool,

    /// Explicitly opt in to dialing publicly routable IP addresses.
    /// Defaults to `false` (rejects public IPs by default). Cloud IMDS and
    /// link-local addresses remain unconditionally blocked even when `true`.
    #[serde(default)]
    pub allow_public_upstreams: bool,
}

/// Scope of an authenticated share request used when injecting identity headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdentityScope {
    RootPen,
    SubPen(SubPenId),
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
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(HostdError::Ssrf("upstream hostname is empty".to_owned()));
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace() || b == 0) {
        return Err(HostdError::Ssrf(
            "upstream hostname contains whitespace or NUL".to_owned(),
        ));
    }

    // Strip optional brackets around IPv6 literal and trailing DNS root dot.
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();

    if is_blocked_metadata_hostname(&normalized) {
        return Err(HostdError::Ssrf(format!(
            "upstream hostname '{normalized}' is a blocked cloud metadata host"
        )));
    }
    Ok(())
}

/// Returns `true` for known cloud metadata hostnames.
pub fn is_blocked_metadata_hostname(normalized_lower_host: &str) -> bool {
    matches!(
        normalized_lower_host,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.com"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.tencentyun.com"
            | "metadata.packet.net"
    ) || normalized_lower_host.ends_with(".metadata.google.internal")
        || normalized_lower_host.ends_with(".metadata.goog")
}

/// Normalizes an `IpAddr` by unmapping IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`)
/// into their canonical IPv4 form so IPv4-mapped SSRF bypasses are impossible.
#[inline]
pub fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Returns `true` if `ip` is unconditionally forbidden (cloud IMDS, link-local,
/// unspecified, broadcast, multicast, or internal reserved metadata ranges).
pub fn is_unconditionally_blocked_ip(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => is_unconditionally_blocked_v4(v4),
        IpAddr::V6(v6) => is_unconditionally_blocked_v6(v6),
    }
}

fn is_unconditionally_blocked_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if octets[0] == 0 {
        return true;
    }
    // 169.254.0.0/16 (link-local & AWS/GCP/Azure/DO/Oracle IMDS 169.254.169.254,
    // ECS 169.254.170.2, EKS 169.254.170.23, VPC DNS 169.254.169.253, Time Sync .123)
    if v4.is_link_local() {
        return true;
    }
    // Alibaba Cloud IMDS (100.100.100.200)
    if v4 == Ipv4Addr::new(100, 100, 100, 200) {
        return true;
    }
    // Multicast (224.0.0.0/4), broadcast (255.255.255.255), reserved (240.0.0.0/4)
    if v4.is_multicast() || v4.is_broadcast() || octets[0] >= 240 {
        return true;
    }
    false
}

fn is_unconditionally_blocked_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Unspecified (::) and multicast (ff00::/8)
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // Link-local unicast (fe80::/10)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // AWS IPv6 IMDS / VPC metadata prefix (fd00:ec2::/32)
    if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
        return true;
    }
    // Tailscale IPv6 ULA mesh prefix (fd7a:115c:a1e0::/48) - V1 parity
    if segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0 {
        return true;
    }
    // IPv4-compatible legacy form (::a.b.c.d) - disallow to prevent bypass ambiguity
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
        && !v6.is_loopback()
    {
        return true;
    }
    false
}

/// Returns `true` if `ip` is a private LAN address (RFC 1918 or IPv6 ULA `fc00::/7`,
/// excluding unconditionally blocked metadata/mesh prefixes).
pub fn is_private_lan_ip(ip: IpAddr) -> bool {
    let canonical = unmap_ip(ip);
    if is_unconditionally_blocked_ip(canonical) {
        return false;
    }
    match canonical {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Returns `true` if `ip` falls within RFC 6598 CGNAT (`100.64.0.0/10`).
fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 64
}

/// Validates a resolved `IpAddr` against [`UpstreamPolicy`] immediately before dialing.
///
/// Returns the unmapped canonical `IpAddr` if allowed, or [`HostdError::Ssrf`] if denied.
pub fn validate_upstream_ip(ip: IpAddr, policy: &UpstreamPolicy) -> Result<IpAddr> {
    let canonical = unmap_ip(ip);

    if is_unconditionally_blocked_ip(canonical) {
        return Err(HostdError::Ssrf(format!(
            "upstream IP {canonical} is unconditionally blocked (IMDS/link-local/reserved)"
        )));
    }

    if canonical.is_loopback() {
        return Ok(canonical);
    }

    if is_private_lan_ip(canonical) {
        if policy.allow_lan_upstreams {
            return Ok(canonical);
        }
        return Err(HostdError::Ssrf(format!(
            "upstream LAN IP {canonical} rejected by local loopback-only policy"
        )));
    }

    if let IpAddr::V4(v4) = canonical
        && is_cgnat_v4(v4)
    {
        if policy.allow_public_upstreams {
            return Ok(canonical);
        }
        return Err(HostdError::Ssrf(format!(
            "upstream CGNAT IP {canonical} rejected (enable allow_public_upstreams explicitly to permit)"
        )));
    }

    if policy.allow_public_upstreams {
        Ok(canonical)
    } else {
        Err(HostdError::Ssrf(format!(
            "publicly routable upstream IP {canonical} is rejected by default (explicit local opt-in required)"
        )))
    }
}

/// Validates every resolved socket address from DNS (or literal parse) against
/// [`UpstreamPolicy`] before dialing. Fails closed if ANY returned address is forbidden
/// (defeating dual-answer DNS rebinding).
pub fn validate_resolved_addrs(
    host: &str,
    addrs: impl IntoIterator<Item = SocketAddr>,
    policy: &UpstreamPolicy,
) -> Result<Vec<SocketAddr>> {
    validate_upstream_hostname(host)?;
    let mut validated = Vec::new();
    for addr in addrs {
        let canonical_ip = validate_upstream_ip(addr.ip(), policy)?;
        validated.push(SocketAddr::new(canonical_ip, addr.port()));
    }
    if validated.is_empty() {
        return Err(HostdError::Ssrf(format!(
            "DNS lookup for upstream host '{host}' returned zero addresses"
        )));
    }
    Ok(validated)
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
        return Err(HostdError::Ssrf("upstream port must be non-zero".to_owned()));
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
            .map_err(|err| HostdError::Upstream(format!("DNS lookup failed for '{host}': {err}")))?;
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

/// Unconditionally strips all inbound `X-Hogman-*` and `X_Hogman_*` headers.
pub fn strip_hogman_headers(headers: &mut HeaderMap) {
    let to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_hogman_identity_header(name))
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(name);
    }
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
        IdentityScope::RootPen => "root".to_owned(),
        IdentityScope::SubPen(subpen_id) => format!("subpen:{}", hex::encode(subpen_id.as_bytes())),
    };
    if let Ok(val) = HeaderValue::from_str(&scope_str) {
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
    fn blocks_imds_link_local_lan_and_public_by_default() {
        let default_policy = UpstreamPolicy::default();
        assert!(
            !default_policy.allow_lan_upstreams,
            "allow_lan_upstreams must default to false (loopback-only)"
        );
        assert!(!default_policy.allow_public_upstreams);

        let lan_opt_in = UpstreamPolicy {
            allow_lan_upstreams: true,
            allow_public_upstreams: false,
        };
        let public_opt_in = UpstreamPolicy {
            allow_lan_upstreams: true,
            allow_public_upstreams: true,
        };

        // Loopback allowed by default.
        assert!(validate_upstream_ip("127.0.0.1".parse().unwrap(), &default_policy).is_ok());
        assert!(validate_upstream_ip("::1".parse().unwrap(), &default_policy).is_ok());

        // RFC 1918 & IPv6 ULA LAN addresses blocked by default, allowed ONLY with opt-in.
        for raw in ["192.168.1.50", "10.0.0.5", "172.16.0.9", "fd12:3456:789a::1"] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                validate_upstream_ip(ip, &default_policy).is_err(),
                "LAN IP {raw} must be rejected when allow_lan_upstreams=false"
            );
            assert!(
                validate_upstream_ip(ip, &lan_opt_in).is_ok(),
                "LAN IP {raw} should succeed with allow_lan_upstreams=true"
            );
        }

        // JSON deserialization with omitted fields defaults allow_lan_upstreams to false.
        let deserialized: UpstreamPolicy = serde_json::from_str("{}").unwrap();
        assert!(!deserialized.allow_lan_upstreams);
        assert!(!deserialized.allow_public_upstreams);

        // Cloud IMDS & link-local ALWAYS blocked — even with allow_public_upstreams = true!
        let always_blocked = [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.0.1",
            "::ffff:169.254.169.254",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "fd00:ec2::254",
            "fd00:ec2::1",
            "fe80::1",
            "fd7a:115c:a1e0::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ];
        for raw in always_blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                validate_upstream_ip(ip, &default_policy).is_err(),
                "{raw} must be blocked under default policy"
            );
            assert!(
                validate_upstream_ip(ip, &public_opt_in).is_err(),
                "{raw} must remain blocked even when allow_public_upstreams=true"
            );
        }

        // Public IPs blocked by default, allowed ONLY with explicit opt-in.
        for raw in ["1.1.1.1", "93.184.216.34", "::ffff:8.8.8.8", "2606:4700:4700::1111"] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                validate_upstream_ip(ip, &default_policy).is_err(),
                "public IP {raw} must be rejected by default"
            );
            assert!(
                validate_upstream_ip(ip, &public_opt_in).is_ok(),
                "public IP {raw} should succeed with explicit opt-in"
            );
        }
    }

    #[test]
    fn blocks_metadata_hostnames_and_dual_answer_rebinding() {
        let policy = UpstreamPolicy::default();
        assert!(validate_upstream_hostname("metadata.google.internal").is_err());
        assert!(validate_upstream_hostname("METADATA.GOOGLE.INTERNAL.").is_err());
        assert!(validate_upstream_hostname("metadata.goog").is_err());

        // Dual-answer DNS rebinding returning both loopback and IMDS must fail closed!
        let mixed = vec![
            SocketAddr::new("127.0.0.1".parse().unwrap(), 8080),
            SocketAddr::new("169.254.169.254".parse().unwrap(), 8080),
        ];
        assert!(validate_resolved_addrs("rebind.local", mixed, &policy).is_err());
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
            IdentityScope::SubPen(SubPenId([0x42; 16])),
            "app--ops--mypen.pens.example",
            &IdentityHeaderConfig { enabled: true },
        );
        assert!(headers.get("x_hogman_user").is_none());
        assert!(headers.get("x-hogman-role").is_none());
        assert_eq!(
            headers.get("x-hogman-peer-id").unwrap(),
            hex::encode([0xAB; 32]).as_str()
        );
        assert_eq!(
            headers.get("x-hogman-scope").unwrap(),
            format!("subpen:{}", hex::encode([0x42; 16])).as_str()
        );
        assert_eq!(
            headers.get("x-hogman-share").unwrap(),
            "app--ops--mypen.pens.example"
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
