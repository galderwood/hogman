//! Strict public-only HTTPS webhook URL and resolved-IP validator for Content-Blind
//! PO Box Wakes (Design v2.1 §8).
//!
//! Security invariants:
//! - Every error string returned by this module is strictly secret-free: raw URLs,
//!   hostnames, paths, queries, and IP literals are NEVER interpolated into returned
//!   errors.
//! - URLs must be printable non-space ASCII `https://` URLs targeting an ASCII LDH /
//!   punycode domain (at least 2 labels, port omitted or strictly `443`, no IP literal,
//!   no userinfo, no fragment, no local/internal/metadata domain) and must round-trip
//!   cleanly through `url::Url::parse`.
//! - Resolved IP validation fails closed on empty DNS answers, on ANY non-public or
//!   special-use IPv4/IPv6 range (Design v2.1 §8.3), and unconditionally on IPv4-mapped
//!   IPv6 (`::ffff:0:0/96`) even when the embedded IPv4 address is public.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hogman_dag::pobox::{ParsedWakeUrl, validate_wake_target_url};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::target_validation::{
    TargetValidationError, is_blocked_metadata_hostname, is_unconditionally_blocked_ip,
};

/// Strictly validates a wake webhook URL and confirms it parses canonically through
/// `url::Url::parse` with no host/port/userinfo/fragment discrepancy.
///
/// Returned errors are strictly secret-free and never contain raw URL, host, path, or
/// query bytes.
pub fn validate_webhook_url(raw: &str) -> std::result::Result<ParsedWakeUrl, TargetValidationError> {
    let parsed = validate_wake_target_url(raw).map_err(|err| {
        let msg = err.to_string();
        if msg.contains("blocked") || msg.contains("IP address literal") || msg.contains("IPv6") {
            TargetValidationError::Ssrf(msg)
        } else {
            TargetValidationError::Config(msg)
        }
    })?;

    if is_blocked_metadata_hostname(&parsed.url_host) {
        return Err(TargetValidationError::Ssrf(
            "wake webhook hostname is a blocked cloud metadata host".to_owned(),
        ));
    }

    let canonical = Zeroizing::new(format!(
        "https://{}{}",
        parsed.url_host, parsed.normalized_path_and_query
    ));
    let url = Url::parse(&canonical).map_err(|_| {
        TargetValidationError::Config("wake webhook URL failed canonical URL parsing".to_owned())
    })?;

    if url.scheme() != "https" {
        return Err(TargetValidationError::Config(
            "wake webhook URL must use the https scheme".to_owned(),
        ));
    }
    if url.port().is_some() {
        return Err(TargetValidationError::Config(
            "wake webhook URL must target default HTTPS port 443".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TargetValidationError::Config(
            "wake webhook URL must not contain embedded userinfo credentials".to_owned(),
        ));
    }
    if url.fragment().is_some() {
        return Err(TargetValidationError::Config(
            "wake webhook URL must not contain a URL fragment".to_owned(),
        ));
    }
    match url.host() {
        Some(Host::Domain(domain)) if domain == parsed.url_host => {}
        _ => {
            return Err(TargetValidationError::Ssrf(
                "wake webhook URL host failed canonical domain verification".to_owned(),
            ));
        }
    }

    Ok(parsed)
}

fn is_forbidden_webhook_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    if o[0] == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918 private)
    if o[0] == 10 {
        return true;
    }
    // RFC 6598 CGNAT (/10, also covers cloud IMDS in that block)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & cloud IMDS)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918 private)
    if o[0] == 172 && (o[1] & 0xf0) == 16 {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return true;
    }
    // 192.0.2.0/24 (TEST-NET-1 documentation)
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2 documentation)
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3 documentation)
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918 private)
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking RFC 2544)
    if o[0] == 198 && (o[1] & 0xfe) == 18 {
        return true;
    }
    // 224.0.0.0/4 (multicast)
    if (o[0] & 0xf0) == 224 {
        return true;
    }
    // 240.0.0.0/4 (reserved & limited broadcast 255.255.255.255)
    if o[0] >= 240 {
        return true;
    }
    is_unconditionally_blocked_ip(IpAddr::V4(v4))
}

fn is_forbidden_webhook_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // ::/128 (unspecified) and ::1/128 (loopback)
    if v6.is_unspecified() || v6.is_loopback() {
        return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6 — unconditionally rejected even for public IPv4)
    if v6.to_ipv4_mapped().is_some() {
        return true;
    }
    // ::ffff:0:0:0/96 (IPv4-translated SIIT RFC 2765)
    if segs[0..4] == [0; 4] && segs[4] == 0xffff && segs[5] == 0 {
        return true;
    }
    // ::/96 (deprecated IPv4-compatible IPv6)
    if segs[0..6] == [0; 6] {
        return true;
    }
    // 64:ff9b::/96 (well-known NAT64 prefix RFC 6052)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0; 4] {
        return true;
    }
    // 64:ff9b:1::/48 (local-use NAT64 prefix RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // 100::/64 (discard-only RFC 6666)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // 2001::/32 (Teredo tunneling RFC 4380)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // 2001:db8::/32 (documentation RFC 3849)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // 2002::/16 (6to4 tunneling RFC 3056 — embeds arbitrary IPv4 incl. loopback/IMDS)
    if segs[0] == 0x2002 {
        return true;
    }
    // fc00::/7 (unique local addresses RFC 4193, incl. cloud IMDS & mesh ULAs)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 (link-local unicast)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // fec0::/10 (deprecated site-local unicast RFC 3879)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // ff00::/8 (multicast)
    if (segs[0] & 0xff00) == 0xff00 || v6.is_multicast() {
        return true;
    }
    is_unconditionally_blocked_ip(IpAddr::V6(v6))
}

/// Validates that `ip` is a globally routable public IP address outside every forbidden
/// Design v2.1 §8.3 special-use, private, loopback, CGNAT, documentation, NAT64, ULA,
/// link-local, multicast, reserved, and IPv4-mapped IPv6 range.
///
/// Returned errors are strictly secret-free.
pub fn validate_public_webhook_ip(ip: IpAddr) -> std::result::Result<IpAddr, TargetValidationError> {
    let forbidden = match ip {
        IpAddr::V4(v4) => is_forbidden_webhook_v4(v4),
        IpAddr::V6(v6) => is_forbidden_webhook_v6(v6),
    };
    if forbidden {
        return Err(TargetValidationError::Ssrf(
            "resolved webhook IP is in a forbidden non-public or special-use range".to_owned(),
        ));
    }
    Ok(ip)
}

/// Validates `host` and EVERY resolved socket address returned by DNS for a wake webhook,
/// forcing port `443` on each returned [`SocketAddr`].
///
/// Fails closed if `host` is invalid/blocked, if `addrs` is empty, OR if ANY single
/// returned address fails [`validate_public_webhook_ip`] (defeating dual-answer DNS
/// rebinding). Returned errors are strictly secret-free.
pub fn validate_resolved_public_webhook_addrs(
    host: &str,
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> std::result::Result<Vec<SocketAddr>, TargetValidationError> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| !(0x21..=0x7E).contains(&b) || matches!(b, b'/' | b'?' | b'#' | b'@' | b':'))
    {
        return Err(TargetValidationError::Ssrf(
            "resolved webhook host failed strict hostname validation".to_owned(),
        ));
    }
    let probe = Zeroizing::new(format!("https://{host}/"));
    let _parsed = validate_webhook_url(&probe)?;

    let mut validated = Vec::new();
    for addr in addrs {
        let valid_ip = validate_public_webhook_ip(addr.ip())?;
        let pinned = SocketAddr::new(valid_ip, 443);
        if !validated.contains(&pinned) {
            validated.push(pinned);
        }
    }
    if validated.is_empty() {
        return Err(TargetValidationError::Ssrf(
            "DNS lookup for webhook host returned zero addresses".to_owned(),
        ));
    }
    Ok(validated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_webhook_urls_parse_and_normalize() {
        let parsed =
            validate_webhook_url("https://Hooks.Example.COM.:443/v1/trigger?mode=wake").unwrap();
        assert_eq!(parsed.url_host, "hooks.example.com");
        assert_eq!(parsed.normalized_path_and_query, "/v1/trigger?mode=wake");

        let puny = validate_webhook_url("https://xn--bcher-kva.example/hook").unwrap();
        assert_eq!(puny.url_host, "xn--bcher-kva.example");
        assert_eq!(puny.normalized_path_and_query, "/hook");

        let root = validate_webhook_url("https://api.github.com").unwrap();
        assert_eq!(root.url_host, "api.github.com");
        assert_eq!(root.normalized_path_and_query, "/");
    }

    #[test]
    fn webhook_url_rejections_are_secret_free() {
        let secret_path = "super-secret-path-canary-77";
        let secret_query = "tok=super-secret-query-canary-88";
        let secret_user = "secret-user-canary:secret-pass-canary";
        let cases = [
            format!("http://hooks.example.com/{secret_path}?{secret_query}"),
            format!("https://hooks.example.com:8443/{secret_path}?{secret_query}"),
            format!("https://{secret_user}@hooks.example.com/{secret_path}"),
            format!("https://hooks.example.com/{secret_path}#frag-{secret_query}"),
            format!("https://localhost/{secret_path}?{secret_query}"),
            format!("https://metadata.google.internal/{secret_path}?{secret_query}"),
            format!("https://metadata.goog/{secret_path}?{secret_query}"),
            format!("https://instance-data.ec2.internal/{secret_path}"),
            format!("https://127.0.0.1/{secret_path}"),
            format!("https://[::1]/{secret_path}"),
            format!("https://intranet/{secret_path}"),
            format!("https://bücher.example/{secret_path}"),
            format!("https://hooks.example.com/a/../{secret_path}"),
            format!("https://hooks.example.com/{secret_path} trailing"),
        ];

        for raw in cases {
            let err = validate_webhook_url(&raw).unwrap_err();
            let msg = err.to_string();
            assert!(
                !msg.contains("cryptographic operation failed"),
                "validate_webhook_url must not misclassify config/SSRF error as crypto: {msg}"
            );
            for canary in [
                secret_path,
                secret_query,
                secret_user,
                "secret-pass-canary",
                "hooks.example.com",
                "metadata.google.internal",
            ] {
                assert!(
                    !msg.contains(canary),
                    "validate_webhook_url error leaked canary {canary:?}: {msg}"
                );
            }
        }
    }

    #[test]
    fn fric032_webhook_validation_surfaces_invalid_configuration_prefix() {
        let ip_err = validate_webhook_url("https://198.51.100.10/hook").unwrap_err();
        assert!(
            matches!(ip_err, TargetValidationError::Ssrf(ref s) if s.starts_with("invalid configuration: wake target URL")),
            "expected Ssrf wrapping invalid configuration, got {ip_err:?}"
        );

        let single_label_err = validate_webhook_url("https://intranet/hook").unwrap_err();
        assert!(
            matches!(single_label_err, TargetValidationError::Config(ref s) if s.starts_with("invalid configuration: wake target URL")),
            "expected Config wrapping invalid configuration, got {single_label_err:?}"
        );
    }

    #[test]
    fn blocks_every_section_8_3_ipv4_range() {
        let forbidden_v4: &[(Ipv4Addr, &str)] = &[
            (Ipv4Addr::new(0, 0, 0, 0), "0.0.0.0/8 start"),
            (Ipv4Addr::new(0, 255, 255, 255), "0.0.0.0/8 end"),
            (Ipv4Addr::new(10, 0, 0, 1), "10.0.0.0/8"),
            (Ipv4Addr::new(10, 255, 255, 254), "10.0.0.0/8 end"),
            (Ipv4Addr::new(100, 64, 0, 0), "CGNAT /10 start"),
            (Ipv4Addr::new(100, 64, 0, 1), "CGNAT /10 host"),
            (Ipv4Addr::new(100, 100, 100, 200), "cloud IMDS in CGNAT"),
            (Ipv4Addr::new(100, 127, 255, 255), "CGNAT /10 end"),
            (Ipv4Addr::new(127, 0, 0, 1), "loopback"),
            (Ipv4Addr::new(127, 255, 255, 254), "loopback end"),
            (Ipv4Addr::new(169, 254, 0, 1), "link-local start"),
            (Ipv4Addr::new(169, 254, 169, 254), "cloud IMDS"),
            (Ipv4Addr::new(172, 16, 0, 1), "RFC1918 172.16/12 start"),
            (Ipv4Addr::new(172, 31, 255, 254), "RFC1918 172.16/12 end"),
            (Ipv4Addr::new(192, 0, 0, 1), "192.0.0.0/24"),
            (Ipv4Addr::new(192, 0, 2, 1), "TEST-NET-1"),
            (Ipv4Addr::new(198, 51, 100, 1), "TEST-NET-2"),
            (Ipv4Addr::new(203, 0, 113, 1), "TEST-NET-3"),
            (Ipv4Addr::new(192, 168, 0, 1), "RFC1918 192.168/16"),
            (Ipv4Addr::new(198, 18, 0, 1), "benchmarking start"),
            (Ipv4Addr::new(198, 19, 255, 254), "benchmarking end"),
            (Ipv4Addr::new(224, 0, 0, 1), "multicast start"),
            (Ipv4Addr::new(239, 255, 255, 255), "multicast end"),
            (Ipv4Addr::new(240, 0, 0, 1), "reserved"),
            (Ipv4Addr::new(255, 255, 255, 255), "broadcast"),
        ];

        for &(ip, label) in forbidden_v4 {
            let err = validate_public_webhook_ip(IpAddr::V4(ip)).unwrap_err();
            assert!(
                matches!(err, TargetValidationError::Ssrf(_)),
                "{label} must fail with Ssrf"
            );
            assert!(
                !err.to_string().contains(&ip.to_string()),
                "error string must not leak IP literal for {label}"
            );
        }

        // Adjacent boundary public IPv4 addresses MUST be permitted.
        let allowed_v4 = [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 1),
            Ipv4Addr::new(172, 15, 255, 255),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(192, 0, 1, 1),
            Ipv4Addr::new(198, 17, 255, 255),
            Ipv4Addr::new(198, 20, 0, 1),
            Ipv4Addr::new(223, 255, 255, 254),
        ];
        for ip in allowed_v4 {
            assert_eq!(
                validate_public_webhook_ip(IpAddr::V4(ip)).unwrap(),
                IpAddr::V4(ip),
                "public IPv4 {ip} should be allowed"
            );
        }
    }

    #[test]
    fn blocks_every_section_8_3_ipv6_range_including_public_v4_mapped() {
        let forbidden_v6: &[(Ipv6Addr, &str)] = &[
            (Ipv6Addr::UNSPECIFIED, "::/128"),
            (Ipv6Addr::LOCALHOST, "::1/128"),
            // Unconditionally rejected EVEN WHEN mapped IPv4 is public!
            (
                Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped(),
                "::ffff:8.8.8.8 (public IPv4-mapped)",
            ),
            (
                Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped(),
                "::ffff:1.1.1.1 (public IPv4-mapped)",
            ),
            (
                Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped(),
                "::ffff:169.254.169.254 (IMDS IPv4-mapped)",
            ),
            (
                Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 1),
                "::ffff:0:0:1 (IPv4-translated SIIT ::ffff:0:0:0/96)",
            ),
            (
                Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0x7f00, 0x0001),
                "::ffff:0:0:7f00:1 (IPv4-translated SIIT loopback)",
            ),
            (
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0808, 0x0808),
                "::/96 deprecated IPv4-compatible",
            ),
            (
                Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x0808, 0x0808),
                "64:ff9b::/96 NAT64 well-known",
            ),
            (
                Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0x0808, 0x0808),
                "64:ff9b:1::/48 NAT64 local-use",
            ),
            (
                Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 1),
                "100::/64 discard-only",
            ),
            (
                Ipv6Addr::new(0x2001, 0x0000, 0x4136, 0xe378, 0x8000, 0x63bf, 0x3fff, 0xfdd2),
                "2001::/32 Teredo tunneling",
            ),
            (
                Ipv6Addr::new(0x2001, 0x0000, 0, 0, 0, 0, 0, 1),
                "2001::/32 Teredo start",
            ),
            (
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                "2001:db8::/32 documentation",
            ),
            (
                Ipv6Addr::new(0x2002, 0x7f00, 0x0001, 0, 0, 0, 0, 1),
                "2002::/16 6to4 loopback",
            ),
            (
                Ipv6Addr::new(0x2002, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 1),
                "2002::/16 6to4 IMDS",
            ),
            (
                Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 1),
                "2002::/16 6to4 base",
            ),
            (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1), "fc00::/7 ULA"),
            (
                Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254),
                "fd00:ec2::/32 AWS IPv6 IMDS",
            ),
            (
                Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1),
                "ULA mesh prefix",
            ),
            (
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                "fe80::/10 link-local",
            ),
            (
                Ipv6Addr::new(0xfebf, 0xffff, 0, 0, 0, 0, 0, 1),
                "fe80::/10 end",
            ),
            (
                Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1),
                "fec0::/10 deprecated site-local start",
            ),
            (
                Ipv6Addr::new(0xfeff, 0xffff, 0, 0, 0, 0, 0, 1),
                "fec0::/10 deprecated site-local end",
            ),
            (
                Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
                "ff00::/8 multicast",
            ),
        ];

        for &(ip, label) in forbidden_v6 {
            let err = validate_public_webhook_ip(IpAddr::V6(ip)).unwrap_err();
            assert!(
                matches!(err, TargetValidationError::Ssrf(_)),
                "{label} must fail with Ssrf"
            );
            assert!(
                !err.to_string().contains(&ip.to_string()),
                "error string must not leak IP literal for {label}"
            );
        }

        let allowed_v6 = [
            Ipv6Addr::new(0x2001, 0x0001, 0, 0, 0, 0, 0, 1), // adjacent outside 2001::/32 Teredo
            Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
            Ipv6Addr::new(0x2003, 0, 0, 0, 0, 0, 0, 1), // adjacent outside 2002::/16 6to4
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
            Ipv6Addr::new(0x0100, 0, 0, 1, 0, 0, 0, 1), // outside 100::/64
        ];
        for ip in allowed_v6 {
            assert_eq!(
                validate_public_webhook_ip(IpAddr::V6(ip)).unwrap(),
                IpAddr::V6(ip),
                "public IPv6 {ip} should be allowed"
            );
        }
    }

    #[test]
    fn resolved_addrs_defeats_dual_answer_rebinding_and_forces_port_443() {
        // Empty DNS answer fails closed.
        assert!(
            validate_resolved_public_webhook_addrs("hooks.example.com", std::iter::empty())
                .is_err()
        );

        // Dual-answer DNS rebinding: one public IP + one loopback/private/mapped IP MUST fail closed.
        let mixed = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
        ];
        assert!(validate_resolved_public_webhook_addrs("hooks.example.com", mixed).is_err());

        let mixed_v6_mapped = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443),
            SocketAddr::new(IpAddr::V6(Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped()), 443),
        ];
        assert!(
            validate_resolved_public_webhook_addrs("hooks.example.com", mixed_v6_mapped).is_err()
        );

        // Blocked hostname fails closed even with public IP answers.
        let public_only = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8080),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                9443,
            ),
        ];
        assert!(validate_resolved_public_webhook_addrs("localhost", public_only).is_err());
        assert!(
            validate_resolved_public_webhook_addrs("metadata.google.internal", public_only)
                .is_err()
        );

        // All-public answer succeeds with port forced to 443 and duplicates collapsed.
        let with_dup = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8080),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                9443,
            ),
        ];
        let pinned = validate_resolved_public_webhook_addrs("hooks.example.com", with_dup).unwrap();
        assert_eq!(
            pinned,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                    443
                ),
            ]
        );
    }
}
