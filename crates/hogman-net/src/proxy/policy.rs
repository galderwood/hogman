use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{NetError, Result};

/// Required destination port for all `CONNECT` tunnels.
pub const ALLOWED_CONNECT_PORT: u16 = 443;

/// Validates and normalizes an allowlist of relay hostnames.
pub fn normalize_and_validate_allowlist(
    hosts: impl IntoIterator<Item = String>,
) -> Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    for raw in hosts {
        let normalized = validate_relay_hostname(&raw)
            .map_err(|reason| NetError::Proxy(format!("invalid relay host '{raw}': {reason}")))?;
        set.insert(normalized);
    }
    Ok(set)
}

/// Strictly validates a `CONNECT` target URI against `<configured_relay_host>:443`.
pub fn validate_connect_target(
    uri: &http::Uri,
    allowed_hosts: &BTreeSet<String>,
) -> std::result::Result<String, String> {
    if uri.scheme().is_some() || uri.path_and_query().is_some() {
        return Err("CONNECT target must be authority-form host:port only".to_string());
    }
    let Some(authority) = uri.authority() else {
        return Err("CONNECT target missing authority".to_string());
    };
    let raw = authority.as_str();
    if raw.contains('@') || raw.contains('[') || raw.contains(']') {
        return Err("userinfo and IPv6 literals are forbidden".to_string());
    }
    let Some((host_raw, port_raw)) = raw.rsplit_once(':') else {
        return Err("CONNECT target missing explicit port".to_string());
    };
    let port: u16 = port_raw
        .parse()
        .map_err(|_| "CONNECT target has invalid port".to_string())?;
    if port != ALLOWED_CONNECT_PORT {
        return Err(format!(
            "only port {ALLOWED_CONNECT_PORT} is allowed (got {port})"
        ));
    }

    let normalized_host = validate_relay_hostname(host_raw)?;
    if !allowed_hosts.contains(&normalized_host) {
        return Err("target host is not in configured relay allowlist".to_string());
    }
    Ok(normalized_host)
}

/// Validates that `raw` is a public DNS relay hostname (never an IP literal, loopback,
/// numeric IP obfuscation, or local/IMDS hostname).
pub fn validate_relay_hostname(raw: &str) -> std::result::Result<String, String> {
    let host = raw.trim().to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("hostname length out of bounds".to_string());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("malformed hostname dots".to_string());
    }
    // Reject all IPv4 / IPv6 literals immediately.
    if host.parse::<IpAddr>().is_ok() || host.contains(':') {
        return Err("IP literals are forbidden".to_string());
    }
    // Reject single-label names (e.g. `localhost`, decimal/hex/octal integer IPs like `0x7f000001`).
    if !host.contains('.') {
        return Err("single-label and numeric hostnames are forbidden".to_string());
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".arpa")
    {
        return Err("local/internal hostnames are forbidden".to_string());
    }

    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS label length".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS label cannot start or end with hyphen".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("DNS label contains invalid characters".to_string());
        }
        last_label = label;
    }

    // Reject all-numeric TLDs (catches octal/hex dotted IPv4 tricks like `0177.0.0.1` or `127.0.1`).
    if last_label.bytes().all(|b| b.is_ascii_digit())
        || last_label.starts_with("0x") && last_label[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("numeric IP-like hostnames are forbidden".to_string());
    }

    Ok(host)
}

/// Returns `true` if `ip` is loopback, RFC 1918 private, link-local/IMDS, ULA, CGNAT,
/// unspecified, multicast, broadcast, or an IPv4-mapped IPv6 equivalent.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            is_forbidden_ipv6(v6)
        }
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()                      // 127.0.0.0/8
        || ip.is_private()                // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()             // 169.254.0.0/16 (includes IMDS 169.254.169.254)
        || ip.is_unspecified()            // 0.0.0.0/8
        || o[0] == 0                      // 0.0.0.0/8 current network
        || ip.is_broadcast()              // 255.255.255.255
        || ip.is_multicast()              // 224.0.0.0/4
        || ip.is_documentation()          // TEST-NET ranges
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let is_nat64_well_known =
        s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_nat64_local = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001;
    let is_ipv4_compatible =
        s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_ipv4_translated =
        s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0;
    let is_6to4 = s[0] == 0x2002;
    let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
    let is_documentation = s[0] == 0x2001 && s[1] == 0x0db8;
    let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;

    ip.is_loopback()                      // ::1
        || ip.is_unspecified()            // ::
        || ip.is_multicast()              // ff00::/8
        || (s[0] & 0xfe00) == 0xfc00      // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80      // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0      // fec0::/10 deprecated site-local
        || is_nat64_well_known            // 64:ff9b::/96 NAT64 well-known prefix
        || is_nat64_local                 // 64:ff9b:1::/48 NAT64 local-use prefix
        || is_ipv4_compatible             // ::/96 deprecated IPv4-compatible
        || is_ipv4_translated             // ::ffff:0:0:0/96 IPv4-translated (SIIT)
        || is_6to4                        // 2002::/16 6to4
        || is_teredo                      // 2001::/32 Teredo
        || is_documentation               // 2001:db8::/32 documentation
        || is_discard // 100::/64 discard-only
}

/// Evaluates standard `NO_PROXY` rules against `(host, port)`.
///
/// If a `NO_PROXY` entry specifies an explicit `:port` suffix, it only matches
/// requests targeting that exact `port`.
pub fn should_bypass_proxy(host: &str, port: u16, no_proxy: &[String]) -> bool {
    let trimmed_host = host.trim();
    let unbracketed_host = trimmed_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed_host);
    let host = unbracketed_host
        .strip_suffix('.')
        .unwrap_or(unbracketed_host)
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    for raw_entry in no_proxy {
        for part in raw_entry.split(',') {
            let entry = part.trim().to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if entry == "*" {
                return true;
            }
            let (raw_host, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
                let Some((h, after)) = rest.split_once(']') else {
                    continue;
                };
                if after.is_empty() {
                    (h, None)
                } else if let Some(p_str) = after.strip_prefix(':') {
                    let Ok(p) = p_str.parse::<u16>() else {
                        continue;
                    };
                    (h, Some(p))
                } else {
                    continue;
                }
            } else if let Some((h, p_str)) = entry.rsplit_once(':') {
                if !h.contains(':') {
                    let Ok(p) = p_str.parse::<u16>() else {
                        continue;
                    };
                    (h, Some(p))
                } else {
                    (entry.as_str(), None)
                }
            } else {
                (entry.as_str(), None)
            };

            if let Some(ep) = entry_port
                && ep != port
            {
                continue;
            }
            let without_leading = raw_host.strip_prefix('.').unwrap_or(raw_host);
            if without_leading.starts_with('.') {
                continue;
            }
            let entry_host = without_leading.strip_suffix('.').unwrap_or(without_leading);
            if entry_host.is_empty() || entry_host.ends_with('.') {
                continue;
            }
            if host == entry_host {
                return true;
            }
            if host.len() > entry_host.len()
                && host.ends_with(entry_host)
                && host.as_bytes()[host.len() - entry_host.len() - 1] == b'.'
            {
                return true;
            }
        }
    }
    false
}
