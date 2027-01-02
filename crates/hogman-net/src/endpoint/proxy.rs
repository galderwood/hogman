//! Canonical corporate proxy URL validation, loopback detection, and credential redaction
//! shared across `hogman-net`, `hogman-client-core`, `hogman-daemon`, and `hogman doctor`.

use url::Url;

/// Returns `true` iff `host` is a loopback hostname or IP literal
/// (`localhost`, `127.0.0.0/8`, or `::1`, tolerating trailing dot and IPv6 brackets).
pub fn is_loopback_host(host: &str) -> bool {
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

/// Returns `true` iff `url`'s host is loopback (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn is_loopback_url(url: &Url) -> bool {
    url.host_str().is_some_and(is_loopback_host)
}

/// Formats a proxy [`Url`] redacting any userinfo credentials as `scheme://***@host[:port]`
/// (masking both username and password).
pub fn redact_proxy_url(url: &Url) -> String {
    let scheme = url.scheme();
    let host = match url.host() {
        Some(url::Host::Ipv6(v6)) => format!("[{v6}]"),
        Some(url::Host::Ipv4(v4)) => v4.to_string(),
        Some(url::Host::Domain(d)) => d.to_owned(),
        None => "<invalid>".to_owned(),
    };
    let port = match url.port() {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    if !url.username().is_empty() || url.password().is_some() {
        format!("{scheme}://***@{host}{port}")
    } else {
        format!("{scheme}://{host}{port}")
    }
}

/// Strictly validates a parsed corporate proxy [`Url`]:
/// - Rejects control characters or whitespace
/// - Requires a host
/// - Rejects query string or fragment
/// - Allows strictly `http` and `https` schemes (rejects `socks*`, `ftp`, `file`, etc.)
/// - Rejects userinfo (`username` or `password`) unless `scheme == "https"` OR
///   [`is_loopback_url`] is `true`
///
/// Error messages NEVER echo raw credentials.
pub fn validate_proxy_url(url: &Url) -> Result<(), String> {
    let raw = url.as_str();
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(
            "proxy must be a non-empty URL without whitespace or control characters".to_owned(),
        );
    }
    if url.host_str().is_none() {
        return Err("proxy missing host".to_owned());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "proxy {} must not contain query string or fragment",
            redact_proxy_url(url)
        ));
    }
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(format!(
            "proxy scheme '{scheme}://' is not allowed (accepted: http://, https://)"
        ));
    }
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    if has_userinfo && scheme != "https" && !is_loopback_url(url) {
        return Err(format!(
            "proxy {} contains credentials over non-HTTPS non-loopback scheme '{scheme}://'; use https:// for authenticated remote proxies",
            redact_proxy_url(url)
        ));
    }
    Ok(())
}

/// Parses and strictly validates a raw corporate proxy URL string via [`validate_proxy_url`].
///
/// Rejects empty strings, leading/trailing whitespace, and ASCII control/whitespace bytes
/// before parsing, and NEVER echoes raw input or credentials in error strings.
pub fn validate_proxy_url_str(raw: &str) -> Result<Url, String> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(
            "proxy must be a non-empty URL without whitespace or control characters".to_owned(),
        );
    }
    let url =
        Url::parse(raw).map_err(|_| "proxy is not a valid URL (raw value omitted)".to_owned())?;
    validate_proxy_url(&url)?;
    Ok(url)
}
