use url::Url;

use crate::state::is_loopback_control_plane_host;
use crate::{CliError, Result};

/// Formats a proxy [`Url`] redacting any userinfo credentials as `scheme://***@host[:port]`.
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

/// Redacts a raw proxy URL string without leaking credentials even on malformed input.
pub fn redact_proxy_str(raw: &str) -> String {
    match Url::parse(raw.trim()) {
        Ok(url) => redact_proxy_url(&url),
        Err(_) => "<redacted-invalid-proxy>".to_owned(),
    }
}

/// Strictly validates a proxy URL according to `#4651` Invariant 7:
/// - Must be valid URL without surrounding whitespace, control characters, query, or fragment
/// - Must have a host
/// - Scheme MUST be `http` or `https` (SOCKS schemes are rejected because `reqwest` does not
///   enable the `socks` feature)
/// - If userinfo credentials (`username` or `password`) are present AND host is NOT loopback
///   (`127.0.0.1`, `::1`, `localhost`), scheme MUST be `https://`.
///
/// Error messages NEVER echo raw userinfo credentials.
pub fn validate_proxy_url(raw: &str) -> Result<Url> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CliError::Config(
            "config.proxy must be a non-empty URL without whitespace or control characters"
                .to_owned(),
        ));
    }
    let url = Url::parse(raw).map_err(|_| {
        CliError::Config("config.proxy is not a valid URL (raw value omitted)".to_owned())
    })?;
    if url.host_str().is_none() {
        return Err(CliError::Config("config.proxy missing host".to_owned()));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(CliError::Config(format!(
            "config.proxy {} must not contain query string or fragment",
            redact_proxy_url(&url)
        )));
    }
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(CliError::Config(format!(
            "config.proxy scheme '{scheme}://' is not allowed (accepted: http://, https://)"
        )));
    }
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    if has_userinfo && !is_loopback_control_plane_host(&url) && scheme != "https" {
        return Err(CliError::Config(format!(
            "config.proxy {} contains credentials over non-HTTPS non-loopback scheme '{scheme}://'; use https:// for authenticated remote proxies",
            redact_proxy_url(&url)
        )));
    }
    crate::dev_guard::reject_prod_url_in_dev_client("proxy", &url)?;
    Ok(url)
}

/// Applies `proxy` ONLY when targeting a non-loopback upstream URL; explicitly disables proxy
/// routing (`no_proxy`) both for loopback targets (`127.0.0.1`, `::1`, `localhost`) AND whenever
/// `proxy` is `None` so ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables are
/// never silently picked up without validation (`#4651` #7).
pub fn apply_proxy_for_upstream(
    builder: reqwest::ClientBuilder,
    target_url: &Url,
    proxy: Option<&Url>,
) -> Result<reqwest::ClientBuilder> {
    if is_loopback_control_plane_host(target_url) {
        return Ok(builder.no_proxy());
    }
    let Some(proxy_url) = proxy else {
        return Ok(builder.no_proxy());
    };
    let validated = validate_proxy_url(proxy_url.as_str())?;
    let no_proxy = reqwest::NoProxy::from_string("localhost,127.0.0.1,::1");
    let reqwest_proxy = reqwest::Proxy::all(validated.as_str())
        .map_err(|_| {
            CliError::Config(format!(
                "failed configuring upstream HTTP proxy {} (check proxy scheme support)",
                redact_proxy_url(&validated)
            ))
        })?
        .no_proxy(no_proxy);
    Ok(builder.no_proxy().proxy(reqwest_proxy))
}
