use url::Url;

use crate::state::is_loopback_control_plane_host;
use crate::{CliError, Result};

/// Formats a proxy [`Url`] redacting any userinfo credentials as `scheme://***@host[:port]`.
pub fn redact_proxy_url(url: &Url) -> String {
    hogman_net::endpoint::redact_proxy_url(url)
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
    let url = hogman_net::endpoint::validate_proxy_url_str(raw)
        .map_err(|msg| CliError::Config(format!("config.{msg}")))?;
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
