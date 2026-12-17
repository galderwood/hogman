//! RFC 9773 ACME Renewal Information (ARI) support:
//! - CA directory `renewalInfo` endpoint discovery (checked before any ARI query).
//! - Unauthenticated `GET <renewalInfo>/<certID>` renewal window fetch.
//! - RFC 3339 timestamp parsing and uniform CSPRNG renewal jitter selection.
//! - Strict `(CA, account)` eligibility gating for `NewOrder.replaces`.

use std::num::IntErrorKind;
use std::time::Duration;

use instant_acme::{CertificateIdentifier, Problem};
use serde::Deserialize;
use url::Url;

use crate::ns1::random_bytes;
use crate::storage::CertMetadata;
use crate::x509::ymdhms_to_unix;
use crate::{
    AcmeError, AcmeProvider, MAX_JSON_RESPONSE_BYTES, Result, read_bounded_body,
    read_bounded_error_text,
};

/// Minimum clamped ARI `Retry-After` poll interval (60 seconds; prevents tight-loop DoS).
pub const MIN_ARI_RETRY_AFTER_SECS: u64 = 60;

/// Maximum clamped ARI `Retry-After` poll interval (24 hours; prevents renewal blackout).
pub const MAX_ARI_RETRY_AFTER_SECS: u64 = 86_400;

/// Default ARI re-check interval when the server omits `Retry-After` (6 hours).
pub const DEFAULT_ARI_RETRY_AFTER_SECS: u64 = 6 * 3600;

/// Clamps an ARI `Retry-After` duration strictly to `60s..=86400s`.
pub fn clamp_ari_retry_after(duration: Duration) -> Duration {
    duration.clamp(
        Duration::from_secs(MIN_ARI_RETRY_AFTER_SECS),
        Duration::from_secs(MAX_ARI_RETRY_AFTER_SECS),
    )
}

/// Subset of an ACME CA directory JSON relevant for ARI discovery and health checks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcmeDirectoryInfo {
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
    #[serde(default)]
    pub renewal_info: Option<String>,
}

impl AcmeDirectoryInfo {
    /// Returns `true` if the CA advertises a non-empty RFC 9773 `renewalInfo` endpoint.
    pub fn supports_ari(&self) -> bool {
        self.renewal_info
            .as_deref()
            .map(str::trim)
            .is_some_and(|u| !u.is_empty())
    }

    /// Returns the trimmed `renewalInfo` base URL if supported by this CA.
    pub fn renewal_info_url(&self) -> Option<&str> {
        self.renewal_info
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
    }
}

/// Parsed RFC 9773 `suggestedWindow` with Unix epoch timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AriSuggestedWindow {
    pub start_unix: i64,
    pub end_unix: i64,
}

/// Parsed RFC 9773 `RenewalInfo` response plus server `Retry-After` poll hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AriRenewalInfo {
    pub suggested_window: AriSuggestedWindow,
    pub explanation_url: Option<String>,
    pub retry_after: Duration,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRenewalInfo {
    suggested_window: RawSuggestedWindow,
    #[serde(rename = "explanationURL", default)]
    explanation_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawSuggestedWindow {
    start: String,
    end: String,
}

/// Fetches and parses an ACME CA directory JSON document using `http`.
///
/// Classifies HTTP `429`, `5xx`, and transport errors as [`AcmeError::CaUnavailable`]
/// so the failover policy can distinguish CA outages from client/protocol errors.
pub async fn fetch_directory_info(
    http: &reqwest::Client,
    directory_url: &str,
) -> Result<AcmeDirectoryInfo> {
    fetch_directory_info_at(http, directory_url, crate::ns1::system_unix_secs()).await
}

/// Fetches and parses an ACME CA directory JSON document using `http` and explicit `now_unix`
/// (used to compute real `retry_after_unix` timestamps from HTTP `429` `Retry-After` headers).
pub async fn fetch_directory_info_at(
    http: &reqwest::Client,
    directory_url: &str,
    now_unix: i64,
) -> Result<AcmeDirectoryInfo> {
    validate_http_url("ACME directory URL", directory_url)?;
    let resp = http
        .get(directory_url)
        .send()
        .await
        .map_err(|e| AcmeError::CaUnavailable {
            status: None,
            retry_after_unix: None,
            message: format!("failed to reach ACME directory {directory_url}: {e}"),
        })?;

    let status = resp.status();
    if status.as_u16() == 429 || status.is_server_error() {
        let retry_after_unix = if status.as_u16() == 429 {
            resp.headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| parse_http_retry_after_unix(v, now_unix))
        } else {
            None
        };
        let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
        return Err(AcmeError::CaUnavailable {
            status: Some(status.as_u16()),
            retry_after_unix,
            message: format!(
                "ACME directory {directory_url} returned HTTP {}: {body}",
                status.as_u16()
            ),
        });
    }
    if !status.is_success() {
        let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
        return Err(AcmeError::Protocol(format!(
            "ACME directory {directory_url} returned HTTP {}: {body}",
            status.as_u16()
        )));
    }

    let body = read_bounded_body(resp, MAX_JSON_RESPONSE_BYTES).await?;
    serde_json::from_slice::<AcmeDirectoryInfo>(&body)
        .map_err(|e| AcmeError::Protocol(format!("invalid ACME directory JSON: {e}")))
}

/// Queries the CA's RFC 9773 `renewalInfo` endpoint (`GET <renewalInfo>/<certID>`)
/// with plain unauthenticated HTTP GET.
pub async fn fetch_renewal_info(
    http: &reqwest::Client,
    renewal_info_url: &str,
    cert_id: &str,
    now_unix: i64,
) -> Result<AriRenewalInfo> {
    validate_http_url("ARI renewalInfo URL", renewal_info_url)?;
    let url = format!("{}/{cert_id}", renewal_info_url.trim_end_matches('/'));
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| AcmeError::CaUnavailable {
            status: None,
            retry_after_unix: None,
            message: format!("ARI GET {url} failed: {e}"),
        })?;

    let status = resp.status();
    if status.as_u16() == 429 || status.is_server_error() {
        let retry_after_unix = if status.as_u16() == 429 {
            resp.headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| parse_http_retry_after_unix(v, now_unix))
        } else {
            None
        };
        let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
        return Err(AcmeError::CaUnavailable {
            status: Some(status.as_u16()),
            retry_after_unix,
            message: format!("ARI GET {url} returned HTTP {}: {body}", status.as_u16()),
        });
    }
    if !status.is_success() {
        let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
        return Err(AcmeError::Protocol(format!(
            "ARI GET {url} returned HTTP {}: {body}",
            status.as_u16()
        )));
    }

    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after_header(v, now_unix))
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_ARI_RETRY_AFTER_SECS));

    let body = read_bounded_body(resp, MAX_JSON_RESPONSE_BYTES).await?;
    let raw: RawRenewalInfo = serde_json::from_slice(&body)
        .map_err(|e| AcmeError::Protocol(format!("invalid ARI JSON from {url}: {e}")))?;

    let start_unix = parse_rfc3339_unix(&raw.suggested_window.start)?;
    let end_unix = parse_rfc3339_unix(&raw.suggested_window.end)?;

    Ok(AriRenewalInfo {
        suggested_window: AriSuggestedWindow {
            start_unix,
            end_unix,
        },
        explanation_url: raw.explanation_url,
        retry_after,
    })
}

fn validate_http_url(label: &str, raw: &str) -> Result<()> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| AcmeError::Protocol(format!("invalid {label} {raw:?}: {e}")))?;
    if !matches!(parsed.scheme(), "https" | "http")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(AcmeError::Protocol(format!(
            "{label} {raw:?} must be a valid HTTP(S) URL without embedded credentials"
        )));
    }
    Ok(())
}

/// Selects a uniformly random renewal timestamp within `suggested_window` using
/// CSPRNG (`aws-lc-rs`), or returns `now_unix` immediately when the window has
/// already started or is degenerate (`end <= start`), per RFC 9773 §4.2.
pub fn select_renewal_time_unix(window: &AriSuggestedWindow, now_unix: i64) -> Result<i64> {
    if window.start_unix <= now_unix || window.end_unix <= window.start_unix {
        return Ok(now_unix);
    }
    let span = u64::try_from(window.end_unix - window.start_unix).unwrap_or(0);
    if span == 0 {
        return Ok(window.start_unix);
    }
    let offset = uniform_u64_inclusive(span)?;
    Ok(window
        .start_unix
        .saturating_add(i64::try_from(offset).unwrap_or(0)))
}

/// Standard 2/3-lifetime renewal threshold used when ARI is unavailable or unsupported.
pub fn fallback_renewal_time_unix(not_before_unix: i64, not_after_unix: i64) -> i64 {
    if not_after_unix <= not_before_unix {
        return not_before_unix;
    }
    let lifetime = not_after_unix - not_before_unix;
    not_before_unix + (lifetime * 2) / 3
}

/// Returns `Some(CertificateIdentifier)` to attach as `NewOrder.replaces` **ONLY**
/// when:
/// 1. The target CA's directory advertises `renewalInfo` (`ca_supports_ari == true`).
/// 2. Prior certificate metadata matches the EXACT `(provider, ca_directory_url, account_id)`.
/// 3. Prior certificate metadata holds a valid `<aki>.<serial>` ARI cert ID.
pub fn eligible_replaces_cert_id(
    prior: &CertMetadata,
    target_provider: AcmeProvider,
    target_directory_url: &str,
    target_account_id: &str,
    ca_supports_ari: bool,
) -> Option<CertificateIdentifier<'static>> {
    if !ca_supports_ari {
        return None;
    }
    if prior.provider != target_provider
        || prior.ca_directory_url != target_directory_url
        || prior.account_id != target_account_id
    {
        return None;
    }
    let raw = prior.ari_cert_id.as_deref()?;
    parse_certificate_identifier(raw)
}

/// Parses an RFC 9773 `<base64url(AKI)>.<base64url(serial)>` string into an owned
/// `instant_acme::CertificateIdentifier`.
pub fn parse_certificate_identifier(raw: &str) -> Option<CertificateIdentifier<'static>> {
    let (aki, serial) = raw.split_once('.')?;
    if aki.is_empty() || serial.is_empty() || serial.contains('.') {
        return None;
    }
    Some(CertificateIdentifier {
        authority_key_identifier: aki.to_owned().into(),
        serial: serial.to_owned().into(),
    })
}

/// Returns `true` if a `new_order` error returned when `replaces` was attached
/// should trigger the automatic 1-shot retry WITHOUT `replaces` (HTTP `400`, `403`,
/// or `409`, or RFC 9773 `alreadyReplaced`).
pub fn should_retry_without_replaces(problem: &Problem) -> bool {
    if matches!(problem.status, Some(400 | 403 | 409)) {
        // Never silently retry without `replaces` if the CA rejected the identifier
        // itself (unrelated to `replaces`)? Actually retrying once without `replaces`
        // on 400/403/409 is strictly 1-shot and guarantees compliance with CAs that
        // return 400/403/409 for unknown/already-replaced/mismatched `replaces` IDs.
        // We skip only if the problem explicitly says `rejectedIdentifier` or `dns`.
        if let Some(t) = problem.r#type.as_deref()
            && (t.ends_with(":rejectedIdentifier") || t.ends_with(":dns") || t.ends_with(":caa"))
        {
            return false;
        }
        return true;
    }
    if let Some(t) = problem.r#type.as_deref() {
        return t.ends_with(":alreadyReplaced");
    }
    false
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`) into Unix seconds.
pub fn parse_rfc3339_unix(input: &str) -> Result<i64> {
    let s = input.trim();
    if !s.is_ascii() {
        return Err(AcmeError::Protocol(format!(
            "non-ASCII RFC 3339 timestamp {input:?}"
        )));
    }
    if s.len() < 20 {
        return Err(AcmeError::Protocol(format!("invalid RFC 3339 timestamp {input:?}")));
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(AcmeError::Protocol(format!("invalid RFC 3339 timestamp {input:?}")));
    }

    let year = parse_u_digits(&s[0..4])?;
    let month = parse_u_digits(&s[5..7])?;
    let day = parse_u_digits(&s[8..10])?;
    let hour = parse_u_digits(&s[11..13])?;
    let min = parse_u_digits(&s[14..16])?;
    let sec = parse_u_digits(&s[17..19])?;

    let mut rest = &s[19..];
    // Optional fractional seconds `.123456789`
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if frac_len == 0 {
            return Err(AcmeError::Protocol(format!(
                "invalid fractional seconds in RFC 3339 timestamp {input:?}"
            )));
        }
        rest = &after_dot[frac_len..];
    }

    let tz_offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.len() == 6 && matches!(rest.as_bytes()[0], b'+' | b'-') && rest.as_bytes()[3] == b':' {
        let sign = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let tz_h = parse_u_digits(&rest[1..3])?;
        let tz_m = parse_u_digits(&rest[4..6])?;
        if tz_h > 23 || tz_m > 59 {
            return Err(AcmeError::Protocol(format!(
                "out-of-range timezone offset in RFC 3339 timestamp {input:?}"
            )));
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return Err(AcmeError::Protocol(format!(
            "missing or invalid timezone in RFC 3339 timestamp {input:?}"
        )));
    };

    let utc_base = ymdhms_to_unix(year, month, day, hour, min, sec)?;
    Ok(utc_base - tz_offset_secs)
}

fn parse_u_digits(s: &str) -> Result<i64> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AcmeError::Protocol(format!("invalid digits {s:?}")));
    }
    s.parse::<i64>()
        .map_err(|_| AcmeError::Protocol(format!("invalid integer {s:?}")))
}

/// Maximum accepted `Retry-After` delta for HTTP `429` rate-limit responses (30 days).
pub const MAX_HTTP_RETRY_AFTER_SECS: i64 = 30 * 86_400;

/// Parses an HTTP `Retry-After` header value (RFC 9110 delta-seconds or IMF-fixdate)
/// into an absolute Unix timestamp relative to `now_unix`.
///
/// Returns `None` for missing, malformed, or negative values — never invents a guess.
pub fn parse_http_retry_after_unix(value: &str, now_unix: i64) -> Option<i64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs = trimmed.parse::<u64>().ok()?;
        let clamped = i64::try_from(secs)
            .unwrap_or(MAX_HTTP_RETRY_AFTER_SECS)
            .min(MAX_HTTP_RETRY_AFTER_SECS);
        return Some(now_unix.saturating_add(clamped));
    }
    // IMF-fixdate: e.g. "Thu, 17 Dec 2026 16:30:00 GMT"
    let ts = parse_imf_fixdate_unix(trimmed)?;
    let max_ts = now_unix.saturating_add(MAX_HTTP_RETRY_AFTER_SECS);
    Some(ts.clamp(now_unix, max_ts))
}

fn parse_imf_fixdate_unix(s: &str) -> Option<i64> {
    let (_, rest) = s.split_once(',')?;
    let parts: Vec<&str> = rest.split_ascii_whitespace().collect();
    if parts.len() != 5 || !parts[4].eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day = parse_u_digits(parts[0]).ok()?;
    let month: i64 = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = parse_u_digits(parts[2]).ok()?;
    let t_parts: Vec<&str> = parts[3].split(':').collect();
    if t_parts.len() != 3 {
        return None;
    }
    let hour = parse_u_digits(t_parts[0]).ok()?;
    let min = parse_u_digits(t_parts[1]).ok()?;
    let sec = parse_u_digits(t_parts[2]).ok()?;
    ymdhms_to_unix(year, month, day, hour, min, sec).ok()
}

fn parse_retry_after_header(value: &str, _now_unix: i64) -> Option<Duration> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match trimmed.parse::<u64>() {
        Ok(secs) => Some(clamp_ari_retry_after(Duration::from_secs(secs))),
        Err(err) if *err.kind() == IntErrorKind::PosOverflow => {
            Some(Duration::from_secs(MAX_ARI_RETRY_AFTER_SECS))
        }
        Err(_) => None,
    }
}

fn uniform_u64_inclusive(max: u64) -> Result<u64> {
    if max == 0 {
        return Ok(0);
    }
    if max == u64::MAX {
        let bytes = random_bytes(8)?;
        return Ok(u64::from_le_bytes(bytes.try_into().unwrap()));
    }
    let range = max + 1;
    let zone = u64::MAX - (u64::MAX % range);
    loop {
        let bytes = random_bytes(8)?;
        let val = u64::from_le_bytes(bytes.try_into().unwrap());
        if val < zone {
            return Ok(val % range);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(provider: AcmeProvider, dir: &str, acct: &str, ari_id: Option<&str>) -> CertMetadata {
        CertMetadata {
            fqdn: "app--pen.hogmanpens.example".into(),
            provider,
            ca_directory_url: dir.into(),
            account_id: acct.into(),
            ari_cert_id: ari_id.map(str::to_owned),
            not_before_unix: 1_700_000_000,
            not_after_unix: 1_707_776_000,
            issued_at_unix: 1_700_000_000,
            ari_next_check_unix: None,
            ari_window_start_unix: None,
            ari_window_end_unix: None,
            ari_selected_renew_unix: None,
            ari_explanation_url: None,
        }
    }

    #[test]
    fn rfc3339_parsing_handles_z_fractional_and_offsets() {
        assert_eq!(
            parse_rfc3339_unix("2025-01-02T04:00:00Z").unwrap(),
            1_735_790_400
        );
        assert_eq!(
            parse_rfc3339_unix("2025-01-02T04:00:00.123456Z").unwrap(),
            1_735_790_400
        );
        assert_eq!(
            parse_rfc3339_unix("2025-01-02T06:00:00+02:00").unwrap(),
            1_735_790_400
        );
        assert_eq!(
            parse_rfc3339_unix("2025-01-01T23:00:00-05:00").unwrap(),
            1_735_790_400
        );
        assert!(parse_rfc3339_unix("not-a-timestamp").is_err());
        assert!(matches!(
            parse_rfc3339_unix("2025-01-02T04:00:€Z"),
            Err(AcmeError::Protocol(_))
        ));
        assert!(matches!(
            parse_rfc3339_unix("2025-01-02T04:00:00+00:€"),
            Err(AcmeError::Protocol(_))
        ));
    }

    #[test]
    fn replaces_gating_requires_directory_ari_and_exact_ca_account_match() {
        let meta = sample_meta(
            AcmeProvider::LetsEncrypt,
            "https://le.example/directory",
            "https://le.example/acct/1",
            Some("wP_u.AMr-"),
        );

        // Exact match with ARI supported -> Some
        let id = eligible_replaces_cert_id(
            &meta,
            AcmeProvider::LetsEncrypt,
            "https://le.example/directory",
            "https://le.example/acct/1",
            true,
        );
        assert_eq!(id.unwrap().to_string(), "wP_u.AMr-");

        // Directory does NOT support ARI -> None
        assert!(
            eligible_replaces_cert_id(
                &meta,
                AcmeProvider::LetsEncrypt,
                "https://le.example/directory",
                "https://le.example/acct/1",
                false,
            )
            .is_none()
        );

        // Different CA / provider (LE cert renewing on GTS!) -> None
        assert!(
            eligible_replaces_cert_id(
                &meta,
                AcmeProvider::GoogleTrustServices,
                "https://gts.example/directory",
                "https://gts.example/acct/1",
                true,
            )
            .is_none()
        );

        // Same CA but different account -> None
        assert!(
            eligible_replaces_cert_id(
                &meta,
                AcmeProvider::LetsEncrypt,
                "https://le.example/directory",
                "https://le.example/acct/2",
                true,
            )
            .is_none()
        );
    }

    #[test]
    fn renewal_window_selection_stays_within_bounds_or_triggers_immediately() {
        let now = 1_750_000_000;
        let past_win = AriSuggestedWindow {
            start_unix: now - 10,
            end_unix: now + 3600,
        };
        assert_eq!(select_renewal_time_unix(&past_win, now).unwrap(), now);

        let future_win = AriSuggestedWindow {
            start_unix: now + 1000,
            end_unix: now + 5000,
        };
        for _ in 0..32 {
            let t = select_renewal_time_unix(&future_win, now).unwrap();
            assert!((future_win.start_unix..=future_win.end_unix).contains(&t));
        }
    }

    #[test]
    fn replaces_retry_triggers_on_400_403_409_only() {
        let mk = |status: Option<u16>, ty: Option<&str>| Problem {
            r#type: ty.map(str::to_owned),
            detail: None,
            status,
            subproblems: vec![],
        };

        assert!(should_retry_without_replaces(&mk(
            Some(409),
            Some("urn:ietf:params:acme:error:alreadyReplaced")
        )));
        assert!(should_retry_without_replaces(&mk(
            Some(403),
            Some("urn:ietf:params:acme:error:unauthorized")
        )));
        assert!(should_retry_without_replaces(&mk(
            Some(400),
            Some("urn:ietf:params:acme:error:malformed")
        )));
        assert!(!should_retry_without_replaces(&mk(
            Some(400),
            Some("urn:ietf:params:acme:error:rejectedIdentifier")
        )));
        assert!(!should_retry_without_replaces(&mk(
            Some(429),
            Some("urn:ietf:params:acme:error:rateLimited")
        )));
        assert!(!should_retry_without_replaces(&mk(
            Some(503),
            Some("urn:ietf:params:acme:error:serverInternal")
        )));
    }

    #[test]
    fn ari_retry_after_is_clamped_to_60s_through_86400s() {
        let now = 1_750_000_000;

        // Lower bound clamping: 0s and 5s clamp up to 60s (prevents tight-loop DoS).
        assert_eq!(
            parse_retry_after_header("0", now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parse_retry_after_header("5", now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parse_retry_after_header("59", now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            parse_retry_after_header("60", now),
            Some(Duration::from_secs(60))
        );

        // In-range values pass through unchanged.
        assert_eq!(
            parse_retry_after_header("3600", now),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(
            parse_retry_after_header("86400", now),
            Some(Duration::from_secs(86400))
        );

        // Upper bound clamping: > 86400s (and u64-overflowing digits) clamp down to 86400s.
        assert_eq!(
            parse_retry_after_header("86401", now),
            Some(Duration::from_secs(86400))
        );
        assert_eq!(
            parse_retry_after_header("999999999", now),
            Some(Duration::from_secs(86400))
        );
        assert_eq!(
            parse_retry_after_header("999999999999999999999999999999", now),
            Some(Duration::from_secs(86400))
        );

        // Invalid/negative/empty values return None (triggering safe 6h default).
        assert_eq!(parse_retry_after_header("", now), None);
        assert_eq!(parse_retry_after_header("-10", now), None);
        assert_eq!(parse_retry_after_header("+3600", now), None);
        assert_eq!(parse_retry_after_header("not-a-number", now), None);

        // Direct clamp helper matches identical bounds.
        assert_eq!(
            clamp_ari_retry_after(Duration::from_secs(0)),
            Duration::from_secs(60)
        );
        assert_eq!(
            clamp_ari_retry_after(Duration::from_secs(5)),
            Duration::from_secs(60)
        );
        assert_eq!(
            clamp_ari_retry_after(Duration::from_secs(3600)),
            Duration::from_secs(3600)
        );
        assert_eq!(
            clamp_ari_retry_after(Duration::from_secs(999_999_999)),
            Duration::from_secs(86400)
        );
    }
}
