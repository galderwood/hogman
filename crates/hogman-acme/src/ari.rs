//! RFC 9773 ACME Renewal Information (ARI) support:
//! - CA directory `renewalInfo` endpoint discovery (checked before any ARI query).
//! - Unauthenticated `GET <renewalInfo>/<certID>` renewal window fetch.
//! - RFC 3339 timestamp parsing and uniform CSPRNG renewal jitter selection.
//! - Strict `(CA, account)` eligibility gating for `NewOrder.replaces`.

use std::time::Duration;

use instant_acme::{CertificateIdentifier, Problem};
use serde::Deserialize;

use crate::ns1::random_bytes;
use crate::storage::CertMetadata;
use crate::x509::ymdhms_to_unix;
use crate::{AcmeError, AcmeProvider, Result};

/// Default ARI re-check interval when the server omits `Retry-After` (6 hours).
pub const DEFAULT_ARI_RETRY_AFTER_SECS: u64 = 6 * 3600;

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
    let resp = http
        .get(directory_url)
        .send()
        .await
        .map_err(|e| AcmeError::CaUnavailable {
            status: None,
            message: format!("failed to reach ACME directory {directory_url}: {e}"),
        })?;

    let status = resp.status();
    if status.as_u16() == 429 || status.is_server_error() {
        let body = resp.text().await.unwrap_or_default();
        return Err(AcmeError::CaUnavailable {
            status: Some(status.as_u16()),
            message: format!(
                "ACME directory {directory_url} returned HTTP {}: {}",
                status.as_u16(),
                body.trim()
            ),
        });
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(AcmeError::Protocol(format!(
            "ACME directory {directory_url} returned HTTP {}: {}",
            status.as_u16(),
            body.trim()
        )));
    }

    resp.json::<AcmeDirectoryInfo>()
        .await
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
    let url = format!("{}/{cert_id}", renewal_info_url.trim_end_matches('/'));
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| AcmeError::CaUnavailable {
            status: None,
            message: format!("ARI GET {url} failed: {e}"),
        })?;

    let status = resp.status();
    if status.as_u16() == 429 || status.is_server_error() {
        let body = resp.text().await.unwrap_or_default();
        return Err(AcmeError::CaUnavailable {
            status: Some(status.as_u16()),
            message: format!("ARI GET {url} returned HTTP {}: {}", status.as_u16(), body.trim()),
        });
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(AcmeError::Protocol(format!(
            "ARI GET {url} returned HTTP {}: {}",
            status.as_u16(),
            body.trim()
        )));
    }

    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after_header(v, now_unix))
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_ARI_RETRY_AFTER_SECS));

    let raw: RawRenewalInfo = resp
        .json()
        .await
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

fn parse_retry_after_header(value: &str, _now_unix: i64) -> Option<Duration> {
    let trimmed = value.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    None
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
}
