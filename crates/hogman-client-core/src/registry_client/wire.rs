//! Shared HTTP authority normalization, 7-line `hogman-registry-auth-v2` signing transcript,
//! bounded response streaming, and fail-closed error sanitization helpers.

use std::error::Error as StdError;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::StatusCode;
use url::Url;

use super::types::WireErrorBody;
use super::{REQUEST_AUTH_DOMAIN, RegistryClientError, Result};

/// Hard upper bound on JSON error response bodies inspected for safe ASCII diagnostics.
pub(super) const MAX_ERROR_BODY_BYTES: usize = 1024;

/// Normalizes a registry `url::Url` into its canonical lowercase ASCII `host[:port]` authority,
/// omitting default ports (`:443` for `https` and `:80` for `http`), matching `hogman-registry`'s
/// `normalize_authority` byte-for-byte.
pub fn normalized_url_authority(url: &Url) -> Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| RegistryClientError::Config("registry URL missing host".to_owned()))?
        .to_ascii_lowercase();
    if host.is_empty()
        || host.bytes().any(|b| {
            !b.is_ascii()
                || b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
        })
    {
        return Err(RegistryClientError::Config(
            "registry URL host contains invalid authority characters".to_owned(),
        ));
    }
    match url.port() {
        Some(443) | Some(80) | None => Ok(host),
        Some(port) => Ok(format!("{host}:{port}")),
    }
}

/// Builds the canonical 7-line `\n`-terminated `hogman-registry-auth-v2` signing transcript
/// matching `hogman-registry/src/api.rs` byte-for-byte:
///
/// `hogman-registry-auth-v2\n{authority}\n{method}\n{path_and_query}\n{ts}\n{nonce_hex}\n{body_blake3_hex}\n`
pub fn canonical_request_auth_message(
    authority: &str,
    method: &str,
    path_and_query: &str,
    timestamp_unix: i64,
    nonce_hex: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_blake3_hex = hex::encode(blake3::hash(body).as_bytes());
    format!(
        "{REQUEST_AUTH_DOMAIN}\n{authority}\n{method}\n{path_and_query}\n{timestamp_unix}\n{nonce_hex}\n{body_blake3_hex}\n"
    )
    .into_bytes()
}

pub(super) fn generate_nonce_hex() -> Result<String> {
    let mut nonce = [0u8; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| {
        RegistryClientError::Protocol("OS CSPRNG failed generating nonce".to_owned())
    })?;
    Ok(hex::encode(nonce))
}

pub(super) fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Redacts any 1-key `hoginv_[A-Za-z0-9_-]+` invite tokens, `hgd1.[A-Za-z0-9._-]+`
/// PO Box door keys, and `PIG-[A-Z0-9]{4}-[A-Z0-9]{4}` sign-up claim codes from diagnostic
/// or error text so secrets can never leak into stderr, logs, or surfaced errors
/// (`#4369` #5, `#112` S2, `CC-12`).
pub fn redact_invite_tokens(input: &str) -> String {
    let redacted_invites =
        redact_prefixed_tokens(input, "hoginv_", "[REDACTED_INVITE_TOKEN]", false);
    let redacted_doors =
        redact_prefixed_tokens(&redacted_invites, "hgd1.", "[REDACTED_DOOR_KEY]", true);
    redact_claim_codes(&redacted_doors)
}

fn redact_claim_codes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 13 <= bytes.len()
            && bytes[i..i + 4].eq_ignore_ascii_case(b"PIG-")
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && bytes[i + 4..i + 8]
                .iter()
                .all(|b| b.is_ascii_alphanumeric())
            && bytes[i + 8] == b'-'
            && bytes[i + 9..i + 13]
                .iter()
                .all(|b| b.is_ascii_alphanumeric())
            && (i + 13 == bytes.len()
                || !(bytes[i + 13].is_ascii_alphanumeric() || bytes[i + 13] == b'_'))
            && !bytes[i..i + 13].eq_ignore_ascii_case(b"PIG-XXXX-XXXX")
        {
            out.push_str("[REDACTED_CLAIM_CODE]");
            i += 13;
        } else {
            let ch = input[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_prefixed_tokens(input: &str, prefix: &str, replacement: &str, allow_dot: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after_prefix = &rest[idx + prefix.len()..];
        let token_len = after_prefix
            .bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-' || (allow_dot && *b == b'.')
            })
            .count();
        if token_len > 0 {
            out.push_str(replacement);
            rest = &after_prefix[token_len..];
        } else {
            out.push_str(prefix);
            rest = after_prefix;
        }
    }
    out.push_str(rest);
    out
}

fn is_safe_printable_ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

pub(super) fn ensure_success_status(status: StatusCode, body: &[u8]) -> Result<()> {
    if status.is_success() {
        return Ok(());
    }
    let canonical = status
        .canonical_reason()
        .unwrap_or("unexpected HTTP status")
        .to_owned();
    let (code, message) = if body.len() <= MAX_ERROR_BODY_BYTES
        && let Ok(parsed) = serde_json::from_slice::<WireErrorBody>(body)
        && is_safe_printable_ascii(&parsed.error)
    {
        let safe_code = parsed
            .code
            .filter(|c| is_safe_printable_ascii(c))
            .map(|c| redact_invite_tokens(&c));
        (safe_code, redact_invite_tokens(&parsed.error))
    } else {
        (None, canonical)
    };
    Err(RegistryClientError::HttpStatus {
        status: status.as_u16(),
        code,
        message,
    })
}

/// Maximum number of `Error::source()` hops inspected when classifying a `reqwest::Error`.
const MAX_ERROR_SOURCE_HOPS: usize = 16;

pub(super) fn is_proxy_transport_error_message(lower: &str) -> bool {
    lower.contains("407 proxy authentication required")
        || lower.contains("proxy authentication required")
        || lower.contains("proxy connect")
        || lower.contains("proxy error")
        || lower.contains("proxy headers")
        || lower.contains("unsuccessful tunnel")
        || lower.contains("tunnel error")
}

fn classify_io_message_fallback(lower: &str) -> Option<&'static str> {
    if lower.contains("failed to lookup address")
        || lower.contains("nodename nor servname")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
        || lower.contains("dns error")
    {
        return Some("DNS lookup failed");
    }
    if lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("certificate")
        || lower.contains("handshake")
    {
        return Some("TLS error");
    }
    if lower.contains("network is unreachable")
        || lower.contains("no route to host")
        || lower.contains("host is unreachable")
    {
        return Some("offline / network unreachable");
    }
    if lower.contains("connection refused") {
        return Some("connection refused");
    }
    if lower.contains("timed out") {
        return Some("timed out");
    }
    None
}

fn format_host_and_cause(host: Option<&str>, cause: &str) -> String {
    match host {
        Some(h) => redact_invite_tokens(&format!("{h}: {cause}")),
        None => redact_invite_tokens(cause),
    }
}

/// Formats a [`reqwest::Error`] into a concise, human-readable `{host}: {cause}` string without
/// leaking URL paths, 64-hex pen IDs, query parameters, userinfo, or raw `reqwest` boilerplate.
pub fn format_http_transport_error(err: &reqwest::Error, fallback_host: Option<&str>) -> String {
    let extracted_host = err.url().and_then(|u| normalized_url_authority(u).ok());
    let host = extracted_host
        .as_deref()
        .or(fallback_host)
        .filter(|h| !h.is_empty());

    if err.is_timeout() {
        return format_host_and_cause(host, "timed out");
    }

    if err.is_redirect() {
        let cause = StdError::source(err)
            .map(|s| redact_invite_tokens(&s.to_string()))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "redirect blocked".to_owned());
        return format_host_and_cause(host, &cause);
    }

    if err.is_dns() {
        return format_host_and_cause(host, "DNS lookup failed");
    }

    let mut tls_cert = false;
    let mut tls_other = false;
    let mut io_typed: Option<&'static str> = None;
    let mut hyper_typed: Option<&'static str> = None;
    let mut proxy_msg = false;
    let mut io_msg: Option<&'static str> = None;

    let mut current: Option<&(dyn StdError + 'static)> = StdError::source(err);
    for _ in 0..MAX_ERROR_SOURCE_HOPS {
        let Some(node) = current else {
            break;
        };

        if let Some(tls_err) = node.downcast_ref::<rustls::Error>() {
            match tls_err {
                rustls::Error::InvalidCertificate(_) => tls_cert = true,
                _ => tls_other = true,
            }
        }

        if let Some(io_err) = node.downcast_ref::<io::Error>() {
            if io_typed.is_none() {
                io_typed = match io_err.kind() {
                    io::ErrorKind::TimedOut => Some("timed out"),
                    io::ErrorKind::ConnectionRefused => Some("connection refused"),
                    io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe => Some("connection reset"),
                    io::ErrorKind::UnexpectedEof => Some("connection closed unexpectedly"),
                    io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::AddrNotAvailable => Some("offline / network unreachable"),
                    _ => None,
                };
            }
            if io_msg.is_none() {
                let lower = io_err.to_string().to_ascii_lowercase();
                io_msg = classify_io_message_fallback(&lower);
            }
        }

        if hyper_typed.is_none()
            && let Some(hyper_err) = node.downcast_ref::<hyper::Error>()
        {
            hyper_typed = if hyper_err.is_timeout() {
                Some("timed out")
            } else if hyper_err.is_incomplete_message() || hyper_err.is_closed() {
                Some("connection closed unexpectedly")
            } else if hyper_err.is_canceled() {
                Some("request canceled")
            } else {
                None
            };
        }

        if !proxy_msg {
            let lower = node.to_string().to_ascii_lowercase();
            if is_proxy_transport_error_message(&lower) {
                proxy_msg = true;
            }
        }

        // `std::io::Error::source` delegates to its inner error's `source`, skipping the directly
        // wrapped custom payload (`get_ref`). Step into `get_ref()` first so typed `rustls::Error`
        // payloads wrapped in `io::Error` are always inspected.
        current = node
            .downcast_ref::<io::Error>()
            .and_then(|io_err| {
                io_err
                    .get_ref()
                    .map(|inner| inner as &(dyn StdError + 'static))
            })
            .or_else(|| node.source());
    }

    let cause = if tls_cert {
        "TLS certificate error"
    } else if tls_other {
        "TLS error"
    } else if let Some(c) = io_typed {
        c
    } else if let Some(c) = hyper_typed {
        c
    } else if proxy_msg {
        "proxy connection failed"
    } else if let Some(c) = io_msg {
        c
    } else if err.is_connect() {
        "connection failed"
    } else if err.is_body() {
        "response stream interrupted"
    } else if err.is_decode() {
        "invalid response body"
    } else if err.is_builder() {
        "invalid HTTP request"
    } else {
        "network error"
    };

    format_host_and_cause(host, cause)
}

pub(super) async fn read_bounded_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
    authority: &str,
) -> Result<Vec<u8>> {
    crate::dev_guard::reject_prod_http_response_headers_in_dev_client("registry", resp.headers())
        .map_err(|err| RegistryClientError::Protocol(err.to_string()))?;
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(RegistryClientError::Protocol(format!(
            "registry HTTP response Content-Length {cl} exceeds maximum {max_bytes} byte limit"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        RegistryClientError::Transport(format_http_transport_error(&err, Some(authority)))
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(RegistryClientError::Protocol(format!(
                "registry HTTP response body exceeded maximum {max_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::redact_invite_tokens;

    #[test]
    fn redact_invite_tokens_redacts_invite_and_full_and_partial_door_keys() {
        let full_door = "hgd1.0123456789abcdef0123456789abcdef.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789.secret_bytes-1234";
        let invite = "hoginv_AbCdEf0123456789_-xyz";
        let input = format!("error: bad invite {invite} and door {full_door}!");
        let redacted = redact_invite_tokens(&input);
        assert_eq!(
            redacted,
            "error: bad invite [REDACTED_INVITE_TOKEN] and door [REDACTED_DOOR_KEY]!"
        );
        assert!(!redacted.contains("AbCdEf"));
        assert!(!redacted.contains("secret_bytes"));
        assert!(!redacted.contains("0123456789abcdef"));

        // Malformed / partial hgd1. tokens must also be redacted cleanly.
        assert_eq!(
            redact_invite_tokens("parse failed for hgd1.partial"),
            "parse failed for [REDACTED_DOOR_KEY]"
        );
        assert_eq!(
            redact_invite_tokens("bad hgd1.onlyid.onlypin and hgd1.a-b_c"),
            "bad [REDACTED_DOOR_KEY] and [REDACTED_DOOR_KEY]"
        );
        // Plain prefix prose with no token payload stays readable.
        assert_eq!(
            redact_invite_tokens("expected prefix 'hgd1.'"),
            "expected prefix 'hgd1.'"
        );
    }

    #[test]
    fn redact_invite_tokens_redacts_pig_claim_codes_and_preserves_placeholder() {
        assert_eq!(
            redact_invite_tokens("claim code PIG-AB12-CD34 failed"),
            "claim code [REDACTED_CLAIM_CODE] failed"
        );
        assert_eq!(
            redact_invite_tokens("code=PIG-9K4M-7Q2W&state=abc and 'PIG-AAAA-BBBB'"),
            "code=[REDACTED_CLAIM_CODE]&state=abc and '[REDACTED_CLAIM_CODE]'"
        );
        // Literal format placeholder in help/validation messages stays readable.
        assert_eq!(
            redact_invite_tokens("expected PIG-XXXX-XXXX (uppercase letters and digits)"),
            "expected PIG-XXXX-XXXX (uppercase letters and digits)"
        );
        // Non-matching tokens or partial words stay untouched; lowercase claim codes are redacted
        // case-insensitively (`RX-12`).
        assert_eq!(
            redact_invite_tokens("FOOPIG-AB12-CD34 PIG-AB12-CD345 pig-ab12-cd34"),
            "FOOPIG-AB12-CD34 PIG-AB12-CD345 [REDACTED_CLAIM_CODE]"
        );
    }
}
