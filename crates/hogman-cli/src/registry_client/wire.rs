//! Shared HTTP authority normalization, 7-line `hogman-registry-auth-v2` signing transcript,
//! bounded response streaming, and fail-closed error sanitization helpers.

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

/// Redacts any 1-key `hoginv_[A-Za-z0-9_-]+` invite tokens and `hgd1.[A-Za-z0-9._-]+`
/// PO Box door keys from diagnostic or error text so secrets can never leak into stderr, logs,
/// or surfaced errors (`#4369` #5, `#112` S2).
pub fn redact_invite_tokens(input: &str) -> String {
    let redacted_invites =
        redact_prefixed_tokens(input, "hoginv_", "[REDACTED_INVITE_TOKEN]", false);
    redact_prefixed_tokens(&redacted_invites, "hgd1.", "[REDACTED_DOOR_KEY]", true)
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
    let message = if body.len() <= MAX_ERROR_BODY_BYTES
        && let Ok(parsed) = serde_json::from_slice::<WireErrorBody>(body)
        && is_safe_printable_ascii(&parsed.error)
    {
        redact_invite_tokens(&parsed.error)
    } else {
        canonical
    };
    Err(RegistryClientError::HttpStatus {
        status: status.as_u16(),
        message,
    })
}

pub(super) async fn read_bounded_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(RegistryClientError::Protocol(format!(
            "registry HTTP response Content-Length {cl} exceeds maximum {max_bytes} byte limit"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        RegistryClientError::Transport(format!("failed reading response body: {err}"))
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
}
