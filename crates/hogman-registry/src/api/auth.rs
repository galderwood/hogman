//! Ed25519 request-proof signing, verification, authority normalization, and token helpers.

use std::net::Ipv6Addr;

use axum::http::{HeaderMap, Method, Uri, header};
use hogman_dag::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};
use subtle::ConstantTimeEq;

use super::{
    HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_SUBMIT_TOKEN, HEADER_TIMESTAMP,
    MAX_REQUEST_CLOCK_SKEW_SECS, PublicApiState, REQUEST_AUTH_DOMAIN,
};
use crate::{RegistryError, Result, decode_lower_hex_fixed, sha256_bytes};

/// Normalizes a registry HTTP authority (`host` or `host:port`):
/// - Rejects CR/LF, internal whitespace, control characters, path/query/userinfo chars, and empty strings
/// - Trims surrounding ASCII spaces and lowercases ASCII
/// - Strips default HTTP/HTTPS ports (`:80` and `:443`)
pub fn normalize_authority(raw: &str) -> Result<String> {
    if raw.contains('\r') || raw.contains('\n') {
        return Err(RegistryError::Unauthorized(
            "authority must not contain newlines".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RegistryError::Unauthorized(
            "authority must not be empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| {
        !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
    }) {
        return Err(RegistryError::Unauthorized(
            "authority contains invalid characters".to_owned(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('[') {
        let Some(end_bracket) = lower.find(']') else {
            return Err(RegistryError::Unauthorized(
                "unterminated IPv6 bracket in authority".to_owned(),
            ));
        };
        let host_part = &lower[..=end_bracket];
        let inner_v6 = &lower[1..end_bracket];
        if inner_v6.parse::<Ipv6Addr>().is_err() {
            return Err(RegistryError::Unauthorized(
                "invalid IPv6 literal in authority".to_owned(),
            ));
        }
        let rest = &lower[end_bracket + 1..];
        if rest.is_empty() {
            return Ok(host_part.to_owned());
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(RegistryError::Unauthorized(
                "invalid suffix after IPv6 literal in authority".to_owned(),
            ));
        };
        let port = parse_authority_port(port_str)?;
        if port == 443 || port == 80 {
            return Ok(host_part.to_owned());
        }
        return Ok(format!("{host_part}:{port}"));
    }

    if lower.contains('[') || lower.contains(']') {
        return Err(RegistryError::Unauthorized(
            "unexpected bracket in authority".to_owned(),
        ));
    }

    let mut parts = lower.split(':');
    let host = parts.next().unwrap_or("");
    let port_opt = parts.next();
    if parts.next().is_some() {
        return Err(RegistryError::Unauthorized(
            "invalid multiple colons in authority".to_owned(),
        ));
    }
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return Err(RegistryError::Unauthorized(
            "invalid host in authority".to_owned(),
        ));
    }

    if let Some(port_str) = port_opt {
        let port = parse_authority_port(port_str)?;
        if port == 443 || port == 80 {
            return Ok(host.to_owned());
        }
        Ok(format!("{host}:{port}"))
    } else {
        Ok(host.to_owned())
    }
}

fn parse_authority_port(port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RegistryError::Unauthorized(
            "invalid port in authority".to_owned(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| RegistryError::Unauthorized("invalid port number in authority".to_owned()))?;
    if port == 0 {
        return Err(RegistryError::Unauthorized(
            "port 0 is invalid in authority".to_owned(),
        ));
    }
    Ok(port)
}

/// Signed request proof headers attached to authenticated public HTTP requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAuthHeaders {
    pub pubkey_hex: String,
    pub timestamp: i64,
    pub nonce_hex: String,
    pub signature_hex: String,
}

/// Computes the canonical signing transcript for a public HTTP request proof,
/// covering the normalized registry authority AND full path+query string (`#4322`).
pub fn canonical_request_auth_message(
    authority: &str,
    method: &str,
    path_and_query: &str,
    timestamp_unix: i64,
    nonce_hex: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash_hex = hex::encode(blake3::hash(body).as_bytes());
    format!(
        "{REQUEST_AUTH_DOMAIN}\n{authority}\n{method}\n{path_and_query}\n{timestamp_unix}\n{nonce_hex}\n{body_hash_hex}\n"
    )
    .into_bytes()
}

/// Signs a public HTTP request with `sk` covering `authority` and full `path_and_query`,
/// returning the headers to attach.
pub fn sign_request_auth(
    sk: &Ed25519SecretKey,
    authority: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    timestamp_unix: i64,
    nonce_hex: impl Into<String>,
) -> RequestAuthHeaders {
    let nonce_hex = nonce_hex.into();
    let normalized_authority =
        normalize_authority(authority).unwrap_or_else(|_| authority.to_owned());
    let msg = canonical_request_auth_message(
        &normalized_authority,
        method,
        path_and_query,
        timestamp_unix,
        &nonce_hex,
        body,
    );
    let sig = sk.sign(&msg);
    RequestAuthHeaders {
        pubkey_hex: sk.public_key().to_hex(),
        timestamp: timestamp_unix,
        nonce_hex,
        signature_hex: hex::encode(sig.as_bytes()),
    }
}

/// Cryptographically verified Ed25519 request proof whose single-use nonce has NOT yet been
/// committed to [`super::rate_limit::NonceCache`]. Callers MUST authorize membership/pen
/// existence BEFORE calling [`record_request_nonce`].
pub(super) struct VerifiedRequestAuth {
    pub(super) caller: Ed25519PublicKey,
    pub(super) nonce: String,
    pub(super) now_unix: i64,
}

fn extract_request_authority(headers: &HeaderMap, uri: &Uri) -> Result<String> {
    let mut host_values = headers.get_all(header::HOST).iter();
    let host_from_header = match (host_values.next(), host_values.next()) {
        (Some(val), None) => {
            let s = val.to_str().map_err(|_| {
                RegistryError::Unauthorized("invalid UTF-8 in Host header".to_owned())
            })?;
            Some(normalize_authority(s)?)
        }
        (Some(_), Some(_)) => {
            return Err(RegistryError::Unauthorized(
                "duplicate Host headers are not permitted".to_owned(),
            ));
        }
        (None, _) => None,
    };

    let host_from_uri = match uri.authority() {
        Some(auth) => Some(normalize_authority(auth.as_str())?),
        None => None,
    };

    match (host_from_header, host_from_uri) {
        (Some(hdr), Some(u)) => {
            if hdr != u {
                return Err(RegistryError::Unauthorized(
                    "Host header does not match request URI authority".to_owned(),
                ));
            }
            Ok(hdr)
        }
        (Some(hdr), None) => Ok(hdr),
        (None, Some(u)) => Ok(u),
        (None, None) => Err(RegistryError::Unauthorized(
            "missing Host header / request authority".to_owned(),
        )),
    }
}

pub(super) fn verify_request_signature(
    state: &PublicApiState,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    body: &[u8],
) -> Result<VerifiedRequestAuth> {
    let req_authority = extract_request_authority(headers, uri)?;
    let signed_authority = match &state.public_authority {
        Some(Ok(expected)) => {
            if req_authority != *expected {
                return Err(RegistryError::Unauthorized(
                    "request Host does not match configured registry authority".to_owned(),
                ));
            }
            expected.as_str()
        }
        Some(Err(_)) => {
            return Err(RegistryError::Unauthorized(
                "registry public_authority is misconfigured".to_owned(),
            ));
        }
        None => req_authority.as_str(),
    };

    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());

    let pk_hex = header_str(headers, HEADER_PUBKEY)?;
    let ts_str = header_str(headers, HEADER_TIMESTAMP)?;
    let nonce_hex = header_str(headers, HEADER_NONCE)?;
    let sig_hex = header_str(headers, HEADER_SIGNATURE)?;

    let pk_bytes = decode_lower_hex_fixed::<32>(pk_hex, HEADER_PUBKEY)
        .map_err(|e| RegistryError::Unauthorized(e.to_string()))?;
    let sig_bytes = decode_lower_hex_fixed::<64>(sig_hex, HEADER_SIGNATURE)
        .map_err(|e| RegistryError::Unauthorized(e.to_string()))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| RegistryError::Unauthorized("invalid x-hogman-timestamp".to_owned()))?;
    validate_nonce_hex(nonce_hex)?;

    let now = state.now_unix();
    if now.abs_diff(ts) > MAX_REQUEST_CLOCK_SKEW_SECS as u64 {
        return Err(RegistryError::Unauthorized(
            "request timestamp outside allowed ±120s skew window".to_owned(),
        ));
    }

    let pubkey = Ed25519PublicKey(pk_bytes);
    let sig = Ed25519Signature(sig_bytes);
    let msg = canonical_request_auth_message(
        signed_authority,
        method.as_str(),
        path_and_query,
        ts,
        nonce_hex,
        body,
    );
    pubkey
        .verify_strict(&msg, &sig)
        .map_err(|_| RegistryError::Unauthorized("invalid Ed25519 request proof signature".to_owned()))?;

    Ok(VerifiedRequestAuth {
        caller: pubkey,
        nonce: nonce_hex.to_owned(),
        now_unix: now,
    })
}

pub(super) fn record_request_nonce(
    state: &PublicApiState,
    auth: &VerifiedRequestAuth,
) -> Result<()> {
    state
        .nonce_cache
        .check_and_insert(*auth.caller.as_bytes(), auth.nonce.clone(), auth.now_unix)
}

pub(super) fn verify_genesis_admission_token(
    state: &PublicApiState,
    headers: &HeaderMap,
) -> Result<()> {
    let Some(expected_sha256) = state.genesis_admission_token_sha256 else {
        return Ok(());
    };
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            RegistryError::Unauthorized("missing Genesis admission Bearer token".to_owned())
        })?;
    let mut parts = auth.split_ascii_whitespace();
    let (Some(scheme), Some(tok), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(RegistryError::Unauthorized(
            "invalid Authorization header for Genesis admission".to_owned(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(RegistryError::Unauthorized(
            "Genesis admission requires Authorization: Bearer <token>".to_owned(),
        ));
    }
    let got_sha256 = sha256_bytes(tok.as_bytes());
    if !bool::from(got_sha256.ct_eq(&expected_sha256)) {
        return Err(RegistryError::Unauthorized(
            "invalid Genesis admission Bearer token".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn validate_since_seq(since_seq: Option<u64>) -> Result<Option<u64>> {
    if let Some(s) = since_seq
        && s > i64::MAX as u64
    {
        return Err(RegistryError::BadRequest(
            "since_seq exceeds maximum supported value (i64::MAX)".to_owned(),
        ));
    }
    Ok(since_seq)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str> {
    headers
        .get(name)
        .ok_or_else(|| RegistryError::Unauthorized(format!("missing header {name}")))?
        .to_str()
        .map_err(|_| RegistryError::Unauthorized(format!("invalid UTF-8 in header {name}")))
}

fn validate_nonce_hex(nonce: &str) -> Result<()> {
    let len = nonce.len();
    if !(16..=64).contains(&len)
        || !nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RegistryError::Unauthorized(
            "x-hogman-nonce must be 16..=64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn extract_submit_token_hex(headers: &HeaderMap) -> Result<&str> {
    if let Some(val) = headers.get(HEADER_SUBMIT_TOKEN) {
        return val
            .to_str()
            .map_err(|_| RegistryError::Unauthorized("invalid X-Hogman-Submit-Token".to_owned()));
    }
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        let s = auth
            .to_str()
            .map_err(|_| RegistryError::Unauthorized("invalid Authorization header".to_owned()))?;
        let mut parts = s.split_ascii_whitespace();
        if let (Some(scheme), Some(tok), None) = (parts.next(), parts.next(), parts.next())
            && scheme.eq_ignore_ascii_case("bearer")
        {
            return Ok(tok);
        }
    }
    Err(RegistryError::Unauthorized(
        "missing Step-2 invite submit_token".to_owned(),
    ))
}
