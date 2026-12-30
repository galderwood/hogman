//! Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs`):
//! single-SAN certificates, Let's Encrypt primary with lazy Google Trust
//! Services EAB failover, directory-checked ARI `replaces`, and atomic
//! certificate storage with NFS/SMB lockfile fallback.

#![forbid(unsafe_code)]

pub mod ari;
pub mod client;
pub mod fqdn;
pub mod ns1;
pub mod storage;
pub mod x509;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::ari::{
    AcmeDirectoryInfo, AriRenewalInfo, AriSuggestedWindow, DEFAULT_ARI_RETRY_AFTER_SECS,
    MAX_ARI_RETRY_AFTER_SECS, MIN_ARI_RETRY_AFTER_SECS, clamp_ari_retry_after,
    parse_http_retry_after_unix,
};
pub use crate::client::{
    AcmeConfig, CertManager, DEFAULT_GTS_DIRECTORY_URL, IssuedCertificate, RenewalDecision,
    build_certified_key, should_failover_to_fallback,
};
pub use crate::fqdn::{
    DEFAULT_PEN_APEX, FqdnError, ShareFqdn, validate_pen_apex, validate_single_san,
};
pub use crate::ns1::{
    CheckTxtRequest, Dns01Client, EabRequest, EabResponse, Ed25519HostSigner, GtsEabCredentials,
    HostKeySigner, HostPoP, IssuedCertRequest, NS1_POP_DOMAIN, NS1_POP_MAX_SKEW_SECS, Ns1Action,
    Ns1ClientConfig, Ns1HttpClient, TxtRecordGuard, TxtRecordRequest, canonical_host_pop_message,
    compute_chain_pem_digest, sign_host_pop, sign_host_pop_with_nonce, verify_host_pop,
};
pub use crate::storage::{
    AcmeStorage, CertMetadata, LockMode, RetryEntry, RetryStateFile, STALE_LOCK_TIMEOUT,
    StorageLockGuard, StoragePersistenceStatus, StoredAccount, StoredCertificate,
};

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum HTTP response body size for `ns1` JSON, CA directory JSON, and ARI JSON (256 KiB).
pub const MAX_JSON_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum HTTP response body size for ACME orders and PEM certificate chains (1 MiB).
pub const MAX_CERT_CHAIN_BYTES: usize = 1024 * 1024;

/// Initial pre-allocation ceiling for [`read_bounded_body`] so a spoofed `Content-Length`
/// cannot force an upfront allocation before bytes actually arrive on the wire.
const MAX_INITIAL_BODY_CAPACITY: usize = 16 * 1024;

/// Reads an HTTP response body in streaming chunks, failing closed immediately if
/// `Content-Length` or the streamed byte total exceeds `max_bytes`.
pub async fn read_bounded_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(content_len) = resp.content_length()
        && content_len > max_bytes as u64
    {
        return Err(AcmeError::Protocol(format!(
            "HTTP response Content-Length ({content_len} bytes) exceeds maximum allowed {max_bytes} bytes"
        )));
    }

    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(max_bytes).min(MAX_INITIAL_BODY_CAPACITY))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AcmeError::Protocol(format!("failed reading HTTP response body: {e}")))?
    {
        let new_len = buf.len().checked_add(chunk.len()).ok_or_else(|| {
            AcmeError::Protocol(format!(
                "HTTP response body size overflowed limit of {max_bytes} bytes"
            ))
        })?;
        if new_len > max_bytes {
            return Err(AcmeError::Protocol(format!(
                "HTTP response body exceeds maximum allowed {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

/// Reads an HTTP error response body with strict size bounding, returning a trimmed
/// UTF-8 lossy diagnostic string (or a concise marker if the error body itself exceeded
/// `max_bytes` or failed to read).
pub(crate) async fn read_bounded_error_text(resp: reqwest::Response, max_bytes: usize) -> String {
    match read_bounded_body(resp, max_bytes).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim().to_owned(),
        Err(err) => format!("<error body rejected: {err}>"),
    }
}

/// Formats a `serde_json::Error` using only its error category and line/column
/// position so raw JSON payload fragments (private keys, EAB HMAC secrets,
/// account credentials) can never leak into error messages or logs.
pub(crate) fn redact_serde_json_error(err: &serde_json::Error) -> String {
    format!(
        "JSON {:?} error at line {}, column {}",
        err.classify(),
        err.line(),
        err.column()
    )
}

/// Supported ACME certificate authorities in failover order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcmeProvider {
    LetsEncrypt,
    GoogleTrustServices,
}

/// Top-level error type for `hogman-acme`.
#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("invalid share FQDN: {0}")]
    InvalidFqdn(String),

    #[error("single-SAN policy violation: {0}")]
    SingleSanViolation(String),

    #[error("ACME CA unavailable or rate-limited (status={status:?}): {message}")]
    CaUnavailable {
        status: Option<u16>,
        retry_after_unix: Option<i64>,
        message: String,
    },

    #[error(
        "certificate issuance rate-limited (scope={scope}, retry_after_unix={retry_after_unix:?}): {message}"
    )]
    RateLimited {
        retry_after_unix: Option<i64>,
        scope: String,
        message: String,
    },

    #[error("ACME CA rejected request (status={status:?}, type={problem_type:?}): {detail}")]
    AcmeProblem {
        status: Option<u16>,
        problem_type: Option<String>,
        detail: String,
    },

    #[error("ACME protocol error: {0}")]
    Protocol(String),

    #[error("DNS-01 challenge error: {0}")]
    DnsChallenge(String),

    #[error("certificate retry backoff active for {fqdn} until unix timestamp {retry_after_unix}")]
    BackoffActive { fqdn: String, retry_after_unix: i64 },

    #[error("certificate storage error: {0}")]
    Storage(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl AcmeError {
    /// If this error represents an HTTP 429 rate limit carrying a real server/CA
    /// `Retry-After` timestamp, returns `(retry_after_unix, scope)`.
    pub fn rate_limit_retry_after(&self) -> Option<(i64, &str)> {
        match self {
            Self::RateLimited {
                retry_after_unix: Some(ts),
                scope,
                ..
            } => Some((*ts, scope.as_str())),
            Self::CaUnavailable {
                status: Some(429),
                retry_after_unix: Some(ts),
                ..
            } => Some((*ts, "ca")),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, AcmeError>;
