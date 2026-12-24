//! Strictly local `0600` `O_NOFOLLOW` HTTPS certificate status file (`cert_status.json`)
//! updated atomically by `hogman-hostd`'s ACME worker (`#4441`, `#4442`, `#4447`, `#4450`).
//!
//! Shared schema types and D-56 sanitizers live in [`hogman_net::cert_status`] and are
//! re-exported here; this module provides strict `0600` `O_NOFOLLOW` JSON file I/O and
//! `AcmeError` classification.

use std::path::Path;

use hogman_acme::AcmeError;

pub use hogman_net::cert_status::{
    CERT_STATUS_FALLBACK_ERROR_MESSAGE, CERT_STATUS_FILE_VERSION, CertStatusFile,
    MAX_CERT_STATUS_ERROR_CHARS, MAX_CERT_STATUS_FILE_BYTES, ShareCertStatus,
    sanitize_cert_status_error, sanitize_rate_limit_scope,
};

use super::shares_file::{
    read_strict_owner_file, read_strict_owner_file_optional, write_strict_owner_file,
};
use crate::{HostdError, Result};

/// Atomically writes `cert_status.json` with strict `0600` permissions, `O_NOFOLLOW`,
/// and owner-UID checks.
pub fn save_cert_status_file(file: &CertStatusFile, path: &Path) -> Result<()> {
    let canonical = file
        .validated_sanitized()
        .map_err(|err| HostdError::Config(err.to_string()))?;
    let bytes = serde_json::to_vec_pretty(&canonical).map_err(|err| {
        HostdError::Config(format!("failed to serialize cert_status.json: {err}"))
    })?;
    write_strict_owner_file(path, &bytes, MAX_CERT_STATUS_FILE_BYTES)
}

/// Reads and validates `cert_status.json` via `O_NOFOLLOW` + `fstat` (`0600`/`0400`,
/// owner UID, 256 KiB cap).
pub fn load_cert_status_file(path: &Path) -> Result<CertStatusFile> {
    let raw = read_strict_owner_file(path, MAX_CERT_STATUS_FILE_BYTES)?;
    parse_and_sanitize(&raw, path)
}

/// Reads and validates `cert_status.json` if present, returning `Ok(None)` strictly on
/// `ENOENT`. Symlinks, unsafe permissions, wrong UID, and corrupt JSON fail closed.
pub fn load_cert_status_file_optional(path: &Path) -> Result<Option<CertStatusFile>> {
    let Some(raw) = read_strict_owner_file_optional(path, MAX_CERT_STATUS_FILE_BYTES)? else {
        return Ok(None);
    };
    parse_and_sanitize(&raw, path).map(Some)
}

fn parse_and_sanitize(raw: &str, path: &Path) -> Result<CertStatusFile> {
    let parsed: CertStatusFile = serde_json::from_str(raw).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse cert_status.json {}: {err}",
            path.display()
        ))
    })?;
    parsed
        .validated_sanitized()
        .map_err(|err| HostdError::Config(err.to_string()))
}

/// Maps an [`AcmeError`] into a leak-free [`ShareCertStatus`] entry:
/// - Propagates real server/CA `Retry-After` timestamps into [`ShareCertStatus::RateLimited`].
/// - Never invents guessed retry timestamps when no `Retry-After` was returned (`#4450`).
/// - Never includes ACME order URLs, challenge tokens, or account keys in error messages.
pub fn classify_acme_error_for_cert_status(err: &AcmeError) -> ShareCertStatus {
    if let Some((retry_after_unix, scope)) = err.rate_limit_retry_after() {
        return ShareCertStatus::rate_limited(retry_after_unix, scope);
    }
    match err {
        AcmeError::RateLimited { .. } => {
            ShareCertStatus::error("certificate issuance rate-limited; retrying automatically")
        }
        AcmeError::CaUnavailable {
            status: Some(429), ..
        } => ShareCertStatus::error("certificate authority rate-limited; retrying automatically"),
        AcmeError::CaUnavailable {
            status: Some(code), ..
        } => ShareCertStatus::error(&format!("certificate authority unavailable (HTTP {code})")),
        AcmeError::CaUnavailable { status: None, .. } => {
            ShareCertStatus::error("certificate authority temporarily unreachable")
        }
        AcmeError::AcmeProblem {
            status: Some(code), ..
        } => ShareCertStatus::error(&format!("certificate authority rejected order (HTTP {code})")),
        AcmeError::AcmeProblem { status: None, .. } => {
            ShareCertStatus::error("certificate authority rejected order")
        }
        AcmeError::DnsChallenge(_) => ShareCertStatus::error("DNS-01 challenge failed"),
        AcmeError::InvalidFqdn(_) => ShareCertStatus::error("invalid share FQDN"),
        AcmeError::SingleSanViolation(_) => {
            ShareCertStatus::error("certificate single-SAN policy violation")
        }
        AcmeError::Storage(_) | AcmeError::Io(_) => {
            ShareCertStatus::error("certificate storage error")
        }
        AcmeError::Protocol(_) => ShareCertStatus::error("ACME protocol error"),
        AcmeError::BackoffActive { .. } => {
            ShareCertStatus::error("waiting for certificate retry backoff")
        }
    }
}
