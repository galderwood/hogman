//! Strictly local `0600` `O_NOFOLLOW` HTTPS certificate status file (`cert_status.json`)
//! updated atomically by `hogman-hostd`'s ACME worker (`#4441`, `#4442`, `#4447`, `#4450`).
//!
//! Security & UX invariants:
//! - Written atomically with `0600` permissions, `O_NOFOLLOW`, and owner-UID checks via
//!   [`super::shares_file::write_strict_owner_file`], eliminating any control socket.
//! - `ShareCertStatus::RateLimited` ONLY records real `retry_after_unix` timestamps
//!   received from `ns1` / ACME CA `Retry-After` responses — NEVER hardcoded guesses (`#4450`).
//! - `ShareCertStatus::Error` enforces strict D-56 / `#4442` sanitization:
//!   control chars, BiDi overrides/isolates, and non-printable-ASCII are escaped;
//!   URLs, PEM blocks, keys, and tokens are never emitted; and any raw or sanitized message
//!   exceeding 160 chars is replaced wholesale with exact `"error (details in hostd log)"`
//!   (never truncated).

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use hogman_acme::AcmeError;
use serde::{Deserialize, Serialize};

use super::shares_file::{
    read_strict_owner_file, read_strict_owner_file_optional, write_strict_owner_file,
};
use crate::{HostdError, Result};

/// Current schema version for [`CertStatusFile`].
pub const CERT_STATUS_FILE_VERSION: u32 = 1;

/// Maximum accepted size of `cert_status.json` (`256 KiB`).
pub const MAX_CERT_STATUS_FILE_BYTES: u64 = 256 * 1024;

/// Maximum character length permitted for [`ShareCertStatus::Error`] messages (`#4442`).
pub const MAX_CERT_STATUS_ERROR_CHARS: usize = 160;

/// Exact fixed replacement string used when an error message exceeds
/// [`MAX_CERT_STATUS_ERROR_CHARS`] or contains redacted sensitive material (`#4442`).
pub const CERT_STATUS_FALLBACK_ERROR_MESSAGE: &str = "error (details in hostd log)";

/// Maximum character length permitted for [`ShareCertStatus::RateLimited`] scope identifiers.
const MAX_RATE_LIMIT_SCOPE_CHARS: usize = 32;

/// Atomic `0600` certificate status file written by `hogman-hostd` alongside `shares.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertStatusFile {
    /// Schema version (must equal [`CERT_STATUS_FILE_VERSION`] = `1`).
    pub version: u32,
    /// Per-share certificate status keyed by canonical lowercase share FQDN.
    #[serde(default)]
    pub shares: BTreeMap<String, ShareCertStatus>,
}

/// Live HTTPS certificate state for one managed (non-game) share FQDN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ShareCertStatus {
    /// Single-SAN TLS certificate is installed and serving traffic.
    Ready { issued_at_unix: i64 },
    /// ACME DNS-01 issuance or renewal is currently in progress.
    Minting { started_at_unix: i64 },
    /// Upstream `ns1` or ACME CA returned HTTP `429` with a real `Retry-After` timestamp.
    RateLimited {
        retry_after_unix: i64,
        scope: String,
    },
    /// Issuance failed or is waiting on prerequisites; `message` is strictly D-56 sanitized.
    Error { message: String },
}

impl Default for CertStatusFile {
    fn default() -> Self {
        Self::new()
    }
}

impl ShareCertStatus {
    /// Constructs a sanitized [`ShareCertStatus::Error`] value.
    pub fn error(raw_message: &str) -> Self {
        Self::Error {
            message: sanitize_cert_status_error(raw_message),
        }
    }

    /// Constructs a sanitized [`ShareCertStatus::RateLimited`] value from a real server/CA
    /// `Retry-After` Unix timestamp and scope label.
    pub fn rate_limited(retry_after_unix: i64, scope: &str) -> Self {
        Self::RateLimited {
            retry_after_unix,
            scope: sanitize_rate_limit_scope(scope),
        }
    }

    /// Returns a sanitized copy of this status (defense-in-depth on both save and load).
    pub fn sanitized(&self) -> Self {
        match self {
            Self::Ready { issued_at_unix } => Self::Ready {
                issued_at_unix: *issued_at_unix,
            },
            Self::Minting { started_at_unix } => Self::Minting {
                started_at_unix: *started_at_unix,
            },
            Self::RateLimited {
                retry_after_unix,
                scope,
            } => Self::rate_limited(*retry_after_unix, scope),
            Self::Error { message } => Self::error(message),
        }
    }
}

impl CertStatusFile {
    /// Creates an empty [`CertStatusFile`] at [`CERT_STATUS_FILE_VERSION`].
    pub fn new() -> Self {
        Self {
            version: CERT_STATUS_FILE_VERSION,
            shares: BTreeMap::new(),
        }
    }

    /// Sets or replaces the status for `fqdn` (normalized to canonical lowercase), returning
    /// `true` if the stored status changed.
    pub fn set_share(&mut self, fqdn: &str, status: ShareCertStatus) -> bool {
        let key = normalize_fqdn_key(fqdn);
        let sanitized = status.sanitized();
        if self.shares.get(&key) == Some(&sanitized) {
            return false;
        }
        self.shares.insert(key, sanitized);
        true
    }

    /// Removes `fqdn` from the status map, returning `true` if an entry was removed.
    pub fn remove_share(&mut self, fqdn: &str) -> bool {
        self.shares.remove(&normalize_fqdn_key(fqdn)).is_some()
    }

    /// Prunes every FQDN not present in `active_fqdns`, returning `true` if any entry was removed.
    pub fn prune_to_active(&mut self, active_fqdns: &HashSet<String>) -> bool {
        let before = self.shares.len();
        self.shares.retain(|fqdn, _| active_fqdns.contains(fqdn));
        self.shares.len() != before
    }

    /// Clears all share statuses (e.g. on Layer-0 host self-revocation quarantine).
    pub fn clear(&mut self) -> bool {
        let had = !self.shares.is_empty();
        self.shares.clear();
        had
    }

    /// Validates schema version and returns a fully sanitized canonical representation.
    pub fn validated_sanitized(&self) -> Result<Self> {
        if self.version != CERT_STATUS_FILE_VERSION {
            return Err(HostdError::Config(format!(
                "unsupported cert_status.json version {} (expected {CERT_STATUS_FILE_VERSION})",
                self.version
            )));
        }
        let mut shares = BTreeMap::new();
        for (fqdn, status) in &self.shares {
            let key = normalize_fqdn_key(fqdn);
            if key.is_empty() {
                continue;
            }
            shares.insert(key, status.sanitized());
        }
        Ok(Self {
            version: CERT_STATUS_FILE_VERSION,
            shares,
        })
    }

    /// Atomically writes `cert_status.json` with strict `0600` permissions, `O_NOFOLLOW`,
    /// and owner-UID checks.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let canonical = self.validated_sanitized()?;
        let bytes = serde_json::to_vec_pretty(&canonical).map_err(|err| {
            HostdError::Config(format!("failed to serialize cert_status.json: {err}"))
        })?;
        write_strict_owner_file(path, &bytes, MAX_CERT_STATUS_FILE_BYTES)
    }

    /// Reads and validates `cert_status.json` via `O_NOFOLLOW` + `fstat` (`0600`/`0400`,
    /// owner UID, 256 KiB cap).
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = read_strict_owner_file(path, MAX_CERT_STATUS_FILE_BYTES)?;
        parse_and_sanitize(&raw, path)
    }

    /// Reads and validates `cert_status.json` if present, returning `Ok(None)` strictly on
    /// `ENOENT`. Symlinks, unsafe permissions, wrong UID, and corrupt JSON fail closed.
    pub fn load_from_file_optional(path: &Path) -> Result<Option<Self>> {
        let Some(raw) = read_strict_owner_file_optional(path, MAX_CERT_STATUS_FILE_BYTES)? else {
            return Ok(None);
        };
        parse_and_sanitize(&raw, path).map(Some)
    }
}

fn parse_and_sanitize(raw: &str, path: &Path) -> Result<CertStatusFile> {
    let parsed: CertStatusFile = serde_json::from_str(raw).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse cert_status.json {}: {err}",
            path.display()
        ))
    })?;
    parsed.validated_sanitized()
}

fn normalize_fqdn_key(fqdn: &str) -> String {
    fqdn.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Sanitizes an error message for `cert_status.json` strictly enforcing D-56 / `#4442`:
/// - Never emits URLs, PEM blocks, private/account keys, auth headers, or token-like secrets.
/// - Escapes control characters, BiDi overrides/isolates, and all non-printable-ASCII bytes
///   as `\u{XXXX}`.
/// - Never truncates: if the raw input OR the escaped output exceeds
///   [`MAX_CERT_STATUS_ERROR_CHARS`] (160 chars), or is empty, replaces the entire message
///   with [`CERT_STATUS_FALLBACK_ERROR_MESSAGE`] (`"error (details in hostd log)"`).
pub fn sanitize_cert_status_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_CERT_STATUS_ERROR_CHARS {
        return CERT_STATUS_FALLBACK_ERROR_MESSAGE.to_owned();
    }
    if contains_sensitive_acme_material(trimmed) {
        return CERT_STATUS_FALLBACK_ERROR_MESSAGE.to_owned();
    }

    let mut escaped = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if is_safe_printable_ascii(ch) {
            escaped.push(ch);
        } else {
            escaped.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        }
        if escaped.chars().count() > MAX_CERT_STATUS_ERROR_CHARS {
            return CERT_STATUS_FALLBACK_ERROR_MESSAGE.to_owned();
        }
    }

    if escaped.is_empty() {
        CERT_STATUS_FALLBACK_ERROR_MESSAGE.to_owned()
    } else {
        escaped
    }
}

/// Sanitizes a rate-limit `scope` tag (`[a-z0-9._-]`, <= 32 chars, defaulting to `"rate_limit"`).
pub fn sanitize_rate_limit_scope(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_RATE_LIMIT_SCOPE_CHARS {
        return "rate_limit".to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_lowercase() || low.is_ascii_digit() || matches!(low, '.' | '_' | '-') {
            out.push(low);
        } else {
            return "rate_limit".to_owned();
        }
    }
    if out.is_empty() {
        "rate_limit".to_owned()
    } else {
        out
    }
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

const fn is_safe_printable_ascii(ch: char) -> bool {
    matches!(ch, ' '..='~')
}

fn contains_sensitive_acme_material(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    const SENSITIVE_MARKERS: &[&str] = &[
        "http://",
        "https://",
        "-----begin",
        "bearer ",
        "authorization:",
        "private_key",
        "account_key",
        "hmac_key",
        "hmac_b64url",
        "\"kty\"",
        "\"d\":",
        "token=",
        "secret=",
        "eab_key",
    ];
    if SENSITIVE_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }

    // Reject long opaque token/key/order-ID runs (>= 32 contiguous hex or base64url chars
    // without spaces or dots — share FQDNs have dots/hyphens and are not matched).
    let mut token_run = 0usize;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            token_run += 1;
            if token_run >= 32 {
                return true;
            }
        } else {
            token_run = 0;
        }
    }
    false
}
