//! Shared `cert_status.json` schema and D-56 / `#4442` error/scope sanitizers used by both
//! `hogman-hostd` (writer) and `hogman-cli` (reader/poller).
//!
//! Security & UX invariants:
//! - `ShareCertStatus::RateLimited` ONLY records real `retry_after_unix` timestamps
//!   received from `ns1` / ACME CA `Retry-After` responses — NEVER hardcoded guesses (`#4450`).
//! - `ShareCertStatus::Error` enforces strict D-56 / `#4442` sanitization:
//!   control chars, BiDi overrides/isolates, and non-printable-ASCII are escaped;
//!   URLs, PEM blocks, keys, and tokens are never emitted; and any raw or sanitized message
//!   exceeding [`MAX_CERT_STATUS_ERROR_CHARS`] (160 chars) is replaced wholesale with
//!   [`CERT_STATUS_FALLBACK_ERROR_MESSAGE`] (`"error (details in hostd log)"`, never truncated).

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current schema version for [`CertStatusFile`].
pub const CERT_STATUS_FILE_VERSION: u32 = 1;

/// Maximum accepted size of `cert_status.json` (`256 KiB`).
pub const MAX_CERT_STATUS_FILE_BYTES: u64 = 256 * 1024;

/// Maximum character length permitted for [`ShareCertStatus::Error`] messages (`#4442` / D-56).
pub const MAX_CERT_STATUS_ERROR_CHARS: usize = 160;

/// Exact fixed replacement string used when an error message exceeds
/// [`MAX_CERT_STATUS_ERROR_CHARS`] or contains redacted sensitive material (`#4442`).
pub const CERT_STATUS_FALLBACK_ERROR_MESSAGE: &str = "error (details in hostd log)";

/// Maximum character length permitted for [`ShareCertStatus::RateLimited`] scope identifiers.
const MAX_RATE_LIMIT_SCOPE_CHARS: usize = 32;

/// Error returned when a [`CertStatusFile`] has an unsupported schema version.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unsupported cert_status.json version {found} (expected {expected})")]
pub struct CertStatusVersionError {
    pub found: u32,
    pub expected: u32,
}

/// Default `cert_status.json` path paired with a local `shares.json`.
pub fn default_cert_status_path(shares_file: &Path) -> PathBuf {
    shares_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("cert_status.json")
}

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

    /// Returns a D-56 / `#4442` sanitized copy of this status (defense-in-depth on both
    /// save and load).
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

    /// Formats a concise human-readable status label for `hogman share list`, `hogman doctor`,
    /// and daemon status snapshots (`AdminShareView`).
    pub fn display_summary(&self, now_unix: i64) -> String {
        match self {
            Self::Ready { .. } => "ready".to_owned(),
            Self::Minting { .. } => "minting".to_owned(),
            Self::RateLimited {
                retry_after_unix,
                scope,
            } => {
                let scope = sanitize_rate_limit_scope(scope);
                let mins = compute_retry_wait_minutes(*retry_after_unix, now_unix);
                format!("rate_limited ({scope}; retry in ~{mins} min)")
            }
            Self::Error { message } => {
                format!("error: {}", sanitize_cert_status_error(message))
            }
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
    pub fn validated_sanitized(&self) -> std::result::Result<Self, CertStatusVersionError> {
        if self.version != CERT_STATUS_FILE_VERSION {
            return Err(CertStatusVersionError {
                found: self.version,
                expected: CERT_STATUS_FILE_VERSION,
            });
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
}

/// Computes whole ceiling minutes (`>= 1`) from a real server `retry_after_unix - now_unix`
/// delta (never invents a guessed duration).
pub fn compute_retry_wait_minutes(retry_after_unix: i64, now_unix: i64) -> i64 {
    let delta_secs = retry_after_unix.saturating_sub(now_unix);
    if delta_secs <= 0 {
        return 1;
    }
    (delta_secs.saturating_add(59) / 60).max(1)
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
    if contains_sensitive_material(trimmed) {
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

const fn is_safe_printable_ascii(ch: char) -> bool {
    matches!(ch, ' '..='~')
}

fn contains_sensitive_material(input: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_cert_status_error_enforces_d56_and_redacts_secrets() {
        assert_eq!(
            sanitize_cert_status_error("DNS failed\n\x1b[31mred\x1b[0m"),
            "DNS failed\\u{000A}\\u{001B}[31mred\\u{001B}[0m"
        );
        assert_eq!(
            sanitize_cert_status_error("bad\u{202E}bidi\u{2066}iso"),
            "bad\\u{202E}bidi\\u{2066}iso"
        );
        let exact_160 = format!("{}err!", "err ".repeat(39));
        assert_eq!(exact_160.chars().count(), MAX_CERT_STATUS_ERROR_CHARS);
        assert_eq!(sanitize_cert_status_error(&exact_160), exact_160);
        let over_160 = format!("{exact_160}!");
        assert_eq!(
            sanitize_cert_status_error(&over_160),
            CERT_STATUS_FALLBACK_ERROR_MESSAGE
        );
        let expands_over_160 = "\n".repeat(25);
        assert_eq!(
            sanitize_cert_status_error(&expands_over_160),
            CERT_STATUS_FALLBACK_ERROR_MESSAGE
        );
        assert_eq!(
            sanitize_cert_status_error("   "),
            CERT_STATUS_FALLBACK_ERROR_MESSAGE
        );

        for secret_msg in [
            "failed order https://acme-v02.api.letsencrypt.org/acme/order/123/456",
            "http://127.0.0.1:8080/v1/txt failed",
            "-----BEGIN PRIVATE KEY-----abc",
            "Authorization: Bearer supersecret",
            "hmac_b64url invalid",
            "account_key corrupt",
            "token failed: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(
                sanitize_cert_status_error(secret_msg),
                CERT_STATUS_FALLBACK_ERROR_MESSAGE,
                "sensitive error {secret_msg:?} must be replaced wholesale"
            );
        }
    }

    #[test]
    fn scope_retry_minutes_display_summary_and_file_validation() {
        assert_eq!(sanitize_rate_limit_scope("Pen_Limit"), "pen_limit");
        assert_eq!(sanitize_rate_limit_scope("bad\nscope"), "rate_limit");
        assert_eq!(sanitize_rate_limit_scope(""), "rate_limit");
        assert_eq!(sanitize_rate_limit_scope(&"a".repeat(33)), "rate_limit");

        assert_eq!(compute_retry_wait_minutes(100, 100), 1);
        assert_eq!(compute_retry_wait_minutes(90, 100), 1);
        assert_eq!(compute_retry_wait_minutes(101, 100), 1);
        assert_eq!(compute_retry_wait_minutes(160, 100), 1);
        assert_eq!(compute_retry_wait_minutes(161, 100), 2);

        assert_eq!(
            ShareCertStatus::Ready { issued_at_unix: 10 }.display_summary(20),
            "ready"
        );
        assert_eq!(
            ShareCertStatus::Minting { started_at_unix: 10 }.display_summary(20),
            "minting"
        );
        assert_eq!(
            ShareCertStatus::rate_limited(220, "Pen").display_summary(100),
            "rate_limited (pen; retry in ~2 min)"
        );
        assert_eq!(
            ShareCertStatus::error("https://secret.example/x").display_summary(100),
            format!("error: {CERT_STATUS_FALLBACK_ERROR_MESSAGE}")
        );

        let mut file = CertStatusFile::new();
        assert!(file.set_share("App--Pen.example.", ShareCertStatus::Ready { issued_at_unix: 1 }));
        assert!(!file.set_share("app--pen.example", ShareCertStatus::Ready { issued_at_unix: 1 }));
        assert!(file.set_share("Old--Pen.example", ShareCertStatus::Minting { started_at_unix: 2 }));
        let validated = file.validated_sanitized().unwrap();
        assert_eq!(validated.shares.len(), 2);

        let active: HashSet<String> = ["app--pen.example".to_owned()].into_iter().collect();
        assert!(file.prune_to_active(&active));
        assert_eq!(file.shares.len(), 1);
        assert!(file.remove_share("APP--PEN.EXAMPLE."));
        assert!(file.shares.is_empty());

        let bad_version = CertStatusFile {
            version: 99,
            shares: BTreeMap::new(),
        };
        assert_eq!(
            bad_version.validated_sanitized(),
            Err(CertStatusVersionError {
                found: 99,
                expected: CERT_STATUS_FILE_VERSION,
            })
        );

        assert_eq!(
            default_cert_status_path(Path::new("/tmp/pen/shares.json")),
            PathBuf::from("/tmp/pen/cert_status.json")
        );
    }
}
