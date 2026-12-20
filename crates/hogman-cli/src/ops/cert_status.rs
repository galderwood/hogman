//! Strict `0600` `O_NOFOLLOW` owner-UID validated reader for `hogman-hostd`'s
//! `cert_status.json` (`#4441`, `#4442`, `#4447`, `#4450`).
//!
//! Schema mirrors `hogman_hostd::config::CertStatusFile` byte-for-byte in JSON so
//! `hogman share`, `hogman share list`, `hogman doctor`, and the Local Admin UI can
//! inspect live HTTPS certificate state without a control socket.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::bail;
use serde::{Deserialize, Serialize};

use super::local_shares_io::read_strict_owner_file_optional;

/// Expected schema version for `cert_status.json`.
pub const CERT_STATUS_FILE_VERSION: u32 = 1;

/// Maximum accepted size of `cert_status.json` (`256 KiB`).
pub const MAX_CERT_STATUS_FILE_BYTES: u64 = 256 * 1024;

/// Maximum permitted error message character count (`#4442` / D-56).
pub const MAX_CERT_STATUS_ERROR_CHARS: usize = 160;

/// Exact replacement string when an error message exceeds 160 chars or contains
/// redacted sensitive material (`#4442`).
pub const CERT_STATUS_FALLBACK_ERROR_MESSAGE: &str = "error (details in hostd log)";

const MAX_RATE_LIMIT_SCOPE_CHARS: usize = 32;

/// Default `cert_status.json` path paired with a local `shares.json`.
pub fn default_cert_status_path(shares_file: &Path) -> PathBuf {
    shares_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("cert_status.json")
}

/// Validated `cert_status.json` file produced by `hogman-hostd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertStatusFile {
    pub version: u32,
    #[serde(default)]
    pub shares: BTreeMap<String, ShareCertStatus>,
}

/// Live per-share HTTPS certificate state written by `hogman-hostd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ShareCertStatus {
    Ready {
        issued_at_unix: i64,
    },
    Minting {
        started_at_unix: i64,
    },
    RateLimited {
        retry_after_unix: i64,
        scope: String,
    },
    Error {
        message: String,
    },
}

impl ShareCertStatus {
    /// Returns a D-56 / `#4442` sanitized copy of this status.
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
            } => Self::RateLimited {
                retry_after_unix: *retry_after_unix,
                scope: sanitize_rate_limit_scope(scope),
            },
            Self::Error { message } => Self::Error {
                message: sanitize_cert_status_error(message),
            },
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

/// Computes whole ceiling minutes (`>= 1`) from a real server `retry_after_unix - now_unix`
/// delta (never invents a guessed duration).
pub fn compute_retry_wait_minutes(retry_after_unix: i64, now_unix: i64) -> i64 {
    let delta_secs = retry_after_unix.saturating_sub(now_unix);
    if delta_secs <= 0 {
        return 1;
    }
    (delta_secs.saturating_add(59) / 60).max(1)
}

/// Loads and validates `cert_status.json` strictly enforcing `0600`/`0400`, `O_NOFOLLOW`,
/// owner UID == current effective UID, size bound (`<= 256 KiB`), `version == 1`, and
/// D-56 sanitization of every entry. Returns `Ok(None)` strictly on `ENOENT`.
pub fn load_cert_status_file_optional(path: &Path) -> anyhow::Result<Option<CertStatusFile>> {
    let Some(raw) = read_strict_owner_file_optional(path, MAX_CERT_STATUS_FILE_BYTES)? else {
        return Ok(None);
    };
    let parsed: CertStatusFile = serde_json::from_str(&raw)?;
    if parsed.version != CERT_STATUS_FILE_VERSION {
        bail!(
            "unsupported cert_status.json version {} (expected {CERT_STATUS_FILE_VERSION})",
            parsed.version
        );
    }
    let mut shares = BTreeMap::new();
    for (fqdn, status) in parsed.shares {
        let key = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        shares.insert(key, status.sanitized());
    }
    Ok(Some(CertStatusFile {
        version: CERT_STATUS_FILE_VERSION,
        shares,
    }))
}

/// Polls `cert_status_path` for `fqdn` up to `timeout` (every `poll_interval`), stopping
/// immediately as soon as a terminal/actionable state (`Ready`, `RateLimited`, or `Error`)
/// is observed. Returns the latest observed status (or `None` if `cert_status.json` never
/// reported an entry for `fqdn` within `timeout`).
pub async fn poll_share_cert_status(
    cert_status_path: &Path,
    fqdn: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> anyhow::Result<Option<ShareCertStatus>> {
    let target_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let deadline = tokio::time::Instant::now() + timeout;
    let step = poll_interval.max(Duration::from_millis(20));
    let mut last_seen: Option<ShareCertStatus> = None;

    loop {
        if let Some(file) = load_cert_status_file_optional(cert_status_path)?
            && let Some(status) = file.shares.get(&target_fqdn).cloned()
        {
            match status {
                ShareCertStatus::Ready { .. }
                | ShareCertStatus::RateLimited { .. }
                | ShareCertStatus::Error { .. } => return Ok(Some(status)),
                ShareCertStatus::Minting { .. } => {
                    last_seen = Some(status);
                }
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(last_seen);
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(step.min(remaining)).await;
    }
}

/// D-56 / `#4442` error message sanitizer matching `hogman-hostd` exactly.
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
        if matches!(ch, ' '..='~') {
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

/// Sanitizes rate-limit scope labels (`[a-z0-9._-]`, <= 32 chars).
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
    let mut run = 0usize;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            run += 1;
            if run >= 32 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}
