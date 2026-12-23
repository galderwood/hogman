//! Strict `0600` `O_NOFOLLOW` owner-UID validated reader and async poller for `hogman-hostd`'s
//! `cert_status.json` (`#4441`, `#4442`, `#4447`, `#4450`).
//!
//! Shared schema types and D-56 sanitizers live in [`hogman_net::cert_status`] and are
//! re-exported here.

use std::path::Path;
use std::time::Duration;

pub use hogman_net::cert_status::{
    CERT_STATUS_FALLBACK_ERROR_MESSAGE, CERT_STATUS_FILE_VERSION, CertStatusFile,
    MAX_CERT_STATUS_ERROR_CHARS, MAX_CERT_STATUS_FILE_BYTES, ShareCertStatus,
    compute_retry_wait_minutes, default_cert_status_path, sanitize_cert_status_error,
    sanitize_rate_limit_scope,
};

use super::local_shares_io::read_strict_owner_file_optional;

/// Loads and validates `cert_status.json` strictly enforcing `0600`/`0400`, `O_NOFOLLOW`,
/// owner UID == current effective UID, size bound (`<= 256 KiB`), `version == 1`, and
/// D-56 sanitization of every entry. Returns `Ok(None)` strictly on `ENOENT`.
pub fn load_cert_status_file_optional(path: &Path) -> anyhow::Result<Option<CertStatusFile>> {
    let Some(raw) = read_strict_owner_file_optional(path, MAX_CERT_STATUS_FILE_BYTES)? else {
        return Ok(None);
    };
    let parsed: CertStatusFile = serde_json::from_str(&raw)?;
    Ok(Some(parsed.validated_sanitized()?))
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
