//! Strict `0600` `O_NOFOLLOW` owner-UID validated reader and async poller for `hogman-hostd`'s
//! `cert_status.json` (`#4441`, `#4442`, `#4447`, `#4450`).
//!
//! Pure hot-only implementation lives in [`hogman_client_core::cert_status`] and is re-exported
//! here so callers see identical `ops::*` paths.

pub use hogman_client_core::cert_status::{
    CERT_STATUS_FALLBACK_ERROR_MESSAGE, CERT_STATUS_FILE_VERSION, CertStatusFile,
    MAX_CERT_STATUS_ERROR_CHARS, MAX_CERT_STATUS_FILE_BYTES, ShareCertStatus,
    compute_retry_wait_minutes, default_cert_status_path, load_cert_status_file_optional,
    poll_share_cert_status, sanitize_cert_status_error, sanitize_rate_limit_scope,
};
