use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use instant_acme::AccountCredentials;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::AcmeProvider;

/// Default exponential retry backoff schedule persisted in `retry.json` (seconds).
pub const DEFAULT_RETRY_BACKOFF_SECS: &[u64] =
    &[5, 15, 45, 2 * 60, 5 * 60, 15 * 60, 30 * 60, 60 * 60];

/// Status returned by ephemeral storage checks (e.g. `tmpfs` detection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePersistenceStatus {
    /// True if the storage directory resides on an ephemeral/in-memory filesystem.
    pub is_ephemeral: bool,
    /// Detected filesystem type (e.g. `"tmpfs"`, `"ext4"`), when available.
    pub fs_type: Option<String>,
    /// Matched mount point, when available.
    pub mount_point: Option<PathBuf>,
}

/// Persisted ACME account record (`account-le.json` or `account-gts.json`).
#[derive(Serialize, Deserialize)]
pub struct StoredAccount {
    pub provider: AcmeProvider,
    pub directory_url: String,
    pub account_id: String,
    pub credentials: AccountCredentials,
    pub created_at_unix: i64,
}

impl fmt::Debug for StoredAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredAccount")
            .field("provider", &self.provider)
            .field("directory_url", &self.directory_url)
            .field("account_id", &self.account_id)
            .field("credentials", &"[REDACTED]")
            .field("created_at_unix", &self.created_at_unix)
            .finish()
    }
}

/// Persisted certificate metadata stored inside `certs/<fqdn>/bundle.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertMetadata {
    pub fqdn: String,
    pub provider: AcmeProvider,
    pub ca_directory_url: String,
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_cert_id: Option<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub issued_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_next_check_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_window_start_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_window_end_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_selected_renew_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_explanation_url: Option<String>,
}

/// Persisted certificate bundle (`certs/<fqdn>/bundle.json`).
#[derive(Clone, PartialEq, Eq)]
pub struct StoredCertificate {
    pub cert_pem: String,
    pub key_pem: String,
    pub meta: CertMetadata,
}

impl Drop for StoredCertificate {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

impl ZeroizeOnDrop for StoredCertificate {}

impl fmt::Debug for StoredCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCertificate")
            .field("fqdn", &self.meta.fqdn)
            .field("key_pem", &"[REDACTED]")
            .field("meta", &self.meta)
            .finish()
    }
}

/// Per-FQDN retry backoff state stored in `retry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryEntry {
    pub failures: u32,
    pub next_attempt_unix: i64,
    pub last_error: String,
    #[serde(default)]
    pub explicit_retry_after: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_scope: Option<String>,
}

/// On-disk `retry.json` schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryStateFile {
    #[serde(default)]
    pub entries: BTreeMap<String, RetryEntry>,
}
