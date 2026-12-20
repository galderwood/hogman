//! Atomic certificate & ACME account storage, ephemeral filesystem detection,
//! safe Rust `File::try_lock()` with NFS/SMB `O_CREAT | O_EXCL` stale-lock
//! fallback, persistent exponential retry backoff, and deleted-share cert GC.
//!
//! Directory layout under `root_dir`:
//! ```text
//! <root_dir>/
//! ├── account-le.json            (0600)
//! ├── account-gts.json           (0600)
//! ├── retry.json                 (0600)
//! ├── locks/
//! │   └── <key>.lock             (0600)
//! └── certs/
//!     └── <fqdn>/
//!         ├── cert.pem           (0600)
//!         ├── key.pem            (0600)
//!         └── meta.json          (0600)
//! ```

mod fs_helpers;
mod lock;
mod types;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tracing::warn;

use fs_helpers::{ensure_dir_0700, validate_storage_segment};

use crate::ns1::{ClockFn, system_unix_secs};
use crate::{AcmeError, AcmeProvider, Result};

pub(crate) use fs_helpers::{
    MAX_CUSTOM_ROOT_PEM_BYTES, create_ephemeral_0600_file, read_bounded_regular_file,
};
pub use fs_helpers::{
    atomic_write_file, check_ephemeral_storage, detect_ephemeral_from_mountinfo,
    detect_ephemeral_from_proc_mounts,
};
pub use lock::{LockMode, STALE_LOCK_TIMEOUT, StorageLockGuard, is_lock_unsupported};
pub use types::{
    CertMetadata, DEFAULT_RETRY_BACKOFF_SECS, RetryEntry, RetryStateFile, StoragePersistenceStatus,
    StoredAccount, StoredCertificate,
};

/// Atomic filesystem storage for ACME accounts, leaf certificates, metadata,
/// retry backoff state, and cross-process locks.
#[derive(Clone)]
pub struct AcmeStorage {
    root_dir: PathBuf,
    persistence_status: StoragePersistenceStatus,
    lock_mode: LockMode,
    stale_lock_timeout: Duration,
    clock: ClockFn,
}

impl fmt::Debug for AcmeStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeStorage")
            .field("root_dir", &self.root_dir)
            .field("persistence_status", &self.persistence_status)
            .field("lock_mode", &self.lock_mode)
            .field("stale_lock_timeout", &self.stale_lock_timeout)
            .finish()
    }
}

impl AcmeStorage {
    /// Opens (and creates if needed) the ACME storage hierarchy under `root_dir`,
    /// checking whether `root_dir` sits on an ephemeral filesystem (`tmpfs`/`ramfs`)
    /// and logging a warning if so.
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with_options(
            root_dir,
            LockMode::Auto,
            STALE_LOCK_TIMEOUT,
            Arc::new(system_unix_secs),
            None,
        )
    }

    /// Opens storage with configurable lock mode, stale-lock timeout, clock, and optional
    /// ephemeral-warning callback (useful for diagnostics and tests).
    pub fn open_with_options(
        root_dir: impl Into<PathBuf>,
        lock_mode: LockMode,
        stale_lock_timeout: Duration,
        clock: ClockFn,
        ephemeral_override: Option<StoragePersistenceStatus>,
    ) -> Result<Self> {
        let root_dir = root_dir.into();
        ensure_dir_0700(&root_dir)?;
        ensure_dir_0700(&root_dir.join("certs"))?;
        ensure_dir_0700(&root_dir.join("locks"))?;

        let persistence_status =
            ephemeral_override.unwrap_or_else(|| check_ephemeral_storage(&root_dir));
        if persistence_status.is_ephemeral {
            warn!(
                path = %root_dir.display(),
                fs_type = persistence_status.fs_type.as_deref().unwrap_or("unknown"),
                "ACME storage directory is on an ephemeral filesystem; certificates and ACME accounts will be lost on restart, risking Let's Encrypt rate limits"
            );
        }

        Ok(Self {
            root_dir,
            persistence_status,
            lock_mode,
            stale_lock_timeout,
            clock,
        })
    }

    /// Returns the storage root directory path.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the ephemeral filesystem persistence check result.
    pub fn persistence_status(&self) -> &StoragePersistenceStatus {
        &self.persistence_status
    }

    /// Path to `account-le.json` or `account-gts.json`.
    pub fn account_path(&self, provider: AcmeProvider) -> PathBuf {
        match provider {
            AcmeProvider::LetsEncrypt => self.root_dir.join("account-le.json"),
            AcmeProvider::GoogleTrustServices => self.root_dir.join("account-gts.json"),
        }
    }

    /// Path to `retry.json`.
    pub fn retry_path(&self) -> PathBuf {
        self.root_dir.join("retry.json")
    }

    /// Path to `certs/<fqdn>/`.
    pub fn cert_dir(&self, fqdn: &str) -> Result<PathBuf> {
        validate_storage_segment(fqdn)?;
        Ok(self.root_dir.join("certs").join(fqdn))
    }

    /// Loads `account-{le,gts}.json` if present.
    pub fn load_account(&self, provider: AcmeProvider) -> Result<Option<StoredAccount>> {
        let path = self.account_path(provider);
        match fs::read(&path) {
            Ok(bytes) => {
                let acct: StoredAccount = serde_json::from_slice(&bytes).map_err(|e| {
                    AcmeError::Storage(format!("corrupt account file {}: {e}", path.display()))
                })?;
                Ok(Some(acct))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AcmeError::Io(e)),
        }
    }

    /// Atomically persists `account-{le,gts}.json` (`0600` on Unix).
    pub fn save_account(&self, account: &StoredAccount) -> Result<()> {
        let path = self.account_path(account.provider);
        let bytes = serde_json::to_vec_pretty(account)
            .map_err(|e| AcmeError::Storage(format!("failed to encode account JSON: {e}")))?;
        atomic_write_file(&path, &bytes)
    }

    /// Loads `certs/<fqdn>/{cert.pem, key.pem, meta.json}` if all three exist.
    pub fn load_cert(&self, fqdn: &str) -> Result<Option<StoredCertificate>> {
        let dir = self.cert_dir(fqdn)?;
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let meta_path = dir.join("meta.json");

        let meta_bytes = match fs::read(&meta_path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(AcmeError::Io(e)),
        };
        let cert_pem = match fs::read_to_string(&cert_path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(AcmeError::Io(e)),
        };
        let key_pem = match fs::read_to_string(&key_path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(AcmeError::Io(e)),
        };

        let meta: CertMetadata = serde_json::from_slice(&meta_bytes).map_err(|e| {
            AcmeError::Storage(format!(
                "corrupt metadata file {}: {e}",
                meta_path.display()
            ))
        })?;

        Ok(Some(StoredCertificate {
            cert_pem,
            key_pem,
            meta,
        }))
    }

    /// Atomically persists `certs/<fqdn>/{cert.pem, key.pem, meta.json}` (`0600` on Unix).
    pub fn save_cert(&self, cert: &StoredCertificate) -> Result<()> {
        let dir = self.cert_dir(&cert.meta.fqdn)?;
        ensure_dir_0700(&dir)?;

        let meta_bytes = serde_json::to_vec_pretty(&cert.meta)
            .map_err(|e| AcmeError::Storage(format!("failed to encode cert metadata JSON: {e}")))?;

        // Write key and cert before meta.json so partial crashes never advertise
        // metadata pointing to missing key/cert material.
        atomic_write_file(&dir.join("key.pem"), cert.key_pem.as_bytes())?;
        atomic_write_file(&dir.join("cert.pem"), cert.cert_pem.as_bytes())?;
        atomic_write_file(&dir.join("meta.json"), &meta_bytes)?;
        Ok(())
    }

    /// Atomically updates only `certs/<fqdn>/meta.json` (e.g. after an ARI check).
    pub fn save_cert_metadata(&self, meta: &CertMetadata) -> Result<()> {
        let dir = self.cert_dir(&meta.fqdn)?;
        ensure_dir_0700(&dir)?;
        let meta_bytes = serde_json::to_vec_pretty(meta)
            .map_err(|e| AcmeError::Storage(format!("failed to encode cert metadata JSON: {e}")))?;
        atomic_write_file(&dir.join("meta.json"), &meta_bytes)
    }

    /// Loads `retry.json` (returns empty state if absent).
    pub fn load_retry_state(&self) -> Result<RetryStateFile> {
        let path = self.retry_path();
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                AcmeError::Storage(format!("corrupt retry state {}: {e}", path.display()))
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RetryStateFile::default()),
            Err(e) => Err(AcmeError::Io(e)),
        }
    }

    /// Atomically saves `retry.json` (`0600` on Unix).
    pub fn save_retry_state(&self, state: &RetryStateFile) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| AcmeError::Storage(format!("failed to encode retry.json: {e}")))?;
        atomic_write_file(&self.retry_path(), &bytes)
    }

    /// Records a failure for `fqdn`, computing exponential backoff (or using an explicit
    /// `retry_after_secs` override) and atomically persisting `retry.json`.
    pub fn record_failure(
        &self,
        fqdn: &str,
        error_msg: &str,
        retry_after_secs: Option<u64>,
    ) -> Result<RetryEntry> {
        self.record_failure_with_scope(fqdn, error_msg, retry_after_secs, None)
    }

    /// Records a failure for `fqdn` with optional explicit server `retry_after_secs` and
    /// `rate_limit_scope` metadata persisted into `retry.json`.
    pub fn record_failure_with_scope(
        &self,
        fqdn: &str,
        error_msg: &str,
        retry_after_secs: Option<u64>,
        rate_limit_scope: Option<&str>,
    ) -> Result<RetryEntry> {
        let _lock = self.try_lock("retry-state")?;
        let mut state = self.load_retry_state().unwrap_or_default();
        let prev_failures = state.entries.get(fqdn).map_or(0, |e| e.failures);
        let failures = prev_failures.saturating_add(1);
        let idx = usize::try_from(failures.saturating_sub(1))
            .unwrap_or(usize::MAX)
            .min(DEFAULT_RETRY_BACKOFF_SECS.len() - 1);
        let delay_secs = retry_after_secs.unwrap_or(DEFAULT_RETRY_BACKOFF_SECS[idx]);
        let now = (self.clock)();
        let entry = RetryEntry {
            failures,
            next_attempt_unix: now.saturating_add(i64::try_from(delay_secs).unwrap_or(3600)),
            last_error: error_msg.to_owned(),
            explicit_retry_after: retry_after_secs.is_some(),
            rate_limit_scope: rate_limit_scope.map(str::to_owned),
        };
        state.entries.insert(fqdn.to_owned(), entry.clone());
        self.save_retry_state(&state)?;
        Ok(entry)
    }

    /// Clears retry backoff state for `fqdn` after a successful issuance/renewal.
    pub fn clear_retry(&self, fqdn: &str) -> Result<()> {
        let _lock = self.try_lock("retry-state")?;
        let mut state = self.load_retry_state().unwrap_or_default();
        if state.entries.remove(fqdn).is_some() {
            self.save_retry_state(&state)?;
        }
        Ok(())
    }

    /// Removes stored certificates, keys, metadata, and retry entries for any share FQDN
    /// not present in `active_fqdns`. Shared ACME accounts (`account-{le,gts}.json`) are
    /// never touched.
    ///
    /// Returns the sorted list of garbage-collected FQDNs.
    pub fn gc_deleted_shares(&self, active_fqdns: &HashSet<String>) -> Result<Vec<String>> {
        let certs_root = self.root_dir.join("certs");
        let meta = match fs::symlink_metadata(&certs_root) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(AcmeError::Io(e)),
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(AcmeError::Storage(format!(
                "certs root {} is not a real directory",
                certs_root.display()
            )));
        }

        let mut removed = Vec::new();
        for entry in fs::read_dir(&certs_root)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with('.') || active_fqdns.contains(name) {
                continue;
            }
            let entry_path = entry.path();
            let entry_meta = fs::symlink_metadata(&entry_path)?;
            if entry_meta.file_type().is_symlink() {
                fs::remove_file(&entry_path)?;
                removed.push(name.to_owned());
            } else if entry_meta.is_dir() {
                fs::remove_dir_all(&entry_path)?;
                removed.push(name.to_owned());
            }
        }
        removed.sort();

        // Also prune stale entries from retry.json.
        if let Ok(_lock) = self.try_lock("retry-state") {
            let mut retry_state = self.load_retry_state().unwrap_or_default();
            let before = retry_state.entries.len();
            retry_state
                .entries
                .retain(|fqdn, _| active_fqdns.contains(fqdn));
            if retry_state.entries.len() != before {
                self.save_retry_state(&retry_state)?;
            }
        }

        Ok(removed)
    }
}
