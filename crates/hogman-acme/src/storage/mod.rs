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
//!         └── bundle.json        (0600; atomic cert_pem + key_pem + meta)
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

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use fs_helpers::{
    MAX_ACCOUNT_FILE_BYTES, MAX_CERT_BUNDLE_BYTES, MAX_LEGACY_CERT_PEM_BYTES,
    MAX_LEGACY_KEY_PEM_BYTES, MAX_LEGACY_META_BYTES, MAX_RETRY_STATE_BYTES, ensure_dir_0700,
    read_private_file_0600, validate_storage_segment, zero_wipe_and_remove_file,
};
use lock::LockAttemptError;

use crate::ns1::{ClockFn, system_unix_secs};
use crate::{AcmeError, AcmeProvider, Result, redact_serde_json_error};

pub(crate) use fs_helpers::{MAX_CUSTOM_ROOT_PEM_BYTES, read_bounded_regular_file};
pub use fs_helpers::{
    atomic_write_file, check_ephemeral_storage, detect_ephemeral_from_mountinfo,
    detect_ephemeral_from_proc_mounts,
};
#[cfg(unix)]
pub use fs_helpers::{current_effective_uid, unix_o_directory, unix_o_nofollow, unix_o_nonblock};
#[cfg(target_os = "linux")]
pub use fs_helpers::unix_o_path;
pub use lock::{LockMode, STALE_LOCK_TIMEOUT, StorageLockGuard, is_lock_unsupported};
pub use types::{
    CertMetadata, DEFAULT_RETRY_BACKOFF_SECS, RetryEntry, RetryStateFile, StoragePersistenceStatus,
    StoredAccount, StoredCertificate,
};

/// Bounded lock acquisition timeout for short-lived critical sections (`retry.json`
/// updates and direct `save_cert` / `save_cert_metadata` writes).
const SHORT_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// Result of reading `retry.json` via [`AcmeStorage::load_retry_state_checked`].
pub(crate) enum RetryStateLoad {
    Loaded(RetryStateFile),
    CorruptJson(String),
}

/// Private on-disk schema for `certs/<fqdn>/bundle.json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertBundleFile {
    cert_pem: String,
    key_pem: String,
    meta: CertMetadata,
}

impl Drop for CertBundleFile {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

impl ZeroizeOnDrop for CertBundleFile {}

#[derive(Serialize)]
struct CertBundleFileRef<'a> {
    cert_pem: &'a str,
    key_pem: &'a str,
    meta: &'a CertMetadata,
}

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

    /// Path to `certs/<fqdn>/bundle.json`.
    pub fn cert_bundle_path(&self, fqdn: &str) -> Result<PathBuf> {
        Ok(self.cert_dir(fqdn)?.join("bundle.json"))
    }

    /// Loads `account-{le,gts}.json` if present via strict `O_NOFOLLOW | O_NONBLOCK`
    /// private-file validation.
    pub fn load_account(&self, provider: AcmeProvider) -> Result<Option<StoredAccount>> {
        let path = self.account_path(provider);
        let Some(raw) = read_private_file_0600(&path, MAX_ACCOUNT_FILE_BYTES)? else {
            return Ok(None);
        };
        let bytes = Zeroizing::new(raw);
        let acct: StoredAccount = serde_json::from_slice(&bytes).map_err(|e| {
            AcmeError::Storage(format!(
                "corrupt account file {}: {}",
                path.display(),
                redact_serde_json_error(&e)
            ))
        })?;
        Ok(Some(acct))
    }

    /// Atomically persists `account-{le,gts}.json` (`0600` on Unix).
    pub fn save_account(&self, account: &StoredAccount) -> Result<()> {
        let path = self.account_path(account.provider);
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(account).map_err(|e| {
            AcmeError::Storage(format!(
                "failed to encode account JSON: {}",
                redact_serde_json_error(&e)
            ))
        })?);
        atomic_write_file(&path, &bytes)
    }

    /// Loads the stored certificate for `fqdn`.
    ///
    /// Prefers the single atomic `certs/<fqdn>/bundle.json` file. If `bundle.json` is
    /// absent and legacy `cert.pem` + `key.pem` + `meta.json` exist on disk (e.g. from a
    /// pre-upgrade deployment), reads all three through the strict `0600` private-file
    /// reader and validates that the certificate and private key match before returning
    /// them (treating torn/mismatched legacy files as a cache miss).
    pub fn load_cert(&self, fqdn: &str) -> Result<Option<StoredCertificate>> {
        self.load_cert_inner(fqdn, false)
    }

    /// Loads the stored certificate for `CertManager`, treating corrupted `bundle.json`
    /// JSON syntax as a warning + cache miss so background renewal self-heals, while
    /// still failing closed on symlink, ownership, permission, or I/O violations.
    pub(crate) fn load_cert_for_manager(&self, fqdn: &str) -> Result<Option<StoredCertificate>> {
        self.load_cert_inner(fqdn, true)
    }

    fn load_cert_inner(
        &self,
        fqdn: &str,
        treat_corrupt_json_as_miss: bool,
    ) -> Result<Option<StoredCertificate>> {
        let dir = self.cert_dir(fqdn)?;
        let bundle_path = dir.join("bundle.json");
        if let Some(raw) = read_private_file_0600(&bundle_path, MAX_CERT_BUNDLE_BYTES)? {
            let bytes = Zeroizing::new(raw);
            let mut bundle: CertBundleFile = match serde_json::from_slice(&bytes) {
                Ok(b) => b,
                Err(e) => {
                    let msg = format!(
                        "corrupt certificate bundle {}: {}",
                        bundle_path.display(),
                        redact_serde_json_error(&e)
                    );
                    if treat_corrupt_json_as_miss {
                        warn!(fqdn = %fqdn, error = %msg, "ignoring corrupt cached certificate bundle; treating as cache miss");
                        return Ok(None);
                    }
                    return Err(AcmeError::Storage(msg));
                }
            };
            let cert_pem = std::mem::take(&mut bundle.cert_pem);
            let key_pem = std::mem::take(&mut bundle.key_pem);
            let meta = bundle.meta.clone();
            return Ok(Some(StoredCertificate {
                cert_pem,
                key_pem,
                meta,
            }));
        }

        // Legacy 3-file compatibility read for live pre-upgrade caches on disk.
        let meta_path = dir.join("meta.json");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");

        let Some(meta_bytes) = read_private_file_0600(&meta_path, MAX_LEGACY_META_BYTES)? else {
            return Ok(None);
        };
        let Some(cert_bytes) = read_private_file_0600(&cert_path, MAX_LEGACY_CERT_PEM_BYTES)?
        else {
            return Ok(None);
        };
        let Some(key_raw) = read_private_file_0600(&key_path, MAX_LEGACY_KEY_PEM_BYTES)? else {
            return Ok(None);
        };
        let key_bytes = Zeroizing::new(key_raw);

        let meta: CertMetadata = match serde_json::from_slice(&meta_bytes) {
            Ok(m) => m,
            Err(e) => {
                let msg = format!(
                    "corrupt legacy metadata file {}: {}",
                    meta_path.display(),
                    redact_serde_json_error(&e)
                );
                if treat_corrupt_json_as_miss {
                    warn!(fqdn = %fqdn, error = %msg, "ignoring corrupt legacy certificate metadata; treating as cache miss");
                    return Ok(None);
                }
                return Err(AcmeError::Storage(msg));
            }
        };
        let cert_pem = String::from_utf8(cert_bytes).map_err(|_| {
            AcmeError::Storage(format!(
                "legacy cert file {} is not valid UTF-8",
                cert_path.display()
            ))
        })?;
        let key_pem = String::from_utf8(key_bytes.to_vec()).map_err(|_| {
            AcmeError::Storage(format!(
                "legacy key file {} is not valid UTF-8",
                key_path.display()
            ))
        })?;

        // Validate that the legacy 3-file cert and private key actually match before
        // serving them; torn crashes between key.pem and cert.pem become a safe miss.
        if let Err(err) = crate::build_certified_key(&cert_pem, &key_pem) {
            warn!(
                fqdn = %fqdn,
                error = %err,
                "legacy 3-file cached certificate failed key/cert validation; treating as cache miss"
            );
            return Ok(None);
        }

        Ok(Some(StoredCertificate {
            cert_pem,
            key_pem,
            meta,
        }))
    }

    /// Atomically persists `(cert_pem, key_pem, meta)` as a single `0600`
    /// `certs/<fqdn>/bundle.json` file under the per-FQDN lock, then removes any stale
    /// legacy `key.pem`/`cert.pem`/`meta.json` files after `bundle.json` is durable.
    pub fn save_cert(&self, cert: &StoredCertificate) -> Result<()> {
        let _lock = self.lock_with_timeout(&cert.meta.fqdn, SHORT_LOCK_TIMEOUT)?;
        self.save_cert_locked(cert)
    }

    /// Atomically persists `certs/<fqdn>/bundle.json` when the caller already holds the
    /// matching per-FQDN [`StorageLockGuard`].
    pub(crate) fn save_cert_with_lock(
        &self,
        cert: &StoredCertificate,
        lock: &StorageLockGuard,
    ) -> Result<()> {
        if lock.key() != cert.meta.fqdn {
            return Err(AcmeError::Storage(format!(
                "lock key {:?} does not match certificate FQDN {:?}",
                lock.key(),
                cert.meta.fqdn
            )));
        }
        self.save_cert_locked(cert)
    }

    fn save_cert_locked(&self, cert: &StoredCertificate) -> Result<()> {
        ensure_dir_0700(&self.root_dir.join("certs"))?;
        let dir = self.cert_dir(&cert.meta.fqdn)?;
        ensure_dir_0700(&dir)?;

        let payload = CertBundleFileRef {
            cert_pem: &cert.cert_pem,
            key_pem: &cert.key_pem,
            meta: &cert.meta,
        };
        let bundle_bytes = Zeroizing::new(serde_json::to_vec_pretty(&payload).map_err(|e| {
            AcmeError::Storage(format!(
                "failed to encode cert bundle JSON: {}",
                redact_serde_json_error(&e)
            ))
        })?);

        atomic_write_file(&dir.join("bundle.json"), &bundle_bytes)?;

        // Clean up any stale legacy 3-file cache artifacts AFTER bundle.json is durable.
        let legacy_key = dir.join("key.pem");
        if fs::symlink_metadata(&legacy_key).is_ok() {
            zero_wipe_and_remove_file(&legacy_key);
        }
        let _ = fs::remove_file(dir.join("cert.pem"));
        let _ = fs::remove_file(dir.join("meta.json"));
        Ok(())
    }

    /// Atomically updates certificate metadata inside `certs/<fqdn>/bundle.json` under the
    /// per-FQDN lock so `cert_pem`, `key_pem`, and `meta` can never tear.
    pub fn save_cert_metadata(&self, meta: &CertMetadata) -> Result<()> {
        let _lock = self.lock_with_timeout(&meta.fqdn, SHORT_LOCK_TIMEOUT)?;
        self.save_cert_metadata_locked(meta)
    }

    /// Atomically updates certificate metadata inside `certs/<fqdn>/bundle.json` when the
    /// caller already holds the matching per-FQDN [`StorageLockGuard`].
    pub(crate) fn save_cert_metadata_with_lock(
        &self,
        meta: &CertMetadata,
        lock: &StorageLockGuard,
    ) -> Result<()> {
        if lock.key() != meta.fqdn {
            return Err(AcmeError::Storage(format!(
                "lock key {:?} does not match certificate metadata FQDN {:?}",
                lock.key(),
                meta.fqdn
            )));
        }
        self.save_cert_metadata_locked(meta)
    }

    fn save_cert_metadata_locked(&self, meta: &CertMetadata) -> Result<()> {
        let Some(mut existing) = self.load_cert(&meta.fqdn)? else {
            return Err(AcmeError::Storage(format!(
                "cannot update metadata for missing certificate bundle {:?}",
                meta.fqdn
            )));
        };
        existing.meta = meta.clone();
        self.save_cert_locked(&existing)
    }

    /// Loads `retry.json` (returns empty state if absent) via strict private-file validation.
    pub fn load_retry_state(&self) -> Result<RetryStateFile> {
        match self.load_retry_state_checked()? {
            RetryStateLoad::Loaded(state) => Ok(state),
            RetryStateLoad::CorruptJson(msg) => Err(AcmeError::Storage(msg)),
        }
    }

    /// Loads `retry.json`, propagating all filesystem/symlink/permission/size errors via `Err`
    /// while distinguishing a syntactically corrupt JSON file (`RetryStateLoad::CorruptJson`)
    /// so callers can fail closed on security errors without wedging forever on corrupt JSON
    /// (`SE-09`).
    pub(crate) fn load_retry_state_checked(&self) -> Result<RetryStateLoad> {
        let path = self.retry_path();
        let Some(bytes) = read_private_file_0600(&path, MAX_RETRY_STATE_BYTES)? else {
            return Ok(RetryStateLoad::Loaded(RetryStateFile::default()));
        };
        match serde_json::from_slice(&bytes) {
            Ok(state) => Ok(RetryStateLoad::Loaded(state)),
            Err(e) => Ok(RetryStateLoad::CorruptJson(format!(
                "corrupt retry state {}: {}",
                path.display(),
                redact_serde_json_error(&e)
            ))),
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
        let _lock = self.lock_with_timeout("retry-state", SHORT_LOCK_TIMEOUT)?;
        let mut state = match self.load_retry_state() {
            Ok(s) => s,
            Err(err) => {
                warn!(error = %err, "failed to load existing retry.json before recording failure; resetting retry state");
                RetryStateFile::default()
            }
        };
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
        let _lock = self.lock_with_timeout("retry-state", SHORT_LOCK_TIMEOUT)?;
        let mut state = match self.load_retry_state() {
            Ok(s) => s,
            Err(err) => {
                warn!(error = %err, "failed to load existing retry.json before clearing retry entry");
                return Ok(());
            }
        };
        if state.entries.remove(fqdn).is_some() {
            self.save_retry_state(&state)?;
        }
        Ok(())
    }

    /// Removes stored certificates, keys, metadata, and retry entries for any share FQDN
    /// not present in `active_fqdns`. Shared ACME accounts (`account-{le,gts}.json`) are
    /// never touched.
    ///
    /// Skips any FQDN whose per-FQDN lock is actively held (e.g. by in-flight issuance)
    /// and zero-wipes private key material (`bundle.json` / `key.pem`) before removing the
    /// directory.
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
        let mut skipped_locked = HashSet::new();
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
            let _fqdn_lock = match self.try_lock_inner(name) {
                Ok(guard) => guard,
                Err(LockAttemptError::Contended(_)) => {
                    debug!(
                        fqdn = %name,
                        "skipping GC of certificate directory because FQDN lock is actively held"
                    );
                    skipped_locked.insert(name.to_owned());
                    continue;
                }
                Err(LockAttemptError::Fatal(err)) => {
                    warn!(
                        fqdn = %name,
                        error = %err,
                        "skipping GC of certificate directory due to lock error"
                    );
                    continue;
                }
            };

            if entry_meta.file_type().is_symlink() {
                fs::remove_file(&entry_path)?;
                removed.push(name.to_owned());
            } else if entry_meta.is_dir() {
                zero_wipe_private_files_in_dir(&entry_path);
                fs::remove_dir_all(&entry_path)?;
                removed.push(name.to_owned());
            }
        }
        removed.sort();

        // Also prune stale entries from retry.json using bounded retry locking.
        match self.lock_with_timeout("retry-state", SHORT_LOCK_TIMEOUT) {
            Ok(_lock) => {
                let mut retry_state = match self.load_retry_state() {
                    Ok(s) => s,
                    Err(err) => {
                        warn!(error = %err, "failed to load retry.json during GC; skipping prune");
                        return Ok(removed);
                    }
                };
                let before = retry_state.entries.len();
                retry_state
                    .entries
                    .retain(|fqdn, _| active_fqdns.contains(fqdn) || skipped_locked.contains(fqdn));
                if retry_state.entries.len() != before {
                    self.save_retry_state(&retry_state)?;
                }
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "failed to acquire retry-state lock during GC; skipping retry.json prune"
                );
            }
        }

        Ok(removed)
    }
}

fn zero_wipe_private_files_in_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == "bundle.json"
            || name_str == "key.pem"
            || name_str.starts_with(".bundle.json.tmp-")
            || name_str.starts_with(".key.pem.tmp-")
        {
            zero_wipe_and_remove_file(&entry.path());
        }
    }
}
