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

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use instant_acme::AccountCredentials;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::ns1::{ClockFn, random_bytes, system_unix_secs};
use crate::{AcmeError, AcmeProvider, Result};

/// Stale-lock takeover threshold for the NFS/SMB `O_CREAT | O_EXCL` fallback (5 minutes).
pub const STALE_LOCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Default exponential retry backoff schedule persisted in `retry.json` (seconds).
pub const DEFAULT_RETRY_BACKOFF_SECS: &[u64] = &[
    5,
    15,
    45,
    2 * 60,
    5 * 60,
    15 * 60,
    30 * 60,
    60 * 60,
];

const EPHEMERAL_FS_TYPES: &[&str] = &["tmpfs", "ramfs", "zram"];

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

/// Optional test/injection hook controlling how `flock` behaves (for deterministic
/// NFS/SMB `ENOLCK` / `EOPNOTSUPP` testing on local filesystems).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockMode {
    /// Use `std::fs::File::try_lock()` and automatically fall back to `O_CREAT | O_EXCL`
    /// if the OS reports `ENOLCK` / `EOPNOTSUPP` / `Unsupported`.
    #[default]
    Auto,
    /// Simulate `ENOLCK` / `EOPNOTSUPP` from `File::try_lock()` so the `O_CREAT | O_EXCL`
    /// fallback path is always exercised.
    ForceExclusiveFallback,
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

/// Persisted certificate metadata (`certs/<fqdn>/meta.json`).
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

/// Persisted certificate bundle (`cert.pem`, `key.pem`, `meta.json`).
#[derive(Clone, PartialEq, Eq)]
pub struct StoredCertificate {
    pub cert_pem: String,
    pub key_pem: String,
    pub meta: CertMetadata,
}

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
}

/// On-disk `retry.json` schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryStateFile {
    #[serde(default)]
    pub entries: BTreeMap<String, RetryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExclusiveLockPayload {
    pid: u32,
    acquired_at_unix: i64,
    owner_nonce: String,
}

/// Active lock guard held for a storage key (either OS `flock` or atomic `O_CREAT | O_EXCL` file).
pub struct StorageLockGuard {
    kind: LockGuardKind,
}

enum LockGuardKind {
    Flock {
        file: File,
        path: PathBuf,
    },
    ExclusiveFile {
        path: PathBuf,
        owner_nonce: String,
    },
}

impl fmt::Debug for StorageLockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            LockGuardKind::Flock { path, .. } => f
                .debug_struct("StorageLockGuard")
                .field("mode", &"flock")
                .field("path", path)
                .finish(),
            LockGuardKind::ExclusiveFile { path, .. } => f
                .debug_struct("StorageLockGuard")
                .field("mode", &"exclusive_file")
                .field("path", path)
                .finish(),
        }
    }
}

impl StorageLockGuard {
    /// Returns `true` if this lock was acquired via the NFS/SMB `O_CREAT | O_EXCL` fallback.
    pub fn is_exclusive_file_fallback(&self) -> bool {
        matches!(self.kind, LockGuardKind::ExclusiveFile { .. })
    }
}

impl Drop for StorageLockGuard {
    fn drop(&mut self) {
        match &self.kind {
            LockGuardKind::Flock { file, .. } => {
                let _ = file.unlock();
            }
            LockGuardKind::ExclusiveFile { path, owner_nonce } => {
                // Only remove the lockfile if we are still its owner; a slow holder
                // whose stale lock was taken over after 5 minutes must never unlink
                // the new owner's lockfile.
                if let Ok(raw) = fs::read(path)
                    && let Ok(payload) = serde_json::from_slice::<ExclusiveLockPayload>(&raw)
                    && payload.owner_nonce == *owner_nonce
                {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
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
            AcmeError::Storage(format!("corrupt metadata file {}: {e}", meta_path.display()))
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

    /// Acquires a non-blocking exclusive lock for `key` using safe Rust `File::try_lock()`.
    ///
    /// If the underlying filesystem does not support `flock` (`ENOLCK`, `EOPNOTSUPP`,
    /// `ENOSYS`, or `ErrorKind::Unsupported`, typical on NFS/SMB mounts), transparently
    /// falls back to an atomic `O_CREAT | O_EXCL` lockfile with 5-minute stale-lock takeover.
    pub fn try_lock(&self, key: &str) -> Result<StorageLockGuard> {
        validate_storage_segment(key)?;
        let locks_dir = self.root_dir.join("locks");
        ensure_dir_0700(&locks_dir)?;

        if self.lock_mode == LockMode::Auto {
            let flock_path = locks_dir.join(format!("{key}.lock"));
            let file = open_lock_file_0600(&flock_path)?;
            match file.try_lock() {
                Ok(()) => {
                    return Ok(StorageLockGuard {
                        kind: LockGuardKind::Flock {
                            file,
                            path: flock_path,
                        },
                    });
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(AcmeError::Storage(format!(
                        "lock {key:?} is already held by another process"
                    )));
                }
                Err(TryLockError::Error(err)) if is_lock_unsupported(&err) => {
                    warn!(
                        key = %key,
                        error = %err,
                        "OS file locking unsupported on storage filesystem; falling back to atomic O_CREAT|O_EXCL lockfile"
                    );
                }
                Err(TryLockError::Error(err)) => {
                    return Err(AcmeError::Io(err));
                }
            }
        }

        self.acquire_exclusive_lockfile(&locks_dir, key)
    }

    fn acquire_exclusive_lockfile(&self, locks_dir: &Path, key: &str) -> Result<StorageLockGuard> {
        let lock_path = locks_dir.join(format!("{key}.excl.lock"));
        let reclaim_gate_path = locks_dir.join(format!("{key}.excl.reclaim"));
        let owner_nonce = hex::encode(random_bytes(16)?);
        let stale_secs = i64::try_from(self.stale_lock_timeout.as_secs()).unwrap_or(300);

        for attempt in 0..3 {
            let now = (self.clock)();
            match create_and_write_exclusive_lock(&lock_path, now, &owner_nonce) {
                Ok(guard) => return Ok(guard),
                Err(ExclusiveCreateError::AlreadyExists) => {
                    match inspect_lockfile_staleness(&lock_path, now, stale_secs) {
                        LockfileStatus::NotFound => continue,
                        LockfileStatus::Fresh => {
                            return Err(AcmeError::Storage(format!(
                                "exclusive lockfile for {key:?} is already held"
                            )));
                        }
                        LockfileStatus::Stale { .. } => {
                            if attempt == 2 {
                                break;
                            }
                            let Some(_reclaim_gate) = self.try_acquire_reclaim_gate(
                                locks_dir,
                                key,
                                &reclaim_gate_path,
                                now,
                                stale_secs,
                            )?
                            else {
                                return Err(AcmeError::Storage(format!(
                                    "exclusive lockfile for {key:?} is already held"
                                )));
                            };

                            // Re-inspect under the reclaim gate to read the stale owner_nonce
                            // and confirm no fresh holder took over concurrently.
                            let expected_nonce =
                                match inspect_lockfile_staleness(&lock_path, now, stale_secs) {
                                    LockfileStatus::NotFound => continue,
                                    LockfileStatus::Fresh => {
                                        return Err(AcmeError::Storage(format!(
                                            "exclusive lockfile for {key:?} is already held"
                                        )));
                                    }
                                    LockfileStatus::Stale { owner_nonce } => owner_nonce,
                                };

                            let reclaim_nonce = hex::encode(random_bytes(8)?);
                            let unique_reclaim_path = locks_dir.join(format!(
                                ".{key}.reclaim-{}-{reclaim_nonce}",
                                std::process::id()
                            ));

                            // Atomically rename the stale lockfile to a unique reclaim path
                            // (never raw-unlink `&lock_path`), verify `owner_nonce` inside the
                            // moved file, and only then unlink `unique_reclaim_path`.
                            match fs::rename(&lock_path, &unique_reclaim_path) {
                                Ok(()) => {}
                                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                                Err(err) => return Err(AcmeError::Io(err)),
                            }

                            if !verify_reclaimed_lockfile(
                                &unique_reclaim_path,
                                expected_nonce.as_deref(),
                                now,
                                stale_secs,
                            ) {
                                restore_reclaimed_lockfile(&unique_reclaim_path, &lock_path);
                                return Err(AcmeError::Storage(format!(
                                    "exclusive lockfile for {key:?} is already held"
                                )));
                            }

                            warn!(
                                key = %key,
                                path = %lock_path.display(),
                                stale_timeout_secs = stale_secs,
                                "taking over stale exclusive ACME lockfile"
                            );
                            let _ = fs::remove_file(&unique_reclaim_path);

                            match create_and_write_exclusive_lock(&lock_path, now, &owner_nonce) {
                                Ok(guard) => return Ok(guard),
                                Err(ExclusiveCreateError::AlreadyExists) => {
                                    return Err(AcmeError::Storage(format!(
                                        "exclusive lockfile for {key:?} is already held"
                                    )));
                                }
                                Err(ExclusiveCreateError::Other(err)) => return Err(err),
                            }
                        }
                    }
                }
                Err(ExclusiveCreateError::Other(err)) => return Err(err),
            }
        }

        Err(AcmeError::Storage(format!(
            "failed to acquire exclusive lockfile for {key:?}"
        )))
    }

    fn try_acquire_reclaim_gate(
        &self,
        locks_dir: &Path,
        key: &str,
        gate_path: &Path,
        now_unix: i64,
        stale_secs: i64,
    ) -> Result<Option<StorageLockGuard>> {
        let gate_nonce = hex::encode(random_bytes(16)?);
        for attempt in 0..2 {
            match create_and_write_exclusive_lock(gate_path, now_unix, &gate_nonce) {
                Ok(guard) => return Ok(Some(guard)),
                Err(ExclusiveCreateError::AlreadyExists) => {
                    match inspect_lockfile_staleness(gate_path, now_unix, stale_secs) {
                        LockfileStatus::NotFound => continue,
                        LockfileStatus::Fresh => return Ok(None),
                        LockfileStatus::Stale { owner_nonce } => {
                            if attempt > 0 {
                                return Ok(None);
                            }
                            let trash_nonce = hex::encode(random_bytes(8)?);
                            let trash_path = locks_dir.join(format!(
                                ".{key}.reclaim-gate-{}-{trash_nonce}",
                                std::process::id()
                            ));
                            match fs::rename(gate_path, &trash_path) {
                                Ok(()) => {
                                    if verify_reclaimed_lockfile(
                                        &trash_path,
                                        owner_nonce.as_deref(),
                                        now_unix,
                                        stale_secs,
                                    ) {
                                        let _ = fs::remove_file(&trash_path);
                                    } else {
                                        restore_reclaimed_lockfile(&trash_path, gate_path);
                                        return Ok(None);
                                    }
                                }
                                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                                Err(err) => return Err(AcmeError::Io(err)),
                            }
                        }
                    }
                }
                Err(ExclusiveCreateError::Other(err)) => return Err(err),
            }
        }
        Ok(None)
    }
}

enum ExclusiveCreateError {
    AlreadyExists,
    Other(AcmeError),
}

fn create_and_write_exclusive_lock(
    lock_path: &Path,
    now_unix: i64,
    owner_nonce: &str,
) -> std::result::Result<StorageLockGuard, ExclusiveCreateError> {
    match create_new_0600(lock_path) {
        Ok(mut file) => {
            let payload = ExclusiveLockPayload {
                pid: std::process::id(),
                acquired_at_unix: now_unix,
                owner_nonce: owner_nonce.to_owned(),
            };
            let bytes = serde_json::to_vec(&payload).map_err(|e| {
                ExclusiveCreateError::Other(AcmeError::Storage(format!(
                    "failed to serialize lockfile payload: {e}"
                )))
            })?;
            if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
                let _ = fs::remove_file(lock_path);
                return Err(ExclusiveCreateError::Other(AcmeError::Io(err)));
            }
            Ok(StorageLockGuard {
                kind: LockGuardKind::ExclusiveFile {
                    path: lock_path.to_path_buf(),
                    owner_nonce: owner_nonce.to_owned(),
                },
            })
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            Err(ExclusiveCreateError::AlreadyExists)
        }
        Err(e) => Err(ExclusiveCreateError::Other(AcmeError::Io(e))),
    }
}

enum LockfileStatus {
    NotFound,
    Fresh,
    Stale { owner_nonce: Option<String> },
}

fn inspect_lockfile_staleness(lock_path: &Path, now_unix: i64, stale_secs: i64) -> LockfileStatus {
    let raw = match fs::read(lock_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return LockfileStatus::NotFound,
        Err(_) => return LockfileStatus::Fresh,
    };

    if let Ok(payload) = serde_json::from_slice::<ExclusiveLockPayload>(&raw) {
        if now_unix.saturating_sub(payload.acquired_at_unix) >= stale_secs {
            return LockfileStatus::Stale {
                owner_nonce: Some(payload.owner_nonce),
            };
        }
        return LockfileStatus::Fresh;
    }

    // Fall back to filesystem mtime if payload was not yet written or unreadable;
    // treat brand-new empty files as fresh (not stale).
    if let Ok(meta) = fs::metadata(lock_path)
        && let Ok(modified) = meta.modified()
        && let Ok(mod_dur) = modified.duration_since(UNIX_EPOCH)
    {
        let mod_unix = i64::try_from(mod_dur.as_secs()).unwrap_or(0);
        if now_unix.saturating_sub(mod_unix) >= stale_secs {
            return LockfileStatus::Stale { owner_nonce: None };
        }
    }
    LockfileStatus::Fresh
}

fn verify_reclaimed_lockfile(
    reclaimed_path: &Path,
    expected_nonce: Option<&str>,
    now_unix: i64,
    stale_secs: i64,
) -> bool {
    let Ok(raw) = fs::read(reclaimed_path) else {
        return false;
    };
    match expected_nonce {
        Some(expected) => serde_json::from_slice::<ExclusiveLockPayload>(&raw)
            .is_ok_and(|payload| payload.owner_nonce == expected),
        None => {
            if let Ok(payload) = serde_json::from_slice::<ExclusiveLockPayload>(&raw) {
                return now_unix.saturating_sub(payload.acquired_at_unix) >= stale_secs;
            }
            true
        }
    }
}

fn restore_reclaimed_lockfile(reclaimed_path: &Path, lock_path: &Path) {
    match fs::hard_link(reclaimed_path, lock_path) {
        Ok(()) => {
            let _ = fs::remove_file(reclaimed_path);
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(reclaimed_path);
        }
        Err(_) => {
            if !lock_path.exists() {
                let _ = fs::rename(reclaimed_path, lock_path);
            } else {
                let _ = fs::remove_file(reclaimed_path);
            }
        }
    }
}

/// Detects whether an `io::Error` from `File::try_lock()` represents an unsupported
/// filesystem lock error (`ENOLCK`, `EOPNOTSUPP`, `ENOSYS`, `ErrorKind::Unsupported`).
pub fn is_lock_unsupported(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    match err.raw_os_error() {
        #[cfg(target_os = "linux")]
        Some(37 | 38 | 95) => true, // ENOLCK=37, ENOSYS=38, EOPNOTSUPP/ENOTSUP=95
        #[cfg(target_os = "macos")]
        Some(45 | 77 | 78) => true, // EOPNOTSUPP/ENOTSUP=45, ENOLCK=77, ENOSYS=78
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
        Some(45 | 77 | 78 | 37 | 38 | 95) => true,
        _ => false,
    }
}

/// Checks whether `path` resides on an ephemeral filesystem (`tmpfs`/`ramfs`).
///
/// On Linux, reads `/proc/self/mountinfo` (or `/proc/mounts`) in pure safe Rust.
pub fn check_ephemeral_storage(path: &Path) -> StoragePersistenceStatus {
    let resolved = resolve_existing_ancestor(path);
    #[cfg(target_os = "linux")]
    {
        if let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") {
            return detect_ephemeral_from_mountinfo(&resolved, &mounts);
        }
        if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
            return detect_ephemeral_from_proc_mounts(&resolved, &mounts);
        }
    }
    let _ = resolved;
    StoragePersistenceStatus {
        is_ephemeral: false,
        fs_type: None,
        mount_point: None,
    }
}

/// Pure parser for Linux `/proc/self/mountinfo` matching the longest mount prefix for `path`.
pub fn detect_ephemeral_from_mountinfo(path: &Path, mountinfo: &str) -> StoragePersistenceStatus {
    let mut best: Option<(usize, PathBuf, String)> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 5 || right_fields.is_empty() {
            continue;
        }
        let mount_point = PathBuf::from(unescape_mount_path(left_fields[4]));
        let fs_type = right_fields[0].to_owned();
        if path.starts_with(&mount_point) {
            let score = mount_point.as_os_str().len();
            if best.as_ref().is_none_or(|(best_len, _, _)| score >= *best_len) {
                best = Some((score, mount_point, fs_type));
            }
        }
    }

    match best {
        Some((_, mount_point, fs_type)) => StoragePersistenceStatus {
            is_ephemeral: EPHEMERAL_FS_TYPES.contains(&fs_type.as_str()),
            fs_type: Some(fs_type),
            mount_point: Some(mount_point),
        },
        None => StoragePersistenceStatus {
            is_ephemeral: false,
            fs_type: None,
            mount_point: None,
        },
    }
}

/// Pure parser for Linux `/proc/mounts` matching the longest mount prefix for `path`.
pub fn detect_ephemeral_from_proc_mounts(path: &Path, proc_mounts: &str) -> StoragePersistenceStatus {
    let mut best: Option<(usize, PathBuf, String)> = None;
    for line in proc_mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let mount_point = PathBuf::from(unescape_mount_path(fields[1]));
        let fs_type = fields[2].to_owned();
        if path.starts_with(&mount_point) {
            let score = mount_point.as_os_str().len();
            if best.as_ref().is_none_or(|(best_len, _, _)| score >= *best_len) {
                best = Some((score, mount_point, fs_type));
            }
        }
    }

    match best {
        Some((_, mount_point, fs_type)) => StoragePersistenceStatus {
            is_ephemeral: EPHEMERAL_FS_TYPES.contains(&fs_type.as_str()),
            fs_type: Some(fs_type),
            mount_point: Some(mount_point),
        },
        None => StoragePersistenceStatus {
            is_ephemeral: false,
            fs_type: None,
            mount_point: None,
        },
    }
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn resolve_existing_ancestor(path: &Path) -> PathBuf {
    let mut cur = path;
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            if cur == path {
                return canon;
            }
            if let Ok(rel) = path.strip_prefix(cur) {
                return canon.join(rel);
            }
            return canon;
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => return path.to_path_buf(),
        }
    }
}

/// Atomically writes `data` to `target` using `write-temp + fsync + rename` with
/// `0600` permissions on Unix.
pub fn atomic_write_file(target: &Path, data: &[u8]) -> Result<()> {
    let parent = target.parent().ok_or_else(|| {
        AcmeError::Storage(format!("target path {} has no parent directory", target.display()))
    })?;
    ensure_dir_0700(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AcmeError::Storage(format!("invalid filename for {}", target.display())))?;
    let nonce = hex::encode(random_bytes(8)?);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut file = create_new_0600(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        drop(file);
        fs::rename(&tmp_path, target)?;
        // Best-effort parent directory fsync for crash-safe rename durability.
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AcmeError::Io(err));
    }
    Ok(())
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn create_new_0600(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
}

fn open_lock_file_0600(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
}

fn validate_storage_segment(segment: &str) -> Result<()> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('\0')
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(AcmeError::Storage(format!(
            "invalid storage path segment {segment:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = hex::encode(random_bytes(6).unwrap());
        let dir = std::env::temp_dir().join(format!("hogman-acme-test-{name}-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_write_sets_0600_and_persists_certs_and_retry() {
        let dir = temp_dir("atomic");
        let storage = AcmeStorage::open(&dir).unwrap();

        let stored = StoredCertificate {
            cert_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n".into(),
            meta: CertMetadata {
                fqdn: "app--pen.hogmanpens.example".into(),
                provider: AcmeProvider::LetsEncrypt,
                ca_directory_url: "https://acme.example/directory".into(),
                account_id: "https://acme.example/acct/1".into(),
                ari_cert_id: Some("wP_u.AMr-".into()),
                not_before_unix: 1000,
                not_after_unix: 9000,
                issued_at_unix: 1000,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_explanation_url: None,
            },
        };

        storage.save_cert(&stored).unwrap();
        let loaded = storage.load_cert("app--pen.hogmanpens.example").unwrap().unwrap();
        assert_eq!(loaded, stored);

        #[cfg(unix)]
        {
            for rel in ["cert.pem", "key.pem", "meta.json"] {
                let p = storage
                    .cert_dir("app--pen.hogmanpens.example")
                    .unwrap()
                    .join(rel);
                let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "expected 0600 on {rel}");
            }
        }

        // Test exponential retry backoff persistence across reload
        let e1 = storage
            .record_failure("app--pen.hogmanpens.example", "temporary error", None)
            .unwrap();
        assert_eq!(e1.failures, 1);
        let e2 = storage
            .record_failure("app--pen.hogmanpens.example", "temporary error 2", None)
            .unwrap();
        assert_eq!(e2.failures, 2);

        let reopened = AcmeStorage::open(&dir).unwrap();
        let retry_file = reopened.load_retry_state().unwrap();
        assert_eq!(
            retry_file.entries["app--pen.hogmanpens.example"].failures,
            2
        );
        reopened.clear_retry("app--pen.hogmanpens.example").unwrap();
        assert!(reopened.load_retry_state().unwrap().entries.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flock_and_nfs_exclusive_fallback_with_five_minute_stale_takeover() {
        let dir = temp_dir("locks");
        let now = Arc::new(AtomicI64::new(1_750_000_000));
        let now_clone = Arc::clone(&now);
        let clock: ClockFn = Arc::new(move || now_clone.load(Ordering::SeqCst));

        // 1. Standard Rust safe File::try_lock() prevents concurrent lock acquisition
        let storage_flock = AcmeStorage::open_with_options(
            &dir,
            LockMode::Auto,
            STALE_LOCK_TIMEOUT,
            Arc::clone(&clock),
            None,
        )
        .unwrap();
        let guard = storage_flock.try_lock("app--pen.hogmanpens.example").unwrap();
        assert!(!guard.is_exclusive_file_fallback());
        assert!(storage_flock.try_lock("app--pen.hogmanpens.example").is_err());
        drop(guard);
        let guard2 = storage_flock.try_lock("app--pen.hogmanpens.example").unwrap();
        drop(guard2);

        // 2. Simulated NFS/SMB ENOLCK/EOPNOTSUPP -> O_CREAT|O_EXCL fallback + 5-min stale takeover
        let storage_nfs = AcmeStorage::open_with_options(
            &dir,
            LockMode::ForceExclusiveFallback,
            STALE_LOCK_TIMEOUT,
            Arc::clone(&clock),
            None,
        )
        .unwrap();
        let g1 = storage_nfs.try_lock("share-lock").unwrap();
        assert!(g1.is_exclusive_file_fallback());

        // Still fresh at +299s -> must NOT take over!
        now.fetch_add(299, Ordering::SeqCst);
        assert!(storage_nfs.try_lock("share-lock").is_err());

        // At +300s (5 minutes) -> stale lock takeover succeeds!
        now.fetch_add(1, Ordering::SeqCst);
        let g2 = storage_nfs.try_lock("share-lock").unwrap();
        assert!(g2.is_exclusive_file_fallback());

        // Dropping the old timed-out guard g1 must NOT unlink g2's live lockfile!
        drop(g1);
        assert!(
            storage_nfs.try_lock("share-lock").is_err(),
            "old guard drop must not delete new owner's lockfile"
        );

        // Dropping g2 releases the lock cleanly
        drop(g2);
        let g3 = storage_nfs.try_lock("share-lock").unwrap();
        drop(g3);

        // Verify ENOLCK / EOPNOTSUPP classifier
        assert!(is_lock_unsupported(&io::Error::from(io::ErrorKind::Unsupported)));
        #[cfg(target_os = "macos")]
        {
            assert!(is_lock_unsupported(&io::Error::from_raw_os_error(77))); // ENOLCK
            assert!(is_lock_unsupported(&io::Error::from_raw_os_error(45))); // EOPNOTSUPP
        }
        #[cfg(target_os = "linux")]
        {
            assert!(is_lock_unsupported(&io::Error::from_raw_os_error(37))); // ENOLCK
            assert!(is_lock_unsupported(&io::Error::from_raw_os_error(95))); // EOPNOTSUPP
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ephemeral_tmpfs_detection_parses_mountinfo_and_proc_mounts() {
        let mountinfo = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
48 22 0:41 / /var/lib/hogman rw,nosuid,nodev - tmpfs tmpfs rw,size=65536k
";
        let status = detect_ephemeral_from_mountinfo(Path::new("/var/lib/hogman/acme"), mountinfo);
        assert!(status.is_ephemeral);
        assert_eq!(status.fs_type.as_deref(), Some("tmpfs"));
        assert_eq!(status.mount_point.as_deref(), Some(Path::new("/var/lib/hogman")));

        let persistent = detect_ephemeral_from_mountinfo(Path::new("/srv/hogman/acme"), mountinfo);
        assert!(!persistent.is_ephemeral);
        assert_eq!(persistent.fs_type.as_deref(), Some("ext4"));

        let proc_mounts = "\
/dev/sda1 / ext4 rw,relatime 0 0
tmpfs /var/lib/hogman tmpfs rw,nosuid 0 0
";
        let status2 = detect_ephemeral_from_proc_mounts(Path::new("/var/lib/hogman/acme"), proc_mounts);
        assert!(status2.is_ephemeral);
        assert_eq!(status2.fs_type.as_deref(), Some("tmpfs"));
    }

    #[test]
    fn gc_deleted_shares_removes_stale_certs_and_retries_but_keeps_accounts() {
        let dir = temp_dir("gc");
        let storage = AcmeStorage::open(&dir).unwrap();

        for fqdn in [
            "keep--pen.hogmanpens.example",
            "gone1--pen.hogmanpens.example",
            "gone2--pen.hogmanpens.example",
        ] {
            storage
                .save_cert(&StoredCertificate {
                    cert_pem: "CERT".into(),
                    key_pem: "KEY".into(),
                    meta: CertMetadata {
                        fqdn: fqdn.into(),
                        provider: AcmeProvider::LetsEncrypt,
                        ca_directory_url: "https://acme.example/directory".into(),
                        account_id: "https://acme.example/acct/1".into(),
                        ari_cert_id: None,
                        not_before_unix: 100,
                        not_after_unix: 200,
                        issued_at_unix: 100,
                        ari_next_check_unix: None,
                        ari_window_start_unix: None,
                        ari_window_end_unix: None,
                        ari_selected_renew_unix: None,
                        ari_explanation_url: None,
                    },
                })
                .unwrap();
            storage.record_failure(fqdn, "err", None).unwrap();
        }

        // Write a dummy account file to ensure GC never touches shared accounts.
        atomic_write_file(&storage.account_path(AcmeProvider::LetsEncrypt), b"{}").unwrap();

        let active: HashSet<String> = ["keep--pen.hogmanpens.example".to_owned()].into();
        let removed = storage.gc_deleted_shares(&active).unwrap();
        assert_eq!(
            removed,
            vec![
                "gone1--pen.hogmanpens.example".to_owned(),
                "gone2--pen.hogmanpens.example".to_owned(),
            ]
        );
        assert!(storage.load_cert("keep--pen.hogmanpens.example").unwrap().is_some());
        assert!(storage.load_cert("gone1--pen.hogmanpens.example").unwrap().is_none());
        assert!(storage.load_cert("gone2--pen.hogmanpens.example").unwrap().is_none());
        assert!(storage.account_path(AcmeProvider::LetsEncrypt).exists());

        let retries = storage.load_retry_state().unwrap();
        assert_eq!(retries.entries.len(), 1);
        assert!(retries.entries.contains_key("keep--pen.hogmanpens.example"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_stale_exclusive_lockfile_reclaim_never_allows_two_holders() {
        use std::sync::Barrier;
        use std::sync::atomic::AtomicUsize;

        let dir = temp_dir("stale-race");
        let now = Arc::new(AtomicI64::new(1_750_000_000));
        let now_clone = Arc::clone(&now);
        let clock: ClockFn = Arc::new(move || now_clone.load(Ordering::SeqCst));

        let storage = AcmeStorage::open_with_options(
            &dir,
            LockMode::ForceExclusiveFallback,
            STALE_LOCK_TIMEOUT,
            clock,
            None,
        )
        .unwrap();

        const CONTENDERS: usize = 8;
        const ROUNDS: usize = 20;

        for _round in 0..ROUNDS {
            // Seed a lockfile and simulate a crashed holder by forgetting its guard
            // and advancing the clock past STALE_LOCK_TIMEOUT.
            let abandoned = storage.try_lock("contended-share").unwrap();
            std::mem::forget(abandoned);
            now.fetch_add(STALE_LOCK_TIMEOUT.as_secs() as i64 + 1, Ordering::SeqCst);

            let start_barrier = Arc::new(Barrier::new(CONTENDERS));
            let done_barrier = Arc::new(Barrier::new(CONTENDERS));
            let active_in_cs = Arc::new(AtomicUsize::new(0));
            let winners = Arc::new(AtomicUsize::new(0));

            std::thread::scope(|s| {
                for _ in 0..CONTENDERS {
                    let st = storage.clone();
                    let sb = Arc::clone(&start_barrier);
                    let db = Arc::clone(&done_barrier);
                    let active = Arc::clone(&active_in_cs);
                    let wins = Arc::clone(&winners);
                    s.spawn(move || {
                        sb.wait();
                        let acquired = st.try_lock("contended-share");
                        if let Ok(_guard) = acquired {
                            let prev = active.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(prev, 0, "two contending reclaimers entered critical section!");
                            wins.fetch_add(1, Ordering::SeqCst);
                            // Keep holding the lock while every other contender finishes trying.
                            std::thread::sleep(Duration::from_millis(2));
                            db.wait();
                            assert_eq!(active.fetch_sub(1, Ordering::SeqCst), 1);
                            // `_guard` drops here, cleanly releasing the lockfile.
                        } else {
                            db.wait();
                        }
                    });
                }
            });

            assert_eq!(
                winners.load(Ordering::SeqCst),
                1,
                "exactly one contender must win each stale takeover round"
            );
            assert_eq!(active_in_cs.load(Ordering::SeqCst), 0);

            // Confirm no leaked lockfiles or reclaim artifacts remain in `locks/`.
            let stray: Vec<_> = fs::read_dir(dir.join("locks"))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                stray.is_empty(),
                "expected clean locks/ dir after guard drop, found {stray:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
