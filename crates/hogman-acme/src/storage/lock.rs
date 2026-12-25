use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::warn;

use super::AcmeStorage;
use super::fs_helpers::{
    MAX_LOCK_FILE_BYTES, create_new_0600, ensure_dir_0700, open_lock_file_0600,
    read_private_file_0600, validate_storage_segment,
};
use crate::ns1::random_bytes;
use crate::{AcmeError, Result};

/// Stale-lock takeover threshold for the NFS/SMB `O_CREAT | O_EXCL` fallback (5 minutes).
pub const STALE_LOCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);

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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExclusiveLockPayload {
    pid: u32,
    acquired_at_unix: i64,
    owner_nonce: String,
}

/// Active lock guard held for a storage key (either OS `flock` or atomic `O_CREAT | O_EXCL` file).
pub struct StorageLockGuard {
    key: String,
    kind: LockGuardKind,
}

enum LockGuardKind {
    Flock { file: File, path: PathBuf },
    ExclusiveFile { path: PathBuf, owner_nonce: String },
}

impl fmt::Debug for StorageLockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            LockGuardKind::Flock { path, .. } => f
                .debug_struct("StorageLockGuard")
                .field("key", &self.key)
                .field("mode", &"flock")
                .field("path", path)
                .finish(),
            LockGuardKind::ExclusiveFile { path, .. } => f
                .debug_struct("StorageLockGuard")
                .field("key", &self.key)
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

    pub(crate) fn key(&self) -> &str {
        &self.key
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
                if let Ok(Some(raw)) = read_private_file_0600(path, MAX_LOCK_FILE_BYTES)
                    && let Ok(payload) = serde_json::from_slice::<ExclusiveLockPayload>(&raw)
                    && payload.owner_nonce == *owner_nonce
                {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
}

pub(super) enum LockAttemptError {
    Contended(String),
    Fatal(AcmeError),
}

impl From<AcmeError> for LockAttemptError {
    fn from(err: AcmeError) -> Self {
        Self::Fatal(err)
    }
}

impl From<io::Error> for LockAttemptError {
    fn from(err: io::Error) -> Self {
        Self::Fatal(AcmeError::Io(err))
    }
}

impl LockAttemptError {
    pub(super) fn into_acme_error(self) -> AcmeError {
        match self {
            Self::Contended(msg) => AcmeError::Storage(msg),
            Self::Fatal(err) => err,
        }
    }
}

impl AcmeStorage {
    /// Acquires a non-blocking exclusive lock for `key` using safe Rust `File::try_lock()`.
    ///
    /// If the underlying filesystem does not support `flock` (`ENOLCK`, `EOPNOTSUPP`,
    /// `ENOSYS`, or `ErrorKind::Unsupported`, typical on NFS/SMB mounts), transparently
    /// falls back to an atomic `O_CREAT | O_EXCL` lockfile with 5-minute stale-lock takeover.
    pub fn try_lock(&self, key: &str) -> Result<StorageLockGuard> {
        self.try_lock_inner(key)
            .map_err(LockAttemptError::into_acme_error)
    }

    /// Acquires an exclusive lock for `key`, retrying with bounded backoff up to `timeout`
    /// when another thread/process momentarily holds the lock. Fatal filesystem/security
    /// errors fail immediately without retrying.
    pub(super) fn lock_with_timeout(
        &self,
        key: &str,
        timeout: Duration,
    ) -> Result<StorageLockGuard> {
        let deadline = Instant::now() + timeout;
        let mut delay = Duration::from_millis(2);
        let max_delay = Duration::from_millis(25);
        loop {
            match self.try_lock_inner(key) {
                Ok(guard) => return Ok(guard),
                Err(LockAttemptError::Fatal(err)) => return Err(err),
                Err(LockAttemptError::Contended(msg)) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(AcmeError::Storage(msg));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(delay.min(remaining));
                    delay = (delay * 2).min(max_delay);
                }
            }
        }
    }

    pub(super) fn try_lock_inner(
        &self,
        key: &str,
    ) -> std::result::Result<StorageLockGuard, LockAttemptError> {
        validate_storage_segment(key)?;
        let locks_dir = self.root_dir.join("locks");
        ensure_dir_0700(&locks_dir)?;

        if self.lock_mode == LockMode::Auto {
            let flock_path = locks_dir.join(format!("{key}.lock"));
            let file = open_lock_file_0600(&flock_path)?;
            match file.try_lock() {
                Ok(()) => {
                    return Ok(StorageLockGuard {
                        key: key.to_owned(),
                        kind: LockGuardKind::Flock {
                            file,
                            path: flock_path,
                        },
                    });
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(LockAttemptError::Contended(format!(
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
                    return Err(LockAttemptError::Fatal(AcmeError::Io(err)));
                }
            }
        }

        self.acquire_exclusive_lockfile(&locks_dir, key)
    }

    fn acquire_exclusive_lockfile(
        &self,
        locks_dir: &Path,
        key: &str,
    ) -> std::result::Result<StorageLockGuard, LockAttemptError> {
        let lock_path = locks_dir.join(format!("{key}.excl.lock"));
        let reclaim_gate_path = locks_dir.join(format!("{key}.excl.reclaim"));
        let owner_nonce = hex::encode(random_bytes(16)?);
        let stale_secs = i64::try_from(self.stale_lock_timeout.as_secs()).unwrap_or(300);

        for attempt in 0..3 {
            let now = (self.clock)();
            match create_and_write_exclusive_lock(key, &lock_path, now, &owner_nonce) {
                Ok(guard) => return Ok(guard),
                Err(ExclusiveCreateError::AlreadyExists) => {
                    match inspect_lockfile_staleness(&lock_path, now, stale_secs) {
                        LockfileStatus::NotFound => continue,
                        LockfileStatus::Fresh => {
                            return Err(LockAttemptError::Contended(format!(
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
                                return Err(LockAttemptError::Contended(format!(
                                    "exclusive lockfile for {key:?} is already held"
                                )));
                            };

                            // Re-inspect under the reclaim gate to read the stale owner_nonce
                            // and confirm no fresh holder took over concurrently.
                            let expected_nonce =
                                match inspect_lockfile_staleness(&lock_path, now, stale_secs) {
                                    LockfileStatus::NotFound => continue,
                                    LockfileStatus::Fresh => {
                                        return Err(LockAttemptError::Contended(format!(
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
                                Err(err) => {
                                    return Err(LockAttemptError::Fatal(AcmeError::Io(err)));
                                }
                            }

                            if !verify_reclaimed_lockfile(
                                &unique_reclaim_path,
                                expected_nonce.as_deref(),
                                now,
                                stale_secs,
                            ) {
                                restore_reclaimed_lockfile(&unique_reclaim_path, &lock_path);
                                return Err(LockAttemptError::Contended(format!(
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

                            match create_and_write_exclusive_lock(
                                key,
                                &lock_path,
                                now,
                                &owner_nonce,
                            ) {
                                Ok(guard) => return Ok(guard),
                                Err(ExclusiveCreateError::AlreadyExists) => {
                                    return Err(LockAttemptError::Contended(format!(
                                        "exclusive lockfile for {key:?} is already held"
                                    )));
                                }
                                Err(ExclusiveCreateError::Other(err)) => {
                                    return Err(LockAttemptError::Fatal(err));
                                }
                            }
                        }
                    }
                }
                Err(ExclusiveCreateError::Other(err)) => return Err(LockAttemptError::Fatal(err)),
            }
        }

        Err(LockAttemptError::Contended(format!(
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
            match create_and_write_exclusive_lock(key, gate_path, now_unix, &gate_nonce) {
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
    key: &str,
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
                key: key.to_owned(),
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
    let raw = match read_private_file_0600(lock_path, MAX_LOCK_FILE_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return LockfileStatus::NotFound,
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
    if let Ok(meta) = fs::symlink_metadata(lock_path)
        && !meta.file_type().is_symlink()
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
    let Ok(Some(raw)) = read_private_file_0600(reclaimed_path, MAX_LOCK_FILE_BYTES) else {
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
