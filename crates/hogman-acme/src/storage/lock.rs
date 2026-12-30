use std::fmt;
use std::fs::{File, TryLockError};
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::AcmeStorage;
use super::fs_helpers::{ensure_dir_0700, open_lock_file_0600, validate_storage_segment};
use crate::{AcmeError, Result};

/// Active OS file lock guard (`std::fs::File::try_lock`) held for a storage key.
pub struct StorageLockGuard {
    key: String,
    file: File,
    path: PathBuf,
}

impl fmt::Debug for StorageLockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageLockGuard")
            .field("key", &self.key)
            .field("path", &self.path)
            .finish()
    }
}

impl StorageLockGuard {
    pub(crate) fn key(&self) -> &str {
        &self.key
    }
}

impl Drop for StorageLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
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

        let lock_path = locks_dir.join(format!("{key}.lock"));
        let file = open_lock_file_0600(&lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(StorageLockGuard {
                key: key.to_owned(),
                file,
                path: lock_path,
            }),
            Err(TryLockError::WouldBlock) => Err(LockAttemptError::Contended(format!(
                "lock {key:?} is already held by another process"
            ))),
            Err(TryLockError::Error(err)) => Err(LockAttemptError::Fatal(AcmeError::Io(err))),
        }
    }
}
