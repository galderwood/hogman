//! Cross-process OS advisory lockfile coordination for concurrent `hogman receive` limits
//! (`<= 4` concurrent receives) and aggregate disk headroom enforcement
//! (`in_flight_reserved_bytes + 64 MiB`).
//!
//! Design (safe across macOS, Linux, and Windows NTFS mandatory `LockFileEx` semantics):
//! - `<state_dir>/send_staging.lock`: exclusive OS advisory lock serializing scan/update cycles.
//! - `<state_dir>/send_active/<transfer_id>.lock`: liveness lockfile exclusively locked via
//!   Rust 1.91 `File::lock()` for the entire duration of an active receive. On `SIGKILL` or
//!   crash, the OS kernel automatically releases the lock, and the next `try_lock()` sweeps it.
//! - `<state_dir>/send_active/<transfer_id>.bytes`: tiny JSON sidecar (`{"reserved_bytes": N}`)
//!   read/written strictly while holding `send_staging.lock` (never locked itself, avoiding
//!   Windows `ERROR_LOCK_VIOLATION` when scanning live siblings!).
//! - On drop, the open locked `File` handle is strictly dropped BEFORE unlinking `<id>.lock`
//!   so Windows NTFS never fails with `ERROR_SHARING_VIOLATION`.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use hogman_client_core::state::{
    atomic_write_private, ensure_private_dir, is_symlink_or_reparse_point,
};

use crate::{
    MAX_CONCURRENT_SEND_RECEIVE, SEND_MIN_FREE_DISK_HEADROOM_BYTES, available_disk_bytes_fd,
};

/// Filename of the cross-process staging coordination lockfile under `<state_dir>`.
pub const SEND_STAGING_LOCK_FILENAME: &str = "send_staging.lock";

/// Subdirectory under `<state_dir>` holding active per-transfer advisory lockfiles.
pub const SEND_ACTIVE_DIR_NAME: &str = "send_active";

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveReservationRecord {
    reserved_bytes: u64,
}

fn open_private_lockfile(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn read_reservation_bytes(bytes_path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(bytes_path) else {
        return 0;
    };
    if is_symlink_or_reparse_point(&meta) || !meta.is_file() || meta.len() > 4096 {
        return 0;
    }
    let Ok(f) = File::open(bytes_path) else {
        return 0;
    };
    let mut buf = Vec::with_capacity(meta.len() as usize);
    if f.take(4096).read_to_end(&mut buf).is_err() {
        return 0;
    }
    serde_json::from_slice::<ActiveReservationRecord>(&buf)
        .map(|r| r.reserved_bytes)
        .unwrap_or(0)
}

fn write_reservation_bytes(bytes_path: &Path, reserved_bytes: u64) -> anyhow::Result<()> {
    let rec = ActiveReservationRecord { reserved_bytes };
    let data = serde_json::to_vec(&rec)?;
    atomic_write_private(bytes_path, &data)?;
    Ok(())
}

fn lock_staging_mutex(state_dir: &Path) -> anyhow::Result<File> {
    ensure_private_dir(state_dir)?;
    let lock_path = state_dir.join(SEND_STAGING_LOCK_FILENAME);
    let file = open_private_lockfile(&lock_path)
        .with_context(|| format!("failed opening {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("failed locking {}", lock_path.display()))?;
    Ok(file)
}

/// Scans `<state_dir>/send_active/` while `send_staging.lock` is held, sweeping any stale
/// lockfiles whose owning process exited or crashed (`try_lock() == Ok(())`) and returning
/// `(other_live_count, other_live_reserved_bytes)`.
fn scan_and_sweep_other_active_locks(
    active_dir: &Path,
    own_id: &str,
) -> anyhow::Result<(usize, u64)> {
    let mut live_count = 0usize;
    let mut live_reserved = 0u64;

    let entries = match std::fs::read_dir(active_dir) {
        Ok(it) => it,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => return Err(err.into()),
    };

    let own_lock_name = format!("{own_id}.lock");
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name == own_lock_name {
            continue;
        }
        let Some(id_stem) = name.strip_suffix(".lock") else {
            continue;
        };
        let lock_path = active_dir.join(name);
        let bytes_path = active_dir.join(format!("{id_stem}.bytes"));
        let Ok(meta) = std::fs::symlink_metadata(&lock_path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
            continue;
        }
        match open_private_lockfile(&lock_path) {
            Ok(probe_file) => match probe_file.try_lock() {
                Ok(()) => {
                    // Kernel released lock (owning process exited or was SIGKILLed): drop handle
                    // strictly BEFORE removing files on Windows NTFS!
                    let _ = probe_file.unlock();
                    drop(probe_file);
                    let _ = std::fs::remove_file(&bytes_path);
                    let _ = std::fs::remove_file(&lock_path);
                }
                Err(TryLockError::WouldBlock) => {
                    drop(probe_file);
                    live_count += 1;
                    live_reserved = live_reserved.saturating_add(read_reservation_bytes(&bytes_path));
                }
                Err(TryLockError::Error(_)) => {
                    // Conservatively treat indeterminate lock state as active.
                    drop(probe_file);
                    live_count += 1;
                    live_reserved = live_reserved.saturating_add(read_reservation_bytes(&bytes_path));
                }
            },
            Err(_) => {
                // On Windows, opening an existing lockfile with sharing conflicts can indicate an
                // active peer process; fail closed conservatively.
                live_count += 1;
                live_reserved = live_reserved.saturating_add(read_reservation_bytes(&bytes_path));
            }
        }
    }

    Ok((live_count, live_reserved))
}

/// Sanitizes an arbitrary identifier string to a strict single-segment hex/ASCII lock stem.
fn sanitize_lock_id(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid receive lock identifier {raw:?}");
    }
    Ok(trimmed.to_owned())
}

/// RAII cross-process advisory reservation guard enforcing `<= 4` concurrent receives and
/// aggregate `in_flight_reserved_bytes + 64 MiB` free disk headroom across independent processes.
pub struct CrossProcessReceiveReservation {
    state_dir: PathBuf,
    lock_id: String,
    lock_path: PathBuf,
    bytes_path: PathBuf,
    lock_file: Option<File>,
    reserved_bytes: u64,
}

impl std::fmt::Debug for CrossProcessReceiveReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrossProcessReceiveReservation")
            .field("lock_id", &self.lock_id)
            .field("reserved_bytes", &self.reserved_bytes)
            .finish_non_exhaustive()
    }
}

impl CrossProcessReceiveReservation {
    /// Acquires a cross-process receive slot and reserves `initial_reserved_bytes`, verifying
    /// `< MAX_CONCURRENT_SEND_RECEIVE (4)` active sibling processes and
    /// `available_disk_bytes_fd(dest_dir) >= aggregate_reserved + 64 MiB`.
    pub fn acquire(
        state_dir: &Path,
        transfer_id: &str,
        dest_dir: &cap_std::fs::Dir,
        initial_reserved_bytes: u64,
    ) -> anyhow::Result<Self> {
        let avail = available_disk_bytes_fd(dest_dir)?;
        Self::acquire_with_available_bytes(state_dir, transfer_id, avail, initial_reserved_bytes)
    }

    /// Testable core accepting an explicit `available_bytes` reading.
    pub fn acquire_with_available_bytes(
        state_dir: &Path,
        transfer_id: &str,
        available_bytes: u64,
        initial_reserved_bytes: u64,
    ) -> anyhow::Result<Self> {
        let lock_id = sanitize_lock_id(transfer_id)?;
        let active_dir = state_dir.join(SEND_ACTIVE_DIR_NAME);
        ensure_private_dir(&active_dir)?;

        let _staging_guard = lock_staging_mutex(state_dir)?;
        let (other_live, other_reserved) = scan_and_sweep_other_active_locks(&active_dir, &lock_id)?;

        if other_live >= MAX_CONCURRENT_SEND_RECEIVE {
            bail!(
                "maximum {MAX_CONCURRENT_SEND_RECEIVE} concurrent incoming transfers are already active"
            );
        }

        let aggregate_reserved = other_reserved.saturating_add(initial_reserved_bytes);
        let required_free = aggregate_reserved.saturating_add(SEND_MIN_FREE_DISK_HEADROOM_BYTES);
        if available_bytes < required_free {
            bail!(
                "insufficient free disk space (available {available_bytes} bytes, need {required_free} bytes including 64 MiB headroom and active receives)"
            );
        }

        let lock_path = active_dir.join(format!("{lock_id}.lock"));
        let bytes_path = active_dir.join(format!("{lock_id}.bytes"));
        let mut lock_file = open_private_lockfile(&lock_path)
            .with_context(|| format!("failed opening active lockfile {}", lock_path.display()))?;
        lock_file.try_lock().map_err(|err| match err {
            TryLockError::WouldBlock => {
                anyhow::anyhow!("transfer '{lock_id}' is already being received by another process")
            }
            TryLockError::Error(io_err) => {
                anyhow::anyhow!("failed locking {}: {io_err}", lock_path.display())
            }
        })?;
        // Write a tiny marker byte so empty-file edge cases never confuse tools, then flush.
        let _ = lock_file.write_all(b"1");
        let _ = lock_file.flush();
        write_reservation_bytes(&bytes_path, initial_reserved_bytes)?;

        Ok(Self {
            state_dir: state_dir.to_path_buf(),
            lock_id,
            lock_path,
            bytes_path,
            lock_file: Some(lock_file),
            reserved_bytes: initial_reserved_bytes,
        })
    }

    /// Updates this process's reserved byte budget (e.g. down to remaining bytes after resume or
    /// `0` immediately after atomic commit) and returns the live cross-process aggregate reserved
    /// byte count across all active receives.
    pub fn update_reserved(&mut self, new_reserved_bytes: u64) -> anyhow::Result<u64> {
        let active_dir = self.state_dir.join(SEND_ACTIVE_DIR_NAME);
        let _staging_guard = lock_staging_mutex(&self.state_dir)?;
        let (_other_live, other_reserved) =
            scan_and_sweep_other_active_locks(&active_dir, &self.lock_id)?;
        write_reservation_bytes(&self.bytes_path, new_reserved_bytes)?;
        self.reserved_bytes = new_reserved_bytes;
        Ok(other_reserved.saturating_add(new_reserved_bytes))
    }

    /// Returns this reservation's currently recorded byte count.
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Explicitly checks free disk headroom against the updated reservation (using an explicit
    /// `available_bytes` reading for deterministic unit tests).
    pub fn update_and_check_headroom(
        &mut self,
        available_bytes: u64,
        new_reserved_bytes: u64,
    ) -> anyhow::Result<u64> {
        let aggregate = self.update_reserved(new_reserved_bytes)?;
        if new_reserved_bytes > 0 {
            let required = aggregate.saturating_add(SEND_MIN_FREE_DISK_HEADROOM_BYTES);
            if available_bytes < required {
                let _ = self.update_reserved(0);
                bail!(
                    "insufficient free disk space (available {available_bytes} bytes, need {required} bytes including 64 MiB headroom and active receives)"
                );
            }
        }
        Ok(aggregate)
    }
}

impl Drop for CrossProcessReceiveReservation {
    fn drop(&mut self) {
        let _staging_guard = lock_staging_mutex(&self.state_dir).ok();
        let _ = std::fs::remove_file(&self.bytes_path);
        // MUST unlock and drop open lock_file strictly BEFORE unlinking `lock_path` on Windows NTFS!
        if let Some(f) = self.lock_file.take() {
            let _ = f.unlock();
            drop(f);
        }
        let _ = std::fs::remove_file(&self.lock_path);
    }
}
