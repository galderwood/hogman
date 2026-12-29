//! Strict `0600` `O_NOFOLLOW` file I/O wrappers delegating to [`hogman_hostd::config`]
//! and safe same-UID `SIGHUP` signaling for dedicated `hogman hostd` servers (`#4395`, zero `unsafe`).

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::path::PathBuf;
use std::path::Path;

use anyhow::bail;

pub use hogman_hostd::config::{HostdRuntimeModeFile, pid_lock_path, pid_mode_path};

use super::share_target_validation::{LocalSharesFile, MAX_HOSTD_PID_FILE_BYTES};

pub(super) fn read_strict_owner_file_optional(
    path: &Path,
    max_bytes: u64,
) -> anyhow::Result<Option<String>> {
    Ok(hogman_hostd::config::read_strict_owner_file_optional(
        path, max_bytes,
    )?)
}

/// Loads [`LocalSharesFile`] from `path` with `0600`/`0400` + `O_NOFOLLOW` + UID verification.
pub fn load_local_shares_file_optional(path: &Path) -> anyhow::Result<Option<LocalSharesFile>> {
    Ok(LocalSharesFile::load_from_file_optional(path)?)
}

/// Atomically writes [`LocalSharesFile`] to `path` with `0600` + `O_NOFOLLOW` + symlink refusal.
pub fn save_local_shares_file(path: &Path, file_data: &LocalSharesFile) -> anyhow::Result<()> {
    Ok(file_data.save_to_file(path)?)
}

/// Result of probing whether a standalone `hogman-hostd` process is actively running for a
/// given `hostd.pid` path (proven via `0600`/`0400` `O_NOFOLLOW` `hostd.pid` + held exclusive
/// `flock` on sibling `<pid_path>.lock`).
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StandaloneHostdStatus {
    NotRunning,
    Running {
        pid: u32,
        pid_path: PathBuf,
        mode_path: PathBuf,
    },
}

/// Probes whether a live same-UID standalone `hogman-hostd` holds `<pid_path>.lock` alongside
/// a valid `0600`/`0400` `O_NOFOLLOW` `<pid_path>`.
///
/// Returns `Ok(StandaloneHostdStatus::NotRunning)` when either `<pid_path>` or `<pid_path>.lock`
/// is missing or unlocked. Fails closed on symlinks, unsafe permissions, or foreign ownership.
#[cfg(unix)]
pub(crate) fn probe_standalone_hostd_live(pid_path: &Path) -> anyhow::Result<StandaloneHostdStatus> {
    let Some(raw) = read_strict_owner_file_optional(pid_path, MAX_HOSTD_PID_FILE_BYTES)? else {
        return Ok(StandaloneHostdStatus::NotRunning);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid hostd.pid file {} contents", pid_path.display());
    }
    let pid: u32 = trimmed.parse()?;
    if pid <= 1 || pid > i32::MAX as u32 {
        bail!(
            "refusing unsafe PID {pid} from {}",
            pid_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        let my_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        let lock_path = pid_lock_path(pid_path);

        let mut lock_opts = std::fs::OpenOptions::new();
        lock_opts
            .read(true)
            .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
        let lock_file = match lock_opts.open(&lock_path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(StandaloneHostdStatus::NotRunning);
            }
            Err(err) => {
                bail!(
                    "failed opening PID lock file {} (symlinks are not allowed): {err}",
                    lock_path.display()
                );
            }
        };
        let lock_meta = lock_file.metadata()?;
        if !lock_meta.file_type().is_file() {
            bail!(
                "PID lock path {} must be a regular file",
                lock_path.display()
            );
        }
        let lock_mode = lock_meta.permissions().mode() & 0o7777;
        if (lock_mode & 0o7177) != 0 {
            bail!(
                "PID lock file {} has unsafe permissions {:04o}; require 0600 or 0400",
                lock_path.display(),
                lock_mode
            );
        }
        if lock_meta.uid() != my_uid {
            bail!(
                "PID lock file {} is owned by UID {}, expected current UID {my_uid}",
                lock_path.display(),
                lock_meta.uid()
            );
        }
        match lock_file.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => {
                // Live standalone hogman-hostd holds the exclusive flock.
            }
            Ok(()) => {
                let _ = lock_file.unlock();
                drop(lock_file);
                return Ok(StandaloneHostdStatus::NotRunning);
            }
            Err(std::fs::TryLockError::Error(err)) => {
                bail!(
                    "failed probing PID lock file {}: {err}",
                    lock_path.display()
                );
            }
        }
        drop(lock_file);

        if pid != std::process::id() {
            let Some(proc_uid) = lookup_process_uid(pid)? else {
                return Ok(StandaloneHostdStatus::NotRunning);
            };
            if proc_uid != my_uid {
                bail!(
                    "hostd.pid PID {pid} is owned by UID {proc_uid} (expected current UID {my_uid})"
                );
            }
        }

        Ok(StandaloneHostdStatus::Running {
            pid,
            pid_path: pid_path.to_path_buf(),
            mode_path: pid_mode_path(pid_path),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        Ok(StandaloneHostdStatus::NotRunning)
    }
}

/// Truthful reload note emitted when standalone `hostd.pid` is absent while `hogman daemon`
/// is actively running and watching `shares.json` for changes (`FRIC-034`).
pub const DAEMON_AUTO_RELOAD_NOTE: &str =
    "hogman daemon is running; share changes reload automatically";

/// Outcome of attempting to send `SIGHUP` to a local same-UID `hogman hostd` via `hostd.pid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostdSignalOutcome {
    pub signaled: bool,
    pub pid: Option<u32>,
    pub note: Option<String>,
}

/// Safely reads `<pid_path>` (`0600`/`0400`, `O_NOFOLLOW`, same UID, PID `> 1`), probes the
/// validated sibling `<pid_path>.lock` (`0600`, `O_NOFOLLOW`, regular file, same UID) with
/// `File::try_lock()` to prove `hogman hostd` is actively holding the lock (preventing stale
/// recycled-PID `SIGHUP`), verifies the target process belongs to the current effective UID,
/// and invokes `/bin/kill -HUP <pid>` (zero `unsafe`).
pub fn signal_hostd_sighup(pid_path: &Path) -> anyhow::Result<HostdSignalOutcome> {
    signal_hostd_sighup_with_state_dir(pid_path, None)
}

/// Same as [`signal_hostd_sighup`], except that when `hostd.pid` is absent and `state_dir` has
/// a live `hogman daemon` lock (holder `Daemon`, not standalone `game connect` / `stream`),
/// keeps `signaled: false` truthful while emitting [`DAEMON_AUTO_RELOAD_NOTE`] instead of
/// telling the user to start `hogman daemon` (`FRIC-034`).
pub fn signal_hostd_sighup_with_state_dir(
    pid_path: &Path,
    state_dir: Option<&Path>,
) -> anyhow::Result<HostdSignalOutcome> {
    let Some(raw) = read_strict_owner_file_optional(pid_path, MAX_HOSTD_PID_FILE_BYTES)? else {
        if let Some(dir) = state_dir
            && crate::daemon::is_daemon_running(dir)
        {
            return Ok(HostdSignalOutcome {
                signaled: false,
                pid: None,
                note: Some(DAEMON_AUTO_RELOAD_NOTE.to_owned()),
            });
        }
        return Ok(HostdSignalOutcome {
            signaled: false,
            pid: None,
            note: Some(format!(
                "no local hostd.pid found at {} — start hogman daemon to serve this share (or hogman hostd on a dedicated server)",
                pid_path.display()
            )),
        });
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid hostd.pid file {} contents", pid_path.display());
    }
    let pid: u32 = trimmed.parse()?;
    if pid <= 1 || pid > i32::MAX as u32 || pid == std::process::id() {
        bail!(
            "refusing to signal unsafe PID {pid} from {}",
            pid_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        let my_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        let lock_path = pid_lock_path(pid_path);

        let mut lock_opts = std::fs::OpenOptions::new();
        lock_opts
            .read(true)
            .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
        let lock_file = match lock_opts.open(&lock_path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(HostdSignalOutcome {
                    signaled: false,
                    pid: Some(pid),
                    note: Some(format!(
                        "hogman-hostd PID {pid} is not running (missing PID lock file {}; refusing to signal stale PID)",
                        lock_path.display()
                    )),
                });
            }
            Err(err) => {
                bail!(
                    "failed opening PID lock file {} (symlinks are not allowed): {err}",
                    lock_path.display()
                );
            }
        };
        let lock_meta = lock_file.metadata()?;
        if !lock_meta.file_type().is_file() {
            bail!(
                "PID lock path {} must be a regular file",
                lock_path.display()
            );
        }
        let lock_mode = lock_meta.permissions().mode() & 0o7777;
        if (lock_mode & 0o7177) != 0 {
            bail!(
                "PID lock file {} has unsafe permissions {:04o}; require 0600 or 0400",
                lock_path.display(),
                lock_mode
            );
        }
        if lock_meta.uid() != my_uid {
            bail!(
                "PID lock file {} is owned by UID {}, expected current UID {my_uid}",
                lock_path.display(),
                lock_meta.uid()
            );
        }
        match lock_file.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => {
                // Live hogman-hostd holds the exclusive flock on `<pid_path>.lock`.
            }
            Ok(()) => {
                let _ = lock_file.unlock();
                drop(lock_file);
                return Ok(HostdSignalOutcome {
                    signaled: false,
                    pid: Some(pid),
                    note: Some(format!(
                        "hogman-hostd PID {pid} is not running (PID lock {} is not held; refusing to signal stale PID)",
                        lock_path.display()
                    )),
                });
            }
            Err(std::fs::TryLockError::Error(err)) => {
                bail!(
                    "failed probing PID lock file {}: {err}",
                    lock_path.display()
                );
            }
        }
        drop(lock_file);

        let Some(proc_uid) = lookup_process_uid(pid)? else {
            return Ok(HostdSignalOutcome {
                signaled: false,
                pid: Some(pid),
                note: Some(format!("hogman-hostd PID {pid} is not running")),
            });
        };
        if proc_uid != my_uid {
            bail!(
                "refusing to SIGHUP PID {pid} owned by UID {proc_uid} (expected current UID {my_uid})"
            );
        }
        let status = std::process::Command::new("/bin/kill")
            .args(["-HUP", &pid.to_string()])
            .status()?;
        if status.success() {
            Ok(HostdSignalOutcome {
                signaled: true,
                pid: Some(pid),
                note: None,
            })
        } else {
            Ok(HostdSignalOutcome {
                signaled: false,
                pid: Some(pid),
                note: Some(format!("/bin/kill -HUP {pid} exited with {status}")),
            })
        }
    }
    #[cfg(not(unix))]
    {
        Ok(HostdSignalOutcome {
            signaled: false,
            pid: Some(pid),
            note: Some("SIGHUP signaling is unsupported on this OS".to_owned()),
        })
    }
}

#[cfg(target_os = "linux")]
fn lookup_process_uid(pid: u32) -> anyhow::Result<Option<u32>> {
    use std::os::unix::fs::MetadataExt;
    let status_path = format!("/proc/{pid}/status");
    match std::fs::read_to_string(&status_path) {
        Ok(text) => {
            if let Some(euid) = text.lines().find_map(|line| {
                let rest = line.strip_prefix("Uid:")?;
                let mut cols = rest.split_whitespace();
                let _real = cols.next()?;
                let eff = cols.next()?;
                eff.parse::<u32>().ok()
            }) {
                return Ok(Some(euid));
            }
            let meta = std::fs::metadata(format!("/proc/{pid}"))?;
            Ok(Some(meta.uid()))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn lookup_process_uid(pid: u32) -> anyhow::Result<Option<u32>> {
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "uid=", "-p", &pid.to_string()])
        .output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let uid: u32 = trimmed.parse()?;
    Ok(Some(uid))
}
