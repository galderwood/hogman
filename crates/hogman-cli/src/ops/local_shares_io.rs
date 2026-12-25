//! Strict `0600` `O_NOFOLLOW` file I/O for local `shares.json` and safe same-UID `SIGHUP`
//! signaling for `hogman-hostd` (`#4395`, zero `unsafe`).

use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::bail;

#[cfg(unix)]
use super::share_target_validation::is_allowed_os_compat_symlink;
use super::share_target_validation::{
    LOCAL_SHARES_FILE_VERSION, LocalSharesFile, MAX_HOSTD_PID_FILE_BYTES,
    MAX_LOCAL_SHARES_FILE_BYTES,
};

static SHARES_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
fn verify_ancestors_no_symlinks(dir: &Path) -> anyhow::Result<bool> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => cur.push("/"),
            Component::Normal(seg) => {
                let parent_dir = if cur.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    cur.clone()
                };
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(lmeta) => {
                        if lmeta.file_type().is_symlink() {
                            if is_allowed_os_compat_symlink(&cur, &parent_dir, &lmeta)? {
                                continue;
                            }
                            bail!(
                                "path traverses forbidden symlink component {}",
                                cur.display()
                            );
                        }
                        if !lmeta.is_dir() {
                            bail!("ancestor {} is not a directory", cur.display());
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(err) => return Err(err.into()),
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                bail!("path {} contains forbidden component", dir.display());
            }
        }
    }
    Ok(true)
}

pub(super) fn read_strict_owner_file_optional(
    path: &Path,
    max_bytes: u64,
) -> anyhow::Result<Option<String>> {
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && !verify_ancestors_no_symlinks(parent)?
    {
        return Ok(None);
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => bail!("failed opening {} with O_NOFOLLOW: {err}", path.display()),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!("path {} must be a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            bail!(
                "file {} has unsafe permissions {:04o}; require 0600 or 0400",
                path.display(),
                mode
            );
        }
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if meta.uid() != expected_uid {
            bail!(
                "file {} is owned by UID {}, expected current UID {expected_uid}",
                path.display(),
                meta.uid()
            );
        }
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > max_bytes {
        bail!(
            "file {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        );
    }
    Ok(Some(String::from_utf8(bytes)?))
}

/// Loads [`LocalSharesFile`] from `path` with `0600`/`0400` + `O_NOFOLLOW` + UID verification.
pub fn load_local_shares_file_optional(path: &Path) -> anyhow::Result<Option<LocalSharesFile>> {
    let Some(raw) = read_strict_owner_file_optional(path, MAX_LOCAL_SHARES_FILE_BYTES)? else {
        return Ok(None);
    };
    let parsed: LocalSharesFile = serde_json::from_str(&raw)?;
    if parsed.version != LOCAL_SHARES_FILE_VERSION {
        bail!(
            "unsupported local shares file version {} (expected {LOCAL_SHARES_FILE_VERSION})",
            parsed.version
        );
    }
    Ok(Some(parsed))
}

/// Creates any missing directory components under `dir`, setting `0700` on newly created
/// directories only (never mutating permissions of pre-existing parent directories).
fn create_dir_all_owner_only(dir: &Path) -> anyhow::Result<()> {
    if dir == Path::new(".") || dir == Path::new("/") {
        return Ok(());
    }
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                bail!("directory path {} must not contain '..'", dir.display());
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        match std::fs::create_dir(&cur) {
                            Ok(()) => {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    std::fs::set_permissions(
                                        &cur,
                                        std::fs::Permissions::from_mode(0o700),
                                    )?;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                                let meta = std::fs::symlink_metadata(&cur)?;
                                if meta.file_type().is_symlink() || !meta.is_dir() {
                                    bail!("ancestor {} is not a real directory", cur.display());
                                }
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }
    Ok(())
}

/// Atomically writes [`LocalSharesFile`] to `path` with `0600` + `O_NOFOLLOW` + symlink refusal.
pub fn save_local_shares_file(path: &Path, file_data: &LocalSharesFile) -> anyhow::Result<()> {
    if file_data.version != LOCAL_SHARES_FILE_VERSION {
        bail!("unsupported LocalSharesFile version {}", file_data.version);
    }
    let bytes = serde_json::to_vec_pretty(file_data)?;
    if (bytes.len() as u64) > MAX_LOCAL_SHARES_FILE_BYTES {
        bail!(
            "local shares file ({} bytes) exceeds maximum {MAX_LOCAL_SHARES_FILE_BYTES} bytes",
            bytes.len()
        );
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    let _ = verify_ancestors_no_symlinks(parent)?;
    create_dir_all_owner_only(parent)?;
    #[cfg(unix)]
    let _ = verify_ancestors_no_symlinks(parent)?;

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                bail!(
                    "refusing to write {}: destination is a symlink or non-regular file",
                    path.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let expected_uid =
                    crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != expected_uid {
                    bail!(
                        "refusing to overwrite {} owned by foreign UID {}",
                        path.display(),
                        meta.uid()
                    );
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("shares.json");
    let nonce = SHARES_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{base}.tmp.{}.{nonce}", std::process::id()));
    let write_res: io::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut dir_opts = std::fs::OpenOptions::new();
            dir_opts
                .read(true)
                .custom_flags(crate::state::unix_o_directory() | crate::state::unix_o_nofollow());
            if let Ok(dir_file) = dir_opts.open(parent) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = crate::state::wipe_and_remove_private_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Outcome of attempting to send `SIGHUP` to a local same-UID `hogman-hostd` via `hostd.pid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostdSignalOutcome {
    pub signaled: bool,
    pub pid: Option<u32>,
    pub note: Option<String>,
}

/// Returns the sibling exclusive lock file path for a `hostd.pid` file (`<pid_path>.lock`).
pub fn pid_lock_path(pid_path: &Path) -> PathBuf {
    let mut os = pid_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Safely reads `<pid_path>` (`0600`/`0400`, `O_NOFOLLOW`, same UID, PID `> 1`), probes the
/// validated sibling `<pid_path>.lock` (`0600`, `O_NOFOLLOW`, regular file, same UID) with
/// `File::try_lock()` to prove `hogman-hostd` is actively holding the lock (preventing stale
/// recycled-PID `SIGHUP`), verifies the target process belongs to the current effective UID,
/// and invokes `/bin/kill -HUP <pid>` (zero `unsafe`).
pub fn signal_hostd_sighup(pid_path: &Path) -> anyhow::Result<HostdSignalOutcome> {
    let Some(raw) = read_strict_owner_file_optional(pid_path, MAX_HOSTD_PID_FILE_BYTES)? else {
        return Ok(HostdSignalOutcome {
            signaled: false,
            pid: None,
            note: Some(format!(
                "no local hostd.pid found at {} (start hogman-hostd to serve this share)",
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
        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty())
            && !verify_ancestors_no_symlinks(parent)?
        {
            return Ok(HostdSignalOutcome {
                signaled: false,
                pid: Some(pid),
                note: Some(format!(
                    "hogman-hostd PID {pid} is not running (missing PID lock file {})",
                    lock_path.display()
                )),
            });
        }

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
                    "failed opening PID lock file {} with O_NOFOLLOW: {err}",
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
