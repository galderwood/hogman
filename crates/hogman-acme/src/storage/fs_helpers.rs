use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

use super::StoragePersistenceStatus;
use crate::ns1::random_bytes;
use crate::{AcmeError, Result};

const EPHEMERAL_FS_TYPES: &[&str] = &["tmpfs", "ramfs", "zram"];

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
pub fn detect_ephemeral_from_proc_mounts(
    path: &Path,
    proc_mounts: &str,
) -> StoragePersistenceStatus {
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
        AcmeError::Storage(format!(
            "target path {} has no parent directory",
            target.display()
        ))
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

pub(super) fn ensure_dir_0700(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(super) fn create_new_0600(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
}

pub(super) fn open_lock_file_0600(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
}

/// Maximum size accepted when reading a custom ACME root CA PEM bundle (`1 MiB`).
pub(crate) const MAX_CUSTOM_ROOT_PEM_BYTES: u64 = 1024 * 1024;

#[cfg(unix)]
#[inline]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0x0800
    }
}

#[cfg(unix)]
#[inline]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0x20000
    }
}

#[cfg(unix)]
fn current_effective_uid() -> Result<u32> {
    use std::sync::OnceLock;
    static CACHED_UID: OnceLock<u32> = OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Ok(uid);
    }

    #[cfg(target_os = "linux")]
    let uid = {
        if let Ok(status) = fs::read_to_string("/proc/self/status")
            && let Some(euid) = status.lines().find_map(|line| {
                let rest = line.strip_prefix("Uid:")?;
                let mut cols = rest.split_whitespace();
                let _real = cols.next()?;
                let eff = cols.next()?;
                eff.parse::<u32>().ok()
            })
        {
            euid
        } else {
            fs::metadata("/proc/self")
                .map_err(|err| {
                    AcmeError::Protocol(format!("failed to determine effective UID: {err}"))
                })?
                .uid()
        }
    };

    #[cfg(not(target_os = "linux"))]
    let uid = {
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .map_err(|err| AcmeError::Protocol(format!("failed running /usr/bin/id -u: {err}")))?;
        if !out.status.success() {
            return Err(AcmeError::Protocol(format!(
                "/usr/bin/id -u exited with status {}",
                out.status
            )));
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .map_err(|err| {
                AcmeError::Protocol(format!("invalid UID from /usr/bin/id -u: {err}"))
            })?
    };

    let _ = CACHED_UID.set(uid);
    Ok(uid)
}

/// Opens `path` atomically with `O_NOFOLLOW | O_NONBLOCK` on Unix, verifies `fstat`
/// regular-file type plus owner/non-writable permissions on the file and parent directory,
/// and reads up to `max_bytes` fail-closed.
pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|err| {
        AcmeError::Protocol(format!(
            "failed to open PEM file {} with O_NOFOLLOW: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        AcmeError::Protocol(format!("failed to fstat PEM file {}: {err}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(AcmeError::Protocol(format!(
            "PEM path {} must be a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        let expected_uid = current_effective_uid()?;
        let file_uid = meta.uid();
        if file_uid != expected_uid && file_uid != 0 {
            return Err(AcmeError::Protocol(format!(
                "PEM file {} is owned by UID {file_uid}, expected current UID {expected_uid} or root (0)",
                path.display()
            )));
        }
        let file_mode = meta.permissions().mode() & 0o7777;
        if (file_mode & 0o022) != 0 {
            return Err(AcmeError::Protocol(format!(
                "PEM file {} has unsafe permissions {:04o}; must not be group/world-writable",
                path.display(),
                file_mode
            )));
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let parent_meta = fs::metadata(parent).map_err(|err| {
            AcmeError::Protocol(format!(
                "failed to stat parent directory of PEM file {}: {err}",
                path.display()
            ))
        })?;
        if !parent_meta.is_dir() {
            return Err(AcmeError::Protocol(format!(
                "parent {} of PEM file {} must be a directory",
                parent.display(),
                path.display()
            )));
        }
        let parent_uid = parent_meta.uid();
        if parent_uid != expected_uid && parent_uid != 0 {
            return Err(AcmeError::Protocol(format!(
                "parent directory {} of PEM file {} is owned by UID {parent_uid}, expected current UID {expected_uid} or root (0)",
                parent.display(),
                path.display()
            )));
        }
        let parent_mode = parent_meta.permissions().mode() & 0o7777;
        if (parent_mode & 0o022) != 0 {
            return Err(AcmeError::Protocol(format!(
                "parent directory {} of PEM file {} has unsafe permissions {:04o}; must not be group/world-writable",
                parent.display(),
                path.display(),
                parent_mode
            )));
        }
    }

    let limit = max_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        AcmeError::Protocol(format!("failed to read PEM file {}: {err}", path.display()))
    })?;
    if bytes.is_empty() {
        return Err(AcmeError::Protocol(format!(
            "PEM file {} must not be empty",
            path.display()
        )));
    }
    if (bytes.len() as u64) > max_bytes {
        return Err(AcmeError::Protocol(format!(
            "PEM file {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

/// RAII guard for a private `0600` ephemeral file written inside `0700` ACME storage.
pub(crate) struct EphemeralFileGuard {
    path: PathBuf,
}

impl EphemeralFileGuard {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Creates a unique `0600` file inside `dir` (`0700`) containing `data`, removed automatically on drop.
pub(crate) fn create_ephemeral_0600_file(
    dir: &Path,
    prefix: &str,
    data: &[u8],
) -> Result<EphemeralFileGuard> {
    validate_storage_segment(prefix)?;
    ensure_dir_0700(dir)?;
    let nonce = hex::encode(random_bytes(8)?);
    let path = dir.join(format!(".{prefix}-{}-{nonce}.pem", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut file = create_new_0600(&path)?;
        file.write_all(data)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&path);
        return Err(AcmeError::Io(err));
    }
    Ok(EphemeralFileGuard { path })
}

pub(super) fn validate_storage_segment(segment: &str) -> Result<()> {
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
