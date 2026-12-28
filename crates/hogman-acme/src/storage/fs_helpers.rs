use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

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
            if best
                .as_ref()
                .is_none_or(|(best_len, _, _)| score >= *best_len)
            {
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
            if best
                .as_ref()
                .is_none_or(|(best_len, _, _)| score >= *best_len)
            {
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

/// Maximum size accepted for `account-{le,gts}.json` (`64 KiB`).
pub(super) const MAX_ACCOUNT_FILE_BYTES: u64 = 64 * 1024;

/// Maximum size accepted for `retry.json` (`512 KiB`).
pub(super) const MAX_RETRY_STATE_BYTES: u64 = 512 * 1024;

/// Maximum size accepted for `certs/<fqdn>/bundle.json` (`2 MiB`).
pub(super) const MAX_CERT_BUNDLE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum size accepted for legacy `certs/<fqdn>/cert.pem` (`1 MiB`).
pub(super) const MAX_LEGACY_CERT_PEM_BYTES: u64 = 1024 * 1024;

/// Maximum size accepted for legacy `certs/<fqdn>/key.pem` (`64 KiB`).
pub(super) const MAX_LEGACY_KEY_PEM_BYTES: u64 = 64 * 1024;

/// Maximum size accepted for legacy `certs/<fqdn>/meta.json` (`64 KiB`).
pub(super) const MAX_LEGACY_META_BYTES: u64 = 64 * 1024;

/// Maximum size accepted for exclusive lockfile metadata (`4 KiB`).
pub(super) const MAX_LOCK_FILE_BYTES: u64 = 4 * 1024;

/// Atomically writes `data` to `target` using `write-temp + fsync + rename + dir-fsync`
/// with `0600` permissions on Unix. Zero-wipes and unlinks the temporary file on any
/// error so private key material is never left behind in `.tmp-*` files.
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

    let mut file = create_new_0600(&tmp_path)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        drop(file);
        fs::rename(&tmp_path, target)?;
        sync_dir_no_follow(parent)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        if fs::symlink_metadata(&tmp_path).is_ok() {
            zero_wipe_and_remove_file(&tmp_path);
        }
        return Err(AcmeError::Io(err));
    }
    Ok(())
}

/// Best-effort overwrites a regular non-symlink file with zeros and syncs it before
/// unlinking so private key material does not linger on disk after failed writes or GC.
pub(super) fn zero_wipe_and_remove_file(path: &Path) {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    if let Ok(mut file) = opts.open(path)
        && let Ok(meta) = file.metadata()
        && meta.file_type().is_file()
    {
        let len = meta.len();
        if len > 0 && file.seek(io::SeekFrom::Start(0)).is_ok() {
            let zeros = [0u8; 8192];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len() as u64) as usize;
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk as u64;
            }
            let _ = file.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

fn sync_dir_no_follow(dir: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        // Windows `OpenOptions::open(dir)` without `FILE_FLAG_BACKUP_SEMANTICS` fails with
        // `ERROR_ACCESS_DENIED` (`os error 5`), and NTFS/ReFS do not support `FlushFileBuffers`
        // on unprivileged directory handles. File durability is already enforced via
        // `file.sync_all()` before `fs::rename` in `atomic_write_file`.
        let _ = dir;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
        }
        let dir_file = opts.open(dir)?;
        match dir_file.sync_all() {
            Ok(()) => Ok(()),
            #[cfg(unix)]
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) | Some(libc::EROFS)
                ) || err.kind() == io::ErrorKind::Unsupported =>
            {
                Ok(())
            }
            #[cfg(not(unix))]
            Err(err) if err.kind() == io::ErrorKind::Unsupported => Ok(()),
            Err(err) => Err(err),
        }
    }
}

pub(super) fn ensure_dir_0700(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AcmeError::Storage(format!(
                    "refusing symlink ACME directory {}",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(AcmeError::Storage(format!(
                    "ACME storage path {} is not a directory",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir)?;
            }
        }
        Err(err) => return Err(AcmeError::Io(err)),
    }

    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
        let dir_file = opts.open(dir).map_err(|err| {
            AcmeError::Storage(format!(
                "refusing to open ACME directory {} with O_NOFOLLOW: {err}",
                dir.display()
            ))
        })?;
        let meta = dir_file.metadata()?;
        if !meta.is_dir() {
            return Err(AcmeError::Storage(format!(
                "ACME storage path {} is not a directory",
                dir.display()
            )));
        }
        let expected_uid = current_effective_uid().map_err(AcmeError::Storage)?;
        let dir_uid = meta.uid();
        if dir_uid != expected_uid {
            return Err(AcmeError::Storage(format!(
                "ACME directory {} is owned by UID {dir_uid}, expected current UID {expected_uid}",
                dir.display()
            )));
        }
        dir_file.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(super) fn create_new_0600(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    opts.open(path)
}

pub(super) fn open_lock_file_0600(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|err| {
        AcmeError::Storage(format!(
            "failed to open lock file {} with O_NOFOLLOW: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(AcmeError::Storage(format!(
            "lock path {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        let expected_uid = current_effective_uid().map_err(AcmeError::Storage)?;
        let file_uid = meta.uid();
        if file_uid != expected_uid {
            return Err(AcmeError::Storage(format!(
                "lock file {} is owned by UID {file_uid}, expected current UID {expected_uid}",
                path.display()
            )));
        }
        let file_mode = meta.permissions().mode() & 0o7777;
        if (file_mode & 0o7177) != 0 {
            return Err(AcmeError::Storage(format!(
                "lock file {} has unsafe permissions {:04o}; expected 0600",
                path.display(),
                file_mode
            )));
        }
        if file_mode != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

/// Opens a private ACME storage file strictly with `O_NOFOLLOW | O_NONBLOCK`, verifies
/// parent non-symlink/ownership, `fstat` regular-file type, `meta.uid() == expected_uid`,
/// `(mode & 0o7177) == 0`, and reads at most `max_bytes` fail-closed.
///
/// Returns `Ok(None)` strictly when the file (or its parent directory) does not exist.
pub(super) fn read_private_file_0600(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = match fs::symlink_metadata(parent) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(AcmeError::Storage(format!(
                "failed to stat parent directory of private ACME file {}: {err}",
                path.display()
            )));
        }
    };
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(AcmeError::Storage(format!(
            "parent {} of private ACME file {} must be a real directory",
            parent.display(),
            path.display()
        )));
    }

    #[cfg(unix)]
    let expected_uid = {
        let uid = current_effective_uid().map_err(AcmeError::Storage)?;
        let parent_uid = parent_meta.uid();
        if parent_uid != uid {
            return Err(AcmeError::Storage(format!(
                "parent directory {} of private ACME file {} is owned by UID {parent_uid}, expected current UID {uid}",
                parent.display(),
                path.display()
            )));
        }
        let parent_mode = parent_meta.permissions().mode() & 0o7777;
        if (parent_mode & 0o022) != 0 {
            return Err(AcmeError::Storage(format!(
                "parent directory {} of private ACME file {} has unsafe permissions {:04o}; must not be group/world-writable",
                parent.display(),
                path.display(),
                parent_mode
            )));
        }
        uid
    };

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(AcmeError::Storage(format!(
                "refusing to open private ACME file {} with O_NOFOLLOW: {err}",
                path.display()
            )));
        }
    };
    let meta = file.metadata().map_err(|err| {
        AcmeError::Storage(format!(
            "failed to fstat private ACME file {}: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(AcmeError::Storage(format!(
            "private ACME path {} must be a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        let file_uid = meta.uid();
        if file_uid != expected_uid {
            return Err(AcmeError::Storage(format!(
                "private ACME file {} is owned by UID {file_uid}, expected current UID {expected_uid}",
                path.display()
            )));
        }
        let file_mode = meta.permissions().mode() & 0o7777;
        if (file_mode & 0o7177) != 0 {
            return Err(AcmeError::Storage(format!(
                "private ACME file {} has unsafe permissions {:04o}; expected 0600/0400",
                path.display(),
                file_mode
            )));
        }
    }

    let limit = max_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        AcmeError::Storage(format!(
            "failed to read private ACME file {}: {err}",
            path.display()
        ))
    })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(AcmeError::Storage(format!(
            "private ACME file {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

/// Maximum size accepted when reading a custom ACME root CA PEM bundle (`1 MiB`).
pub(crate) const MAX_CUSTOM_ROOT_PEM_BYTES: u64 = 1024 * 1024;

#[cfg(unix)]
#[inline]
pub const fn unix_o_nonblock() -> i32 {
    libc::O_NONBLOCK
}

#[cfg(unix)]
#[inline]
pub const fn unix_o_nofollow() -> i32 {
    libc::O_NOFOLLOW
}

#[cfg(unix)]
#[inline]
pub const fn unix_o_directory() -> i32 {
    libc::O_DIRECTORY
}

#[cfg(target_os = "linux")]
#[inline]
pub const fn unix_o_path() -> i32 {
    libc::O_PATH
}

#[cfg(unix)]
pub fn current_effective_uid() -> std::result::Result<u32, String> {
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
                .map_err(|err| format!("failed to determine effective UID: {err}"))?
                .uid()
        }
    };

    #[cfg(not(target_os = "linux"))]
    let uid = {
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .map_err(|err| format!("failed running /usr/bin/id -u: {err}"))?;
        if !out.status.success() {
            return Err(format!("/usr/bin/id -u exited with status {}", out.status));
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .map_err(|err| format!("invalid UID from /usr/bin/id -u: {err}"))?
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
        AcmeError::Protocol(format!(
            "failed to fstat PEM file {}: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(AcmeError::Protocol(format!(
            "PEM path {} must be a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        let expected_uid = current_effective_uid().map_err(AcmeError::Protocol)?;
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
