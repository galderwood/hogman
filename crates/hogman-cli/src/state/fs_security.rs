//! Hardened filesystem helpers for private `0700`/`0600` directories, atomic writes,
//! and TOCTOU-free `O_NOFOLLOW | O_NONBLOCK` zero-wipe deletions.

use std::io::{Read, Write};
use std::path::Path;

use zeroize::{Zeroize, Zeroizing};

use crate::{CliError, Result};

/// Filename of the cross-process `0600` Admin UI logout-all epoch counter (`#4423`).
const ADMIN_LOGOUT_EPOCH_FILENAME: &str = "admin_logout_epoch";

/// Maximum permitted byte size of `<state_dir>/admin_logout_epoch`.
const MAX_ADMIN_LOGOUT_EPOCH_BYTES: u64 = 64;

/// Platform-exact `O_NONBLOCK` flag value for Unix `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
pub(crate) const fn unix_o_nonblock() -> i32 {
    libc::O_NONBLOCK
}

/// Platform-exact `O_NOFOLLOW` flag value for Unix `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
pub(crate) const fn unix_o_nofollow() -> i32 {
    libc::O_NOFOLLOW
}

/// Platform-exact `O_DIRECTORY` flag value for Unix `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
pub(crate) const fn unix_o_directory() -> i32 {
    libc::O_DIRECTORY
}

/// Strictly read-only hardened private-file reader (`O_NOFOLLOW | O_NONBLOCK`, regular file,
/// owner UID + `0600`/`0400` on Unix, non-reparse-point on Windows, bounded to `max_bytes`).
/// Returns `Ok(None)` when the file does not exist and fails closed on symlinks, FIFOs,
/// oversized files, or unsafe ownership/permissions without mutating disk state.
pub(crate) fn read_private_file_bounded_readonly(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(CliError::Config(format!(
                        "refusing symlink or reparse point '{}'",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CliError::Io(err)),
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing private file '{}' (O_NOFOLLOW open failed): {err}",
                path.display()
            )));
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular private file '{}'",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CliError::Config(format!(
                "refusing reparse point private file '{}'",
                path.display()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
        if meta.uid() != expected_uid {
            return Err(CliError::Config(format!(
                "refusing private file '{}' owned by UID {} (expected UID {expected_uid})",
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(CliError::Config(format!(
                "refusing private file '{}' with unsafe mode {:04o} (require 0600 or 0400)",
                path.display(),
                mode
            )));
        }
    }
    if meta.len() > max_bytes as u64 {
        return Err(CliError::Config(format!(
            "private file '{}' exceeds maximum {max_bytes}-byte limit",
            path.display()
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CliError::Config(format!(
            "private file '{}' exceeds maximum {max_bytes}-byte limit",
            path.display()
        )));
    }
    Ok(Some(buf))
}

/// Opens and reads a regular file with `O_NOFOLLOW | O_NONBLOCK` (and Windows
/// `FILE_ATTRIBUTE_REPARSE_POINT` rejection) up to `max_bytes`, returning `Ok(None)` when the
/// file does not exist and failing closed on symlinks, FIFOs/non-regular files, and oversized inputs.
pub(crate) fn read_regular_file_nofollow_bounded_optional(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        match std::fs::symlink_metadata(path) {
            Ok(sym) => {
                if sym.file_type().is_symlink()
                    || (sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(CliError::Config(format!(
                        "refusing symlink or reparse point '{}'",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(CliError::Config(format!(
                    "failed inspecting '{}': {err}",
                    path.display()
                )));
            }
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing file '{}' (O_NOFOLLOW open failed): {err}",
                path.display()
            )));
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular file '{}'",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CliError::Config(format!(
                "refusing reparse point file '{}'",
                path.display()
            )));
        }
    }
    if meta.len() > max_bytes as u64 {
        return Err(CliError::Config(format!(
            "file '{}' exceeds maximum {max_bytes}-byte limit",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CliError::Config(format!(
            "file '{}' exceeds maximum {max_bytes}-byte limit",
            path.display()
        )));
    }
    Ok(Some(buf))
}

/// Opens and reads a user-supplied regular file (such as `--authority-log`) with `O_NOFOLLOW | O_NONBLOCK`
/// (and Windows `FILE_ATTRIBUTE_REPARSE_POINT` rejection) up to `max_bytes`, failing closed on missing
/// files, symlinks, FIFOs/non-regular files, and oversized inputs.
pub(crate) fn read_regular_file_nofollow_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    read_regular_file_nofollow_bounded_optional(path, max_bytes)?.ok_or_else(|| {
        CliError::Config(format!(
            "refusing file '{}' (O_NOFOLLOW open failed): No such file or directory",
            path.display()
        ))
    })
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<()> {
    #[cfg(windows)]
    let existed = std::fs::symlink_metadata(dir).is_ok();
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    if !existed {
        crate::service::windows_acl::apply_windows_owner_only_dacl(dir)
            .map_err(|err| CliError::Config(err.to_string()))?;
    }
    Ok(())
}

pub(super) fn wipe_and_remove_private_file(path: &Path) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    match opts.open(path) {
        Ok(mut file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to wipe/remove non-regular private file {}",
                    path.display()
                )));
            }
            let len = meta.len();
            if len > 0 && len <= 1024 * 1024 {
                let zeros = vec![0u8; len as usize];
                let _ = file.write_all(&zeros);
                let _ = file.sync_all();
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing to wipe private file {} (O_NOFOLLOW|O_NONBLOCK open failed): {err}",
                path.display()
            )));
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::Io(err)),
    }
}

pub(crate) fn atomic_write_private(target: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent() {
        ensure_private_dir(parent)?;
    }
    let mut rand_suffix = [0u8; 8];
    let _ = aws_lc_rs::rand::SecureRandom::fill(
        &aws_lc_rs::rand::SystemRandom::new(),
        &mut rand_suffix,
    );
    let tmp_name = format!(
        ".{}.tmp-{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hogman"),
        hex::encode(rand_suffix)
    );
    let tmp_path = target.with_file_name(tmp_name);

    {
        let mut file = open_private_new_file(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    std::fs::rename(&tmp_path, target)?;
    #[cfg(unix)]
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        use std::os::unix::fs::OpenOptionsExt;
        let mut dir_opts = std::fs::OpenOptions::new();
        dir_opts.read(true).custom_flags(unix_o_nofollow());
        if let Ok(dir) = dir_opts.open(parent) {
            let _ = dir.sync_all();
        }
    }
    rand_suffix.zeroize();
    Ok(())
}

/// Opens `<root_dir>/.state.lock` safely (`0700` parent dir, `0600` + `O_NOFOLLOW | O_NONBLOCK`
/// on Unix, verified regular file owned by current UID with no group/other permission bits).
fn open_state_lock_file(root_dir: &Path) -> Result<std::fs::File> {
    ensure_private_dir(root_dir)?;
    let lock_path = root_dir.join(".state.lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts.open(&lock_path).map_err(|err| {
        CliError::Config(format!(
            "failed opening client state lock file {} (O_NOFOLLOW): {err}",
            lock_path.display()
        ))
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular client state lock file {}",
            lock_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
        if meta.uid() != expected_uid {
            return Err(CliError::Config(format!(
                "refusing client state lock file {} owned by UID {} (expected UID {expected_uid})",
                lock_path.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CliError::Config(format!(
                "refusing client state lock file {} with overly permissive mode {:04o} (must be 0600)",
                lock_path.display(),
                mode
            )));
        }
    }
    Ok(file)
}

/// Acquires an exclusive cross-process advisory file lock (`std::fs::File::lock`, zero `unsafe`)
/// on `<root_dir>/.state.lock`. Released automatically when the returned [`std::fs::File`] drops.
pub(crate) fn acquire_state_lock_exclusive(root_dir: &Path) -> Result<std::fs::File> {
    let file = open_state_lock_file(root_dir)?;
    file.lock()?;
    Ok(file)
}

/// Acquires a shared cross-process advisory file lock (`std::fs::File::lock_shared`, zero `unsafe`)
/// on `<root_dir>/.state.lock`. Released automatically when the returned [`std::fs::File`] drops.
pub(crate) fn acquire_state_lock_shared(root_dir: &Path) -> Result<std::fs::File> {
    let file = open_state_lock_file(root_dir)?;
    file.lock_shared()?;
    Ok(file)
}

fn open_private_new_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn read_admin_logout_epoch_unlocked(state_dir: &Path) -> Result<u64> {
    let path = state_dir.join(ADMIN_LOGOUT_EPOCH_FILENAME);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(CliError::Config(format!(
                "failed opening {} with O_NOFOLLOW: {err}",
                path.display()
            )));
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular admin logout epoch file {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
        if meta.uid() != expected_uid {
            return Err(CliError::Config(format!(
                "refusing {} owned by UID {} (expected UID {expected_uid})",
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(CliError::Config(format!(
                "refusing {} with unsafe mode {:04o} (require 0600 or 0400)",
                path.display(),
                mode
            )));
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_ADMIN_LOGOUT_EPOCH_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > MAX_ADMIN_LOGOUT_EPOCH_BYTES {
        return Err(CliError::Config(format!(
            "{} exceeds maximum {MAX_ADMIN_LOGOUT_EPOCH_BYTES} byte limit",
            path.display()
        )));
    }
    let raw = String::from_utf8(bytes)
        .map_err(|err| CliError::Config(format!("invalid UTF-8 in {}: {err}", path.display())))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CliError::Config(format!(
            "corrupt admin logout epoch file {}",
            path.display()
        )));
    }
    trimmed
        .parse::<u64>()
        .map_err(|err| CliError::Config(format!("invalid u64 in {}: {err}", path.display())))
}

/// Reads the cross-process `0600` `O_NOFOLLOW` Admin UI logout epoch from
/// `<state_dir>/admin_logout_epoch` under a shared advisory lock on `<state_dir>/.state.lock`
/// (`#4423`). Returns `Ok(0)` when the file does not exist yet; fails closed on symlinks,
/// wrong ownership, overly permissive permissions, or corrupt contents.
pub fn read_admin_logout_epoch(state_dir: &Path) -> Result<u64> {
    if !state_dir.exists() {
        return Ok(0);
    }
    let _lock = acquire_state_lock_shared(state_dir)?;
    read_admin_logout_epoch_unlocked(state_dir)
}

/// Atomically increments `<state_dir>/admin_logout_epoch` (`0600`, `O_NOFOLLOW`) under an
/// exclusive advisory lock on `<state_dir>/.state.lock`, immediately invalidating all active
/// Local Admin UI sessions across processes (`hogman admin --logout-all`, `#4423`).
pub fn bump_admin_logout_epoch(state_dir: &Path) -> Result<u64> {
    ensure_private_dir(state_dir)?;
    let _lock = acquire_state_lock_exclusive(state_dir)?;
    let path = state_dir.join(ADMIN_LOGOUT_EPOCH_FILENAME);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CliError::Config(format!(
                "refusing to overwrite symlink {}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }
    let current = read_admin_logout_epoch_unlocked(state_dir)?;
    let next = current
        .checked_add(1)
        .ok_or_else(|| CliError::Config("admin_logout_epoch counter overflow".to_string()))?;
    let payload = format!("{next}\n");
    atomic_write_private(&path, payload.as_bytes())?;
    Ok(next)
}
