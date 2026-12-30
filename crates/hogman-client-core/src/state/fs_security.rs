//! Hardened filesystem helpers for private `0700`/`0600` directories, atomic writes,
//! protected Windows DACLs (`{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18),
//! BUILTIN\Administrators (S-1-5-32-544)}`), and TOCTOU-free `O_NOFOLLOW | O_NONBLOCK`
//! zero-wipe deletions.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use hogman_dag::GroupId;
use zeroize::{Zeroize, Zeroizing};

use crate::{CliError, Result};

/// Platform-exact `O_NONBLOCK` flag value for `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
pub const fn unix_o_nonblock() -> i32 {
    libc::O_NONBLOCK
}

/// Platform-exact `O_NOFOLLOW` flag value for `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
pub const fn unix_o_nofollow() -> i32 {
    libc::O_NOFOLLOW
}

/// Platform-exact `O_DIRECTORY` flag value for `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
pub const fn unix_o_directory() -> i32 {
    libc::O_DIRECTORY
}

/// TOCTOU-free file metadata stamp captured via `fstat` (`File::metadata`) on the exact
/// `O_NOFOLLOW | O_NONBLOCK` descriptor read by [`read_private_file_bounded_readonly_with_stamp`].
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivateFileStamp {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub uid: u32,
    pub mode: u32,
}

#[cfg(unix)]
impl PrivateFileStamp {
    pub fn from_unix_metadata(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            uid: meta.uid(),
            mode: meta.permissions().mode() & 0o7777,
        }
    }
}

/// Strictly read-only hardened private-file reader returning BOTH the file contents and the
/// exact `fstat` [`PrivateFileStamp`] captured from the opened `O_NOFOLLOW | O_NONBLOCK`
/// descriptor (Unix only).
#[cfg(unix)]
pub fn read_private_file_bounded_readonly_with_stamp(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<(Zeroizing<Vec<u8>>, PrivateFileStamp)>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing private file '{}' (symlinks are not allowed): {err}",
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
    if meta.len() > max_bytes as u64 {
        return Err(CliError::Config(format!(
            "private file '{}' exceeds maximum {max_bytes}-byte limit",
            path.display()
        )));
    }
    let stamp = PrivateFileStamp::from_unix_metadata(&meta);
    let mut buf = Zeroizing::new(Vec::new());
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CliError::Config(format!(
            "private file '{}' exceeds maximum {max_bytes}-byte limit",
            path.display()
        )));
    }
    Ok(Some((buf, stamp)))
}

/// Strictly read-only hardened private-file reader (`O_NOFOLLOW | O_NONBLOCK`, regular file,
/// owner UID + `0600`/`0400` on Unix, non-reparse-point on Windows, bounded to `max_bytes`).
/// Returns `Ok(None)` when the file does not exist and fails closed on symlinks, FIFOs,
/// oversized files, or unsafe ownership/permissions without mutating disk state.
pub fn read_private_file_bounded_readonly(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    #[cfg(unix)]
    {
        Ok(read_private_file_bounded_readonly_with_stamp(path, max_bytes)?.map(|(buf, _)| buf))
    }

    #[cfg(not(unix))]
    {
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
        let file = match opts.open(path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(CliError::Config(format!(
                    "refusing private file '{}' (symlinks are not allowed): {err}",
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
}

/// Opens and reads a regular file with `O_NOFOLLOW | O_NONBLOCK`, owner UID check on Unix,
/// and Windows `FILE_ATTRIBUTE_REPARSE_POINT` rejection, bounded to `max_bytes`.
/// Returns `Ok(None)` when the file does not exist and fails closed on symlinks, FIFOs,
/// non-matching owner UID, or oversized inputs.
pub fn read_regular_file_owner_nofollow_bounded_optional(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    read_regular_file_nofollow_bounded_optional_inner(path, max_bytes, true)
}

/// Opens and reads a regular file with `O_NOFOLLOW | O_NONBLOCK` (and Windows
/// `FILE_ATTRIBUTE_REPARSE_POINT` rejection) up to `max_bytes`, returning `Ok(None)` when the
/// file does not exist and failing closed on symlinks, FIFOs/non-regular files, and oversized inputs.
pub fn read_regular_file_nofollow_bounded_optional(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    read_regular_file_nofollow_bounded_optional_inner(path, max_bytes, false)
}

fn read_regular_file_nofollow_bounded_optional_inner(
    path: &Path,
    max_bytes: usize,
    require_owner_uid: bool,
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
                "refusing file '{}' (symlinks are not allowed): {err}",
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
    #[cfg(unix)]
    if require_owner_uid {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
        if meta.uid() != expected_uid {
            return Err(CliError::Config(format!(
                "refusing file '{}' owned by UID {} (expected UID {expected_uid})",
                path.display(),
                meta.uid()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = require_owner_uid;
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

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    let existed = match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Config(format!(
                    "refusing symlink private directory '{}'",
                    dir.display()
                )));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(CliError::Config(format!(
                        "refusing reparse point private directory '{}'",
                        dir.display()
                    )));
                }
            }
            if !meta.file_type().is_dir() {
                return Err(CliError::Config(format!(
                    "refusing non-directory private path '{}'",
                    dir.display()
                )));
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };
    if !existed {
        std::fs::create_dir_all(dir)?;
    }

    // Re-verify metadata after creation before touching permissions/ACLs.
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing symlink or non-directory private path '{}'",
            dir.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CliError::Config(format!(
                "refusing reparse point private directory '{}'",
                dir.display()
            )));
        }
        if existed {
            crate::windows_acl::verify_windows_owner_only_dacl(dir)
                .map_err(|err| CliError::Config(format!("{err:#}")))?;
        } else {
            crate::windows_acl::apply_windows_owner_only_dacl(dir)
                .map_err(|err| CliError::Config(err.to_string()))?;
            crate::windows_acl::verify_windows_owner_only_dacl(dir)
                .map_err(|err| CliError::Config(format!("{err:#}")))?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let mut dir_opts = std::fs::OpenOptions::new();
        dir_opts
            .read(true)
            .custom_flags(unix_o_directory() | unix_o_nofollow() | unix_o_nonblock());
        let dir_file = dir_opts.open(dir).map_err(|err| {
            CliError::Config(format!(
                "refusing private directory '{}' (symlinks are not allowed): {err}",
                dir.display()
            ))
        })?;
        let fd_meta = dir_file.metadata()?;
        let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
        if fd_meta.uid() != expected_uid {
            return Err(CliError::Config(format!(
                "refusing private directory '{}' owned by UID {} (expected UID {expected_uid})",
                dir.display(),
                fd_meta.uid()
            )));
        }
        if (fd_meta.permissions().mode() & 0o7777) != 0o700 {
            dir_file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Maximum bytes overwritten with zeroes before unlinking a private file (64 MiB).
const MAX_WIPE_ZERO_BYTES: u64 = 64 * 1024 * 1024;
/// Reusable chunk size for zero-overwriting private files (64 KiB).
const WIPE_ZERO_CHUNK_BYTES: usize = 64 * 1024;
/// Filename of the retired Wave 4C-1 PO Box webhook wake store inside `pens/<gid>/`.
const RETIRED_WAKES_FILENAME: &str = "wakes.json";

fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub fn wipe_and_remove_private_file(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(path) {
            Ok(sym) => {
                if is_symlink_or_reparse_point(&sym) {
                    return Err(CliError::Config(format!(
                        "refusing to wipe/remove symlink or reparse point {}",
                        path.display()
                    )));
                }
                if !sym.file_type().is_file() {
                    return Err(CliError::Config(format!(
                        "refusing to wipe/remove non-regular private file {}",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(CliError::Io(err)),
        }
        if let Err(err) = crate::windows_acl::verify_windows_private_owner(path) {
            if std::fs::symlink_metadata(path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(());
            }
            return Err(CliError::Config(format!("{err:#}")));
        }
    }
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
                if meta.uid() != expected_uid {
                    return Err(CliError::Config(format!(
                        "refusing to wipe/remove private file {} owned by UID {} (expected UID {expected_uid})",
                        path.display(),
                        meta.uid()
                    )));
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(CliError::Config(format!(
                        "refusing to wipe/remove reparse point private file {}",
                        path.display()
                    )));
                }
            }
            let mut remaining = meta.len().min(MAX_WIPE_ZERO_BYTES);
            if remaining > 0 {
                let zeros = vec![0u8; WIPE_ZERO_CHUNK_BYTES.min(remaining as usize)];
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
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing to wipe private file {} (symlinks are not allowed): {err}",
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

/// One-time zero-wipe cleanup for a retired `<pen_dir>/wakes.json` file left on disk by
/// pre-Wave-4C-1 versions (`#6610`).
///
/// - Returns `Ok(false)` when `<pen_dir>` or `<pen_dir>/wakes.json` does not exist.
/// - Refuses symlinks, Windows reparse points, and non-regular files (and symlinked
///   `<pen_dir>` itself) without following them or modifying any target.
/// - Otherwise verifies regular, owner-owned, non-symlink invariants and zero-overwrites,
///   fsyncs, and unlinks via [`wipe_and_remove_private_file`], returning `Ok(true)`.
pub fn cleanup_retired_wakes_file_in_pen_dir(pen_dir: &Path) -> Result<bool> {
    let dir_meta = match std::fs::symlink_metadata(pen_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    if is_symlink_or_reparse_point(&dir_meta) || !dir_meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing to clean retired {RETIRED_WAKES_FILENAME} inside symlink or non-directory {}",
            pen_dir.display()
        )));
    }

    let path = pen_dir.join(RETIRED_WAKES_FILENAME);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    if is_symlink_or_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing to wipe retired {RETIRED_WAKES_FILENAME} {}: symlink or non-regular file",
            path.display()
        )));
    }

    wipe_and_remove_private_file(&path)?;
    Ok(true)
}

/// One-time zero-wipe cleanup for a retired `<state_dir>/pens/<group_id>/wakes.json` file
/// (`#6610`). Refuses symlinked `pens/` or `pens/<group_id>/` directories as well as a
/// symlinked, non-regular, or non-owner-owned `wakes.json`, returning `Ok(true)` when a
/// regular file was wiped and `Ok(false)` when no file existed.
pub fn cleanup_retired_wakes_file(state_dir: &Path, group_id: &GroupId) -> Result<bool> {
    let pens_dir = state_dir.join("pens");
    let pens_meta = match std::fs::symlink_metadata(&pens_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    if is_symlink_or_reparse_point(&pens_meta) || !pens_meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing to clean retired {RETIRED_WAKES_FILENAME} under symlink or non-directory {}",
            pens_dir.display()
        )));
    }
    cleanup_retired_wakes_file_in_pen_dir(&pens_dir.join(group_id.to_hex()))
}

struct PrivateTempFileGuard {
    path: PathBuf,
    committed: bool,
}

impl PrivateTempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for PrivateTempFileGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = wipe_and_remove_private_file(&self.path);
        }
    }
}

pub fn atomic_write_private(target: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_private_dir(parent)?;
    }
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to overwrite symlink or non-regular private file '{}'",
                    target.display()
                )));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite reparse point private file '{}'",
                        target.display()
                    )));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| {
            CliError::Config("OS CSPRNG failed generating private temp filename".to_owned())
        })?;
    let tmp_name = format!(
        ".{}.tmp-{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hogman"),
        hex::encode(rand_suffix)
    );
    rand_suffix.zeroize();
    let tmp_path = target.with_file_name(tmp_name);
    let mut tmp_guard = PrivateTempFileGuard::new(tmp_path.clone());

    {
        let mut file = open_private_new_file(&tmp_path)?;
        #[cfg(windows)]
        {
            crate::windows_acl::apply_windows_owner_only_dacl_file(&file)
                .map_err(|err| CliError::Config(err.to_string()))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    rename_replace_atomic(&tmp_path, target)?;
    tmp_guard.commit();
    #[cfg(unix)]
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        use std::os::unix::fs::OpenOptionsExt;
        let mut dir_opts = std::fs::OpenOptions::new();
        dir_opts
            .read(true)
            .custom_flags(unix_o_directory() | unix_o_nofollow());
        if let Ok(dir) = dir_opts.open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Atomically writes clean BOM-free UTF-8 `content` to a user-editable, secret-free file
/// (such as `hogman export -o hogman.toml`) with **normal umask / normal user permissions**
/// (NOT `0600` on Unix and NOT Windows owner-only `PROTECTED_DACL`), while strictly rejecting
/// symlinks, non-regular files, and Windows reparse points at `target`.
pub fn atomic_write_public_utf8(target: &Path, content: &str) -> Result<()> {
    if target.as_os_str().is_empty() || target.file_name().is_none() {
        return Err(CliError::Config(format!(
            "invalid output file path '{}'",
            target.display()
        )));
    }
    if target.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CliError::Config(
            "output file path must not contain NUL bytes".to_owned(),
        ));
    }

    let check_target_not_symlink_or_reparse = |path: &Path| -> Result<()> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite symlink '{}'",
                        path.display()
                    )));
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        return Err(CliError::Config(format!(
                            "refusing to overwrite reparse point '{}'",
                            path.display()
                        )));
                    }
                }
                if !meta.file_type().is_file() {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite non-regular file '{}'",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(CliError::Io(err)),
        }
        Ok(())
    };

    check_target_not_symlink_or_reparse(target)?;

    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| CliError::Config("OS CSPRNG failed generating temp filename".to_owned()))?;
    let tmp_name = format!(
        ".{}.tmp-{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hogman-export"),
        hex::encode(rand_suffix)
    );
    let tmp_path = target.with_file_name(tmp_name);

    let write_res: Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        check_target_not_symlink_or_reparse(target)?;
        rename_replace_atomic(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Opens `<root_dir>/.state.lock` safely (`0700` parent dir, `0600` + `O_NOFOLLOW | O_NONBLOCK`
/// on Unix, verified regular file owned by current UID with no group/other permission bits, and
/// non-reparse-point protected Windows DACL granting Full Control strictly to
/// `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`).
fn open_state_lock_file(root_dir: &Path) -> Result<std::fs::File> {
    ensure_private_dir(root_dir)?;
    let lock_path = root_dir.join(".state.lock");
    #[cfg(windows)]
    let existed = match std::fs::symlink_metadata(&lock_path) {
        Ok(sym) => {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if sym.file_type().is_symlink()
                || (sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(CliError::Config(format!(
                    "refusing symlink or reparse point client state lock file {}",
                    lock_path.display()
                )));
            }
            if !sym.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing non-regular client state lock file {}",
                    lock_path.display()
                )));
            }
            crate::windows_acl::verify_windows_owner_only_dacl(&lock_path)
                .map_err(|err| CliError::Config(format!("{err:#}")))?;
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };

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
            "failed opening client state lock file {} (symlinks are not allowed): {err}",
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CliError::Config(format!(
                "refusing reparse point client state lock file {}",
                lock_path.display()
            )));
        }
        if !existed {
            crate::windows_acl::apply_windows_owner_only_dacl(&lock_path)
                .map_err(|err| CliError::Config(err.to_string()))?;
            crate::windows_acl::verify_windows_owner_only_dacl(&lock_path)
                .map_err(|err| CliError::Config(format!("{err:#}")))?;
        }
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
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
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
pub fn acquire_state_lock_exclusive(root_dir: &Path) -> Result<std::fs::File> {
    let file = open_state_lock_file(root_dir)?;
    file.lock()?;
    Ok(file)
}

/// Acquires a shared cross-process advisory file lock (`std::fs::File::lock_shared`, zero `unsafe`)
/// on `<root_dir>/.state.lock`. Released automatically when the returned [`std::fs::File`] drops.
pub fn acquire_state_lock_shared(root_dir: &Path) -> Result<std::fs::File> {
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
        opts.custom_flags(unix_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.access_mode(hogman_win_proc::PRIVATE_NEW_FILE_ACCESS_MODE);
    }
    opts.open(path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrictAncestorCheck {
    AllExist,
    MissingSuffix,
}

fn validate_strict_file_path_basic(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(CliError::Config("file path must not be empty".to_owned()));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CliError::Config(
            "file path must not contain NUL bytes".to_owned(),
        ));
    }
    if path.file_name().is_none() {
        return Err(CliError::Config(format!(
            "file path {} must name a file",
            path.display()
        )));
    }
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(CliError::Config(format!(
                "file path {} must not contain '..' traversal components",
                path.display()
            )));
        }
    }
    Ok(())
}

fn verify_strict_ancestors_no_symlinks(dir: &Path) -> Result<StrictAncestorCheck> {
    use std::path::Component;

    if dir == Path::new(".") || dir == Path::new("/") {
        return Ok(StrictAncestorCheck::AllExist);
    }

    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(CliError::Config(format!(
                    "directory path {} must not contain '..'",
                    dir.display()
                )));
            }
            Component::Normal(seg) => {
                let parent_dir = if cur.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    cur.clone()
                };
                cur.push(seg);

                let lmeta = match std::fs::symlink_metadata(&cur) {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(StrictAncestorCheck::MissingSuffix);
                    }
                    Err(err) => {
                        return Err(CliError::Config(format!(
                            "failed to stat ancestor directory {}: {err}",
                            cur.display()
                        )));
                    }
                };

                let is_symlink_or_reparse = {
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                        lmeta.file_type().is_symlink()
                            || (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    }
                    #[cfg(not(windows))]
                    {
                        lmeta.file_type().is_symlink()
                    }
                };
                if is_symlink_or_reparse {
                    #[cfg(unix)]
                    {
                        if hogman_net::target_validation::verify_trusted_os_compat_symlink(
                            &cur,
                            &parent_dir,
                            &lmeta,
                        )
                        .map_err(|err| CliError::Config(err.to_string()))?
                        {
                            let rmeta = std::fs::metadata(&cur).map_err(|err| {
                                CliError::Config(format!(
                                    "failed to resolve OS compatibility symlink {}: {err}",
                                    cur.display()
                                ))
                            })?;
                            if !rmeta.is_dir() {
                                return Err(CliError::Config(format!(
                                    "ancestor {} is not a directory",
                                    cur.display()
                                )));
                            }
                            continue;
                        }
                    }
                    #[cfg(not(unix))]
                    let _ = &parent_dir;

                    return Err(CliError::Config(format!(
                        "refusing symlink traversal through ancestor directory {}",
                        cur.display()
                    )));
                }

                if !lmeta.is_dir() {
                    return Err(CliError::Config(format!(
                        "ancestor path {} is not a directory",
                        cur.display()
                    )));
                }
            }
        }
    }

    Ok(StrictAncestorCheck::AllExist)
}

/// Opens a strict owner-only local UTF-8 file (`cert_status.json`, etc.) verifying zero
/// symlink traversal along ancestor directories, `O_NOFOLLOW | O_NONBLOCK` on Unix
/// (and reparse-point refusal on Windows), `fstat` regular file, owner UID == current `euid`
/// and mode `0600`/`0400` (`(mode & 0o7177) == 0`) on Unix, and bounded size `<= max_bytes`.
///
/// Returns `Ok(None)` strictly when `path` genuinely does not exist (`ENOENT`) and no
/// existing ancestor is a forbidden symlink. Dangling symlinks fail closed.
pub fn read_strict_owner_file_optional(path: &Path, max_bytes: u64) -> Result<Option<String>> {
    validate_strict_file_path_basic(path)?;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match verify_strict_ancestors_no_symlinks(parent)? {
            StrictAncestorCheck::AllExist => {}
            StrictAncestorCheck::MissingSuffix => return Ok(None),
        }
    }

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
                        "refusing symlink or reparse point local owner-only file {}",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(CliError::Config(format!(
                    "failed inspecting local owner-only file {}: {err}",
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
                "failed to open local owner-only file {} with O_NOFOLLOW: {err}",
                path.display()
            )));
        }
    };

    let meta = file.metadata().map_err(|err| {
        CliError::Config(format!(
            "failed to fstat local owner-only file {}: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "local owner-only path {} must be a regular file",
            path.display()
        )));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CliError::Config(format!(
                "refusing reparse point local owner-only file {}",
                path.display()
            )));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        // Strict 0600 or 0400: forbid group/world (0o077), owner exec (0o100), and setuid/setgid/sticky (0o7000).
        if (mode & 0o7177) != 0 {
            return Err(CliError::Config(format!(
                "local owner-only file {} has unsafe permissions {:04o}; require 0600 or 0400 ((mode & 0o177) == 0)",
                path.display(),
                mode
            )));
        }
        let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
        let file_uid = meta.uid();
        if file_uid != expected_uid {
            return Err(CliError::Config(format!(
                "local owner-only file {} is owned by UID {file_uid}, expected current UID {expected_uid}",
                path.display()
            )));
        }
    }

    let limit = max_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        CliError::Config(format!(
            "failed to read local owner-only file {}: {err}",
            path.display()
        ))
    })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(CliError::Config(format!(
            "local owner-only file {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }

    String::from_utf8(bytes).map(Some).map_err(|err| {
        CliError::Config(format!(
            "local owner-only file {} is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

/// Maximum attempts for atomic file replacement on Windows when Defender or the search
/// indexer briefly holds the target file open (`I-169`).
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS: usize = 6;

/// Short per-retry backoff schedule (milliseconds) between Windows rename retries.
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_ATOMIC_RENAME_BACKOFF_MS: [u64; 5] = [10, 15, 20, 25, 25];

/// Returns `true` iff `err` matches a transient Windows Defender / search-indexer sharing
/// violation (`ERROR_SHARING_VIOLATION` = 32, `ERROR_ACCESS_DENIED` = 5, or
/// `ErrorKind::PermissionDenied`).
#[cfg_attr(not(windows), allow(dead_code))]
fn is_transient_windows_rename_error(err: &std::io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    matches!(
        err.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
    ) || err.kind() == std::io::ErrorKind::PermissionDenied
}

#[cfg_attr(not(windows), allow(dead_code))]
fn retry_windows_rename_with<F, S>(mut op: F, mut sleep: S) -> std::io::Result<()>
where
    F: FnMut() -> std::io::Result<()>,
    S: FnMut(std::time::Duration),
{
    for attempt in 0..WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS {
        match op() {
            Ok(()) => return Ok(()),
            Err(err)
                if attempt + 1 < WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS
                    && is_transient_windows_rename_error(&err) =>
            {
                let delay_ms = WINDOWS_ATOMIC_RENAME_BACKOFF_MS
                    .get(attempt)
                    .copied()
                    .unwrap_or(25);
                sleep(std::time::Duration::from_millis(delay_ms));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS >= 1")
}

/// Atomically replaces `dst` with `src`, retrying briefly ONLY on Windows for transient
/// Defender / search-indexer sharing violations (`ERROR_SHARING_VIOLATION` /
/// `ERROR_ACCESS_DENIED` / `PermissionDenied`). Propagates all errors strictly once
/// retries exhaust or on any non-transient error.
pub(crate) fn rename_replace_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        retry_windows_rename_with(|| std::fs::rename(src, dst), std::thread::sleep)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst)
    }
}

#[cfg(test)]
mod rename_retry_tests {
    use super::*;

    #[test]
    fn i169_client_core_windows_rename_retry_recovers_and_exhausts_cleanly() {
        let mut attempts = 0usize;
        let mut sleeps = Vec::new();
        let res = retry_windows_rename_with(
            || {
                attempts += 1;
                match attempts {
                    1 => Err(std::io::Error::from_raw_os_error(32)),
                    2 => Err(std::io::Error::from_raw_os_error(5)),
                    _ => Ok(()),
                }
            },
            |d| sleeps.push(d),
        );
        assert!(res.is_ok(), "attempt 3 should succeed: {res:?}");
        assert_eq!(attempts, 3);
        assert_eq!(
            sleeps,
            vec![
                std::time::Duration::from_millis(10),
                std::time::Duration::from_millis(15),
            ]
        );

        let mut exhausted_attempts = 0usize;
        let exhausted = retry_windows_rename_with(
            || {
                exhausted_attempts += 1;
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "sharing violation",
                ))
            },
            |_| {},
        );
        assert_eq!(
            exhausted.expect_err("exhausted retries must propagate").kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(exhausted_attempts, WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS);
    }
}
