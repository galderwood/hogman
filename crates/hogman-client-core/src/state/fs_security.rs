//! Hardened filesystem helpers for private `0700`/`0600` directories, atomic writes,
//! protected Windows DACLs (`{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18),
//! BUILTIN\Administrators (S-1-5-32-544)}`), and TOCTOU-free `O_NOFOLLOW | O_NONBLOCK`
//! zero-wipe deletions.

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use hogman_dag::GroupId;
use zeroize::{Zeroize, Zeroizing};

use crate::{CliError, Result};

/// Returns the current process's effective Unix UID using zero `unsafe` code,
/// cached in a process-wide [`std::sync::OnceLock`].
pub fn current_uid() -> std::result::Result<u32, String> {
    #[cfg(unix)]
    {
        static CACHED_UID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
        Ok(*CACHED_UID.get_or_init(|| rustix::process::geteuid().as_raw()))
    }
    #[cfg(not(unix))]
    {
        Err("effective Unix UID is unsupported on this OS".to_owned())
    }
}

/// On Windows, applies a protected private DACL on `path` granting Full Control strictly to
/// `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`
/// (with `(OI)(CI)` inheritance flags on directories and none on files) via handle-based Win32
/// Security APIs in `hogman-win-proc`, preserving `#![forbid(unsafe_code)]`
/// (`#4651` #1, `N6`, `PERF-WIN-001`).
#[cfg(windows)]
pub fn apply_windows_owner_only_dacl(path: &Path) -> anyhow::Result<()> {
    use anyhow::Context;

    let clean = hogman_win_proc::sddl::strip_windows_verbatim_prefix(path);
    hogman_win_proc::apply_owner_only_dacl(&clean).with_context(|| {
        format!(
            "failed applying owner-only Windows DACL to '{}'",
            clean.display()
        )
    })
}

/// On Windows, applies a protected private DACL directly onto an already-open [`std::fs::File`]
/// handle (opened with [`hogman_win_proc::PRIVATE_NEW_FILE_ACCESS_MODE`]), granting Full Control
/// strictly to `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators
/// (S-1-5-32-544)}` with zero path re-open, zero TOCTOU, and zero `MAX_PATH` sensitivity
/// (`#6088`).
#[cfg(windows)]
pub fn apply_windows_owner_only_dacl_file(file: &std::fs::File) -> anyhow::Result<()> {
    use anyhow::Context;

    hogman_win_proc::apply_owner_only_dacl_on_file(file)
        .context("failed applying owner-only Windows DACL on open file handle")
}

/// On Windows, reads the cached current user SID and handle-based SDDL for `target` via
/// `hogman-win-proc` (rejecting reparse points) and enforces owner-only DACL security invariants.
#[cfg(windows)]
pub fn verify_windows_owner_only_dacl(target: &Path) -> anyhow::Result<()> {
    use anyhow::Context;

    let clean_target = hogman_win_proc::sddl::strip_windows_verbatim_prefix(target);
    let current_sid = hogman_win_proc::current_user_sid_string().with_context(|| {
        format!(
            "failed resolving current Windows user SID while verifying '{}'",
            clean_target.display()
        )
    })?;
    let sddl = hogman_win_proc::read_path_sddl(&clean_target, true).with_context(|| {
        format!(
            "Windows owner-only DACL verification failed for '{}'",
            clean_target.display()
        )
    })?;
    hogman_win_proc::sddl::verify_windows_owner_only_sddl(&sddl, current_sid).with_context(|| {
        format!(
            "Windows owner-only DACL check failed for '{}'. Fix permissions with: {}",
            clean_target.display(),
            hogman_win_proc::sddl::windows_owner_only_icacls_hint(
                &clean_target.display().to_string(),
                current_sid
            )
        )
    })
}

/// On Windows, reads the cached current user SID and handle-based SDDL for `target` via
/// `hogman-win-proc` (rejecting reparse points) and enforces owner SID checks for private files.
#[cfg(windows)]
pub fn verify_windows_private_owner(target: &Path) -> anyhow::Result<()> {
    use anyhow::Context;

    let clean_target = hogman_win_proc::sddl::strip_windows_verbatim_prefix(target);
    let current_sid = hogman_win_proc::current_user_sid_string().with_context(|| {
        format!(
            "failed resolving current Windows user SID while verifying owner of '{}'",
            clean_target.display()
        )
    })?;
    let sddl = hogman_win_proc::read_path_sddl(&clean_target, true).with_context(|| {
        format!(
            "Windows private owner verification failed for '{}'",
            clean_target.display()
        )
    })?;
    hogman_win_proc::sddl::verify_windows_private_owner_sddl(&sddl, current_sid).with_context(
        || {
            format!(
                "Windows private owner check failed for '{}'",
                clean_target.display()
            )
        },
    )
}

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

/// Returns `true` iff `meta` describes a symlink or (on Windows) any NTFS reparse point
/// (`FILE_ATTRIBUTE_REPARSE_POINT`, covering symlinks, junctions, and mount points).
pub fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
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

fn check_not_symlink_or_reparse(path: &Path, meta: &std::fs::Metadata, label: &str) -> Result<()> {
    if is_symlink_or_reparse_point(meta) {
        return Err(CliError::Config(format!(
            "refusing symlink or reparse point {label} '{}'",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_unix_uid(path: &Path, meta: &std::fs::Metadata, label: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let expected_uid = current_uid().map_err(CliError::Config)?;
    if meta.uid() != expected_uid {
        return Err(CliError::Config(format!(
            "refusing {label} '{}' owned by UID {} (expected UID {expected_uid})",
            path.display(),
            meta.uid()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_unix_private_file_meta(
    path: &Path,
    meta: &std::fs::Metadata,
    label: &str,
    mode_label: &str,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    verify_unix_uid(path, meta, label)?;
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o7177) != 0 {
        return Err(CliError::Config(format!(
            "refusing {label} '{}' with {mode_label} {:04o} (must be 0600 or 0400; fix permissions manually with `chmod 600`)",
            path.display(),
            mode
        )));
    }
    Ok(())
}

fn random_sibling_temp_path(target: &Path, fallback_name: &str) -> Result<PathBuf> {
    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| CliError::Config("OS CSPRNG failed generating temp filename".to_owned()))?;
    let tmp_name = format!(
        ".{}.tmp-{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(fallback_name),
        hex::encode(rand_suffix)
    );
    rand_suffix.zeroize();
    Ok(target.with_file_name(tmp_name))
}

#[cfg(unix)]
fn sync_parent_dir_unix(parent: &Path) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut dir_opts = std::fs::OpenOptions::new();
    dir_opts
        .read(true)
        .custom_flags(unix_o_directory() | unix_o_nofollow());
    if let Ok(dir) = dir_opts.open(parent) {
        let _ = dir.sync_all();
    }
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
    use std::os::unix::fs::OpenOptionsExt;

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
    verify_unix_private_file_meta(path, &meta, "private file", "unsafe mode")?;
    let stamp = PrivateFileStamp::from_unix_metadata(&meta);
    let buf = read_bounded_zeroizing(file, &meta, path, max_bytes, "private file")?;
    Ok(Some((buf, stamp)))
}

fn read_bounded_zeroizing(
    file: std::fs::File,
    meta: &std::fs::Metadata,
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if meta.len() > max_bytes as u64 {
        return Err(CliError::Config(format!(
            "{label} '{}' ({} bytes) exceeds maximum {max_bytes}-byte limit",
            path.display(),
            meta.len()
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CliError::Config(format!(
            "{label} '{}' exceeds maximum {max_bytes}-byte limit",
            path.display()
        )));
    }
    Ok(buf)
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
        read_regular_file_nofollow_bounded_zeroizing_optional(path, max_bytes, false)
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
    Ok(
        read_regular_file_nofollow_bounded_zeroizing_optional(path, max_bytes, true)?
            .map(|mut z| std::mem::take(&mut *z)),
    )
}

/// Opens and reads a regular file with `O_NOFOLLOW | O_NONBLOCK` (and Windows
/// `FILE_ATTRIBUTE_REPARSE_POINT` rejection) up to `max_bytes`, returning `Ok(None)` when the
/// file does not exist and failing closed on symlinks, FIFOs/non-regular files, and oversized inputs.
pub fn read_regular_file_nofollow_bounded_optional(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    Ok(
        read_regular_file_nofollow_bounded_zeroizing_optional(path, max_bytes, false)?
            .map(|mut z| std::mem::take(&mut *z)),
    )
}

/// Opens and reads an existing regular file with `O_NOFOLLOW | O_NONBLOCK` (and Windows
/// reparse-point rejection) directly into a [`Zeroizing`] buffer, bounded to `max_bytes`.
/// Fails closed if missing, symlink/reparse point, non-regular, or exceeding `max_bytes`.
pub fn read_regular_file_nofollow_bounded_zeroizing(
    path: &Path,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    read_regular_file_nofollow_bounded_zeroizing_optional(path, max_bytes, false)?.ok_or_else(|| {
        CliError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("file '{}' not found", path.display()),
        ))
    })
}

fn read_regular_file_nofollow_bounded_zeroizing_optional(
    path: &Path,
    max_bytes: usize,
    require_owner_uid: bool,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(sym) => {
                check_not_symlink_or_reparse(path, &sym, "file")?;
                if !sym.file_type().is_file() {
                    return Err(CliError::Config(format!(
                        "refusing non-regular file '{}'",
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
    check_not_symlink_or_reparse(path, &meta, "file")?;
    #[cfg(unix)]
    if require_owner_uid {
        verify_unix_uid(path, &meta, "file")?;
    }
    #[cfg(not(unix))]
    let _ = require_owner_uid;
    Ok(Some(read_bounded_zeroizing(
        file, &meta, path, max_bytes, "file",
    )?))
}

/// Handle pinning a verified strict private directory (`0700` + owner UID on Unix with
/// `(dev, ino)` TOCTOU identity; protected owner-only DACL on Windows).
#[derive(Debug)]
pub struct VerifiedPrivateDir {
    #[cfg(unix)]
    dir_fd: std::fs::File,
    #[cfg(unix)]
    dir_id: (u64, u64),
}

impl VerifiedPrivateDir {
    /// Verifies that `dir` still resolves to the exact same verified directory identity
    /// (`(dev, ino)` on Unix) without having been swapped concurrently.
    pub fn verify_unchanged(&self, dir: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            let (_check_fd, check_dev, check_ino) = open_and_verify_private_dir_strict_unix(dir)?;
            if (check_dev, check_ino) != self.dir_id {
                return Err(CliError::Config(format!(
                    "refusing operation: private directory '{}' was replaced concurrently",
                    dir.display()
                )));
            }
        }
        #[cfg(not(unix))]
        let _ = dir;
        Ok(())
    }

    /// Calls `sync_all()` on the pinned directory descriptor (Unix) or succeeds as a no-op.
    pub fn sync(&self) -> Result<()> {
        #[cfg(unix)]
        self.dir_fd.sync_all()?;
        Ok(())
    }
}

#[cfg(unix)]
fn open_dir_nofollow_unix(dir: &Path) -> Result<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(unix_o_directory() | unix_o_nofollow() | unix_o_nonblock());
    match opts.open(dir) {
        Ok(f) => Ok(Some(f)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CliError::Config(format!(
            "refusing unsafe private directory '{}' (symlinks are not allowed): {err}",
            dir.display()
        ))),
    }
}

#[cfg(unix)]
fn verify_open_private_dir_strict_unix(dir: &Path, dir_file: &std::fs::File) -> Result<(u64, u64)> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = dir_file.metadata()?;
    if !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory private path '{}'",
            dir.display()
        )));
    }
    verify_unix_uid(dir, &meta, "private directory")?;
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o077) != 0 {
        return Err(CliError::Config(format!(
            "refusing private directory '{}' with insecure mode {:04o} (must be 0700; fix permissions manually with `chmod 700`)",
            dir.display(),
            mode
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn open_and_verify_private_dir_strict_unix(dir: &Path) -> Result<(std::fs::File, u64, u64)> {
    let dir_file = open_dir_nofollow_unix(dir)?.ok_or_else(|| {
        CliError::Config(format!(
            "private directory '{}' disappeared during operation",
            dir.display()
        ))
    })?;
    let (dev, ino) = verify_open_private_dir_strict_unix(dir, &dir_file)?;
    Ok((dir_file, dev, ino))
}

#[cfg(windows)]
fn verify_windows_owner_only_path(path: &Path, expect_dir: bool) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    check_not_symlink_or_reparse(path, &meta, if expect_dir { "directory" } else { "file" })?;
    if expect_dir && !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory private path '{}'",
            path.display()
        )));
    }
    if !expect_dir && !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular private file '{}'",
            path.display()
        )));
    }
    verify_windows_owner_only_dacl(path)
        .map_err(|err| CliError::Config(format!("{err:#}")))
}

/// Strictly verifies an existing private directory (NEVER silently `chmod`ing an insecure
/// existing directory or mutating an existing Windows DACL, preserving `#4651` fail-closed
/// semantics), or creates `dir` with `0700` / protected owner-only Windows DACL when missing.
pub fn verify_or_create_private_dir_strict(dir: &Path) -> Result<VerifiedPrivateDir> {
    #[cfg(unix)]
    {
        let (dir_fd, dir_id) = match std::fs::symlink_metadata(dir) {
            Ok(_) => {
                let (fd, dev, ino) = open_and_verify_private_dir_strict_unix(dir)?;
                (fd, (dev, ino))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
                let (fd, dev, ino) = open_and_verify_private_dir_strict_unix(dir)?;
                (fd, (dev, ino))
            }
            Err(err) => return Err(CliError::Io(err)),
        };
        Ok(VerifiedPrivateDir { dir_fd, dir_id })
    }

    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(dir) {
            Ok(_) => verify_windows_owner_only_path(dir, true)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir)?;
                apply_windows_owner_only_dacl(dir)
                    .map_err(|err| CliError::Config(err.to_string()))?;
                verify_windows_owner_only_path(dir, true)?;
            }
            Err(err) => return Err(CliError::Io(err)),
        }
        Ok(VerifiedPrivateDir {})
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CliError::Config(format!(
                        "refusing symlink or non-directory private path '{}'",
                        dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir)?;
                let meta = std::fs::symlink_metadata(dir)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CliError::Config(format!(
                        "refusing symlink or non-directory private path '{}'",
                        dir.display()
                    )));
                }
            }
            Err(err) => return Err(CliError::Io(err)),
        }
        Ok(VerifiedPrivateDir {})
    }
}

/// Strictly reads `<dir>/<filename>` with pre/post directory `(dev, ino)` TOCTOU pinning on
/// Unix (failing closed on insecure existing `dir` or file without silently `chmod`ing, `#4651`)
/// and protected owner-only DACL verification on Windows. Returns `Ok(None)` when either `dir`
/// or `<dir>/<filename>` does not exist.
pub fn read_private_file_strict_with_dir_pin(
    dir: &Path,
    filename: &str,
    max_bytes: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let path = dir.join(filename);

    #[cfg(unix)]
    let (pre_dir_file, pre_dir_dev_ino) = {
        let Some(dir_file) = open_dir_nofollow_unix(dir)? else {
            return Ok(None);
        };
        use std::os::unix::fs::MetadataExt;
        let dir_meta = dir_file.metadata()?;
        (dir_file, (dir_meta.dev(), dir_meta.ino()))
    };

    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(dir) {
            Ok(dir_meta) => {
                check_not_symlink_or_reparse(dir, &dir_meta, "private directory")?;
                if !dir_meta.file_type().is_dir() {
                    return Err(CliError::Config(format!(
                        "refusing non-directory private path '{}'",
                        dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CliError::Io(err)),
        }
        match std::fs::symlink_metadata(&path) {
            Ok(file_meta) => {
                check_not_symlink_or_reparse(&path, &file_meta, "private file")?;
                if !file_meta.file_type().is_file() {
                    return Err(CliError::Config(format!(
                        "refusing non-regular private file '{}'",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CliError::Io(err)),
        }
        verify_windows_owner_only_path(dir, true)?;
        verify_windows_owner_only_path(&path, false)?;
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CliError::Config(format!(
                        "refusing symlink or non-directory private path '{}'",
                        dir.display()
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
    let file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing to open private file '{}' (symlinks are not allowed): {err}",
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
    check_not_symlink_or_reparse(&path, &meta, "private file")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let verified_dir_id = verify_open_private_dir_strict_unix(dir, &pre_dir_file)?;
        if verified_dir_id != pre_dir_dev_ino {
            return Err(CliError::Config(format!(
                "private directory '{}' changed identity during load",
                dir.display()
            )));
        }
        verify_unix_private_file_meta(&path, &meta, "private file", "insecure mode")?;
        let (_post_dir_file, post_dev, post_ino) = open_and_verify_private_dir_strict_unix(dir)?;
        if (post_dev, post_ino) != verified_dir_id {
            return Err(CliError::Config(format!(
                "refusing load: private directory '{}' was replaced concurrently",
                dir.display()
            )));
        }
        let lstat_meta = std::fs::symlink_metadata(&path)?;
        if lstat_meta.file_type().is_symlink()
            || (lstat_meta.dev(), lstat_meta.ino()) != (meta.dev(), meta.ino())
        {
            return Err(CliError::Config(format!(
                "refusing load: '{}' was replaced concurrently",
                path.display()
            )));
        }
    }

    Ok(Some(read_bounded_zeroizing(
        file,
        &meta,
        &path,
        max_bytes,
        "private file",
    )?))
}

/// Atomically writes `bytes` to `target` inside a [`VerifiedPrivateDir`], refusing to silently
/// `chmod` an overly permissive existing `target`, applying owner-only permissions/DACL before
/// writing secret bytes, re-verifying `dir_guard` before rename, and zero-wiping temp files on error.
pub fn atomic_write_private_strict_in_dir(
    dir: &Path,
    dir_guard: &VerifiedPrivateDir,
    target: &Path,
    bytes: &[u8],
) -> Result<()> {
    verify_optional_regular_owner_file(target)?;

    let tmp_path = random_sibling_temp_path(target, "hogman")?;
    let mut tmp_guard = PrivateTempFileGuard::new(tmp_path.clone());

    {
        let mut file = open_private_new_file(&tmp_path)?;
        #[cfg(windows)]
        {
            apply_windows_owner_only_dacl_file(&file)
                .map_err(|err| CliError::Config(err.to_string()))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    #[cfg(windows)]
    verify_windows_owner_only_path(&tmp_path, false)?;

    dir_guard.verify_unchanged(dir)?;
    rename_replace_atomic(&tmp_path, target)?;
    tmp_guard.commit();
    dir_guard.sync()?;
    Ok(())
}

/// Verifies that an existing `dir` is a real directory owned by the current user (not a symlink
/// or Windows reparse point). Fails closed if missing, non-directory, symlink/reparse, or foreign-owned.
pub fn verify_existing_owner_dir_nofollow(dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    check_not_symlink_or_reparse(dir, &meta, "directory")?;
    if !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory path '{}'",
            dir.display()
        )));
    }
    #[cfg(unix)]
    verify_unix_uid(dir, &meta, "directory")?;
    Ok(())
}

/// Verifies an optional existing file at `path` is a regular file (not a symlink or Windows
/// reparse point) owned by the current user with strict `0600`/`0400` permissions (Unix) or
/// protected owner-only DACL (Windows). Returns `Ok(())` if `path` does not exist.
pub fn verify_optional_regular_owner_file(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            check_not_symlink_or_reparse(path, &meta, "file")?;
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing non-regular file '{}'",
                    path.display()
                )));
            }
            #[cfg(windows)]
            verify_windows_owner_only_dacl(path)
                .map_err(|err| CliError::Config(format!("{err:#}")))?;
            #[cfg(unix)]
            verify_unix_private_file_meta(path, &meta, "file", "insecure mode")?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::Io(err)),
    }
}

/// Opens (and optionally creates) a verified owner-only `0600` file with `O_NOFOLLOW | O_NONBLOCK`
/// on Unix and protected owner-only DACL on Windows, failing closed on symlinks, reparse points,
/// non-regular files, foreign UIDs, or unsafe permission bits.
pub fn open_verified_owner_0600_file(
    path: &Path,
    create: bool,
    append: bool,
) -> Result<std::fs::File> {
    #[cfg(windows)]
    let existed_before = match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };
    verify_optional_regular_owner_file(path)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    if append {
        opts.append(true);
    } else {
        opts.write(true);
    }
    opts.create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|err| {
        CliError::Config(format!(
            "failed opening owner-only file '{}' with O_NOFOLLOW: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular file '{}'",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        check_not_symlink_or_reparse(path, &meta, "file")?;
        if !existed_before {
            apply_windows_owner_only_dacl(path)
                .map_err(|err| CliError::Config(err.to_string()))?;
        }
        verify_windows_owner_only_dacl(path)
            .map_err(|err| CliError::Config(format!("{err:#}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        verify_unix_private_file_meta(path, &meta, "file", "unsafe mode")?;
        if (meta.permissions().mode() & 0o7777) != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    let existed = match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            check_not_symlink_or_reparse(dir, &meta, "private directory")?;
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
        create_dir_all_with_mode(dir, 0o700)?;
    }

    // Re-verify metadata after creation before touching permissions/ACLs.
    let meta = std::fs::symlink_metadata(dir)?;
    check_not_symlink_or_reparse(dir, &meta, "private directory")?;
    if !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory private path '{}'",
            dir.display()
        )));
    }
    #[cfg(windows)]
    {
        if !existed {
            apply_windows_owner_only_dacl(dir)
                .map_err(|err| CliError::Config(err.to_string()))?;
        }
        verify_windows_owner_only_dacl(dir)
            .map_err(|err| CliError::Config(format!("{err:#}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_file = open_dir_nofollow_unix(dir)?.ok_or_else(|| {
            CliError::Config(format!(
                "private directory '{}' disappeared during setup",
                dir.display()
            ))
        })?;
        let fd_meta = dir_file.metadata()?;
        verify_unix_uid(dir, &fd_meta, "private directory")?;
        if (fd_meta.permissions().mode() & 0o7777) != 0o700 {
            dir_file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Best-effort upgrade tightening for an existing private subdirectory (such as
/// `<state_dir>/pobox` or `<state_dir>/pens`) that earlier versions may have created as an
/// intermediate `0755` directory via `std::fs::create_dir_all`.
///
/// - Never creates missing directories (`NotFound` is a quiet no-op).
/// - Never follows symlinks or Windows NTFS reparse points/junctions and never touches
///   non-directories or foreign-owned directories (emits a `tracing::warn!` and returns
///   without mutating permissions).
/// - On Unix, atomically opens with `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`, verifies owner
///   UID on the open descriptor, and tightens `(mode & 0o7777) != 0o700` to `0o700` via
///   `fchmod`.
pub fn tighten_existing_private_subdir_best_effort(dir: &Path) {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "skipping private subdirectory permission tightening: failed inspecting metadata"
            );
            return;
        }
    };

    if is_symlink_or_reparse_point(&meta) || !meta.file_type().is_dir() {
        tracing::warn!(
            "skipping private subdirectory permission tightening: path is a symlink, reparse point, or non-directory"
        );
    } else {
        tighten_existing_private_subdir_platform(dir);
    }
}

fn tighten_existing_private_subdir_platform(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir_file = match open_dir_nofollow_unix(dir) {
            Ok(Some(f)) => f,
            Ok(None) => return,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "skipping private subdirectory permission tightening: refused O_NOFOLLOW open"
                );
                return;
            }
        };

        let fd_meta = match dir_file.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "skipping private subdirectory permission tightening: failed inspecting open directory descriptor"
                );
                return;
            }
        };
        if !fd_meta.file_type().is_dir() {
            tracing::warn!(
                "skipping private subdirectory permission tightening: opened descriptor is not a directory"
            );
            return;
        }

        let expected_uid = match current_uid() {
            Ok(uid) => uid,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "skipping private subdirectory permission tightening: failed determining current UID"
                );
                return;
            }
        };
        if fd_meta.uid() != expected_uid {
            tracing::warn!(
                actual_uid = fd_meta.uid(),
                expected_uid,
                "skipping private subdirectory permission tightening: directory owned by different UID"
            );
            return;
        }

        let mode = fd_meta.permissions().mode() & 0o7777;
        if mode != 0o700
            && let Err(err) = dir_file.set_permissions(std::fs::Permissions::from_mode(0o700))
        {
            tracing::warn!(
                error = %err,
                "failed tightening existing private subdirectory permissions to 0700"
            );
        }
    }

    #[cfg(not(unix))]
    let _ = dir;
}

/// Maximum bytes overwritten with zeroes before unlinking a private file (64 MiB).
const MAX_WIPE_ZERO_BYTES: u64 = 64 * 1024 * 1024;
/// Reusable chunk size for zero-overwriting private files (64 KiB).
const WIPE_ZERO_CHUNK_BYTES: usize = 64 * 1024;
/// Filename of the retired Wave 4C-1 PO Box webhook wake store inside `pens/<gid>/`.
const RETIRED_WAKES_FILENAME: &str = "wakes.json";
/// Directory name of the retired pre-Wave-4C-2 sealed `SecretDrop` store inside `pobox/<gid>/`.
const RETIRED_SEALED_SECRETS_DIRNAME: &str = "sealed_secrets";
/// Directory name of the retired pre-Wave-4C-2 `agent_results/` store inside `pobox/<gid>/`.
const RETIRED_AGENT_RESULTS_DIRNAME: &str = "agent_results";

pub fn wipe_and_remove_private_file(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(path) {
            Ok(sym) => {
                check_not_symlink_or_reparse(path, &sym, "private file")?;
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
        if let Err(err) = verify_windows_private_owner(path) {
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
            verify_unix_uid(path, &meta, "private file")?;
            #[cfg(windows)]
            check_not_symlink_or_reparse(path, &meta, "private file")?;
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
/// (`#6610`).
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

fn cleanup_retired_pobox_subdir_in_pobox_dir(
    pobox_pen_dir: &Path,
    dirname: &str,
    uid_label: &str,
    non_empty_warn_msg: &str,
) -> Result<bool> {
    let pen_meta = match std::fs::symlink_metadata(pobox_pen_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    if is_symlink_or_reparse_point(&pen_meta) || !pen_meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing to clean retired {dirname}/ inside symlink or non-directory {}",
            pobox_pen_dir.display()
        )));
    }

    let target_dir = pobox_pen_dir.join(dirname);
    let target_meta = match std::fs::symlink_metadata(&target_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    if is_symlink_or_reparse_point(&target_meta) || !target_meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing to wipe retired {dirname}/ {}: symlink or non-directory",
            target_dir.display()
        )));
    }
    #[cfg(unix)]
    verify_unix_uid(&target_dir, &target_meta, uid_label)?;
    #[cfg(not(unix))]
    let _ = uid_label;
    #[cfg(windows)]
    verify_windows_private_owner(&target_dir)
        .map_err(|err| CliError::Config(format!("{err:#}")))?;

    let mut first_refusal: Option<CliError> = None;
    let mut regular_files: Vec<PathBuf> = Vec::new();
    let read_dir = match std::fs::read_dir(&target_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    for entry_res in read_dir {
        let entry = entry_res?;
        let child_path = entry.path();
        let child_meta = match std::fs::symlink_metadata(&child_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(CliError::Io(err)),
        };
        if is_symlink_or_reparse_point(&child_meta) || !child_meta.file_type().is_file() {
            if first_refusal.is_none() {
                first_refusal = Some(CliError::Config(format!(
                    "refusing to wipe retired {dirname} entry {}: symlink or non-regular file",
                    child_path.display()
                )));
            }
            continue;
        }
        regular_files.push(child_path);
    }

    if !regular_files.is_empty() {
        tracing::warn!(
            wiped_file_count = regular_files.len(),
            "{non_empty_warn_msg}"
        );
    }

    for child_path in &regular_files {
        if let Err(err) = wipe_and_remove_private_file(child_path)
            && first_refusal.is_none()
        {
            first_refusal = Some(err);
        }
    }

    if let Some(err) = first_refusal {
        return Err(err);
    }

    match std::fs::remove_dir(&target_dir) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(CliError::Io(err)),
    }
}

fn cleanup_retired_pobox_subdir(
    state_dir: &Path,
    group_id: &GroupId,
    dirname: &str,
    uid_label: &str,
    non_empty_warn_msg: &str,
) -> Result<bool> {
    let pobox_dir = state_dir.join("pobox");
    let pobox_meta = match std::fs::symlink_metadata(&pobox_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    if is_symlink_or_reparse_point(&pobox_meta) || !pobox_meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing to clean retired {dirname}/ under symlink or non-directory {}",
            pobox_dir.display()
        )));
    }
    cleanup_retired_pobox_subdir_in_pobox_dir(
        &pobox_dir.join(group_id.to_hex()),
        dirname,
        uid_label,
        non_empty_warn_msg,
    )
}

const RETIRED_SEALED_SECRETS_WARN_MSG: &str = "retired pre-Wave-4C-2 SecretDrop store (sealed_secrets/) is non-empty and is being zero-wiped and removed on upgrade per D-127; unread legacy secret drops are discarded; use `hogman send` for sensitive file transfers or app-layer encryption over `hogman msg --app`";
const RETIRED_AGENT_RESULTS_WARN_MSG: &str = "retired v0.2.14 PO Box agent_results/ store is non-empty and is being zero-wiped and removed on upgrade; legacy app/agent result blobs are discarded; use `hogman msg --app` and unified `envelopes/` going forward";

/// One-time zero-wipe cleanup for a retired `<pobox_pen_dir>/sealed_secrets/` directory left on
/// disk by pre-Wave-4C-2 versions (`#6610`, `D-127`).
///
/// Strictly refuses symlinks and Windows NTFS reparse points/junctions on `<pobox_pen_dir>`,
/// `sealed_secrets/`, and every child inside `sealed_secrets/`; emits a single secret-free
/// `tracing::warn!` (file count only) BEFORE zero-wiping when at least one regular file is
/// present; zero-wipes every regular file via [`wipe_and_remove_private_file`]; and removes the
/// empty `sealed_secrets/` directory.
pub fn cleanup_retired_sealed_secrets_dir_in_pobox_dir(pobox_pen_dir: &Path) -> Result<bool> {
    cleanup_retired_pobox_subdir_in_pobox_dir(
        pobox_pen_dir,
        RETIRED_SEALED_SECRETS_DIRNAME,
        "retired sealed_secrets directory",
        RETIRED_SEALED_SECRETS_WARN_MSG,
    )
}

/// One-time zero-wipe cleanup for a retired `<state_dir>/pobox/<group_id>/sealed_secrets/`
/// directory (`#6610`).
pub fn cleanup_retired_sealed_secrets_dir(state_dir: &Path, group_id: &GroupId) -> Result<bool> {
    cleanup_retired_pobox_subdir(
        state_dir,
        group_id,
        RETIRED_SEALED_SECRETS_DIRNAME,
        "retired sealed_secrets directory",
        RETIRED_SEALED_SECRETS_WARN_MSG,
    )
}

/// One-time zero-wipe cleanup for a retired `<pobox_pen_dir>/agent_results/` directory left on
/// disk by `v0.2.14` versions.
///
/// Mirrors [`cleanup_retired_sealed_secrets_dir_in_pobox_dir`]: strictly refuses symlinks and
/// Windows NTFS reparse points/junctions on `<pobox_pen_dir>`, `agent_results/`, and every child
/// inside `agent_results/`; emits a single secret-free `tracing::warn!` (file count only) BEFORE
/// zero-wiping when at least one regular file is present; zero-wipes every regular file via
/// [`wipe_and_remove_private_file`]; and removes the empty `agent_results/` directory.
pub fn cleanup_retired_agent_results_dir_in_pobox_dir(pobox_pen_dir: &Path) -> Result<bool> {
    cleanup_retired_pobox_subdir_in_pobox_dir(
        pobox_pen_dir,
        RETIRED_AGENT_RESULTS_DIRNAME,
        "retired agent_results directory",
        RETIRED_AGENT_RESULTS_WARN_MSG,
    )
}

/// One-time zero-wipe cleanup for a retired `<state_dir>/pobox/<group_id>/agent_results/`
/// directory left on disk by `v0.2.14` versions.
pub fn cleanup_retired_agent_results_dir(state_dir: &Path, group_id: &GroupId) -> Result<bool> {
    cleanup_retired_pobox_subdir(
        state_dir,
        group_id,
        RETIRED_AGENT_RESULTS_DIRNAME,
        "retired agent_results directory",
        RETIRED_AGENT_RESULTS_WARN_MSG,
    )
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

fn check_target_not_symlink_or_non_regular_if_exists(target: &Path, label: &str) -> Result<()> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            check_not_symlink_or_reparse(target, &meta, label)?;
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to overwrite non-regular {label} '{}'",
                    target.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::Io(err)),
    }
}

fn atomic_write_private_inner(
    target: &Path,
    bytes: &[u8],
    ensure_parent_private: bool,
) -> Result<()> {
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        if ensure_parent_private {
            ensure_private_dir(parent)?;
        } else if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    check_target_not_symlink_or_non_regular_if_exists(target, "private file")?;

    let tmp_path = random_sibling_temp_path(target, "hogman")?;
    let mut tmp_guard = PrivateTempFileGuard::new(tmp_path.clone());

    {
        let mut file = open_private_new_file(&tmp_path)?;
        #[cfg(windows)]
        {
            apply_windows_owner_only_dacl_file(&file)
                .map_err(|err| CliError::Config(err.to_string()))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    check_target_not_symlink_or_non_regular_if_exists(target, "private file")?;
    rename_replace_atomic(&tmp_path, target)?;
    tmp_guard.commit();
    #[cfg(unix)]
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_parent_dir_unix(parent);
    }
    Ok(())
}

/// Atomically writes `bytes` to `target` with `0600` (Unix) / protected owner-only DACL
/// (Windows), ensuring the parent directory is also private (`0700` / owner-only DACL).
pub fn atomic_write_private(target: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_private_inner(target, bytes, true)
}

/// Atomically writes `bytes` to a user-chosen output `target` with `0600` (Unix) / protected
/// owner-only DACL applied before writing secret bytes (Windows), rejecting symlinks/reparse
/// points/non-regular targets without mutating an existing parent directory's permissions.
pub fn atomic_write_private_user_path(target: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_private_inner(target, bytes, false)
}

/// Exclusively writes `bytes` to a brand-new `target` with `0600` (Unix, via sibling `create_new`
/// temp + `hard_link`) or protected owner-only DACL applied on the open handle before writing
/// bytes (Windows, via `create_new` + `PRIVATE_NEW_FILE_ACCESS_MODE`), failing closed if
/// `target` already exists (including symlinks or reparse points).
pub fn write_private_file_exclusive(target: &Path, bytes: &[u8]) -> Result<()> {
    match std::fs::symlink_metadata(target) {
        Ok(_) => {
            return Err(CliError::Config(format!(
                "refusing to overwrite existing output file '{}' (pass --force to overwrite)",
                target.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty())
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)?;
    }

    #[cfg(unix)]
    {
        let tmp_path = random_sibling_temp_path(target, "hogman-secret")?;
        let mut tmp_guard = PrivateTempFileGuard::new(tmp_path.clone());
        let mut file = open_private_new_file(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::hard_link(&tmp_path, target).map_err(|err| {
            CliError::Config(format!(
                "failed linking secret file into place at '{}' (pass --force to overwrite if it already exists): {err}",
                target.display()
            ))
        })?;
        // Hard link succeeded: unlink staging alias without zero-wiping the shared inode!
        tmp_guard.commit();
        let _ = std::fs::remove_file(&tmp_path);
        Ok(())
    }

    #[cfg(windows)]
    {
        let mut file = open_private_new_file(target).map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                CliError::Config(format!(
                    "refusing to overwrite existing output file '{}' (pass --force to overwrite)",
                    target.display()
                ))
            } else {
                CliError::Io(err)
            }
        })?;
        let mut guard = PrivateTempFileGuard::new(target.to_path_buf());
        apply_windows_owner_only_dacl_file(&file)
            .map_err(|err| CliError::Config(err.to_string()))?;
        let meta = file.metadata()?;
        check_not_symlink_or_reparse(target, &meta, "output file")?;
        if !meta.file_type().is_file() {
            return Err(CliError::Config(format!(
                "refusing non-regular output file '{}'",
                target.display()
            )));
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        verify_windows_owner_only_path(target, false)?;
        guard.commit();
        Ok(())
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        let mut file = open_private_new_file(target).map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                CliError::Config(format!(
                    "refusing to overwrite existing output file '{}' (pass --force to overwrite)",
                    target.display()
                ))
            } else {
                CliError::Io(err)
            }
        })?;
        let mut guard = PrivateTempFileGuard::new(target.to_path_buf());
        file.write_all(bytes)?;
        file.sync_all()?;
        guard.commit();
        Ok(())
    }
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

    check_target_not_symlink_or_non_regular_if_exists(target, "file")?;

    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_path = random_sibling_temp_path(target, "hogman-export")?;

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
        check_target_not_symlink_or_non_regular_if_exists(target, "file")?;
        rename_replace_atomic(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Creates missing components of `dir` with `create_mode` (Unix) without loosening permissions
/// on pre-existing directories, refusing `..` traversal or non-directories along segments.
pub fn create_dir_all_with_mode(dir: &Path, create_mode: u32) -> Result<()> {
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
                return Err(CliError::Config(format!(
                    "directory path '{}' must not contain '..'",
                    dir.display()
                )));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if !meta.file_type().is_symlink() && !meta.is_dir() {
                            return Err(CliError::Config(format!(
                                "ancestor '{}' is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        #[cfg(unix)]
                        let create_res = {
                            use std::os::unix::fs::DirBuilderExt;
                            std::fs::DirBuilder::new().mode(create_mode).create(&cur)
                        };
                        #[cfg(not(unix))]
                        let create_res = std::fs::create_dir(&cur);
                        match create_res {
                            Ok(()) => {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    let dir_file = open_dir_nofollow_unix(&cur)?.ok_or_else(|| {
                                        CliError::Config(format!(
                                            "newly created directory '{}' disappeared during setup",
                                            cur.display()
                                        ))
                                    })?;
                                    let fd_meta = dir_file.metadata()?;
                                    if (fd_meta.permissions().mode() & 0o7777) != create_mode {
                                        dir_file.set_permissions(
                                            std::fs::Permissions::from_mode(create_mode),
                                        )?;
                                    }
                                }
                                #[cfg(not(unix))]
                                let _ = create_mode;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                let meta = std::fs::symlink_metadata(&cur)?;
                                if is_symlink_or_reparse_point(&meta) || !meta.is_dir() {
                                    return Err(CliError::Config(format!(
                                        "ancestor '{}' is not a real directory",
                                        cur.display()
                                    )));
                                }
                            }
                            Err(e) => return Err(CliError::Io(e)),
                        }
                    }
                    Err(err) => return Err(CliError::Io(err)),
                }
            }
        }
    }
    Ok(())
}

/// Verifies an optional existing regular target file is owned by the current user and is not a
/// symlink, Windows reparse point, or non-regular file (re-checking via `O_NOFOLLOW | O_NONBLOCK`
/// open on Unix). Returns `Ok(())` when `target` does not exist.
pub fn verify_regular_target_owner_nofollow(target: &Path) -> Result<()> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            check_not_symlink_or_reparse(target, &meta, "target")?;
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to overwrite non-regular file '{}'",
                    target.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
                let expected_uid = current_uid().map_err(CliError::Config)?;
                if meta.uid() != expected_uid {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite '{}' owned by UID {} (expected {expected_uid})",
                        target.display(),
                        meta.uid()
                    )));
                }
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(unix_o_nofollow() | unix_o_nonblock())
                    .open(target)
                    .map_err(|err| {
                        CliError::Config(format!(
                            "refusing to overwrite '{}' (O_NOFOLLOW check failed): {err}",
                            target.display()
                        ))
                    })?;
                let fmeta = f.metadata()?;
                if !fmeta.file_type().is_file() || fmeta.uid() != expected_uid {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite '{}': target changed during verification",
                        target.display()
                    )));
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::Io(err)),
    }
}

/// Atomically writes `bytes` to `target` with `O_NOFOLLOW`, owner verification, regular-file
/// verification, explicit `file_mode` enforcement, CSPRNG temp staging, and parent dir `fsync`.
pub fn atomic_write_verified_file(
    target: &Path,
    bytes: &[u8],
    file_mode: u32,
    create_dir_mode: u32,
) -> Result<()> {
    let _base_name = target.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        CliError::Config(format!(
            "refusing to write '{}': path must end in a valid UTF-8 filename",
            target.display()
        ))
    })?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            CliError::Config(format!(
                "refusing to write '{}': missing parent directory",
                target.display()
            ))
        })?;

    create_dir_all_with_mode(parent, create_dir_mode)?;

    let parent_meta = std::fs::symlink_metadata(parent)?;
    if is_symlink_or_reparse_point(&parent_meta) || !parent_meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing to write '{}': parent '{}' is a symlink or not a directory",
            target.display(),
            parent.display()
        )));
    }
    #[cfg(unix)]
    verify_unix_uid(parent, &parent_meta, "parent directory")?;

    verify_regular_target_owner_nofollow(target)?;

    let tmp_path = random_sibling_temp_path(target, "hogman")?;
    let res: Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(file_mode)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock());
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(file_mode))?;
        }
        #[cfg(not(unix))]
        let _ = file_mode;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        verify_regular_target_owner_nofollow(target)?;
        rename_replace_atomic(&tmp_path, target)?;

        #[cfg(unix)]
        sync_parent_dir_unix(parent);
        Ok(())
    })();

    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Safely removes an existing regular file owned by the current user, refusing symlinks,
/// Windows reparse points, directories, or foreign-owned files. Returns `Ok(true)` if removed,
/// `Ok(false)` if absent.
pub fn remove_verified_regular_file(target: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            check_not_symlink_or_reparse(target, &meta, "file")?;
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to remove non-regular file '{}'",
                    target.display()
                )));
            }
            #[cfg(unix)]
            verify_unix_uid(target, &meta, "file")?;
            std::fs::remove_file(target)?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CliError::Io(err)),
    }
}

/// Opens `<root_dir>/.state.lock` safely (`0700` parent dir, `0600` + `O_NOFOLLOW | O_NONBLOCK`
/// on Unix, verified regular file owned by current UID with no group/other permission bits, and
/// non-reparse-point protected Windows DACL).
fn open_state_lock_file(root_dir: &Path) -> Result<std::fs::File> {
    ensure_private_dir(root_dir)?;
    open_verified_owner_0600_file(&root_dir.join(".state.lock"), true, false)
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
        if matches!(comp, Component::ParentDir) {
            return Err(CliError::Config(format!(
                "file path {} must not contain '..' traversal components",
                path.display()
            )));
        }
    }
    Ok(())
}

fn verify_strict_ancestors_no_symlinks(dir: &Path) -> Result<StrictAncestorCheck> {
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

                if is_symlink_or_reparse_point(&lmeta) {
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
pub fn read_strict_owner_file_optional(path: &Path, max_bytes: u64) -> Result<Option<String>> {
    validate_strict_file_path_basic(path)?;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match verify_strict_ancestors_no_symlinks(parent)? {
            StrictAncestorCheck::AllExist => {}
            StrictAncestorCheck::MissingSuffix => return Ok(None),
        }
    }

    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let Some(raw) = read_private_file_bounded_readonly(path, max_usize)? else {
        return Ok(None);
    };
    String::from_utf8(raw.to_vec()).map(Some).map_err(|err| {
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
/// `ERROR_ACCESS_DENIED` / `PermissionDenied`).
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

/// Validates `path` against strict no-follow / no-reparse-point directory confinement rules
/// (rejecting root, home dir, system dirs, dot-prefixed segments, symlinks/junctions, and
/// every entry in `forbidden_folder_roots`) and returns the already-opened directory handle.
pub fn open_validated_folder_file(
    path: &Path,
    forbidden_folder_roots: Vec<PathBuf>,
) -> Result<std::fs::File> {
    let policy = hogman_net::target_validation::TargetValidationPolicy::default()
        .with_forbidden_folder_roots(forbidden_folder_roots);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let home = std::env::var_os("HOME").map(PathBuf::from);
        hogman_net::target_validation::open_validated_folder_file_with_home(
            path,
            &policy,
            home.as_deref(),
            |p| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(unix_o_nofollow() | unix_o_nonblock())
                    .open(p)
            },
        )
        .map_err(|err| CliError::Config(err.to_string()))
    }
    #[cfg(windows)]
    {
        let home = hogman_net::target_validation::default_user_home_dir();
        hogman_net::target_validation::open_validated_folder_file_with_home(
            path,
            &policy,
            home.as_deref(),
            hogman_net::target_validation::open_windows_folder_nofollow,
        )
        .map_err(|err| CliError::Config(err.to_string()))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, policy);
        Err(CliError::Config(
            "folder validation is not supported on this platform".to_owned(),
        ))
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
