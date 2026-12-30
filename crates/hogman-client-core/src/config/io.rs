use std::io::{Read, Write};
use std::path::Path;

use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{CliError, Result};

use super::types::{CONFIG_FILENAME, HogmanConfig, MAX_CONFIG_BYTES, config_path};

/// Opens an existing `state_dir` on Unix with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`
/// (failing closed on symlinks/non-directories) and returns `Ok(None)` when `state_dir` does not
/// exist yet.
#[cfg(unix)]
fn open_state_dir_unix(state_dir: &Path) -> Result<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).custom_flags(
        crate::state::unix_o_directory()
            | crate::state::unix_o_nofollow()
            | crate::state::unix_o_nonblock(),
    );
    match opts.open(state_dir) {
        Ok(f) => Ok(Some(f)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CliError::Config(format!(
            "refusing unsafe state directory '{}' (symlinks are not allowed): {err}",
            state_dir.display()
        ))),
    }
}

/// Verifies via `fstat` on an already-opened directory handle that `state_dir` is a real
/// directory owned by the current UID with strict `0700` owner-only permissions
/// (`mode & 0o077 == 0`) — NEVER silently `chmod`ing an overly permissive directory (`#4651` #1).
/// Returns `(dev, ino)` for pre/post TOCTOU pinning.
#[cfg(unix)]
fn verify_open_state_dir_unix(state_dir: &Path, dir_file: &std::fs::File) -> Result<(u64, u64)> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = dir_file.metadata()?;
    if !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory state path '{}'",
            state_dir.display()
        )));
    }
    let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
    if meta.uid() != expected_uid {
        return Err(CliError::Config(format!(
            "refusing state directory '{}' owned by UID {} (expected UID {expected_uid})",
            state_dir.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o077) != 0 {
        return Err(CliError::Config(format!(
            "refusing state directory '{}' with insecure mode {:04o} (must be 0700; fix permissions manually with `chmod 700`)",
            state_dir.display(),
            mode
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn open_and_verify_existing_state_dir_unix(state_dir: &Path) -> Result<(std::fs::File, u64, u64)> {
    let dir_file = open_state_dir_unix(state_dir)?.ok_or_else(|| {
        CliError::Config(format!(
            "state directory '{}' disappeared during operation",
            state_dir.display()
        ))
    })?;
    let (dev, ino) = verify_open_state_dir_unix(state_dir, &dir_file)?;
    Ok((dir_file, dev, ino))
}

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` flag (`0x0400`) covering symlinks, junctions, and
/// mount points (`#4651` #1).
#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
fn verify_windows_not_reparse_point(path: &Path, meta: &std::fs::Metadata) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(CliError::Config(format!(
            "refusing Windows symlink or reparse point '{}'",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn verify_windows_owner_only_path(path: &Path, expect_dir: bool) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    verify_windows_not_reparse_point(path, &meta)?;
    if expect_dir && !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory state path '{}'",
            path.display()
        )));
    }
    if !expect_dir && !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular config file '{}'",
            path.display()
        )));
    }
    crate::windows_acl::verify_windows_owner_only_dacl(path)
        .map_err(|err| CliError::Config(format!("{err:#}")))
}

#[cfg(all(not(unix), not(windows)))]
fn verify_existing_state_dir_other(state_dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(state_dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing symlink or non-directory state path '{}'",
            state_dir.display()
        )));
    }
    Ok(())
}

/// Applies a protected private Windows DACL granting Full Control strictly to
/// `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`
/// on `path` without `unsafe` code (`#4651` #1, `N6`).
#[cfg(windows)]
fn apply_windows_owner_only_dacl(path: &Path) -> Result<()> {
    crate::windows_acl::apply_windows_owner_only_dacl(path)
        .map_err(|err| CliError::Config(err.to_string()))
}

/// Formats a `serde_json::Error` reporting ONLY error category and line/column — strictly
/// omitting raw file contents, field names, or secret values (`#4651` #4).
fn format_redacted_json_error(path: &Path, err: &serde_json::Error) -> CliError {
    let line = err.line();
    let col = err.column();
    let kind = match err.classify() {
        serde_json::error::Category::Io => "I/O error while reading",
        serde_json::error::Category::Syntax => "invalid JSON syntax in",
        serde_json::error::Category::Data => "unknown field or invalid value type in",
        serde_json::error::Category::Eof => "unexpected end of JSON in",
    };
    CliError::Config(format!(
        "{kind} {} at line {line} column {col} (file contents omitted for safety)",
        path.display()
    ))
}

/// Loads and strictly validates `<state_dir>/config.json` enforcing all `#4651` invariants.
///
/// Returns `Ok(HogmanConfig::default())` when `config.json` does not exist.
pub fn load_config(state_dir: &Path, allow_insecure_http: bool) -> Result<HogmanConfig> {
    crate::dev_guard::ensure_not_prod_state_dir(state_dir)?;
    let path = config_path(state_dir);

    #[cfg(unix)]
    let (pre_dir_file, pre_dir_dev_ino) = {
        let Some(dir_file) = open_state_dir_unix(state_dir)? else {
            return Ok(HogmanConfig::default());
        };
        use std::os::unix::fs::MetadataExt;
        let dir_meta = dir_file.metadata()?;
        (dir_file, (dir_meta.dev(), dir_meta.ino()))
    };

    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(state_dir) {
            Ok(dir_meta) => {
                verify_windows_not_reparse_point(state_dir, &dir_meta)?;
                if !dir_meta.file_type().is_dir() {
                    return Err(CliError::Config(format!(
                        "refusing non-directory state path '{}'",
                        state_dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(HogmanConfig::default());
            }
            Err(err) => return Err(CliError::Io(err)),
        }
        match std::fs::symlink_metadata(&path) {
            Ok(file_meta) => {
                verify_windows_not_reparse_point(&path, &file_meta)?;
                if !file_meta.file_type().is_file() {
                    return Err(CliError::Config(format!(
                        "refusing non-regular config file '{}'",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(HogmanConfig::default());
            }
            Err(err) => return Err(CliError::Io(err)),
        }
        // Verify protected Windows DACL ({current user SID, NT AUTHORITY\SYSTEM (S-1-5-18),
        // BUILTIN\Administrators (S-1-5-32-544)}) on BOTH state_dir and config.json before reading.
        verify_windows_owner_only_path(state_dir, true)?;
        verify_windows_owner_only_path(&path, false)?;
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        match std::fs::symlink_metadata(state_dir) {
            Ok(_) => verify_existing_state_dir_other(state_dir)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(HogmanConfig::default());
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }

    let file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HogmanConfig::default());
        }
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing to open config file '{}' (symlinks are not allowed): {err}",
                path.display()
            )));
        }
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular config file '{}'",
            path.display()
        )));
    }
    #[cfg(windows)]
    verify_windows_not_reparse_point(&path, &meta)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Enforce strict 0700 + owner UID on the pre-opened state_dir fd (never silently chmod!).
        let verified_dir_id = verify_open_state_dir_unix(state_dir, &pre_dir_file)?;
        if verified_dir_id != pre_dir_dev_ino {
            return Err(CliError::Config(format!(
                "state directory '{}' changed identity during config load",
                state_dir.display()
            )));
        }
        let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
        if meta.uid() != expected_uid {
            return Err(CliError::Config(format!(
                "refusing config file '{}' owned by UID {} (expected UID {expected_uid})",
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(CliError::Config(format!(
                "refusing config file '{}' with insecure mode {:04o} (must be 0600; fix permissions manually with `chmod 600`)",
                path.display(),
                mode
            )));
        }
        // Post-open TOCTOU verification: confirm state_dir was not swapped between dir open and
        // config.json open, and that lstat(path) still identifies the exact opened inode.
        let (_post_dir_file, post_dev, post_ino) =
            open_and_verify_existing_state_dir_unix(state_dir)?;
        if (post_dev, post_ino) != verified_dir_id {
            return Err(CliError::Config(format!(
                "refusing config load: state directory '{}' was replaced concurrently",
                state_dir.display()
            )));
        }
        let lstat_meta = std::fs::symlink_metadata(&path)?;
        if lstat_meta.file_type().is_symlink()
            || (lstat_meta.dev(), lstat_meta.ino()) != (meta.dev(), meta.ino())
        {
            return Err(CliError::Config(format!(
                "refusing config load: '{}' was replaced concurrently",
                path.display()
            )));
        }
    }

    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(CliError::Config(format!(
            "config file '{}' exceeds maximum {MAX_CONFIG_BYTES}-byte limit",
            path.display()
        )));
    }

    let mut raw = Zeroizing::new(Vec::new());
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_CONFIG_BYTES {
        return Err(CliError::Config(format!(
            "config file '{}' exceeds maximum {MAX_CONFIG_BYTES}-byte limit",
            path.display()
        )));
    }

    let cfg: HogmanConfig =
        serde_json::from_slice(&raw).map_err(|err| format_redacted_json_error(&path, &err))?;
    cfg.validate(allow_insecure_http)?;
    Ok(cfg)
}

/// Loads the optional validated upstream proxy URL from `<state_dir>/config.json`.
pub fn load_configured_proxy(state_dir: &Path, allow_insecure_http: bool) -> Result<Option<Url>> {
    let cfg = load_config(state_dir, allow_insecure_http)?;
    cfg.validated_proxy_url()
}

/// Atomically persists `config` to `<state_dir>/config.json` (`0600` temp file + `sync_all()` +
/// `rename()` + dir sync on Unix; protected Windows DACL granting Full Control strictly to
/// `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`),
/// serialized behind `<state_dir>/.state.lock`, refusing to silently `chmod` overly permissive
/// existing directories or files and refusing symlinks (`#4651` #1–#3, `CC-10`).
pub fn save_config(
    state_dir: &Path,
    config: &HogmanConfig,
    allow_insecure_http: bool,
) -> Result<()> {
    crate::dev_guard::ensure_not_prod_state_dir(state_dir)?;
    let bytes = serialize_validated_config(config, allow_insecure_http)?;
    let dir_guard = verify_or_create_state_dir_strict(state_dir)?;
    let _lock = crate::state::acquire_state_lock_exclusive(state_dir)?;
    save_config_bytes_locked(state_dir, &bytes, &dir_guard)
}

/// Atomically loads `<state_dir>/config.json`, applies `mutate`, validates, and persists the
/// updated configuration while holding exclusive `<state_dir>/.state.lock` across the entire
/// read-modify-write cycle (`CC-10`).
///
/// When `config.json` does not exist yet and `mutate` makes no change to the default config, no
/// file is created on disk.
pub fn mutate_config_atomic<F>(
    state_dir: &Path,
    allow_insecure_http: bool,
    mutate: F,
) -> Result<HogmanConfig>
where
    F: FnOnce(&mut HogmanConfig) -> Result<()>,
{
    let dir_guard = verify_or_create_state_dir_strict(state_dir)?;
    let _lock = crate::state::acquire_state_lock_exclusive(state_dir)?;
    let existed = match std::fs::symlink_metadata(config_path(state_dir)) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };
    let mut cfg = load_config(state_dir, allow_insecure_http)?;
    let before = cfg.clone();
    mutate(&mut cfg)?;
    if !existed && cfg == before {
        return Ok(cfg);
    }
    let bytes = serialize_validated_config(&cfg, allow_insecure_http)?;
    save_config_bytes_locked(state_dir, &bytes, &dir_guard)?;
    Ok(cfg)
}

fn serialize_validated_config(
    config: &HogmanConfig,
    allow_insecure_http: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    config.validate(allow_insecure_http)?;

    let mut bytes = Zeroizing::new(
        serde_json::to_vec_pretty(config)
            .map_err(|err| CliError::Config(format!("failed serializing config.json: {err}")))?,
    );
    bytes.push(b'\n');
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(CliError::Config(format!(
            "serialized config.json ({} bytes) exceeds maximum {MAX_CONFIG_BYTES}-byte limit",
            bytes.len()
        )));
    }
    Ok(bytes)
}

struct VerifiedStateDir {
    #[cfg(unix)]
    dir_fd: std::fs::File,
    #[cfg(unix)]
    dir_id: (u64, u64),
}

fn verify_or_create_state_dir_strict(state_dir: &Path) -> Result<VerifiedStateDir> {
    #[cfg(unix)]
    {
        let (dir_fd, dir_id) = match std::fs::symlink_metadata(state_dir) {
            Ok(_) => {
                // Existing state_dir MUST already satisfy 0700 + current UID (NEVER silently chmod!).
                let (fd, dev, ino) = open_and_verify_existing_state_dir_unix(state_dir)?;
                (fd, (dev, ino))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(state_dir)?;
                let (fd, dev, ino) = open_and_verify_existing_state_dir_unix(state_dir)?;
                (fd, (dev, ino))
            }
            Err(err) => return Err(CliError::Io(err)),
        };
        Ok(VerifiedStateDir { dir_fd, dir_id })
    }

    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(state_dir) {
            Ok(_) => {
                verify_windows_owner_only_path(state_dir, true)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(state_dir)?;
                apply_windows_owner_only_dacl(state_dir)?;
                verify_windows_owner_only_path(state_dir, true)?;
            }
            Err(err) => return Err(CliError::Io(err)),
        }
        Ok(VerifiedStateDir {})
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        match std::fs::symlink_metadata(state_dir) {
            Ok(_) => verify_existing_state_dir_other(state_dir)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(state_dir)?;
                verify_existing_state_dir_other(state_dir)?;
            }
            Err(err) => return Err(CliError::Io(err)),
        }
        Ok(VerifiedStateDir {})
    }
}

fn save_config_bytes_locked(
    state_dir: &Path,
    bytes: &[u8],
    dir_guard: &VerifiedStateDir,
) -> Result<()> {
    #[cfg(not(unix))]
    let _ = dir_guard;
    let target = config_path(state_dir);
    match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to overwrite symlink or non-regular config file '{}'",
                    target.display()
                )));
            }
            #[cfg(windows)]
            {
                verify_windows_not_reparse_point(&target, &meta)?;
                verify_windows_owner_only_path(&target, false)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
                if meta.uid() != expected_uid {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite config file '{}' owned by UID {} (expected UID {expected_uid})",
                        target.display(),
                        meta.uid()
                    )));
                }
                let mode = meta.permissions().mode() & 0o7777;
                if (mode & 0o7177) != 0 {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite config file '{}' with insecure mode {:04o} (must be 0600)",
                        target.display(),
                        mode
                    )));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| CliError::Config("OS CSPRNG failed generating config temp name".to_owned()))?;
    let tmp_path = state_dir.join(format!(
        ".{CONFIG_FILENAME}.tmp-{}",
        hex::encode(rand_suffix)
    ));
    rand_suffix.zeroize();

    let write_res: Result<()> = (|| {
        #[cfg(windows)]
        {
            // Create empty temp file and enforce protected Windows DACL ({current user SID,
            // NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}) BEFORE
            // writing any config bytes so credentials never hit disk under inherited ACLs (`#4651` #1).
            let created = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            drop(created);
            apply_windows_owner_only_dacl(&tmp_path)?;
            verify_windows_owner_only_path(&tmp_path, false)?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            let meta = file.metadata()?;
            verify_windows_not_reparse_point(&tmp_path, &meta)?;
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing non-regular temp config file '{}'",
                    tmp_path.display()
                )));
            }
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            crate::state::rename_replace_atomic(&tmp_path, &target)?;
        }
        #[cfg(not(windows))]
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                opts.custom_flags(crate::state::unix_o_nofollow());
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            #[cfg(unix)]
            {
                let (_check_fd, check_dev, check_ino) =
                    open_and_verify_existing_state_dir_unix(state_dir)?;
                if (check_dev, check_ino) != dir_guard.dir_id {
                    return Err(CliError::Config(format!(
                        "refusing config save: state directory '{}' was replaced concurrently",
                        state_dir.display()
                    )));
                }
            }
            crate::state::rename_replace_atomic(&tmp_path, &target)?;
            #[cfg(unix)]
            dir_guard.dir_fd.sync_all()?;
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = crate::state::wipe_and_remove_private_file(&tmp_path);
    }
    write_res
}

impl HogmanConfig {
    /// Same as [`clear_default_pen_if_matches`] for callers ALREADY holding exclusive
    /// `<state_dir>/.state.lock` (never re-acquires `.state.lock`).
    pub fn clear_default_pen_if_matches_locked(
        state_dir: &Path,
        pen_slug: &str,
        allow_insecure_http: bool,
    ) {
        let path = config_path(state_dir);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                tracing::warn!(
                    pen = %pen_slug,
                    %err,
                    "failed inspecting config.json while checking stale default_pen"
                );
                return;
            }
        }
        match load_config(state_dir, allow_insecure_http) {
            Ok(mut cfg) => {
                if cfg.default_pen.as_deref() == Some(pen_slug) {
                    cfg.default_pen = None;
                    match serialize_validated_config(&cfg, allow_insecure_http).and_then(|bytes| {
                        let dir_guard = verify_or_create_state_dir_strict(state_dir)?;
                        save_config_bytes_locked(state_dir, &bytes, &dir_guard)
                    }) {
                        Ok(()) => {}
                        Err(err) => {
                            tracing::warn!(
                                pen = %pen_slug,
                                %err,
                                "failed clearing stale default_pen from config.json"
                            );
                        }
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    pen = %pen_slug,
                    %err,
                    "failed reading config.json while checking stale default_pen"
                );
            }
        }
    }
}

/// Clears `default_pen` in `<state_dir>/config.json` when it matches `pen_slug` (best-effort
/// cleanup when a pen is removed, quarantined, or self-kicked; serialized behind
/// `<state_dir>/.state.lock`; logs a warning on error).
///
/// Callers already holding `<state_dir>/.state.lock` MUST call
/// [`HogmanConfig::clear_default_pen_if_matches_locked`] instead to avoid re-entrant locking.
pub fn clear_default_pen_if_matches(state_dir: &Path, pen_slug: &str, allow_insecure_http: bool) {
    let path = config_path(state_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            tracing::warn!(
                pen = %pen_slug,
                %err,
                "failed inspecting config.json while checking stale default_pen"
            );
            return;
        }
    }
    // Verify state_dir strictly BEFORE acquiring `.state.lock` so an insecure existing dir is
    // never silently chmodded.
    if let Err(err) = verify_or_create_state_dir_strict(state_dir) {
        tracing::warn!(
            pen = %pen_slug,
            %err,
            "refusing config.json default_pen cleanup due to unsafe state_dir"
        );
        return;
    }
    let _lock = match crate::state::acquire_state_lock_exclusive(state_dir) {
        Ok(l) => l,
        Err(err) => {
            tracing::warn!(
                pen = %pen_slug,
                %err,
                "failed locking state_dir while clearing stale default_pen from config.json"
            );
            return;
        }
    };
    HogmanConfig::clear_default_pen_if_matches_locked(state_dir, pen_slug, allow_insecure_http);
}
