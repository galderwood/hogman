//! Cross-process exclusive `daemon.lock` guard and mode-`0600` rotating `daemon.log`
//! writer (`G9`, zero `unsafe`).

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, bail};

use crate::registry_client::redact_invite_tokens;
use crate::state::ensure_private_dir;

/// Default maximum size of `<state_dir>/daemon.log` before whole-file rotation to
/// `<state_dir>/daemon.log.1` (`5 MiB`).
pub const DEFAULT_DAEMON_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Filename of the cross-process exclusive daemon lock inside `<state_dir>`.
pub const DAEMON_LOCK_FILE_NAME: &str = "daemon.lock";

/// Filename of the rotating daemon log inside `<state_dir>`.
pub const DAEMON_LOG_FILE_NAME: &str = "daemon.log";

/// Exclusive cross-process advisory file lock held by a running [`super::DaemonRuntime`]
/// on `<state_dir>/daemon.lock` (`O_NOFOLLOW`, `0600` on Unix, regular-file & same-UID verified).
///
/// The lock file inode is intentionally NOT unlinked on drop to avoid flock inode-swap races.
#[derive(Debug)]
pub struct DaemonLockGuard {
    path: PathBuf,
    file: File,
}

impl DaemonLockGuard {
    /// Acquires the exclusive non-blocking lock on `<state_dir>/daemon.lock`, failing closed
    /// if another daemon already holds the lock or if `<state_dir>` / `daemon.lock` violates
    /// symlink, regular-file, ownership, or permission invariants.
    pub fn acquire(state_dir: &Path) -> anyhow::Result<Self> {
        verify_dir_not_symlink(state_dir)?;
        ensure_private_dir(state_dir)?;
        verify_dir_not_symlink(state_dir)?;

        let lock_path = state_dir.join(DAEMON_LOCK_FILE_NAME);
        let file = open_verified_owner_0600_file(&lock_path, true, false)?;

        match file.try_lock() {
            Ok(()) => Ok(Self {
                path: lock_path,
                file,
            }),
            Err(std::fs::TryLockError::WouldBlock) => bail!(
                "another hogman daemon is already running for state directory {}",
                state_dir.display()
            ),
            Err(std::fs::TryLockError::Error(err)) => Err(err).with_context(|| {
                format!(
                    "failed acquiring exclusive daemon lock {}",
                    lock_path.display()
                )
            }),
        }
    }

    /// Returns the path of the held `daemon.lock` file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DaemonLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Fail-closed probe returning `true` when `<state_dir>/daemon.lock` is currently held by a
/// running daemon OR when the lock file exists and its unlocked state cannot be safely verified
/// (e.g. symlink, non-regular file, foreign UID, or I/O error).
///
/// Returns `false` ONLY when `daemon.lock` does not exist (`NotFound`) or can be verified and
/// non-blockingly locked & immediately unlocked.
pub fn is_daemon_lock_held(state_dir: &Path) -> bool {
    let lock_path = state_dir.join(DAEMON_LOCK_FILE_NAME);
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        match std::fs::symlink_metadata(&lock_path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return false,
            Err(_) => return true,
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return true;
                }
            }
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let file = match opts.open(&lock_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    let Ok(meta) = file.metadata() else {
        return true;
    };
    if !meta.file_type().is_file() {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(my_uid) = crate::peer_uid::current_uid() else {
            return true;
        };
        if meta.uid() != my_uid {
            return true;
        }
    }
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(std::fs::TryLockError::WouldBlock) | Err(std::fs::TryLockError::Error(_)) => true,
    }
}

struct RotatingLogInner {
    file: Option<File>,
    current_size: u64,
}

/// Mode-`0600`, `O_NOFOLLOW`, symlink-refusing, secret-scrubbing rotating log writer
/// (`daemon.log` -> `daemon.log.1` when size crosses `max_bytes`, default `5 MiB`).
pub struct RotatingDaemonLog {
    path: PathBuf,
    rotated_path: PathBuf,
    max_bytes: u64,
    inner: Mutex<RotatingLogInner>,
}

impl std::fmt::Debug for RotatingDaemonLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatingDaemonLog")
            .field("path", &self.path)
            .field("rotated_path", &self.rotated_path)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl RotatingDaemonLog {
    /// Opens `<state_dir>/daemon.log` with the default [`DEFAULT_DAEMON_LOG_MAX_BYTES`] (`5 MiB`)
    /// rotation threshold.
    pub fn open(state_dir: &Path) -> anyhow::Result<Self> {
        verify_dir_not_symlink(state_dir)?;
        ensure_private_dir(state_dir)?;
        Self::open_with_max_bytes(
            state_dir.join(DAEMON_LOG_FILE_NAME),
            DEFAULT_DAEMON_LOG_MAX_BYTES,
        )
    }

    /// Opens `path` with an explicit whole-file rotation threshold `max_bytes`.
    pub fn open_with_max_bytes(path: PathBuf, max_bytes: u64) -> anyhow::Result<Self> {
        if max_bytes == 0 {
            bail!("daemon log max_bytes must be >= 1");
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("daemon log path '{}' missing parent", path.display())
            })?;
        verify_dir_not_symlink(parent)?;
        ensure_private_dir(parent)?;
        verify_dir_not_symlink(parent)?;

        let rotated_path = rotated_log_path(&path);
        verify_optional_regular_owner_file(&rotated_path)?;

        let file = open_verified_owner_0600_file(&path, true, true)?;
        let current_size = file.metadata()?.len();

        Ok(Self {
            path,
            rotated_path,
            max_bytes,
            inner: Mutex::new(RotatingLogInner {
                file: Some(file),
                current_size,
            }),
        })
    }

    /// Returns the active log file path (`daemon.log`).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the rotated backup log file path (`daemon.log.1`).
    pub fn rotated_path(&self) -> &Path {
        &self.rotated_path
    }

    /// Scrubs invite tokens (`hoginv_*`) and PO Box door keys (`hgd1.*`) from `raw`,
    /// rotates `daemon.log` -> `daemon.log.1` when size reaches `max_bytes`, and appends
    /// the scrubbed bytes to `daemon.log`.
    pub fn write_scrubbed_bytes(&self, raw: &[u8]) -> io::Result<()> {
        if raw.is_empty() {
            return Ok(());
        }
        let scrubbed = redact_invite_tokens(&String::from_utf8_lossy(raw));
        let bytes = scrubbed.as_bytes();
        let write_len = bytes.len() as u64;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let needs_rotate = guard.current_size >= self.max_bytes
            || (guard.current_size > 0
                && guard.current_size.saturating_add(write_len) > self.max_bytes);
        if needs_rotate {
            if let Some(mut old_file) = guard.file.take() {
                let _ = old_file.flush();
                drop(old_file);
            }
            verify_optional_regular_owner_file(&self.path)
                .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
            verify_optional_regular_owner_file(&self.rotated_path)
                .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
            match std::fs::rename(&self.path, &self.rotated_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // External unlink before rotation threshold: recover cleanly by recreating
                    // `self.path` with verified owner-only 0600 permissions instead of failing.
                    guard.current_size = 0;
                }
                Err(err) => return Err(err),
            }
            let fresh = open_verified_owner_0600_file(&self.path, true, true)
                .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
            guard.current_size = fresh.metadata()?.len();
            guard.file = Some(fresh);
        }

        let file = match guard.file.as_mut() {
            Some(f) => f,
            None => {
                let reopened =
                    open_verified_owner_0600_file(&self.path, true, true).map_err(|err| {
                        io::Error::new(io::ErrorKind::PermissionDenied, err.to_string())
                    })?;
                guard.current_size = reopened.metadata()?.len();
                guard.file = Some(reopened);
                guard.file.as_mut().expect("just opened")
            }
        };
        file.write_all(bytes)?;
        file.flush()?;
        guard.current_size = guard.current_size.saturating_add(write_len);
        Ok(())
    }

    /// Convenience helper appending a scrubbed log line (adding a trailing `\n` if absent).
    pub fn write_log_line(&self, line: &str) -> io::Result<()> {
        if line.ends_with('\n') {
            self.write_scrubbed_bytes(line.as_bytes())
        } else {
            let mut owned = String::with_capacity(line.len() + 1);
            owned.push_str(line);
            owned.push('\n');
            self.write_scrubbed_bytes(owned.as_bytes())
        }
    }
}

fn rotated_log_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

fn verify_dir_not_symlink(dir: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink directory '{}'", dir.display());
            }
            if !meta.file_type().is_dir() {
                bail!("path '{}' is not a directory", dir.display());
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    bail!("refusing reparse point directory '{}'", dir.display());
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn verify_optional_regular_owner_file(path: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink file '{}'", path.display());
            }
            if !meta.file_type().is_file() {
                bail!("refusing non-regular file '{}'", path.display());
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    bail!("refusing reparse point file '{}'", path.display());
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let expected_uid =
                    crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != expected_uid {
                    bail!(
                        "refusing file '{}' owned by UID {} (expected UID {expected_uid})",
                        path.display(),
                        meta.uid()
                    );
                }
                let mode = meta.permissions().mode() & 0o7777;
                if (mode & 0o7177) != 0 {
                    bail!(
                        "refusing file '{}' with unsafe mode {:04o} (require 0600)",
                        path.display(),
                        mode
                    );
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn open_verified_owner_0600_file(path: &Path, create: bool, append: bool) -> anyhow::Result<File> {
    verify_optional_regular_owner_file(path)?;

    let mut opts = OpenOptions::new();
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
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let file = opts.open(path).with_context(|| {
        format!(
            "failed opening owner-only file '{}' with O_NOFOLLOW",
            path.display()
        )
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!("refusing non-regular file '{}'", path.display());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!("refusing reparse point file '{}'", path.display());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if meta.uid() != expected_uid {
            bail!(
                "refusing file '{}' owned by UID {} (expected UID {expected_uid})",
                path.display(),
                meta.uid()
            );
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            bail!(
                "refusing file '{}' with unsafe permissions {:04o} (require 0600)",
                path.display(),
                mode
            );
        }
        if mode != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-locklog-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn daemon_lock_guard_blocks_second_acquirer_and_probe_reflects_state() {
        let dir = temp_dir("lock");
        assert!(!is_daemon_lock_held(&dir));

        let guard = DaemonLockGuard::acquire(&dir).expect("first lock succeeds");
        assert!(is_daemon_lock_held(&dir));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(guard.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let err = DaemonLockGuard::acquire(&dir)
            .expect_err("second concurrent lock acquisition must fail closed");
        assert!(
            err.to_string()
                .contains("another hogman daemon is already running"),
            "unexpected lock error: {err}"
        );

        drop(guard);
        assert!(!is_daemon_lock_held(&dir));
        let _guard2 = DaemonLockGuard::acquire(&dir).expect("re-acquire after release succeeds");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotating_daemon_log_enforces_0600_rotates_refuses_symlinks_and_scrubs_secrets() {
        let dir = temp_dir("rotlog");
        let log_path = dir.join("daemon.log");
        let log = RotatingDaemonLog::open_with_max_bytes(log_path.clone(), 120)
            .expect("open rotating log");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&log_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Secret scrubbing: invite tokens & hgd1. door keys must never hit disk.
        log.write_log_line(
            "warn invite=hoginv_SuperSecretInviteToken123 door=hgd1.0123456789abcdef.pin.secretXYZ",
        )
        .expect("write line 1");
        let first_text = std::fs::read_to_string(&log_path).expect("read daemon.log");
        assert!(!first_text.contains("SuperSecretInviteToken123"));
        assert!(!first_text.contains("secretXYZ"));
        assert!(first_text.contains("[REDACTED_INVITE_TOKEN]"));
        assert!(first_text.contains("[REDACTED_DOOR_KEY]"));

        // Second write crosses 120-byte threshold -> rotates daemon.log -> daemon.log.1!
        let big_line = "x".repeat(80);
        log.write_log_line(&big_line).expect("write line 2");
        assert!(
            log.rotated_path().is_file(),
            "expected daemon.log.1 after rotation"
        );
        let rotated_text = std::fs::read_to_string(log.rotated_path()).expect("read daemon.log.1");
        assert!(rotated_text.contains("[REDACTED_DOOR_KEY]"));
        let current_text = std::fs::read_to_string(&log_path).expect("read rotated daemon.log");
        assert!(current_text.contains(&big_line));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode_cur = std::fs::symlink_metadata(&log_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode_cur, 0o600);

            // Symlink refusal on daemon.log.
            let target = dir.join("innocent.txt");
            std::fs::write(&target, b"keep-me").unwrap();
            let sym_log = dir.join("sym.log");
            std::os::unix::fs::symlink(&target, &sym_log).unwrap();
            assert!(
                RotatingDaemonLog::open_with_max_bytes(sym_log, 1024).is_err(),
                "must refuse symlink log target"
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep-me");

            // Symlink refusal on daemon.log.1.
            let log_b = dir.join("b.log");
            let sym_rot = dir.join("b.log.1");
            std::os::unix::fs::symlink(&target, &sym_rot).unwrap();
            assert!(
                RotatingDaemonLog::open_with_max_bytes(log_b, 1024).is_err(),
                "must refuse symlink rotated backup path"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotating_daemon_log_recovers_after_external_unlink_past_threshold() {
        let dir = temp_dir("rotlog-unlink");
        let log_path = dir.join("daemon.log");
        let log = RotatingDaemonLog::open_with_max_bytes(log_path.clone(), 80)
            .expect("open rotating log");

        // Write initial bytes below threshold, then externally remove `daemon.log`.
        log.write_log_line("before-unlink-line").expect("write 1");
        std::fs::remove_file(&log_path).expect("externally unlink daemon.log");
        assert!(!log_path.exists());

        // Subsequent writes cross the 80-byte threshold: `rename` hits NotFound, must NOT fail,
        // and must recreate a fresh 0600 `daemon.log` with the new lines.
        let post_line = format!("after-unlink-{}", "a".repeat(75));
        log.write_log_line(&post_line)
            .expect("write crossing threshold after external unlink must succeed");
        assert!(
            log_path.is_file(),
            "daemon.log must be recreated after external unlink"
        );
        let recreated = std::fs::read_to_string(&log_path).expect("read recreated daemon.log");
        assert!(recreated.contains(&post_line));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&log_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Another large write now rotates the recreated daemon.log -> daemon.log.1 cleanly!
        let next_line = format!("post-rotate-{}", "b".repeat(75));
        log.write_log_line(&next_line)
            .expect("subsequent rotation must succeed");
        assert!(log.rotated_path().is_file());
        assert!(
            std::fs::read_to_string(log.rotated_path())
                .unwrap()
                .contains(&post_line)
        );
        assert!(
            std::fs::read_to_string(&log_path)
                .unwrap()
                .contains(&next_line)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
