//! Cross-process exclusive `daemon.lock` guard and mode-`0600` rotating `daemon.log`
//! writer (`G9`, zero `unsafe`).

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread;
use std::time::Duration;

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

/// Maximum retry attempts after an initial `WouldBlock` when `hogman daemon` acquires
/// `<state_dir>/daemon.lock` (`5 * 20 ms = 100 ms` max), absorbing brief read-only probes
/// (`is_daemon_running` / `is_daemon_lock_held`) without failing daemon startup.
const DAEMON_ACQUIRE_WOULDBLOCK_RETRIES: usize = 5;

/// Delay between bounded retry attempts in [`DaemonLockGuard::acquire`].
const DAEMON_ACQUIRE_RETRY_DELAY: Duration = Duration::from_millis(20);

/// Identifies which long-running process currently owns `<state_dir>/daemon.lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonLockHolder {
    Daemon,
    StandaloneGameConnect,
    StandaloneStream,
}

impl DaemonLockHolder {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Daemon => b"daemon\n",
            Self::StandaloneGameConnect => b"game-connect\n",
            Self::StandaloneStream => b"stream\n",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "daemon" => Some(Self::Daemon),
            "game-connect" => Some(Self::StandaloneGameConnect),
            "stream" => Some(Self::StandaloneStream),
            _ => None,
        }
    }
}

fn write_lock_holder(file: &mut File, holder: DaemonLockHolder) {
    use std::io::Seek as _;
    if file.set_len(0).is_ok()
        && file.seek(io::SeekFrom::Start(0)).is_ok()
        && file.write_all(holder.label()).is_ok()
    {
        let _ = file.flush();
    }
}

fn read_lock_holder(file: &File) -> Option<DaemonLockHolder> {
    use std::io::Read as _;
    let mut buf = [0u8; 64];
    let n = file.take(buf.len() as u64).read(&mut buf).ok()?;
    let text = std::str::from_utf8(&buf[..n]).ok()?;
    DaemonLockHolder::parse(text)
}

/// Exclusive cross-process advisory file lock held by a running [`super::DaemonRuntime`]
/// or standalone `hogman game connect` session on `<state_dir>/daemon.lock`
/// (`O_NOFOLLOW`, `0600` on Unix, regular-file & same-UID verified).
///
/// The lock file inode is intentionally NOT unlinked on drop to avoid flock inode-swap races.
#[derive(Debug)]
pub struct DaemonLockGuard {
    path: PathBuf,
    file: File,
}

impl DaemonLockGuard {
    /// Acquires the exclusive non-blocking lock on `<state_dir>/daemon.lock` for
    /// `hogman daemon`, retrying briefly on `WouldBlock` (`5 * 20 ms = 100 ms` max) to absorb
    /// transient read-only probes (`is_daemon_running` / `is_daemon_lock_held`). Fails closed
    /// if another daemon or standalone tunnel session remains holding the lock, or immediately
    /// if `<state_dir>` / `daemon.lock` violates symlink, regular-file, ownership, or
    /// permission invariants.
    pub fn acquire(state_dir: &Path) -> anyhow::Result<Self> {
        let mut last_holder = None;
        for attempt in 0..=DAEMON_ACQUIRE_WOULDBLOCK_RETRIES {
            match Self::try_acquire_with_holder(state_dir, DaemonLockHolder::Daemon)? {
                Ok(guard) => return Ok(guard),
                Err(holder) => {
                    last_holder = holder;
                    if attempt < DAEMON_ACQUIRE_WOULDBLOCK_RETRIES {
                        thread::sleep(DAEMON_ACQUIRE_RETRY_DELAY);
                    }
                }
            }
        }
        match last_holder {
            Some(DaemonLockHolder::StandaloneGameConnect) => bail!(
                "a standalone `hogman game connect` session is already running for state directory {} (stop it before starting `hogman daemon`, or start `hogman daemon` first to share its pen endpoint)",
                state_dir.display()
            ),
            Some(DaemonLockHolder::StandaloneStream) => bail!(
                "a standalone `hogman listen` or `hogman connect` session is already running for state directory {} (stop it before starting `hogman daemon`, or start `hogman daemon` first to share its pen endpoint)",
                state_dir.display()
            ),
            Some(DaemonLockHolder::Daemon) => bail!(
                "another hogman daemon is already running for state directory {}",
                state_dir.display()
            ),
            None => bail!(
                "another hogman daemon is already running (or a standalone tunnel session holds the lock) for state directory {}",
                state_dir.display()
            ),
        }
    }

    /// Attempts to acquire the exclusive non-blocking lock on `<state_dir>/daemon.lock` for a
    /// standalone `hogman game connect` session.
    ///
    /// - Returns `Ok(Some(guard))` if the lock was acquired (caller MUST hold `guard` until its
    ///   standalone `ManagedPenEndpoint` has shut down).
    /// - Returns `Ok(None)` ONLY when another process already holds `daemon.lock` (`WouldBlock`),
    ///   signaling the caller to coordinate over `ipc.sock` fail-closed.
    /// - Returns `Err(...)` on any symlink, non-regular file, ownership, permission, or I/O error.
    pub fn try_acquire_for_standalone_game(state_dir: &Path) -> anyhow::Result<Option<Self>> {
        match Self::try_acquire_with_holder(state_dir, DaemonLockHolder::StandaloneGameConnect)? {
            Ok(guard) => Ok(Some(guard)),
            Err(_holder) => Ok(None),
        }
    }

    /// Attempts to acquire the exclusive non-blocking lock on `<state_dir>/daemon.lock` for a
    /// standalone `hogman listen` or `hogman dial` session.
    ///
    /// - Returns `Ok(Some(guard))` if the lock was acquired (caller MUST hold `guard` until its
    ///   standalone `ManagedPenEndpoint` has shut down).
    /// - Returns `Ok(None)` ONLY when another process already holds `daemon.lock` (`WouldBlock`),
    ///   signaling the caller to coordinate over `ipc.sock` fail-closed.
    /// - Returns `Err(...)` on any symlink, non-regular file, ownership, permission, or I/O error.
    pub fn try_acquire_for_standalone_stream(state_dir: &Path) -> anyhow::Result<Option<Self>> {
        match Self::try_acquire_with_holder(state_dir, DaemonLockHolder::StandaloneStream)? {
            Ok(guard) => Ok(Some(guard)),
            Err(_holder) => Ok(None),
        }
    }

    fn try_acquire_with_holder(
        state_dir: &Path,
        holder: DaemonLockHolder,
    ) -> anyhow::Result<Result<Self, Option<DaemonLockHolder>>> {
        verify_dir_not_symlink(state_dir)?;
        ensure_private_dir(state_dir)?;
        verify_dir_not_symlink(state_dir)?;

        let lock_path = state_dir.join(DAEMON_LOCK_FILE_NAME);
        let mut file = open_verified_owner_0600_file(&lock_path, true, false)?;

        match file.try_lock() {
            Ok(()) => {
                write_lock_holder(&mut file, holder);
                Ok(Ok(Self {
                    path: lock_path,
                    file,
                }))
            }
            Err(std::fs::TryLockError::WouldBlock) => Ok(Err(read_lock_holder(&file))),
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
        let _ = self.file.set_len(0);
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

/// Returns `true` when `<state_dir>/daemon.lock` is actively held by `hogman daemon`
/// (specifically holder `Daemon`, NOT a standalone `hogman game connect` or `hogman listen`/
/// `dial` session).
///
/// Fails closed (returns `false`) when `daemon.lock` is missing, unlocked, unreadable,
/// or fails symlink/regular-file/UID checks. On non-Unix platforms where mandatory file
/// locking prevents reading the holder tag of a live lock, returns `true` when the verified
/// lock file is actively held (`WouldBlock`).
pub fn is_daemon_running(state_dir: &Path) -> bool {
    let lock_path = state_dir.join(DAEMON_LOCK_FILE_NAME);
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        match std::fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return false;
                }
            }
            Err(_) => return false,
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
        Err(_) => return false,
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(my_uid) = crate::peer_uid::current_uid() else {
            return false;
        };
        if meta.uid() != my_uid {
            return false;
        }
    }
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            #[cfg(unix)]
            {
                matches!(read_lock_holder(&file), Some(DaemonLockHolder::Daemon))
            }
            #[cfg(not(unix))]
            {
                match read_lock_holder(&file) {
                    Some(holder) => holder == DaemonLockHolder::Daemon,
                    None => true,
                }
            }
        }
        Err(std::fs::TryLockError::Error(_)) => false,
    }
}

/// Bounded queue capacity for the dedicated [`RotatingDaemonLog`] background writer thread.
const DAEMON_LOG_QUEUE_CAPACITY: usize = 256;

enum LogWriteMsg {
    Write(Vec<u8>),
    Flush(SyncSender<io::Result<()>>),
}

struct RotatingLogWriter {
    path: PathBuf,
    rotated_path: PathBuf,
    max_bytes: u64,
    file: Option<File>,
    current_size: u64,
}

impl RotatingLogWriter {
    fn write_scrubbed_bytes(&mut self, raw: &[u8]) -> io::Result<()> {
        if raw.is_empty() {
            return Ok(());
        }
        let scrubbed = redact_invite_tokens(&String::from_utf8_lossy(raw));
        let bytes = scrubbed.as_bytes();
        let write_len = bytes.len() as u64;

        let needs_rotate = self.current_size >= self.max_bytes
            || (self.current_size > 0
                && self.current_size.saturating_add(write_len) > self.max_bytes);
        if needs_rotate {
            if let Some(mut old_file) = self.file.take() {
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
                    self.current_size = 0;
                }
                Err(err) => return Err(err),
            }
            let fresh = open_verified_owner_0600_file(&self.path, true, true)
                .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
            self.current_size = fresh.metadata()?.len();
            self.file = Some(fresh);
        }

        let file = match self.file.as_mut() {
            Some(f) => f,
            None => {
                let reopened =
                    open_verified_owner_0600_file(&self.path, true, true).map_err(|err| {
                        io::Error::new(io::ErrorKind::PermissionDenied, err.to_string())
                    })?;
                self.current_size = reopened.metadata()?.len();
                self.file = Some(reopened);
                self.file.as_mut().expect("just opened")
            }
        };
        file.write_all(bytes)?;
        file.flush()?;
        self.current_size = self.current_size.saturating_add(write_len);
        Ok(())
    }
}

/// Mode-`0600`, `O_NOFOLLOW`, symlink-refusing, secret-scrubbing rotating log writer
/// (`daemon.log` -> `daemon.log.1` when size crosses `max_bytes`, default `5 MiB`).
///
/// Disk writes and rotations are offloaded onto a dedicated background thread over a bounded
/// channel so Tokio worker threads never block on `write_all`/`flush`/`rename`.
pub struct RotatingDaemonLog {
    path: PathBuf,
    rotated_path: PathBuf,
    max_bytes: u64,
    tx: Mutex<Option<SyncSender<LogWriteMsg>>>,
    worker: Mutex<Option<thread::JoinHandle<()>>>,
    dropped_writes: AtomicU64,
}

impl std::fmt::Debug for RotatingDaemonLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatingDaemonLog")
            .field("path", &self.path)
            .field("rotated_path", &self.rotated_path)
            .field("max_bytes", &self.max_bytes)
            .field(
                "dropped_writes",
                &self.dropped_writes.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for RotatingDaemonLog {
    fn drop(&mut self) {
        if let Ok(mut tx_guard) = self.tx.lock() {
            let _ = tx_guard.take();
        }
        if let Ok(mut worker_guard) = self.worker.lock()
            && let Some(handle) = worker_guard.take()
        {
            let _ = handle.join();
        }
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

        let (tx, rx) = mpsc::sync_channel::<LogWriteMsg>(DAEMON_LOG_QUEUE_CAPACITY);
        let mut writer = RotatingLogWriter {
            path: path.clone(),
            rotated_path: rotated_path.clone(),
            max_bytes,
            file: Some(file),
            current_size,
        };
        let worker = thread::Builder::new()
            .name("hogman-daemon-log".to_owned())
            .spawn(move || {
                let mut last_err: Option<io::Error> = None;
                while let Ok(msg) = rx.recv() {
                    match msg {
                        LogWriteMsg::Write(raw) => {
                            if let Err(err) = writer.write_scrubbed_bytes(&raw) {
                                last_err = Some(err);
                            }
                        }
                        LogWriteMsg::Flush(ack) => {
                            let res = match last_err.take() {
                                Some(err) => Err(err),
                                None => {
                                    if let Some(ref mut f) = writer.file {
                                        f.flush()
                                    } else {
                                        Ok(())
                                    }
                                }
                            };
                            let _ = ack.send(res);
                        }
                    }
                }
                if let Some(ref mut f) = writer.file {
                    let _ = f.flush();
                }
            })
            .context("failed spawning dedicated daemon log writer thread")?;

        Ok(Self {
            path,
            rotated_path,
            max_bytes,
            tx: Mutex::new(Some(tx)),
            worker: Mutex::new(Some(worker)),
            dropped_writes: AtomicU64::new(0),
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

    /// Enqueues `raw` onto the bounded log writer channel without blocking the caller
    /// (the dedicated writer thread scrubs invite tokens and PO Box door keys, rotates
    /// `daemon.log` -> `daemon.log.1` when size reaches `max_bytes`, and appends to disk).
    pub fn write_scrubbed_bytes(&self, raw: &[u8]) -> io::Result<()> {
        if raw.is_empty() {
            return Ok(());
        }
        let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref tx) = *guard else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "daemon log writer closed",
            ));
        };
        match tx.try_send(LogWriteMsg::Write(raw.to_vec())) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.dropped_writes.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "daemon log writer queue full",
                ))
            }
            Err(TrySendError::Disconnected(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "daemon log writer disconnected",
            )),
        }
    }

    /// Waits until all previously enqueued log writes have been processed and flushed by the
    /// background writer thread.
    pub fn flush(&self) -> io::Result<()> {
        let tx_clone = {
            let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        let Some(tx) = tx_clone else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(LogWriteMsg::Flush(ack_tx)).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "daemon log writer disconnected")
        })?;
        ack_rx
            .recv()
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "daemon log writer exited"))?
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
                crate::service::windows_acl::verify_windows_owner_only_dacl(path)?;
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
    #[cfg(windows)]
    let existed_before = match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(err.into()),
    };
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
        if !existed_before {
            crate::service::windows_acl::apply_windows_owner_only_dacl(path)?;
        }
        crate::service::windows_acl::verify_windows_owner_only_dacl(path)?;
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
    fn standalone_game_lock_blocks_daemon_with_clear_error_and_vice_versa() {
        let dir = temp_dir("game-lock");
        assert!(!is_daemon_lock_held(&dir));

        // Order 1: standalone game connect acquires first -> daemon fails closed naming it,
        // and a second standalone game connect sees WouldBlock (Ok(None)).
        let game_guard = DaemonLockGuard::try_acquire_for_standalone_game(&dir)
            .expect("standalone game lock acquire")
            .expect("lock should be free");
        assert!(is_daemon_lock_held(&dir));

        let daemon_err = DaemonLockGuard::acquire(&dir)
            .expect_err("daemon start must fail closed while standalone game connect holds lock");
        let err_msg = daemon_err.to_string();
        #[cfg(unix)]
        assert!(
            err_msg.contains("standalone `hogman game connect` session"),
            "daemon error must name standalone game session, got: {err_msg}"
        );
        #[cfg(not(unix))]
        assert!(
            err_msg.contains("standalone tunnel session holds the lock"),
            "non-Unix daemon lock error must mention standalone tunnel session (mandatory LockFileEx blocks holder read), got: {err_msg}"
        );

        assert!(
            DaemonLockGuard::try_acquire_for_standalone_game(&dir)
                .expect("second standalone try_acquire returns Ok(None)")
                .is_none(),
            "second standalone game connect must observe WouldBlock"
        );

        drop(game_guard);
        assert!(!is_daemon_lock_held(&dir));

        // Order 2: daemon acquires first -> standalone game connect observes Ok(None) (signals
        // ipc.sock coordination) instead of binding a second endpoint.
        let daemon_guard = DaemonLockGuard::acquire(&dir).expect("daemon lock acquire after drop");
        assert!(
            DaemonLockGuard::try_acquire_for_standalone_game(&dir)
                .expect("standalone try_acquire while daemon holds lock")
                .is_none(),
            "standalone game connect must yield to running daemon"
        );
        drop(daemon_guard);

        // Security invariant: symlink daemon.lock returns Err (never Ok(None)).
        #[cfg(unix)]
        {
            let sym_dir = temp_dir("game-lock-sym");
            let victim = sym_dir.join("victim.txt");
            std::fs::write(&victim, b"keep").unwrap();
            std::os::unix::fs::symlink(&victim, sym_dir.join(DAEMON_LOCK_FILE_NAME)).unwrap();
            assert!(
                DaemonLockGuard::try_acquire_for_standalone_game(&sym_dir).is_err(),
                "symlink daemon.lock must fail closed with Err, not Ok(None)"
            );
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
            let _ = std::fs::remove_dir_all(&sym_dir);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fric034_is_daemon_running_distinguishes_daemon_from_standalone_holders() {
        let dir = temp_dir("daemon-running-holder");
        assert!(!is_daemon_running(&dir));

        let daemon_guard = DaemonLockGuard::acquire(&dir).expect("acquire daemon lock");
        assert!(is_daemon_running(&dir));
        drop(daemon_guard);
        assert!(!is_daemon_running(&dir));

        let game_guard = DaemonLockGuard::try_acquire_for_standalone_game(&dir)
            .expect("acquire standalone game lock")
            .expect("lock free");
        #[cfg(unix)]
        assert!(
            !is_daemon_running(&dir),
            "StandaloneGameConnect holder must NOT be reported as running hogman daemon"
        );
        drop(game_guard);

        let stream_guard = DaemonLockGuard::try_acquire_for_standalone_stream(&dir)
            .expect("acquire standalone stream lock")
            .expect("lock free");
        #[cfg(unix)]
        assert!(
            !is_daemon_running(&dir),
            "StandaloneStream holder must NOT be reported as running hogman daemon"
        );
        drop(stream_guard);

        #[cfg(unix)]
        {
            let sym_dir = temp_dir("daemon-running-sym");
            let victim = sym_dir.join("victim.txt");
            std::fs::write(&victim, b"daemon\n").unwrap();
            std::os::unix::fs::symlink(&victim, sym_dir.join(DAEMON_LOCK_FILE_NAME)).unwrap();
            assert!(!is_daemon_running(&sym_dir));
            let _ = std::fs::remove_dir_all(&sym_dir);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fric034_daemon_lock_acquire_retries_past_brief_concurrent_probe() {
        let dir = temp_dir("daemon-lock-probe-retry");
        // Seed `daemon.lock` with valid 0600 permissions and release it.
        drop(DaemonLockGuard::acquire(&dir).expect("initial seed acquire"));
        let lock_path = dir.join(DAEMON_LOCK_FILE_NAME);

        // Verify DaemonLockGuard::acquire succeeds past both a brief shared probe lock
        // (`is_daemon_running`) and a brief exclusive probe lock (`is_daemon_lock_held`).
        for use_shared in [true, false] {
            let probe_path = lock_path.clone();
            let (locked_tx, locked_rx) = mpsc::sync_channel::<()>(1);
            let probe_thread = thread::spawn(move || {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&probe_path)
                    .expect("open daemon.lock for transient probe");
                if use_shared {
                    file.try_lock_shared().expect("acquire transient shared probe lock");
                } else {
                    file.try_lock().expect("acquire transient exclusive probe lock");
                }
                locked_tx.send(()).expect("signal probe lock held");
                thread::sleep(Duration::from_millis(25));
                let _ = file.unlock();
            });

            locked_rx.recv().expect("wait for transient probe lock");
            let guard = DaemonLockGuard::acquire(&dir)
                .expect("daemon acquire must retry past brief transient probe lock");
            probe_thread.join().expect("probe thread join");
            assert!(is_daemon_running(&dir));
            drop(guard);
        }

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
        log.flush().expect("flush line 1");
        let first_text = std::fs::read_to_string(&log_path).expect("read daemon.log");
        assert!(!first_text.contains("SuperSecretInviteToken123"));
        assert!(!first_text.contains("secretXYZ"));
        assert!(first_text.contains("[REDACTED_INVITE_TOKEN]"));
        assert!(first_text.contains("[REDACTED_DOOR_KEY]"));

        // Second write crosses 120-byte threshold -> rotates daemon.log -> daemon.log.1!
        let big_line = "x".repeat(80);
        log.write_log_line(&big_line).expect("write line 2");
        log.flush().expect("flush line 2");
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
        log.flush().expect("flush 1");
        std::fs::remove_file(&log_path).expect("externally unlink daemon.log");
        assert!(!log_path.exists());

        // Subsequent writes cross the 80-byte threshold: `rename` hits NotFound, must NOT fail,
        // and must recreate a fresh 0600 `daemon.log` with the new lines.
        let post_line = format!("after-unlink-{}", "a".repeat(75));
        log.write_log_line(&post_line)
            .expect("write crossing threshold after external unlink must succeed");
        log.flush().expect("flush post_line");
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
        log.flush().expect("flush next_line");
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
