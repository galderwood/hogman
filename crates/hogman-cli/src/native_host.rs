//! Read-only Chrome/Firefox Native Messaging host (`network.hogman.browser`) and
//! `0600` local Unix socket / Windows named-pipe daemon snapshot bridge.
//!
//! Security contracts:
//! - Strictly READ-ONLY: only `list_pens` and `watch` queries are permitted; any
//!   unknown or mutating operation is rejected.
//! - Uses Chrome/Firefox standard 4-byte little-endian (`u32 LE`) length-prefixed
//!   JSON framing on stdio with strict incoming (`<= 64 KiB`) and outgoing (`<= 1 MiB`)
//!   frame caps.
//! - Verifies daemon ownership over a `0600` local Unix domain socket (rejecting
//!   symlinks, non-sockets, group/world-accessible modes, and UID mismatches via
//!   `peer_cred()`) or an owner-pinned Windows named pipe (`first_pipe_instance` +
//!   `reject_remote_clients`).
//! - Pushes strictly read-only port-discovery snapshots:
//!   `{ "ok": true, "version": "2", "pens": [{ "pen": "...", "apex": "...", "port": 54321, "up": true }] }`.

use std::fmt;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};

/// Registered Chrome and Firefox Native Messaging host identifier.
pub const NATIVE_HOST_NAME: &str = "network.hogman.browser";

/// Native Messaging wire protocol version emitted by Hogman V2.
pub const NATIVE_HOST_PROTOCOL_VERSION: &str = "2";

/// Maximum incoming Native Messaging JSON request payload size (64 KiB).
pub const MAX_INCOMING_NATIVE_FRAME_BYTES: usize = 64 * 1024;

/// Maximum outgoing Native Messaging JSON response payload size (1 MiB, Chrome limit).
pub const MAX_OUTGOING_NATIVE_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum JSON snapshot payload accepted over the local daemon IPC socket (256 KiB).
const MAX_DAEMON_IPC_BYTES: usize = 256 * 1024;

/// Bounded capacity for complete incoming Native Messaging frames forwarded from the reader task.
const NATIVE_FRAME_CHANNEL_CAPACITY: usize = 16;

/// Required local pipe namespace prefix on Windows (`\\.\pipe\`).
const WINDOWS_LOCAL_PIPE_PREFIX: &str = r"\\.\pipe\";

/// Timeout for fetching a snapshot over the local daemon Unix socket / named pipe.
const DAEMON_IPC_TIMEOUT: Duration = Duration::from_secs(2);

/// Errors returned by the Native Messaging host or local daemon IPC verifier.
#[derive(Debug, Error)]
pub enum NativeHostError {
    #[error("native messaging frame size {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },

    #[error("daemon socket security check failed: {0}")]
    InsecureDaemonSocket(String),

    #[error("invalid snapshot data: {0}")]
    InvalidSnapshot(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// One active pen entry pushed read-only to the Chrome/Firefox browser extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativePenEntry {
    pub pen: String,
    pub apex: String,
    pub port: u16,
    pub up: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub quarantined: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl NativePenEntry {
    /// Constructs and validates a read-only pen port-discovery entry.
    pub fn new(
        pen: impl Into<String>,
        apex: impl Into<String>,
        port: u16,
        up: bool,
    ) -> Result<Self, NativeHostError> {
        let pen = pen.into();
        let apex = apex.into();
        validate_pen_slug(&pen)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        validate_pen_apex(&apex)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        Ok(Self {
            pen,
            apex,
            port,
            up,
            quarantined: false,
        })
    }
}

/// Strictly read-only snapshot emitted by `network.hogman.browser`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHostSnapshot {
    pub ok: bool,
    pub version: String,
    pub pens: Vec<NativePenEntry>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub psl_listed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub os_proxy_conflict: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os_proxy_kind: String,
}

impl NativeHostSnapshot {
    /// Builds a valid V2 read-only snapshot from validated pen entries.
    pub fn v2(pens: Vec<NativePenEntry>) -> Self {
        Self {
            ok: true,
            version: NATIVE_HOST_PROTOCOL_VERSION.to_string(),
            pens,
            psl_listed: false,
            os_proxy_conflict: false,
            os_proxy_kind: String::new(),
        }
    }

    /// Sanitizes and validates every pen entry in this snapshot.
    pub fn validate(&self) -> Result<(), NativeHostError> {
        for entry in &self.pens {
            validate_pen_slug(&entry.pen)
                .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
            validate_pen_apex(&entry.apex)
                .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        }
        Ok(())
    }
}

/// Incoming request sent by the Chrome/Firefox browser extension.
#[derive(Debug, Clone, Deserialize)]
struct NativeRequest {
    op: String,
}

/// Read-only error reply when a browser extension sends an unsupported or mutating op.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeErrorResponse {
    pub ok: bool,
    pub error: String,
}

/// Reads one Chrome/Firefox `u32 LE` length-prefixed JSON frame.
///
/// Returns `Ok(None)` cleanly on EOF before the 4-byte length prefix.
pub async fn read_native_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, NativeHostError> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        let n = reader.read(&mut len_buf[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(NativeHostError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated native messaging length prefix",
            )));
        }
        read_so_far += n;
    }

    let payload_len = u32::from_le_bytes(len_buf) as usize;
    if payload_len == 0 {
        return Err(NativeHostError::InvalidSnapshot(
            "empty native messaging frame".to_string(),
        ));
    }
    if payload_len > MAX_INCOMING_NATIVE_FRAME_BYTES {
        return Err(NativeHostError::FrameTooLarge {
            len: payload_len,
            max: MAX_INCOMING_NATIVE_FRAME_BYTES,
        });
    }

    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

/// Writes one Chrome/Firefox `u32 LE` length-prefixed JSON frame.
pub async fn write_native_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), NativeHostError> {
    let payload = serde_json::to_vec(value)?;
    if payload.len() > MAX_OUTGOING_NATIVE_FRAME_BYTES {
        return Err(NativeHostError::FrameTooLarge {
            len: payload.len(),
            max: MAX_OUTGOING_NATIVE_FRAME_BYTES,
        });
    }
    let len_le = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_le).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Boxed `Send` future alias for [`DaemonSnapshotSource`].
pub type SnapshotFuture<'a> =
    Pin<Box<dyn Future<Output = Result<NativeHostSnapshot, NativeHostError>> + Send + 'a>>;

/// Read-only source of active pen port snapshots verified from the local daemon.
pub trait DaemonSnapshotSource: fmt::Debug + Send + Sync + 'static {
    fn fetch_snapshot(&self) -> SnapshotFuture<'_>;
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs the strictly read-only Chrome/Firefox Native Messaging stdio loop.
///
/// Only `{"op": "list_pens"}` and `{"op": "watch"}` are accepted. Any other or
/// mutating operation returns `{ "ok": false, "error": "..." }` without performing
/// any state change.
///
/// Incoming `read_native_frame` reads execute in a dedicated task forwarding complete
/// frames over a bounded `mpsc` channel so `tokio::select!` only awaits cancel-safe
/// `frame_rx.recv()`, preventing partial-frame corruption when concurrent watch
/// notifications fire.
pub async fn run_native_host_loop<R, W>(
    mut reader: R,
    mut writer: W,
    source: Arc<dyn DaemonSnapshotSource>,
    mut watch_rx: Option<watch::Receiver<NativeHostSnapshot>>,
    cancel: CancellationToken,
) -> Result<(), NativeHostError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let (frame_tx, mut frame_rx) =
        tokio::sync::mpsc::channel::<Result<Vec<u8>, NativeHostError>>(
            NATIVE_FRAME_CHANNEL_CAPACITY,
        );
    let reader_cancel = cancel.clone();
    let reader_task = tokio::spawn(async move {
        loop {
            let read_res = tokio::select! {
                biased;
                _ = reader_cancel.cancelled() => break,
                res = read_native_frame(&mut reader) => res,
            };
            match read_res {
                Ok(None) => break,
                Ok(Some(frame)) => {
                    if frame_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = frame_tx.send(Err(err)).await;
                    break;
                }
            }
        }
    });
    let _reader_guard = AbortOnDrop(reader_task);

    let mut watching = false;

    loop {
        if watching && watch_rx.is_some() {
            let rx = watch_rx.as_mut().expect("checked watch_rx.is_some()");
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                changed = rx.changed() => {
                    match changed {
                        Ok(()) => {
                            let snap = rx.borrow_and_update().clone();
                            snap.validate()?;
                            write_native_frame(&mut writer, &snap).await?;
                        }
                        Err(_) => {
                            // Watch sender dropped: disable watch notifications so we never spin.
                            watch_rx = None;
                            watching = false;
                        }
                    }
                }
                maybe_frame = frame_rx.recv() => {
                    match maybe_frame {
                        None => break,
                        Some(frame_res) => {
                            let raw = frame_res?;
                            let _ = handle_incoming_frame(&raw, &mut writer, &source, &mut watching).await?;
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                maybe_frame = frame_rx.recv() => {
                    match maybe_frame {
                        None => break,
                        Some(frame_res) => {
                            let raw = frame_res?;
                            let _ = handle_incoming_frame(&raw, &mut writer, &source, &mut watching).await?;
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

async fn handle_incoming_frame<W: AsyncWrite + Unpin>(
    raw: &[u8],
    writer: &mut W,
    source: &Arc<dyn DaemonSnapshotSource>,
    watching: &mut bool,
) -> Result<bool, NativeHostError> {
    let req: NativeRequest = match serde_json::from_slice(raw) {
        Ok(r) => r,
        Err(_) => {
            write_native_frame(
                writer,
                &NativeErrorResponse {
                    ok: false,
                    error: "invalid JSON request".to_string(),
                },
            )
            .await?;
            return Ok(false);
        }
    };

    match req.op.as_str() {
        "list_pens" => {
            match source.fetch_snapshot().await {
                Ok(snap) => {
                    snap.validate()?;
                    write_native_frame(writer, &snap).await?;
                }
                Err(err) => {
                    write_native_frame(
                        writer,
                        &NativeErrorResponse {
                            ok: false,
                            error: err.to_string(),
                        },
                    )
                    .await?;
                }
            }
            Ok(true)
        }
        "watch" => {
            *watching = true;
            match source.fetch_snapshot().await {
                Ok(snap) => {
                    snap.validate()?;
                    write_native_frame(writer, &snap).await?;
                }
                Err(err) => {
                    write_native_frame(
                        writer,
                        &NativeErrorResponse {
                            ok: false,
                            error: err.to_string(),
                        },
                    )
                    .await?;
                }
            }
            Ok(true)
        }
        other => {
            write_native_frame(
                writer,
                &NativeErrorResponse {
                    ok: false,
                    error: format!("read-only native host: operation {other:?} is not permitted"),
                },
            )
            .await?;
            Ok(false)
        }
    }
}

/// Decodes and validates a daemon IPC JSON snapshot payload while enforcing the hard
/// [`MAX_DAEMON_IPC_BYTES`] upper bound on all platforms (Unix sockets and Windows named pipes).
fn decode_daemon_snapshot_bytes(buf: &[u8]) -> Result<NativeHostSnapshot, NativeHostError> {
    if buf.len() > MAX_DAEMON_IPC_BYTES {
        return Err(NativeHostError::FrameTooLarge {
            len: buf.len(),
            max: MAX_DAEMON_IPC_BYTES,
        });
    }
    let snap: NativeHostSnapshot = serde_json::from_slice(buf)?;
    snap.validate()?;
    Ok(snap)
}

/// Validates that a Windows named pipe path strictly targets the local pipe namespace
/// (`\\.\pipe\<single-segment>`) with no remote UNC redirection or path traversal.
pub fn validate_windows_pipe_name(pipe_name: &str) -> Result<(), NativeHostError> {
    let Some(tail) = pipe_name.strip_prefix(WINDOWS_LOCAL_PIPE_PREFIX) else {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "Windows daemon pipe '{pipe_name}' must start with '{WINDOWS_LOCAL_PIPE_PREFIX}'"
        )));
    };
    if tail.is_empty()
        || tail.contains('\\')
        || tail.contains('/')
        || tail.contains("..")
        || tail.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "invalid Windows daemon pipe name '{pipe_name}'"
        )));
    }
    Ok(())
}

/// Returns the current process effective UID safely without `unsafe` using an ephemeral
/// kernel `socketpair` + `peer_cred()`.
#[cfg(unix)]
pub fn current_effective_uid() -> io::Result<u32> {
    let (a, _b) = tokio::net::UnixStream::pair()?;
    Ok(a.peer_cred()?.uid())
}

/// Verifies that `socket_path` is an authentic owner-only (`0600`) local Unix domain
/// socket belonging to the current effective UID (never a symlink or group/world-accessible).
#[cfg(unix)]
pub fn verify_unix_socket_ownership(socket_path: &Path) -> Result<u32, NativeHostError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let meta = std::fs::symlink_metadata(socket_path).map_err(|err| {
        NativeHostError::InsecureDaemonSocket(format!(
            "cannot stat daemon socket '{}': {err}",
            socket_path.display()
        ))
    })?;

    if meta.file_type().is_symlink() {
        return Err(NativeHostError::InsecureDaemonSocket(
            "refusing symlink daemon socket".to_string(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(NativeHostError::InsecureDaemonSocket(
            "path is not a Unix domain socket".to_string(),
        ));
    }

    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "daemon socket has insecure permissions 0o{mode:03o} (expected 0o600)"
        )));
    }

    let my_uid = current_effective_uid()?;
    if meta.uid() != my_uid {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "daemon socket owned by uid {}, expected uid {my_uid}",
            meta.uid()
        )));
    }

    Ok(my_uid)
}

/// Read-only daemon snapshot client that verifies `0600` ownership + `peer_cred()` UID
/// over a local Unix socket before reading active pen ports.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct UnixSocketSnapshotSource {
    socket_path: PathBuf,
}

#[cfg(unix)]
impl UnixSocketSnapshotSource {
    /// Creates a snapshot client targeting `socket_path`.
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Returns the configured daemon socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

#[cfg(unix)]
impl DaemonSnapshotSource for UnixSocketSnapshotSource {
    fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
        Box::pin(async move {
            let expected_uid = verify_unix_socket_ownership(&self.socket_path)?;
            let stream = tokio::time::timeout(
                DAEMON_IPC_TIMEOUT,
                tokio::net::UnixStream::connect(&self.socket_path),
            )
            .await
            .map_err(|_| {
                NativeHostError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out connecting to daemon socket",
                ))
            })??;

            let peer = stream.peer_cred()?;
            if peer.uid() != expected_uid {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "daemon peer uid {} does not match current uid {expected_uid}",
                    peer.uid()
                )));
            }

            let mut limited = stream.take((MAX_DAEMON_IPC_BYTES + 1) as u64);
            let mut buf = Vec::with_capacity(1024);
            tokio::time::timeout(DAEMON_IPC_TIMEOUT, limited.read_to_end(&mut buf))
                .await
                .map_err(|_| {
                    NativeHostError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out reading daemon snapshot",
                    ))
                })??;

            decode_daemon_snapshot_bytes(&buf)
        })
    }
}

#[cfg(unix)]
fn ensure_secure_socket_parent(parent: &Path, expected_uid: u32) -> Result<(), NativeHostError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "refusing symlink parent directory '{}'",
                    parent.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "parent path '{}' is not a directory",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(parent)?;
        }
        Err(err) => return Err(NativeHostError::Io(err)),
    }

    // Propagate chmod(parent, 0o700) errors instead of ignoring them.
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;

    let meta = std::fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "parent path '{}' is not a real directory",
            parent.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "parent directory '{}' owned by uid {}, expected uid {expected_uid}",
            parent.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "parent directory '{}' has insecure mode 0o{mode:03o} (expected 0o700)",
            parent.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_replaceable_socket_target(
    socket_path: &Path,
    expected_uid: u32,
) -> Result<(), NativeHostError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NativeHostError::InsecureDaemonSocket(
                    "refusing to unlink or replace symlink at daemon socket path".to_string(),
                ));
            }
            if !meta.file_type().is_socket() {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "refusing to unlink or replace non-socket path '{}'",
                    socket_path.display()
                )));
            }
            if meta.uid() != expected_uid {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "refusing to replace socket owned by uid {}, expected uid {expected_uid}",
                    meta.uid()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(NativeHostError::Io(err)),
    }
}

/// Daemon-side read-only snapshot server bound to a `0600` local Unix socket.
///
/// Verifies connecting peer UID via `peer_cred()` and immediately streams the current
/// read-only JSON snapshot (accepting zero inbound commands).
#[cfg(unix)]
pub struct UnixDaemonSnapshotServer {
    socket_path: PathBuf,
    tx: watch::Sender<NativeHostSnapshot>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl fmt::Debug for UnixDaemonSnapshotServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixDaemonSnapshotServer")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

#[cfg(unix)]
impl UnixDaemonSnapshotServer {
    /// Binds a `0600` Unix domain socket at `socket_path` (inside a verified `0700`
    /// owner-only parent dir) by staging inside a `0700` temp subdir → `chmod 0o600` →
    /// atomic `fs::rename` onto `socket_path`.
    pub fn bind(
        socket_path: PathBuf,
        initial: NativeHostSnapshot,
    ) -> Result<Self, NativeHostError> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        initial.validate()?;
        let parent = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                NativeHostError::InsecureDaemonSocket(format!(
                    "daemon socket path '{}' has no parent directory",
                    socket_path.display()
                ))
            })?;
        if socket_path.file_name().is_none() {
            return Err(NativeHostError::InsecureDaemonSocket(format!(
                "daemon socket path '{}' has no file name",
                socket_path.display()
            )));
        }

        let expected_uid = current_effective_uid()?;
        ensure_secure_socket_parent(parent, expected_uid)?;
        ensure_replaceable_socket_target(&socket_path, expected_uid)?;

        let mut rand_suffix = [0u8; 4];
        aws_lc_rs::rand::SecureRandom::fill(
            &aws_lc_rs::rand::SystemRandom::new(),
            &mut rand_suffix,
        )
        .map_err(|_| {
            NativeHostError::Io(io::Error::other(
                "OS CSPRNG failed generating socket staging directory name",
            ))
        })?;
        let stage_dir = parent.join(format!(".s-{}", hex::encode(rand_suffix)));
        std::fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
        if let Err(err) =
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700))
        {
            let _ = std::fs::remove_dir(&stage_dir);
            return Err(NativeHostError::Io(err));
        }

        let staged_sock = stage_dir.join("s");
        let listener = match (|| -> Result<tokio::net::UnixListener, NativeHostError> {
            let listener = tokio::net::UnixListener::bind(&staged_sock)?;
            std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600))?;
            ensure_replaceable_socket_target(&socket_path, expected_uid)?;
            std::fs::rename(&staged_sock, &socket_path)?;
            Ok(listener)
        })() {
            Ok(listener) => {
                let _ = std::fs::remove_dir(&stage_dir);
                listener
            }
            Err(err) => {
                let _ = std::fs::remove_file(&staged_sock);
                let _ = std::fs::remove_dir(&stage_dir);
                return Err(err);
            }
        };

        let (tx, rx) = watch::channel(initial);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (mut stream, _addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "daemon snapshot socket accept error");
                                continue;
                            }
                        };
                        let peer_ok = stream
                            .peer_cred()
                            .is_ok_and(|cred| cred.uid() == expected_uid);
                        if !peer_ok {
                            debug!("rejected daemon snapshot peer with mismatched UID");
                            drop(stream);
                            continue;
                        }
                        let payload = match serde_json::to_vec(&*rx.borrow()) {
                            Ok(bytes) => bytes,
                            Err(_) => continue,
                        };
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                DAEMON_IPC_TIMEOUT,
                                async {
                                    let _ = stream.write_all(&payload).await;
                                    let _ = stream.shutdown().await;
                                },
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            tx,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the bound `0600` Unix socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Atomically updates the read-only snapshot served to Native Messaging clients.
    pub fn publish(&self, snapshot: NativeHostSnapshot) -> Result<(), NativeHostError> {
        snapshot.validate()?;
        let _ = self.tx.send(snapshot);
        Ok(())
    }

    /// Returns a watch receiver for live in-process subscribers.
    pub fn subscribe(&self) -> watch::Receiver<NativeHostSnapshot> {
        self.tx.subscribe()
    }

    /// Gracefully stops the daemon snapshot server and removes its socket file.
    pub async fn shutdown(mut self) {
        use std::os::unix::fs::FileTypeExt;

        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if std::fs::symlink_metadata(&self.socket_path)
            .is_ok_and(|meta| meta.file_type().is_socket())
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

#[cfg(unix)]
impl Drop for UnixDaemonSnapshotServer {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;

        self.cancel.cancel();
        if std::fs::symlink_metadata(&self.socket_path)
            .is_ok_and(|meta| meta.file_type().is_socket())
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

/// Win32 `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` flag preventing a rogue named-pipe
/// server from impersonating the connecting Native Messaging host process.
#[cfg(windows)]
const WINDOWS_SECURITY_SQOS_ANONYMOUS: u32 = 0x0010_0000;

#[cfg(windows)]
fn reject_unverified_windows_pipe_owner(
    _client: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> Result<(), NativeHostError> {
    Err(NativeHostError::InsecureDaemonSocket(
        "Windows named-pipe server owner SID verification requires Win32 GetSecurityInfo/EqualSid \
         in a dedicated safe FFI wrapper (crate enforces #![forbid(unsafe_code)]); refusing unverified pipe"
            .to_string(),
    ))
}

/// Windows named-pipe snapshot client (`\\.\pipe\` local-only check, `SECURITY_ANONYMOUS`,
/// owner SID verification gate, and hard `MAX_DAEMON_IPC_BYTES` framing cap).
#[cfg(windows)]
#[derive(Clone)]
pub struct NamedPipeSnapshotSource {
    pipe_name: String,
    owner_verifier:
        fn(&tokio::net::windows::named_pipe::NamedPipeClient) -> Result<(), NativeHostError>,
}

#[cfg(windows)]
impl fmt::Debug for NamedPipeSnapshotSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedPipeSnapshotSource")
            .field("pipe_name", &self.pipe_name)
            .finish()
    }
}

#[cfg(windows)]
impl NamedPipeSnapshotSource {
    /// Creates a snapshot source for a Windows local named pipe (e.g. `\\.\pipe\hogman-v2-daemon`).
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            owner_verifier: reject_unverified_windows_pipe_owner,
        }
    }
}

#[cfg(windows)]
impl DaemonSnapshotSource for NamedPipeSnapshotSource {
    fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
        Box::pin(async move {
            validate_windows_pipe_name(&self.pipe_name)?;
            let client = tokio::net::windows::named_pipe::ClientOptions::new()
                .read(true)
                .write(false)
                .security_qos_flags(WINDOWS_SECURITY_SQOS_ANONYMOUS)
                .open(&self.pipe_name)?;
            (self.owner_verifier)(&client)?;
            let mut limited = client.take((MAX_DAEMON_IPC_BYTES + 1) as u64);
            let mut buf = Vec::with_capacity(1024);
            tokio::time::timeout(DAEMON_IPC_TIMEOUT, limited.read_to_end(&mut buf))
                .await
                .map_err(|_| {
                    NativeHostError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out reading Windows named-pipe snapshot",
                    ))
                })??;
            decode_daemon_snapshot_bytes(&buf)
        })
    }
}

/// Generates a Chrome Native Messaging manifest JSON for `network.hogman.browser`.
pub fn chrome_native_manifest_json(binary_path: &Path, extension_ids: &[&str]) -> String {
    let origins: Vec<String> = extension_ids
        .iter()
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Hogman V2 read-only local proxy port discovery host",
        "path": binary_path,
        "type": "stdio",
        "allowed_origins": origins,
    }))
    .expect("valid manifest JSON")
}

/// Generates a Firefox Native Messaging manifest JSON for `network.hogman.browser`.
pub fn firefox_native_manifest_json(binary_path: &Path, extension_ids: &[&str]) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Hogman V2 read-only local proxy port discovery host",
        "path": binary_path,
        "type": "stdio",
        "allowed_extensions": extension_ids,
    }))
    .expect("valid manifest JSON")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn u32_le_framing_roundtrip_and_oversized_rejection() {
        let snap = NativeHostSnapshot::v2(vec![
            NativePenEntry::new("myfarm", "pens.example", 54321, true).expect("entry"),
        ]);
        let mut wire = Vec::new();
        write_native_frame(&mut wire, &snap)
            .await
            .expect("write frame");

        let expected_len = (wire.len() - 4) as u32;
        assert_eq!(&wire[..4], &expected_len.to_le_bytes());

        let mut cursor = io::Cursor::new(wire);
        let raw = read_native_frame(&mut cursor)
            .await
            .expect("read frame")
            .expect("some frame");
        let decoded: NativeHostSnapshot = serde_json::from_slice(&raw).expect("decode json");
        assert_eq!(decoded, snap);

        // Oversized incoming u32 LE length must be rejected before allocation.
        let mut bogus = io::Cursor::new((MAX_INCOMING_NATIVE_FRAME_BYTES as u32 + 1).to_le_bytes());
        let err = read_native_frame(&mut bogus)
            .await
            .expect_err("must reject oversized frame");
        assert!(matches!(err, NativeHostError::FrameTooLarge { .. }));
    }

    #[derive(Debug)]
    struct StaticSnapshotSource(NativeHostSnapshot);

    impl DaemonSnapshotSource for StaticSnapshotSource {
        fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
            let snap = self.0.clone();
            Box::pin(async move { Ok(snap) })
        }
    }

    #[tokio::test]
    async fn watch_notification_during_partial_stdin_frame_causes_zero_corruption() {
        let initial = NativeHostSnapshot::v2(vec![
            NativePenEntry::new("bar", "pens.example", 50001, true).expect("entry"),
        ]);
        let update1 = NativeHostSnapshot::v2(vec![
            NativePenEntry::new("bar", "pens.example", 50002, true).expect("entry"),
        ]);
        let update2 = NativeHostSnapshot::v2(vec![
            NativePenEntry::new("bar", "pens.example", 50003, true).expect("entry"),
        ]);

        let source: Arc<dyn DaemonSnapshotSource> = Arc::new(StaticSnapshotSource(initial.clone()));
        let (watch_tx, watch_rx) = watch::channel(initial.clone());
        let (mut browser_tx, host_rx) = tokio::io::duplex(4096);
        let (host_tx, mut browser_rx) = tokio::io::duplex(4096);
        let cancel = CancellationToken::new();

        let task = tokio::spawn(run_native_host_loop(
            host_rx,
            host_tx,
            source,
            Some(watch_rx),
            cancel,
        ));

        // Subscribe to watch notifications.
        write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "watch" }))
            .await
            .expect("write watch");
        let raw0 = read_native_frame(&mut browser_rx)
            .await
            .expect("read initial")
            .expect("frame");
        assert_eq!(
            serde_json::from_slice::<NativeHostSnapshot>(&raw0).unwrap(),
            initial
        );

        // Prepare a complete wire frame for `list_pens`, then drip-feed it across concurrent watch updates.
        let mut list_wire = Vec::new();
        write_native_frame(&mut list_wire, &serde_json::json!({ "op": "list_pens" }))
            .await
            .expect("encode list_pens");
        assert!(list_wire.len() > 10);

        // Part 1: only 2 bytes of the 4-byte u32 LE length prefix.
        browser_tx.write_all(&list_wire[..2]).await.unwrap();
        browser_tx.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Fire watch update #1 while reader is mid-length-prefix!
        watch_tx.send(update1.clone()).unwrap();
        let raw1 = tokio::time::timeout(Duration::from_secs(1), read_native_frame(&mut browser_rx))
            .await
            .expect("watch update1 timeout")
            .expect("read update1")
            .expect("frame");
        assert_eq!(
            serde_json::from_slice::<NativeHostSnapshot>(&raw1).unwrap(),
            update1
        );

        // Part 2: rest of length prefix + half of JSON payload.
        let mid = 4 + (list_wire.len() - 4) / 2;
        browser_tx.write_all(&list_wire[2..mid]).await.unwrap();
        browser_tx.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Fire watch update #2 while reader is mid-payload!
        watch_tx.send(update2.clone()).unwrap();
        let raw2 = tokio::time::timeout(Duration::from_secs(1), read_native_frame(&mut browser_rx))
            .await
            .expect("watch update2 timeout")
            .expect("read update2")
            .expect("frame");
        assert_eq!(
            serde_json::from_slice::<NativeHostSnapshot>(&raw2).unwrap(),
            update2
        );

        // Part 3: final bytes of the `list_pens` frame.
        browser_tx.write_all(&list_wire[mid..]).await.unwrap();
        browser_tx.flush().await.unwrap();

        let raw_list =
            tokio::time::timeout(Duration::from_secs(1), read_native_frame(&mut browser_rx))
                .await
                .expect("list_pens reply timeout")
                .expect("read list_pens")
                .expect("frame");
        assert_eq!(
            serde_json::from_slice::<NativeHostSnapshot>(&raw_list).unwrap(),
            initial
        );

        drop(browser_tx);
        task.await.expect("join").expect("clean exit");
    }

    #[tokio::test]
    async fn watch_sender_drop_disables_watch_cleanly_without_spinning_or_starving_stdin() {
        let initial = NativeHostSnapshot::v2(vec![
            NativePenEntry::new("bar", "pens.example", 50010, true).expect("entry"),
        ]);
        let source: Arc<dyn DaemonSnapshotSource> = Arc::new(StaticSnapshotSource(initial.clone()));
        let (watch_tx, watch_rx) = watch::channel(initial.clone());
        let (mut browser_tx, host_rx) = tokio::io::duplex(4096);
        let (host_tx, mut browser_rx) = tokio::io::duplex(4096);
        let cancel = CancellationToken::new();

        let task = tokio::spawn(run_native_host_loop(
            host_rx,
            host_tx,
            source,
            Some(watch_rx),
            cancel,
        ));

        write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "watch" }))
            .await
            .expect("write watch");
        let _ = read_native_frame(&mut browser_rx).await.unwrap().unwrap();

        // Drop watch sender -> loop must disable watch_rx instead of spinning on Err(_).
        drop(watch_tx);
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Stdin must remain responsive (no starvation).
        write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "list_pens" }))
            .await
            .expect("write list_pens");
        let raw = tokio::time::timeout(Duration::from_millis(500), read_native_frame(&mut browser_rx))
            .await
            .expect("stdin starved after watch sender drop")
            .expect("read list_pens")
            .expect("frame");
        assert_eq!(
            serde_json::from_slice::<NativeHostSnapshot>(&raw).unwrap(),
            initial
        );

        // Sending `watch` again after sender drop must stay idle and keep stdin responsive.
        write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "watch" }))
            .await
            .expect("write watch again");
        let _ = tokio::time::timeout(Duration::from_millis(500), read_native_frame(&mut browser_rx))
            .await
            .expect("second watch reply timeout")
            .expect("read second watch")
            .expect("frame");

        write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "list_pens" }))
            .await
            .expect("write second list_pens");
        let raw2 =
            tokio::time::timeout(Duration::from_millis(500), read_native_frame(&mut browser_rx))
                .await
                .expect("second list_pens starved")
                .expect("read second list_pens")
                .expect("frame");
        assert_eq!(
            serde_json::from_slice::<NativeHostSnapshot>(&raw2).unwrap(),
            initial
        );

        drop(browser_tx);
        task.await.expect("join").expect("clean exit");
    }

    #[test]
    fn decode_daemon_snapshot_enforces_max_ipc_bytes_and_validates_windows_pipe_names() {
        let valid = NativeHostSnapshot::v2(vec![
            NativePenEntry::new("42farm", "pens.example", 54321, true).expect("entry"),
        ]);
        let valid_bytes = serde_json::to_vec(&valid).unwrap();
        assert_eq!(decode_daemon_snapshot_bytes(&valid_bytes).unwrap(), valid);

        let oversized = vec![b' '; MAX_DAEMON_IPC_BYTES + 1];
        let err = decode_daemon_snapshot_bytes(&oversized)
            .expect_err("must reject oversized daemon IPC payload");
        assert!(matches!(
            err,
            NativeHostError::FrameTooLarge {
                len,
                max: MAX_DAEMON_IPC_BYTES
            } if len == MAX_DAEMON_IPC_BYTES + 1
        ));

        validate_windows_pipe_name(r"\\.\pipe\hogman-v2-daemon").expect("valid local pipe");
        for bad in [
            r"\\attacker\pipe\hogman-v2-daemon",
            r"\\.\pipe\",
            r"\\.\pipe\sub\pipe",
            r"\\.\pipe\sub/pipe",
            r"\\.\pipe\..\other",
            r"\\.\pipe\bad\0name",
            "hogman-v2-daemon",
        ] {
            let err = validate_windows_pipe_name(bad)
                .expect_err(&format!("expected pipe rejection for {bad:?}"));
            assert!(matches!(err, NativeHostError::InsecureDaemonSocket(_)));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_daemon_socket_bind_uses_atomic_staging_and_refuses_non_sockets_or_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let mut rand_bytes = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_bytes)
            .unwrap();
        let base = std::env::temp_dir().join(format!("hm-st-{}", hex::encode(rand_bytes)));
        std::fs::create_dir_all(&base).unwrap();
        let sock_path = base.join("daemon.sock");
        let snap1 = NativeHostSnapshot::v2(vec![
            NativePenEntry::new("bar", "pens.example", 54321, true).expect("entry"),
        ]);
        let snap2 = NativeHostSnapshot::v2(vec![
            NativePenEntry::new("42farm", "pens.example", 54322, true).expect("entry"),
        ]);

        // 1. Existing regular file at socket path MUST NOT be unlinked or replaced.
        std::fs::write(&sock_path, b"do-not-delete").unwrap();
        let file_err = UnixDaemonSnapshotServer::bind(sock_path.clone(), snap1.clone())
            .expect_err("must refuse regular file at socket path");
        assert!(matches!(file_err, NativeHostError::InsecureDaemonSocket(_)));
        assert_eq!(std::fs::read(&sock_path).unwrap(), b"do-not-delete");
        std::fs::remove_file(&sock_path).unwrap();

        // 2. Existing symlink at socket path MUST be refused.
        let decoy = base.join("decoy");
        std::fs::write(&decoy, b"decoy").unwrap();
        std::os::unix::fs::symlink(&decoy, &sock_path).unwrap();
        let link_err = UnixDaemonSnapshotServer::bind(sock_path.clone(), snap1.clone())
            .expect_err("must refuse symlink at socket path");
        assert!(matches!(link_err, NativeHostError::InsecureDaemonSocket(_)));
        std::fs::remove_file(&sock_path).unwrap();

        // 3. Symlink parent directory MUST be refused.
        let real_dir = base.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = base.join("symdir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        let sym_parent_err =
            UnixDaemonSnapshotServer::bind(sym_dir.join("daemon.sock"), snap1.clone())
                .expect_err("must refuse symlink parent dir");
        assert!(matches!(
            sym_parent_err,
            NativeHostError::InsecureDaemonSocket(_)
        ));

        // 4. Normal atomic bind tightens parent to 0o700, socket to 0o600, cleans staging dir.
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let real_sock = real_dir.join("daemon.sock");
        let srv1 =
            UnixDaemonSnapshotServer::bind(real_sock.clone(), snap1.clone()).expect("bind srv1");
        assert_eq!(
            std::fs::symlink_metadata(&real_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(&real_sock)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // No leftover `.s-*` staging directories.
        let leftover: Vec<_> = std::fs::read_dir(&real_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".s-"))
            .collect();
        assert!(leftover.is_empty(), "leftover staging dirs: {leftover:?}");

        let src = UnixSocketSnapshotSource::new(real_sock.clone());
        assert_eq!(src.fetch_snapshot().await.unwrap(), snap1);

        // 5. Re-binding over an existing socket atomically replaces it with zero gap.
        let srv2 =
            UnixDaemonSnapshotServer::bind(real_sock.clone(), snap2.clone()).expect("bind srv2");
        assert_eq!(src.fetch_snapshot().await.unwrap(), snap2);

        srv2.shutdown().await;
        srv1.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }
}
