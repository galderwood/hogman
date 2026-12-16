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

/// Runs the strictly read-only Chrome/Firefox Native Messaging stdio loop.
///
/// Only `{"op": "list_pens"}` and `{"op": "watch"}` are accepted. Any other or
/// mutating operation returns `{ "ok": false, "error": "..." }` without performing
/// any state change.
pub async fn run_native_host_loop<R, W>(
    mut reader: R,
    mut writer: W,
    source: Arc<dyn DaemonSnapshotSource>,
    mut watch_rx: Option<watch::Receiver<NativeHostSnapshot>>,
    cancel: CancellationToken,
) -> Result<(), NativeHostError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut watching = false;

    loop {
        if watching && let Some(ref mut rx) = watch_rx {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                changed = rx.changed() => {
                    if changed.is_ok() {
                        let snap = rx.borrow().clone();
                        snap.validate()?;
                        write_native_frame(&mut writer, &snap).await?;
                    }
                }
                frame_res = read_native_frame(&mut reader) => {
                    match frame_res? {
                        None => break,
                        Some(raw) => {
                            if handle_incoming_frame(&raw, &mut writer, &source, &mut watching).await? {
                                // Handled.
                            }
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                frame_res = read_native_frame(&mut reader) => {
                    match frame_res? {
                        None => break,
                        Some(raw) => {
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

            if buf.len() > MAX_DAEMON_IPC_BYTES {
                return Err(NativeHostError::FrameTooLarge {
                    len: buf.len(),
                    max: MAX_DAEMON_IPC_BYTES,
                });
            }

            let snap: NativeHostSnapshot = serde_json::from_slice(&buf)?;
            snap.validate()?;
            Ok(snap)
        })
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
    /// Binds a `0600` Unix domain socket at `socket_path` (inside a `0700` parent dir).
    pub fn bind(
        socket_path: PathBuf,
        initial: NativeHostSnapshot,
    ) -> Result<Self, NativeHostError> {
        use std::os::unix::fs::PermissionsExt;

        initial.validate()?;
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }

        if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
            if meta.file_type().is_symlink() {
                return Err(NativeHostError::InsecureDaemonSocket(
                    "refusing to unlink symlink at daemon socket path".to_string(),
                ));
            }
            std::fs::remove_file(&socket_path)?;
        }

        let listener = tokio::net::UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        let expected_uid = current_effective_uid()?;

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
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for UnixDaemonSnapshotServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Windows named-pipe snapshot client (`reject_remote_clients` + read-only stream).
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct NamedPipeSnapshotSource {
    pipe_name: String,
}

#[cfg(windows)]
impl NamedPipeSnapshotSource {
    /// Creates a snapshot source for a Windows local named pipe (e.g. `\\.\pipe\hogman-v2-daemon`).
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }
}

#[cfg(windows)]
impl DaemonSnapshotSource for NamedPipeSnapshotSource {
    fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
        Box::pin(async move {
            let client = tokio::net::windows::named_pipe::ClientOptions::new()
                .read(true)
                .write(false)
                .open(&self.pipe_name)?;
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
            let snap: NativeHostSnapshot = serde_json::from_slice(&buf)?;
            snap.validate()?;
            Ok(snap)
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
}
