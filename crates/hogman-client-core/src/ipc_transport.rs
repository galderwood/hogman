//! Cross-platform owner-authenticated local daemon IPC transport (`<state_dir>/ipc.sock` on
//! Unix; `\\.\pipe\hogman-ipc-<32-hex>` on Windows) shared by `hogman-client-core` stream/msg
//! helpers, `hogman-cli`, and leaf crates (`hogman-send`).

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(not(windows))]
use crate::win_pipe_frame::IPC_FRAMING_RAW;
#[cfg(windows)]
use crate::win_pipe_frame::IPC_FRAMING_WIN_STDIO_V1;

/// Default filename for the dedicated host-only CLI ↔ daemon IPC socket (`<state_dir>/ipc.sock`).
pub const IPC_SOCKET_FILE_NAME: &str = "ipc.sock";

/// Client-side timeout connecting to the local daemon IPC endpoint and writing the request frame.
pub const LOCAL_IPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Client-side timeout waiting for a synchronous daemon IPC response line.
pub const LOCAL_IPC_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

/// Hard upper bound on a single JSON response/event line read from the local daemon IPC channel.
pub const MAX_LOCAL_IPC_RESPONSE_BYTES: usize = 64 * 1024;

/// Hard upper bound on a single JSON request line sent to the local daemon IPC channel.
pub const MAX_LOCAL_IPC_REQUEST_BYTES: usize = 512 * 1024;

/// Returns the expected stream upgrade framing mode for the current OS (`"raw"` on Unix,
/// `"win_stdio_v1"` on Windows).
pub const fn local_ipc_stream_framing() -> &'static str {
    #[cfg(windows)]
    {
        IPC_FRAMING_WIN_STDIO_V1
    }
    #[cfg(not(windows))]
    {
        IPC_FRAMING_RAW
    }
}

/// Returns the default local daemon control IPC path for `state_dir` without creating `state_dir`:
/// - Unix: `<state_dir>/ipc.sock`
/// - Windows: deterministic per-`(current_user_sid, normalized_state_dir)` local named pipe
///   `\\.\pipe\hogman-ipc-<32-hex>`.
pub fn default_ipc_socket_path(state_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        state_dir.join(IPC_SOCKET_FILE_NAME)
    }
    #[cfg(windows)]
    {
        hogman_win_proc::default_windows_pipe_name(
            hogman_win_proc::WindowsPipeRole::LocalIpc,
            state_dir,
        )
        .map(PathBuf::from)
        .unwrap_or_else(|err| PathBuf::from(format!("invalid-windows-ipc-pipe:{err}")))
    }
    #[cfg(not(any(unix, windows)))]
    {
        state_dir.join(IPC_SOCKET_FILE_NAME)
    }
}

/// Returns `true` when the local daemon control IPC endpoint exists (failing closed as present
/// on Windows when probing reports an error/busy pipe).
pub fn is_ipc_endpoint_present(ipc_path: &Path) -> bool {
    #[cfg(unix)]
    {
        !matches!(
            std::fs::symlink_metadata(ipc_path),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        )
    }
    #[cfg(windows)]
    {
        match ipc_path.to_str() {
            Some(pipe_name) => match hogman_win_proc::probe_windows_pipe_security(pipe_name) {
                Ok(false) => false,
                Ok(true) | Err(_) => true,
            },
            None => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        ipc_path.exists()
    }
}

/// Error returned by local daemon IPC client calls in `hogman-client-core`.
#[derive(Debug, thiserror::Error)]
pub enum LocalIpcClientError {
    /// Failed authenticating, connecting to, or framing over the local daemon IPC endpoint.
    #[error("{0}")]
    LocalIpc(String),
    /// Connected to `hogman daemon`, which returned a structured rejection (`ok: false`).
    #[error("{message}")]
    DaemonRejected {
        code: Option<String>,
        message: String,
    },
}

/// Cross-platform authenticated client stream connected to `<state_dir>/ipc.sock` (Unix) or
/// `\\.\pipe\hogman-ipc-<32-hex>` (Windows).
pub enum LocalIpcStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    Windows(hogman_win_proc::AuthenticatedNamedPipeClient),
}

impl fmt::Debug for LocalIpcStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(unix)]
        match self {
            Self::Unix(_) => f.write_str("LocalIpcStream::Unix(..)"),
        }
        #[cfg(windows)]
        match self {
            Self::Windows(_) => f.write_str("LocalIpcStream::Windows(..)"),
        }
        #[cfg(not(any(unix, windows)))]
        f.write_str("LocalIpcStream::Unsupported")
    }
}

impl AsyncRead for LocalIpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        match self.get_mut() {
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
        #[cfg(windows)]
        match self.get_mut() {
            Self::Windows(c) => Pin::new(c).poll_read(cx, buf),
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (cx, buf);
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "local daemon IPC unsupported on this platform",
            )))
        }
    }
}

impl AsyncWrite for LocalIpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        #[cfg(unix)]
        match self.get_mut() {
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
        #[cfg(windows)]
        match self.get_mut() {
            Self::Windows(c) => Pin::new(c).poll_write(cx, buf),
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (cx, buf);
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "local daemon IPC unsupported on this platform",
            )))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        match self.get_mut() {
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
        #[cfg(windows)]
        match self.get_mut() {
            Self::Windows(c) => Pin::new(c).poll_flush(cx),
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cx;
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "local daemon IPC unsupported on this platform",
            )))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        match self.get_mut() {
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
        #[cfg(windows)]
        match self.get_mut() {
            Self::Windows(c) => Pin::new(c).poll_shutdown(cx),
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cx;
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "local daemon IPC unsupported on this platform",
            )))
        }
    }
}

/// Connects to the local daemon control IPC endpoint, verifying owner-only socket/pipe
/// permissions and peer UID (Unix) or SID/DACL/IL/non-AppContainer (Windows) before any I/O.
pub async fn connect_local_ipc(
    socket_path: &Path,
    timeout: Duration,
) -> Result<LocalIpcStream, LocalIpcClientError> {
    #[cfg(unix)]
    {
        let expected_uid = crate::unix_sock::verify_unix_socket_ownership(socket_path)
            .map_err(|err| LocalIpcClientError::LocalIpc(err.to_string()))?;
        let raw = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(socket_path))
            .await
            .map_err(|_| {
                LocalIpcClientError::LocalIpc("timed out connecting to daemon IPC socket".to_owned())
            })?
            .map_err(|err| LocalIpcClientError::LocalIpc(err.to_string()))?;
        let peer = raw
            .peer_cred()
            .map_err(|err| LocalIpcClientError::LocalIpc(err.to_string()))?;
        if peer.uid() != expected_uid {
            return Err(LocalIpcClientError::LocalIpc(format!(
                "daemon IPC socket peer uid {} does not match current uid {expected_uid}",
                peer.uid()
            )));
        }
        Ok(LocalIpcStream::Unix(raw))
    }
    #[cfg(windows)]
    {
        let pipe_name = socket_path.to_str().ok_or_else(|| {
            LocalIpcClientError::LocalIpc(
                "Windows daemon IPC pipe path is not valid UTF-8".to_owned(),
            )
        })?;
        let client = hogman_win_proc::AuthenticatedNamedPipeClient::connect(pipe_name, timeout)
            .await
            .map_err(|err| LocalIpcClientError::LocalIpc(err.to_string()))?;
        Ok(LocalIpcStream::Windows(client))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (socket_path, timeout);
        Err(LocalIpcClientError::LocalIpc(
            "local daemon IPC is not supported on this platform".to_owned(),
        ))
    }
}

/// Serializes `value` as a bounded newline-terminated JSON line and flushes it onto `writer`.
pub async fn write_ipc_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    timeout: Duration,
) -> Result<(), LocalIpcClientError> {
    let mut payload =
        serde_json::to_vec(value).map_err(|err| LocalIpcClientError::LocalIpc(err.to_string()))?;
    payload.push(b'\n');
    if payload.len() > MAX_LOCAL_IPC_REQUEST_BYTES {
        return Err(LocalIpcClientError::LocalIpc(format!(
            "daemon IPC request size {} exceeds maximum ({MAX_LOCAL_IPC_REQUEST_BYTES} bytes)",
            payload.len()
        )));
    }
    tokio::time::timeout(timeout, async {
        writer.write_all(&payload).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| {
        LocalIpcClientError::LocalIpc("timed out writing daemon IPC request".to_owned())
    })?
    .map_err(|err| LocalIpcClientError::LocalIpc(err.to_string()))
}

/// Reads strictly 1 `\n`-terminated line up to `max_bytes` using `fill_buf()`/`consume()`,
/// leaving any subsequent bytes untouched inside `reader`'s internal buffer so immediate
/// post-upgrade stream bytes are preserved without loss.
pub async fn read_bounded_ipc_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Option<Duration>,
) -> Result<Option<Vec<u8>>, LocalIpcClientError> {
    let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
    let mut line = Vec::new();
    let mut total_bytes: usize = 0;

    loop {
        let avail = match deadline {
            Some(dl) => match tokio::time::timeout_at(dl, reader.fill_buf()).await {
                Ok(Ok(buf)) => buf,
                Ok(Err(err)) => {
                    return Err(LocalIpcClientError::LocalIpc(format!(
                        "daemon IPC read error: {err}"
                    )));
                }
                Err(_) => {
                    return Err(LocalIpcClientError::LocalIpc(
                        "timed out reading daemon IPC response".to_owned(),
                    ));
                }
            },
            None => reader.fill_buf().await.map_err(|err| {
                LocalIpcClientError::LocalIpc(format!("daemon IPC read error: {err}"))
            })?,
        };

        if avail.is_empty() {
            return if total_bytes == 0 {
                Ok(None)
            } else {
                Err(LocalIpcClientError::LocalIpc(
                    "unexpected EOF reading daemon IPC line".to_owned(),
                ))
            };
        }

        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_with_nl = pos + 1;
            if total_bytes.saturating_add(chunk_with_nl) > max_bytes {
                reader.consume(chunk_with_nl);
                return Err(LocalIpcClientError::LocalIpc(format!(
                    "daemon IPC line exceeds maximum size ({max_bytes} bytes)"
                )));
            }
            line.extend_from_slice(&avail[..pos]);
            reader.consume(chunk_with_nl);
            if line.ends_with(b"\r") {
                line.pop();
            }
            return Ok(Some(line));
        }

        let avail_len = avail.len();
        if total_bytes.saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            return Err(LocalIpcClientError::LocalIpc(format!(
                "daemon IPC line exceeds maximum size ({max_bytes} bytes)"
            )));
        }
        line.extend_from_slice(avail);
        total_bytes += avail_len;
        reader.consume(avail_len);
    }
}
