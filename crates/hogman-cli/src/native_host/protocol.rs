//! Native Messaging wire protocol types, `u32 LE` JSON framing, and the strictly
//! read-only stdio request/watch loop.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};

use super::{
    MAX_INCOMING_NATIVE_FRAME_BYTES, MAX_OUTGOING_NATIVE_FRAME_BYTES, NATIVE_HOST_PROTOCOL_VERSION,
    NativeHostError,
};

/// Bounded capacity for complete incoming Native Messaging frames forwarded from the reader task.
const NATIVE_FRAME_CHANNEL_CAPACITY: usize = 16;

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
