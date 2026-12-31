//! Native Messaging wire protocol types, `u32 LE` JSON framing, and the strictly
//! read-only stdio request/watch loop.

use std::collections::HashSet;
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

use hogman_dag::names::{ShareLabel, validate_pen_apex, validate_pen_slug, validate_share_slug};
use hogman_dag::validate_directory_display_str;
use hogman_net::stream::validate_stream_service_slug;

use super::{
    MAX_INCOMING_NATIVE_FRAME_BYTES, MAX_OUTGOING_NATIVE_FRAME_BYTES, NATIVE_HOST_PROTOCOL_VERSION,
    NativeHostError,
};

/// Bounded capacity for complete incoming Native Messaging frames forwarded from the reader task.
const NATIVE_FRAME_CHANNEL_CAPACITY: usize = 16;

/// Maximum number of verified read-only HTTP(S) shares included per pen in a single
/// [`NativeHostSnapshot`]. Keeps snapshots comfortably within both local daemon IPC
/// (`256 KiB`) and Chrome Native Messaging (`1 MiB`) frame budgets.
pub const MAX_NATIVE_SHARES_PER_PEN: usize = 64;

/// Maximum total number of read-only Browser Exit entries included across all pens in a single
/// [`NativeHostSnapshot`] (matches `MAX_PERSISTENT_CONNECTS_TOTAL`).
pub const MAX_NATIVE_EXITS_TOTAL: usize = 64;

/// One verified read-only Browser Exit entry exposed to the Chrome/Firefox browser extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeExitEntry {
    pub pen: String,
    pub name: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub port: u16,
    pub up: bool,
}

impl NativeExitEntry {
    /// Validates this Browser Exit entry's slugs, loopback port (`>= 1024`), and optional
    /// verified Layer-0 provider display string (`@<handle>/<device>`).
    pub fn validate(&self) -> Result<(), NativeHostError> {
        validate_pen_slug(&self.pen)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        validate_stream_service_slug(&self.name)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        validate_stream_service_slug(&self.service)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        if self.port < 1024 {
            return Err(NativeHostError::InvalidSnapshot(format!(
                "exit {}/{} port {} must be >= 1024",
                self.pen, self.name, self.port
            )));
        }
        if let Some(ref provider) = self.provider {
            if provider.trim().is_empty() {
                return Err(NativeHostError::InvalidSnapshot(format!(
                    "exit {}/{} provider must not be empty",
                    self.pen, self.name
                )));
            }
            validate_directory_display_str("exit.provider", provider)
                .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        }
        Ok(())
    }
}

/// One verified read-only HTTP(S) share entry exposed to the Chrome/Firefox browser extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeShareEntry {
    pub name: String,
    pub display_name: String,
    pub url: String,
}

impl NativeShareEntry {
    /// Constructs and validates a read-only share entry bound strictly to `(pen, apex)`.
    pub fn new(
        name: impl Into<String>,
        display_name: impl Into<String>,
        pen: &str,
        apex: &str,
    ) -> Result<Self, NativeHostError> {
        let name = name.into();
        let display_name = display_name.into();
        let label = ShareLabel::new(&name, pen)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        let fqdn = label
            .to_fqdn(apex)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        let entry = Self {
            name,
            display_name,
            url: format!("https://{fqdn}/"),
        };
        entry.validate_for_pen(pen, apex)?;
        Ok(entry)
    }

    /// Validates that this share's slugs, display name, and canonical `https://<fqdn>/` URL
    /// strictly match `(pen, apex)` with no whitespace, control chars, or cross-pen injection.
    pub fn validate_for_pen(&self, pen: &str, apex: &str) -> Result<(), NativeHostError> {
        validate_share_slug(&self.name)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        if self.display_name.trim().is_empty() {
            return Err(NativeHostError::InvalidSnapshot(
                "share display_name must not be empty".to_owned(),
            ));
        }
        validate_directory_display_str("share.display_name", &self.display_name)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;

        if self
            .url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
            || self
                .url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(NativeHostError::InvalidSnapshot(format!(
                "share url {:?} must not contain whitespace or control characters",
                self.url
            )));
        }
        let Some(host) = self
            .url
            .strip_prefix("https://")
            .and_then(|rest| rest.strip_suffix('/'))
        else {
            return Err(NativeHostError::InvalidSnapshot(format!(
                "share url {:?} must start with https:// and end with /",
                self.url
            )));
        };
        let parsed = ShareLabel::parse_fqdn(host, apex)
            .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        if parsed.pen() != pen || parsed.share() != self.name {
            return Err(NativeHostError::InvalidSnapshot(format!(
                "share url {:?} does not match share={:?} pen={:?} apex={:?}",
                self.url, self.name, pen, apex
            )));
        }
        Ok(())
    }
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<NativeShareEntry>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub shares_omitted: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub share_count: u32,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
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
        validate_pen_slug(&pen).map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        validate_pen_apex(&apex).map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
        Ok(Self {
            pen,
            apex,
            port,
            up,
            quarantined: false,
            shares: Vec::new(),
            shares_omitted: false,
            share_count: 0,
        })
    }
}

/// Strictly read-only snapshot emitted by `network.hogman.browser`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHostSnapshot {
    pub ok: bool,
    pub version: String,
    pub pens: Vec<NativePenEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exits: Vec<NativeExitEntry>,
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
            exits: Vec::new(),
            psl_listed: false,
            os_proxy_conflict: false,
            os_proxy_kind: String::new(),
        }
    }

    /// Sanitizes and validates every pen entry, share entry, and browser exit entry in this snapshot.
    pub fn validate(&self) -> Result<(), NativeHostError> {
        for entry in &self.pens {
            validate_pen_slug(&entry.pen)
                .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
            validate_pen_apex(&entry.apex)
                .map_err(|e| NativeHostError::InvalidSnapshot(e.to_string()))?;
            if entry.shares.len() > MAX_NATIVE_SHARES_PER_PEN {
                return Err(NativeHostError::InvalidSnapshot(format!(
                    "pen {:?} exposes {} shares, exceeding maximum {}",
                    entry.pen,
                    entry.shares.len(),
                    MAX_NATIVE_SHARES_PER_PEN
                )));
            }
            if entry.shares_omitted {
                if !entry.shares.is_empty() {
                    return Err(NativeHostError::InvalidSnapshot(format!(
                        "pen {:?} sets shares_omitted=true but still carries {} shares",
                        entry.pen,
                        entry.shares.len()
                    )));
                }
                if entry.share_count == 0 {
                    return Err(NativeHostError::InvalidSnapshot(format!(
                        "pen {:?} sets shares_omitted=true with share_count=0",
                        entry.pen
                    )));
                }
            } else if entry.share_count > 0 && entry.share_count as usize != entry.shares.len() {
                return Err(NativeHostError::InvalidSnapshot(format!(
                    "pen {:?} reports share_count={} but carries {} shares",
                    entry.pen,
                    entry.share_count,
                    entry.shares.len()
                )));
            }
            let mut seen_urls = HashSet::with_capacity(entry.shares.len());
            for share in &entry.shares {
                share.validate_for_pen(&entry.pen, &entry.apex)?;
                if !seen_urls.insert(share.url.as_str()) {
                    return Err(NativeHostError::InvalidSnapshot(format!(
                        "pen {:?} contains duplicate share url {:?}",
                        entry.pen, share.url
                    )));
                }
            }
        }
        if self.exits.len() > MAX_NATIVE_EXITS_TOTAL {
            return Err(NativeHostError::InvalidSnapshot(format!(
                "snapshot exposes {} browser exits, exceeding maximum {}",
                self.exits.len(),
                MAX_NATIVE_EXITS_TOTAL
            )));
        }
        let mut seen_exits = HashSet::with_capacity(self.exits.len());
        for exit in &self.exits {
            exit.validate()?;
            if !seen_exits.insert((exit.pen.as_str(), exit.name.as_str())) {
                return Err(NativeHostError::InvalidSnapshot(format!(
                    "snapshot contains duplicate browser exit {}/{}",
                    exit.pen, exit.name
                )));
            }
        }
        Ok(())
    }

    /// Omits whole-pen `shares` lists (never partially truncating any pen's shares) so
    /// every pen obeys [`MAX_NATIVE_SHARES_PER_PEN`] and the serialized JSON snapshot fits
    /// cleanly within `max_bytes` while keeping every pen port-discovery entry intact.
    pub fn omit_shares_to_fit(&mut self, max_bytes: usize) {
        let cap = max_bytes.min(MAX_OUTGOING_NATIVE_FRAME_BYTES);
        for entry in &mut self.pens {
            if entry.shares.len() > MAX_NATIVE_SHARES_PER_PEN {
                let total = entry
                    .share_count
                    .max(u32::try_from(entry.shares.len()).unwrap_or(u32::MAX));
                entry.shares.clear();
                entry.shares_omitted = true;
                entry.share_count = total;
            } else if entry.shares_omitted {
                let total = entry
                    .share_count
                    .max(u32::try_from(entry.shares.len()).unwrap_or(u32::MAX));
                entry.shares.clear();
                entry.share_count = total;
            } else {
                entry.share_count = u32::try_from(entry.shares.len()).unwrap_or(u32::MAX);
            }
        }
        while serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() > cap) {
            let Some((idx, _)) = self
                .pens
                .iter()
                .enumerate()
                .filter(|(_, p)| !p.shares.is_empty())
                .max_by_key(|(_, p)| p.shares.len())
            else {
                break;
            };
            let entry = &mut self.pens[idx];
            let original_len = u32::try_from(entry.shares.len()).unwrap_or(u32::MAX);
            entry.shares.clear();
            entry.shares_omitted = true;
            entry.share_count = entry.share_count.max(original_len);
        }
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
    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, NativeHostError>>(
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
