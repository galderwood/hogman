use std::time::Duration;

use hogman_dag::{CanonicalCbor, CheckpointBlob, RevocationAck, SignedLogEntry};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::controller::AclController;
use crate::{HostdError, Result};

/// ALPN for direct Owner->`hostd` LAN/QUIC signed Layer-0 log push (zero cloud kill-switch).
pub const ALPN_REVOCATION_PUSH: &[u8] = b"hogman-push/2";

/// Maximum canonical CBOR payload size accepted in a direct push / gossip message (4 MiB).
pub const MAX_LOG_PUSH_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum concurrent unauthenticated `ALPN_REVOCATION_PUSH` streams accepted by `hostd`.
pub const MAX_CONCURRENT_REVOCATION_PUSHES: usize = 16;

/// Strict read/write timeout applied to `ALPN_REVOCATION_PUSH` streams (`5 s`).
pub const DEFAULT_LOG_PUSH_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Small initial buffer allocation cap for incremental framed reads (never pre-allocate 4 MiB).
const LOG_PUSH_INITIAL_BUF_CAP: usize = 4096;

/// Wire envelope for direct Owner->`hostd` LAN/QUIC signed log push (`ALPN_REVOCATION_PUSH`).
///
/// Framed over any bidirectional stream as:
/// `[u32_be payload_len][JSON LogPushRequest]` -> `[u32_be reply_len][JSON LogPushResponse]`.
/// Inside the JSON envelope, entries and `RevocationAck` are carried as hex-encoded canonical
/// RFC 8949 CBOR so cryptographic verification operates strictly on exact canonical CBOR bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogPushRequest {
    pub entries: Vec<LogPushItem>,
}

/// Single entry + optional out-of-line checkpoint blob inside [`LogPushRequest`] or watch stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogPushItem {
    pub entry_cbor_hex: String,
    #[serde(default)]
    pub checkpoint_blob_cbor_hex: Option<String>,
}

/// Response to a direct Owner->`hostd` signed log push carrying the signed [`RevocationAck`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogPushResponse {
    pub applied_count: usize,
    pub head_seq: u64,
    pub revocation_ack_cbor_hex: Option<String>,
}

impl LogPushItem {
    /// Encodes a `(SignedLogEntry, Option<CheckpointBlob>)` into canonical CBOR hex.
    pub fn from_entry(
        entry: &SignedLogEntry,
        checkpoint_blob: Option<&CheckpointBlob>,
    ) -> Result<Self> {
        let entry_cbor_hex = hex::encode(entry.to_canonical_cbor()?);
        let checkpoint_blob_cbor_hex = match checkpoint_blob {
            Some(b) => Some(hex::encode(b.to_canonical_cbor()?)),
            None => None,
        };
        Ok(Self {
            entry_cbor_hex,
            checkpoint_blob_cbor_hex,
        })
    }

    /// Decodes canonical CBOR bytes from hex.
    pub fn decode(&self) -> Result<(SignedLogEntry, Option<CheckpointBlob>)> {
        let raw_entry = hex::decode(&self.entry_cbor_hex)
            .map_err(|err| HostdError::Protocol(format!("invalid entry_cbor_hex: {err}")))?;
        let entry = SignedLogEntry::from_canonical_cbor(&raw_entry)?;
        let blob = match &self.checkpoint_blob_cbor_hex {
            Some(h) => {
                let raw_blob = hex::decode(h).map_err(|err| {
                    HostdError::Protocol(format!("invalid checkpoint_blob_cbor_hex: {err}"))
                })?;
                Some(CheckpointBlob::from_canonical_cbor(&raw_blob)?)
            }
            None => None,
        };
        Ok((entry, blob))
    }
}

/// Reads a `[u32_be frame_len][payload]` frame incrementally into `buf` with a strict
/// read timeout and small initial capacity (`frame_len.min(4096)`), preventing
/// unauthenticated 4 MiB pre-allocation DoS on stalled streams.
pub async fn read_bounded_frame_into<R>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
    read_timeout: Duration,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    tokio::time::timeout(read_timeout, async {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > max_len {
            return Err(HostdError::Protocol(format!(
                "invalid direct log push frame length {frame_len}"
            )));
        }

        buf.clear();
        buf.reserve(frame_len.min(LOG_PUSH_INITIAL_BUF_CAP));
        let mut limited = reader.take(frame_len as u64);
        limited.read_to_end(buf).await?;
        if buf.len() != frame_len {
            return Err(HostdError::Protocol(format!(
                "truncated direct log push frame: expected {frame_len} bytes, got {}",
                buf.len()
            )));
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        HostdError::Protocol(format!(
            "direct log push read timed out after {} ms",
            read_timeout.as_millis()
        ))
    })?
}

/// Handles one direct Owner->`hostd` signed log push stream (LAN or QUIC `ALPN_REVOCATION_PUSH`)
/// with a strict [`DEFAULT_LOG_PUSH_READ_TIMEOUT`] (`5 s`) read timeout and bounded incremental
/// buffering, applying self-verifying entries and writing back a signed [`RevocationAck`].
pub async fn handle_direct_log_push_stream<S>(acl: &AclController, stream: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_direct_log_push_stream_with_timeout(acl, stream, DEFAULT_LOG_PUSH_READ_TIMEOUT).await
}

/// Same as [`handle_direct_log_push_stream`] with a caller-specified read/write timeout.
pub async fn handle_direct_log_push_stream_with_timeout<S>(
    acl: &AclController,
    mut stream: S,
    read_timeout: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut payload = Vec::new();
    read_bounded_frame_into(&mut stream, &mut payload, MAX_LOG_PUSH_FRAME_BYTES, read_timeout)
        .await?;

    let req: LogPushRequest = serde_json::from_slice(&payload)
        .map_err(|err| HostdError::Protocol(format!("invalid LogPushRequest JSON: {err}")))?;

    let mut decoded = Vec::with_capacity(req.entries.len());
    for item in &req.entries {
        decoded.push(item.decode()?);
    }

    let (outcomes, ack) = acl.ingest_log_batch(decoded).await?;
    let revocation_ack_cbor_hex = match ack {
        Some(ref a) => Some(hex::encode(a.to_canonical_cbor()?)),
        None => None,
    };

    let resp = LogPushResponse {
        applied_count: outcomes.len(),
        head_seq: acl.head_seq().await,
        revocation_ack_cbor_hex,
    };
    let resp_bytes = serde_json::to_vec(&resp)
        .map_err(|err| HostdError::Protocol(format!("failed to encode LogPushResponse: {err}")))?;
    let resp_len = u32::try_from(resp_bytes.len())
        .map_err(|_| HostdError::Protocol("LogPushResponse exceeds u32 length".to_owned()))?;
    tokio::time::timeout(read_timeout, async {
        stream.write_all(&resp_len.to_be_bytes()).await?;
        stream.write_all(&resp_bytes).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| HostdError::Protocol("direct log push response write timed out".to_owned()))??;
    Ok(())
}

/// Client helper for sending a direct Owner->`hostd` signed log push over any stream
/// and verifying the returned signed [`RevocationAck`].
pub async fn send_direct_log_push<S>(
    mut stream: S,
    items: Vec<LogPushItem>,
) -> Result<(LogPushResponse, Option<RevocationAck>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = LogPushRequest { entries: items };
    let req_bytes = serde_json::to_vec(&req)
        .map_err(|err| HostdError::Protocol(format!("failed to encode LogPushRequest: {err}")))?;
    let req_len = u32::try_from(req_bytes.len())
        .map_err(|_| HostdError::Protocol("LogPushRequest exceeds u32 length".to_owned()))?;
    stream.write_all(&req_len.to_be_bytes()).await?;
    stream.write_all(&req_bytes).await?;
    stream.flush().await?;

    let mut resp_buf = Vec::new();
    read_bounded_frame_into(
        &mut stream,
        &mut resp_buf,
        MAX_LOG_PUSH_FRAME_BYTES,
        DEFAULT_LOG_PUSH_READ_TIMEOUT,
    )
    .await?;
    let resp: LogPushResponse = serde_json::from_slice(&resp_buf)
        .map_err(|err| HostdError::Protocol(format!("invalid LogPushResponse JSON: {err}")))?;

    let ack = match &resp.revocation_ack_cbor_hex {
        Some(h) => {
            let raw = hex::decode(h).map_err(|err| {
                HostdError::Protocol(format!("invalid revocation_ack_cbor_hex: {err}"))
            })?;
            let parsed = RevocationAck::from_canonical_cbor(&raw)?;
            parsed.verify()?;
            Some(parsed)
        }
        None => None,
    };

    Ok((resp, ack))
}
