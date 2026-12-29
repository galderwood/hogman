//! Canonical RFC 8949 CBOR control messages and 48-byte binary chunk framing for
//! `ALPN_SEND = b"hogman-send/1"`.
//!
//! Wire framing invariants:
//! - Every control message on the control bi-stream is framed as
//!   `[u32 big-endian payload_len][canonical integer-keyed RFC 8949 CBOR map]`.
//! - Frame length is checked against the message's hard ceiling BEFORE allocating or reading
//!   payload bytes (`D-56`).
//! - Every CBOR map enforces `decode_canonical_value_int_keys` (round-trip canonical byte check)
//!   plus strict `CborMapReader` with `reader.finish()?` (rejecting any unknown keys), and
//!   requires `version == SEND_WIRE_VERSION (1)`.
//! - Every data chunk on the data uni-stream carries a fixed 48-byte big-endian [`ChunkHeader`]
//!   followed by `chunk_len` (`<= 256 KiB`) raw payload bytes verified against `chunk_blake3`.

use std::time::Duration;

use ciborium::Value;
use hogman_dag::cbor::{
    CborMapBuilder, CborMapReader, cbor_bytes, cbor_text, cbor_u16, cbor_u32, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_array,
    expect_fixed_bytes, expect_text, expect_u16, expect_u32, expect_u64,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::path::{validate_manifest_entries, validate_send_root_name};
use crate::{NetError, Result};

/// Current wire protocol version for `hogman-send/1`.
pub const SEND_WIRE_VERSION: u16 = 1;

/// Hard pre-consent wire cap for [`TransferOffer`] (`16 KiB`).
pub const MAX_OFFER_BYTES: usize = 16 * 1024;

/// Hard wire cap for [`OfferDecision`] (`1 KiB`).
pub const MAX_DECISION_BYTES: usize = 1024;

/// Hard wire cap for [`TransferManifest`] (`2 MiB`).
pub const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

/// Hard wire cap for [`ResumePlan`] (`1 MiB`).
pub const MAX_RESUME_PLAN_BYTES: usize = 1024 * 1024;

/// Hard wire cap for [`TransferDone`] (`1 KiB`).
pub const MAX_DONE_BYTES: usize = 1024;

/// Hard wire cap for [`TransferAbort`] (`1 KiB`).
pub const MAX_ABORT_BYTES: usize = 1024;

/// Hard cap on total files + empty dirs per transfer (`10,000`).
pub const MAX_FILES_PER_TRANSFER: u32 = 10_000;

/// Fixed data chunk payload size (`256 KiB`).
pub const SEND_CHUNK_BYTES: usize = 256 * 1024;

/// Hard cap on total bytes per transfer (`1 TiB`).
pub const MAX_TOTAL_TRANSFER_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

/// Fixed binary [`ChunkHeader`] wire length (`48` bytes).
pub const CHUNK_HEADER_LEN: usize = 48;

/// BLAKE3 `derive_key` context string for deterministic receiver staging directory keys.
pub const SEND_RESUME_KEY_CONTEXT: &str = "hogman-send-v1-resume-key";

const FRAME_LEN_PREFIX_BYTES: usize = 4;
const INITIAL_READ_ALLOC_CAP: usize = 64 * 1024;

/// Derives the deterministic 16-byte resume staging key for `(group_id, sender_peer_id, manifest_blake3)`.
pub fn derive_send_resume_key(
    group_id: &[u8; 32],
    sender_peer_id: &[u8; 32],
    manifest_blake3: &[u8; 32],
) -> [u8; 16] {
    let mut input = [0u8; 96];
    input[..32].copy_from_slice(group_id);
    input[32..64].copy_from_slice(sender_peer_id);
    input[64..96].copy_from_slice(manifest_blake3);
    let derived = blake3::derive_key(SEND_RESUME_KEY_CONTEXT, &input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&derived[..16]);
    out
}

/// Computes the exact byte length of the verified prefix for a file of `file_size` bytes
/// with `verified_chunks` verified chunks (`>= 1`), failing closed if out of bounds.
pub fn verified_prefix_len_bytes(file_size: u64, verified_chunks: u32) -> Result<u64> {
    if verified_chunks == 0 {
        return Err(NetError::Framing(
            "resume cursor verified_chunks must be >= 1".to_owned(),
        ));
    }
    if file_size == 0 {
        return Err(NetError::Framing(
            "resume cursor cannot reference a 0-byte file".to_owned(),
        ));
    }
    let chunk_size = SEND_CHUNK_BYTES as u64;
    let total_chunks = file_size.div_ceil(chunk_size);
    let chunks_u64 = u64::from(verified_chunks);
    if chunks_u64 > total_chunks {
        return Err(NetError::Framing(format!(
            "resume cursor verified_chunks {verified_chunks} exceeds file chunk count {total_chunks}"
        )));
    }
    let byte_end = chunks_u64
        .checked_mul(chunk_size)
        .ok_or_else(|| NetError::Framing("resume cursor byte offset overflow".to_owned()))?;
    Ok(byte_end.min(file_size))
}

/// Writes one length-prefixed canonical CBOR frame (`[u32_be len][payload]`), verifying
/// `1 <= payload.len() <= max_bytes` before writing.
pub async fn write_cbor_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> Result<()> {
    if payload.is_empty() || payload.len() > max_bytes {
        return Err(NetError::Framing(format!(
            "CBOR frame length {} out of bounds (1..={max_bytes})",
            payload.len()
        )));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| NetError::Framing("CBOR frame length exceeds u32".to_owned()))?;
    writer.write_all(&len_u32.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one length-prefixed CBOR frame (`[u32_be len][payload]`), validating `1 <= len <= max_bytes`
/// strictly BEFORE allocating or reading any payload bytes (`D-56`).
pub async fn read_cbor_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; FRAME_LEN_PREFIX_BYTES];
    reader.read_exact(&mut len_buf).await?;
    let declared_len = u32::from_be_bytes(len_buf) as usize;
    if declared_len == 0 || declared_len > max_bytes {
        return Err(NetError::Framing(format!(
            "CBOR frame length {declared_len} out of bounds (1..={max_bytes})"
        )));
    }

    let mut payload = Vec::with_capacity(declared_len.min(INITIAL_READ_ALLOC_CAP));
    let n = (&mut *reader)
        .take(declared_len as u64)
        .read_to_end(&mut payload)
        .await?;
    if n != declared_len {
        return Err(NetError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("truncated CBOR frame: expected {declared_len} bytes, got {n}"),
        )));
    }
    Ok(payload)
}

/// Reads one length-prefixed CBOR frame bounded by an explicit `timeout`.
pub async fn read_cbor_frame_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, read_cbor_frame(reader, max_bytes))
        .await
        .map_err(|_| {
            NetError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "hogman-send/1 CBOR frame read timed out",
            ))
        })?
}

/// Whether a transfer carries a single file or a folder tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TransferKind {
    File = 1,
    Folder = 2,
}

impl TransferKind {
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::File),
            2 => Some(Self::Folder),
            _ => None,
        }
    }
}

/// Pre-consent summary sent by the sender on the control bi-stream (`<= 16 KiB`).
///
/// Cryptographically binds the full [`TransferManifest`] via `manifest_blake3` and
/// `manifest_bytes` so the receiver never stores or parses a large file list before
/// explicit recipient approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferOffer {
    pub version: u16,
    pub transfer_id: [u8; 16],
    pub kind: TransferKind,
    pub root_name: String,
    pub file_count: u32,
    pub empty_dir_count: u32,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub manifest_bytes: u32,
    pub manifest_blake3: [u8; 32],
}

const OFFER_KEY_VERSION: u64 = 1;
const OFFER_KEY_TRANSFER_ID: u64 = 2;
const OFFER_KEY_KIND: u64 = 3;
const OFFER_KEY_ROOT_NAME: u64 = 4;
const OFFER_KEY_FILE_COUNT: u64 = 5;
const OFFER_KEY_EMPTY_DIR_COUNT: u64 = 6;
const OFFER_KEY_TOTAL_BYTES: u64 = 7;
const OFFER_KEY_CHUNK_SIZE: u64 = 8;
const OFFER_KEY_MANIFEST_BYTES: u64 = 9;
const OFFER_KEY_MANIFEST_BLAKE3: u64 = 10;

impl TransferOffer {
    /// Validates all structural and protocol bounds on this offer.
    pub fn validate(&self) -> Result<()> {
        if self.version != SEND_WIRE_VERSION {
            return Err(NetError::Framing(format!(
                "unsupported TransferOffer version {} (expected {SEND_WIRE_VERSION})",
                self.version
            )));
        }
        validate_send_root_name(&self.root_name)?;
        let total_items = self
            .file_count
            .checked_add(self.empty_dir_count)
            .ok_or_else(|| NetError::Framing("TransferOffer item count overflow".to_owned()))?;
        if total_items == 0 || total_items > MAX_FILES_PER_TRANSFER {
            return Err(NetError::Framing(format!(
                "TransferOffer total item count {total_items} out of bounds (1..={MAX_FILES_PER_TRANSFER})"
            )));
        }
        if self.kind == TransferKind::File && (self.file_count != 1 || self.empty_dir_count != 0) {
            return Err(NetError::Framing(
                "File TransferOffer must have file_count == 1 and empty_dir_count == 0".to_owned(),
            ));
        }
        if self.total_bytes > MAX_TOTAL_TRANSFER_BYTES {
            return Err(NetError::Framing(format!(
                "TransferOffer total_bytes {} exceeds maximum {MAX_TOTAL_TRANSFER_BYTES}",
                self.total_bytes
            )));
        }
        if self.file_count == 0 && self.total_bytes != 0 {
            return Err(NetError::Framing(
                "TransferOffer with 0 files must have total_bytes == 0".to_owned(),
            ));
        }
        if self.chunk_size != SEND_CHUNK_BYTES as u32 {
            return Err(NetError::Framing(format!(
                "TransferOffer chunk_size {} must equal {SEND_CHUNK_BYTES}",
                self.chunk_size
            )));
        }
        if self.manifest_bytes == 0 || (self.manifest_bytes as usize) > MAX_MANIFEST_BYTES {
            return Err(NetError::Framing(format!(
                "TransferOffer manifest_bytes {} out of bounds (1..={MAX_MANIFEST_BYTES})",
                self.manifest_bytes
            )));
        }
        Ok(())
    }

    /// Encodes this offer into canonical integer-keyed RFC 8949 CBOR (`<= MAX_OFFER_BYTES`).
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(OFFER_KEY_VERSION, cbor_u16(self.version));
        map.insert(OFFER_KEY_TRANSFER_ID, cbor_bytes(self.transfer_id));
        map.insert(OFFER_KEY_KIND, cbor_u64(self.kind.as_u64()));
        map.insert(OFFER_KEY_ROOT_NAME, cbor_text(self.root_name.clone()));
        map.insert(OFFER_KEY_FILE_COUNT, cbor_u32(self.file_count));
        if self.empty_dir_count > 0 {
            map.insert(OFFER_KEY_EMPTY_DIR_COUNT, cbor_u32(self.empty_dir_count));
        }
        map.insert(OFFER_KEY_TOTAL_BYTES, cbor_u64(self.total_bytes));
        map.insert(OFFER_KEY_CHUNK_SIZE, cbor_u32(self.chunk_size));
        map.insert(OFFER_KEY_MANIFEST_BYTES, cbor_u32(self.manifest_bytes));
        map.insert(OFFER_KEY_MANIFEST_BLAKE3, cbor_bytes(self.manifest_blake3));

        let cbor = encode_canonical_value_int_keys(&map.build())?;
        if cbor.len() > MAX_OFFER_BYTES {
            return Err(NetError::Framing(format!(
                "TransferOffer canonical CBOR size {} exceeds {MAX_OFFER_BYTES} bytes",
                cbor.len()
            )));
        }
        Ok(cbor)
    }

    /// Decodes and strictly validates a canonical CBOR [`TransferOffer`] (`<= MAX_OFFER_BYTES`).
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_OFFER_BYTES {
            return Err(NetError::Framing(format!(
                "TransferOffer size {} out of bounds (1..={MAX_OFFER_BYTES})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        let mut r = CborMapReader::new(&value)?;
        let version = expect_u16(r.take_required(OFFER_KEY_VERSION)?)?;
        let transfer_id = expect_fixed_bytes::<16>(r.take_required(OFFER_KEY_TRANSFER_ID)?)?;
        let kind_raw = expect_u64(r.take_required(OFFER_KEY_KIND)?)?;
        let kind = TransferKind::from_u64(kind_raw).ok_or_else(|| {
            NetError::Framing(format!("invalid TransferOffer kind {kind_raw}"))
        })?;
        let root_name = expect_text(r.take_required(OFFER_KEY_ROOT_NAME)?)?.to_owned();
        let file_count = expect_u32(r.take_required(OFFER_KEY_FILE_COUNT)?)?;
        let empty_dir_count = match r.take_optional(OFFER_KEY_EMPTY_DIR_COUNT) {
            Some(v) => {
                let c = expect_u32(v)?;
                if c == 0 {
                    return Err(NetError::Framing(
                        "TransferOffer must omit empty_dir_count when 0".to_owned(),
                    ));
                }
                c
            }
            None => 0,
        };
        let total_bytes = expect_u64(r.take_required(OFFER_KEY_TOTAL_BYTES)?)?;
        let chunk_size = expect_u32(r.take_required(OFFER_KEY_CHUNK_SIZE)?)?;
        let manifest_bytes = expect_u32(r.take_required(OFFER_KEY_MANIFEST_BYTES)?)?;
        let manifest_blake3 =
            expect_fixed_bytes::<32>(r.take_required(OFFER_KEY_MANIFEST_BLAKE3)?)?;
        r.finish()?;

        let offer = Self {
            version,
            transfer_id,
            kind,
            root_name,
            file_count,
            empty_dir_count,
            total_bytes,
            chunk_size,
            manifest_bytes,
            manifest_blake3,
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Writes this offer as a bounded length-prefixed CBOR frame.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let bytes = self.to_canonical_cbor()?;
        write_cbor_frame(writer, &bytes, MAX_OFFER_BYTES).await
    }

    /// Reads and validates a bounded length-prefixed [`TransferOffer`].
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let bytes = read_cbor_frame(reader, MAX_OFFER_BYTES).await?;
        Self::from_canonical_cbor(&bytes)
    }
}

/// Fixed wire reason codes for [`OfferDecision::Decline`] (zero arbitrary strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeclineReason {
    UserDeclined = 1,
    Expired = 2,
    QueueFull = 3,
    PeerLimit = 4,
    RateLimited = 5,
    InvalidOffer = 6,
}

impl DeclineReason {
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::UserDeclined),
            2 => Some(Self::Expired),
            3 => Some(Self::QueueFull),
            4 => Some(Self::PeerLimit),
            5 => Some(Self::RateLimited),
            6 => Some(Self::InvalidOffer),
            _ => None,
        }
    }
}

/// Receiver's decision in response to a [`TransferOffer`] (`<= 1 KiB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferDecision {
    Accept,
    Decline { reason: DeclineReason },
}

const DECISION_KEY_VERSION: u64 = 1;
const DECISION_KEY_KIND: u64 = 2;
const DECISION_KEY_REASON: u64 = 3;
const DECISION_KIND_ACCEPT: u64 = 1;
const DECISION_KIND_DECLINE: u64 = 2;

impl OfferDecision {
    /// Encodes this decision into canonical integer-keyed RFC 8949 CBOR (`<= MAX_DECISION_BYTES`).
    pub fn to_canonical_cbor(self) -> Result<Vec<u8>> {
        let mut map = CborMapBuilder::new();
        map.insert(DECISION_KEY_VERSION, cbor_u16(SEND_WIRE_VERSION));
        match self {
            Self::Accept => {
                map.insert(DECISION_KEY_KIND, cbor_u64(DECISION_KIND_ACCEPT));
            }
            Self::Decline { reason } => {
                map.insert(DECISION_KEY_KIND, cbor_u64(DECISION_KIND_DECLINE));
                map.insert(DECISION_KEY_REASON, cbor_u64(reason.as_u64()));
            }
        }
        let cbor = encode_canonical_value_int_keys(&map.build())?;
        if cbor.len() > MAX_DECISION_BYTES {
            return Err(NetError::Framing(format!(
                "OfferDecision size {} exceeds {MAX_DECISION_BYTES} bytes",
                cbor.len()
            )));
        }
        Ok(cbor)
    }

    /// Decodes and strictly validates a canonical CBOR [`OfferDecision`].
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_DECISION_BYTES {
            return Err(NetError::Framing(format!(
                "OfferDecision size {} out of bounds (1..={MAX_DECISION_BYTES})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        let mut r = CborMapReader::new(&value)?;
        let version = expect_u16(r.take_required(DECISION_KEY_VERSION)?)?;
        if version != SEND_WIRE_VERSION {
            return Err(NetError::Framing(format!(
                "unsupported OfferDecision version {version} (expected {SEND_WIRE_VERSION})"
            )));
        }
        let kind = expect_u64(r.take_required(DECISION_KEY_KIND)?)?;
        let decision = match kind {
            DECISION_KIND_ACCEPT => {
                if r.take_optional(DECISION_KEY_REASON).is_some() {
                    return Err(NetError::Framing(
                        "OfferDecision::Accept must not include a decline reason".to_owned(),
                    ));
                }
                Self::Accept
            }
            DECISION_KIND_DECLINE => {
                let raw_reason = expect_u64(r.take_required(DECISION_KEY_REASON)?)?;
                let reason = DeclineReason::from_u64(raw_reason).ok_or_else(|| {
                    NetError::Framing(format!("invalid OfferDecision decline reason {raw_reason}"))
                })?;
                Self::Decline { reason }
            }
            other => {
                return Err(NetError::Framing(format!(
                    "invalid OfferDecision kind {other}"
                )));
            }
        };
        r.finish()?;
        Ok(decision)
    }

    /// Writes this decision as a bounded length-prefixed CBOR frame.
    pub async fn write_to<W: AsyncWrite + Unpin>(self, writer: &mut W) -> Result<()> {
        let bytes = self.to_canonical_cbor()?;
        write_cbor_frame(writer, &bytes, MAX_DECISION_BYTES).await
    }

    /// Reads and validates a bounded length-prefixed [`OfferDecision`].
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let bytes = read_cbor_frame(reader, MAX_DECISION_BYTES).await?;
        Self::from_canonical_cbor(&bytes)
    }
}

/// One file entry inside [`TransferManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub file_blake3: [u8; 32],
}

const ENTRY_KEY_REL_PATH: u64 = 1;
const ENTRY_KEY_SIZE_BYTES: u64 = 2;
const ENTRY_KEY_FILE_BLAKE3: u64 = 3;

/// Full post-consent transfer manifest sent strictly AFTER [`OfferDecision::Accept`] (`<= 2 MiB`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferManifest {
    pub version: u16,
    pub transfer_id: [u8; 16],
    pub entries: Vec<ManifestEntry>,
    pub empty_dirs: Vec<String>,
}

const MANIFEST_KEY_VERSION: u64 = 1;
const MANIFEST_KEY_TRANSFER_ID: u64 = 2;
const MANIFEST_KEY_ENTRIES: u64 = 3;
const MANIFEST_KEY_EMPTY_DIRS: u64 = 4;

impl TransferManifest {
    /// Computes total file byte count using checked arithmetic, failing closed on overflow or
    /// exceeding [`MAX_TOTAL_TRANSFER_BYTES`].
    pub fn total_bytes_checked(&self) -> Result<u64> {
        let mut total = 0u64;
        for entry in &self.entries {
            total = total
                .checked_add(entry.size_bytes)
                .ok_or_else(|| NetError::Framing("TransferManifest total_bytes overflow".to_owned()))?;
            if total > MAX_TOTAL_TRANSFER_BYTES {
                return Err(NetError::Framing(format!(
                    "TransferManifest total_bytes {total} exceeds maximum {MAX_TOTAL_TRANSFER_BYTES}"
                )));
            }
        }
        Ok(total)
    }

    /// Encodes this manifest into canonical integer-keyed RFC 8949 CBOR (`<= MAX_MANIFEST_BYTES`).
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        if self.version != SEND_WIRE_VERSION {
            return Err(NetError::Framing(format!(
                "unsupported TransferManifest version {} (expected {SEND_WIRE_VERSION})",
                self.version
            )));
        }
        let total_items = self
            .entries
            .len()
            .checked_add(self.empty_dirs.len())
            .ok_or_else(|| NetError::Framing("TransferManifest item count overflow".to_owned()))?;
        if total_items == 0 || total_items > MAX_FILES_PER_TRANSFER as usize {
            return Err(NetError::Framing(format!(
                "TransferManifest total item count {total_items} out of bounds (1..={MAX_FILES_PER_TRANSFER})"
            )));
        }
        let _ = self.total_bytes_checked()?;

        let mut cbor_entries = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            let mut emap = CborMapBuilder::new();
            emap.insert(ENTRY_KEY_REL_PATH, cbor_text(e.rel_path.clone()));
            emap.insert(ENTRY_KEY_SIZE_BYTES, cbor_u64(e.size_bytes));
            emap.insert(ENTRY_KEY_FILE_BLAKE3, cbor_bytes(e.file_blake3));
            cbor_entries.push(emap.build());
        }

        let mut map = CborMapBuilder::new();
        map.insert(MANIFEST_KEY_VERSION, cbor_u16(self.version));
        map.insert(MANIFEST_KEY_TRANSFER_ID, cbor_bytes(self.transfer_id));
        map.insert(MANIFEST_KEY_ENTRIES, Value::Array(cbor_entries));
        if !self.empty_dirs.is_empty() {
            let dirs = self
                .empty_dirs
                .iter()
                .cloned()
                .map(cbor_text)
                .collect::<Vec<_>>();
            map.insert(MANIFEST_KEY_EMPTY_DIRS, Value::Array(dirs));
        }

        let cbor = encode_canonical_value_int_keys(&map.build())?;
        if cbor.len() > MAX_MANIFEST_BYTES {
            return Err(NetError::Framing(format!(
                "TransferManifest canonical CBOR size {} exceeds {MAX_MANIFEST_BYTES} bytes",
                cbor.len()
            )));
        }
        Ok(cbor)
    }

    /// Decodes a canonical CBOR [`TransferManifest`] WITHOUT offer cross-checking (prefer
    /// [`Self::from_canonical_cbor_verified`] on the receiver!).
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
            return Err(NetError::Framing(format!(
                "TransferManifest size {} out of bounds (1..={MAX_MANIFEST_BYTES})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        let mut r = CborMapReader::new(&value)?;
        let version = expect_u16(r.take_required(MANIFEST_KEY_VERSION)?)?;
        if version != SEND_WIRE_VERSION {
            return Err(NetError::Framing(format!(
                "unsupported TransferManifest version {version} (expected {SEND_WIRE_VERSION})"
            )));
        }
        let transfer_id = expect_fixed_bytes::<16>(r.take_required(MANIFEST_KEY_TRANSFER_ID)?)?;
        let raw_entries = expect_array(r.take_required(MANIFEST_KEY_ENTRIES)?)?;
        if raw_entries.len() > MAX_FILES_PER_TRANSFER as usize {
            return Err(NetError::Framing(format!(
                "TransferManifest entries count {} exceeds {MAX_FILES_PER_TRANSFER}",
                raw_entries.len()
            )));
        }
        let mut entries = Vec::with_capacity(raw_entries.len());
        for raw_entry in raw_entries {
            let mut er = CborMapReader::new(raw_entry)?;
            let rel_path = expect_text(er.take_required(ENTRY_KEY_REL_PATH)?)?.to_owned();
            let size_bytes = expect_u64(er.take_required(ENTRY_KEY_SIZE_BYTES)?)?;
            let file_blake3 =
                expect_fixed_bytes::<32>(er.take_required(ENTRY_KEY_FILE_BLAKE3)?)?;
            er.finish()?;
            entries.push(ManifestEntry {
                rel_path,
                size_bytes,
                file_blake3,
            });
        }
        let empty_dirs = match r.take_optional(MANIFEST_KEY_EMPTY_DIRS) {
            None => Vec::new(),
            Some(raw_dirs) => {
                let arr = expect_array(raw_dirs)?;
                if arr.is_empty() {
                    return Err(NetError::Framing(
                        "TransferManifest must omit empty_dirs when empty".to_owned(),
                    ));
                }
                if arr.len() > MAX_FILES_PER_TRANSFER as usize {
                    return Err(NetError::Framing(format!(
                        "TransferManifest empty_dirs count {} exceeds {MAX_FILES_PER_TRANSFER}",
                        arr.len()
                    )));
                }
                let mut dirs = Vec::with_capacity(arr.len());
                for item in arr {
                    dirs.push(expect_text(item)?.to_owned());
                }
                dirs
            }
        };
        r.finish()?;

        let total_items = entries
            .len()
            .checked_add(empty_dirs.len())
            .ok_or_else(|| NetError::Framing("TransferManifest item count overflow".to_owned()))?;
        if total_items == 0 || total_items > MAX_FILES_PER_TRANSFER as usize {
            return Err(NetError::Framing(format!(
                "TransferManifest total item count {total_items} out of bounds (1..={MAX_FILES_PER_TRANSFER})"
            )));
        }

        let manifest = Self {
            version,
            transfer_id,
            entries,
            empty_dirs,
        };
        let _ = manifest.total_bytes_checked()?;
        Ok(manifest)
    }

    /// Decodes a canonical CBOR [`TransferManifest`] and strictly verifies it against `offer`:
    /// 1. `raw_bytes.len() == offer.manifest_bytes` (`<= MAX_MANIFEST_BYTES`)
    /// 2. `blake3(raw_bytes) == offer.manifest_blake3` BEFORE parsing CBOR
    /// 3. `manifest.transfer_id == offer.transfer_id`
    /// 4. `manifest.entries.len() == offer.file_count` and `empty_dirs.len() == offer.empty_dir_count`
    /// 5. Checked `sum(entry.size_bytes) == offer.total_bytes`
    /// 6. Full path + Unicode NFC + full Unicode case-folding + prefix collision validation.
    pub fn from_canonical_cbor_verified(raw_bytes: &[u8], offer: &TransferOffer) -> Result<Self> {
        offer.validate()?;
        if raw_bytes.len() != offer.manifest_bytes as usize {
            return Err(NetError::Framing(format!(
                "TransferManifest byte length {} does not match offer.manifest_bytes {}",
                raw_bytes.len(),
                offer.manifest_bytes
            )));
        }
        let digest = blake3::hash(raw_bytes);
        if digest.as_bytes() != &offer.manifest_blake3 {
            return Err(NetError::Framing(
                "TransferManifest BLAKE3 digest does not match offer.manifest_blake3".to_owned(),
            ));
        }

        let manifest = Self::from_canonical_cbor(raw_bytes)?;
        if manifest.transfer_id != offer.transfer_id {
            return Err(NetError::Framing(
                "TransferManifest transfer_id does not match TransferOffer".to_owned(),
            ));
        }
        if manifest.entries.len() != offer.file_count as usize {
            return Err(NetError::Framing(format!(
                "TransferManifest file_count {} does not match offer.file_count {}",
                manifest.entries.len(),
                offer.file_count
            )));
        }
        if manifest.empty_dirs.len() != offer.empty_dir_count as usize {
            return Err(NetError::Framing(format!(
                "TransferManifest empty_dir_count {} does not match offer.empty_dir_count {}",
                manifest.empty_dirs.len(),
                offer.empty_dir_count
            )));
        }
        let sum_bytes = manifest.total_bytes_checked()?;
        if sum_bytes != offer.total_bytes {
            return Err(NetError::Framing(format!(
                "TransferManifest summed bytes {sum_bytes} does not match offer.total_bytes {}",
                offer.total_bytes
            )));
        }

        validate_manifest_entries(
            offer.kind,
            &offer.root_name,
            &manifest.entries,
            &manifest.empty_dirs,
        )?;
        Ok(manifest)
    }

    /// Writes this manifest as a bounded length-prefixed CBOR frame.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let bytes = self.to_canonical_cbor()?;
        write_cbor_frame(writer, &bytes, MAX_MANIFEST_BYTES).await
    }

    /// Reads and verifies a bounded length-prefixed [`TransferManifest`] against `offer`.
    pub async fn read_verified_from<R: AsyncRead + Unpin>(
        reader: &mut R,
        offer: &TransferOffer,
    ) -> Result<Self> {
        offer.validate()?;
        let max_len = (offer.manifest_bytes as usize).min(MAX_MANIFEST_BYTES);
        let raw_bytes = read_cbor_frame(reader, max_len).await?;
        Self::from_canonical_cbor_verified(&raw_bytes, offer)
    }
}

/// Verified per-file resume cursor reported by the receiver after locally re-hashing
/// complete staged chunks in `.hogman-part-<resume_key>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeCursor {
    pub file_index: u32,
    pub verified_chunks: u32,
    pub prefix_blake3: [u8; 32],
}

const CURSOR_KEY_FILE_INDEX: u64 = 1;
const CURSOR_KEY_VERIFIED_CHUNKS: u64 = 2;
const CURSOR_KEY_PREFIX_BLAKE3: u64 = 3;

/// Receiver's post-manifest resume plan (`<= 1 MiB`, sent strictly AFTER verifying
/// [`TransferManifest`]). Files omitted from `cursors` start cleanly at chunk `0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumePlan {
    pub version: u16,
    pub transfer_id: [u8; 16],
    pub cursors: Vec<ResumeCursor>,
}

const RESUME_KEY_VERSION: u64 = 1;
const RESUME_KEY_TRANSFER_ID: u64 = 2;
const RESUME_KEY_CURSORS: u64 = 3;

impl ResumePlan {
    /// Validates structural bounds and strict ascending `file_index` ordering.
    pub fn validate(&self) -> Result<()> {
        if self.version != SEND_WIRE_VERSION {
            return Err(NetError::Framing(format!(
                "unsupported ResumePlan version {} (expected {SEND_WIRE_VERSION})",
                self.version
            )));
        }
        if self.cursors.len() > MAX_FILES_PER_TRANSFER as usize {
            return Err(NetError::Framing(format!(
                "ResumePlan cursor count {} exceeds {MAX_FILES_PER_TRANSFER}",
                self.cursors.len()
            )));
        }
        let mut prev_idx: Option<u32> = None;
        for c in &self.cursors {
            if c.verified_chunks == 0 {
                return Err(NetError::Framing(
                    "ResumePlan cursor verified_chunks must be >= 1".to_owned(),
                ));
            }
            if let Some(prev) = prev_idx
                && c.file_index <= prev
            {
                return Err(NetError::Framing(
                    "ResumePlan cursors must have strictly ascending file_index".to_owned(),
                ));
            }
            prev_idx = Some(c.file_index);
        }
        Ok(())
    }

    /// Validates this plan against a specific verified [`TransferManifest`].
    pub fn validate_against_manifest(&self, manifest: &TransferManifest) -> Result<()> {
        self.validate()?;
        if self.transfer_id != manifest.transfer_id {
            return Err(NetError::Framing(
                "ResumePlan transfer_id does not match TransferManifest".to_owned(),
            ));
        }
        for c in &self.cursors {
            let entry = manifest.entries.get(c.file_index as usize).ok_or_else(|| {
                NetError::Framing(format!(
                    "ResumePlan cursor file_index {} out of range (entries={})",
                    c.file_index,
                    manifest.entries.len()
                ))
            })?;
            let _ = verified_prefix_len_bytes(entry.size_bytes, c.verified_chunks)?;
        }
        Ok(())
    }

    /// Encodes this resume plan into canonical integer-keyed RFC 8949 CBOR (`<= MAX_RESUME_PLAN_BYTES`).
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut cbor_cursors = Vec::with_capacity(self.cursors.len());
        for c in &self.cursors {
            let mut cmap = CborMapBuilder::new();
            cmap.insert(CURSOR_KEY_FILE_INDEX, cbor_u32(c.file_index));
            cmap.insert(CURSOR_KEY_VERIFIED_CHUNKS, cbor_u32(c.verified_chunks));
            cmap.insert(CURSOR_KEY_PREFIX_BLAKE3, cbor_bytes(c.prefix_blake3));
            cbor_cursors.push(cmap.build());
        }
        let mut map = CborMapBuilder::new();
        map.insert(RESUME_KEY_VERSION, cbor_u16(self.version));
        map.insert(RESUME_KEY_TRANSFER_ID, cbor_bytes(self.transfer_id));
        map.insert(RESUME_KEY_CURSORS, Value::Array(cbor_cursors));

        let cbor = encode_canonical_value_int_keys(&map.build())?;
        if cbor.len() > MAX_RESUME_PLAN_BYTES {
            return Err(NetError::Framing(format!(
                "ResumePlan size {} exceeds {MAX_RESUME_PLAN_BYTES} bytes",
                cbor.len()
            )));
        }
        Ok(cbor)
    }

    /// Decodes and strictly validates a canonical CBOR [`ResumePlan`].
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_RESUME_PLAN_BYTES {
            return Err(NetError::Framing(format!(
                "ResumePlan size {} out of bounds (1..={MAX_RESUME_PLAN_BYTES})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        let mut r = CborMapReader::new(&value)?;
        let version = expect_u16(r.take_required(RESUME_KEY_VERSION)?)?;
        let transfer_id = expect_fixed_bytes::<16>(r.take_required(RESUME_KEY_TRANSFER_ID)?)?;
        let raw_cursors = expect_array(r.take_required(RESUME_KEY_CURSORS)?)?;
        if raw_cursors.len() > MAX_FILES_PER_TRANSFER as usize {
            return Err(NetError::Framing(format!(
                "ResumePlan cursor count {} exceeds {MAX_FILES_PER_TRANSFER}",
                raw_cursors.len()
            )));
        }
        let mut cursors = Vec::with_capacity(raw_cursors.len());
        for raw_cursor in raw_cursors {
            let mut cr = CborMapReader::new(raw_cursor)?;
            let file_index = expect_u32(cr.take_required(CURSOR_KEY_FILE_INDEX)?)?;
            let verified_chunks = expect_u32(cr.take_required(CURSOR_KEY_VERIFIED_CHUNKS)?)?;
            let prefix_blake3 =
                expect_fixed_bytes::<32>(cr.take_required(CURSOR_KEY_PREFIX_BLAKE3)?)?;
            cr.finish()?;
            cursors.push(ResumeCursor {
                file_index,
                verified_chunks,
                prefix_blake3,
            });
        }
        r.finish()?;

        let plan = Self {
            version,
            transfer_id,
            cursors,
        };
        plan.validate()?;
        Ok(plan)
    }

    /// Writes this resume plan as a bounded length-prefixed CBOR frame.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let bytes = self.to_canonical_cbor()?;
        write_cbor_frame(writer, &bytes, MAX_RESUME_PLAN_BYTES).await
    }

    /// Reads and validates a bounded length-prefixed [`ResumePlan`].
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let bytes = read_cbor_frame(reader, MAX_RESUME_PLAN_BYTES).await?;
        Self::from_canonical_cbor(&bytes)
    }
}

/// Terminal transfer status reported in [`TransferDone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DoneStatus {
    Verified = 1,
    Aborted = 2,
}

impl DoneStatus {
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::Verified),
            2 => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// Fixed wire abort reason tokens (zero arbitrary strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AbortReason {
    Cancelled = 1,
    HashMismatch = 2,
    ManifestMismatch = 3,
    DiskFull = 4,
    Revoked = 5,
    IoError = 6,
}

impl AbortReason {
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::Cancelled),
            2 => Some(Self::HashMismatch),
            3 => Some(Self::ManifestMismatch),
            4 => Some(Self::DiskFull),
            5 => Some(Self::Revoked),
            6 => Some(Self::IoError),
            _ => None,
        }
    }
}

/// Terminal completion message sent by the receiver on the control bi-stream (`<= 1 KiB`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferDone {
    pub version: u16,
    pub transfer_id: [u8; 16],
    pub status: DoneStatus,
    pub verified_files: u32,
    pub verified_bytes: u64,
    pub abort_reason: Option<AbortReason>,
}

const DONE_KEY_VERSION: u64 = 1;
const DONE_KEY_TRANSFER_ID: u64 = 2;
const DONE_KEY_STATUS: u64 = 3;
const DONE_KEY_VERIFIED_FILES: u64 = 4;
const DONE_KEY_VERIFIED_BYTES: u64 = 5;
const DONE_KEY_ABORT_REASON: u64 = 6;

impl TransferDone {
    /// Validates structural invariants on [`TransferDone`].
    pub fn validate(&self) -> Result<()> {
        if self.version != SEND_WIRE_VERSION {
            return Err(NetError::Framing(format!(
                "unsupported TransferDone version {} (expected {SEND_WIRE_VERSION})",
                self.version
            )));
        }
        if self.verified_files > MAX_FILES_PER_TRANSFER {
            return Err(NetError::Framing(format!(
                "TransferDone verified_files {} exceeds {MAX_FILES_PER_TRANSFER}",
                self.verified_files
            )));
        }
        if self.verified_bytes > MAX_TOTAL_TRANSFER_BYTES {
            return Err(NetError::Framing(format!(
                "TransferDone verified_bytes {} exceeds {MAX_TOTAL_TRANSFER_BYTES}",
                self.verified_bytes
            )));
        }
        match (self.status, self.abort_reason) {
            (DoneStatus::Verified, None) | (DoneStatus::Aborted, Some(_)) => Ok(()),
            (DoneStatus::Verified, Some(_)) => Err(NetError::Framing(
                "TransferDone::Verified must not include abort_reason".to_owned(),
            )),
            (DoneStatus::Aborted, None) => Err(NetError::Framing(
                "TransferDone::Aborted must include abort_reason".to_owned(),
            )),
        }
    }

    /// Encodes this message into canonical integer-keyed RFC 8949 CBOR (`<= MAX_DONE_BYTES`).
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(DONE_KEY_VERSION, cbor_u16(self.version));
        map.insert(DONE_KEY_TRANSFER_ID, cbor_bytes(self.transfer_id));
        map.insert(DONE_KEY_STATUS, cbor_u64(self.status.as_u64()));
        map.insert(DONE_KEY_VERIFIED_FILES, cbor_u32(self.verified_files));
        map.insert(DONE_KEY_VERIFIED_BYTES, cbor_u64(self.verified_bytes));
        if let Some(reason) = self.abort_reason {
            map.insert(DONE_KEY_ABORT_REASON, cbor_u64(reason.as_u64()));
        }
        let cbor = encode_canonical_value_int_keys(&map.build())?;
        if cbor.len() > MAX_DONE_BYTES {
            return Err(NetError::Framing(format!(
                "TransferDone size {} exceeds {MAX_DONE_BYTES} bytes",
                cbor.len()
            )));
        }
        Ok(cbor)
    }

    /// Decodes and strictly validates a canonical CBOR [`TransferDone`].
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_DONE_BYTES {
            return Err(NetError::Framing(format!(
                "TransferDone size {} out of bounds (1..={MAX_DONE_BYTES})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        let mut r = CborMapReader::new(&value)?;
        let version = expect_u16(r.take_required(DONE_KEY_VERSION)?)?;
        let transfer_id = expect_fixed_bytes::<16>(r.take_required(DONE_KEY_TRANSFER_ID)?)?;
        let raw_status = expect_u64(r.take_required(DONE_KEY_STATUS)?)?;
        let status = DoneStatus::from_u64(raw_status).ok_or_else(|| {
            NetError::Framing(format!("invalid TransferDone status {raw_status}"))
        })?;
        let verified_files = expect_u32(r.take_required(DONE_KEY_VERIFIED_FILES)?)?;
        let verified_bytes = expect_u64(r.take_required(DONE_KEY_VERIFIED_BYTES)?)?;
        let abort_reason = match r.take_optional(DONE_KEY_ABORT_REASON) {
            None => None,
            Some(v) => {
                let raw = expect_u64(v)?;
                Some(AbortReason::from_u64(raw).ok_or_else(|| {
                    NetError::Framing(format!("invalid TransferDone abort_reason {raw}"))
                })?)
            }
        };
        r.finish()?;

        let done = Self {
            version,
            transfer_id,
            status,
            verified_files,
            verified_bytes,
            abort_reason,
        };
        done.validate()?;
        Ok(done)
    }

    /// Writes this message as a bounded length-prefixed CBOR frame.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let bytes = self.to_canonical_cbor()?;
        write_cbor_frame(writer, &bytes, MAX_DONE_BYTES).await
    }

    /// Reads and validates a bounded length-prefixed [`TransferDone`].
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let bytes = read_cbor_frame(reader, MAX_DONE_BYTES).await?;
        Self::from_canonical_cbor(&bytes)
    }
}

/// Out-of-band abort frame sendable by either peer on the control bi-stream (`<= 1 KiB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferAbort {
    pub version: u16,
    pub transfer_id: [u8; 16],
    pub reason: AbortReason,
}

const ABORT_KEY_VERSION: u64 = 1;
const ABORT_KEY_TRANSFER_ID: u64 = 2;
const ABORT_KEY_REASON: u64 = 3;

impl TransferAbort {
    /// Encodes this abort frame into canonical integer-keyed RFC 8949 CBOR (`<= MAX_ABORT_BYTES`).
    pub fn to_canonical_cbor(self) -> Result<Vec<u8>> {
        if self.version != SEND_WIRE_VERSION {
            return Err(NetError::Framing(format!(
                "unsupported TransferAbort version {} (expected {SEND_WIRE_VERSION})",
                self.version
            )));
        }
        let mut map = CborMapBuilder::new();
        map.insert(ABORT_KEY_VERSION, cbor_u16(self.version));
        map.insert(ABORT_KEY_TRANSFER_ID, cbor_bytes(self.transfer_id));
        map.insert(ABORT_KEY_REASON, cbor_u64(self.reason.as_u64()));
        let cbor = encode_canonical_value_int_keys(&map.build())?;
        if cbor.len() > MAX_ABORT_BYTES {
            return Err(NetError::Framing(format!(
                "TransferAbort size {} exceeds {MAX_ABORT_BYTES} bytes",
                cbor.len()
            )));
        }
        Ok(cbor)
    }

    /// Decodes and strictly validates a canonical CBOR [`TransferAbort`].
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_ABORT_BYTES {
            return Err(NetError::Framing(format!(
                "TransferAbort size {} out of bounds (1..={MAX_ABORT_BYTES})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        let mut r = CborMapReader::new(&value)?;
        let version = expect_u16(r.take_required(ABORT_KEY_VERSION)?)?;
        if version != SEND_WIRE_VERSION {
            return Err(NetError::Framing(format!(
                "unsupported TransferAbort version {version} (expected {SEND_WIRE_VERSION})"
            )));
        }
        let transfer_id = expect_fixed_bytes::<16>(r.take_required(ABORT_KEY_TRANSFER_ID)?)?;
        let raw_reason = expect_u64(r.take_required(ABORT_KEY_REASON)?)?;
        let reason = AbortReason::from_u64(raw_reason).ok_or_else(|| {
            NetError::Framing(format!("invalid TransferAbort reason {raw_reason}"))
        })?;
        r.finish()?;
        Ok(Self {
            version,
            transfer_id,
            reason,
        })
    }

    /// Writes this abort frame as a bounded length-prefixed CBOR frame.
    pub async fn write_to<W: AsyncWrite + Unpin>(self, writer: &mut W) -> Result<()> {
        let bytes = self.to_canonical_cbor()?;
        write_cbor_frame(writer, &bytes, MAX_ABORT_BYTES).await
    }

    /// Reads and validates a bounded length-prefixed [`TransferAbort`].
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let bytes = read_cbor_frame(reader, MAX_ABORT_BYTES).await?;
        Self::from_canonical_cbor(&bytes)
    }
}

/// Fixed 48-byte big-endian binary chunk header preceding every chunk payload on the data
/// uni-stream:
/// - `[0..4]`   `file_index: u32` (BE)
/// - `[4..8]`   `chunk_index: u32` (BE)
/// - `[8..12]`  `chunk_len: u32` (BE, `<= SEND_CHUNK_BYTES = 262_144`)
/// - `[12..16]` `flags: u32` (BE, MUST be `0` in v1)
/// - `[16..48]` `chunk_blake3: [u8; 32]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    pub file_index: u32,
    pub chunk_index: u32,
    pub chunk_len: u32,
    pub flags: u32,
    pub chunk_blake3: [u8; 32],
}

impl ChunkHeader {
    /// Validates strict v1 header invariants (`chunk_len <= SEND_CHUNK_BYTES`, `flags == 0`).
    pub fn validate(&self) -> Result<()> {
        if (self.chunk_len as usize) > SEND_CHUNK_BYTES {
            return Err(NetError::Framing(format!(
                "ChunkHeader chunk_len {} exceeds SEND_CHUNK_BYTES ({SEND_CHUNK_BYTES})",
                self.chunk_len
            )));
        }
        if self.flags != 0 {
            return Err(NetError::Framing(format!(
                "ChunkHeader flags 0x{:08x} must be 0 in hogman-send/1",
                self.flags
            )));
        }
        Ok(())
    }

    /// Encodes this header into its exact 48-byte big-endian wire representation.
    pub fn encode(&self) -> Result<[u8; CHUNK_HEADER_LEN]> {
        self.validate()?;
        let mut out = [0u8; CHUNK_HEADER_LEN];
        out[0..4].copy_from_slice(&self.file_index.to_be_bytes());
        out[4..8].copy_from_slice(&self.chunk_index.to_be_bytes());
        out[8..12].copy_from_slice(&self.chunk_len.to_be_bytes());
        out[12..16].copy_from_slice(&self.flags.to_be_bytes());
        out[16..48].copy_from_slice(&self.chunk_blake3);
        Ok(out)
    }

    /// Decodes and validates a 48-byte big-endian [`ChunkHeader`].
    pub fn decode(bytes: &[u8; CHUNK_HEADER_LEN]) -> Result<Self> {
        let header = Self {
            file_index: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            chunk_index: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            chunk_len: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            flags: u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            chunk_blake3: bytes[16..48]
                .try_into()
                .expect("32-byte slice into [u8; 32]"),
        };
        header.validate()?;
        Ok(header)
    }

    /// Decodes from a byte slice, rejecting any slice whose length != [`CHUNK_HEADER_LEN`].
    pub fn decode_slice(bytes: &[u8]) -> Result<Self> {
        let arr: &[u8; CHUNK_HEADER_LEN] = bytes.try_into().map_err(|_| {
            NetError::Framing(format!(
                "ChunkHeader requires exactly {CHUNK_HEADER_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        Self::decode(arr)
    }

    /// Writes this 48-byte header to `writer`.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let buf = self.encode()?;
        writer.write_all(&buf).await?;
        Ok(())
    }

    /// Reads and validates a 48-byte header from `reader`.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut buf = [0u8; CHUNK_HEADER_LEN];
        reader.read_exact(&mut buf).await?;
        Self::decode(&buf)
    }
}
