//! Strict bounded `ALPN_STREAM` bind preamble and uniform bind-ack wire codec.
//!
//! Wire formats:
//! - [`StreamBindPreamble`]:
//!   `b"HGMS" || u16_be(cbor_len) || canonical_cbor_map`
//!   Total wire frame (`4 + 2 + cbor_len`) MUST be `<= 8192` bytes (`8 KiB`).
//!   Canonical integer-key CBOR map:
//!   - Key `1`: `service` (`tstr`, validated via [`validate_stream_service_slug`])
//!   - Key `2` (optional): `gossip_entries` (`array` of non-empty `bstr`, `<= 16` items)
//!
//!   Enforces `D-56` fail-closed bounds: total frame length is validated BEFORE allocating
//!   or reading payload bytes; oversize frames, bad magic, malformed or non-canonical CBOR,
//!   or unknown map keys are rejected strictly without partial parsing.
//!
//! - [`StreamBindAck`]:
//!   `b"HGMA" || u16_be(cbor_len) || canonical_cbor_map`
//!   Total wire frame `<= 256` bytes.
//!   Canonical integer-key CBOR map:
//!   - Key `1`: `status` (`0` = [`StreamBindStatus::Ok`], `1` = [`StreamBindStatus::Denied`])
//!
//!   Deliberately carries no error-detail string so unknown service, unauthorized peer,
//!   and malformed preamble produce byte-identical wire responses.

use std::time::Duration;

use ciborium::Value;
use hogman_dag::cbor::{
    CborMapBuilder, CborMapReader, cbor_bytes, cbor_text, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_array, expect_bytes,
    expect_text, expect_u64,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use crate::preamble::DEFAULT_PREAMBLE_READ_TIMEOUT;
use crate::{NetError, Result};

/// 4-byte framing magic for `ALPN_STREAM` bind preambles.
pub const STREAM_BIND_MAGIC: &[u8; 4] = b"HGMS";

/// 4-byte framing magic for `ALPN_STREAM` bind acknowledgements.
pub const STREAM_BIND_ACK_MAGIC: &[u8; 4] = b"HGMA";

/// Fixed wire frame header length (`4`-byte magic + `2`-byte big-endian CBOR length).
const STREAM_FRAME_HEADER_LEN: usize = 6;

/// Hard maximum total wire bytes (`magic + u16_be + cbor`) for [`StreamBindPreamble`] (`8 KiB`, D-56).
pub const MAX_STREAM_PREAMBLE_BYTES: usize = 8192;

/// Maximum CBOR payload length inside [`StreamBindPreamble`] (`8192 - 6 = 8186 B`).
pub const MAX_STREAM_PREAMBLE_CBOR_BYTES: usize =
    MAX_STREAM_PREAMBLE_BYTES - STREAM_FRAME_HEADER_LEN;

/// Maximum number of Layer-0 gossip entries carried in one [`StreamBindPreamble`].
pub const MAX_STREAM_PREAMBLE_GOSSIP_COUNT: usize = 16;

/// Hard maximum total wire bytes (`magic + u16_be + cbor`) for [`StreamBindAck`] (`256 B`).
pub const MAX_STREAM_ACK_BYTES: usize = 256;

/// Maximum CBOR payload length inside [`StreamBindAck`] (`256 - 6 = 250 B`).
pub const MAX_STREAM_ACK_CBOR_BYTES: usize = MAX_STREAM_ACK_BYTES - STREAM_FRAME_HEADER_LEN;

/// Minimum length of an `ALPN_STREAM` service slug.
pub const MIN_STREAM_SERVICE_SLUG_LEN: usize = 3;

/// Maximum length of an `ALPN_STREAM` service slug.
pub const MAX_STREAM_SERVICE_SLUG_LEN: usize = 32;

const PREAMBLE_KEY_SERVICE: u64 = 1;
const PREAMBLE_KEY_GOSSIP_ENTRIES: u64 = 2;
const ACK_KEY_STATUS: u64 = 1;

/// Validates an `ALPN_STREAM` service slug:
/// - `3..=32` ASCII characters
/// - lowercase ASCII `[a-z0-9-]` only
/// - must start and end with `[a-z0-9]` (no leading or trailing `-`)
pub fn validate_stream_service_slug(slug: &str) -> Result<String> {
    let bytes = slug.as_bytes();
    if bytes.len() < MIN_STREAM_SERVICE_SLUG_LEN || bytes.len() > MAX_STREAM_SERVICE_SLUG_LEN {
        return Err(NetError::InvalidSlug(format!(
            "stream service slug must be {MIN_STREAM_SERVICE_SLUG_LEN}..={MAX_STREAM_SERVICE_SLUG_LEN} chars, got {}",
            bytes.len()
        )));
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(NetError::InvalidSlug(
            "stream service slug must start with lowercase ASCII [a-z0-9]".to_owned(),
        ));
    }
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return Err(NetError::InvalidSlug(
            "stream service slug must end with lowercase ASCII [a-z0-9]".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(NetError::InvalidSlug(
            "stream service slug may contain only lowercase ASCII [a-z0-9-]".to_owned(),
        ));
    }
    Ok(slug.to_owned())
}

/// Bounded 1-frame `ALPN_STREAM` bind preamble sent at the head of each bidirectional stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamBindPreamble {
    pub service: String,
    pub gossip_entries_cbor: Vec<Vec<u8>>,
}

impl StreamBindPreamble {
    /// Creates a validated [`StreamBindPreamble`] with no gossip entries.
    pub fn new(service: &str) -> Result<Self> {
        Ok(Self {
            service: validate_stream_service_slug(service)?,
            gossip_entries_cbor: Vec::new(),
        })
    }

    /// Creates a validated [`StreamBindPreamble`] carrying optional Layer-0 gossip entries.
    pub fn with_gossip(service: &str, gossip_entries_cbor: Vec<Vec<u8>>) -> Result<Self> {
        let service = validate_stream_service_slug(service)?;
        validate_gossip_entries(&gossip_entries_cbor)?;
        Ok(Self {
            service,
            gossip_entries_cbor,
        })
    }

    /// Serializes this preamble into its exact bounded wire frame
    /// (`b"HGMS" || u16_be(cbor_len) || canonical_cbor_map`), failing closed (`D-56`) if
    /// the total frame exceeds [`MAX_STREAM_PREAMBLE_BYTES`] (`8192 B`).
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>> {
        let service = validate_stream_service_slug(&self.service)?;
        validate_gossip_entries(&self.gossip_entries_cbor)?;

        let mut map = CborMapBuilder::new();
        map.insert(PREAMBLE_KEY_SERVICE, cbor_text(service));
        if !self.gossip_entries_cbor.is_empty() {
            let items: Vec<Value> = self
                .gossip_entries_cbor
                .iter()
                .cloned()
                .map(cbor_bytes)
                .collect();
            map.insert(PREAMBLE_KEY_GOSSIP_ENTRIES, Value::Array(items));
        }

        let cbor = encode_canonical_value_int_keys(&map.build())?;
        let total_len = STREAM_FRAME_HEADER_LEN
            .checked_add(cbor.len())
            .ok_or_else(|| NetError::Framing("stream preamble length overflow".to_owned()))?;
        if total_len > MAX_STREAM_PREAMBLE_BYTES {
            return Err(NetError::Framing(format!(
                "stream preamble frame length {total_len} exceeds maximum {MAX_STREAM_PREAMBLE_BYTES} bytes"
            )));
        }
        let cbor_len_u16 = u16::try_from(cbor.len())
            .map_err(|_| NetError::Framing("stream preamble CBOR length exceeds u16".to_owned()))?;

        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(STREAM_BIND_MAGIC);
        frame.extend_from_slice(&cbor_len_u16.to_be_bytes());
        frame.extend_from_slice(&cbor);
        Ok(frame)
    }

    /// Decodes a complete framed [`StreamBindPreamble`] from `wire`, validating total
    /// length, magic, canonical CBOR encoding, field types, and absence of unknown keys
    /// strictly before returning.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self> {
        if wire.len() < STREAM_FRAME_HEADER_LEN || wire.len() > MAX_STREAM_PREAMBLE_BYTES {
            return Err(NetError::Framing(format!(
                "stream preamble wire length {} out of bounds ({STREAM_FRAME_HEADER_LEN}..={MAX_STREAM_PREAMBLE_BYTES})",
                wire.len()
            )));
        }
        if &wire[..4] != STREAM_BIND_MAGIC {
            return Err(NetError::Framing(
                "invalid ALPN_STREAM bind preamble magic".to_owned(),
            ));
        }
        let declared_len = u16::from_be_bytes([wire[4], wire[5]]) as usize;
        let expected_total = STREAM_FRAME_HEADER_LEN
            .checked_add(declared_len)
            .ok_or_else(|| NetError::Framing("stream preamble length overflow".to_owned()))?;
        if declared_len == 0
            || expected_total > MAX_STREAM_PREAMBLE_BYTES
            || wire.len() != expected_total
        {
            return Err(NetError::Framing(format!(
                "invalid ALPN_STREAM bind preamble length {declared_len}"
            )));
        }
        Self::decode_cbor_body(&wire[STREAM_FRAME_HEADER_LEN..])
    }

    fn decode_cbor_body(cbor_bytes: &[u8]) -> Result<Self> {
        if cbor_bytes.is_empty() || cbor_bytes.len() > MAX_STREAM_PREAMBLE_CBOR_BYTES {
            return Err(NetError::Framing(format!(
                "stream preamble CBOR length {} out of bounds",
                cbor_bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(cbor_bytes)?;
        let mut reader = CborMapReader::new(&value)?;
        let service_raw = expect_text(reader.take_required(PREAMBLE_KEY_SERVICE)?)?;
        let service = validate_stream_service_slug(service_raw)?;

        let gossip_entries_cbor = match reader.take_optional(PREAMBLE_KEY_GOSSIP_ENTRIES) {
            None => Vec::new(),
            Some(raw_arr) => {
                let items = expect_array(raw_arr)?;
                if items.len() > MAX_STREAM_PREAMBLE_GOSSIP_COUNT {
                    return Err(NetError::Framing(format!(
                        "stream preamble gossip count {} exceeds limit {MAX_STREAM_PREAMBLE_GOSSIP_COUNT}",
                        items.len()
                    )));
                }
                let mut entries = Vec::with_capacity(items.len());
                for item in items {
                    let bytes = expect_bytes(item)?;
                    if bytes.is_empty() {
                        return Err(NetError::Framing(
                            "stream preamble gossip entry must not be empty".to_owned(),
                        ));
                    }
                    entries.push(bytes.to_vec());
                }
                entries
            }
        };
        reader.finish()?;

        Ok(Self {
            service,
            gossip_entries_cbor,
        })
    }

    /// Writes the framed preamble to `writer` and flushes (does NOT finish the stream).
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let frame = self.to_wire_bytes()?;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Reads and strictly validates a framed [`StreamBindPreamble`] using
    /// [`DEFAULT_PREAMBLE_READ_TIMEOUT`] (`5 s`).
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        Self::read_from_with_timeout(reader, DEFAULT_PREAMBLE_READ_TIMEOUT).await
    }

    /// Reads and strictly validates a framed [`StreamBindPreamble`] with an explicit
    /// timeout, validating magic and total frame length (`<= 8192 B`) BEFORE reading or
    /// decoding the CBOR payload (`D-56`).
    pub async fn read_from_with_timeout<R: AsyncRead + Unpin>(
        reader: &mut R,
        timeout: Duration,
    ) -> Result<Self> {
        tokio::time::timeout(timeout, Self::read_from_inner(reader))
            .await
            .map_err(|_| {
                NetError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "ALPN_STREAM bind preamble read timed out",
                ))
            })?
    }

    async fn read_from_inner<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut header = [0u8; STREAM_FRAME_HEADER_LEN];
        reader.read_exact(&mut header).await?;
        if &header[..4] != STREAM_BIND_MAGIC {
            return Err(NetError::Framing(
                "invalid ALPN_STREAM bind preamble magic".to_owned(),
            ));
        }

        let cbor_len = u16::from_be_bytes([header[4], header[5]]) as usize;
        let total_len = STREAM_FRAME_HEADER_LEN
            .checked_add(cbor_len)
            .ok_or_else(|| NetError::Framing("stream preamble length overflow".to_owned()))?;
        // D-56 fail-closed bound BEFORE allocating or reading CBOR payload!
        if cbor_len == 0 || total_len > MAX_STREAM_PREAMBLE_BYTES {
            return Err(NetError::Framing(format!(
                "ALPN_STREAM bind preamble frame length {total_len} out of bounds (max {MAX_STREAM_PREAMBLE_BYTES})"
            )));
        }

        let mut cbor_buf = Vec::with_capacity(cbor_len.min(1024));
        let n = (&mut *reader)
            .take(cbor_len as u64)
            .read_to_end(&mut cbor_buf)
            .await?;
        if n != cbor_len {
            return Err(NetError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("truncated ALPN_STREAM bind preamble: expected {cbor_len} bytes, got {n}"),
            )));
        }

        Self::decode_cbor_body(&cbor_buf)
    }
}

fn validate_gossip_entries(entries: &[Vec<u8>]) -> Result<()> {
    if entries.len() > MAX_STREAM_PREAMBLE_GOSSIP_COUNT {
        return Err(NetError::Framing(format!(
            "stream preamble gossip count {} exceeds limit {MAX_STREAM_PREAMBLE_GOSSIP_COUNT}",
            entries.len()
        )));
    }
    for entry in entries {
        if entry.is_empty() {
            return Err(NetError::Framing(
                "stream preamble gossip entry must not be empty".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Uniform wire status returned by `hogman-hostd` in [`StreamBindAck`].
///
/// Intentionally has only two states (`Ok` vs uniform `Denied`) so unknown service,
/// unauthorized peer, concurrency exhaustion, and malformed preambles are indistinguishable
/// on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamBindStatus {
    Ok = 0,
    Denied = 1,
}

impl StreamBindStatus {
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::Denied),
            _ => None,
        }
    }
}

/// Small canonical CBOR bind acknowledgement (`b"HGMA" || u16_be(cbor_len) || cbor_map`,
/// `<= 256 B`) sent by the host before switching the stream to raw byte forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamBindAck {
    pub status: StreamBindStatus,
}

impl StreamBindAck {
    /// Constructs an authorized [`StreamBindAck`].
    pub const fn ok() -> Self {
        Self {
            status: StreamBindStatus::Ok,
        }
    }

    /// Constructs a uniform denied [`StreamBindAck`].
    pub const fn denied() -> Self {
        Self {
            status: StreamBindStatus::Denied,
        }
    }

    /// Returns `true` iff `self.status == StreamBindStatus::Ok`.
    pub const fn is_ok(self) -> bool {
        matches!(self.status, StreamBindStatus::Ok)
    }

    /// Serializes this ack into `b"HGMA" || u16_be(cbor_len) || canonical_cbor_map`.
    pub fn to_wire_bytes(self) -> Result<Vec<u8>> {
        let mut map = CborMapBuilder::new();
        map.insert(ACK_KEY_STATUS, cbor_u64(self.status.as_u64()));
        let cbor = encode_canonical_value_int_keys(&map.build())?;
        let total_len = STREAM_FRAME_HEADER_LEN
            .checked_add(cbor.len())
            .ok_or_else(|| NetError::Framing("stream ack length overflow".to_owned()))?;
        if total_len > MAX_STREAM_ACK_BYTES {
            return Err(NetError::Framing(format!(
                "stream ack frame length {total_len} exceeds maximum {MAX_STREAM_ACK_BYTES}"
            )));
        }
        let cbor_len_u16 = u16::try_from(cbor.len())
            .map_err(|_| NetError::Framing("stream ack CBOR length exceeds u16".to_owned()))?;

        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(STREAM_BIND_ACK_MAGIC);
        frame.extend_from_slice(&cbor_len_u16.to_be_bytes());
        frame.extend_from_slice(&cbor);
        Ok(frame)
    }

    /// Decodes a framed [`StreamBindAck`] from `wire`.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self> {
        if wire.len() < STREAM_FRAME_HEADER_LEN || wire.len() > MAX_STREAM_ACK_BYTES {
            return Err(NetError::Framing(format!(
                "stream ack wire length {} out of bounds",
                wire.len()
            )));
        }
        if &wire[..4] != STREAM_BIND_ACK_MAGIC {
            return Err(NetError::Framing(
                "invalid ALPN_STREAM bind ack magic".to_owned(),
            ));
        }
        let declared_len = u16::from_be_bytes([wire[4], wire[5]]) as usize;
        let expected_total = STREAM_FRAME_HEADER_LEN
            .checked_add(declared_len)
            .ok_or_else(|| NetError::Framing("stream ack length overflow".to_owned()))?;
        if declared_len == 0
            || expected_total > MAX_STREAM_ACK_BYTES
            || wire.len() != expected_total
        {
            return Err(NetError::Framing(format!(
                "invalid ALPN_STREAM bind ack length {declared_len}"
            )));
        }
        Self::decode_cbor_body(&wire[STREAM_FRAME_HEADER_LEN..])
    }

    fn decode_cbor_body(cbor_bytes: &[u8]) -> Result<Self> {
        if cbor_bytes.is_empty() || cbor_bytes.len() > MAX_STREAM_ACK_CBOR_BYTES {
            return Err(NetError::Framing(format!(
                "stream ack CBOR length {} out of bounds",
                cbor_bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(cbor_bytes)?;
        let mut reader = CborMapReader::new(&value)?;
        let raw_status = expect_u64(reader.take_required(ACK_KEY_STATUS)?)?;
        reader.finish()?;
        let status = StreamBindStatus::from_u64(raw_status).ok_or_else(|| {
            NetError::Framing(format!("invalid ALPN_STREAM bind ack status {raw_status}"))
        })?;
        Ok(Self { status })
    }

    /// Writes the framed ack to `writer` and flushes (does NOT finish the stream).
    pub async fn write_to<W: AsyncWrite + Unpin>(self, writer: &mut W) -> Result<()> {
        let frame = self.to_wire_bytes()?;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Reads and validates a framed [`StreamBindAck`] using [`DEFAULT_PREAMBLE_READ_TIMEOUT`].
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        Self::read_from_with_timeout(reader, DEFAULT_PREAMBLE_READ_TIMEOUT).await
    }

    /// Reads and validates a framed [`StreamBindAck`] with an explicit timeout.
    pub async fn read_from_with_timeout<R: AsyncRead + Unpin>(
        reader: &mut R,
        timeout: Duration,
    ) -> Result<Self> {
        tokio::time::timeout(timeout, Self::read_from_inner(reader))
            .await
            .map_err(|_| {
                NetError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "ALPN_STREAM bind ack read timed out",
                ))
            })?
    }

    async fn read_from_inner<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut header = [0u8; STREAM_FRAME_HEADER_LEN];
        reader.read_exact(&mut header).await?;
        if &header[..4] != STREAM_BIND_ACK_MAGIC {
            return Err(NetError::Framing(
                "invalid ALPN_STREAM bind ack magic".to_owned(),
            ));
        }

        let cbor_len = u16::from_be_bytes([header[4], header[5]]) as usize;
        let total_len = STREAM_FRAME_HEADER_LEN
            .checked_add(cbor_len)
            .ok_or_else(|| NetError::Framing("stream ack length overflow".to_owned()))?;
        if cbor_len == 0 || total_len > MAX_STREAM_ACK_BYTES {
            return Err(NetError::Framing(format!(
                "ALPN_STREAM bind ack frame length {total_len} out of bounds (max {MAX_STREAM_ACK_BYTES})"
            )));
        }

        let mut cbor_buf = Vec::with_capacity(cbor_len);
        let n = (&mut *reader)
            .take(cbor_len as u64)
            .read_to_end(&mut cbor_buf)
            .await?;
        if n != cbor_len {
            return Err(NetError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("truncated ALPN_STREAM bind ack: expected {cbor_len} bytes, got {n}"),
            )));
        }

        Self::decode_cbor_body(&cbor_buf)
    }
}

/// Writes `preamble` onto `send` (without finishing) and reads the host's [`StreamBindAck`]
/// from `recv` within [`DEFAULT_PREAMBLE_READ_TIMEOUT`].
pub async fn exchange_stream_bind<W, R>(
    send: &mut W,
    recv: &mut R,
    preamble: &StreamBindPreamble,
) -> Result<StreamBindAck>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    exchange_stream_bind_with_timeout(send, recv, preamble, DEFAULT_PREAMBLE_READ_TIMEOUT).await
}

/// Like [`exchange_stream_bind`], bounded by an explicit overall `timeout`.
pub async fn exchange_stream_bind_with_timeout<W, R>(
    send: &mut W,
    recv: &mut R,
    preamble: &StreamBindPreamble,
    timeout: Duration,
) -> Result<StreamBindAck>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    tokio::time::timeout(timeout, async {
        preamble.write_to(send).await?;
        StreamBindAck::read_from_inner(recv).await
    })
    .await
    .map_err(|_| {
        NetError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "ALPN_STREAM bind exchange timed out",
        ))
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_slug_validation_rules() {
        for valid in [
            "ssh",
            "box-ssh",
            "prod-db-1",
            "a0b",
            "a123456789012345678901234567890z", // 32 chars
            "my--svc",
        ] {
            assert_eq!(
                validate_stream_service_slug(valid).expect("valid slug"),
                valid
            );
        }

        for invalid in [
            "",
            "a",
            "ab",
            "a1234567890123456789012345678901z", // 33 chars
            "-abc",
            "abc-",
            "-a-",
            "SSH",
            "Box-ssh",
            "box_ssh",
            "box.ssh",
            "box/ssh",
            "box ssh",
            " box",
            "box\n",
            "box\0",
            "café",
        ] {
            let err = validate_stream_service_slug(invalid)
                .expect_err(&format!("expected slug {invalid:?} to be rejected"));
            assert!(
                matches!(err, NetError::InvalidSlug(_)),
                "expected InvalidSlug for {invalid:?}, got {err:?}"
            );
            assert!(
                !err.to_string().contains("UDP framing error:"),
                "slug error must not leak UDP framing prefix: {err}"
            );
        }

        let short_err = validate_stream_service_slug("d1").unwrap_err();
        assert_eq!(
            short_err.to_string(),
            "stream service slug must be 3..=32 chars, got 2"
        );
    }

    #[tokio::test]
    async fn stream_bind_preamble_and_ack_round_trip() {
        let orig = StreamBindPreamble::with_gossip(
            "box-ssh",
            vec![vec![0xA1, 0x01, 0x02], vec![0xDE, 0xAD, 0xBE, 0xEF]],
        )
        .unwrap();
        let mut buf = Vec::new();
        orig.write_to(&mut buf).await.unwrap();
        assert_eq!(&buf[..4], STREAM_BIND_MAGIC);
        assert!(buf.len() <= MAX_STREAM_PREAMBLE_BYTES);

        let mut slice = buf.as_slice();
        let decoded = StreamBindPreamble::read_from(&mut slice).await.unwrap();
        assert_eq!(decoded, orig);
        assert!(slice.is_empty());

        // Minimal preamble without gossip omits key 2 cleanly.
        let minimal = StreamBindPreamble::new("ollama").unwrap();
        let wire = minimal.to_wire_bytes().unwrap();
        assert_eq!(StreamBindPreamble::from_wire_bytes(&wire).unwrap(), minimal);

        // Ack round-trip for both Ok and Denied.
        for ack in [StreamBindAck::ok(), StreamBindAck::denied()] {
            let mut abuf = Vec::new();
            ack.write_to(&mut abuf).await.unwrap();
            assert_eq!(&abuf[..4], STREAM_BIND_ACK_MAGIC);
            assert!(abuf.len() <= MAX_STREAM_ACK_BYTES);
            let mut aslice = abuf.as_slice();
            assert_eq!(StreamBindAck::read_from(&mut aslice).await.unwrap(), ack);
            assert!(aslice.is_empty());
        }
        assert_ne!(
            StreamBindAck::ok().to_wire_bytes().unwrap(),
            StreamBindAck::denied().to_wire_bytes().unwrap()
        );
    }

    #[tokio::test]
    async fn d56_preamble_rejects_oversize_before_reading_payload() {
        // Exact boundary 8192 bytes succeeds; 8193 bytes fails closed on BOTH encode and decode!
        let base_overhead = StreamBindPreamble::with_gossip("svc", vec![vec![0xAA; 100]])
            .unwrap()
            .to_wire_bytes()
            .unwrap()
            .len()
            - 100;
        // Adjust for CBOR bstr length header (100 uses 2-byte header, ~8000 uses 3-byte header).
        let exact_payload = MAX_STREAM_PREAMBLE_BYTES - base_overhead - 1;
        let max_ok = StreamBindPreamble::with_gossip("svc", vec![vec![0x55; exact_payload]])
            .unwrap()
            .to_wire_bytes()
            .unwrap();
        assert_eq!(max_ok.len(), MAX_STREAM_PREAMBLE_BYTES);
        assert_eq!(
            StreamBindPreamble::read_from(&mut max_ok.as_slice())
                .await
                .unwrap()
                .service,
            "svc"
        );

        // 1 byte over 8192 rejected on encode!
        let over =
            StreamBindPreamble::with_gossip("svc", vec![vec![0x55; exact_payload + 1]]).unwrap();
        assert!(matches!(over.to_wire_bytes(), Err(NetError::Framing(_))));

        // Wire frame declaring cbor_len = MAX_STREAM_PREAMBLE_CBOR_BYTES + 1 with ZERO body bytes
        // MUST reject immediately with Framing (NOT UnexpectedEof), proving length is checked
        // BEFORE reading payload!
        let mut header_only = Vec::new();
        header_only.extend_from_slice(STREAM_BIND_MAGIC);
        header_only.extend_from_slice(&((MAX_STREAM_PREAMBLE_CBOR_BYTES + 1) as u16).to_be_bytes());
        let err = StreamBindPreamble::read_from(&mut header_only.as_slice())
            .await
            .unwrap_err();
        assert!(
            matches!(err, NetError::Framing(_)),
            "oversize length prefix must fail with Framing before reading payload, got {err:?}"
        );

        // u16::MAX declared length with zero body bytes also fails immediately with Framing.
        let mut huge_header = Vec::new();
        huge_header.extend_from_slice(STREAM_BIND_MAGIC);
        huge_header.extend_from_slice(&u16::MAX.to_be_bytes());
        assert!(matches!(
            StreamBindPreamble::read_from(&mut huge_header.as_slice()).await,
            Err(NetError::Framing(_))
        ));
    }

    #[tokio::test]
    async fn d56_preamble_rejects_bad_magic_unknown_keys_non_canonical_cbor_and_timeout() {
        // 1. Bad magic
        let mut bad_magic = StreamBindPreamble::new("svc")
            .unwrap()
            .to_wire_bytes()
            .unwrap();
        bad_magic[0] = b'X';
        assert!(matches!(
            StreamBindPreamble::read_from(&mut bad_magic.as_slice()).await,
            Err(NetError::Framing(_))
        ));

        // 2. Unknown CBOR map key (key 99)
        let mut unknown_map = CborMapBuilder::new();
        unknown_map.insert(1, cbor_text("svc"));
        unknown_map.insert(99, cbor_u64(42));
        let unknown_cbor = encode_canonical_value_int_keys(&unknown_map.build()).unwrap();
        let mut unknown_wire = Vec::new();
        unknown_wire.extend_from_slice(STREAM_BIND_MAGIC);
        unknown_wire.extend_from_slice(&(unknown_cbor.len() as u16).to_be_bytes());
        unknown_wire.extend_from_slice(&unknown_cbor);
        assert!(
            StreamBindPreamble::read_from(&mut unknown_wire.as_slice())
                .await
                .is_err()
        );

        // 3. Non-canonical CBOR (string map key instead of integer key)
        let str_key_val = Value::Map(vec![(cbor_text("service"), cbor_text("svc"))]);
        let mut str_cbor = Vec::new();
        ciborium::ser::into_writer(&str_key_val, &mut str_cbor).unwrap();
        let mut str_wire = Vec::new();
        str_wire.extend_from_slice(STREAM_BIND_MAGIC);
        str_wire.extend_from_slice(&(str_cbor.len() as u16).to_be_bytes());
        str_wire.extend_from_slice(&str_cbor);
        assert!(
            StreamBindPreamble::read_from(&mut str_wire.as_slice())
                .await
                .is_err()
        );

        // 4. Malformed garbage CBOR
        let mut garbage_wire = Vec::new();
        garbage_wire.extend_from_slice(STREAM_BIND_MAGIC);
        garbage_wire.extend_from_slice(&(3u16).to_be_bytes());
        garbage_wire.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
        assert!(
            StreamBindPreamble::read_from(&mut garbage_wire.as_slice())
                .await
                .is_err()
        );

        // 5. Invalid service slug inside valid CBOR map
        let mut bad_slug_map = CborMapBuilder::new();
        bad_slug_map.insert(1, cbor_text("../etc/passwd"));
        let bad_slug_cbor = encode_canonical_value_int_keys(&bad_slug_map.build()).unwrap();
        let mut bad_slug_wire = Vec::new();
        bad_slug_wire.extend_from_slice(STREAM_BIND_MAGIC);
        bad_slug_wire.extend_from_slice(&(bad_slug_cbor.len() as u16).to_be_bytes());
        bad_slug_wire.extend_from_slice(&bad_slug_cbor);
        assert!(
            StreamBindPreamble::read_from(&mut bad_slug_wire.as_slice())
                .await
                .is_err()
        );

        // 6. Read timeout
        let (_writer, mut reader) = tokio::io::duplex(64);
        let err =
            StreamBindPreamble::read_from_with_timeout(&mut reader, Duration::from_millis(40))
                .await
                .unwrap_err();
        assert!(matches!(
            err,
            NetError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::TimedOut
        ));
    }

    #[tokio::test]
    async fn ack_rejects_unknown_status_unknown_keys_and_oversize() {
        // Unknown status value (2)
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_u64(2));
        let cbor = encode_canonical_value_int_keys(&map.build()).unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(STREAM_BIND_ACK_MAGIC);
        wire.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
        wire.extend_from_slice(&cbor);
        assert!(
            StreamBindAck::read_from(&mut wire.as_slice())
                .await
                .is_err()
        );

        // Unknown key (2)
        let mut extra = CborMapBuilder::new();
        extra.insert(1, cbor_u64(1));
        extra.insert(2, cbor_text("secret detail"));
        let extra_cbor = encode_canonical_value_int_keys(&extra.build()).unwrap();
        let mut extra_wire = Vec::new();
        extra_wire.extend_from_slice(STREAM_BIND_ACK_MAGIC);
        extra_wire.extend_from_slice(&(extra_cbor.len() as u16).to_be_bytes());
        extra_wire.extend_from_slice(&extra_cbor);
        assert!(
            StreamBindAck::read_from(&mut extra_wire.as_slice())
                .await
                .is_err()
        );

        // Oversize header (> 256 B) rejected before reading payload
        let mut over = Vec::new();
        over.extend_from_slice(STREAM_BIND_ACK_MAGIC);
        over.extend_from_slice(&((MAX_STREAM_ACK_CBOR_BYTES + 1) as u16).to_be_bytes());
        assert!(matches!(
            StreamBindAck::read_from(&mut over.as_slice()).await,
            Err(NetError::Framing(_))
        ));
    }
}
