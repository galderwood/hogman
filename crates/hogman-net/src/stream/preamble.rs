//! Strict bounded `ALPN_STREAM` bind preamble and uniform bind-ack wire codec.
//!
//! Wire formats:
//! - [`StreamBindPreamble`]:
//!   `b"HGMS" || u16_be(cbor_len) || canonical_cbor_map`
//!   Total wire frame (`4 + 2 + cbor_len`) MUST be `<= 8192` bytes (`8 KiB`).
//!   Canonical integer-key CBOR map:
//!   - Key `1` (optional): `service` (`tstr`, validated via [`validate_stream_service_slug`])
//!   - Key `2` (optional): `gossip_entries` (`array` of non-empty `bstr`, `<= 16` items)
//!   - Key `3` (optional): `ephemeral_token` (`bstr`, exact 32 bytes; 256-bit OS CSPRNG
//!     capability; strictly **Key 1 XOR Key 3** and forbidden alongside Key `4`)
//!   - Key `4` (optional): `mode` (`uint`: omitted => [`StreamBindMode::TcpStream`],
//!     `1` => [`StreamBindMode::UdpDatagram`]; explicit `0` or any value `!= 1` rejected
//!     fail-closed; forbidden alongside Key `3`)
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

use std::fmt;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use ciborium::Value;
use hogman_dag::cbor::{
    CborMapBuilder, CborMapReader, cbor_bytes, cbor_text, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_array, expect_bytes,
    expect_text, expect_u64,
};
use iroh::endpoint::Connection;
use subtle::{Choice, ConstantTimeEq};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

/// Exact byte length of an [`EphemeralStreamToken`] (256-bit OS CSPRNG capability).
pub const EPHEMERAL_STREAM_TOKEN_LEN: usize = 32;

/// Domain-separation context for deriving the non-secret lookup index of an
/// [`EphemeralStreamToken`] in `EphemeralStreamTable`.
pub const EPHEMERAL_STREAM_TOKEN_LOOKUP_CONTEXT: &str = "hogman-eph-stream-id-v1";

const PREAMBLE_KEY_SERVICE: u64 = 1;
const PREAMBLE_KEY_GOSSIP_ENTRIES: u64 = 2;
const PREAMBLE_KEY_EPHEMERAL_TOKEN: u64 = 3;
const PREAMBLE_KEY_MODE: u64 = 4;
const PREAMBLE_MODE_UDP_DATAGRAM: u64 = 1;
const ACK_KEY_STATUS: u64 = 1;

/// 256-bit OS CSPRNG capability token authenticating a programmatic ephemeral `ALPN_STREAM`
/// bind (CBOR key `3`, mutually exclusive with named service key `1`).
///
/// Zeroized automatically on drop, compared strictly in constant time, and redacted in [`fmt::Debug`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralStreamToken([u8; EPHEMERAL_STREAM_TOKEN_LEN]);

impl EphemeralStreamToken {
    /// Generates a fresh 256-bit capability token from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; EPHEMERAL_STREAM_TOKEN_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| NetError::Connection("OS CSPRNG failed generating ephemeral stream token".to_owned()))?;
        Ok(Self(bytes))
    }

    /// Wraps an exact 32-byte token buffer.
    pub const fn from_bytes(bytes: [u8; EPHEMERAL_STREAM_TOKEN_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte token slice.
    pub const fn as_bytes(&self) -> &[u8; EPHEMERAL_STREAM_TOKEN_LEN] {
        &self.0
    }

    /// Derives the 32-byte `blake3` keyed lookup ID (`"hogman-eph-stream-id-v1"`) used to
    /// index `EphemeralStreamTable` before verifying full constant-time token equality.
    pub fn lookup_id(&self) -> [u8; 32] {
        blake3::derive_key(EPHEMERAL_STREAM_TOKEN_LOOKUP_CONTEXT, &self.0)
    }

    /// Parses a 64-character hexadecimal string into an [`EphemeralStreamToken`].
    pub fn from_hex(raw: &str) -> Result<Self> {
        let s = raw.as_bytes();
        if s.len() != EPHEMERAL_STREAM_TOKEN_LEN * 2 {
            return Err(NetError::Framing(format!(
                "ephemeral stream token hex must be {} chars, got {}",
                EPHEMERAL_STREAM_TOKEN_LEN * 2,
                s.len()
            )));
        }
        let decode_nibble = |b: u8| -> Result<u8> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                b'A'..=b'F' => Ok(b - b'A' + 10),
                _ => Err(NetError::Framing(
                    "ephemeral stream token contains invalid hex character".to_owned(),
                )),
            }
        };
        let mut out = [0u8; EPHEMERAL_STREAM_TOKEN_LEN];
        for i in 0..EPHEMERAL_STREAM_TOKEN_LEN {
            let hi = decode_nibble(s[i * 2])?;
            let lo = decode_nibble(s[i * 2 + 1])?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Encodes this token as a zeroizing 64-character lowercase hexadecimal string.
    pub fn to_hex(&self) -> Zeroizing<String> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(EPHEMERAL_STREAM_TOKEN_LEN * 2);
        for &b in &self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        Zeroizing::new(out)
    }
}

impl ConstantTimeEq for EphemeralStreamToken {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for EphemeralStreamToken {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for EphemeralStreamToken {}

impl fmt::Debug for EphemeralStreamToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EphemeralStreamToken([REDACTED])")
    }
}

/// Type-level disjoint target of an `ALPN_STREAM` [`StreamBindPreamble`] (strictly Key `1` XOR Key `3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamBindTarget {
    /// Persistent or hostd-registered named service slug (CBOR key `1`).
    Named(String),
    /// Programmatic ephemeral peer-authenticated capability token (CBOR key `3`, TCP-only).
    Ephemeral(EphemeralStreamToken),
}

/// Bind mode carried in [`StreamBindPreamble`] CBOR key `4`.
///
/// Omitted on the wire for [`Self::TcpStream`] (canonical default) and encoded as `1` for
/// [`Self::UdpDatagram`]. Explicit `0` or any value `!= 1` is rejected fail-closed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum StreamBindMode {
    #[default]
    TcpStream,
    UdpDatagram,
}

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

/// Bounded 1-frame `ALPN_STREAM` bind preamble sent at the head of each bidirectional stream
/// (named TCP stream, named 1-shot UDP datagram control bind stream, or ephemeral TCP stream).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamBindPreamble {
    pub target: StreamBindTarget,
    pub gossip_entries_cbor: Vec<Vec<u8>>,
    pub mode: StreamBindMode,
}

impl StreamBindPreamble {
    /// Creates a validated named TCP [`StreamBindPreamble`] with no gossip entries.
    pub fn new(service: &str) -> Result<Self> {
        Ok(Self {
            target: StreamBindTarget::Named(validate_stream_service_slug(service)?),
            gossip_entries_cbor: Vec::new(),
            mode: StreamBindMode::TcpStream,
        })
    }

    /// Creates a validated named UDP datagram control [`StreamBindPreamble`] with no gossip entries.
    pub fn new_udp(service: &str) -> Result<Self> {
        Ok(Self {
            target: StreamBindTarget::Named(validate_stream_service_slug(service)?),
            gossip_entries_cbor: Vec::new(),
            mode: StreamBindMode::UdpDatagram,
        })
    }

    /// Creates a validated ephemeral TCP [`StreamBindPreamble`] with no gossip entries.
    pub fn new_ephemeral(token: EphemeralStreamToken) -> Self {
        Self {
            target: StreamBindTarget::Ephemeral(token),
            gossip_entries_cbor: Vec::new(),
            mode: StreamBindMode::TcpStream,
        }
    }

    /// Creates a validated ephemeral TCP [`StreamBindPreamble`] carrying optional Layer-0 gossip entries.
    pub fn new_ephemeral_with_gossip(
        token: EphemeralStreamToken,
        gossip_entries_cbor: Vec<Vec<u8>>,
    ) -> Result<Self> {
        validate_gossip_entries(&gossip_entries_cbor)?;
        Ok(Self {
            target: StreamBindTarget::Ephemeral(token),
            gossip_entries_cbor,
            mode: StreamBindMode::TcpStream,
        })
    }

    /// Creates a validated named TCP [`StreamBindPreamble`] carrying optional Layer-0 gossip entries.
    pub fn with_gossip(service: &str, gossip_entries_cbor: Vec<Vec<u8>>) -> Result<Self> {
        Self::with_gossip_and_mode(service, gossip_entries_cbor, StreamBindMode::TcpStream)
    }

    /// Creates a validated named [`StreamBindPreamble`] carrying optional Layer-0 gossip entries
    /// and an explicit [`StreamBindMode`].
    pub fn with_gossip_and_mode(
        service: &str,
        gossip_entries_cbor: Vec<Vec<u8>>,
        mode: StreamBindMode,
    ) -> Result<Self> {
        let service = validate_stream_service_slug(service)?;
        validate_gossip_entries(&gossip_entries_cbor)?;
        Ok(Self {
            target: StreamBindTarget::Named(service),
            gossip_entries_cbor,
            mode,
        })
    }

    /// Returns the named service slug when `self.target` is [`StreamBindTarget::Named`].
    pub fn service(&self) -> Option<&str> {
        match &self.target {
            StreamBindTarget::Named(s) => Some(s.as_str()),
            StreamBindTarget::Ephemeral(_) => None,
        }
    }

    /// Returns the ephemeral token when `self.target` is [`StreamBindTarget::Ephemeral`].
    pub fn ephemeral_token(&self) -> Option<&EphemeralStreamToken> {
        match &self.target {
            StreamBindTarget::Named(_) => None,
            StreamBindTarget::Ephemeral(tok) => Some(tok),
        }
    }

    /// Serializes this preamble into its exact bounded wire frame
    /// (`b"HGMS" || u16_be(cbor_len) || canonical_cbor_map`), failing closed (`D-56`) if
    /// the total frame exceeds [`MAX_STREAM_PREAMBLE_BYTES`] (`8192 B`) or if an ephemeral
    /// target attempts to set [`StreamBindMode::UdpDatagram`].
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>> {
        validate_gossip_entries(&self.gossip_entries_cbor)?;

        let mut map = CborMapBuilder::new();
        match &self.target {
            StreamBindTarget::Named(raw_service) => {
                let service = validate_stream_service_slug(raw_service)?;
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
                match self.mode {
                    StreamBindMode::TcpStream => {}
                    StreamBindMode::UdpDatagram => {
                        map.insert(PREAMBLE_KEY_MODE, cbor_u64(PREAMBLE_MODE_UDP_DATAGRAM));
                    }
                }
            }
            StreamBindTarget::Ephemeral(token) => {
                if self.mode != StreamBindMode::TcpStream {
                    return Err(NetError::Framing(
                        "ALPN_STREAM ephemeral_token (key 3) forbids mode (key 4)".to_owned(),
                    ));
                }
                if !self.gossip_entries_cbor.is_empty() {
                    let items: Vec<Value> = self
                        .gossip_entries_cbor
                        .iter()
                        .cloned()
                        .map(cbor_bytes)
                        .collect();
                    map.insert(PREAMBLE_KEY_GOSSIP_ENTRIES, Value::Array(items));
                }
                map.insert(
                    PREAMBLE_KEY_EPHEMERAL_TOKEN,
                    cbor_bytes(token.as_bytes().as_slice()),
                );
            }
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
        let raw_service = reader.take_optional(PREAMBLE_KEY_SERVICE);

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
        let raw_ephemeral_token = reader.take_optional(PREAMBLE_KEY_EPHEMERAL_TOKEN);
        let raw_mode = reader.take_optional(PREAMBLE_KEY_MODE);
        reader.finish()?;

        // Enforce Key 1 (service) XOR Key 3 (ephemeral_token) strictly fail-closed,
        // and forbid Key 4 (mode) whenever Key 3 is present.
        let (target, mode) = match (raw_service, raw_ephemeral_token) {
            (Some(raw_svc), None) => {
                let service = validate_stream_service_slug(expect_text(raw_svc)?)?;
                let mode = match raw_mode {
                    None => StreamBindMode::TcpStream,
                    Some(raw_m) => match expect_u64(raw_m)? {
                        PREAMBLE_MODE_UDP_DATAGRAM => StreamBindMode::UdpDatagram,
                        0 => {
                            return Err(NetError::Framing(
                                "ALPN_STREAM preamble mode=0 must be omitted for TcpStream"
                                    .to_owned(),
                            ));
                        }
                        other => {
                            return Err(NetError::Framing(format!(
                                "unsupported ALPN_STREAM preamble mode {other}"
                            )));
                        }
                    },
                };
                (StreamBindTarget::Named(service), mode)
            }
            (None, Some(raw_tok)) => {
                if raw_mode.is_some() {
                    return Err(NetError::Framing(
                        "ALPN_STREAM preamble key 4 (mode) is forbidden alongside key 3 (ephemeral_token)"
                            .to_owned(),
                    ));
                }
                let bytes = expect_bytes(raw_tok)?;
                let exact: [u8; EPHEMERAL_STREAM_TOKEN_LEN] = bytes.try_into().map_err(|_| {
                    NetError::Framing(format!(
                        "ALPN_STREAM preamble ephemeral_token must be exact {EPHEMERAL_STREAM_TOKEN_LEN} bytes, got {}",
                        bytes.len()
                    ))
                })?;
                (
                    StreamBindTarget::Ephemeral(EphemeralStreamToken::from_bytes(exact)),
                    StreamBindMode::TcpStream,
                )
            }
            (Some(_), Some(_)) => {
                return Err(NetError::Framing(
                    "ALPN_STREAM preamble must not specify both key 1 (service) and key 3 (ephemeral_token)"
                        .to_owned(),
                ));
            }
            (None, None) => {
                return Err(NetError::Framing(
                    "ALPN_STREAM preamble must specify either key 1 (service) or key 3 (ephemeral_token)"
                        .to_owned(),
                ));
            }
        };

        Ok(Self {
            target,
            gossip_entries_cbor,
            mode,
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

/// Opens a 1-shot `ALPN_STREAM` control bi-stream on `conn`, sends a
/// [`StreamBindMode::UdpDatagram`] [`StreamBindPreamble`], finishes the send half, and
/// awaits the host's [`StreamBindAck`] within [`DEFAULT_PREAMBLE_READ_TIMEOUT`] (`5 s`).
pub async fn send_stream_udp_bind_control(
    conn: &Connection,
    preamble: &StreamBindPreamble,
) -> Result<StreamBindAck> {
    send_stream_udp_bind_control_with_timeout(conn, preamble, DEFAULT_PREAMBLE_READ_TIMEOUT).await
}

/// Like [`send_stream_udp_bind_control`], bounded by an explicit overall `timeout` covering
/// `open_bi`, preamble transmission, `finish`, and [`StreamBindAck`] read.
pub async fn send_stream_udp_bind_control_with_timeout(
    conn: &Connection,
    preamble: &StreamBindPreamble,
    timeout: Duration,
) -> Result<StreamBindAck> {
    if preamble.mode != StreamBindMode::UdpDatagram {
        return Err(NetError::Framing(
            "send_stream_udp_bind_control requires StreamBindMode::UdpDatagram".to_owned(),
        ));
    }
    preamble.to_wire_bytes()?;

    tokio::time::timeout(timeout, async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|err| {
            NetError::Connection(format!("ALPN_STREAM UDP bind open_bi failed: {err}"))
        })?;
        if let Err(err) = crate::direct::pin_send_stream_to_direct_path(conn, &send) {
            let _ = send.reset(iroh::endpoint::VarInt::from_u32(1));
            let _ = recv.stop(iroh::endpoint::VarInt::from_u32(1));
            return Err(err);
        }
        preamble.write_to(&mut send).await?;
        send.finish().map_err(|err| {
            NetError::Connection(format!("ALPN_STREAM UDP bind finish failed: {err}"))
        })?;
        StreamBindAck::read_from_inner(&mut recv).await
    })
    .await
    .map_err(|_| {
        NetError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "ALPN_STREAM UDP bind control timed out",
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
                .service(),
            Some("svc")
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

    #[tokio::test]
    async fn udp_datagram_mode_canonical_encoding_and_fail_closed_rejections() {
        // 1. TcpStream omits key 4 completely on the wire; UdpDatagram encodes key 4 = 1.
        let tcp = StreamBindPreamble::new("valheim").unwrap();
        let tcp_wire = tcp.to_wire_bytes().unwrap();
        let tcp_val = decode_canonical_value_int_keys(&tcp_wire[STREAM_FRAME_HEADER_LEN..]).unwrap();
        let tcp_map = tcp_val.as_map().expect("CBOR map");
        assert!(
            !tcp_map
                .iter()
                .any(|(k, _)| k.as_integer().and_then(|i| u64::try_from(i).ok()) == Some(4)),
            "TcpStream preamble must omit CBOR key 4"
        );

        let udp = StreamBindPreamble::with_gossip_and_mode(
            "valheim",
            vec![vec![0xDE, 0xAD]],
            StreamBindMode::UdpDatagram,
        )
        .unwrap();
        let udp_wire = udp.to_wire_bytes().unwrap();
        let decoded_udp = StreamBindPreamble::from_wire_bytes(&udp_wire).unwrap();
        assert_eq!(decoded_udp, udp);
        assert_eq!(decoded_udp.mode, StreamBindMode::UdpDatagram);

        // 2. Explicit mode = 0 and unsupported mode values (!= 1) fail closed!
        for bad_mode in [0u64, 2, 3, 255] {
            let mut m = CborMapBuilder::new();
            m.insert(PREAMBLE_KEY_SERVICE, cbor_text("valheim"));
            m.insert(PREAMBLE_KEY_MODE, cbor_u64(bad_mode));
            let cbor = encode_canonical_value_int_keys(&m.build()).unwrap();
            let mut wire = Vec::new();
            wire.extend_from_slice(STREAM_BIND_MAGIC);
            wire.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
            wire.extend_from_slice(&cbor);
            assert!(
                StreamBindPreamble::from_wire_bytes(&wire).is_err(),
                "explicit preamble mode={bad_mode} must fail closed"
            );
        }

        // 3. Key 1 + Key 3 together rejected (both with and without Key 4)!
        for include_mode in [false, true] {
            let mut m = CborMapBuilder::new();
            m.insert(PREAMBLE_KEY_SERVICE, cbor_text("valheim"));
            m.insert(PREAMBLE_KEY_EPHEMERAL_TOKEN, cbor_bytes([0xAAu8; 32]));
            if include_mode {
                m.insert(PREAMBLE_KEY_MODE, cbor_u64(PREAMBLE_MODE_UDP_DATAGRAM));
            }
            let cbor = encode_canonical_value_int_keys(&m.build()).unwrap();
            let mut wire = Vec::new();
            wire.extend_from_slice(STREAM_BIND_MAGIC);
            wire.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
            wire.extend_from_slice(&cbor);
            assert!(
                StreamBindPreamble::from_wire_bytes(&wire).is_err(),
                "key 1 + key 3 (include_mode={include_mode}) must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn ephemeral_token_preamble_xor_length_mode_debug_and_round_trip() {
        let tok_a = EphemeralStreamToken::from_bytes([0x1Au8; 32]);
        let tok_a_dup = EphemeralStreamToken::from_bytes([0x1Au8; 32]);
        let tok_b = EphemeralStreamToken::from_bytes([0x2Bu8; 32]);

        // Constant-time equality & redacted Debug.
        assert!(bool::from(tok_a.ct_eq(&tok_a_dup)));
        assert!(!bool::from(tok_a.ct_eq(&tok_b)));
        assert_eq!(tok_a, tok_a_dup);
        assert_ne!(tok_a, tok_b);
        let dbg = format!("{tok_a:?}");
        assert_eq!(dbg, "EphemeralStreamToken([REDACTED])");
        assert!(!dbg.contains("1a1a"));

        // Hex round-trip + invalid hex rejection + lookup_id determinism & domain separation.
        let hex_a = tok_a.to_hex();
        assert_eq!(hex_a.len(), 64);
        assert_eq!(EphemeralStreamToken::from_hex(&hex_a).unwrap(), tok_a);
        assert!(EphemeralStreamToken::from_hex("abcd").is_err());
        assert!(EphemeralStreamToken::from_hex(&"zz".repeat(32)).is_err());
        assert_eq!(tok_a.lookup_id(), tok_a_dup.lookup_id());
        assert_ne!(tok_a.lookup_id(), tok_b.lookup_id());
        assert_ne!(tok_a.lookup_id(), *tok_a.as_bytes());

        // OS CSPRNG generation produces distinct non-zero tokens.
        let gen1 = EphemeralStreamToken::generate().unwrap();
        let gen2 = EphemeralStreamToken::generate().unwrap();
        assert_ne!(gen1, gen2);

        // Canonical CBOR round-trip with and without gossip; omits key 1 and key 4.
        let p_min = StreamBindPreamble::new_ephemeral(tok_a.clone());
        assert_eq!(p_min.service(), None);
        assert_eq!(p_min.ephemeral_token(), Some(&tok_a));
        let wire_min = p_min.to_wire_bytes().unwrap();
        let decoded_min = StreamBindPreamble::read_from(&mut wire_min.as_slice())
            .await
            .unwrap();
        assert_eq!(decoded_min, p_min);
        let val_min =
            decode_canonical_value_int_keys(&wire_min[STREAM_FRAME_HEADER_LEN..]).unwrap();
        let keys_min: Vec<u64> = val_min
            .as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| u64::try_from(k.as_integer().unwrap()).unwrap())
            .collect();
        assert_eq!(keys_min, vec![PREAMBLE_KEY_EPHEMERAL_TOKEN]);

        let p_gossip =
            StreamBindPreamble::new_ephemeral_with_gossip(tok_b.clone(), vec![vec![0xCA, 0xFE]])
                .unwrap();
        let wire_gossip = p_gossip.to_wire_bytes().unwrap();
        assert_eq!(
            StreamBindPreamble::from_wire_bytes(&wire_gossip).unwrap(),
            p_gossip
        );

        // Encoding Ephemeral + UdpDatagram fails closed.
        let illegal_encode = StreamBindPreamble {
            target: StreamBindTarget::Ephemeral(tok_a.clone()),
            gossip_entries_cbor: Vec::new(),
            mode: StreamBindMode::UdpDatagram,
        };
        assert!(matches!(
            illegal_encode.to_wire_bytes(),
            Err(NetError::Framing(_))
        ));

        let build_frame = |map: CborMapBuilder| -> Vec<u8> {
            let cbor = encode_canonical_value_int_keys(&map.build()).unwrap();
            let mut wire = Vec::new();
            wire.extend_from_slice(STREAM_BIND_MAGIC);
            wire.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
            wire.extend_from_slice(&cbor);
            wire
        };

        // Neither Key 1 nor Key 3 present -> fails closed.
        let mut empty_map = CborMapBuilder::new();
        empty_map.insert(PREAMBLE_KEY_GOSSIP_ENTRIES, Value::Array(vec![cbor_bytes([1u8])]));
        assert!(StreamBindPreamble::from_wire_bytes(&build_frame(empty_map)).is_err());

        // Key 3 with wrong byte lengths (0, 31, 33) or wrong CBOR type (tstr) -> fails closed.
        for bad_len in [0usize, 1, 31, 33, 64] {
            let mut m = CborMapBuilder::new();
            m.insert(PREAMBLE_KEY_EPHEMERAL_TOKEN, cbor_bytes(vec![0x42u8; bad_len]));
            assert!(
                StreamBindPreamble::from_wire_bytes(&build_frame(m)).is_err(),
                "ephemeral_token length {bad_len} must fail closed"
            );
        }
        let mut wrong_type = CborMapBuilder::new();
        wrong_type.insert(PREAMBLE_KEY_EPHEMERAL_TOKEN, cbor_text("a".repeat(32)));
        assert!(StreamBindPreamble::from_wire_bytes(&build_frame(wrong_type)).is_err());

        // Key 3 + Key 4 (mode = 0 or mode = 1) -> fails closed!
        for mode_val in [0u64, PREAMBLE_MODE_UDP_DATAGRAM, 2] {
            let mut m = CborMapBuilder::new();
            m.insert(PREAMBLE_KEY_EPHEMERAL_TOKEN, cbor_bytes([0x77u8; 32]));
            m.insert(PREAMBLE_KEY_MODE, cbor_u64(mode_val));
            assert!(
                StreamBindPreamble::from_wire_bytes(&build_frame(m)).is_err(),
                "key 3 + key 4 (mode={mode_val}) must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn send_stream_udp_bind_control_times_out_when_host_stalls_without_ack() {
        use crate::ALPN_STREAM;
        use crate::endpoint::{ManagedPenEndpoint, PenEndpointConfig};

        crate::ensure_crypto_provider();
        let pen_id = [0x55u8; 32];

        let mut host_cfg = PenEndpointConfig::new(pen_id, [0x11u8; 32], Vec::new());
        host_cfg.allow_relay_disabled = true;
        host_cfg.https_probes = false;
        host_cfg.alpns = vec![ALPN_STREAM.to_vec()];
        host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let host_ep = ManagedPenEndpoint::bind(host_cfg).await.expect("bind host");

        let mut cli_cfg = PenEndpointConfig::new(pen_id, [0x22u8; 32], Vec::new());
        cli_cfg.allow_relay_disabled = true;
        cli_cfg.https_probes = false;
        cli_cfg.alpns = Vec::new();
        cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let cli_ep = ManagedPenEndpoint::bind(cli_cfg)
            .await
            .expect("bind client");

        let host_bg = host_ep.clone();
        let host_task = tokio::spawn(async move {
            let incoming = host_bg.endpoint().accept().await.expect("incoming");
            let conn = incoming.await.expect("accept conn");
            let (_send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            let _ = StreamBindPreamble::read_from(&mut recv).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let cli_conn = cli_ep
            .endpoint()
            .connect(host_ep.local_addr().to_iroh_addr().unwrap(), ALPN_STREAM)
            .await
            .expect("connect ALPN_STREAM");

        // Reject TcpStream preamble passed to UDP bind helper.
        assert!(
            send_stream_udp_bind_control_with_timeout(
                &cli_conn,
                &StreamBindPreamble::new("valheim").unwrap(),
                Duration::from_millis(100),
            )
            .await
            .is_err()
        );

        let start = std::time::Instant::now();
        let err = send_stream_udp_bind_control_with_timeout(
            &cli_conn,
            &StreamBindPreamble::new_udp("valheim").unwrap(),
            Duration::from_millis(120),
        )
        .await
        .expect_err("stalled UDP stream bind control must time out");
        assert!(
            matches!(err, NetError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::TimedOut),
            "expected TimedOut error, got {err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "bind control timeout took too long: {:?}",
            start.elapsed()
        );

        host_task.abort();
        cli_ep.shutdown().await;
        host_ep.shutdown().await;
    }
}
