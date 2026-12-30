//! Canonical binary stream preambles shared between `hogman-cli` and `hogman-hostd`.
//!
//! Wire formats:
//! - `ALPN_WEB` [`WebStreamPreamble`]:
//!   `b"HGM2" || u16_be(fqdn_len) || fqdn_utf8 || u16_be(gossip_count) || [u32_be(entry_len) || entry_cbor]...`
//!   Sent at the head of every `ALPN_WEB` bi-stream before the raw TLS `ClientHello`.
//! - `ALPN_STREAM` [`StreamBindPreamble`] / [`StreamBindAck`] (re-exported from `stream::preamble`):
//!   `b"HGMS" || u16_be(cbor_len) || canonical_cbor_map` (`TcpStream` and `UdpDatagram` bind modes).

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{NetError, Result};

/// 4-byte framing magic for explicit `ALPN_WEB` stream target preambles.
pub const WEB_STREAM_PREAMBLE_MAGIC: &[u8; 4] = b"HGM2";

/// Maximum share FQDN length accepted in a stream preamble (RFC 1035).
pub const MAX_PREAMBLE_FQDN_LEN: usize = 253;

/// Maximum gossip entries accepted in one `ALPN_WEB` stream preamble.
pub const MAX_PREAMBLE_GOSSIP_COUNT: usize = 64;

/// Maximum single gossip entry byte length in a stream preamble (256 KiB).
pub const MAX_PREAMBLE_GOSSIP_ENTRY_BYTES: usize = 256 * 1024;

/// Maximum cumulative wire bytes accepted in one `ALPN_WEB` stream preamble (512 KiB).
pub const MAX_PREAMBLE_TOTAL_BYTES: usize = 512 * 1024;

/// Default read timeout for stream preambles (5 seconds).
pub const DEFAULT_PREAMBLE_READ_TIMEOUT: Duration = Duration::from_secs(5);

pub use crate::stream::preamble::{
    EPHEMERAL_STREAM_TOKEN_LEN, EPHEMERAL_STREAM_TOKEN_LOOKUP_CONTEXT, EphemeralStreamToken,
    MAX_STREAM_ACK_BYTES, MAX_STREAM_ACK_CBOR_BYTES, MAX_STREAM_PREAMBLE_BYTES,
    MAX_STREAM_PREAMBLE_CBOR_BYTES, MAX_STREAM_PREAMBLE_GOSSIP_COUNT, MAX_STREAM_SERVICE_SLUG_LEN,
    MIN_STREAM_SERVICE_SLUG_LEN, STREAM_BIND_ACK_MAGIC, STREAM_BIND_MAGIC, StreamBindAck,
    StreamBindMode, StreamBindPreamble, StreamBindStatus, StreamBindTarget, exchange_stream_bind,
    exchange_stream_bind_with_timeout, send_stream_udp_bind_control,
    send_stream_udp_bind_control_with_timeout, validate_stream_service_slug,
};

/// Decoded `ALPN_WEB` stream target preamble sent before the TLS `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebStreamPreamble {
    pub target_fqdn: String,
    pub gossip_entries_cbor: Vec<Vec<u8>>,
}

impl WebStreamPreamble {
    /// Creates a preamble carrying `target_fqdn` and no gossip entries.
    pub fn new(target_fqdn: impl Into<String>) -> Self {
        Self {
            target_fqdn: target_fqdn.into(),
            gossip_entries_cbor: Vec::new(),
        }
    }

    /// Writes a canonical binary `ALPN_WEB` stream target preamble.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let fqdn_bytes = self.target_fqdn.as_bytes();
        if fqdn_bytes.is_empty() || fqdn_bytes.len() > MAX_PREAMBLE_FQDN_LEN {
            return Err(NetError::Framing(
                "preamble target_fqdn length out of bounds".to_owned(),
            ));
        }
        if self.gossip_entries_cbor.len() > MAX_PREAMBLE_GOSSIP_COUNT {
            return Err(NetError::Framing(
                "preamble gossip count exceeds limit".to_owned(),
            ));
        }
        let mut total_bytes: usize = 4 + 2 + fqdn_bytes.len() + 2;
        for entry in &self.gossip_entries_cbor {
            if entry.is_empty() || entry.len() > MAX_PREAMBLE_GOSSIP_ENTRY_BYTES {
                return Err(NetError::Framing(format!(
                    "preamble gossip entry length {} out of bounds",
                    entry.len()
                )));
            }
            total_bytes = total_bytes
                .checked_add(4)
                .and_then(|n| n.checked_add(entry.len()))
                .ok_or_else(|| NetError::Framing("preamble total length overflow".to_owned()))?;
            if total_bytes > MAX_PREAMBLE_TOTAL_BYTES {
                return Err(NetError::Framing(format!(
                    "preamble total bytes {total_bytes} exceeds budget {MAX_PREAMBLE_TOTAL_BYTES}"
                )));
            }
        }
        writer.write_all(WEB_STREAM_PREAMBLE_MAGIC).await?;
        writer
            .write_all(&(fqdn_bytes.len() as u16).to_be_bytes())
            .await?;
        writer.write_all(fqdn_bytes).await?;
        writer
            .write_all(&(self.gossip_entries_cbor.len() as u16).to_be_bytes())
            .await?;
        for entry in &self.gossip_entries_cbor {
            let len = u32::try_from(entry.len())
                .map_err(|_| NetError::Framing("gossip entry too large".to_owned()))?;
            writer.write_all(&len.to_be_bytes()).await?;
            writer.write_all(entry).await?;
        }
        writer.flush().await?;
        Ok(())
    }

    /// Reads and validates a binary `ALPN_WEB` stream target preamble using
    /// [`DEFAULT_PREAMBLE_READ_TIMEOUT`] (5 seconds).
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        Self::read_from_with_timeout(reader, DEFAULT_PREAMBLE_READ_TIMEOUT).await
    }

    /// Reads and validates a binary `ALPN_WEB` stream target preamble with an explicit
    /// read timeout, cumulative byte budget (`MAX_PREAMBLE_TOTAL_BYTES`), and incremental
    /// bounded allocation to prevent OOM attacks from oversized length prefixes.
    pub async fn read_from_with_timeout<R: AsyncRead + Unpin>(
        reader: &mut R,
        timeout: Duration,
    ) -> Result<Self> {
        tokio::time::timeout(timeout, Self::read_from_inner(reader))
            .await
            .map_err(|_| {
                NetError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "ALPN_WEB stream preamble read timed out",
                ))
            })?
    }

    async fn read_from_inner<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).await?;
        if &magic != WEB_STREAM_PREAMBLE_MAGIC {
            return Err(NetError::Framing(
                "invalid ALPN_WEB stream preamble magic".to_owned(),
            ));
        }

        let mut fqdn_len_buf = [0u8; 2];
        reader.read_exact(&mut fqdn_len_buf).await?;
        let fqdn_len = u16::from_be_bytes(fqdn_len_buf) as usize;
        if fqdn_len == 0 || fqdn_len > MAX_PREAMBLE_FQDN_LEN {
            return Err(NetError::Framing(format!(
                "invalid preamble target_fqdn length {fqdn_len}"
            )));
        }
        let mut fqdn_buf = vec![0u8; fqdn_len];
        reader.read_exact(&mut fqdn_buf).await?;
        let target_fqdn = String::from_utf8(fqdn_buf)
            .map_err(|_| NetError::Framing("preamble target_fqdn is not UTF-8".to_owned()))?;

        let mut count_buf = [0u8; 2];
        reader.read_exact(&mut count_buf).await?;
        let count = u16::from_be_bytes(count_buf) as usize;
        if count > MAX_PREAMBLE_GOSSIP_COUNT {
            return Err(NetError::Framing(format!(
                "preamble gossip count {count} exceeds limit {MAX_PREAMBLE_GOSSIP_COUNT}"
            )));
        }

        let mut total_bytes: usize = 4 + 2 + fqdn_len + 2;
        let mut gossip_entries_cbor = Vec::with_capacity(count.min(16));
        for _ in 0..count {
            let mut elen_buf = [0u8; 4];
            reader.read_exact(&mut elen_buf).await?;
            let elen = u32::from_be_bytes(elen_buf) as usize;
            if elen == 0 || elen > MAX_PREAMBLE_GOSSIP_ENTRY_BYTES {
                return Err(NetError::Framing(format!(
                    "preamble gossip entry length {elen} out of bounds"
                )));
            }
            total_bytes = total_bytes
                .checked_add(4)
                .and_then(|n| n.checked_add(elen))
                .ok_or_else(|| NetError::Framing("preamble total length overflow".to_owned()))?;
            if total_bytes > MAX_PREAMBLE_TOTAL_BYTES {
                return Err(NetError::Framing(format!(
                    "preamble total bytes {total_bytes} exceeds budget {MAX_PREAMBLE_TOTAL_BYTES}"
                )));
            }
            // Read incrementally via AsyncReadExt::take with small initial capacity so an
            // untrusted peer declaring a huge length followed by EOF cannot force an upfront
            // 256 KiB heap allocation.
            let mut ebuf = Vec::with_capacity(elen.min(4096));
            let n = (&mut *reader)
                .take(elen as u64)
                .read_to_end(&mut ebuf)
                .await?;
            if n != elen {
                return Err(NetError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("truncated preamble gossip entry: expected {elen} bytes, got {n}"),
                )));
            }
            gossip_entries_cbor.push(ebuf);
        }

        Ok(Self {
            target_fqdn,
            gossip_entries_cbor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn web_stream_preamble_round_trip_with_gossip() {
        let orig = WebStreamPreamble {
            target_fqdn: "app--eng--myfarm.hogmanpens.example".to_owned(),
            gossip_entries_cbor: vec![vec![0xA1, 0x01, 0x02], vec![0xDE, 0xAD, 0xBE, 0xEF]],
        };
        let mut buf = Vec::new();
        orig.write_to(&mut buf).await.unwrap();
        assert_eq!(&buf[..4], b"HGM2");

        let mut slice = buf.as_slice();
        let decoded = WebStreamPreamble::read_from(&mut slice).await.unwrap();
        assert_eq!(decoded, orig);
        assert!(slice.is_empty());
    }

    #[tokio::test]
    async fn redteam_a_m7_web_preamble_cumulative_budget_truncated_and_timeout() {
        // 1. Cumulative byte budget (> 512 KiB across 3 x 200 KiB entries) rejected immediately!
        let mut wire = Vec::new();
        wire.extend_from_slice(WEB_STREAM_PREAMBLE_MAGIC);
        wire.extend_from_slice(&(11u16).to_be_bytes());
        wire.extend_from_slice(b"a.example.x");
        wire.extend_from_slice(&(3u16).to_be_bytes());
        for _ in 0..3 {
            let chunk_len: u32 = 200 * 1024;
            wire.extend_from_slice(&chunk_len.to_be_bytes());
            wire.extend(std::iter::repeat_n(0x42u8, chunk_len as usize));
        }
        let mut slice = wire.as_slice();
        assert!(matches!(
            WebStreamPreamble::read_from(&mut slice).await,
            Err(NetError::Framing(_))
        ));

        // 2. Declared 256 KiB entry followed by immediate EOF (no OOM upfront alloc) -> UnexpectedEof!
        let mut truncated = Vec::new();
        truncated.extend_from_slice(WEB_STREAM_PREAMBLE_MAGIC);
        truncated.extend_from_slice(&(11u16).to_be_bytes());
        truncated.extend_from_slice(b"a.example.x");
        truncated.extend_from_slice(&(1u16).to_be_bytes());
        truncated.extend_from_slice(&(MAX_PREAMBLE_GOSSIP_ENTRY_BYTES as u32).to_be_bytes());
        truncated.extend_from_slice(b"short");
        let mut tslice = truncated.as_slice();
        let err = WebStreamPreamble::read_from(&mut tslice).await.unwrap_err();
        assert!(matches!(
            err,
            NetError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::UnexpectedEof
        ));

        // 3. Slow/stalled peer times out promptly under read_from_with_timeout!
        let (_writer, mut reader) = tokio::io::duplex(64);
        let err = WebStreamPreamble::read_from_with_timeout(&mut reader, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            NetError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::TimedOut
        ));
    }
}
