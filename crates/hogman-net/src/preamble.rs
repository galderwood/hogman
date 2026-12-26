//! Canonical binary stream preambles shared between `hogman-cli` and `hogman-hostd`.
//!
//! Wire formats:
//! - `ALPN_WEB` [`WebStreamPreamble`]:
//!   `b"HGM2" || u16_be(fqdn_len) || fqdn_utf8 || u16_be(gossip_count) || [u32_be(entry_len) || entry_cbor]...`
//!   Sent at the head of every `ALPN_WEB` bi-stream before the raw TLS `ClientHello`.
//! - `ALPN_GAME` [`GameBindPreamble`]:
//!   `b"HGMG" || u16_be(fqdn_len) || fqdn_utf8`
//!   Sent on the initial control bi-stream of every `ALPN_GAME` connection; the host
//!   replies with a 1-byte [`GameBindStatus`] (`0x00` authorized, `0x01` unknown share,
//!   `0x02` forbidden).

use std::time::Duration;

use iroh::endpoint::Connection;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{NetError, Result};

/// 4-byte framing magic for explicit `ALPN_WEB` stream target preambles.
pub const WEB_STREAM_PREAMBLE_MAGIC: &[u8; 4] = b"HGM2";

/// 4-byte framing magic for explicit `ALPN_GAME` share binding on the control stream.
pub const GAME_BIND_MAGIC: &[u8; 4] = b"HGMG";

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
    MAX_STREAM_ACK_BYTES, MAX_STREAM_ACK_CBOR_BYTES, MAX_STREAM_PREAMBLE_BYTES,
    MAX_STREAM_PREAMBLE_CBOR_BYTES, MAX_STREAM_PREAMBLE_GOSSIP_COUNT,
    MAX_STREAM_SERVICE_SLUG_LEN, MIN_STREAM_SERVICE_SLUG_LEN, STREAM_BIND_ACK_MAGIC,
    STREAM_BIND_MAGIC, StreamBindAck, StreamBindPreamble, StreamBindStatus, exchange_stream_bind,
    exchange_stream_bind_with_timeout, validate_stream_service_slug,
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

/// 1-byte authorization status returned by `hogman-hostd` on the `ALPN_GAME` bind stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GameBindStatus {
    Authorized = 0x00,
    UnknownShare = 0x01,
    Forbidden = 0x02,
}

impl GameBindStatus {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(Self::Authorized),
            0x01 => Some(Self::UnknownShare),
            0x02 => Some(Self::Forbidden),
            _ => None,
        }
    }
}

/// Decoded `ALPN_GAME` initial control-stream preamble binding a connection to one game share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameBindPreamble {
    pub share_fqdn: String,
}

impl GameBindPreamble {
    /// Creates a canonical lowercase `GameBindPreamble`.
    pub fn new(share_fqdn: impl AsRef<str>) -> Self {
        Self {
            share_fqdn: share_fqdn.as_ref().trim().to_ascii_lowercase(),
        }
    }

    /// Writes `b"HGMG" || u16_be(len) || fqdn_utf8`.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let normalized = self.share_fqdn.trim().to_ascii_lowercase();
        let fqdn_bytes = normalized.as_bytes();
        if fqdn_bytes.is_empty() || fqdn_bytes.len() > MAX_PREAMBLE_FQDN_LEN {
            return Err(NetError::Framing(
                "ALPN_GAME share_fqdn length out of bounds".to_owned(),
            ));
        }
        writer.write_all(GAME_BIND_MAGIC).await?;
        writer
            .write_all(&(fqdn_bytes.len() as u16).to_be_bytes())
            .await?;
        writer.write_all(fqdn_bytes).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Reads and validates `b"HGMG" || u16_be(len) || fqdn_utf8` with [`DEFAULT_PREAMBLE_READ_TIMEOUT`].
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        Self::read_from_with_timeout(reader, DEFAULT_PREAMBLE_READ_TIMEOUT).await
    }

    /// Reads and validates `b"HGMG" || u16_be(len) || fqdn_utf8` with an explicit timeout.
    pub async fn read_from_with_timeout<R: AsyncRead + Unpin>(
        reader: &mut R,
        timeout: Duration,
    ) -> Result<Self> {
        tokio::time::timeout(timeout, Self::read_from_inner(reader))
            .await
            .map_err(|_| {
                NetError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "ALPN_GAME bind preamble read timed out",
                ))
            })?
    }

    async fn read_from_inner<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).await?;
        if &magic != GAME_BIND_MAGIC {
            return Err(NetError::Framing(
                "invalid ALPN_GAME bind preamble magic".to_owned(),
            ));
        }
        let mut len_buf = [0u8; 2];
        reader.read_exact(&mut len_buf).await?;
        let fqdn_len = u16::from_be_bytes(len_buf) as usize;
        if fqdn_len == 0 || fqdn_len > MAX_PREAMBLE_FQDN_LEN {
            return Err(NetError::Framing(format!(
                "invalid ALPN_GAME share FQDN length {fqdn_len}"
            )));
        }
        let mut fqdn_buf = vec![0u8; fqdn_len];
        reader.read_exact(&mut fqdn_buf).await?;
        let fqdn = String::from_utf8(fqdn_buf)
            .map_err(|_| NetError::Framing("ALPN_GAME share FQDN is not UTF-8".to_owned()))?;
        Ok(Self {
            share_fqdn: fqdn.trim().to_ascii_lowercase(),
        })
    }
}

/// Opens the initial `ALPN_GAME` bind control bi-stream on `conn`, writes [`GameBindPreamble`],
/// and awaits the host's 1-byte [`GameBindStatus`] authorization ack (`0x00` = authorized),
/// bounded by [`DEFAULT_PREAMBLE_READ_TIMEOUT`].
pub async fn send_game_bind_control(conn: &Connection, share_fqdn: &str) -> Result<()> {
    send_game_bind_control_with_timeout(conn, share_fqdn, DEFAULT_PREAMBLE_READ_TIMEOUT).await
}

/// Like [`send_game_bind_control`], with an explicit overall timeout covering `open_bi`,
/// preamble transmission, and the 1-byte authorization status read.
pub async fn send_game_bind_control_with_timeout(
    conn: &Connection,
    share_fqdn: &str,
    timeout: Duration,
) -> Result<()> {
    let preamble = GameBindPreamble::new(share_fqdn);
    if preamble.share_fqdn.is_empty() || preamble.share_fqdn.len() > MAX_PREAMBLE_FQDN_LEN {
        return Err(NetError::Framing("invalid game share FQDN".to_owned()));
    }

    tokio::time::timeout(timeout, async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| NetError::Connection(format!("ALPN_GAME bind open_bi failed: {err}")))?;
        preamble.write_to(&mut send).await?;
        send.finish()
            .map_err(|err| NetError::Connection(format!("ALPN_GAME bind finish failed: {err}")))?;

        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await.map_err(|err| {
            NetError::Connection(format!("ALPN_GAME bind ack read failed: {err}"))
        })?;
        match GameBindStatus::from_byte(status[0]) {
            Some(GameBindStatus::Authorized) => Ok(()),
            Some(GameBindStatus::UnknownShare) => Err(NetError::Connection(format!(
                "remote host does not serve game share {:?}",
                preamble.share_fqdn
            ))),
            Some(GameBindStatus::Forbidden) => Err(NetError::Revoked {
                reason: format!("access denied to game share {:?}", preamble.share_fqdn),
            }),
            None => Err(NetError::Framing(format!(
                "unexpected ALPN_GAME bind status byte 0x{:02x}",
                status[0]
            ))),
        }
    })
    .await
    .map_err(|_| {
        NetError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "ALPN_GAME bind control timed out",
        ))
    })?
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
    async fn game_bind_preamble_round_trip_and_bad_magic_rejected() {
        let orig = GameBindPreamble::new("VALHEIM--MYFARM.HOGMANPENS.EXAMPLE");
        assert_eq!(orig.share_fqdn, "valheim--myfarm.hogmanpens.example");

        let mut buf = Vec::new();
        orig.write_to(&mut buf).await.unwrap();
        assert_eq!(&buf[..4], b"HGMG");

        let mut slice = buf.as_slice();
        let decoded = GameBindPreamble::read_from(&mut slice).await.unwrap();
        assert_eq!(decoded, orig);

        let bad = b"XXXX\x00\x04test";
        assert!(
            GameBindPreamble::read_from(&mut bad.as_slice())
                .await
                .is_err()
        );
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

    #[tokio::test]
    async fn send_game_bind_control_times_out_when_host_stalls_without_ack() {
        use crate::ALPN_GAME;
        use crate::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
        use crate::transport::PenTransport;

        crate::ensure_crypto_provider();
        let pen_id = [0x55u8; 32];

        let mut host_cfg = PenEndpointConfig::new(pen_id, [0x11u8; 32], Vec::new());
        host_cfg.allow_relay_disabled = true;
        host_cfg.https_probes = false;
        host_cfg.alpns = vec![ALPN_GAME.to_vec()];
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

        // Host accepts the QUIC connection and bi-stream, reads the preamble, then stalls
        // forever without sending the 1-byte GameBindStatus ack.
        let host_bg = host_ep.clone();
        let host_task = tokio::spawn(async move {
            let incoming = host_bg.endpoint().accept().await.expect("incoming");
            let conn = incoming.await.expect("accept conn");
            let (_send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            let _ = GameBindPreamble::read_from(&mut recv).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let cli_conn = cli_ep
            .endpoint()
            .connect(host_ep.local_addr().to_iroh_addr().unwrap(), ALPN_GAME)
            .await
            .expect("connect ALPN_GAME");

        let start = std::time::Instant::now();
        let err = send_game_bind_control_with_timeout(
            &cli_conn,
            "mc--mypen.pens.example",
            Duration::from_millis(120),
        )
        .await
        .expect_err("stalled game bind control must time out");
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
