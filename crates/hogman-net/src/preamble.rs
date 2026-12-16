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
        writer.write_all(WEB_STREAM_PREAMBLE_MAGIC).await?;
        writer
            .write_all(&(fqdn_bytes.len() as u16).to_be_bytes())
            .await?;
        writer.write_all(fqdn_bytes).await?;
        writer
            .write_all(&(self.gossip_entries_cbor.len() as u16).to_be_bytes())
            .await?;
        for entry in &self.gossip_entries_cbor {
            if entry.is_empty() || entry.len() > MAX_PREAMBLE_GOSSIP_ENTRY_BYTES {
                return Err(NetError::Framing(format!(
                    "preamble gossip entry length {} out of bounds",
                    entry.len()
                )));
            }
            let len = u32::try_from(entry.len())
                .map_err(|_| NetError::Framing("gossip entry too large".to_owned()))?;
            writer.write_all(&len.to_be_bytes()).await?;
            writer.write_all(entry).await?;
        }
        writer.flush().await?;
        Ok(())
    }

    /// Reads and validates a binary `ALPN_WEB` stream target preamble.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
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

        let mut gossip_entries_cbor = Vec::with_capacity(count);
        for _ in 0..count {
            let mut elen_buf = [0u8; 4];
            reader.read_exact(&mut elen_buf).await?;
            let elen = u32::from_be_bytes(elen_buf) as usize;
            if elen == 0 || elen > MAX_PREAMBLE_GOSSIP_ENTRY_BYTES {
                return Err(NetError::Framing(format!(
                    "preamble gossip entry length {elen} out of bounds"
                )));
            }
            let mut ebuf = vec![0u8; elen];
            reader.read_exact(&mut ebuf).await?;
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

    /// Reads and validates `b"HGMG" || u16_be(len) || fqdn_utf8`.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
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
/// and awaits the host's 1-byte [`GameBindStatus`] authorization ack (`0x00` = authorized).
pub async fn send_game_bind_control(conn: &Connection, share_fqdn: &str) -> Result<()> {
    let preamble = GameBindPreamble::new(share_fqdn);
    if preamble.share_fqdn.is_empty() || preamble.share_fqdn.len() > MAX_PREAMBLE_FQDN_LEN {
        return Err(NetError::Framing("invalid game share FQDN".to_owned()));
    }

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
        assert!(GameBindPreamble::read_from(&mut bad.as_slice()).await.is_err());
    }
}
