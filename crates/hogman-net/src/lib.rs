//! Transport abstraction layer over `iroh` and `noq` for Hogman V2:
//! lazy per-active-pen `iroh::Endpoint` lifecycle, authenticated loopback
//! `CONNECT`-only corporate proxy forwarder, authoritative relay-URL sync,
//! and dedicated `ALPN_GAME` direct-only barrier + 6-byte UDP framer.

#![forbid(unsafe_code)]

use std::sync::Once;
use thiserror::Error;

pub use hogman_dag::{ALPN_GAME, ALPN_WEB, PROTOCOL_VERSION};

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Fixed 6-byte UDP fragment header: `[u32 msg_id][u8 idx][u8 total]`.
pub const UDP_FRAME_HEADER_LEN: usize = 6;

/// Maximum fragment count per app-level UDP datagram (`<= 18 KiB`).
pub const UDP_FRAME_MAX_FRAGMENTS: u8 = 16;

/// Upper bound on payload bytes per UDP fragment (`min(mds - 6, 1140)`).
pub const UDP_FRAME_MAX_CHUNK: usize = 1140;

/// Top-level transport error type for `hogman-net`.
#[derive(Debug, Error)]
pub enum NetError {
    #[error("direct-only path barrier timed out (zero game bytes relayed)")]
    DirectPathRequired,

    #[error("relay policy rejected configuration: {0}")]
    RelayPolicy(String),

    #[error("proxy forwarder error: {0}")]
    Proxy(String),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, NetError>;

/// Ensures `rustls` has the process-wide `aws-lc-rs` crypto provider installed.
pub fn ensure_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}
