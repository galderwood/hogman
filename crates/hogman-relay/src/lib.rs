//! Zero-fork Hogman V2 relay built directly on `iroh-relay`'s public
//! `RelayedStream<S>`, `handshake::serverside_url_bound`, and `PingTracker`
//! with per-`GroupID` routing isolation, V3-only `EndpointId` auth against an
//! `ArcSwap` registry-fed ACL table, atomic 1-WS-per-peer replacement,
//! per-device/per-pen rate limits, and a standalone `noq` QAD `:7842` listener.

#![forbid(unsafe_code)]

use std::sync::Once;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod acl;
pub mod metrics;
pub mod qad;
pub mod router;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default UDP port for the standalone `noq` QUIC Address Discovery (QAD) listener.
pub const DEFAULT_QAD_PORT: u16 = 7842;

/// Minimum relay protocol version enforced (`iroh_relay::http::ProtocolVersion::V3`).
pub const MIN_RELAY_PROTOCOL_VERSION: u8 = 3;

/// 32-byte opaque pen identifier (`GroupID`).
pub type GroupId = [u8; 32];

/// 32-byte raw Ed25519 peer public key (`EndpointId`).
pub type PeerId = [u8; 32];

/// Billing plan tier controlling connection reservation and relay rate limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanTier {
    Free,
    Paid,
}

/// Top-level error type for `hogman-relay`.
#[derive(Debug, Error)]
pub enum RelayError {
    #[error("relay protocol version < V3 rejected")]
    UnsupportedProtocolVersion,

    #[error("peer not authorized by registry ACL")]
    UnauthorizedPeer,

    #[error("invalid relay configuration: {0}")]
    Config(String),

    #[error("ACL error: {0}")]
    Acl(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("QAD listener error: {0}")]
    Qad(String),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, RelayError>;

/// Ensures `rustls` has the process-wide `aws-lc-rs` crypto provider installed.
pub fn ensure_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}
