//! Hogman V2 host daemon (`hogman-hostd`) library: RFC 9113 triple-lock
//! `:authority == Host == SNI == stream_target` enforcement, `Set-Cookie`
//! scope guard, local-only SSRF defenses, `cap-std` confined static folders,
//! instant per-`(peer, scope)` cancellation, and Direct-Only game barrier.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Top-level error type for `hogman-hostd`.
#[derive(Debug, Error)]
pub enum HostdError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("ACME error: {0}")]
    Acme(#[from] hogman_acme::AcmeError),

    #[error("transport error: {0}")]
    Net(#[from] hogman_net::NetError),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, HostdError>;
