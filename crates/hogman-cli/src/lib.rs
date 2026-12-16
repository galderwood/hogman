//! Hogman V2 desktop client library: blind `CONNECT` PQ SNI-pinning proxy,
//! direct `127.0.0.1` pairing-code Admin UI with pre-`hyper` `Cookie:` discard
//! filter, read-only Native Messaging host, game client, and diagnostics.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Top-level error type for `hogman-cli`.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("transport error: {0}")]
    Net(#[from] hogman_net::NetError),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CliError>;
