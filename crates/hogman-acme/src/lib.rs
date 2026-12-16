//! Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs`):
//! single-SAN certificates, Let's Encrypt primary with lazy Google Trust
//! Services EAB failover, directory-checked ARI `replaces`, and atomic
//! certificate storage with NFS/SMB lockfile fallback.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Supported ACME certificate authorities in failover order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeProvider {
    LetsEncrypt,
    GoogleTrustServices,
}

/// Top-level error type for `hogman-acme`.
#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("ACME protocol error: {0}")]
    Protocol(String),

    #[error("DNS-01 challenge publication failed: {0}")]
    DnsChallenge(String),

    #[error("certificate storage error: {0}")]
    Storage(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, AcmeError>;
