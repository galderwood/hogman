//! Single-instance payload-blind Hogman V2 registry with a `GroupID`-partitioned
//! SQLite schema: linear Layer-0 log serializer (`seq == current + 1`), 30-day
//! retention for `RotateOwner` rollback, `1.15 KB` per-device `GMK` wrap store,
//! out-of-line Checkpoint blobs, overwritten `RevocationAck` rows, sequenced
//! relay ACL push stream, and role-scoped pinned mTLS internal HTTP JSON API.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Retention window (days) for superseded log entries and wrap blobs to support
/// `RotateOwner` theft rollback.
pub const ROLLBACK_RETENTION_DAYS: u32 = 30;

/// Top-level error type for `hogman-registry`.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("sequence conflict: expected {expected}, got {got}")]
    SequenceConflict { expected: u64, got: u64 },

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, RegistryError>;
