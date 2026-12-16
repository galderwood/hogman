//! Single-instance payload-blind Hogman V2 registry with a `GroupID`-partitioned
//! SQLite schema: linear Layer-0 log serializer (`seq == current + 1`), 30-day
//! retention from `superseded_at` for `RotateOwner` rollback, `1.15 KB` per-device
//! `GMK` wrap store, out-of-line Checkpoint blobs, overwritten `RevocationAck` rows,
//! 2-step `submit_token` invites, SSE watch stream, sequenced relay ACL pushes,
//! `ns1` `revoke-host` hook, and role-scoped pinned TLS 1.3 mTLS internal HTTP JSON API.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Once;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use hogman_dag::EntryHash;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod api;
pub mod billing;
pub mod internal_api;
pub mod relay_sync;
pub mod store;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Retention window (days) for superseded log entries, wrap blobs, and checkpoints
/// supporting `RotateOwner` theft rollback.
pub const ROLLBACK_RETENTION_DAYS: u64 = 30;

/// Retention window in seconds (`30 * 86_400`).
pub const ROLLBACK_RETENTION_SECS: i64 = (ROLLBACK_RETENTION_DAYS as i64) * 86_400;

/// Default maximum active devices allowed for new `AddDevice` admissions on Free pens.
/// Paid→Free downgrades grandfather existing devices above this cap without kicking them,
/// while blocking new `AddDevice` operations until count drops below the cap.
pub const DEFAULT_FREE_MAX_DEVICES: usize = 16;

/// Pen billing plan tier enforced by `hogman-registry` and surfaced to `ns1` and clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanTier {
    Free,
    Paid,
    Work,
}

impl PlanTier {
    /// Canonical lowercase wire name (`"free"`, `"paid"`, or `"work"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Paid => "paid",
            Self::Work => "work",
        }
    }

    /// Parses a strict canonical lowercase tier string.
    pub fn parse_strict(raw: &str) -> Result<Self> {
        match raw {
            "free" => Ok(Self::Free),
            "paid" => Ok(Self::Paid),
            "work" => Ok(Self::Work),
            other => Err(RegistryError::BadRequest(format!(
                "invalid plan tier {other:?} (want free, paid, or work)"
            ))),
        }
    }

    /// Returns `true` for Paid or Work tiers (full relay fleet + higher ACME/device caps).
    #[inline]
    pub const fn is_paid(self) -> bool {
        matches!(self, Self::Paid | Self::Work)
    }
}

impl fmt::Display for PlanTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level error type for `hogman-registry`.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("sequence conflict: expected {expected}, got {got}")]
    SequenceConflict {
        expected: u64,
        got: u64,
        head_seq: u64,
        head_hash: EntryHash,
        owner_epoch: u64,
    },

    #[error("pen already exists")]
    PenAlreadyExists,

    #[error("pen not found")]
    PenNotFound,

    #[error("pen is frozen pending RotateOwner (equivocation at seq {equiv_seq:?})")]
    PenFrozen { equiv_seq: Option<u64> },

    #[error("equivocation detected at seq {equiv_seq} in owner_epoch {owner_epoch}; pen frozen")]
    EquivocationFrozen {
        owner_epoch: u64,
        equiv_seq: u64,
        relay_delta: Box<store::RelayAclDelta>,
        ns1_notice: Box<store::Ns1RevokeNotice>,
    },

    #[error("free plan active device cap ({cap}) reached; upgrade or remove devices first")]
    PlanLimitExceeded { cap: usize, active: usize },

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("too many requests: {0}")]
    TooManyRequests(String),

    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("billing verification error: {0}")]
    Billing(String),

    #[error("TLS/mTLS configuration error: {0}")]
    Tls(String),

    #[error("downstream sync error: {0}")]
    Sync(String),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, RegistryError>;

/// Ensures `rustls` has the process-wide `aws-lc-rs` crypto provider installed.
pub fn ensure_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Returns the current Unix timestamp in whole seconds.
pub fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Computes the 32-byte SHA-256 digest of `bytes` using `aws-lc-rs`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes the 64-char lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256_bytes(bytes))
}

/// Decodes a strictly lowercase fixed-length hex string of exact byte length `N`.
pub fn decode_lower_hex_fixed<const N: usize>(raw: &str, field: &str) -> Result<[u8; N]> {
    if raw.len() != N * 2 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(RegistryError::BadRequest(format!(
            "{field} must be exactly {} lowercase hex characters",
            N * 2
        )));
    }
    let decoded = hex::decode(raw)
        .map_err(|err| RegistryError::BadRequest(format!("invalid hex in {field}: {err}")))?;
    decoded
        .try_into()
        .map_err(|_| RegistryError::BadRequest(format!("{field} must decode to {N} bytes")))
}
