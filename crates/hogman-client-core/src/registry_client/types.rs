//! Request, response, verified entry, and error types for `hogman-registry`.

use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, EntryHash, GroupId, SignedHostShares, SignedLogEntry,
    SignupAdmissionVoucher, WrappedGmk,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by [`super::RegistryClient`].
#[derive(Debug, Error)]
pub enum RegistryClientError {
    #[error("invalid registry URL or configuration: {0}")]
    Config(String),

    #[error("{0}")]
    Transport(String),

    #[error("registry returned HTTP {status}: {message}")]
    HttpStatus {
        status: u16,
        code: Option<String>,
        message: String,
    },

    #[error("registry protocol error: {0}")]
    Protocol(String),

    #[error("authority verification error: {0}")]
    Dag(#[from] hogman_dag::DagError),
}

impl RegistryClientError {
    /// Returns the HTTP status code if this error originated from a non-2xx registry response.
    #[inline]
    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::HttpStatus { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Returns `true` when the registry refused `DeletePen` with `409 Conflict` because a paid
    /// Stripe subscription is still active for the pen.
    #[inline]
    pub fn is_active_subscription_block(&self) -> bool {
        match self {
            Self::HttpStatus {
                status: 409,
                code,
                message,
            } => {
                if let Some(c) = code.as_deref() {
                    c.trim().eq_ignore_ascii_case("active_subscription")
                } else {
                    message.trim().eq_ignore_ascii_case("active_subscription")
                }
            }
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, RegistryClientError>;

/// Out-of-line `WrappedGmk` upload attached to `POST /v2/pens` or `POST /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrapUpload {
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub device_pubkey_hex: String,
    pub wrapped_gmk_cbor_hex: String,
}

impl WrapUpload {
    /// Constructs a [`WrapUpload`] from a [`WrappedGmk`] and its target coordinates.
    pub fn from_wrapped_gmk(
        owner_epoch: u64,
        gmk_epoch: u64,
        device_pubkey: &Ed25519PublicKey,
        wrapped: &WrappedGmk,
    ) -> Result<Self> {
        Ok(Self {
            owner_epoch,
            gmk_epoch,
            device_pubkey_hex: device_pubkey.to_hex(),
            wrapped_gmk_cbor_hex: hex::encode(wrapped.to_canonical_cbor()?),
        })
    }
}

/// Wire request body for `POST /v2/pens`.
#[derive(Debug, Clone, Serialize)]
pub(super) struct CreatePenRequest<'a> {
    pub(super) entry_cbor_hex: String,
    pub(super) wraps: &'a [WrapUpload],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) admission_voucher: Option<&'a SignupAdmissionVoucher>,
}

/// Wire request body for `POST /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, Serialize)]
pub(super) struct AppendEntryRequest<'a> {
    pub(super) entry_cbor_hex: String,
    pub(super) checkpoint_blob_cbor_hex: Option<String>,
    pub(super) wraps: &'a [WrapUpload],
}

/// Success response returned by `POST /v2/pens` and `POST /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitResponse {
    pub group_id: String,
    pub seq: u64,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub gmk_epoch: u64,
    pub entry_hash: String,
    pub plan_tier: String,
    pub pinned_relay_url: String,
    pub allowed_relay_urls: Vec<String>,
}

/// Success response returned by `POST /v2/pens`.
pub type CreatePenResponse = CommitResponse;

/// Success response returned by `POST /v2/pens/{group_id}/entries`.
pub type AppendEntryResponse = CommitResponse;

/// Success response returned by `PUT /v2/pens/{group_id}/directory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryPutResponse {
    pub ok: bool,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
}

/// Wire request body for `PUT /v2/pens/{group_id}/hosts/{host_pubkey}/shares`.
#[derive(Debug, Clone, Serialize)]
pub(super) struct PutHostSharesRequest {
    pub(super) signed_host_shares_cbor_hex: String,
}

/// Success response returned by `PUT /v2/pens/{group_id}/hosts/{host_pubkey}/shares`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutHostSharesResponse {
    pub ok: bool,
    pub host_pubkey: String,
    pub gmk_epoch: u64,
    pub shares_seq: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct WireStoredHostShares {
    pub(super) host_pubkey: String,
    pub(super) gmk_epoch: u64,
    pub(super) shares_seq: u64,
    pub(super) signed_host_shares_cbor_hex: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct WireHostSharesListResponse {
    pub(super) group_id: String,
    pub(super) gmk_epoch: u64,
    pub(super) hosts: Vec<WireStoredHostShares>,
}

/// Envelope-signature-verified per-host share catalog item returned by
/// `GET /v2/pens/{group_id}/hosts/shares`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredHostSharesItem {
    pub host_pubkey: Ed25519PublicKey,
    pub gmk_epoch: u64,
    pub shares_seq: u64,
    pub signed: SignedHostShares,
}

/// Verified response returned by `GET /v2/pens/{group_id}/hosts/shares`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListHostSharesResponse {
    pub group_id: GroupId,
    pub gmk_epoch: u64,
    pub hosts: Vec<StoredHostSharesItem>,
}

#[derive(Debug, Deserialize)]
pub(super) struct WireStoredEntry {
    pub(super) seq: u64,
    pub(super) owner_epoch: u64,
    pub(super) entry_hash: String,
    pub(super) is_spine: bool,
    pub(super) entry_cbor_hex: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct WireEntriesPage {
    pub(super) group_id: String,
    pub(super) head_seq: u64,
    pub(super) head_hash: String,
    pub(super) owner_epoch: u64,
    pub(super) recovery_epoch: u64,
    pub(super) gmk_epoch: u64,
    pub(super) frozen: bool,
    #[serde(default)]
    pub(super) delete_at_unix: Option<i64>,
    #[serde(default)]
    pub(super) plan_tier: String,
    pub(super) pinned_relay_url: String,
    pub(super) allowed_relay_urls: Vec<String>,
    pub(super) entries: Vec<WireStoredEntry>,
    #[serde(default)]
    pub(super) has_more: bool,
    #[serde(default)]
    pub(super) next_since_seq: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct WireErrorBody {
    pub(super) error: String,
    #[serde(default)]
    pub(super) code: Option<String>,
}

/// Cryptographically verified active Layer-0 entry fetched from `GET /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
    pub seq: u64,
    pub owner_epoch: u64,
    pub entry_hash: EntryHash,
    pub is_spine: bool,
    pub entry_cbor_hex: String,
    pub entry: SignedLogEntry,
}

/// Pen-level metadata returned alongside paginated Layer-0 entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntriesMeta {
    pub group_id: GroupId,
    pub head_seq: u64,
    pub head_hash: EntryHash,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub gmk_epoch: u64,
    pub frozen: bool,
    pub delete_at_unix: Option<i64>,
    pub plan_tier: String,
    pub pinned_relay_url: String,
    pub allowed_relay_urls: Vec<String>,
}

/// Success response returned by `POST /v2/recovery/challenge` (`D-134`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryChallengeResponse {
    pub challenge_hex: String,
    pub expires_at_unix: i64,
}

/// Wire request body for `POST /v2/recovery/lookup` (strictly slug-blind: zero `pen_slug`).
#[derive(Debug, Clone, Serialize)]
pub(super) struct RecoveryLookupRequest<'a> {
    pub(super) challenge_hex: &'a str,
}

#[derive(Debug, Deserialize)]
pub(super) struct WireRecoveryLookupResponse {
    pub(super) group_id: String,
    #[serde(default)]
    pub(super) pinned_relay_url: String,
    #[serde(default)]
    pub(super) allowed_relay_urls: Vec<String>,
    #[serde(default)]
    pub(super) recovery_wrap_owner_epoch: Option<u64>,
    #[serde(default)]
    pub(super) recovery_wrap_gmk_epoch: Option<u64>,
    #[serde(default)]
    pub(super) recovery_wrap_cbor_hex: Option<String>,
}

/// Optional current-epoch `recovery_wrap` returned alongside `POST /v2/recovery/lookup`
/// (`None` on pre-upgrade compacted pens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryLookupWrap {
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub wrapped_gmk: WrappedGmk,
}

/// Verified response returned by `POST /v2/recovery/lookup` (`D-134`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryLookupResponse {
    pub group_id: GroupId,
    pub pinned_relay_url: String,
    pub allowed_relay_urls: Vec<String>,
    pub recovery_wrap: Option<RecoveryLookupWrap>,
}
