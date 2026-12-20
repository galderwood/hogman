//! Request, response, verified entry, and error types for `hogman-registry`.

use std::fmt;

use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, EntryHash, GroupId, InviteId, SignedHostShares,
    SignedLogEntry, SignupAdmissionVoucher, WrappedGmk,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors returned by [`super::RegistryClient`].
#[derive(Debug, Error)]
pub enum RegistryClientError {
    #[error("invalid registry URL or configuration: {0}")]
    Config(String),

    #[error("registry HTTP transport error: {0}")]
    Transport(String),

    #[error("registry returned HTTP {status}: {message}")]
    HttpStatus { status: u16, message: String },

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
                message,
            } => {
                let lower = message.to_ascii_lowercase();
                lower.contains("active_subscription") || lower.contains("active subscription")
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

/// Wire request body for `POST /v2/pens/{group_id}/invites`.
#[derive(Debug, Clone, Serialize)]
pub(super) struct RegisterInviteRequest {
    pub(super) invite_id: String,
    pub(super) submit_token_hash: String,
    pub(super) ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) fetch_token_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) enc_bundle_cbor_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) sealed_device_add_envelope_cbor_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) submitted_device_pubkey_hex: Option<String>,
}

/// Pending member-initiated `device add` invite returned by `GET /v2/pens/{group_id}/invites`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDeviceAddInviteItem {
    pub invite_id: InviteId,
    pub requester_device_pubkey: Ed25519PublicKey,
    pub sealed_device_add_envelope_cbor: Vec<u8>,
    pub step2_submission_cbor: Option<Vec<u8>>,
    pub expires_at_unix: i64,
}

#[derive(Debug, Deserialize)]
pub(super) struct WirePendingDeviceAddInvite {
    pub(super) invite_id: String,
    pub(super) requester_device_pubkey: String,
    pub(super) sealed_device_add_envelope_cbor_hex: String,
    #[serde(default)]
    pub(super) submission_cbor_hex: Option<String>,
    pub(super) expires_at: i64,
}

#[derive(Debug, Deserialize)]
pub(super) struct WireListPendingDeviceAddInvitesResponse {
    pub(super) group_id: String,
    #[serde(default)]
    pub(super) invites: Vec<WirePendingDeviceAddInvite>,
}

/// Wire request body for `POST /v2/invites/{invite_id}/bundle`.
#[derive(Clone, Serialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct FetchInviteBundleRequest {
    pub(super) fetch_token_hex: String,
}

impl fmt::Debug for FetchInviteBundleRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchInviteBundleRequest")
            .field("fetch_token_hex", &"<redacted>")
            .finish()
    }
}

/// Wire response body for `POST /v2/invites/{invite_id}/bundle`.
#[derive(Debug, Deserialize)]
pub(super) struct FetchInviteBundleResponse {
    pub(super) enc_bundle_cbor_hex: String,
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

/// Success response returned by `POST /v2/pens/{group_id}/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterInviteResponse {
    pub ok: bool,
    pub invite_id: String,
    pub expires_at: i64,
}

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
pub(super) struct PendingInviteView {
    #[allow(dead_code)]
    pub(super) invite_id: String,
    #[allow(dead_code)]
    pub(super) expires_at: i64,
    pub(super) submitted: bool,
    #[serde(default)]
    pub(super) submission_cbor_hex: Option<String>,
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
