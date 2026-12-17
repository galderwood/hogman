//! Data types, configuration, and wire DTOs for [`super::RegistryStore`].

use hogman_dag::{EntryHash, GroupId};
use serde::{Deserialize, Serialize};

use crate::billing::SetPlanTierResponse;
use crate::{DEFAULT_FREE_MAX_DEVICES, PlanTier, RegistryError, Result};

/// Maximum TTL allowed when registering a 2-step invite (7 days).
pub const MAX_INVITE_TTL_SECS: u64 = 7 * 86_400;

/// Default maximum number of entries returned per page on `GET /v2/pens/{group_id}/entries`.
pub const DEFAULT_ENTRIES_PAGE_LIMIT: usize = 200;

/// Maximum `limit` accepted per page on `GET /v2/pens/{group_id}/entries`.
pub const MAX_ENTRIES_PAGE_LIMIT: usize = 500;

/// Cumulative serialized entry byte budget per page (`4 MiB`) so clients with an `8 MiB`
/// response cap can always paginate through arbitrary gaps (`#4324`).
/// Always includes at least 1 entry when available so forward progress is guaranteed.
pub const MAX_ENTRIES_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Broadcast channel capacity per pen for live SSE watch subscribers.
pub(super) const WATCH_BROADCAST_CAPACITY: usize = 256;

/// Maximum serialized byte size of an out-of-log [`hogman_dag::SignedDirectorySnapshot`] (256 KiB).
pub const MAX_DIRECTORY_BODY_BYTES: usize = 256 * 1024;

/// Configuration for [`super::RegistryStore`].
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Complete fleet of canonical public relay URLs (used for Paid/Work pens, and
    /// deterministic single-relay pinning for Free pens).
    pub fleet_relay_urls: Vec<String>,
    /// Maximum active devices allowed for new `AddDevice` operations on Free pens.
    pub free_max_devices: usize,
    /// Reserved concurrent write slots exclusively for active `pk_owner` / `pk_recovery`.
    pub owner_priority_permits: usize,
    /// Concurrent write slots for non-owner writers (`SubPenAdmin`).
    pub general_write_permits: usize,
}

impl StoreConfig {
    /// Builds a validated [`StoreConfig`] with default Free cap and write-lane capacities.
    pub fn new(fleet_relay_urls: Vec<String>) -> Result<Self> {
        if fleet_relay_urls.is_empty() {
            return Err(RegistryError::BadRequest(
                "fleet_relay_urls must contain at least one relay URL".to_owned(),
            ));
        }
        Ok(Self {
            fleet_relay_urls,
            free_max_devices: DEFAULT_FREE_MAX_DEVICES,
            owner_priority_permits: 32,
            general_write_permits: 16,
        })
    }
}

/// Write priority lane for linear log appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePriority {
    /// Active `pk_owner` or `pk_recovery` (reserved lane, jumps ahead of standard writers).
    OwnerOrRecovery,
    /// Delegated `SubPenAdmin` or other authorized non-owner writer.
    Standard,
}

/// Out-of-line `WrappedGmk` upload attached to `Genesis` or a GMK-rotating entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrapUpload {
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub device_pubkey_hex: String,
    pub wrapped_gmk_cbor_hex: String,
}

/// Stored active Layer-0 log entry returned to syncing clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLogEntry {
    pub seq: u64,
    pub owner_epoch: u64,
    pub entry_hash: String,
    pub is_spine: bool,
    pub entry_cbor_hex: String,
}

/// Live watch event pushed to SSE subscribers (`GET /v2/pens/{group_id}/watch`) in `<1s`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent {
    pub group_id: String,
    pub seq: u64,
    pub owner_epoch: u64,
    pub entry_hash: String,
    pub entry_cbor_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_blob_cbor_hex: Option<String>,
}

/// Metadata returned after committing an out-of-log [`hogman_dag::SignedDirectorySnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySnapshotMeta {
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
}

/// Live SSE notification pushed when an owner updates `/v2/pens/{group_id}/directory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryUpdateEvent {
    pub group_id: String,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
}

/// Single peer ACL record exported to `relay_sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRelayState {
    pub peer_id: [u8; 32],
    pub group_id: GroupId,
    pub plan_tier: PlanTier,
    pub pinned_relay_url: String,
    pub active: bool,
}

/// Sequenced relay ACL change produced atomically by a committed registry mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAclDelta {
    pub seq: u64,
    pub group_id: GroupId,
    pub plan_tier: PlanTier,
    pub pinned_relay_url: String,
    pub upserts: Vec<PeerRelayState>,
    pub revocations: Vec<[u8; 32]>,
    /// `true` when Paid→Free downgrade requires revoking this pen's peers on non-pinned relays.
    pub revoke_on_non_pinned_relays: bool,
}

/// Live `ns1` `POST /v1/revoke-host` notification produced by host/grant revocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ns1RevokeNotice {
    pub group_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub all_hosts: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Summary returned after committing a Genesis pen or appending a linear log entry.
#[derive(Debug, Clone)]
pub struct CommitOutcome {
    pub group_id: GroupId,
    pub seq: u64,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub gmk_epoch: u64,
    pub entry_hash: EntryHash,
    pub plan_tier: PlanTier,
    pub pinned_relay_url: String,
    pub allowed_relay_urls: Vec<String>,
    pub relay_delta: Option<RelayAclDelta>,
    pub ns1_notices: Vec<Ns1RevokeNotice>,
}

/// Authoritative paginated pen sync response for `GET /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PenEntriesSnapshot {
    pub group_id: String,
    pub head_seq: u64,
    pub head_hash: String,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub gmk_epoch: u64,
    pub frozen: bool,
    pub plan_tier: PlanTier,
    pub pinned_relay_url: String,
    pub allowed_relay_urls: Vec<String>,
    pub entries: Vec<StoredLogEntry>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_since_seq: u64,
}

/// Wire response type alias for `GET /v2/pens/{group_id}/entries`.
pub type EntriesResponse = PenEntriesSnapshot;

/// Result of `gc_expired(now_unix)` reporting deleted row counts per table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GcReport {
    pub log_entries_deleted: usize,
    pub wrap_blobs_deleted: usize,
    pub checkpoint_blobs_deleted: usize,
    pub pending_invites_deleted: usize,
}

/// Pending 2-step invite state visible to the Owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingInviteView {
    pub invite_id: String,
    pub expires_at: i64,
    pub submitted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submission_cbor_hex: Option<String>,
}

/// Stored `RevocationAck` summary for a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRevocationAck {
    pub host_pubkey: String,
    pub updated_at: i64,
    pub ack_cbor_hex: String,
}

/// Request payload for live `POST /internal/v2/verify-acme-grant` (`ns1` role ONLY).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyAcmeGrantRequest {
    pub group_id: String,
    pub host_pubkey: String,
    pub signer_pubkey: String,
    pub grant_id: String,
    pub scope: String,
    #[serde(default)]
    pub expected_dns_scope_commit: Option<String>,
}

/// Single ordered key-rotation step in [`VerifyAcmeGrantResponse`] linking Genesis root
/// keys (`genesis_pk_owner`, `genesis_pk_recovery`) to the active `(pk_owner, pk_recovery)`
/// (`#4324 #4`), matching Go `challenge-dns` (`DisallowUnknownFields()`) byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyAcmeKeyRotation {
    pub kind: String, // "owner" or "recovery"
    pub owner_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_pk_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_pk_recovery: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_recovery_sig: Option<String>,
}

/// Response payload for live `POST /internal/v2/verify-acme-grant` (`ns1` role ONLY).
///
/// Matches Go `challenge-dns` `VerifyACMEGrantResponse` (which enables
/// `DisallowUnknownFields()`) 100% byte-for-byte, carrying Genesis-anchored zero-CBOR
/// Ed25519 cryptographic authorization evidence + ordered key rotation proofs (`#4322 #3`, `#4324 #4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyAcmeGrantResponse {
    pub allowed: bool,
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub owner_epoch: u64,
    #[serde(default)]
    pub recovery_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_pk_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_pk_recovery: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk_recovery: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpen_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_rotations: Vec<VerifyAcmeKeyRotation>,
}

impl VerifyAcmeGrantResponse {
    pub(super) fn denied(tier: String, reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            tier,
            reason: Some(reason.into()),
            owner_epoch: 0,
            recovery_epoch: 0,
            genesis_pk_owner: None,
            genesis_pk_recovery: None,
            pk_owner: None,
            pk_recovery: None,
            issuer_pubkey: None,
            expires_at_unix: None,
            grant_sig: None,
            subpen_id: None,
            delegation_sig: None,
            key_rotations: Vec::new(),
        }
    }
}

/// Result of applying a verified V2 billing proof.
#[derive(Debug, Clone)]
pub struct BillingApplyOutcome {
    pub response: SetPlanTierResponse,
    pub relay_delta: Option<RelayAclDelta>,
}

/// Caller's live Layer-0 authorization roles for a specific pen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerAuthInfo {
    pub is_owner: bool,
    pub is_recovery: bool,
    pub is_active_device: bool,
    pub is_active_host: bool,
    pub is_frozen: bool,
}

impl CallerAuthInfo {
    /// Returns `true` if caller can read pen entries, checkpoints, and watch stream.
    /// When a pen is frozen pending `RotateOwner`, only `pk_recovery` retains read/watch access.
    #[inline]
    pub const fn can_read_pen(self) -> bool {
        if self.is_frozen {
            self.is_recovery
        } else {
            self.is_owner || self.is_recovery || self.is_active_device
        }
    }

    /// Returns `true` if caller is allowed to report equivocation evidence on `/equivocation`.
    #[inline]
    pub const fn can_report_equivocation(self) -> bool {
        self.is_owner || self.is_recovery || self.is_active_device
    }

    /// Returns `true` if caller can submit non-`RotateOwner` entries to `/entries`.
    #[inline]
    pub const fn can_submit_standard_entry(self) -> bool {
        self.is_owner || self.is_active_device
    }
}
