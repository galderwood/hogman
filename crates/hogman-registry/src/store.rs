//! SQLite (`rusqlite` bundled, WAL mode) `GroupID`-partitioned storage, linear
//! Layer-0 log serializer backed by `hogman_dag::AuthorityState` + `StrictV2Verifier`,
//! Owner Priority Write Lane, 30-day retention from `superseded_at`, out-of-line
//! `WrapBlobKey` & `CheckpointBlob` storage, overwritten `RevocationAck` rows,
//! 2-step `submit_token` invites, V2 billing idempotency (`AppliedEvents` /
//! `ReplacedSubs`), and live ACME grant verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use dashmap::DashMap;
use hogman_dag::{
    AuthorityState, CanonicalCbor, CertGrantScope, CheckpointBlob, DnsScopeCommit,
    Ed25519PublicKey, EntryHash, EquivocationOutcome, GrantId, GroupId, INVITE_POP_DOMAIN,
    InviteId, InviteSubmission, KeyRotationProof, LogOp, RevocationAck, SignedLogEntry,
    StrictV2Verifier, SubmitToken, SubmitTokenHash, WrapBlobKey, WrappedGmk, verify_device_pop,
    verify_submit_token,
};
use rusqlite::{Connection, ErrorCode, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, broadcast, watch};

use crate::billing::{BillingProofKind, SetPlanTierResponse, VerifiedBillingProof};
use crate::{
    DEFAULT_FREE_MAX_DEVICES, PlanTier, ROLLBACK_RETENTION_SECS, RegistryError, Result,
    decode_lower_hex_fixed, unix_now_secs,
};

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
const WATCH_BROADCAST_CAPACITY: usize = 256;

/// Configuration for [`RegistryStore`].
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
    fn denied(tier: String, reason: impl Into<String>) -> Self {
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

/// Per-pen runtime cache holding the reduced [`AuthorityState`], metadata, and watch channel.
struct PenRuntime {
    state: AuthorityState,
    plan_tier: PlanTier,
    pinned_relay_url: String,
    billing_seq: u64,
    active_sub_id: Option<String>,
    created_at: i64,
    watch_tx: broadcast::Sender<WatchEvent>,
    watch_auth_tx: watch::Sender<u64>,
}

impl fmt::Debug for PenRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenRuntime")
            .field("group_id", &self.state.group_id())
            .field("head_seq", &self.state.head_seq())
            .field("owner_epoch", &self.state.owner_epoch())
            .field("plan_tier", &self.plan_tier)
            .field("frozen", &self.state.is_frozen())
            .finish()
    }
}

/// Per-pen priority write gate ensuring active `pk_owner` / `pk_recovery` writers
/// always jump ahead of queued non-owner writers without starvation or lock leakage.
struct PenWriteGate {
    owner_waiters: AtomicUsize,
    notify: Notify,
    lock: Arc<tokio::sync::Mutex<()>>,
}

impl PenWriteGate {
    fn new() -> Self {
        Self {
            owner_waiters: AtomicUsize::new(0),
            notify: Notify::new(),
            lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

struct OwnerWaiterDecrement<'a> {
    gate: &'a PenWriteGate,
}

impl Drop for OwnerWaiterDecrement<'_> {
    fn drop(&mut self) {
        if self.gate.owner_waiters.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.gate.notify.notify_waiters();
        }
    }
}

/// RAII guard for a priority write lane acquisition.
pub struct PriorityWriteGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
    _pen_guard: tokio::sync::OwnedMutexGuard<()>,
}

impl fmt::Debug for PriorityWriteGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PriorityWriteGuard").finish_non_exhaustive()
    }
}

/// Thread-safe, `GroupID`-partitioned SQLite WAL authority store for `hogman-registry`.
pub struct RegistryStore {
    db: Mutex<Connection>,
    config: StoreConfig,
    pens: DashMap<GroupId, Arc<RwLock<PenRuntime>>>,
    write_gates: DashMap<GroupId, Arc<PenWriteGate>>,
    owner_write_sem: Arc<Semaphore>,
    general_write_sem: Arc<Semaphore>,
}

impl fmt::Debug for RegistryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryStore")
            .field("loaded_pens", &self.pens.len())
            .field("fleet_relay_urls", &self.config.fleet_relay_urls)
            .field("free_max_devices", &self.config.free_max_devices)
            .finish()
    }
}

impl RegistryStore {
    /// Opens or creates a file-backed SQLite WAL database at `path` and reloads all pens.
    pub fn open(path: &Path, config: StoreConfig) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::from_connection(conn, config)
    }

    /// Opens an in-memory SQLite database (useful for tests).
    pub fn open_in_memory(config: StoreConfig) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::from_connection(conn, config)
    }

    fn from_connection(conn: Connection, config: StoreConfig) -> Result<Self> {
        init_schema(&conn)?;
        let owner_write_sem = Arc::new(Semaphore::new(config.owner_priority_permits.max(1)));
        let general_write_sem = Arc::new(Semaphore::new(config.general_write_permits.max(1)));

        let store = Self {
            db: Mutex::new(conn),
            config,
            pens: DashMap::new(),
            write_gates: DashMap::new(),
            owner_write_sem,
            general_write_sem,
        };
        store.reload_all_pens()?;
        Ok(store)
    }

    /// Returns the configured [`StoreConfig`].
    pub fn config(&self) -> &StoreConfig {
        &self.config
    }

    /// Returns `true` if a pen with `group_id` is currently loaded in the store.
    pub fn pen_exists(&self, group_id: GroupId) -> bool {
        self.pens.contains_key(&group_id)
    }

    /// Returns the number of per-pen write gates currently allocated (for leak verification).
    pub fn write_gate_count(&self) -> usize {
        self.write_gates.len()
    }

    /// Validates a `Genesis` entry and optional `extra_wraps` using `StrictV2Verifier`
    /// WITHOUT inserting into `self.write_gates` or mutating SQLite.
    pub fn validate_genesis_submission(
        &self,
        genesis_entry: &SignedLogEntry,
        extra_wraps: &[WrapUpload],
    ) -> Result<()> {
        let group_id = genesis_entry.body.group_id;
        if self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenAlreadyExists);
        }
        let _ = validate_genesis_and_wraps(genesis_entry, extra_wraps)?;
        Ok(())
    }

    /// Acquires a priority-aware write guard for `group_id`.
    ///
    /// - `WritePriority::OwnerOrRecovery` acquires a reserved owner permit and signals
    ///   `owner_waiters` so standard writers yield until the owner/recovery write finishes.
    /// - `WritePriority::Standard` acquires a general permit and waits while any
    ///   owner/recovery writer is queued on the same pen.
    pub async fn acquire_write_lane(
        &self,
        group_id: GroupId,
        priority: WritePriority,
    ) -> Result<PriorityWriteGuard> {
        let gate = self
            .write_gates
            .entry(group_id)
            .or_insert_with(|| Arc::new(PenWriteGate::new()))
            .clone();

        match priority {
            WritePriority::OwnerOrRecovery => {
                let permit = self
                    .owner_write_sem
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| RegistryError::Conflict("owner write lane closed".to_owned()))?;
                gate.owner_waiters.fetch_add(1, Ordering::AcqRel);
                let _dec = OwnerWaiterDecrement { gate: &gate };
                let guard = gate.lock.clone().lock_owned().await;
                drop(_dec);
                Ok(PriorityWriteGuard {
                    _permit: permit,
                    _pen_guard: guard,
                })
            }
            WritePriority::Standard => {
                let permit = self
                    .general_write_sem
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| RegistryError::Conflict("general write lane closed".to_owned()))?;
                loop {
                    while gate.owner_waiters.load(Ordering::Acquire) > 0 {
                        let notified = gate.notify.notified();
                        if gate.owner_waiters.load(Ordering::Acquire) == 0 {
                            break;
                        }
                        notified.await;
                    }
                    let guard = gate.lock.clone().lock_owned().await;
                    if gate.owner_waiters.load(Ordering::Acquire) > 0 {
                        // Yield immediately to an Owner/Recovery writer that arrived concurrently.
                        drop(guard);
                        tokio::task::yield_now().await;
                        continue;
                    }
                    return Ok(PriorityWriteGuard {
                        _permit: permit,
                        _pen_guard: guard,
                    });
                }
            }
        }
    }

    /// Computes authoritative `allowed_relay_urls` for a pen:
    /// - `Free`: strictly `[pinned_relay_url]`
    /// - `Paid` / `Work`: full configured `fleet_relay_urls`
    pub fn allowed_relay_urls_for(&self, plan_tier: PlanTier, pinned_relay_url: &str) -> Vec<String> {
        if plan_tier.is_paid() {
            self.config.fleet_relay_urls.clone()
        } else {
            vec![pinned_relay_url.to_owned()]
        }
    }

    /// Deterministically assigns 1 pinned relay URL for a pen from `fleet_relay_urls`.
    fn choose_pinned_relay_url(&self, group_id: &GroupId) -> String {
        let hash = blake3::hash(group_id.as_bytes());
        let mut idx_bytes = [0u8; 8];
        idx_bytes.copy_from_slice(&hash.as_bytes()[..8]);
        let idx = (u64::from_be_bytes(idx_bytes) as usize) % self.config.fleet_relay_urls.len();
        self.config.fleet_relay_urls[idx].clone()
    }

    /// Creates a new pen from a signed `Genesis` entry (seq = 1) and stores its initial
    /// `WrappedGmk` blob (plus any validated extra wraps not colliding with `initial_device_pubkey`).
    pub fn create_pen(
        &self,
        genesis_entry: SignedLogEntry,
        extra_wraps: &[WrapUpload],
        now_unix: i64,
    ) -> Result<CommitOutcome> {
        let group_id = genesis_entry.body.group_id;
        if self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenAlreadyExists);
        }

        let entry_cbor = genesis_entry.to_canonical_cbor()?;
        let validated = validate_genesis_and_wraps(&genesis_entry, extra_wraps)?;
        let state = validated.state;
        let initial_dev_pk = validated.initial_dev_pk;
        let initial_dev_wrap_cbor = validated.initial_dev_wrap_cbor;
        let validated_wraps = validated.validated_wraps;
        let entry_hash = state.head_hash();

        let pinned_relay_url = self.choose_pinned_relay_url(&group_id);
        let plan_tier = PlanTier::Free;

        let relay_seq = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM pens WHERE group_id = ?1",
                    params![group_id.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Err(RegistryError::PenAlreadyExists);
            }

            tx.execute(
                "INSERT INTO pens (
                    group_id, plan_tier, pinned_relay_url, billing_seq, active_sub_id,
                    latest_seq, owner_epoch, frozen, equiv_entry_cbor, created_at
                 ) VALUES (?1, ?2, ?3, 0, NULL, 1, 1, 0, NULL, ?4)",
                params![
                    group_id.as_bytes().as_slice(),
                    plan_tier.as_str(),
                    pinned_relay_url,
                    now_unix,
                ],
            )?;

            tx.execute(
                "INSERT INTO log_entries (
                    group_id, seq, owner_epoch, entry_hash, cbor_bytes,
                    superseded_at, is_spine, is_rolled_back
                 ) VALUES (?1, 1, 1, ?2, ?3, NULL, 1, 0)",
                params![
                    group_id.as_bytes().as_slice(),
                    entry_hash.as_bytes().as_slice(),
                    entry_cbor.as_slice(),
                ],
            )?;

            // Store initial device's 1.15 KB WrappedGmk keyed strictly by WrapBlobKey.
            let initial_key = WrapBlobKey::new(group_id, 1, 1, initial_dev_pk);
            insert_wrap_blob_strict(&tx, &initial_key, &initial_dev_wrap_cbor)?;

            for (key, wrap_bytes) in &validated_wraps {
                insert_wrap_blob_strict(&tx, key, wrap_bytes)?;
            }

            let next_relay_seq = bump_relay_acl_seq(&tx)?;
            tx.commit()?;
            next_relay_seq
        };

        let (watch_tx, _) = broadcast::channel(WATCH_BROADCAST_CAPACITY);
        let (watch_auth_tx, _) = watch::channel(0u64);
        let upserts = vec![PeerRelayState {
            peer_id: *initial_dev_pk.as_bytes(),
            group_id,
            plan_tier,
            pinned_relay_url: pinned_relay_url.clone(),
            active: true,
        }];
        let allowed_relay_urls = self.allowed_relay_urls_for(plan_tier, &pinned_relay_url);

        let runtime = PenRuntime {
            state,
            plan_tier,
            pinned_relay_url: pinned_relay_url.clone(),
            billing_seq: 0,
            active_sub_id: None,
            created_at: now_unix,
            watch_tx,
            watch_auth_tx,
        };
        self.pens.insert(group_id, Arc::new(RwLock::new(runtime)));

        Ok(CommitOutcome {
            group_id,
            seq: 1,
            owner_epoch: 1,
            recovery_epoch: 1,
            gmk_epoch: 1,
            entry_hash,
            plan_tier,
            pinned_relay_url: pinned_relay_url.clone(),
            allowed_relay_urls,
            relay_delta: Some(RelayAclDelta {
                seq: relay_seq,
                group_id,
                plan_tier,
                pinned_relay_url,
                upserts,
                revocations: Vec::new(),
                revoke_on_non_pinned_relays: false,
            }),
            ns1_notices: Vec::new(),
        })
    }

    /// Appends a signed Layer-0 log entry (including `RotateOwner` rollback, `EmitCheckpoint`,
    /// and GMK-rotating ops with out-of-line wrap blobs).
    ///
    /// - Verifies with `AuthorityState` + `StrictV2Verifier` on a staged clone before writing.
    /// - Enforces strict `seq == current_seq + 1` for non-`RotateOwner` ops, returning
    ///   [`RegistryError::SequenceConflict`] (`409 Conflict`) WITHOUT storing conflicting ops.
    /// - Executes Quint-verified `RotateOwner` rollback + reconstructibility guard + stamps
    ///   `superseded_at = now_unix` on rolled-back entries/wraps/checkpoints.
    /// - Enforces Free plan active device cap on `AddDevice` (grandfathering existing devices
    ///   after Paid→Free downgrades).
    pub fn append_entry(
        &self,
        group_id: GroupId,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
        wraps: &[WrapUpload],
        now_unix: i64,
    ) -> Result<CommitOutcome> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let entry_cbor = entry.to_canonical_cbor()?;
        let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));
        let is_spine = entry.body.op.is_spine_op();
        let is_gmk_rotate = entry.body.op.is_gmk_rotate_op();

        let checkpoint_cbor_and_hash = match &checkpoint_blob {
            Some(blob) => Some((blob.blob_hash()?, blob.to_canonical_cbor()?)),
            None => None,
        };

        // Hold per-pen write lock during staging + SQLite commit so in-memory state and
        // SQLite never diverge (lock order: PenRuntime write -> SQLite mutex).
        let mut pen = pen_arc.write().expect("pen rwlock poisoned");

        // Advance AuthorityState logical day to match `now_unix`.
        let created_at = pen.created_at;
        advance_state_clock(&mut pen.state, created_at, now_unix);

        let prev_head_seq = pen.state.head_seq();
        let prev_head_hash = pen.state.head_hash();
        let prev_owner_epoch = pen.state.owner_epoch();
        let prev_pk_owner = pen.state.pk_owner();
        let prev_pk_recovery = pen.state.pk_recovery();
        let prev_active_devices: BTreeMap<Ed25519PublicKey, bool> = pen
            .state
            .active_devices()
            .iter()
            .map(|(pk, rec)| (*pk, rec.is_host))
            .collect();

        // Linear chain serialization: enforce strict seq == current_seq + 1 BEFORE touching
        // AuthorityState for non-RotateOwner entries. If an entry arrives at seq <= head_seq
        // in the current owner_epoch with a different canonical entry_hash, evaluate whether it
        // is a valid active-pk_owner equivocation and freeze immediately if so!
        if !is_rotate_owner {
            if pen.state.is_frozen() {
                return Err(RegistryError::PenFrozen {
                    equiv_seq: pen.state.equiv_seq(),
                });
            }
            let expected_seq = prev_head_seq + 1;
            if entry.body.seq != expected_seq || entry.body.prev_hash != prev_head_hash {
                if entry.body.owner_epoch == prev_owner_epoch
                    && entry.body.seq <= prev_head_seq
                    && entry.body.author == prev_pk_owner
                {
                    let mut eq_staged = pen.state.clone();
                    if let Ok(EquivocationOutcome::Frozen { owner_epoch, seq }) = eq_staged
                        .observe_conflicting_entry_with_verifier(&entry, &StrictV2Verifier)
                    {
                        let (relay_delta, ns1_notice) = self.persist_equivocation_freeze(
                            &mut pen,
                            group_id,
                            eq_staged,
                            &entry_cbor,
                        )?;
                        return Err(RegistryError::EquivocationFrozen {
                            owner_epoch,
                            equiv_seq: seq,
                            relay_delta: Box::new(relay_delta),
                            ns1_notice: Box::new(ns1_notice),
                        });
                    }
                }
                return Err(RegistryError::SequenceConflict {
                    expected: expected_seq,
                    got: entry.body.seq,
                    head_seq: prev_head_seq,
                    head_hash: prev_head_hash,
                    owner_epoch: prev_owner_epoch,
                });
            }
            // Enforce Free plan active device cap on new AddDevice admissions (existing
            // devices grandfathered on Paid->Free downgrade remain untouched).
            if matches!(entry.body.op, LogOp::AddDevice(_))
                && pen.plan_tier == PlanTier::Free
                && pen.state.active_devices().len() >= self.config.free_max_devices
            {
                return Err(RegistryError::PlanLimitExceeded {
                    cap: self.config.free_max_devices,
                    active: pen.state.active_devices().len(),
                });
            }
        }

        // Only GMK-bearing ops authored by pk_owner or pk_recovery may carry out-of-line wraps.
        if !wraps.is_empty() {
            if !op_allows_wrap_uploads(&entry.body.op) {
                return Err(RegistryError::Forbidden(format!(
                    "wrap uploads are not allowed on {} entries",
                    entry.body.op.op_name()
                )));
            }
            if entry.body.author != prev_pk_owner && entry.body.author != prev_pk_recovery {
                return Err(RegistryError::Forbidden(
                    "wrap uploads require pk_owner or pk_recovery author".to_owned(),
                ));
            }
        }

        // For RotateOwner, also check SQLite retention directly (sub-day 30d precision!).
        if let LogOp::RotateOwner(ref ro) = entry.body.op {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let anchor_superseded: Option<Option<i64>> = conn
                .query_row(
                    "SELECT superseded_at FROM log_entries
                     WHERE group_id = ?1 AND seq = ?2 AND is_rolled_back = 0",
                    params![group_id.as_bytes().as_slice(), ro.rollback_to_seq as i64],
                    |r| r.get(0),
                )
                .optional()?;
            match anchor_superseded {
                None => {
                    return Err(RegistryError::Dag(hogman_dag::DagError::RollbackRejected(
                        format!(
                            "rollback_to_seq {} has been garbage-collected (> 30d)",
                            ro.rollback_to_seq
                        ),
                    )));
                }
                Some(Some(sup_at)) if now_unix.saturating_sub(sup_at) > ROLLBACK_RETENTION_SECS => {
                    return Err(RegistryError::Dag(hogman_dag::DagError::RollbackRejected(
                        format!(
                            "rollback_to_seq {} exceeded 30-day retention window",
                            ro.rollback_to_seq
                        ),
                    )));
                }
                Some(_) => {}
            }
        }

        // Stage transition on a clone of AuthorityState so any error leaves live state clean.
        let mut staged = pen.state.clone();
        let entry_hash =
            staged.apply_entry_with_verifier(entry.clone(), checkpoint_blob.clone(), &StrictV2Verifier)?;

        // For RotateOwner, verify any checkpoint restored by the snapshot still exists in SQLite.
        if is_rotate_owner
            && let Some(restored_cp) = staged.checkpoint()
        {
            let restored_hash = restored_cp.blob.blob_hash()?;
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let cp_sup: Option<Option<i64>> = conn
                .query_row(
                    "SELECT superseded_at FROM checkpoint_blobs
                     WHERE group_id = ?1 AND blob_hash = ?2",
                    params![
                        group_id.as_bytes().as_slice(),
                        restored_hash.as_bytes().as_slice(),
                    ],
                    |r| r.get(0),
                )
                .optional()?;
            match cp_sup {
                None => {
                    return Err(RegistryError::Dag(hogman_dag::DagError::RollbackRejected(
                        "restored CheckpointBlob has been garbage-collected (> 30d)".to_owned(),
                    )));
                }
                Some(Some(sup_at)) if now_unix.saturating_sub(sup_at) > ROLLBACK_RETENTION_SECS => {
                    return Err(RegistryError::Dag(hogman_dag::DagError::RollbackRejected(
                        "restored CheckpointBlob exceeded 30-day retention window".to_owned(),
                    )));
                }
                Some(_) => {}
            }
        }

        // Validate out-of-line wraps against the post-entry staged state.
        let mut validated_wraps = validate_wrap_uploads(&staged, wraps)?;

        // AddDevice carries its device_wrap inline; reject any extra wrap targeting the same
        // device_pubkey, then extract and store the signed inline wrap automatically.
        if let LogOp::AddDevice(ref add_op) = entry.body.op {
            if validated_wraps
                .iter()
                .any(|(key, _)| key.device_pubkey == add_op.device_pubkey)
            {
                return Err(RegistryError::BadRequest(
                    "AddDevice extra wraps must not target device_pubkey (already supplied inline)"
                        .to_owned(),
                ));
            }
            let key = staged.wrap_blob_key_for(add_op.device_pubkey);
            let wrap_bytes = add_op.device_wrap.to_canonical_cbor()?;
            validated_wraps.push((key, wrap_bytes));
        }

        let new_seq = staged.head_seq();
        let new_owner_epoch = staged.owner_epoch();
        let new_gmk_epoch = staged.gmk_epoch();
        let new_recovery_epoch = staged.recovery_epoch();

        // Compute relay ACL delta and ns1 revoke-host notices.
        let new_active_devices: BTreeMap<Ed25519PublicKey, bool> = staged
            .active_devices()
            .iter()
            .map(|(pk, rec)| (*pk, rec.is_host))
            .collect();

        let mut added_or_kept_changed = Vec::new();
        let mut removed_peers = Vec::new();
        let mut ns1_notices = Vec::new();

        for pk in new_active_devices.keys() {
            if !prev_active_devices.contains_key(pk) || is_rotate_owner {
                added_or_kept_changed.push(PeerRelayState {
                    peer_id: *pk.as_bytes(),
                    group_id,
                    plan_tier: pen.plan_tier,
                    pinned_relay_url: pen.pinned_relay_url.clone(),
                    active: true,
                });
            }
        }
        for (pk, was_host) in &prev_active_devices {
            if !new_active_devices.contains_key(pk) {
                removed_peers.push(*pk.as_bytes());
                if *was_host && !is_rotate_owner {
                    ns1_notices.push(Ns1RevokeNotice {
                        group_id: group_id.to_hex(),
                        host_pubkey: Some(pk.to_hex()),
                        grant_id: None,
                        all_hosts: false,
                    });
                }
            }
        }

        match &entry.body.op {
            LogOp::RevokeGrant(rg) => {
                ns1_notices.push(Ns1RevokeNotice {
                    group_id: group_id.to_hex(),
                    host_pubkey: None,
                    grant_id: Some(rg.grant_id.to_hex()),
                    all_hosts: false,
                });
            }
            LogOp::RotateOwner(_) => {
                ns1_notices.push(Ns1RevokeNotice {
                    group_id: group_id.to_hex(),
                    host_pubkey: None,
                    grant_id: None,
                    all_hosts: true,
                });
            }
            _ => {}
        }

        let needs_relay_push = !added_or_kept_changed.is_empty() || !removed_peers.is_empty();

        // Commit atomically to SQLite.
        let relay_seq = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            if let LogOp::RotateOwner(ref ro) = entry.body.op {
                // 1. Mark rolled-back thief entries (> rollback_to_seq) as superseded + rolled_back.
                tx.execute(
                    "UPDATE log_entries
                     SET superseded_at = COALESCE(superseded_at, ?1), is_rolled_back = 1
                     WHERE group_id = ?2 AND is_rolled_back = 0 AND seq > ?3",
                    params![
                        now_unix,
                        group_id.as_bytes().as_slice(),
                        ro.rollback_to_seq as i64,
                    ],
                )?;

                // 2. Restore active status (`superseded_at = NULL`) for any pre-rollback
                //    entries that became active again because a thief Checkpoint was discarded.
                for &active_s in staged.active_seqs() {
                    if active_s <= ro.rollback_to_seq {
                        tx.execute(
                            "UPDATE log_entries
                             SET superseded_at = NULL
                             WHERE group_id = ?1 AND is_rolled_back = 0 AND seq = ?2",
                            params![group_id.as_bytes().as_slice(), active_s as i64],
                        )?;
                    }
                }

                // 3. Mark rolled-back checkpoints superseded; un-supersede restored checkpoint if any.
                tx.execute(
                    "UPDATE checkpoint_blobs
                     SET superseded_at = COALESCE(superseded_at, ?1)
                     WHERE group_id = ?2 AND superseded_at IS NULL",
                    params![now_unix, group_id.as_bytes().as_slice()],
                )?;
                if let Some(restored_cp) = staged.checkpoint() {
                    let restored_hash = restored_cp.blob.blob_hash()?;
                    tx.execute(
                        "UPDATE checkpoint_blobs
                         SET superseded_at = NULL
                         WHERE group_id = ?1 AND blob_hash = ?2",
                        params![
                            group_id.as_bytes().as_slice(),
                            restored_hash.as_bytes().as_slice(),
                        ],
                    )?;
                }
            } else if matches!(entry.body.op, LogOp::EmitCheckpoint(_)) {
                // Compact all pre-checkpoint non-spine entries (NEVER setting superseded_at on spine ops!).
                tx.execute(
                    "UPDATE log_entries
                     SET superseded_at = ?1
                     WHERE group_id = ?2 AND is_rolled_back = 0 AND superseded_at IS NULL
                       AND is_spine = 0 AND seq < ?3",
                    params![now_unix, group_id.as_bytes().as_slice(), new_seq as i64],
                )?;

                // Mark previous active CheckpointBlob superseded and insert the new one.
                tx.execute(
                    "UPDATE checkpoint_blobs
                     SET superseded_at = ?1
                     WHERE group_id = ?2 AND superseded_at IS NULL",
                    params![now_unix, group_id.as_bytes().as_slice()],
                )?;
                if let Some((ref blob_hash, ref blob_cbor)) = checkpoint_cbor_and_hash {
                    tx.execute(
                        "INSERT OR REPLACE INTO checkpoint_blobs (
                            group_id, blob_hash, cbor_bytes, superseded_at
                         ) VALUES (?1, ?2, ?3, NULL)",
                        params![
                            group_id.as_bytes().as_slice(),
                            blob_hash.as_bytes().as_slice(),
                            blob_cbor.as_slice(),
                        ],
                    )?;
                }
            }

            // Stamp superseded_at on replaced wrap_blobs whenever GMK rotates.
            if is_gmk_rotate {
                tx.execute(
                    "UPDATE wrap_blobs
                     SET superseded_at = ?1
                     WHERE group_id = ?2 AND superseded_at IS NULL",
                    params![now_unix, group_id.as_bytes().as_slice()],
                )?;
            }

            // Insert new log entry row.
            tx.execute(
                "INSERT INTO log_entries (
                    group_id, seq, owner_epoch, entry_hash, cbor_bytes,
                    superseded_at, is_spine, is_rolled_back
                 ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 0)",
                params![
                    group_id.as_bytes().as_slice(),
                    new_seq as i64,
                    new_owner_epoch as i64,
                    entry_hash.as_bytes().as_slice(),
                    entry_cbor.as_slice(),
                    i64::from(is_spine),
                ],
            )?;

            // Insert out-of-line wrap blobs keyed strictly by WrapBlobKey (never overwrite!).
            for (key, wrap_bytes) in &validated_wraps {
                insert_wrap_blob_strict(&tx, key, wrap_bytes)?;
            }

            // Update pen head metadata (unfreezing on RotateOwner).
            tx.execute(
                "UPDATE pens
                 SET latest_seq = ?1, owner_epoch = ?2, frozen = ?3,
                     equiv_entry_cbor = CASE WHEN ?3 = 0 THEN NULL ELSE equiv_entry_cbor END
                 WHERE group_id = ?4",
                params![
                    new_seq as i64,
                    new_owner_epoch as i64,
                    i64::from(staged.is_frozen()),
                    group_id.as_bytes().as_slice(),
                ],
            )?;

            let next_relay_seq = if needs_relay_push {
                Some(bump_relay_acl_seq(&tx)?)
            } else {
                None
            };

            tx.commit()?;
            next_relay_seq
        };

        // Commit staged state into memory and emit live watch event.
        let auth_changed = !removed_peers.is_empty()
            || is_rotate_owner
            || staged.pk_owner() != prev_pk_owner;
        pen.state = staged;
        if auth_changed {
            pen.watch_auth_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
        }
        let watch_event = WatchEvent {
            group_id: group_id.to_hex(),
            seq: new_seq,
            owner_epoch: new_owner_epoch,
            entry_hash: entry_hash.to_hex(),
            entry_cbor_hex: hex::encode(&entry_cbor),
            checkpoint_blob_cbor_hex: checkpoint_cbor_and_hash
                .as_ref()
                .map(|(_, bytes)| hex::encode(bytes)),
        };
        let _ = pen.watch_tx.send(watch_event);

        let plan_tier = pen.plan_tier;
        let pinned_relay_url = pen.pinned_relay_url.clone();
        let allowed_relay_urls = self.allowed_relay_urls_for(plan_tier, &pinned_relay_url);

        let relay_delta = relay_seq.map(|seq| RelayAclDelta {
            seq,
            group_id,
            plan_tier,
            pinned_relay_url: pinned_relay_url.clone(),
            upserts: added_or_kept_changed,
            revocations: removed_peers,
            revoke_on_non_pinned_relays: false,
        });

        Ok(CommitOutcome {
            group_id,
            seq: new_seq,
            owner_epoch: new_owner_epoch,
            recovery_epoch: new_recovery_epoch,
            gmk_epoch: new_gmk_epoch,
            entry_hash,
            plan_tier,
            pinned_relay_url,
            allowed_relay_urls,
            relay_delta,
            ns1_notices,
        })
    }

    /// Evaluates an explicit conflicting-entry equivocation proof via `AuthorityState`.
    ///
    /// If active-epoch `pk_owner` equivocation is proven, persists `frozen = 1`, emits
    /// a relay ACL revocation for all active peers, and returns an `ns1` `all_hosts` purge.
    pub fn observe_equivocation(
        &self,
        group_id: GroupId,
        candidate: SignedLogEntry,
    ) -> Result<(EquivocationOutcome, Option<RelayAclDelta>, Option<Ns1RevokeNotice>)> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let candidate_cbor = candidate.to_canonical_cbor()?;
        let mut pen = pen_arc.write().expect("pen rwlock poisoned");
        if pen.state.is_frozen() {
            return Err(RegistryError::PenFrozen {
                equiv_seq: pen.state.equiv_seq(),
            });
        }
        let mut staged = pen.state.clone();
        let outcome = staged.observe_conflicting_entry_with_verifier(&candidate, &StrictV2Verifier)?;

        if matches!(outcome, EquivocationOutcome::Frozen { .. }) {
            let (delta, notice) =
                self.persist_equivocation_freeze(&mut pen, group_id, staged, &candidate_cbor)?;
            Ok((outcome, Some(delta), Some(notice)))
        } else {
            pen.state = staged;
            Ok((outcome, None, None))
        }
    }

    fn persist_equivocation_freeze(
        &self,
        pen: &mut PenRuntime,
        group_id: GroupId,
        staged: AuthorityState,
        candidate_cbor: &[u8],
    ) -> Result<(RelayAclDelta, Ns1RevokeNotice)> {
        let revoked: Vec<[u8; 32]> = staged
            .active_devices()
            .keys()
            .map(|pk| *pk.as_bytes())
            .collect();

        let relay_seq = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE pens SET frozen = 1, equiv_entry_cbor = ?1 WHERE group_id = ?2",
                params![candidate_cbor, group_id.as_bytes().as_slice()],
            )?;
            let seq = bump_relay_acl_seq(&tx)?;
            tx.commit()?;
            seq
        };

        pen.state = staged;
        pen.watch_auth_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));

        let delta = RelayAclDelta {
            seq: relay_seq,
            group_id,
            plan_tier: pen.plan_tier,
            pinned_relay_url: pen.pinned_relay_url.clone(),
            upserts: Vec::new(),
            revocations: revoked,
            revoke_on_non_pinned_relays: false,
        };
        let notice = Ns1RevokeNotice {
            group_id: group_id.to_hex(),
            host_pubkey: None,
            grant_id: None,
            all_hosts: true,
        };
        Ok((delta, notice))
    }

    /// Returns a paginated slice of active log entries (`superseded_at IS NULL`, `seq > since_seq`)
    /// using the default page limit ([`DEFAULT_ENTRIES_PAGE_LIMIT`]) and byte budget
    /// ([`MAX_ENTRIES_PAGE_BYTES`]), alongside authoritative `allowed_relay_urls` and `plan_tier`.
    pub fn get_active_entries(
        &self,
        group_id: GroupId,
        since_seq: u64,
    ) -> Result<PenEntriesSnapshot> {
        self.get_active_entries_paginated(group_id, since_seq, None)
    }

    /// Returns a paginated slice of active log entries (`superseded_at IS NULL`, `seq > since_seq`)
    /// bounded by `limit` (default [`DEFAULT_ENTRIES_PAGE_LIMIT`], max [`MAX_ENTRIES_PAGE_LIMIT`],
    /// `0` rejected with `400 Bad Request`) and cumulative payload byte budget
    /// ([`MAX_ENTRIES_PAGE_BYTES`]) (`#4324`).
    pub fn get_active_entries_paginated(
        &self,
        group_id: GroupId,
        since_seq: u64,
        limit: Option<usize>,
    ) -> Result<PenEntriesSnapshot> {
        self.get_active_entries_with_budget(group_id, since_seq, limit, MAX_ENTRIES_PAGE_BYTES)
    }

    /// Paginated active entries query with an explicit cumulative byte budget (always includes
    /// at least 1 entry when available so catch-up is guaranteed to make forward progress).
    pub fn get_active_entries_with_budget(
        &self,
        group_id: GroupId,
        since_seq: u64,
        limit: Option<usize>,
        max_page_bytes: usize,
    ) -> Result<PenEntriesSnapshot> {
        let since_seq_i64 = i64::try_from(since_seq).map_err(|_| {
            RegistryError::BadRequest(
                "since_seq exceeds maximum supported value (i64::MAX)".to_owned(),
            )
        })?;
        let effective_limit = match limit {
            Some(0) => {
                return Err(RegistryError::BadRequest(
                    "limit must be at least 1".to_owned(),
                ));
            }
            Some(n) => n.min(MAX_ENTRIES_PAGE_LIMIT),
            None => DEFAULT_ENTRIES_PAGE_LIMIT,
        };
        let fetch_limit_i64 = (effective_limit as i64) + 1;

        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let (entries, has_more) = {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT seq, owner_epoch, entry_hash, is_spine, cbor_bytes
                 FROM log_entries
                 WHERE group_id = ?1 AND is_rolled_back = 0 AND superseded_at IS NULL AND seq > ?2
                 ORDER BY seq ASC
                 LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![group_id.as_bytes().as_slice(), since_seq_i64, fetch_limit_i64],
                |r| {
                    let seq: i64 = r.get(0)?;
                    let owner_epoch: i64 = r.get(1)?;
                    let hash: Vec<u8> = r.get(2)?;
                    let is_spine: i64 = r.get(3)?;
                    let cbor: Vec<u8> = r.get(4)?;
                    Ok(StoredLogEntry {
                        seq: seq as u64,
                        owner_epoch: owner_epoch as u64,
                        entry_hash: hex::encode(hash),
                        is_spine: is_spine != 0,
                        entry_cbor_hex: hex::encode(cbor),
                    })
                },
            )?;

            let mut out = Vec::with_capacity(effective_limit.min(256));
            let mut more = false;
            let mut page_bytes: usize = 0;

            for row_res in rows {
                let entry = row_res?;
                if out.len() >= effective_limit {
                    more = true;
                    break;
                }
                // Conservative serialized JSON size of this StoredLogEntry element.
                let entry_bytes = entry
                    .entry_cbor_hex
                    .len()
                    .saturating_add(entry.entry_hash.len())
                    .saturating_add(192);
                if !out.is_empty() && page_bytes.saturating_add(entry_bytes) > max_page_bytes {
                    more = true;
                    break;
                }
                page_bytes = page_bytes.saturating_add(entry_bytes);
                out.push(entry);
            }
            (out, more)
        };

        let next_since_seq = entries.last().map_or(since_seq, |e| e.seq);
        let allowed_relay_urls = self.allowed_relay_urls_for(pen.plan_tier, &pen.pinned_relay_url);
        Ok(PenEntriesSnapshot {
            group_id: group_id.to_hex(),
            head_seq: pen.state.head_seq(),
            head_hash: pen.state.head_hash().to_hex(),
            owner_epoch: pen.state.owner_epoch(),
            recovery_epoch: pen.state.recovery_epoch(),
            gmk_epoch: pen.state.gmk_epoch(),
            frozen: pen.state.is_frozen(),
            plan_tier: pen.plan_tier,
            pinned_relay_url: pen.pinned_relay_url.clone(),
            allowed_relay_urls,
            entries,
            has_more,
            next_since_seq,
        })
    }

    /// Subscribes to live watch events for `group_id` and returns any backlog entries
    /// with `seq > since_seq` alongside the broadcast receiver.
    pub fn subscribe_watch(
        &self,
        group_id: GroupId,
        since_seq: Option<u64>,
    ) -> Result<(Vec<WatchEvent>, broadcast::Receiver<WatchEvent>)> {
        let (backlog, rx, _auth_rx) = self.subscribe_watch_with_auth(group_id, since_seq)?;
        Ok((backlog, rx))
    }

    /// Subscribes to live watch events and auth/freeze invalidation notifications for `group_id`,
    /// returning backlog entries with `seq > since_seq`, the broadcast receiver, and the auth-change
    /// watch receiver.
    pub fn subscribe_watch_with_auth(
        &self,
        group_id: GroupId,
        since_seq: Option<u64>,
    ) -> Result<(
        Vec<WatchEvent>,
        broadcast::Receiver<WatchEvent>,
        watch::Receiver<u64>,
    )> {
        let since_i64 = match since_seq {
            Some(s) => Some(i64::try_from(s).map_err(|_| {
                RegistryError::BadRequest(
                    "since_seq exceeds maximum supported value (i64::MAX)".to_owned(),
                )
            })?),
            None => None,
        };
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let rx = pen.watch_tx.subscribe();
        let auth_rx = pen.watch_auth_tx.subscribe();
        let mut backlog = Vec::new();
        if let Some(since) = since_i64 {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT seq, owner_epoch, entry_hash, cbor_bytes
                 FROM log_entries
                 WHERE group_id = ?1 AND is_rolled_back = 0 AND superseded_at IS NULL AND seq > ?2
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(
                params![group_id.as_bytes().as_slice(), since],
                |r| {
                    let seq: i64 = r.get(0)?;
                    let owner_epoch: i64 = r.get(1)?;
                    let hash: Vec<u8> = r.get(2)?;
                    let cbor: Vec<u8> = r.get(3)?;
                    Ok((seq as u64, owner_epoch as u64, hash, cbor))
                },
            )?;
            for row in rows {
                let (seq, owner_epoch, hash, cbor) = row?;
                let mut cp_hex = None;
                if let Ok(parsed) = SignedLogEntry::from_canonical_cbor(&cbor)
                    && let LogOp::EmitCheckpoint(cp) = parsed.body.op
                {
                    let cp_bytes: Option<Vec<u8>> = conn
                        .query_row(
                            "SELECT cbor_bytes FROM checkpoint_blobs
                             WHERE group_id = ?1 AND blob_hash = ?2",
                            params![
                                group_id.as_bytes().as_slice(),
                                cp.checkpoint_blob_hash.as_bytes().as_slice(),
                            ],
                            |r| r.get(0),
                        )
                        .optional()?;
                    cp_hex = cp_bytes.map(hex::encode);
                }
                backlog.push(WatchEvent {
                    group_id: group_id.to_hex(),
                    seq,
                    owner_epoch,
                    entry_hash: hex::encode(hash),
                    entry_cbor_hex: hex::encode(cbor),
                    checkpoint_blob_cbor_hex: cp_hex,
                });
            }
        }
        Ok((backlog, rx, auth_rx))
    }

    /// Fetches a single out-of-line `1.15 KB` `WrappedGmk` canonical CBOR blob strictly by
    /// `WrapBlobKey = (group_id, owner_epoch, gmk_epoch, device_pubkey)`.
    pub fn get_wrap_blob(&self, key: WrapBlobKey) -> Result<Vec<u8>> {
        let owner_epoch_i64 = i64::try_from(key.owner_epoch).map_err(|_| {
            RegistryError::BadRequest("owner_epoch exceeds i64::MAX".to_owned())
        })?;
        let gmk_epoch_i64 = i64::try_from(key.gmk_epoch).map_err(|_| {
            RegistryError::BadRequest("gmk_epoch exceeds i64::MAX".to_owned())
        })?;
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT cbor_bytes FROM wrap_blobs
                 WHERE group_id = ?1 AND owner_epoch = ?2 AND gmk_epoch = ?3 AND device_pubkey = ?4",
                params![
                    key.group_id.as_bytes().as_slice(),
                    owner_epoch_i64,
                    gmk_epoch_i64,
                    key.device_pubkey.as_bytes().as_slice(),
                ],
                |r| r.get(0),
            )
            .optional()?;
        bytes.ok_or_else(|| RegistryError::NotFound("wrap blob not found".to_owned()))
    }

    /// Fetches an out-of-line `CheckpointBlob` canonical CBOR blob by `(group_id, blob_hash)`.
    pub fn get_checkpoint_blob(&self, group_id: GroupId, blob_hash: EntryHash) -> Result<Vec<u8>> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT cbor_bytes FROM checkpoint_blobs
                 WHERE group_id = ?1 AND blob_hash = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    blob_hash.as_bytes().as_slice(),
                ],
                |r| r.get(0),
            )
            .optional()?;
        bytes.ok_or_else(|| RegistryError::NotFound("checkpoint blob not found".to_owned()))
    }

    /// Stores or overwrites the single signed [`RevocationAck`] row per `(group_id, host_pubkey)`,
    /// strictly outside the Layer-0 hash chain.
    pub fn put_revocation_ack(
        &self,
        group_id: GroupId,
        ack: &RevocationAck,
        now_unix: i64,
    ) -> Result<()> {
        if ack.body.group_id != group_id {
            return Err(RegistryError::BadRequest(
                "RevocationAck group_id mismatch".to_owned(),
            ));
        }
        ack.verify()?;

        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        // Hold per-pen read lock while verifying bounds & matching log_entries row
        // (lock order: PenRuntime -> SQLite mutex).
        let pen = pen_arc.read().expect("pen rwlock poisoned");
        if !pen.state.is_host_active(&ack.body.host_pubkey) {
            return Err(RegistryError::Forbidden(
                "RevocationAck signer is not an active host of this pen".to_owned(),
            ));
        }
        let current_owner_epoch = pen.state.owner_epoch();
        let head_seq = pen.state.head_seq();
        if ack.body.owner_epoch == 0 || ack.body.owner_epoch > current_owner_epoch {
            return Err(RegistryError::BadRequest(format!(
                "RevocationAck owner_epoch {} out of bounds (1..={current_owner_epoch})",
                ack.body.owner_epoch
            )));
        }
        if ack.body.acked_seq == 0 || ack.body.acked_seq > head_seq {
            return Err(RegistryError::BadRequest(format!(
                "RevocationAck acked_seq {} out of bounds (1..={head_seq})",
                ack.body.acked_seq
            )));
        }
        let ack_owner_epoch_i64 = i64::try_from(ack.body.owner_epoch).map_err(|_| {
            RegistryError::BadRequest("RevocationAck owner_epoch exceeds i64::MAX".to_owned())
        })?;
        let ack_seq_i64 = i64::try_from(ack.body.acked_seq).map_err(|_| {
            RegistryError::BadRequest("RevocationAck acked_seq exceeds i64::MAX".to_owned())
        })?;

        let ack_cbor = ack.to_canonical_cbor()?;
        let mut conn = self.db.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Verify the acked (owner_epoch, seq, entry_hash) matches a real retained active entry.
        let stored_hash: Option<Vec<u8>> = tx
            .query_row(
                "SELECT entry_hash FROM log_entries
                 WHERE group_id = ?1 AND owner_epoch = ?2 AND seq = ?3 AND is_rolled_back = 0",
                params![
                    group_id.as_bytes().as_slice(),
                    ack_owner_epoch_i64,
                    ack_seq_i64,
                ],
                |r| r.get(0),
            )
            .optional()?;
        let Some(stored_hash_bytes) = stored_hash else {
            return Err(RegistryError::BadRequest(format!(
                "RevocationAck references unknown or pruned log entry (owner_epoch={}, seq={})",
                ack.body.owner_epoch, ack.body.acked_seq
            )));
        };
        if stored_hash_bytes.as_slice() != ack.body.acked_entry_hash.as_bytes() {
            return Err(RegistryError::BadRequest(format!(
                "RevocationAck acked_entry_hash does not match stored entry at (owner_epoch={}, seq={})",
                ack.body.owner_epoch, ack.body.acked_seq
            )));
        }

        // Reject stale ack regression within the same owner_epoch while allowing
        // higher owner_epoch (after RotateOwner rollback) or higher/equal acked_seq.
        let prev: Option<Vec<u8>> = tx
            .query_row(
                "SELECT cbor_bytes FROM revocation_acks WHERE group_id = ?1 AND host_pubkey = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    ack.body.host_pubkey.as_bytes().as_slice(),
                ],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(prev_bytes) = prev
            && let Ok(prev_ack) = RevocationAck::from_canonical_cbor(&prev_bytes)
            && (ack.body.owner_epoch < prev_ack.body.owner_epoch
                || (ack.body.owner_epoch == prev_ack.body.owner_epoch
                    && ack.body.acked_seq < prev_ack.body.acked_seq))
        {
            return Err(RegistryError::Conflict(
                "stale RevocationAck rejected (older epoch or seq)".to_owned(),
            ));
        }

        tx.execute(
            "INSERT INTO revocation_acks (group_id, host_pubkey, cbor_bytes, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(group_id, host_pubkey) DO UPDATE
             SET cbor_bytes = excluded.cbor_bytes, updated_at = excluded.updated_at",
            params![
                group_id.as_bytes().as_slice(),
                ack.body.host_pubkey.as_bytes().as_slice(),
                ack_cbor.as_slice(),
                now_unix,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all overwritten host `RevocationAck` rows for `group_id`.
    pub fn list_revocation_acks(&self, group_id: GroupId) -> Result<Vec<StoredRevocationAck>> {
        if !self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenNotFound);
        }
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT host_pubkey, cbor_bytes, updated_at
             FROM revocation_acks
             WHERE group_id = ?1
             ORDER BY host_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![group_id.as_bytes().as_slice()], |r| {
            let pk: Vec<u8> = r.get(0)?;
            let cbor: Vec<u8> = r.get(1)?;
            let updated_at: i64 = r.get(2)?;
            Ok(StoredRevocationAck {
                host_pubkey: hex::encode(pk),
                updated_at,
                ack_cbor_hex: hex::encode(cbor),
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Step 1 of 2-step invites: Owner registers `(invite_id, submit_token_hash, ttl_secs)`.
    /// Registry never receives `invite_secret` or `bind_key`.
    pub fn register_invite(
        &self,
        group_id: GroupId,
        invite_id: InviteId,
        submit_token_hash: SubmitTokenHash,
        ttl_secs: u64,
        now_unix: i64,
    ) -> Result<i64> {
        if !self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenNotFound);
        }
        if ttl_secs == 0 || ttl_secs > MAX_INVITE_TTL_SECS {
            return Err(RegistryError::BadRequest(format!(
                "invite ttl_secs must be in 1..={MAX_INVITE_TTL_SECS}"
            )));
        }
        let expires_at = now_unix.saturating_add(ttl_secs as i64);
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO pending_invites (
                group_id, invite_id, submit_token_hash, step2_submission_cbor, expires_at
             ) VALUES (?1, ?2, ?3, NULL, ?4)",
            params![
                group_id.as_bytes().as_slice(),
                invite_id.as_bytes().as_slice(),
                submit_token_hash.as_bytes().as_slice(),
                expires_at,
            ],
        )?;
        if inserted == 0 {
            return Err(RegistryError::Conflict(
                "invite_id already exists for this pen".to_owned(),
            ));
        }
        Ok(expires_at)
    }

    /// Step 2 of 2-step invites: Invitee submits canonical CBOR [`InviteSubmission`]
    /// authenticated strictly by `submit_token` (constant-time verified against stored
    /// `submit_token_hash`). Registry never sees `bind_key`.
    pub fn submit_invite(
        &self,
        group_id: GroupId,
        invite_id: InviteId,
        submit_token: &SubmitToken,
        submission: &InviteSubmission,
        now_unix: i64,
    ) -> Result<()> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;
        if submission.group_id != group_id || submission.invite_id != invite_id {
            return Err(RegistryError::BadRequest(
                "InviteSubmission group_id or invite_id mismatch".to_owned(),
            ));
        }
        // Verify pinned (genesis_hash, pk_owner) against this pen's Genesis state (#4322 #1).
        {
            let pen = pen_arc.read().expect("pen rwlock poisoned");
            if pen.state.is_frozen() {
                return Err(RegistryError::PenFrozen {
                    equiv_seq: pen.state.equiv_seq(),
                });
            }
            pen.state
                .verify_genesis_pin(&submission.genesis_hash, &submission.pk_owner)
                .map_err(|err| {
                    RegistryError::BadRequest(format!(
                        "InviteSubmission genesis pin verification failed: {err}"
                    ))
                })?;
        }
        // Validate invitee key material, invitee PoP over pinned transcript, and device PoP
        // (registry cannot verify bind_mac because it is blind to bind_key; Owner verifies
        // bind_mac before countersigning).
        submission.pk_owner.validate()?;
        submission.device_pubkey.validate()?;
        submission.device_ek.validate()?;
        verify_invite_submission_pop(submission)?;
        verify_device_pop(
            &submission.device_pubkey,
            &submission.group_id,
            &submission.device_ek,
            &submission.device_pop,
        )?;
        let submission_cbor = submission.to_canonical_cbor()?;

        let mut conn = self.db.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(Vec<u8>, Option<Vec<u8>>, i64)> = tx
            .query_row(
                "SELECT submit_token_hash, step2_submission_cbor, expires_at
                 FROM pending_invites
                 WHERE group_id = ?1 AND invite_id = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    invite_id.as_bytes().as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((stored_hash_vec, existing_submission, expires_at)) = row else {
            return Err(RegistryError::NotFound("invite not found".to_owned()));
        };
        if now_unix > expires_at {
            return Err(RegistryError::Unauthorized("invite has expired".to_owned()));
        }
        let stored_arr: [u8; 32] = stored_hash_vec
            .try_into()
            .map_err(|_| RegistryError::BadRequest("corrupt submit_token_hash".to_owned()))?;
        let registered_hash = SubmitTokenHash(stored_arr);
        verify_submit_token(submit_token, &registered_hash)
            .map_err(|_| RegistryError::Unauthorized("invalid invite submit_token".to_owned()))?;

        if existing_submission.is_some() {
            return Err(RegistryError::Conflict(
                "invite Step-2 submission already recorded".to_owned(),
            ));
        }

        tx.execute(
            "UPDATE pending_invites
             SET step2_submission_cbor = ?1
             WHERE group_id = ?2 AND invite_id = ?3",
            params![
                submission_cbor.as_slice(),
                group_id.as_bytes().as_slice(),
                invite_id.as_bytes().as_slice(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Owner fetches a registered invite (and its Step-2 `InviteSubmission` once posted).
    pub fn get_invite(&self, group_id: GroupId, invite_id: InviteId) -> Result<PendingInviteView> {
        if !self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenNotFound);
        }
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let row: Option<(Option<Vec<u8>>, i64)> = conn
            .query_row(
                "SELECT step2_submission_cbor, expires_at
                 FROM pending_invites
                 WHERE group_id = ?1 AND invite_id = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    invite_id.as_bytes().as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((sub_cbor, expires_at)) = row else {
            return Err(RegistryError::NotFound("invite not found".to_owned()));
        };
        Ok(PendingInviteView {
            invite_id: hex::encode(invite_id.as_bytes()),
            expires_at,
            submitted: sub_cbor.is_some(),
            submission_cbor_hex: sub_cbor.map(hex::encode),
        })
    }

    /// Live ACME grant verification (`POST /internal/v2/verify-acme-grant`, `ns1` role ONLY)
    /// using the current wall-clock Unix timestamp.
    /// Zero positive caching — evaluates directly against live persisted [`AuthorityState`].
    pub fn verify_acme_grant_live(
        &self,
        req: &VerifyAcmeGrantRequest,
    ) -> Result<VerifyAcmeGrantResponse> {
        self.verify_acme_grant_live_at(req, unix_now_secs())
    }

    /// Live ACME grant verification at explicit wall-clock `now_unix` (`#4324 #4`), enforcing
    /// mandatory positive `expires_at_unix > now_unix` fail-closed and returning the complete
    /// Genesis-anchored zero-CBOR cryptographic proof bundle (`genesis_pk_owner`,
    /// `genesis_pk_recovery`, ordered `key_rotations`, `expires_at_unix`, `grant_sig`, etc.).
    pub fn verify_acme_grant_live_at(
        &self,
        req: &VerifyAcmeGrantRequest,
        now_unix: i64,
    ) -> Result<VerifyAcmeGrantResponse> {
        let group_id = GroupId(decode_lower_hex_fixed::<32>(&req.group_id, "group_id")?);
        let host_pubkey =
            Ed25519PublicKey(decode_lower_hex_fixed::<32>(&req.host_pubkey, "host_pubkey")?);
        let signer_pubkey = Ed25519PublicKey(decode_lower_hex_fixed::<32>(
            &req.signer_pubkey,
            "signer_pubkey",
        )?);
        let grant_id = GrantId(decode_lower_hex_fixed::<16>(&req.grant_id, "grant_id")?);

        let expected_commit = match req.scope.as_str() {
            "root" => {
                if req
                    .expected_dns_scope_commit
                    .as_deref()
                    .is_some_and(|s| !s.is_empty())
                {
                    return Err(RegistryError::BadRequest(
                        "root scope must not carry expected_dns_scope_commit".to_owned(),
                    ));
                }
                None
            }
            "subpen" => {
                let raw = req.expected_dns_scope_commit.as_deref().ok_or_else(|| {
                    RegistryError::BadRequest(
                        "subpen scope requires 64-hex expected_dns_scope_commit".to_owned(),
                    )
                })?;
                let bytes = decode_lower_hex_fixed::<32>(raw, "expected_dns_scope_commit")?;
                Some(DnsScopeCommit(bytes))
            }
            other => {
                return Err(RegistryError::BadRequest(format!(
                    "invalid scope {other:?} (want 'root' or 'subpen')"
                )));
            }
        };

        let Some(pen_arc) = self.pens.get(&group_id).map(|r| r.value().clone()) else {
            return Ok(VerifyAcmeGrantResponse::denied(
                PlanTier::Free.as_str().to_owned(),
                "unknown group_id",
            ));
        };

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let tier = pen.plan_tier.as_str().to_owned();
        let state = &pen.state;

        let deny = |reason: &str| Ok(VerifyAcmeGrantResponse::denied(tier.clone(), reason));

        if state.is_frozen() {
            return deny("pen is frozen due to equivocation");
        }
        if state.revoked_grants().contains(&grant_id) {
            return deny("grant_id has been revoked");
        }
        let Some(grant) = state.active_grants().get(&grant_id) else {
            return deny("grant_id is not active");
        };
        if grant.owner_epoch != state.owner_epoch() {
            return deny("grant_id was issued in a superseded owner_epoch");
        }
        if grant.expires_at_unix <= 0 {
            return deny("grant expires_at_unix must be positive");
        }
        if grant.expires_at_unix <= now_unix {
            return deny("grant_id has expired");
        }
        if !state.is_host_active(&host_pubkey) {
            return deny("host_pubkey is not an active compliant host");
        }
        if grant.host_pubkey != host_pubkey {
            return deny("grant host_pubkey mismatch");
        }
        if signer_pubkey != grant.issuer_pubkey {
            return deny("signer_pubkey does not match CertGrant issuer_pubkey");
        }

        let issuer_is_active_owner = grant.issuer_pubkey == state.pk_owner()
            && state.owner_key_alg() >= state.min_sig_alg();

        match (req.scope.as_str(), &grant.scope) {
            ("root", CertGrantScope::RootPen) => {
                if !issuer_is_active_owner {
                    return deny(
                        "root scope CertGrant issuer_pubkey is not active compliant pk_owner",
                    );
                }
            }
            (
                "subpen",
                CertGrantScope::SubPen {
                    subpen_id,
                    dns_scope_commit,
                },
            ) => {
                let expected = expected_commit.expect("validated above");
                if !expected.ct_eq(dns_scope_commit) {
                    return deny("expected_dns_scope_commit mismatch");
                }
                let Some(active_commit) = state.subpen_commits().get(subpen_id) else {
                    return deny("subpen commitment no longer active");
                };
                if !active_commit.ct_eq(dns_scope_commit) {
                    return deny("subpen grant commitment mismatch");
                }
                if !issuer_is_active_owner
                    && !state.is_subpen_admin_active(&grant.issuer_pubkey, subpen_id)
                {
                    return deny(
                        "subpen scope CertGrant issuer_pubkey is no longer active pk_owner or delegated SubPenAdmin",
                    );
                }
            }
            ("root", CertGrantScope::SubPen { .. }) => {
                return deny("subpen grant cannot authorize root scope");
            }
            ("subpen", CertGrantScope::RootPen) => {
                return deny("root grant cannot authorize subpen scope");
            }
            _ => return deny("invalid scope"),
        }

        let proof = match state.acme_grant_proof_bundle(&grant_id) {
            Ok(bundle) => bundle,
            Err(err) => return deny(&err.to_string()),
        };
        if let Err(err) = proof.verify(
            &group_id,
            &grant_id,
            &host_pubkey,
            expected_commit.as_ref(),
            Some(now_unix),
        ) {
            return deny(&err.to_string());
        }

        let key_rotations = proof
            .key_rotations
            .into_iter()
            .map(|step| match step {
                KeyRotationProof::Owner {
                    owner_epoch,
                    new_pk_owner,
                    recovery_sig,
                } => VerifyAcmeKeyRotation {
                    kind: "owner".to_owned(),
                    owner_epoch,
                    recovery_epoch: None,
                    new_pk_owner: Some(new_pk_owner.to_hex()),
                    recovery_sig: Some(hex::encode(recovery_sig.as_bytes())),
                    new_pk_recovery: None,
                    owner_sig: None,
                    old_recovery_sig: None,
                },
                KeyRotationProof::Recovery {
                    owner_epoch,
                    recovery_epoch,
                    new_pk_recovery,
                    owner_sig,
                    old_recovery_sig,
                } => VerifyAcmeKeyRotation {
                    kind: "recovery".to_owned(),
                    owner_epoch,
                    recovery_epoch: Some(recovery_epoch),
                    new_pk_owner: None,
                    recovery_sig: None,
                    new_pk_recovery: Some(new_pk_recovery.to_hex()),
                    owner_sig: Some(hex::encode(owner_sig.as_bytes())),
                    old_recovery_sig: Some(hex::encode(old_recovery_sig.as_bytes())),
                },
            })
            .collect();

        Ok(VerifyAcmeGrantResponse {
            allowed: true,
            tier,
            reason: None,
            owner_epoch: proof.owner_epoch,
            recovery_epoch: proof.recovery_epoch,
            genesis_pk_owner: Some(proof.genesis_pk_owner.to_hex()),
            genesis_pk_recovery: Some(proof.genesis_pk_recovery.to_hex()),
            pk_owner: Some(proof.pk_owner.to_hex()),
            pk_recovery: Some(proof.pk_recovery.to_hex()),
            issuer_pubkey: Some(proof.issuer_pubkey.to_hex()),
            expires_at_unix: Some(proof.expires_at_unix),
            grant_sig: Some(hex::encode(proof.grant_sig.as_bytes())),
            subpen_id: proof.subpen_id.map(|id| id.to_hex()),
            delegation_sig: proof.delegation_sig.map(|sig| hex::encode(sig.as_bytes())),
            key_rotations,
        })
    }

    /// Applies an already-cryptographically-verified V2 billing proof atomically to SQLite
    /// (`billing_applied_events` idempotency, `billing_replaced_subs` anti-replay, strict
    /// monotonic `billing_seq`, Paid→Free grandfathering + Free relay pin).
    pub fn apply_verified_billing_proof(
        &self,
        proof: &VerifiedBillingProof,
        now_unix: i64,
    ) -> Result<BillingApplyOutcome> {
        let pen_arc = self
            .pens
            .get(&proof.group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let mut pen = pen_arc.write().expect("pen rwlock poisoned");

        let (already_applied, new_tier, new_billing_seq, new_active_sub, relay_seq, downgraded_to_free) = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            // 1. Idempotency check (V1 AppliedEvents parity).
            let seen: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM billing_applied_events
                     WHERE group_id = ?1 AND event_id = ?2",
                    params![proof.group_id.as_bytes().as_slice(), &proof.event_id],
                    |r| r.get(0),
                )
                .optional()?;
            if seen.is_some() {
                return Ok(BillingApplyOutcome {
                    response: SetPlanTierResponse {
                        ok: true,
                        group_id: proof.group_id_hex.clone(),
                        tier: pen.plan_tier.as_str().to_owned(),
                        billing_seq: pen.billing_seq,
                        already_applied: true,
                    },
                    relay_delta: None,
                });
            }

            // 2. ReplacedSubs guard: reject stale cancels or renewals for a replaced subscription.
            let replaced: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM billing_replaced_subs
                     WHERE group_id = ?1 AND subscription_id = ?2",
                    params![proof.group_id.as_bytes().as_slice(), &proof.subscription_id],
                    |r| r.get(0),
                )
                .optional()?;
            if replaced.is_some() {
                return Err(RegistryError::Conflict(format!(
                    "subscription_id {} has been replaced",
                    proof.subscription_id
                )));
            }

            // 3. Monotonic billing_seq guard.
            if proof.billing_seq <= pen.billing_seq {
                return Err(RegistryError::Conflict(format!(
                    "stale billing_seq {} <= current {}",
                    proof.billing_seq, pen.billing_seq
                )));
            }

            let old_tier = pen.plan_tier;
            let (target_tier, next_active_sub) = match proof.kind {
                BillingProofKind::Payment => {
                    if let Some(ref old_sub) = pen.active_sub_id
                        && old_sub != &proof.subscription_id
                    {
                        tx.execute(
                            "INSERT OR IGNORE INTO billing_replaced_subs (
                                group_id, subscription_id, replaced_at
                             ) VALUES (?1, ?2, ?3)",
                            params![
                                proof.group_id.as_bytes().as_slice(),
                                old_sub,
                                now_unix,
                            ],
                        )?;
                    }
                    (proof.target_tier, Some(proof.subscription_id.clone()))
                }
                BillingProofKind::Cancel => {
                    if pen.active_sub_id.as_deref() != Some(proof.subscription_id.as_str()) {
                        return Err(RegistryError::Conflict(format!(
                            "cancel subscription_id {} does not match active subscription {:?}",
                            proof.subscription_id, pen.active_sub_id
                        )));
                    }
                    tx.execute(
                        "INSERT OR IGNORE INTO billing_replaced_subs (
                            group_id, subscription_id, replaced_at
                         ) VALUES (?1, ?2, ?3)",
                        params![
                            proof.group_id.as_bytes().as_slice(),
                            &proof.subscription_id,
                            now_unix,
                        ],
                    )?;
                    (PlanTier::Free, None)
                }
            };

            tx.execute(
                "UPDATE pens
                 SET plan_tier = ?1, active_sub_id = ?2, billing_seq = ?3
                 WHERE group_id = ?4",
                params![
                    target_tier.as_str(),
                    next_active_sub.as_deref(),
                    proof.billing_seq as i64,
                    proof.group_id.as_bytes().as_slice(),
                ],
            )?;

            tx.execute(
                "INSERT INTO billing_applied_events (group_id, event_id, applied_at)
                 VALUES (?1, ?2, ?3)",
                params![
                    proof.group_id.as_bytes().as_slice(),
                    &proof.event_id,
                    now_unix,
                ],
            )?;

            let downgraded = old_tier.is_paid() && !target_tier.is_paid();
            let seq = bump_relay_acl_seq(&tx)?;
            tx.commit()?;
            (
                false,
                target_tier,
                proof.billing_seq,
                next_active_sub,
                seq,
                downgraded,
            )
        };

        pen.plan_tier = new_tier;
        pen.billing_seq = new_billing_seq;
        pen.active_sub_id = new_active_sub;

        let upserts: Vec<PeerRelayState> = if pen.state.is_frozen() {
            Vec::new()
        } else {
            pen.state
                .active_devices()
                .keys()
                .map(|pk| PeerRelayState {
                    peer_id: *pk.as_bytes(),
                    group_id: proof.group_id,
                    plan_tier: new_tier,
                    pinned_relay_url: pen.pinned_relay_url.clone(),
                    active: true,
                })
                .collect()
        };

        let relay_delta = Some(RelayAclDelta {
            seq: relay_seq,
            group_id: proof.group_id,
            plan_tier: new_tier,
            pinned_relay_url: pen.pinned_relay_url.clone(),
            upserts,
            revocations: Vec::new(),
            revoke_on_non_pinned_relays: downgraded_to_free,
        });

        Ok(BillingApplyOutcome {
            response: SetPlanTierResponse {
                ok: true,
                group_id: proof.group_id_hex.clone(),
                tier: new_tier.as_str().to_owned(),
                billing_seq: new_billing_seq,
                already_applied,
            },
            relay_delta,
        })
    }

    /// Garbage-collects ONLY rows where `superseded_at IS NOT NULL AND now_unix - superseded_at > 30 days`
    /// (Quint fix #2) and NEVER deletes Genesis, `RotateOwner`, or `RotateRecoveryKey` spine entries.
    /// Also removes expired `pending_invites` and advances in-memory `AuthorityState` archive GC.
    pub fn gc_expired(&self, now_unix: i64) -> Result<GcReport> {
        let report = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let log_entries_deleted = tx.execute(
                "DELETE FROM log_entries
                 WHERE superseded_at IS NOT NULL
                   AND (?1 - superseded_at) > ?2
                   AND is_spine = 0",
                params![now_unix, ROLLBACK_RETENTION_SECS],
            )?;
            let wrap_blobs_deleted = tx.execute(
                "DELETE FROM wrap_blobs
                 WHERE superseded_at IS NOT NULL
                   AND (?1 - superseded_at) > ?2",
                params![now_unix, ROLLBACK_RETENTION_SECS],
            )?;

            // Collect candidate expired checkpoint_blobs (superseded_at IS NOT NULL AND age > 30d)
            // and NEVER delete any checkpoint_blob still referenced by a retained EmitCheckpoint
            // entry in log_entries (or any active checkpoint with superseded_at IS NULL).
            let candidate_cps: Vec<(Vec<u8>, Vec<u8>)> = {
                let mut stmt = tx.prepare(
                    "SELECT group_id, blob_hash
                     FROM checkpoint_blobs
                     WHERE superseded_at IS NOT NULL
                       AND (?1 - superseded_at) > ?2",
                )?;
                let rows = stmt.query_map(params![now_unix, ROLLBACK_RETENTION_SECS], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            let mut checkpoint_blobs_deleted = 0usize;
            if !candidate_cps.is_empty() {
                let mut group_ids: BTreeSet<Vec<u8>> = BTreeSet::new();
                for (gid, _) in &candidate_cps {
                    group_ids.insert(gid.clone());
                }
                let mut protected: BTreeSet<(Vec<u8>, Vec<u8>)> = BTreeSet::new();
                {
                    let mut stmt =
                        tx.prepare("SELECT cbor_bytes FROM log_entries WHERE group_id = ?1")?;
                    for gid in &group_ids {
                        let rows =
                            stmt.query_map(params![gid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
                        for row in rows {
                            let cbor = row?;
                            if let Ok(entry) = SignedLogEntry::from_canonical_cbor(&cbor)
                                && let LogOp::EmitCheckpoint(cp) = entry.body.op
                            {
                                protected.insert((
                                    gid.clone(),
                                    cp.checkpoint_blob_hash.as_bytes().to_vec(),
                                ));
                            }
                        }
                    }
                }
                for (gid, blob_hash) in candidate_cps {
                    if !protected.contains(&(gid.clone(), blob_hash.clone())) {
                        checkpoint_blobs_deleted += tx.execute(
                            "DELETE FROM checkpoint_blobs
                             WHERE group_id = ?1 AND blob_hash = ?2 AND superseded_at IS NOT NULL",
                            params![gid.as_slice(), blob_hash.as_slice()],
                        )?;
                    }
                }
            }
            let pending_invites_deleted = tx.execute(
                "DELETE FROM pending_invites WHERE expires_at < ?1",
                params![now_unix],
            )?;
            tx.commit()?;

            GcReport {
                log_entries_deleted,
                wrap_blobs_deleted,
                checkpoint_blobs_deleted,
                pending_invites_deleted,
            }
        };

        // Advance logical retention clock & archive GC on every loaded AuthorityState.
        for entry in self.pens.iter() {
            let mut pen = entry.value().write().expect("pen rwlock poisoned");
            let created_at = pen.created_at;
            advance_state_clock(&mut pen.state, created_at, now_unix);
            pen.state.gc_expired_archive();
        }

        Ok(report)
    }

    /// Exports the full authoritative relay ACL snapshot `(relay_acl_seq, Vec<PeerRelayState>)`
    /// across all non-frozen pens.
    pub fn export_full_relay_snapshot(&self) -> Result<(u64, Vec<PeerRelayState>)> {
        let seq: u64 = {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let v: i64 = conn.query_row("SELECT seq FROM relay_acl_seq WHERE id = 1", [], |r| {
                r.get(0)
            })?;
            v as u64
        };

        let mut peers = Vec::new();
        for entry in self.pens.iter() {
            let pen = entry.value().read().expect("pen rwlock poisoned");
            if pen.state.is_frozen() {
                continue;
            }
            let group_id = pen.state.group_id();
            for pk in pen.state.active_devices().keys() {
                peers.push(PeerRelayState {
                    peer_id: *pk.as_bytes(),
                    group_id,
                    plan_tier: pen.plan_tier,
                    pinned_relay_url: pen.pinned_relay_url.clone(),
                    active: true,
                });
            }
        }
        Ok((seq, peers))
    }

    /// Returns the current global `relay_acl_seq` counter.
    pub fn current_relay_acl_seq(&self) -> Result<u64> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let v: i64 =
            conn.query_row("SELECT seq FROM relay_acl_seq WHERE id = 1", [], |r| r.get(0))?;
        Ok(v as u64)
    }

    /// Checks caller authorization roles against a pen's live Layer-0 `AuthorityState`.
    pub fn inspect_caller_role(
        &self,
        group_id: GroupId,
        caller: &Ed25519PublicKey,
    ) -> Result<CallerAuthInfo> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let state = &pen.state;
        let is_owner = *caller == state.pk_owner();
        let is_recovery = *caller == state.pk_recovery();
        let is_active_device =
            !state.revoked_pubkeys().contains(caller) && state.active_devices().contains_key(caller);
        let is_active_host = state.is_host_active(caller);
        let is_frozen = state.is_frozen();
        Ok(CallerAuthInfo {
            is_owner,
            is_recovery,
            is_active_device,
            is_active_host,
            is_frozen,
        })
    }

    /// Returns count of stored `billing_applied_events` rows for a pen (useful in tests/metrics).
    pub fn count_billing_applied_events(&self, group_id: GroupId) -> Result<usize> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM billing_applied_events WHERE group_id = ?1",
            params![group_id.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    /// Returns count of stored `log_entries` rows (including superseded) for a pen (useful in tests/metrics).
    pub fn count_log_rows(&self, group_id: GroupId) -> Result<usize> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM log_entries WHERE group_id = ?1",
            params![group_id.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    /// Returns count of stored `wrap_blobs` rows (including superseded) for a pen.
    pub fn count_wrap_rows(&self, group_id: GroupId) -> Result<usize> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM wrap_blobs WHERE group_id = ?1",
            params![group_id.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    /// Returns count of stored `checkpoint_blobs` rows (including superseded) for a pen.
    pub fn count_checkpoint_rows(&self, group_id: GroupId) -> Result<usize> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM checkpoint_blobs WHERE group_id = ?1",
            params![group_id.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    /// Reloads all pens from SQLite on cold start (replaying non-rolled-back Layer-0 entries
    /// strictly through `AuthorityState` + `StrictV2Verifier`).
    fn reload_all_pens(&self) -> Result<()> {
        struct PenDbRow {
            group_id: Vec<u8>,
            plan_tier: String,
            pinned_relay_url: String,
            billing_seq: i64,
            active_sub_id: Option<String>,
            frozen_flag: i64,
            equiv_cbor: Option<Vec<u8>>,
            created_at: i64,
        }

        let pen_rows: Vec<PenDbRow> = {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT group_id, plan_tier, pinned_relay_url, billing_seq, active_sub_id,
                        frozen, equiv_entry_cbor, created_at
                 FROM pens",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(PenDbRow {
                    group_id: r.get(0)?,
                    plan_tier: r.get(1)?,
                    pinned_relay_url: r.get(2)?,
                    billing_seq: r.get(3)?,
                    active_sub_id: r.get(4)?,
                    frozen_flag: r.get(5)?,
                    equiv_cbor: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };

        let now_unix = unix_now_secs();
        for row in pen_rows {
            let gid_arr: [u8; 32] = row
                .group_id
                .try_into()
                .map_err(|_| RegistryError::BadRequest("corrupt group_id in pens table".to_owned()))?;
            let group_id = GroupId(gid_arr);
            let plan_tier = PlanTier::parse_strict(&row.plan_tier)?;
            let pinned_relay_url = row.pinned_relay_url;
            let billing_seq = row.billing_seq;
            let active_sub_id = row.active_sub_id;
            let frozen_flag = row.frozen_flag;
            let equiv_cbor = row.equiv_cbor;
            let created_at = row.created_at;

            // Load all retained log entries ordered chronologically across epochs
            // (`owner_epoch ASC, seq ASC`).
            struct LoadedLogRow {
                seq: u64,
                owner_epoch: u64,
                is_spine: bool,
                is_rolled_back: bool,
                entry: SignedLogEntry,
            }

            let raw_rows: Vec<(i64, i64, Vec<u8>, i64, i64)> = {
                let conn = self.db.lock().expect("sqlite lock poisoned");
                let mut stmt = conn.prepare(
                    "SELECT seq, owner_epoch, cbor_bytes, is_spine, is_rolled_back
                     FROM log_entries
                     WHERE group_id = ?1
                     ORDER BY owner_epoch ASC, seq ASC",
                )?;
                let rows = stmt.query_map(params![group_id.as_bytes().as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };

            if raw_rows.is_empty() {
                continue;
            }

            let mut loaded_rows = Vec::with_capacity(raw_rows.len());
            for (seq, owner_epoch, cbor, is_spine, is_rolled_back) in raw_rows {
                let entry = SignedLogEntry::from_canonical_cbor(&cbor)?;
                loaded_rows.push(LoadedLogRow {
                    seq: seq as u64,
                    owner_epoch: owner_epoch as u64,
                    is_spine: is_spine != 0,
                    is_rolled_back: is_rolled_back != 0,
                    entry,
                });
            }

            let mut active_rows: Vec<&LoadedLogRow> =
                loaded_rows.iter().filter(|r| !r.is_rolled_back).collect();
            active_rows.sort_by_key(|r| r.seq);

            let latest_active_cp_idx = active_rows
                .iter()
                .rposition(|r| matches!(r.entry.body.op, LogOp::EmitCheckpoint(_)));
            let has_pre_cp_gap = latest_active_cp_idx.is_some_and(|cp_idx| {
                let cp_seq = active_rows[cp_idx].seq;
                (cp_idx as u64 + 1) != cp_seq
                    || active_rows[..=cp_idx]
                        .iter()
                        .enumerate()
                        .any(|(i, r)| r.seq != (i as u64) + 1)
            });

            let load_cp_blob = |op_hash: EntryHash| -> Result<Option<CheckpointBlob>> {
                let conn = self.db.lock().expect("sqlite lock poisoned");
                let raw: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT cbor_bytes FROM checkpoint_blobs
                         WHERE group_id = ?1 AND blob_hash = ?2",
                        params![
                            group_id.as_bytes().as_slice(),
                            op_hash.as_bytes().as_slice(),
                        ],
                        |r| r.get(0),
                    )
                    .optional()?;
                match raw {
                    Some(b) => Ok(Some(CheckpointBlob::from_canonical_cbor(&b)?)),
                    None => Ok(None),
                }
            };

            let mut state = if has_pre_cp_gap {
                let cp_idx = latest_active_cp_idx.expect("checked has_pre_cp_gap");
                let genesis_row = active_rows
                    .first()
                    .filter(|r| r.seq == 1)
                    .ok_or_else(|| {
                        RegistryError::BadRequest(
                            "missing Genesis entry at seq 1 during cold-start reload".to_owned(),
                        )
                    })?;
                let cp_row = active_rows[cp_idx];
                let LogOp::EmitCheckpoint(ref cp_op) = cp_row.entry.body.op else {
                    unreachable!("latest_active_cp_idx points to EmitCheckpoint");
                };
                let latest_cp_blob =
                    load_cp_blob(cp_op.checkpoint_blob_hash)?.ok_or_else(|| {
                        RegistryError::NotFound(format!(
                            "missing CheckpointBlob {} for retained EmitCheckpoint seq {}",
                            cp_op.checkpoint_blob_hash.to_hex(),
                            cp_row.seq
                        ))
                    })?;

                let spine_entries: Vec<SignedLogEntry> = active_rows[1..cp_idx]
                    .iter()
                    .filter(|r| r.is_spine)
                    .map(|r| r.entry.clone())
                    .collect();

                // Collect all post-checkpoint tail rows in chronological `(owner_epoch, seq)`
                // order, skipping any rolled-back epoch that was partially GC'd.
                let mut by_epoch: BTreeMap<u64, Vec<&LoadedLogRow>> = BTreeMap::new();
                for r in &loaded_rows {
                    if r.owner_epoch > cp_row.owner_epoch
                        || (r.owner_epoch == cp_row.owner_epoch && r.seq > cp_row.seq)
                    {
                        by_epoch.entry(r.owner_epoch).or_default().push(r);
                    }
                }
                let mut tail_entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = Vec::new();
                for (epoch, epoch_rows) in by_epoch {
                    let has_rolled_back = epoch_rows.iter().any(|r| r.is_rolled_back);
                    let contiguous = if epoch == cp_row.owner_epoch {
                        epoch_rows
                            .iter()
                            .enumerate()
                            .all(|(i, r)| r.seq == cp_row.seq + 1 + (i as u64))
                    } else if let Some(first) = epoch_rows.first() {
                        matches!(first.entry.body.op, LogOp::RotateOwner(_))
                            && epoch_rows
                                .iter()
                                .enumerate()
                                .all(|(i, r)| r.seq == first.seq + (i as u64))
                    } else {
                        true
                    };
                    for r in epoch_rows {
                        if has_rolled_back && !contiguous && r.is_rolled_back {
                            continue;
                        }
                        let blob = if let LogOp::EmitCheckpoint(ref op) = r.entry.body.op {
                            load_cp_blob(op.checkpoint_blob_hash)?
                        } else {
                            None
                        };
                        tail_entries.push((r.entry.clone(), blob));
                    }
                }

                AuthorityState::from_spine_and_checkpoint_strict(
                    &genesis_row.entry,
                    &spine_entries,
                    &cp_row.entry,
                    &latest_cp_blob,
                    &tail_entries,
                )?
            } else {
                let mut iter = loaded_rows.into_iter();
                let first = iter.next().expect("checked non-empty");
                let mut state =
                    AuthorityState::from_genesis_with_verifier(first.entry, &StrictV2Verifier)?;

                for row in iter {
                    let cp_blob = if let LogOp::EmitCheckpoint(ref op) = row.entry.body.op {
                        load_cp_blob(op.checkpoint_blob_hash)?
                    } else {
                        None
                    };
                    state.apply_entry_with_verifier(row.entry, cp_blob, &StrictV2Verifier)?;
                }
                state
            };

            if frozen_flag != 0
                && let Some(raw_equiv) = equiv_cbor
            {
                let cand = SignedLogEntry::from_canonical_cbor(&raw_equiv)?;
                let _ = state.observe_conflicting_entry_with_verifier(&cand, &StrictV2Verifier)?;
            }

            advance_state_clock(&mut state, created_at, now_unix);
            let (watch_tx, _) = broadcast::channel(WATCH_BROADCAST_CAPACITY);
            let (watch_auth_tx, _) = watch::channel(0u64);
            self.pens.insert(
                group_id,
                Arc::new(RwLock::new(PenRuntime {
                    state,
                    plan_tier,
                    pinned_relay_url,
                    billing_seq: billing_seq as u64,
                    active_sub_id,
                    created_at,
                    watch_tx,
                    watch_auth_tx,
                })),
            );
        }

        Ok(())
    }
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

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE IF NOT EXISTS pens (
            group_id         BLOB PRIMARY KEY,
            plan_tier        TEXT NOT NULL,
            pinned_relay_url TEXT NOT NULL,
            billing_seq      INTEGER NOT NULL DEFAULT 0,
            active_sub_id    TEXT,
            latest_seq       INTEGER NOT NULL,
            owner_epoch      INTEGER NOT NULL,
            frozen           INTEGER NOT NULL DEFAULT 0,
            equiv_entry_cbor BLOB,
            created_at       INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS log_entries (
            group_id       BLOB NOT NULL,
            seq            INTEGER NOT NULL,
            owner_epoch    INTEGER NOT NULL,
            entry_hash     BLOB NOT NULL,
            cbor_bytes     BLOB NOT NULL,
            superseded_at  INTEGER,
            is_spine       INTEGER NOT NULL,
            is_rolled_back INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (group_id, owner_epoch, seq)
        );
        CREATE INDEX IF NOT EXISTS idx_log_entries_active
            ON log_entries (group_id, is_rolled_back, superseded_at, seq);
        CREATE INDEX IF NOT EXISTS idx_log_entries_gc
            ON log_entries (superseded_at) WHERE superseded_at IS NOT NULL;

        CREATE TABLE IF NOT EXISTS wrap_blobs (
            group_id      BLOB NOT NULL,
            owner_epoch   INTEGER NOT NULL,
            gmk_epoch     INTEGER NOT NULL,
            device_pubkey BLOB NOT NULL,
            cbor_bytes    BLOB NOT NULL,
            superseded_at INTEGER,
            PRIMARY KEY (group_id, owner_epoch, gmk_epoch, device_pubkey)
        );
        CREATE INDEX IF NOT EXISTS idx_wrap_blobs_gc
            ON wrap_blobs (superseded_at) WHERE superseded_at IS NOT NULL;

        CREATE TABLE IF NOT EXISTS checkpoint_blobs (
            group_id      BLOB NOT NULL,
            blob_hash     BLOB NOT NULL,
            cbor_bytes    BLOB NOT NULL,
            superseded_at INTEGER,
            PRIMARY KEY (group_id, blob_hash)
        );
        CREATE INDEX IF NOT EXISTS idx_checkpoint_blobs_gc
            ON checkpoint_blobs (superseded_at) WHERE superseded_at IS NOT NULL;

        CREATE TABLE IF NOT EXISTS revocation_acks (
            group_id    BLOB NOT NULL,
            host_pubkey BLOB NOT NULL,
            cbor_bytes  BLOB NOT NULL,
            updated_at  INTEGER NOT NULL,
            PRIMARY KEY (group_id, host_pubkey)
        );

        CREATE TABLE IF NOT EXISTS pending_invites (
            group_id              BLOB NOT NULL,
            invite_id             BLOB NOT NULL,
            submit_token_hash     BLOB NOT NULL,
            step2_submission_cbor BLOB,
            expires_at            INTEGER NOT NULL,
            PRIMARY KEY (group_id, invite_id)
        );
        CREATE INDEX IF NOT EXISTS idx_pending_invites_exp
            ON pending_invites (expires_at);

        CREATE TABLE IF NOT EXISTS billing_applied_events (
            group_id   BLOB NOT NULL,
            event_id   TEXT NOT NULL,
            applied_at INTEGER NOT NULL,
            PRIMARY KEY (group_id, event_id)
        );

        CREATE TABLE IF NOT EXISTS billing_replaced_subs (
            group_id        BLOB NOT NULL,
            subscription_id TEXT NOT NULL,
            replaced_at     INTEGER NOT NULL,
            PRIMARY KEY (group_id, subscription_id)
        );

        CREATE TABLE IF NOT EXISTS relay_acl_seq (
            id  INTEGER PRIMARY KEY CHECK (id = 1),
            seq INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO relay_acl_seq (id, seq) VALUES (1, 0);
        ",
    )?;
    Ok(())
}

fn bump_relay_acl_seq(tx: &rusqlite::Transaction<'_>) -> Result<u64> {
    tx.execute("UPDATE relay_acl_seq SET seq = seq + 1 WHERE id = 1", [])?;
    let next: i64 = tx.query_row("SELECT seq FROM relay_acl_seq WHERE id = 1", [], |r| {
        r.get(0)
    })?;
    Ok(next as u64)
}

fn advance_state_clock(state: &mut AuthorityState, created_at: i64, now_unix: i64) {
    let target_day = (now_unix.saturating_sub(created_at).max(0) / 86_400) as u64;
    if target_day > state.clock_day() {
        state.advance_day(target_day - state.clock_day());
    }
}

fn op_allows_wrap_uploads(op: &LogOp) -> bool {
    matches!(
        op,
        LogOp::RevokeDevice(_)
            | LogOp::Relink(_)
            | LogOp::RotateOwner(_)
            | LogOp::RotateRecoveryKey(_)
            | LogOp::AddDevice(_)
    )
}

fn insert_wrap_blob_strict(
    tx: &rusqlite::Transaction<'_>,
    key: &WrapBlobKey,
    wrap_bytes: &[u8],
) -> Result<()> {
    let owner_epoch_i64 = i64::try_from(key.owner_epoch)
        .map_err(|_| RegistryError::BadRequest("wrap owner_epoch exceeds i64::MAX".to_owned()))?;
    let gmk_epoch_i64 = i64::try_from(key.gmk_epoch)
        .map_err(|_| RegistryError::BadRequest("wrap gmk_epoch exceeds i64::MAX".to_owned()))?;
    match tx.execute(
        "INSERT INTO wrap_blobs (
            group_id, owner_epoch, gmk_epoch, device_pubkey, cbor_bytes, superseded_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
        params![
            key.group_id.as_bytes().as_slice(),
            owner_epoch_i64,
            gmk_epoch_i64,
            key.device_pubkey.as_bytes().as_slice(),
            wrap_bytes,
        ],
    ) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(err, _))
            if err.code == ErrorCode::ConstraintViolation =>
        {
            Err(RegistryError::Conflict(
                "wrap blob already exists for (group_id, owner_epoch, gmk_epoch, device_pubkey)"
                    .to_owned(),
            ))
        }
        Err(err) => Err(RegistryError::Database(err)),
    }
}

struct ValidatedGenesis {
    state: AuthorityState,
    initial_dev_pk: Ed25519PublicKey,
    initial_dev_wrap_cbor: Vec<u8>,
    validated_wraps: Vec<(WrapBlobKey, Vec<u8>)>,
}

fn verify_invite_submission_pop(submission: &InviteSubmission) -> Result<()> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVITE_POP_DOMAIN);
    hasher.update(submission.group_id.as_bytes());
    hasher.update(submission.genesis_hash.as_bytes());
    hasher.update(submission.pk_owner.as_bytes());
    hasher.update(submission.invite_id.as_bytes());
    hasher.update(submission.device_pubkey.as_bytes());
    hasher.update(submission.device_ek.ek_x25519.as_bytes());
    hasher.update(submission.device_ek.ek_mlkem.as_bytes());
    hasher.update(&submission.device_ek.wrap_alg.as_u16().to_be_bytes());
    let pop_digest = *hasher.finalize().as_bytes();
    submission
        .device_pubkey
        .verify_strict(&pop_digest, &submission.invitee_pop)
        .map_err(|_| {
            RegistryError::BadRequest("InviteSubmission invitee_pop verification failed".to_owned())
        })
}

fn validate_genesis_and_wraps(
    genesis_entry: &SignedLogEntry,
    extra_wraps: &[WrapUpload],
) -> Result<ValidatedGenesis> {
    let (initial_dev_pk, initial_dev_wrap_cbor) = match &genesis_entry.body.op {
        LogOp::Genesis(g) => {
            // Enforce deterministic GroupId bound to Genesis (pk_owner, pk_recovery) (#4322 #1)
            // so arbitrary/random GroupIds can never be registered.
            if genesis_entry.body.group_id != g.expected_group_id() {
                return Err(RegistryError::BadRequest(
                    "Genesis group_id must match deterministic BLAKE3(pk_owner, pk_recovery)"
                        .to_owned(),
                ));
            }
            (
                g.initial_device_pubkey,
                g.initial_device_wrap.to_canonical_cbor()?,
            )
        }
        _ => {
            return Err(RegistryError::BadRequest(
                "create_pen requires a Genesis log entry".to_owned(),
            ));
        }
    };

    let state = AuthorityState::from_genesis(genesis_entry.clone())?;
    let validated_wraps = validate_wrap_uploads(&state, extra_wraps)?;
    if validated_wraps
        .iter()
        .any(|(key, _)| key.device_pubkey == initial_dev_pk)
    {
        return Err(RegistryError::BadRequest(
            "create_pen extra_wraps must not target Genesis initial_device_pubkey".to_owned(),
        ));
    }
    Ok(ValidatedGenesis {
        state,
        initial_dev_pk,
        initial_dev_wrap_cbor,
        validated_wraps,
    })
}

fn validate_wrap_uploads(
    state: &AuthorityState,
    uploads: &[WrapUpload],
) -> Result<Vec<(WrapBlobKey, Vec<u8>)>> {
    let mut seen_devices = BTreeSet::new();
    let mut out = Vec::with_capacity(uploads.len());
    for upload in uploads {
        if upload.owner_epoch != state.owner_epoch() || upload.gmk_epoch != state.gmk_epoch() {
            return Err(RegistryError::BadRequest(format!(
                "wrap upload epoch ({}, {}) does not match pen state ({}, {})",
                upload.owner_epoch,
                upload.gmk_epoch,
                state.owner_epoch(),
                state.gmk_epoch()
            )));
        }
        let dev_pk = Ed25519PublicKey(decode_lower_hex_fixed::<32>(
            &upload.device_pubkey_hex,
            "device_pubkey_hex",
        )?);
        let Some(dev_rec) = state.active_devices().get(&dev_pk) else {
            return Err(RegistryError::BadRequest(
                "wrap upload targets a device not active in post-entry state".to_owned(),
            ));
        };
        if !seen_devices.insert(dev_pk) {
            return Err(RegistryError::BadRequest(
                "duplicate wrap upload for the same device_pubkey".to_owned(),
            ));
        }
        let raw_cbor = hex::decode(&upload.wrapped_gmk_cbor_hex).map_err(|err| {
            RegistryError::BadRequest(format!("invalid wrapped_gmk_cbor_hex: {err}"))
        })?;
        let parsed = WrappedGmk::from_canonical_cbor(&raw_cbor)?;
        parsed.eph_x25519_pk.validate()?;
        if parsed.wrap_alg != dev_rec.ek.wrap_alg {
            return Err(RegistryError::BadRequest(
                "wrap upload wrap_alg does not match device EK wrap_alg".to_owned(),
            ));
        }
        let key = WrapBlobKey::new(state.group_id(), state.owner_epoch(), state.gmk_epoch(), dev_pk);
        out.push((key, raw_cbor));
    }
    Ok(out)
}
