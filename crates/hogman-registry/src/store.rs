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
    Ed25519PublicKey, EntryHash, EquivocationOutcome, GrantId, GroupId, InviteId,
    InviteSubmission, LogOp, RevocationAck, SignedLogEntry, StrictV2Verifier, SubmitToken,
    SubmitTokenHash, WrapBlobKey, WrappedGmk, verify_device_pop, verify_submit_token,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, broadcast};

use crate::billing::{BillingProofKind, SetPlanTierResponse, VerifiedBillingProof};
use crate::{
    DEFAULT_FREE_MAX_DEVICES, PlanTier, ROLLBACK_RETENTION_SECS, RegistryError, Result,
    decode_lower_hex_fixed, unix_now_secs,
};

/// Maximum TTL allowed when registering a 2-step invite (7 days).
pub const MAX_INVITE_TTL_SECS: u64 = 7 * 86_400;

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

/// Authoritative pen sync response for `GET /v2/pens/{group_id}/entries`.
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
}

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

/// Response payload for live `POST /internal/v2/verify-acme-grant` (`ns1` role ONLY).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyAcmeGrantResponse {
    pub allowed: bool,
    pub tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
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
    /// `WrappedGmk` blob (plus any validated extra wraps for `initial_device_pubkey`).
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
        let (initial_dev_pk, initial_dev_wrap_cbor) = match &genesis_entry.body.op {
            LogOp::Genesis(g) => (g.initial_device_pubkey, g.initial_device_wrap.to_canonical_cbor()?),
            _ => {
                return Err(RegistryError::BadRequest(
                    "create_pen requires a Genesis log entry".to_owned(),
                ));
            }
        };

        let state = AuthorityState::from_genesis_with_verifier(genesis_entry, &StrictV2Verifier)?;
        let entry_hash = state.head_hash();
        let validated_wraps = validate_wrap_uploads(&state, extra_wraps)?;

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

            // Store initial device's 1.15 KB WrappedGmk keyed by WrapBlobKey.
            tx.execute(
                "INSERT INTO wrap_blobs (
                    group_id, owner_epoch, gmk_epoch, device_pubkey, cbor_bytes, superseded_at
                 ) VALUES (?1, 1, 1, ?2, ?3, NULL)",
                params![
                    group_id.as_bytes().as_slice(),
                    initial_dev_pk.as_bytes().as_slice(),
                    initial_dev_wrap_cbor.as_slice(),
                ],
            )?;

            for (key, wrap_bytes) in &validated_wraps {
                tx.execute(
                    "INSERT OR REPLACE INTO wrap_blobs (
                        group_id, owner_epoch, gmk_epoch, device_pubkey, cbor_bytes, superseded_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                    params![
                        key.group_id.as_bytes().as_slice(),
                        key.owner_epoch as i64,
                        key.gmk_epoch as i64,
                        key.device_pubkey.as_bytes().as_slice(),
                        wrap_bytes.as_slice(),
                    ],
                )?;
            }

            let next_relay_seq = bump_relay_acl_seq(&tx)?;
            tx.commit()?;
            next_relay_seq
        };

        let (watch_tx, _) = broadcast::channel(WATCH_BROADCAST_CAPACITY);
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
        let prev_active_devices: BTreeMap<Ed25519PublicKey, bool> = pen
            .state
            .active_devices()
            .iter()
            .map(|(pk, rec)| (*pk, rec.is_host))
            .collect();

        // Linear chain serialization: enforce strict seq == current_seq + 1 BEFORE touching
        // AuthorityState for non-RotateOwner entries so honest races return 409 Conflict
        // without mutating state or storing the conflicting entry!
        if !is_rotate_owner {
            if pen.state.is_frozen() {
                return Err(RegistryError::PenFrozen {
                    equiv_seq: pen.state.equiv_seq(),
                });
            }
            let expected_seq = prev_head_seq + 1;
            if entry.body.seq != expected_seq || entry.body.prev_hash != prev_head_hash {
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

        // AddDevice carries its device_wrap inline; extract and store under WrapBlobKey automatically.
        if let LogOp::AddDevice(ref add_op) = entry.body.op {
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

            // Insert out-of-line wrap blobs keyed strictly by WrapBlobKey.
            for (key, wrap_bytes) in &validated_wraps {
                tx.execute(
                    "INSERT OR REPLACE INTO wrap_blobs (
                        group_id, owner_epoch, gmk_epoch, device_pubkey, cbor_bytes, superseded_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                    params![
                        key.group_id.as_bytes().as_slice(),
                        key.owner_epoch as i64,
                        key.gmk_epoch as i64,
                        key.device_pubkey.as_bytes().as_slice(),
                        wrap_bytes.as_slice(),
                    ],
                )?;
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
        pen.state = staged;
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
        let mut staged = pen.state.clone();
        let outcome = staged.observe_conflicting_entry_with_verifier(&candidate, &StrictV2Verifier)?;

        if matches!(outcome, EquivocationOutcome::Frozen { .. }) {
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
                    params![candidate_cbor.as_slice(), group_id.as_bytes().as_slice()],
                )?;
                let seq = bump_relay_acl_seq(&tx)?;
                tx.commit()?;
                seq
            };

            pen.state = staged;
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
            Ok((outcome, Some(delta), Some(notice)))
        } else {
            pen.state = staged;
            Ok((outcome, None, None))
        }
    }

    /// Returns active log entries (`superseded_at IS NULL`, `seq > since_seq`) alongside
    /// authoritative `allowed_relay_urls` (`[pinned_relay]` for Free, full fleet for Paid/Work)
    /// and `plan_tier`.
    pub fn get_active_entries(
        &self,
        group_id: GroupId,
        since_seq: u64,
    ) -> Result<PenEntriesSnapshot> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let entries = {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT seq, owner_epoch, entry_hash, is_spine, cbor_bytes
                 FROM log_entries
                 WHERE group_id = ?1 AND is_rolled_back = 0 AND superseded_at IS NULL AND seq > ?2
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(
                params![group_id.as_bytes().as_slice(), since_seq as i64],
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
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };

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
        })
    }

    /// Subscribes to live watch events for `group_id` and returns any backlog entries
    /// with `seq > since_seq` alongside the broadcast receiver.
    pub fn subscribe_watch(
        &self,
        group_id: GroupId,
        since_seq: Option<u64>,
    ) -> Result<(Vec<WatchEvent>, broadcast::Receiver<WatchEvent>)> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let rx = pen.watch_tx.subscribe();
        let mut backlog = Vec::new();
        if let Some(since) = since_seq {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT seq, owner_epoch, entry_hash, cbor_bytes
                 FROM log_entries
                 WHERE group_id = ?1 AND is_rolled_back = 0 AND superseded_at IS NULL AND seq > ?2
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(
                params![group_id.as_bytes().as_slice(), since as i64],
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
        Ok((backlog, rx))
    }

    /// Fetches a single out-of-line `1.15 KB` `WrappedGmk` canonical CBOR blob strictly by
    /// `WrapBlobKey = (group_id, owner_epoch, gmk_epoch, device_pubkey)`.
    pub fn get_wrap_blob(&self, key: WrapBlobKey) -> Result<Vec<u8>> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT cbor_bytes FROM wrap_blobs
                 WHERE group_id = ?1 AND owner_epoch = ?2 AND gmk_epoch = ?3 AND device_pubkey = ?4",
                params![
                    key.group_id.as_bytes().as_slice(),
                    key.owner_epoch as i64,
                    key.gmk_epoch as i64,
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

        {
            let pen = pen_arc.read().expect("pen rwlock poisoned");
            if !pen.state.is_host_active(&ack.body.host_pubkey) {
                return Err(RegistryError::Forbidden(
                    "RevocationAck signer is not an active host of this pen".to_owned(),
                ));
            }
        }

        let ack_cbor = ack.to_canonical_cbor()?;
        let mut conn = self.db.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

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
        if !self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenNotFound);
        }
        if submission.group_id != group_id || submission.invite_id != invite_id {
            return Err(RegistryError::BadRequest(
                "InviteSubmission group_id or invite_id mismatch".to_owned(),
            ));
        }
        // Validate invitee key material and device PoP (registry cannot verify bind_mac
        // because it is blind to bind_key; Owner verifies bind_mac before countersigning).
        submission.device_pubkey.validate()?;
        submission.device_ek.validate()?;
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

    /// Live ACME grant verification (`POST /internal/v2/verify-acme-grant`, `ns1` role ONLY).
    /// Zero positive caching — evaluates directly against live persisted [`AuthorityState`].
    pub fn verify_acme_grant_live(
        &self,
        req: &VerifyAcmeGrantRequest,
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
            return Ok(VerifyAcmeGrantResponse {
                allowed: false,
                tier: PlanTier::Free.as_str().to_owned(),
                reason: Some("unknown group_id".to_owned()),
            });
        };

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let tier = pen.plan_tier.as_str().to_owned();
        let state = &pen.state;

        let deny = |reason: &str| {
            Ok(VerifyAcmeGrantResponse {
                allowed: false,
                tier: tier.clone(),
                reason: Some(reason.to_owned()),
            })
        };

        if state.is_frozen() {
            return deny("pen is frozen due to equivocation");
        }
        if state.revoked_grants().contains(&grant_id) {
            return deny("grant_id has been revoked");
        }
        let Some(grant) = state.active_grants().get(&grant_id) else {
            return deny("grant_id is not active");
        };
        if !state.is_host_active(&host_pubkey) {
            return deny("host_pubkey is not an active compliant host");
        }
        if grant.host_pubkey != host_pubkey {
            return deny("grant host_pubkey mismatch");
        }

        let owner_active = signer_pubkey == state.pk_owner()
            && state.owner_key_alg() >= state.min_sig_alg();

        match (req.scope.as_str(), &grant.scope) {
            ("root", CertGrantScope::RootPen) => {
                if !owner_active {
                    return deny("root scope requires active pk_owner as signer_pubkey");
                }
                Ok(VerifyAcmeGrantResponse {
                    allowed: true,
                    tier,
                    reason: None,
                })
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
                if !owner_active && !state.is_subpen_admin_active(&signer_pubkey, subpen_id) {
                    return deny(
                        "subpen scope requires active pk_owner or delegated SubPenAdmin as signer_pubkey",
                    );
                }
                Ok(VerifyAcmeGrantResponse {
                    allowed: true,
                    tier,
                    reason: None,
                })
            }
            ("root", CertGrantScope::SubPen { .. }) => {
                deny("subpen grant cannot authorize root scope")
            }
            ("subpen", CertGrantScope::RootPen) => {
                deny("root grant cannot authorize subpen scope")
            }
            _ => deny("invalid scope"),
        }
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
                    if let Some(ref active_sub) = pen.active_sub_id
                        && active_sub != &proof.subscription_id
                    {
                        return Err(RegistryError::Conflict(format!(
                            "cancel subscription_id {} does not match active subscription {}",
                            proof.subscription_id, active_sub
                        )));
                    }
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
            let checkpoint_blobs_deleted = tx.execute(
                "DELETE FROM checkpoint_blobs
                 WHERE superseded_at IS NOT NULL
                   AND (?1 - superseded_at) > ?2",
                params![now_unix, ROLLBACK_RETENTION_SECS],
            )?;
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
        Ok(CallerAuthInfo {
            is_owner,
            is_recovery,
            is_active_device,
            is_active_host,
        })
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

            // Replay log entries chronologically across epochs (`owner_epoch ASC, seq ASC`)
            // so `RotateOwner` rollbacks preserve exact `max_seen_gmk_epoch` and state history.
            let entries_raw: Vec<(i64, Vec<u8>, Option<i64>)> = {
                let conn = self.db.lock().expect("sqlite lock poisoned");
                let mut stmt = conn.prepare(
                    "SELECT seq, cbor_bytes, superseded_at
                     FROM log_entries
                     WHERE group_id = ?1
                     ORDER BY owner_epoch ASC, seq ASC",
                )?;
                let rows = stmt.query_map(params![group_id.as_bytes().as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };

            if entries_raw.is_empty() {
                continue;
            }

            let mut iter = entries_raw.into_iter();
            let (_first_seq, genesis_cbor, _sup) = iter.next().expect("checked non-empty");
            let genesis = SignedLogEntry::from_canonical_cbor(&genesis_cbor)?;
            let mut state = AuthorityState::from_genesis_with_verifier(genesis, &StrictV2Verifier)?;

            for (_seq, cbor, _sup_at) in iter {
                let entry = SignedLogEntry::from_canonical_cbor(&cbor)?;
                let cp_blob = if let LogOp::EmitCheckpoint(ref op) = entry.body.op {
                    let conn = self.db.lock().expect("sqlite lock poisoned");
                    let raw: Option<Vec<u8>> = conn
                        .query_row(
                            "SELECT cbor_bytes FROM checkpoint_blobs
                             WHERE group_id = ?1 AND blob_hash = ?2",
                            params![
                                group_id.as_bytes().as_slice(),
                                op.checkpoint_blob_hash.as_bytes().as_slice(),
                            ],
                            |r| r.get(0),
                        )
                        .optional()?;
                    match raw {
                        Some(b) => Some(CheckpointBlob::from_canonical_cbor(&b)?),
                        None => None,
                    }
                } else {
                    None
                };
                state.apply_entry_with_verifier(entry, cp_blob, &StrictV2Verifier)?;
            }

            if frozen_flag != 0
                && let Some(raw_equiv) = equiv_cbor
            {
                let cand = SignedLogEntry::from_canonical_cbor(&raw_equiv)?;
                let _ = state.observe_conflicting_entry_with_verifier(&cand, &StrictV2Verifier)?;
            }

            advance_state_clock(&mut state, created_at, now_unix);
            let (watch_tx, _) = broadcast::channel(WATCH_BROADCAST_CAPACITY);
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
}

impl CallerAuthInfo {
    /// Returns `true` if caller can read pen entries, checkpoints, and watch stream.
    #[inline]
    pub const fn can_read_pen(self) -> bool {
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
