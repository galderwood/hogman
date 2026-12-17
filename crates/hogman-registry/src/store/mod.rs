//! SQLite (`rusqlite` bundled, WAL mode) `GroupID`-partitioned storage, linear
//! Layer-0 log serializer backed by `hogman_dag::AuthorityState` + `StrictV2Verifier`,
//! Owner Priority Write Lane, 30-day retention from `superseded_at`, out-of-line
//! `WrapBlobKey` & `CheckpointBlob` storage, overwritten `RevocationAck` rows,
//! 2-step `submit_token` invites, V2 billing idempotency (`AppliedEvents` /
//! `ReplacedSubs`), and live ACME grant verification.

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use dashmap::DashMap;
use hogman_dag::{AuthorityState, Ed25519PublicKey, GroupId, SignedLogEntry};
use rusqlite::{Connection, params};
use tokio::sync::{Notify, Semaphore, broadcast, watch};

use crate::{PlanTier, RegistryError, Result};

mod acme_billing;
mod blobs;
mod directory;
mod entries;
mod equivocation;
mod invites;
mod log;
mod schema;
mod types;

pub use entries::WatchSubscription;
pub use types::{
    BillingApplyOutcome, CallerAuthInfo, CommitOutcome, DEFAULT_ENTRIES_PAGE_LIMIT,
    DirectorySnapshotMeta, DirectoryUpdateEvent, EntriesResponse, GcReport,
    MAX_DIRECTORY_BODY_BYTES, MAX_ENTRIES_PAGE_BYTES, MAX_ENTRIES_PAGE_LIMIT, MAX_INVITE_TTL_SECS,
    Ns1RevokeNotice, PeerRelayState, PenEntriesSnapshot, PendingInviteView, RelayAclDelta,
    StoreConfig, StoredLogEntry, StoredRevocationAck, VerifyAcmeGrantRequest,
    VerifyAcmeGrantResponse, VerifyAcmeKeyRotation, WatchEvent, WrapUpload, WritePriority,
};

/// Per-pen runtime cache holding the reduced [`AuthorityState`], metadata, and watch channel.
pub(super) struct PenRuntime {
    pub(super) state: AuthorityState,
    pub(super) plan_tier: PlanTier,
    pub(super) pinned_relay_url: String,
    pub(super) billing_seq: u64,
    pub(super) active_sub_id: Option<String>,
    pub(super) created_at: i64,
    pub(super) watch_tx: broadcast::Sender<WatchEvent>,
    pub(super) dir_watch_tx: watch::Sender<Option<DirectoryUpdateEvent>>,
    pub(super) watch_auth_tx: watch::Sender<u64>,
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
    pub(super) db: Mutex<Connection>,
    pub(super) config: StoreConfig,
    pub(super) pens: DashMap<GroupId, Arc<RwLock<PenRuntime>>>,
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
        schema::init_schema(&conn)?;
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
        let _ = blobs::validate_genesis_and_wraps(genesis_entry, extra_wraps)?;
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
    pub(super) fn choose_pinned_relay_url(&self, group_id: &GroupId) -> String {
        let hash = blake3::hash(group_id.as_bytes());
        let mut idx_bytes = [0u8; 8];
        idx_bytes.copy_from_slice(&hash.as_bytes()[..8]);
        let idx = (u64::from_be_bytes(idx_bytes) as usize) % self.config.fleet_relay_urls.len();
        self.config.fleet_relay_urls[idx].clone()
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
}
