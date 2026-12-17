//! `ArcSwap` ACL store, `seq`-ordered push receiver, Ed25519-signed on-disk
//! fallback snapshot, and systemd `READY=1` readiness gating for `hogman-relay`.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::metrics::RelayMetrics;
use crate::{GroupId, PeerId, PlanTier, RelayError, Result};

mod admin;
mod snapshot;

#[cfg(test)]
mod tests;

pub use admin::{
    AclPushAuth, MtlsAuthorizer, PinnedClientCertAuthorizer, handle_admin_request,
    notify_systemd_ready,
};
pub use snapshot::{load_verified_snapshot, save_signed_snapshot};

/// Authorization record for one authenticated peer `EndpointId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAcl {
    pub group_id: GroupId,
    pub tier: PlanTier,
    pub active: bool,
}

/// Wire/JSON representation of a single peer ACL entry (hex-encoded 32-byte keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    pub peer_id_hex: String,
    pub group_id_hex: String,
    pub tier: PlanTier,
    pub active: bool,
}

impl AclEntry {
    /// Builds an [`AclEntry`] from raw 32-byte peer and group identifiers.
    pub fn from_raw(peer_id: PeerId, group_id: GroupId, tier: PlanTier, active: bool) -> Self {
        Self {
            peer_id_hex: hex::encode(peer_id),
            group_id_hex: hex::encode(group_id),
            tier,
            active,
        }
    }

    /// Parses and validates raw 32-byte peer and group IDs.
    pub fn into_raw(self) -> Result<(PeerId, PeerAcl)> {
        let peer_id = decode_hex_32(&self.peer_id_hex, "peer_id_hex")?;
        let group_id = decode_hex_32(&self.group_id_hex, "group_id_hex")?;
        Ok((
            peer_id,
            PeerAcl {
                group_id,
                tier: self.tier,
                active: self.active,
            },
        ))
    }
}

/// Sequenced ACL update pushed by `hogman-registry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AclUpdate {
    /// Complete table replacement (initial bootstrap, 60 s reconciliation, or gap resync).
    Snapshot { seq: u64, entries: Vec<AclEntry> },
    /// Incremental delta strictly advancing `seq == applied + 1`.
    Delta {
        seq: u64,
        #[serde(default)]
        upserts: Vec<AclEntry>,
        #[serde(default)]
        revocations_hex: Vec<String>,
    },
}

impl AclUpdate {
    /// Returns the monotonic sequence number of this update.
    pub fn seq(&self) -> u64 {
        match self {
            Self::Snapshot { seq, .. } | Self::Delta { seq, .. } => *seq,
        }
    }
}

/// Result of applying an [`AclUpdate`] to [`AclStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Update applied cleanly; `revoked_peers` lists all previously-active peers
    /// that were revoked, removed, or moved to another `GroupId` and must be kicked.
    Applied {
        applied_seq: u64,
        revoked_peers: Vec<PeerId>,
    },
    /// Update sequence `<= applied` was already processed; dropped idempotently.
    IgnoredStale { applied_seq: u64, received_seq: u64 },
    /// Delta skipped one or more sequence numbers (`seq > applied + 1`); caller must push a Snapshot.
    ResyncRequired {
        applied_seq: u64,
        expected_seq: u64,
        received_seq: u64,
    },
}

/// Immutable in-memory ACL snapshot stored inside `ArcSwap`.
#[derive(Debug, Clone, Default)]
pub struct AclTable {
    pub seq: u64,
    pub initialized: bool,
    pub peers: HashMap<PeerId, PeerAcl>,
}

impl AclTable {
    /// Looks up `peer_id` and returns its [`PeerAcl`] only if `active == true`.
    pub fn get_active(&self, peer_id: &PeerId) -> Option<PeerAcl> {
        self.peers.get(peer_id).copied().filter(|acl| acl.active)
    }

    /// Number of currently active peers in the ACL table.
    pub fn active_count(&self) -> usize {
        self.peers.values().filter(|acl| acl.active).count()
    }
}

/// Callback invoked synchronously whenever an ACL update revokes, reassigns,
/// or downgrades (`Paid -> Free`) active peers.
pub type RevocationCallback = Arc<dyn Fn(&[PeerId]) + Send + Sync>;

/// Callback invoked synchronously after an ACL snapshot is stored so the router
/// can reconcile all currently connected peers against the authoritative table.
pub type ReconcileCallback = Arc<dyn Fn(&AclTable) + Send + Sync>;

/// Optional persistence configuration for signed on-disk ACL snapshots.
pub struct SnapshotPersistence {
    pub path: PathBuf,
    pub signing_key: SigningKey,
}

impl fmt::Debug for SnapshotPersistence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotPersistence")
            .field("path", &self.path)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

/// Thread-safe `ArcSwap`-backed ACL store with `seq` ordering, readiness gating,
/// instant revocation hook, and optional signed on-disk fallback persistence.
pub struct AclStore {
    table: ArcSwap<AclTable>,
    apply_lock: Mutex<()>,
    ready: AtomicBool,
    ready_notify: Notify,
    on_revoke: Mutex<Vec<RevocationCallback>>,
    on_reconcile: Mutex<Vec<ReconcileCallback>>,
    persistence: Option<SnapshotPersistence>,
    metrics: Arc<RelayMetrics>,
}

impl fmt::Debug for AclStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.table.load();
        f.debug_struct("AclStore")
            .field("applied_seq", &snap.seq)
            .field("initialized", &snap.initialized)
            .field("ready", &self.is_ready())
            .field("active_peers", &snap.active_count())
            .finish()
    }
}

impl AclStore {
    /// Creates an empty, uninitialized ACL store (`is_ready() == false`).
    pub fn new(metrics: Arc<RelayMetrics>) -> Self {
        Self {
            table: ArcSwap::from_pointee(AclTable::default()),
            apply_lock: Mutex::new(()),
            ready: AtomicBool::new(false),
            ready_notify: Notify::new(),
            on_revoke: Mutex::new(Vec::new()),
            on_reconcile: Mutex::new(Vec::new()),
            persistence: None,
            metrics,
        }
    }

    /// Creates an ACL store that automatically saves signed snapshots after each applied update.
    pub fn with_persistence(
        metrics: Arc<RelayMetrics>,
        persistence: SnapshotPersistence,
    ) -> Self {
        Self {
            persistence: Some(persistence),
            ..Self::new(metrics)
        }
    }

    /// Registers a hook invoked immediately when active peers are revoked, reassigned,
    /// or downgraded from `Paid` to `Free`.
    pub fn register_revocation_hook(&self, hook: RevocationCallback) {
        self.on_revoke.lock().expect("poisoned").push(hook);
    }

    /// Registers a hook invoked immediately after a full ACL snapshot is applied so
    /// the router can reconcile every live socket against the new authoritative ACL table.
    pub fn register_reconcile_hook(&self, hook: ReconcileCallback) {
        self.on_reconcile.lock().expect("poisoned").push(hook);
    }

    /// Lock-free O(1) lookup for incoming V3 relay connections.
    pub fn lookup_active(&self, peer_id: &PeerId) -> Option<PeerAcl> {
        self.table.load().get_active(peer_id)
    }

    /// Returns a cheap `Arc` snapshot of the current [`AclTable`].
    pub fn snapshot(&self) -> Arc<AclTable> {
        self.table.load_full()
    }

    /// Returns the highest applied ACL sequence number.
    pub fn applied_seq(&self) -> u64 {
        self.table.load().seq
    }

    /// Returns `true` once an initial ACL snapshot (network or verified disk fallback) is loaded.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Waits asynchronously until [`Self::is_ready`] becomes `true`.
    pub async fn wait_ready(&self) {
        while !self.is_ready() {
            let notified = self.ready_notify.notified();
            if self.is_ready() {
                break;
            }
            notified.await;
        }
    }

    /// Loads a verified Ed25519-signed on-disk ACL snapshot as startup fallback.
    pub fn load_verified_snapshot_from_disk(
        &self,
        path: &Path,
        verifying_key: &VerifyingKey,
    ) -> Result<u64> {
        let update = load_verified_snapshot(path, verifying_key)?;
        let seq = update.seq();
        match self.apply_update(update)? {
            ApplyOutcome::Applied { applied_seq, .. }
            | ApplyOutcome::IgnoredStale { applied_seq, .. } => Ok(applied_seq),
            ApplyOutcome::ResyncRequired { .. } => {
                Err(RelayError::Acl(format!("unexpected resync on snapshot seq {seq}")))
            }
        }
    }

    /// Applies a `seq`-ordered [`AclUpdate`] atomically.
    ///
    /// - Drops `seq <= applied` (after initial load) idempotently.
    /// - Signals [`ApplyOutcome::ResyncRequired`] on `Delta` when `seq > applied + 1`
    ///   (or when a `Delta` arrives before initial bootstrap with `seq > 1`).
    /// - Invokes all registered revocation hooks immediately for newly inactive,
    ///   removed, or reassigned peers.
    pub fn apply_update(&self, update: AclUpdate) -> Result<ApplyOutcome> {
        let _guard = self.apply_lock.lock().expect("poisoned");
        let current = self.table.load_full();

        let is_snapshot = matches!(update, AclUpdate::Snapshot { .. });
        let (next_table, revoked_peers) = match update {
            AclUpdate::Snapshot { seq, entries } => {
                if current.initialized && seq <= current.seq {
                    return Ok(ApplyOutcome::IgnoredStale {
                        applied_seq: current.seq,
                        received_seq: seq,
                    });
                }

                let mut next_peers = HashMap::with_capacity(entries.len());
                for entry in entries {
                    let (peer_id, acl) = entry.into_raw()?;
                    next_peers.insert(peer_id, acl);
                }

                // Every previously active peer that is now missing, inactive, changed GroupID,
                // or downgraded from Paid -> Free must be kicked immediately.
                let mut revoked = Vec::new();
                for (peer_id, old_acl) in &current.peers {
                    if !old_acl.active {
                        continue;
                    }
                    match next_peers.get(peer_id) {
                        Some(new_acl)
                            if new_acl.active
                                && new_acl.group_id == old_acl.group_id
                                && !(old_acl.tier == PlanTier::Paid
                                    && new_acl.tier == PlanTier::Free) => {}
                        _ => revoked.push(*peer_id),
                    }
                }

                let next = AclTable {
                    seq,
                    initialized: true,
                    peers: next_peers,
                };
                (next, revoked)
            }
            AclUpdate::Delta {
                seq,
                upserts,
                revocations_hex,
            } => {
                if current.initialized && seq <= current.seq {
                    return Ok(ApplyOutcome::IgnoredStale {
                        applied_seq: current.seq,
                        received_seq: seq,
                    });
                }
                let expected = if current.initialized {
                    current.seq.saturating_add(1)
                } else {
                    1
                };
                if seq > expected || (!current.initialized && seq == 0) {
                    self.metrics
                        .acl_resync_required_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(ApplyOutcome::ResyncRequired {
                        applied_seq: current.seq,
                        expected_seq: expected,
                        received_seq: seq,
                    });
                }

                let mut next_peers = current.peers.clone();
                let mut revoked = Vec::new();

                for entry in upserts {
                    let (peer_id, new_acl) = entry.into_raw()?;
                    if let Some(old_acl) = next_peers.get(&peer_id)
                        && old_acl.active
                        && (!new_acl.active
                            || old_acl.group_id != new_acl.group_id
                            || (old_acl.tier == PlanTier::Paid && new_acl.tier == PlanTier::Free))
                    {
                        revoked.push(peer_id);
                    }
                    next_peers.insert(peer_id, new_acl);
                }

                for rev_hex in revocations_hex {
                    let peer_id = decode_hex_32(&rev_hex, "revocations_hex")?;
                    if let Some(existing) = next_peers.get_mut(&peer_id) {
                        if existing.active {
                            existing.active = false;
                            revoked.push(peer_id);
                        }
                    } else {
                        // Record explicit revocation kick even if peer was connected earlier.
                        revoked.push(peer_id);
                    }
                }

                let next = AclTable {
                    seq,
                    initialized: true,
                    peers: next_peers,
                };
                (next, revoked)
            }
        };

        let applied_seq = next_table.seq;
        if let Some(persist) = &self.persistence
            && let Err(err) =
                save_signed_snapshot(&persist.path, &next_table, &persist.signing_key)
        {
            warn!(%err, "failed to persist signed ACL snapshot to disk");
        }

        let next_arc = Arc::new(next_table);
        self.table.store(next_arc.clone());
        self.metrics
            .acl_applied_seq
            .store(applied_seq, Ordering::Relaxed);

        if !self.ready.swap(true, Ordering::AcqRel) {
            self.ready_notify.notify_waiters();
            info!(applied_seq, "relay ACL store initialized and ready");
        }

        if !revoked_peers.is_empty() {
            let hooks = self.on_revoke.lock().expect("poisoned").clone();
            for hook in hooks {
                hook(&revoked_peers);
            }
        }

        if is_snapshot {
            let reconcile_hooks = self.on_reconcile.lock().expect("poisoned").clone();
            for hook in reconcile_hooks {
                hook(&next_arc);
            }
        }

        Ok(ApplyOutcome::Applied {
            applied_seq,
            revoked_peers,
        })
    }
}

pub(super) fn decode_hex_32(input: &str, field: &str) -> Result<[u8; 32]> {
    let decoded = hex::decode(input)
        .map_err(|err| RelayError::Acl(format!("invalid hex in {field}: {err}")))?;
    decoded
        .try_into()
        .map_err(|_| RelayError::Acl(format!("{field} must decode to exactly 32 bytes")))
}
