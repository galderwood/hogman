//! Local keychain backends (`InMemoryKeychain`, `LocalFileKeychain`) and `ClientStore`
//! persistence for pen records, quarantine transitions, pending signed ops, and invite `bind_key`s.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, EntryHash, Gmk, GroupId,
    SignedLogEntry,
};

use crate::{CliError, Result};

use super::authority::{serialize_authority_log_entries, write_pen_authority_log_prebuilt_locked};

use super::fs_security::{
    acquire_state_lock_exclusive, acquire_state_lock_shared, atomic_write_private,
    ensure_private_dir, read_private_file_bounded_readonly, wipe_and_remove_private_file,
};
use super::keychain::{
    OwnerKeyAccess, OwnerKeyVaultStore, OwnerVaultInspection,
    inspect_owner_state_from_owner_slots, try_load_unattended_from_owner_slots,
};
use super::types::{
    HotKeySlot, HotKeychainStore, KeySyncPolicy, KeychainSlot, KeychainStore, OwnerKeySlot,
    PenClientRecord, PenLifecycleStatus, PendingSignedOp,
};

/// In-memory zeroizing [`KeychainStore`] for deterministic unit and integration tests.
#[derive(Default)]
pub struct InMemoryKeychain {
    entries: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl fmt::Debug for InMemoryKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.lock().expect("keychain mutex poisoned").len();
        f.debug_struct("InMemoryKeychain")
            .field("policy", &self.sync_policy())
            .field("entry_count", &count)
            .finish()
    }
}

impl InMemoryKeychain {
    /// Creates an empty in-memory keychain.
    pub fn new() -> Self {
        Self::default()
    }
}

impl HotKeychainStore for InMemoryKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.store_secret(&slot.to_keychain_slot(), policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&slot.to_keychain_slot())
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.delete_secret(&slot.to_keychain_slot())
    }
}

impl OwnerKeyVaultStore for InMemoryKeychain {
    fn inspect_owner_state(&self, group_id: GroupId) -> Result<OwnerVaultInspection> {
        inspect_owner_state_from_owner_slots(self, group_id)
    }

    fn try_load_unattended(&self, group_id: GroupId) -> Result<OwnerKeyAccess> {
        try_load_unattended_from_owner_slots(self, group_id)
    }

    fn store_owner_secret(
        &self,
        slot: &OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.store_secret(&slot.to_keychain_slot(), policy, secret)
    }

    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&slot.to_keychain_slot())
    }

    fn delete_owner_secret(&self, slot: &OwnerKeySlot) -> Result<()> {
        self.delete_secret(&slot.to_keychain_slot())
    }
}

impl KeychainStore for InMemoryKeychain {
    fn store_secret(
        &self,
        slot: &KeychainSlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        if policy != KeySyncPolicy::ThisDeviceOnlyNonSynchronizable {
            return Err(CliError::Config(
                "refusing syncable keychain policy".to_string(),
            ));
        }
        self.entries
            .lock()
            .expect("keychain mutex poisoned")
            .insert(slot.slot_id(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn load_secret(&self, slot: &KeychainSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .entries
            .lock()
            .expect("keychain mutex poisoned")
            .get(&slot.slot_id())
            .cloned())
    }

    fn delete_secret(&self, slot: &KeychainSlot) -> Result<()> {
        self.entries
            .lock()
            .expect("keychain mutex poisoned")
            .remove(&slot.slot_id());
        Ok(())
    }
}

/// Plain-file local-only [`KeychainStore`] storing `0600` non-synced key files inside a
/// `0700` device-local directory (headless Linux / CLI local fallback).
#[derive(Debug, Clone)]
pub struct LocalFileKeychain {
    dir: PathBuf,
    readonly: bool,
}

impl LocalFileKeychain {
    /// Initializes a `0700` local key directory.
    pub fn open(dir: PathBuf) -> Result<Self> {
        ensure_private_dir(&dir)?;
        Ok(Self {
            dir,
            readonly: false,
        })
    }

    /// Opens a read-only view of `dir` without creating or chmod-ing directories on disk.
    ///
    /// [`KeychainStore::load_secret`] returns `Ok(None)` when `dir` or a slot file does not
    /// exist, avoiding recreating a concurrently wiped `<state_dir>/keys` directory.
    pub fn open_readonly(dir: PathBuf) -> Self {
        Self {
            dir,
            readonly: true,
        }
    }

    /// Returns `true` when this keychain handle was opened read-only and must not mutate disk.
    pub fn is_readonly(&self) -> bool {
        self.readonly
    }

    #[cfg(windows)]
    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(super) fn slot_path(&self, slot: &KeychainSlot) -> PathBuf {
        self.dir.join(format!("{}.key", slot.slot_id()))
    }
}

/// Maximum permitted byte size of a single local keychain secret file (`64 KiB`).
pub(super) const MAX_KEYCHAIN_SECRET_FILE_BYTES: usize = 64 * 1024;

/// Maximum permitted byte size of a persisted pending signed op file (`2 MiB`).
const MAX_PENDING_OP_FILE_BYTES: usize = 2 * 1024 * 1024;

impl HotKeychainStore for LocalFileKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.store_secret(&slot.to_keychain_slot(), policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&slot.to_keychain_slot())
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.delete_secret(&slot.to_keychain_slot())
    }
}

impl OwnerKeyVaultStore for LocalFileKeychain {
    fn inspect_owner_state(&self, group_id: GroupId) -> Result<OwnerVaultInspection> {
        inspect_owner_state_from_owner_slots(self, group_id)
    }

    fn try_load_unattended(&self, group_id: GroupId) -> Result<OwnerKeyAccess> {
        try_load_unattended_from_owner_slots(self, group_id)
    }

    fn store_owner_secret(
        &self,
        slot: &OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.store_secret(&slot.to_keychain_slot(), policy, secret)
    }

    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&slot.to_keychain_slot())
    }

    fn delete_owner_secret(&self, slot: &OwnerKeySlot) -> Result<()> {
        self.delete_secret(&slot.to_keychain_slot())
    }
}

impl KeychainStore for LocalFileKeychain {
    fn store_secret(
        &self,
        slot: &KeychainSlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        if policy != KeySyncPolicy::ThisDeviceOnlyNonSynchronizable {
            return Err(CliError::Config(
                "refusing syncable keychain policy".to_string(),
            ));
        }
        ensure_private_dir(&self.dir)?;
        atomic_write_private(&self.slot_path(slot), secret)?;
        Ok(())
    }

    fn load_secret(&self, slot: &KeychainSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.slot_path(slot);
        read_private_file_bounded_readonly(&path, MAX_KEYCHAIN_SECRET_FILE_BYTES)
    }

    fn delete_secret(&self, slot: &KeychainSlot) -> Result<()> {
        let path = self.slot_path(slot);
        wipe_and_remove_private_file(&path)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedStoreFile {
    version: u16,
    pens: BTreeMap<String, PenClientRecord>,
}

/// Validates all Genesis, epoch, head, GMK-epoch, directory-sequence, and quarantine/freeze
/// monotonic pin invariants for inserting or updating `candidate` relative to `existing`.
fn validate_and_merge_pen_transition(
    existing: Option<&PenClientRecord>,
    mut candidate: PenClientRecord,
) -> Result<PenClientRecord> {
    validate_pen_slug(&candidate.pen_slug)?;
    validate_pen_apex(&candidate.pen_apex)?;
    if candidate.genesis_hash == EntryHash::ZERO {
        return Err(CliError::Config(
            "PenClientRecord genesis_hash must be non-zero".to_string(),
        ));
    }
    candidate.genesis_pk_owner.validate()?;
    candidate.pk_owner.validate()?;
    if candidate.min_owner_epoch < 1 {
        return Err(CliError::Config(
            "PenClientRecord min_owner_epoch must be >= 1".to_string(),
        ));
    }
    candidate.min_owner_epoch = candidate.min_owner_epoch.max(candidate.owner_epoch).max(1);
    if let Some(existing) = existing {
        if existing.genesis_hash != candidate.genesis_hash
            || existing.genesis_pk_owner != candidate.genesis_pk_owner
        {
            return Err(CliError::Config(
                "refusing to overwrite existing pen Genesis pin with mismatched (genesis_hash, genesis_pk_owner)"
                    .to_string(),
            ));
        }
        if candidate.head_seq > 0 && candidate.owner_epoch < existing.min_owner_epoch {
            return Err(CliError::Config(format!(
                "refusing to regress pinned pen owner_epoch {} below min_owner_epoch {}",
                candidate.owner_epoch, existing.min_owner_epoch
            )));
        }
        if matches!(
            existing.status,
            PenLifecycleStatus::Quarantined { .. } | PenLifecycleStatus::Frozen { .. }
        ) && matches!(candidate.status, PenLifecycleStatus::Active)
            && candidate.owner_epoch <= existing.owner_epoch
        {
            return Err(CliError::Config(format!(
                "refusing to clear Quarantined/Frozen pen status without advancing owner_epoch (pinned={}, incoming={})",
                existing.owner_epoch, candidate.owner_epoch
            )));
        }
        if matches!(existing.status, PenLifecycleStatus::PendingDelete { .. })
            && matches!(candidate.status, PenLifecycleStatus::Active)
            && candidate.owner_epoch <= existing.owner_epoch
            && candidate.head_seq <= existing.head_seq
        {
            return Err(CliError::Config(format!(
                "refusing to clear PendingDelete pen status without advancing head_seq (pinned={}, incoming={}) or owner_epoch (pinned={}, incoming={})",
                existing.head_seq, candidate.head_seq, existing.owner_epoch, candidate.owner_epoch
            )));
        }
        candidate.min_owner_epoch = candidate.min_owner_epoch.max(existing.min_owner_epoch);
        if existing.max_attestation_owner_epoch > 0
            && candidate.max_attestation_owner_epoch > 0
            && candidate.max_attestation_owner_epoch < existing.max_attestation_owner_epoch
        {
            return Err(CliError::Config(format!(
                "freshness attestation rollback detected: refusing to regress max_attestation_owner_epoch {} -> {}",
                existing.max_attestation_owner_epoch, candidate.max_attestation_owner_epoch
            )));
        }
        candidate.max_attestation_owner_epoch = candidate
            .max_attestation_owner_epoch
            .max(candidate.min_owner_epoch)
            .max(existing.max_attestation_owner_epoch);
        if existing.max_attestation_recovery_epoch > 0
            && candidate.max_attestation_recovery_epoch > 0
            && candidate.max_attestation_recovery_epoch < existing.max_attestation_recovery_epoch
        {
            return Err(CliError::Config(format!(
                "freshness attestation rollback detected: refusing to regress max_attestation_recovery_epoch {} -> {}",
                existing.max_attestation_recovery_epoch, candidate.max_attestation_recovery_epoch
            )));
        }
        candidate.max_attestation_recovery_epoch = candidate
            .max_attestation_recovery_epoch
            .max(candidate.recovery_epoch.max(1))
            .max(existing.max_attestation_recovery_epoch);
        if let (Some(ex_sig), Some(cand_sig)) = (existing.min_sig_alg, candidate.min_sig_alg)
            && cand_sig < ex_sig
        {
            return Err(CliError::Config(format!(
                "algorithm floor rollback detected: refusing to regress min_sig_alg {:?} -> {:?}",
                ex_sig, cand_sig
            )));
        }
        candidate.min_sig_alg = match (existing.min_sig_alg, candidate.min_sig_alg) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if let (Some(ex_wrap), Some(cand_wrap)) = (existing.min_wrap_alg, candidate.min_wrap_alg)
            && cand_wrap < ex_wrap
        {
            return Err(CliError::Config(format!(
                "algorithm floor rollback detected: refusing to regress min_wrap_alg {:?} -> {:?}",
                ex_wrap, cand_wrap
            )));
        }
        candidate.min_wrap_alg = match (existing.min_wrap_alg, candidate.min_wrap_alg) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if existing.head_seq > 0 && candidate.min_owner_epoch == existing.min_owner_epoch {
            if candidate.head_seq == 0 && candidate.head_hash == EntryHash::ZERO {
                candidate.head_seq = existing.head_seq;
                candidate.head_hash = existing.head_hash;
                candidate.head_is_checkpoint = existing.head_is_checkpoint;
                candidate.prefix_chain_hash = existing.prefix_chain_hash;
                candidate.revoked_pubkeys = existing.revoked_pubkeys.clone();
                candidate.revoked_grants = existing.revoked_grants.clone();
            } else if candidate.head_seq < existing.head_seq {
                return Err(CliError::Config(format!(
                    "authority log rollback detected: refusing to regress pinned head_seq {} -> {} within owner_epoch {}",
                    existing.head_seq, candidate.head_seq, existing.min_owner_epoch
                )));
            } else if candidate.head_seq == existing.head_seq {
                if existing.head_hash != EntryHash::ZERO
                    && candidate.head_hash != existing.head_hash
                {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected: refusing to overwrite pinned head_hash at seq {} within owner_epoch {}",
                        existing.head_seq, existing.min_owner_epoch
                    )));
                }
                if let (Some(ex_pch), Some(cand_pch)) =
                    (existing.prefix_chain_hash, candidate.prefix_chain_hash)
                    && ex_pch != cand_pch
                {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected: refusing to overwrite pinned prefix_chain_hash at seq {} within owner_epoch {}",
                        existing.head_seq, existing.min_owner_epoch
                    )));
                }
                candidate.prefix_chain_hash =
                    candidate.prefix_chain_hash.or(existing.prefix_chain_hash);
                candidate.head_is_checkpoint =
                    candidate.head_is_checkpoint || existing.head_is_checkpoint;
            }
        }
        if existing.owner_epoch == candidate.owner_epoch
            && existing.gmk_epoch > 0
            && candidate.gmk_epoch > 0
            && candidate.gmk_epoch < existing.gmk_epoch
        {
            return Err(CliError::Config(format!(
                "GMK epoch rollback detected: refusing to regress gmk_epoch {} -> {} within owner_epoch {}",
                existing.gmk_epoch, candidate.gmk_epoch, existing.owner_epoch
            )));
        }
        if existing.owner_epoch == candidate.owner_epoch
            && existing.gmk_epoch == candidate.gmk_epoch
            && candidate.directory_seq < existing.directory_seq
        {
            return Err(CliError::Config(format!(
                "directory rollback detected: refusing to regress directory_seq {} -> {} within (owner_epoch={}, gmk_epoch={})",
                existing.directory_seq,
                candidate.directory_seq,
                existing.owner_epoch,
                existing.gmk_epoch
            )));
        }
        if existing.owner_epoch == candidate.owner_epoch
            && existing.gmk_epoch == candidate.gmk_epoch
        {
            if candidate.local_host_shares_seq < existing.local_host_shares_seq {
                return Err(CliError::Config(format!(
                    "local host shares rollback detected: refusing to regress local_host_shares_seq {} -> {} within (owner_epoch={}, gmk_epoch={})",
                    existing.local_host_shares_seq,
                    candidate.local_host_shares_seq,
                    existing.owner_epoch,
                    existing.gmk_epoch
                )));
            }
            for (host_pk, &(cand_ep, cand_seq)) in &candidate.host_shares_pins {
                if let Some(&(ex_ep, ex_seq)) = existing.host_shares_pins.get(host_pk)
                    && (cand_ep, cand_seq) < (ex_ep, ex_seq)
                {
                    return Err(CliError::Config(format!(
                        "host shares rollback detected for host {}: refusing to regress (gmk_epoch={}, shares_seq={}) -> ({}, {})",
                        host_pk.to_hex(),
                        ex_ep,
                        ex_seq,
                        cand_ep,
                        cand_seq
                    )));
                }
            }
            if candidate.head_seq == existing.head_seq
                && matches!(candidate.status, PenLifecycleStatus::Active)
            {
                for (&host_pk, &pin) in &existing.host_shares_pins {
                    candidate.host_shares_pins.entry(host_pk).or_insert(pin);
                }
                for (host_pk, shares) in &existing.cached_host_shares {
                    candidate
                        .cached_host_shares
                        .entry(*host_pk)
                        .or_insert_with(|| shares.clone());
                }
                for (scope_key, &host_pk) in &existing.pinned_share_hosts {
                    if !candidate.orphaned_share_slugs.contains(scope_key) {
                        candidate
                            .pinned_share_hosts
                            .entry(scope_key.clone())
                            .or_insert(host_pk);
                    }
                }
                for scope_key in &existing.orphaned_share_slugs {
                    if !candidate.pinned_share_hosts.contains_key(scope_key) {
                        candidate.orphaned_share_slugs.insert(scope_key.clone());
                    }
                }
            }
        }
    }
    Ok(candidate)
}

/// Maximum permitted byte size of `<state_dir>/client_state.json` (`32 MiB`, `N4`).
const MAX_CLIENT_STATE_FILE_BYTES: usize = 32 * 1024 * 1024;

/// Reads and validates `client_state.json` from `root_dir` (caller MUST hold at least a
/// shared advisory lock on `<root_dir>/.state.lock`).
pub(super) fn read_persisted_pens(root_dir: &Path) -> Result<BTreeMap<GroupId, PenClientRecord>> {
    let state_path = root_dir.join("client_state.json");
    let mut pens = BTreeMap::new();
    let Some(bytes) = read_private_file_bounded_readonly(&state_path, MAX_CLIENT_STATE_FILE_BYTES)?
    else {
        return Ok(pens);
    };
    let parsed: PersistedStoreFile =
        serde_json::from_slice(&bytes).map_err(|err| CliError::CorruptState(err.to_string()))?;
    for (_key, rec) in parsed.pens {
        if rec.genesis_hash == EntryHash::ZERO {
            return Err(CliError::CorruptState(
                "PenClientRecord genesis_hash must be non-zero".to_string(),
            ));
        }
        rec.genesis_pk_owner.validate()?;
        if rec.min_owner_epoch < 1 {
            return Err(CliError::CorruptState(
                "PenClientRecord min_owner_epoch must be >= 1".to_string(),
            ));
        }
        pens.insert(rec.group_id, rec);
    }
    Ok(pens)
}

/// Atomically serializes and writes `client_state.json` (caller MUST hold an exclusive
/// advisory lock on `<root_dir>/.state.lock`).
pub(super) fn write_persisted_pens(
    root_dir: &Path,
    pens: &BTreeMap<GroupId, PenClientRecord>,
) -> Result<()> {
    let mut by_hex = BTreeMap::new();
    for (gid, rec) in pens {
        by_hex.insert(gid.to_hex(), rec.clone());
    }
    let file_obj = PersistedStoreFile {
        version: 2,
        pens: by_hex,
    };
    let bytes = serde_json::to_vec_pretty(&file_obj)
        .map_err(|err| CliError::Config(format!("failed serializing client state: {err}")))?;
    atomic_write_private(&root_dir.join("client_state.json"), &bytes)
}

/// Restores transient in-memory `GMK` handles onto `merged` whenever a pen's
/// `(owner_epoch, gmk_epoch)` is unchanged and its status is not `Quarantined`.
fn restore_live_gmks(
    previous: &mut BTreeMap<GroupId, PenClientRecord>,
    merged: &mut BTreeMap<GroupId, PenClientRecord>,
) {
    for (gid, prev_rec) in previous.iter_mut() {
        let Some(gmk) = prev_rec.gmk.take() else {
            continue;
        };
        if let Some(next_rec) = merged.get_mut(gid)
            && next_rec.gmk.is_none()
            && matches!(next_rec.status, PenLifecycleStatus::Active)
            && next_rec.owner_epoch == prev_rec.owner_epoch
            && next_rec.gmk_epoch == prev_rec.gmk_epoch
        {
            let _ = next_rec.set_gmk(gmk);
        }
    }
}

/// Plain-file local client store managing pen records, Quarantined state transitions,
/// and exact-byte pending signed-op retry persistence.
///
/// Serializes cross-process reads and writes via advisory OS file locking on
/// `<state_dir>/.state.lock` (`std::fs::File::lock` / `lock_shared`) and reloads-and-merges
/// only tracked dirty pen mutations on save so concurrent CLI and daemon writers never lose
/// updates or regress monotonic security pins (`M3`).
#[derive(Debug)]
pub struct ClientStore {
    pub(super) root_dir: PathBuf,
    pub(super) pens: BTreeMap<GroupId, PenClientRecord>,
    pub(super) dirty_pens: BTreeSet<GroupId>,
    pub(super) removed_pens: BTreeSet<GroupId>,
}

impl ClientStore {
    /// Opens or initializes a local client store inside `root_dir` (`0700` on Unix),
    /// taking a shared advisory lock while reading `client_state.json`.
    pub fn open(root_dir: PathBuf) -> Result<Self> {
        crate::dev_guard::ensure_not_prod_state_dir(&root_dir)?;
        ensure_private_dir(&root_dir)?;
        ensure_private_dir(&root_dir.join("pending"))?;
        ensure_private_dir(&root_dir.join("logs"))?;
        ensure_private_dir(&root_dir.join("invites"))?;

        let _lock = acquire_state_lock_shared(&root_dir)?;
        let pens = read_persisted_pens(&root_dir)?;

        Ok(Self {
            root_dir,
            pens,
            dirty_pens: BTreeSet::new(),
            removed_pens: BTreeSet::new(),
        })
    }

    /// Opens an existing local client store strictly read-only without creating directories,
    /// lock files, or mutating any file on disk (`hogman status`).
    pub fn open_readonly(root_dir: PathBuf) -> Result<Self> {
        crate::dev_guard::ensure_not_prod_state_dir(&root_dir)?;
        let state_path = root_dir.join("client_state.json");
        if !state_path.exists() {
            return Ok(Self {
                root_dir,
                pens: BTreeMap::new(),
                dirty_pens: BTreeSet::new(),
                removed_pens: BTreeSet::new(),
            });
        }
        let pens = read_persisted_pens(&root_dir)?;
        Ok(Self {
            root_dir,
            pens,
            dirty_pens: BTreeSet::new(),
            removed_pens: BTreeSet::new(),
        })
    }

    /// Reloads the latest on-disk `client_state.json` under a shared advisory lock,
    /// discarding uncommitted in-memory dirty flags while preserving live in-memory `GMK`s
    /// whose `(owner_epoch, gmk_epoch)` remained unchanged.
    pub fn reload(&mut self) -> Result<()> {
        let _lock = acquire_state_lock_shared(&self.root_dir)?;
        let mut latest = read_persisted_pens(&self.root_dir)?;
        restore_live_gmks(&mut self.pens, &mut latest);
        self.pens = latest;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        Ok(())
    }

    /// Returns the root state directory path.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Inserts or updates a pen record and atomically persists `client_state.json` under an
    /// exclusive cross-process file lock, reloading latest on-disk state and re-validating
    /// every monotonic pin invariant against disk before writing.
    ///
    /// Refuses replacing an existing pen's pinned `(genesis_hash, genesis_pk_owner)` and
    /// never lowers an existing record's monotonic `min_owner_epoch`, `head_seq`, `gmk_epoch`,
    /// or `directory_seq`.
    pub fn upsert_pen(&mut self, record: PenClientRecord) -> Result<()> {
        let gid = record.group_id;
        let validated = validate_and_merge_pen_transition(self.pens.get(&gid), record)?;

        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;

        let merged_rec = validate_and_merge_pen_transition(merged.get(&gid), validated)?;
        merged.insert(gid, merged_rec);
        write_persisted_pens(&self.root_dir, &merged)?;

        restore_live_gmks(&mut self.pens, &mut merged);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        Ok(())
    }

    /// Atomically reloads the latest on-disk `client_state.json` under an exclusive advisory
    /// lock, applies `f` to the pen record for `group_id`, validates every monotonic pin
    /// invariant against the pre-mutation on-disk record, writes `client_state.json`
    /// atomically, and refreshes `self.pens`.
    ///
    /// Prevents concurrent cross-process writers from clobbering unrelated fields
    /// (`host_shares_pins`, `cached_host_shares`, `pinned_share_hosts`, `auto_renew_grants`,
    /// `auto_renew_audit`, `local_host_shares_seq`) while still failing closed on any
    /// monotonic pin regression performed by `f`.
    pub fn mutate_pen_atomic<F>(&mut self, group_id: &GroupId, f: F) -> Result<PenClientRecord>
    where
        F: FnOnce(&mut PenClientRecord) -> Result<()>,
    {
        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;

        let existing = merged.get(group_id).cloned().ok_or_else(|| {
            CliError::Config(format!(
                "pen {} not found in client store",
                group_id.to_hex()
            ))
        })?;
        let mut candidate = existing.clone();
        f(&mut candidate)?;
        if candidate.group_id != *group_id {
            return Err(CliError::Config(
                "mutate_pen_atomic closure must not alter pen group_id".to_string(),
            ));
        }
        let validated = validate_and_merge_pen_transition(Some(&existing), candidate)?;
        merged.insert(*group_id, validated.clone());
        write_persisted_pens(&self.root_dir, &merged)?;

        restore_live_gmks(&mut self.pens, &mut merged);
        let returned = merged.get(group_id).cloned().unwrap_or(validated);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        Ok(returned)
    }

    /// Looks up a pen record by `GroupId`.
    pub fn get_pen(&self, group_id: &GroupId) -> Option<&PenClientRecord> {
        self.pens.get(group_id)
    }

    /// Mutably borrows a pen record by `GroupId` and marks it dirty for the next save.
    pub fn get_pen_mut(&mut self, group_id: &GroupId) -> Option<&mut PenClientRecord> {
        if self.pens.contains_key(group_id) {
            self.removed_pens.remove(group_id);
            self.dirty_pens.insert(*group_id);
            self.pens.get_mut(group_id)
        } else {
            None
        }
    }

    /// Looks up a pen record by `pen_slug`.
    pub fn find_by_slug(&self, pen_slug: &str) -> Option<&PenClientRecord> {
        self.pens.values().find(|p| p.pen_slug == pen_slug)
    }

    /// Lists all stored pen records.
    pub fn list_pens(&self) -> Vec<&PenClientRecord> {
        self.pens.values().collect()
    }

    /// Handles `RevokeDevice(self)` by transitioning the pen to
    /// [`PenLifecycleStatus::Quarantined`], immediately zeroing `GMK` and purging cached
    /// directory/WebView state while **preserving** the pen identity (`device_pubkey`) and
    /// `pk_recovery` pin for seamless recovery after `RotateOwner`.
    pub fn quarantine_pen(
        &mut self,
        group_id: &GroupId,
        reason: impl Into<String>,
        revoked_at_seq: Option<u64>,
    ) -> Result<()> {
        let reason = reason.into();
        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;

        let Some(rec) = merged.get_mut(group_id) else {
            return Err(CliError::Config(
                "pen not found in client store".to_string(),
            ));
        };
        rec.zeroize_gmk_and_caches();
        rec.status = PenLifecycleStatus::Quarantined {
            reason,
            revoked_at_seq,
            webview_cache_purged: true,
        };
        write_persisted_pens(&self.root_dir, &merged)?;
        let wakes_res = super::wakes::wipe_pen_wakes_file_locked(&self.root_dir, group_id);

        if let Some(prev) = self.pens.get_mut(group_id) {
            prev.zeroize_gmk_and_caches();
        }
        restore_live_gmks(&mut self.pens, &mut merged);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        wakes_res?;
        Ok(())
    }

    /// Recovers a Quarantined pen after a verified `RotateOwner` signed by the pinned
    /// `pk_recovery`, restoring `Active` status and loading the new `GMK`.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_from_quarantine(
        &mut self,
        group_id: &GroupId,
        signer_pk_recovery: &Ed25519PublicKey,
        new_owner_epoch: u64,
        new_pk_owner: Ed25519PublicKey,
        new_gmk_epoch: u64,
        new_head_seq: u64,
        new_head_hash: EntryHash,
        new_gmk: Gmk,
        new_directory: DirectorySnapshot,
    ) -> Result<()> {
        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;

        let Some(rec) = merged.get_mut(group_id) else {
            return Err(CliError::Config(
                "pen not found in client store".to_string(),
            ));
        };
        if !rec.pk_recovery.ct_eq(signer_pk_recovery) {
            return Err(CliError::Config(
                "RotateOwner signer does not match pinned pk_recovery".to_string(),
            ));
        }
        if new_owner_epoch <= rec.owner_epoch || new_owner_epoch <= rec.min_owner_epoch {
            return Err(CliError::Config(
                "RotateOwner new_owner_epoch must strictly advance".to_string(),
            ));
        }
        rec.owner_epoch = new_owner_epoch;
        rec.min_owner_epoch = rec.min_owner_epoch.max(new_owner_epoch);
        rec.max_attestation_owner_epoch = rec.max_attestation_owner_epoch.max(new_owner_epoch);
        rec.pk_owner = new_pk_owner;
        rec.gmk_epoch = new_gmk_epoch;
        rec.head_seq = new_head_seq;
        rec.head_hash = new_head_hash;
        rec.head_is_checkpoint = false;
        rec.prefix_chain_hash = None;
        rec.revoked_pubkeys.clear();
        rec.revoked_grants.clear();
        rec.pen_slug_binding = None;
        rec.freshness_attestation = None;
        rec.status = PenLifecycleStatus::Active;
        rec.directory = Some(new_directory);
        rec.directory_seq = 0;
        rec.reset_host_shares_for_new_epoch();
        rec.auto_renew_grants.clear();
        rec.set_gmk(new_gmk)?;
        write_persisted_pens(&self.root_dir, &merged)?;

        restore_live_gmks(&mut self.pens, &mut merged);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        Ok(())
    }

    /// Atomically inserts a brand-new pen under ONE exclusive `.state.lock`, running `post_commit`
    /// (for keychain slots and pending Genesis op) and persisting `logs/<group_id>.json` strictly
    /// BEFORE writing `client_state.json` so a crash or disk failure never leaves `client_state.json`
    /// ahead of `logs/<group_id>.json` or missing key material.
    ///
    /// Callers MUST NOT invoke any `ClientStore` method that acquires `.state.lock` inside `post_commit`.
    pub(crate) fn insert_pen_with_authority_log_and_post_commit<T, FPost>(
        &mut self,
        record: PenClientRecord,
        authority_log: &AuthorityState,
        post_commit: FPost,
    ) -> Result<(PenClientRecord, T)>
    where
        FPost: FnOnce(&mut PenClientRecord, &Path) -> Result<T>,
    {
        let gid = record.group_id;
        if authority_log.group_id() != gid {
            return Err(CliError::Config(
                "authority state group_id does not match target pen".to_string(),
            ));
        }
        let validated = validate_and_merge_pen_transition(self.pens.get(&gid), record)?;
        validated.verify_authority_state(authority_log)?;
        let (entries, checkpoints) = serialize_authority_log_entries(authority_log)?;

        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;
        if merged.contains_key(&gid) {
            return Err(CliError::Config(format!(
                "pen {} already exists in client store",
                gid.to_hex()
            )));
        }

        let mut validated = validate_and_merge_pen_transition(None, validated)?;
        let out = post_commit(&mut validated, &self.root_dir)?;
        if validated.group_id != gid {
            return Err(CliError::Config(
                "insert_pen_with_authority_log_and_post_commit post_commit must not alter pen group_id"
                    .to_string(),
            ));
        }
        let mut validated = validate_and_merge_pen_transition(None, validated)?;
        write_pen_authority_log_prebuilt_locked(
            &self.root_dir,
            &mut validated,
            authority_log,
            entries,
            checkpoints,
        )?;
        merged.insert(gid, validated.clone());
        write_persisted_pens(&self.root_dir, &merged)?;

        restore_live_gmks(&mut self.pens, &mut merged);
        let returned = merged.get(&gid).cloned().unwrap_or(validated);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        Ok((returned, out))
    }

    /// Reads the latest persisted pen record under exclusive `<root_dir>/.state.lock`
    /// (applying any in-memory dirty mutations to a temporary snapshot without touching disk)
    /// and invokes `inspect(&rec, &root_dir)`.
    ///
    /// Used when an operation must read consistent local state and prepare an outbound signed
    /// payload before performing async network I/O outside `.state.lock`, deferring all disk
    /// mutations until the remote call succeeds (`CC-10`).
    pub(crate) fn inspect_pen_locked<T, F>(&self, group_id: &GroupId, inspect: F) -> Result<T>
    where
        F: FnOnce(&PenClientRecord, &Path) -> Result<T>,
    {
        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;
        let existing = merged.get(group_id).ok_or_else(|| {
            CliError::Config(format!(
                "pen {} not found in client store",
                group_id.to_hex()
            ))
        })?;
        inspect(existing, &self.root_dir)
    }

    /// Atomically reloads `client_state.json` under an exclusive advisory lock, validates
    /// `existing` exists and passes `authority_log` pin verification (if provided), applies
    /// `mutate`, validates monotonic pins, runs `post_commit` while STILL holding the exclusive
    /// lock (so no concurrent wipe can race with keychain/hostd writes), re-validates monotonic
    /// pins, writes any prebuilt `authority_log` to `logs/<group_id>.json`, writes
    /// `client_state.json`, and releases the lock.
    ///
    /// Callers MUST NOT invoke any `ClientStore` method that acquires `.state.lock` (nor perform
    /// async network I/O or OS service-manager subprocesses) inside `mutate` or `post_commit`.
    pub(crate) fn mutate_pen_with_locked_post_commit<T, FMut, FPost>(
        &mut self,
        group_id: &GroupId,
        authority_log: Option<&AuthorityState>,
        mutate: FMut,
        post_commit: FPost,
    ) -> Result<(PenClientRecord, T)>
    where
        FMut: FnOnce(&mut PenClientRecord) -> Result<()>,
        FPost: FnOnce(&mut PenClientRecord, &Path) -> Result<T>,
    {
        self.mutate_pen_with_locked_post_commit_inner(
            group_id,
            authority_log,
            false,
            mutate,
            post_commit,
        )
    }

    /// Same as [`Self::mutate_pen_with_locked_post_commit`], except `authority_log` is verified
    /// and written to `logs/<group_id>.json` ONLY when `authority_log` is not behind the live
    /// on-disk `existing` record (`owner_epoch > existing.owner_epoch` or same `owner_epoch` with
    /// `head_seq >= existing.head_seq`). Used by out-of-log mutations (`host_shares`, `directory`)
    /// so a concurrent Layer-0 sync advancing `head_seq` does not falsely fail an already-uploaded
    /// share or directory update while still keeping `logs/<gid>.json` strictly ahead of
    /// `client_state.json` under ONE exclusive `.state.lock`.
    pub(crate) fn mutate_pen_with_log_if_current_and_locked_post_commit<T, FMut, FPost>(
        &mut self,
        group_id: &GroupId,
        authority_log: &AuthorityState,
        mutate: FMut,
        post_commit: FPost,
    ) -> Result<(PenClientRecord, T)>
    where
        FMut: FnOnce(&mut PenClientRecord) -> Result<()>,
        FPost: FnOnce(&mut PenClientRecord, &Path) -> Result<T>,
    {
        self.mutate_pen_with_locked_post_commit_inner(
            group_id,
            Some(authority_log),
            true,
            mutate,
            post_commit,
        )
    }

    fn mutate_pen_with_locked_post_commit_inner<T, FMut, FPost>(
        &mut self,
        group_id: &GroupId,
        authority_log: Option<&AuthorityState>,
        skip_log_if_behind: bool,
        mutate: FMut,
        post_commit: FPost,
    ) -> Result<(PenClientRecord, T)>
    where
        FMut: FnOnce(&mut PenClientRecord) -> Result<()>,
        FPost: FnOnce(&mut PenClientRecord, &Path) -> Result<T>,
    {
        let prebuilt_log = match authority_log {
            Some(state) => {
                if state.group_id() != *group_id {
                    return Err(CliError::Config(
                        "authority state group_id does not match target pen".to_string(),
                    ));
                }
                let (entries, checkpoints) = serialize_authority_log_entries(state)?;
                Some((state, entries, checkpoints))
            }
            None => None,
        };

        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;

        let existing = merged.get(group_id).cloned().ok_or_else(|| {
            CliError::Config(format!(
                "pen {} not found in client store",
                group_id.to_hex()
            ))
        })?;
        let should_write_log = match &prebuilt_log {
            Some((state, _, _)) => {
                let not_behind = state.owner_epoch() > existing.owner_epoch
                    || (state.owner_epoch() == existing.owner_epoch
                        && state.head_seq() >= existing.head_seq);
                if skip_log_if_behind && !not_behind {
                    false
                } else {
                    existing.verify_authority_state(state)?;
                    true
                }
            }
            None => false,
        };
        let mut candidate = existing.clone();
        mutate(&mut candidate)?;
        if candidate.group_id != *group_id {
            return Err(CliError::Config(
                "mutate_pen_with_locked_post_commit closure must not alter pen group_id"
                    .to_string(),
            ));
        }
        let mut validated = validate_and_merge_pen_transition(Some(&existing), candidate)?;
        let out = post_commit(&mut validated, &self.root_dir)?;
        if validated.group_id != *group_id {
            return Err(CliError::Config(
                "mutate_pen_with_locked_post_commit post_commit must not alter pen group_id"
                    .to_string(),
            ));
        }
        let mut validated = validate_and_merge_pen_transition(Some(&existing), validated)?;
        if should_write_log && let Some((state, entries, checkpoints)) = prebuilt_log {
            write_pen_authority_log_prebuilt_locked(
                &self.root_dir,
                &mut validated,
                state,
                entries,
                checkpoints,
            )?;
        }
        merged.insert(*group_id, validated.clone());
        write_persisted_pens(&self.root_dir, &merged)?;

        restore_live_gmks(&mut self.pens, &mut merged);
        let returned = merged.get(group_id).cloned().unwrap_or(validated);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        Ok((returned, out))
    }

    /// Atomically reloads `client_state.json` under an exclusive advisory lock, validates
    /// `existing` and optional `authority_log`, applies `mutate`, persists `logs/<group_id>.json`
    /// and `client_state.json` **FIRST**, and then runs `after_commit(&persisted, &root_dir)`
    /// while STILL holding the exclusive lock.
    ///
    /// Use this for fail-closed teardown transitions (`Quarantined`, `Frozen`, `PendingDelete`)
    /// where `client_state.json` MUST record the non-`Active` status even if a subsequent
    /// keychain wipe (`delete_secret`) fails or crashes; holding `.state.lock` across both commit
    /// and cleanup prevents any concurrent worker from observing `Active` or resurrecting a wiped
    /// `GMK`, while [`Self::sweep_non_active_pen_gmks`] cleans up any leftover `pen_gmk` slot on
    /// subsequent startup or sync.
    ///
    /// Callers MUST NOT invoke any `ClientStore` method that acquires `.state.lock` (nor perform
    /// async network I/O or OS service-manager subprocesses) inside `mutate` or `after_commit`.
    pub(crate) fn commit_pen_then_run_locked<T, FMut, FAfter>(
        &mut self,
        group_id: &GroupId,
        authority_log: Option<&AuthorityState>,
        mutate: FMut,
        after_commit: FAfter,
    ) -> Result<(PenClientRecord, T)>
    where
        FMut: FnOnce(&mut PenClientRecord) -> Result<()>,
        FAfter: FnOnce(&PenClientRecord, &Path) -> Result<T>,
    {
        let prebuilt_log = match authority_log {
            Some(state) => {
                if state.group_id() != *group_id {
                    return Err(CliError::Config(
                        "authority state group_id does not match target pen".to_string(),
                    ));
                }
                let (entries, checkpoints) = serialize_authority_log_entries(state)?;
                Some((state, entries, checkpoints))
            }
            None => None,
        };

        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;

        let existing = merged.get(group_id).cloned().ok_or_else(|| {
            CliError::Config(format!(
                "pen {} not found in client store",
                group_id.to_hex()
            ))
        })?;
        if let Some((state, _, _)) = &prebuilt_log {
            existing.verify_authority_state(state)?;
        }
        let mut candidate = existing.clone();
        mutate(&mut candidate)?;
        if candidate.group_id != *group_id {
            return Err(CliError::Config(
                "commit_pen_then_run_locked closure must not alter pen group_id".to_string(),
            ));
        }
        let mut validated = validate_and_merge_pen_transition(Some(&existing), candidate)?;
        if let Some((state, entries, checkpoints)) = prebuilt_log {
            write_pen_authority_log_prebuilt_locked(
                &self.root_dir,
                &mut validated,
                state,
                entries,
                checkpoints,
            )?;
        }
        merged.insert(*group_id, validated.clone());
        write_persisted_pens(&self.root_dir, &merged)?;

        restore_live_gmks(&mut self.pens, &mut merged);
        let returned = merged.get(group_id).cloned().unwrap_or(validated);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();

        let out = after_commit(&returned, &self.root_dir)?;
        Ok((returned, out))
    }

    /// Acquires an exclusive advisory lock on `<root_dir>/.state.lock`, reloads the latest
    /// persisted `client_state.json`, and idempotently deletes [`KeychainSlot::pen_gmk`] for
    /// every pen whose persisted status is not [`PenLifecycleStatus::Active`] (`Frozen`,
    /// `Quarantined`, or `PendingDelete`).
    ///
    /// Holding exclusive `.state.lock` across the status check and keychain deletion guarantees
    /// that a concurrent recovery transition back to `Active` (e.g., `RotateOwner`) can never
    /// have its newly stored `GMK` deleted by a stale snapshot. Attempts every non-`Active` pen
    /// even if one deletion fails, returning the first error encountered. Returns the count of
    /// non-`Active` pens swept cleanly.
    pub fn sweep_non_active_pen_gmks(&self, keychain: &dyn HotKeychainStore) -> Result<usize> {
        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let pens = read_persisted_pens(&self.root_dir)?;
        let mut swept = 0usize;
        let mut first_err: Option<CliError> = None;
        for (gid, rec) in &pens {
            match rec.status {
                PenLifecycleStatus::Active => continue,
                PenLifecycleStatus::Frozen { .. } => {
                    // Frozen pens intentionally preserve `wakes.json` across `RotateOwner`
                    // recovery while `reserve_wake_slot_atomic` blocks dispatch unless `Active`.
                    match keychain.delete_hot_secret(&HotKeySlot::PenGmk(*gid)) {
                        Ok(()) => swept += 1,
                        Err(err) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                }
                PenLifecycleStatus::Quarantined { .. }
                | PenLifecycleStatus::PendingDelete { .. } => {
                    let gmk_res = keychain.delete_hot_secret(&HotKeySlot::PenGmk(*gid));
                    let wakes_res = super::wakes::wipe_pen_wakes_file_locked(&self.root_dir, gid);
                    match (gmk_res, wakes_res) {
                        (Ok(()), Ok(())) => swept += 1,
                        (Err(err), _) | (Ok(()), Err(err)) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(swept)
    }

    /// Explicitly removes a pen (including its identity and recovery pin) upon user request.
    pub fn remove_pen(&mut self, group_id: &GroupId) -> Result<bool> {
        let (removed, _, ()) = self.remove_pen_and_run_locked(group_id, |_, _, _| Ok(()))?;
        Ok(removed)
    }

    /// Removes `group_id` from `client_state.json` FIRST under an exclusive advisory lock, then
    /// runs `f(&remaining_pens, removed_rec.as_ref(), &root_dir)` while STILL holding the
    /// exclusive lock so no concurrent writer can observe the pen and re-create wiped files or
    /// keychain slots.
    ///
    /// Callers MUST NOT invoke any `ClientStore` method that acquires `.state.lock` (nor spawn
    /// OS service-manager subprocesses) inside `f`.
    pub(crate) fn remove_pen_and_run_locked<T, F>(
        &mut self,
        group_id: &GroupId,
        f: F,
    ) -> Result<(bool, usize, T)>
    where
        F: FnOnce(
            &BTreeMap<GroupId, PenClientRecord>,
            Option<&PenClientRecord>,
            &Path,
        ) -> Result<T>,
    {
        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;

        let removed_rec = merged.remove(group_id);
        let had_dirty = !self.dirty_pens.is_empty() || !self.removed_pens.is_empty();
        if removed_rec.is_some() || had_dirty {
            write_persisted_pens(&self.root_dir, &merged)?;
        }
        restore_live_gmks(&mut self.pens, &mut merged);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();

        let out = f(&self.pens, removed_rec.as_ref(), &self.root_dir)?;
        Ok((removed_rec.is_some(), self.pens.len(), out))
    }

    /// Removes an expired pending-join pen **only** if, after acquiring the exclusive state
    /// lock and reloading the latest on-disk `client_state.json`, the pen is still pending
    /// (`Active`, `head_seq == 0`, and `now_unix >= pending_invite_expires_at_unix`).
    ///
    /// Prevents a background TTL-cleanup race from deleting a pen that was concurrently
    /// approved and synced (`head_seq > 0`) by another process (`M3`).
    pub fn remove_pending_pen_if_still_pending(
        &mut self,
        group_id: &GroupId,
        now_unix: i64,
    ) -> Result<bool> {
        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;

        let still_expired_pending = merged.get(group_id).is_some_and(|rec| {
            matches!(rec.status, PenLifecycleStatus::Active)
                && rec.head_seq == 0
                && rec
                    .pending_invite_expires_at_unix
                    .is_some_and(|exp| now_unix >= exp)
        });
        if still_expired_pending {
            merged.remove(group_id);
            write_persisted_pens(&self.root_dir, &merged)?;
        }
        restore_live_gmks(&mut self.pens, &mut merged);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        Ok(still_expired_pending)
    }

    /// Writes a pre-validated pending signed op while the caller ALREADY holds exclusive
    /// `.state.lock` on `root_dir` (e.g. inside `insert_pen_with_authority_log_and_post_commit`).
    pub(crate) fn write_pending_op_locked(
        root_dir: &Path,
        entry: &SignedLogEntry,
    ) -> Result<PendingSignedOp> {
        let (record, encoded) = build_pending_signed_op(entry)?;
        let path = pending_op_path_for(root_dir, &record.group_id, record.seq);
        atomic_write_private(&path, &encoded)?;
        Ok(record)
    }

    /// Persists the exact canonical CBOR bytes of a signed Layer-0 op locally *before*
    /// POSTing to `hogman-registry`, so any retry transmits byte-identical bytes.
    pub fn persist_pending_op(&self, entry: &SignedLogEntry) -> Result<PendingSignedOp> {
        let (record, encoded) = build_pending_signed_op(entry)?;
        let path = self.pending_op_path(&record.group_id, record.seq);
        atomic_write_private(&path, &encoded)?;
        Ok(record)
    }

    /// Verifies signatures and serializes a signed Layer-0 op, then acquires an exclusive
    /// advisory lock on `<state_dir>/.state.lock`, reloads `client_state.json`, confirms the
    /// target pen still exists and is `Active`, and writes `pending/<gid>-seq<seq>.json` while
    /// holding the lock so a concurrent pen wipe cannot have a stale pending op written back.
    pub fn persist_pending_op_if_pen_active(
        &mut self,
        entry: &SignedLogEntry,
    ) -> Result<PendingSignedOp> {
        self.persist_pending_op_locked_checked(entry, true)
    }

    /// Same as [`Self::persist_pending_op_if_pen_active`], allowing any persisted pen lifecycle
    /// status (such as `PendingDelete`, `Quarantined`, or `Frozen` during `cancel-delete` or
    /// `recover`) while still requiring the pen to exist in `client_state.json` under `.state.lock`
    /// so a concurrent `hogman pen leave` cannot have a stale pending op written back.
    pub(crate) fn persist_pending_op_if_pen_exists(
        &mut self,
        entry: &SignedLogEntry,
    ) -> Result<PendingSignedOp> {
        self.persist_pending_op_locked_checked(entry, false)
    }

    fn persist_pending_op_locked_checked(
        &mut self,
        entry: &SignedLogEntry,
        require_active: bool,
    ) -> Result<PendingSignedOp> {
        let (record, encoded) = build_pending_signed_op(entry)?;
        let path = self.pending_op_path(&record.group_id, record.seq);

        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let merged = read_persisted_pens(&self.root_dir)?;
        let Some(rec) = merged.get(&record.group_id) else {
            return Err(CliError::Config(format!(
                "pen {} not found in client store; refusing to persist pending op",
                record.group_id.to_hex()
            )));
        };
        if require_active && !matches!(rec.status, PenLifecycleStatus::Active) {
            return Err(CliError::Config(format!(
                "pen {} is not active; refusing to persist pending op",
                record.group_id.to_hex()
            )));
        }
        atomic_write_private(&path, &encoded)?;
        Ok(record)
    }

    /// Loads a persisted pending signed op and verifies its canonical CBOR & `EntryHash`.
    pub fn load_pending_op(&self, group_id: &GroupId, seq: u64) -> Result<Option<PendingSignedOp>> {
        let path = self.pending_op_path(group_id, seq);
        let Some(bytes) = read_private_file_bounded_readonly(&path, MAX_PENDING_OP_FILE_BYTES)?
        else {
            return Ok(None);
        };
        let record: PendingSignedOp = serde_json::from_slice(&bytes)
            .map_err(|err| CliError::Config(format!("corrupt pending op file: {err}")))?;
        let decoded = SignedLogEntry::from_canonical_cbor(&record.canonical_cbor)?;
        let verified_hash = decoded.verify_signatures_strict()?;
        if verified_hash != record.entry_hash || decoded.body.seq != seq {
            return Err(CliError::Config(
                "persisted pending op failed integrity check".to_string(),
            ));
        }
        Ok(Some(record))
    }

    /// Zero-wipes and deletes a persisted pending signed op once committed by `hogman-registry`.
    pub fn clear_pending_op(&self, group_id: &GroupId, seq: u64) -> Result<()> {
        let path = self.pending_op_path(group_id, seq);
        wipe_and_remove_private_file(&path)
    }

    fn pending_op_path(&self, group_id: &GroupId, seq: u64) -> PathBuf {
        pending_op_path_for(&self.root_dir, group_id, seq)
    }

    pub(super) fn apply_pending_dirty_mutations_to(
        &self,
        merged: &mut BTreeMap<GroupId, PenClientRecord>,
    ) -> Result<()> {
        for gid in &self.removed_pens {
            merged.remove(gid);
        }
        for gid in &self.dirty_pens {
            if let Some(rec) = self.pens.get(gid) {
                let checked = validate_and_merge_pen_transition(merged.get(gid), rec.clone())?;
                merged.insert(*gid, checked);
            }
        }
        Ok(())
    }

    /// Runs an exclusive locked read-modify-write transaction over `client_state.json`,
    /// reloading the latest on-disk state, invoking `f`, atomically saving if `f` returns
    /// `Ok(true)`, and updating `self.pens` to the merged on-disk state.
    pub(super) fn with_exclusive_pen_tx<F>(&mut self, f: F) -> Result<()>
    where
        F: FnOnce(&mut BTreeMap<GroupId, PenClientRecord>) -> Result<bool>,
    {
        let _lock = acquire_state_lock_exclusive(&self.root_dir)?;
        let mut merged = read_persisted_pens(&self.root_dir)?;
        self.apply_pending_dirty_mutations_to(&mut merged)?;
        let changed = f(&mut merged)?;
        if changed || !self.dirty_pens.is_empty() || !self.removed_pens.is_empty() {
            write_persisted_pens(&self.root_dir, &merged)?;
        }
        restore_live_gmks(&mut self.pens, &mut merged);
        self.pens = merged;
        self.dirty_pens.clear();
        self.removed_pens.clear();
        Ok(())
    }

    /// Persists all tracked dirty mutations onto the latest on-disk `client_state.json`
    /// under an exclusive advisory lock, preserving concurrent updates from other processes
    /// and failing closed on any monotonic pin regression.
    pub fn save(&mut self) -> Result<()> {
        self.with_exclusive_pen_tx(|_| Ok(false))
    }
}

fn pending_op_path_for(root_dir: &Path, group_id: &GroupId, seq: u64) -> PathBuf {
    root_dir
        .join("pending")
        .join(format!("{}-seq{seq}.json", group_id.to_hex()))
}

fn build_pending_signed_op(entry: &SignedLogEntry) -> Result<(PendingSignedOp, Vec<u8>)> {
    let entry_hash = entry.verify_signatures_strict()?;
    let canonical_cbor = entry.to_canonical_cbor()?;
    let created_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = PendingSignedOp {
        group_id: entry.body.group_id,
        seq: entry.body.seq,
        entry_hash,
        canonical_cbor,
        created_at_unix,
    };
    let encoded = serde_json::to_vec(&record)
        .map_err(|err| CliError::Config(format!("failed serializing pending op: {err}")))?;
    Ok((record, encoded))
}
