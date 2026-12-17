//! Local keychain backends (`InMemoryKeychain`, `LocalFileKeychain`) and `ClientStore`
//! persistence for pen records, quarantine transitions, pending signed ops, and invite `bind_key`s.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    BindKey, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, EntryHash, Gmk, GroupId,
    InviteId, SignedLogEntry,
};

use crate::{CliError, Result};

use super::fs_security::{
    atomic_write_private, ensure_private_dir, wipe_and_remove_private_file,
};
#[cfg(unix)]
use super::fs_security::{unix_o_nofollow, unix_o_nonblock};
use super::types::{
    KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord, PenLifecycleStatus,
    PendingSignedOp,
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
}

impl LocalFileKeychain {
    /// Initializes a `0700` local key directory.
    pub fn open(dir: PathBuf) -> Result<Self> {
        ensure_private_dir(&dir)?;
        Ok(Self { dir })
    }

    pub(super) fn slot_path(&self, slot: &KeychainSlot) -> PathBuf {
        self.dir.join(format!("{}.key", slot.slot_id()))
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
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(CliError::Io(err)),
        }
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

/// Plain-file local client store managing pen records, Quarantined state transitions,
/// and exact-byte pending signed-op retry persistence.
#[derive(Debug)]
pub struct ClientStore {
    pub(super) root_dir: PathBuf,
    pub(super) pens: BTreeMap<GroupId, PenClientRecord>,
}

impl ClientStore {
    /// Opens or initializes a local client store inside `root_dir` (`0700` on Unix).
    pub fn open(root_dir: PathBuf) -> Result<Self> {
        ensure_private_dir(&root_dir)?;
        ensure_private_dir(&root_dir.join("pending"))?;
        ensure_private_dir(&root_dir.join("logs"))?;
        ensure_private_dir(&root_dir.join("invites"))?;

        let state_path = root_dir.join("client_state.json");
        let mut pens = BTreeMap::new();
        if state_path.exists() {
            let bytes = std::fs::read(&state_path)?;
            let parsed: PersistedStoreFile = serde_json::from_slice(&bytes)
                .map_err(|err| CliError::Config(format!("corrupt client_state.json: {err}")))?;
            for (_key, rec) in parsed.pens {
                if rec.genesis_hash == EntryHash::ZERO {
                    return Err(CliError::Config(
                        "corrupt client_state.json: PenClientRecord genesis_hash must be non-zero"
                            .to_string(),
                    ));
                }
                rec.genesis_pk_owner.validate()?;
                if rec.min_owner_epoch < 1 {
                    return Err(CliError::Config(
                        "corrupt client_state.json: PenClientRecord min_owner_epoch must be >= 1"
                            .to_string(),
                    ));
                }
                pens.insert(rec.group_id, rec);
            }
        }

        Ok(Self { root_dir, pens })
    }

    /// Returns the root state directory path.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Inserts or updates a pen record and atomically persists `client_state.json`.
    ///
    /// Refuses replacing an existing pen's pinned `(genesis_hash, genesis_pk_owner)` and
    /// never lowers an existing record's monotonic `min_owner_epoch`.
    pub fn upsert_pen(&mut self, mut record: PenClientRecord) -> Result<()> {
        validate_pen_slug(&record.pen_slug)?;
        validate_pen_apex(&record.pen_apex)?;
        if record.genesis_hash == EntryHash::ZERO {
            return Err(CliError::Config(
                "PenClientRecord genesis_hash must be non-zero".to_string(),
            ));
        }
        record.genesis_pk_owner.validate()?;
        record.pk_owner.validate()?;
        if record.min_owner_epoch < 1 {
            return Err(CliError::Config(
                "PenClientRecord min_owner_epoch must be >= 1".to_string(),
            ));
        }
        record.min_owner_epoch = record.min_owner_epoch.max(record.owner_epoch).max(1);
        if let Some(existing) = self.pens.get(&record.group_id) {
            if existing.genesis_hash != record.genesis_hash
                || existing.genesis_pk_owner != record.genesis_pk_owner
            {
                return Err(CliError::Config(
                    "refusing to overwrite existing pen Genesis pin with mismatched (genesis_hash, genesis_pk_owner)"
                        .to_string(),
                ));
            }
            if record.head_seq > 0 && record.owner_epoch < existing.min_owner_epoch {
                return Err(CliError::Config(format!(
                    "refusing to regress pinned pen owner_epoch {} below min_owner_epoch {}",
                    record.owner_epoch, existing.min_owner_epoch
                )));
            }
            record.min_owner_epoch = record.min_owner_epoch.max(existing.min_owner_epoch);
            if existing.head_seq > 0 && record.min_owner_epoch == existing.min_owner_epoch {
                if record.head_seq == 0 && record.head_hash == EntryHash::ZERO {
                    record.head_seq = existing.head_seq;
                    record.head_hash = existing.head_hash;
                } else if record.head_seq < existing.head_seq {
                    return Err(CliError::Config(format!(
                        "authority log rollback detected: refusing to regress pinned head_seq {} -> {} within owner_epoch {}",
                        existing.head_seq, record.head_seq, existing.min_owner_epoch
                    )));
                } else if record.head_seq == existing.head_seq
                    && existing.head_hash != EntryHash::ZERO
                    && record.head_hash != existing.head_hash
                {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected: refusing to overwrite pinned head_hash at seq {} within owner_epoch {}",
                        existing.head_seq, existing.min_owner_epoch
                    )));
                }
            }
            if existing.owner_epoch == record.owner_epoch
                && existing.gmk_epoch == record.gmk_epoch
                && record.directory_seq < existing.directory_seq
            {
                return Err(CliError::Config(format!(
                    "directory rollback detected: refusing to regress directory_seq {} -> {} within (owner_epoch={}, gmk_epoch={})",
                    existing.directory_seq,
                    record.directory_seq,
                    existing.owner_epoch,
                    existing.gmk_epoch
                )));
            }
        }
        self.pens.insert(record.group_id, record);
        self.save()
    }

    /// Looks up a pen record by `GroupId`.
    pub fn get_pen(&self, group_id: &GroupId) -> Option<&PenClientRecord> {
        self.pens.get(group_id)
    }

    /// Mutably borrows a pen record by `GroupId`.
    pub fn get_pen_mut(&mut self, group_id: &GroupId) -> Option<&mut PenClientRecord> {
        self.pens.get_mut(group_id)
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
        let Some(rec) = self.pens.get_mut(group_id) else {
            return Err(CliError::Config("pen not found in client store".to_string()));
        };
        rec.zeroize_gmk_and_caches();
        rec.status = PenLifecycleStatus::Quarantined {
            reason: reason.into(),
            revoked_at_seq,
            webview_cache_purged: true,
        };
        self.save()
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
        let Some(rec) = self.pens.get_mut(group_id) else {
            return Err(CliError::Config("pen not found in client store".to_string()));
        };
        if !rec.pk_recovery.ct_eq(signer_pk_recovery) {
            return Err(CliError::Config(
                "RotateOwner signer does not match pinned pk_recovery".to_string(),
            ));
        }
        if new_owner_epoch <= rec.owner_epoch {
            return Err(CliError::Config(
                "RotateOwner new_owner_epoch must strictly advance".to_string(),
            ));
        }
        rec.owner_epoch = new_owner_epoch;
        rec.min_owner_epoch = rec.min_owner_epoch.max(new_owner_epoch);
        rec.pk_owner = new_pk_owner;
        rec.gmk_epoch = new_gmk_epoch;
        rec.head_seq = new_head_seq;
        rec.head_hash = new_head_hash;
        rec.status = PenLifecycleStatus::Active;
        rec.directory = Some(new_directory);
        rec.directory_seq = 0;
        rec.set_gmk(new_gmk)?;
        self.save()
    }

    /// Explicitly removes a pen (including its identity and recovery pin) upon user request.
    pub fn remove_pen(&mut self, group_id: &GroupId) -> Result<bool> {
        let removed = self.pens.remove(group_id).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    /// Persists the exact canonical CBOR bytes of a signed Layer-0 op locally *before*
    /// POSTing to `hogman-registry`, so any retry transmits byte-identical bytes.
    pub fn persist_pending_op(&self, entry: &SignedLogEntry) -> Result<PendingSignedOp> {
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
        let path = self.pending_op_path(&record.group_id, record.seq);
        let encoded = serde_json::to_vec(&record)
            .map_err(|err| CliError::Config(format!("failed serializing pending op: {err}")))?;
        atomic_write_private(&path, &encoded)?;
        Ok(record)
    }

    /// Loads a persisted pending signed op and verifies its canonical CBOR & `EntryHash`.
    pub fn load_pending_op(
        &self,
        group_id: &GroupId,
        seq: u64,
    ) -> Result<Option<PendingSignedOp>> {
        let path = self.pending_op_path(group_id, seq);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CliError::Io(err)),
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

    /// Deletes a persisted pending signed op once committed by `hogman-registry`.
    pub fn clear_pending_op(&self, group_id: &GroupId, seq: u64) -> Result<()> {
        let path = self.pending_op_path(group_id, seq);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(CliError::Io(err)),
        }
    }

    fn pending_op_path(&self, group_id: &GroupId, seq: u64) -> PathBuf {
        self.root_dir
            .join("pending")
            .join(format!("{}-seq{seq}.json", group_id.to_hex()))
    }

    /// Persists the one-time registry-blind 32-byte `bind_key` for an Owner-created invite
    /// with `0600` permissions so `hogman approve` can authenticate the invitee's Step-2 submission.
    pub fn save_pending_invite_bind_key(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
        bind_key: &BindKey,
    ) -> Result<()> {
        ensure_private_dir(&self.root_dir.join("invites"))?;
        atomic_write_private(
            &self.pending_invite_bind_key_path(group_id, invite_id),
            bind_key.as_bytes(),
        )
    }

    /// Loads a persisted one-time invite `bind_key` using a TOCTOU-free `O_NOFOLLOW | O_NONBLOCK`
    /// open on Unix, verifying regular file type, `0600`-strict permissions (`mode & 0o077 == 0`),
    /// and a bounded read requiring exact 32-byte length.
    pub fn load_pending_invite_bind_key(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> Result<Option<BindKey>> {
        use std::io::Read;

        let path = self.pending_invite_bind_key_path(group_id, invite_id);
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
        }
        let file = match opts.open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(CliError::Config(format!(
                    "failed opening pending invite bind_key {} (O_NOFOLLOW|O_NONBLOCK): {err}",
                    path.display()
                )));
            }
        };
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(CliError::Config(format!(
                "refusing non-regular pending invite bind_key file {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(CliError::Config(format!(
                    "refusing pending invite bind_key {} with overly permissive mode {:04o} (must have no group/other bits)",
                    path.display(),
                    mode
                )));
            }
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(33));
        file.take(33).read_to_end(&mut bytes)?;
        let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            CliError::Config(format!(
                "corrupt pending invite bind_key length (expected 32, got {})",
                bytes.len()
            ))
        })?;
        Ok(Some(BindKey::from_bytes(arr)))
    }

    /// Overwrites and deletes a one-time invite `bind_key` immediately after Owner approval.
    pub fn delete_pending_invite_bind_key(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> Result<()> {
        wipe_and_remove_private_file(&self.pending_invite_bind_key_path(group_id, invite_id))
    }

    pub(super) fn pending_invite_bind_key_path(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> PathBuf {
        self.root_dir.join("invites").join(format!(
            "{}-{}.bind",
            group_id.to_hex(),
            hex::encode(invite_id.as_bytes())
        ))
    }

    pub(super) fn save(&self) -> Result<()> {
        let mut by_hex = BTreeMap::new();
        for (gid, rec) in &self.pens {
            by_hex.insert(gid.to_hex(), rec.clone());
        }
        let file_obj = PersistedStoreFile {
            version: 2,
            pens: by_hex,
        };
        let bytes = serde_json::to_vec_pretty(&file_obj)
            .map_err(|err| CliError::Config(format!("failed serializing client state: {err}")))?;
        atomic_write_private(&self.root_dir.join("client_state.json"), &bytes)?;
        Ok(())
    }
}
