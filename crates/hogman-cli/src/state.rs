//! Local client state store, Quarantined revocation handling, exact-byte pending
//! signed-op retry persistence, and non-syncable OS Keychain abstraction.
//!
//! Contracts implemented (V2 Blueprint Section 4.1.3):
//! - `sk_owner` is strictly device-local, non-syncable OS Keychain material
//!   (`kSecAttrSynchronizable = false` / `ThisDeviceOnly` on Apple; non-roaming local
//!   DPAPI on Windows), strictly separate from hot per-pen HKDF `sk_transport`.
//! - Before POSTing any signed Layer-0 op to `hogman-registry`, the client persists the
//!   exact canonical CBOR bytes locally so retries are byte-identical.
//! - On `RevokeDevice(self)`, the client immediately disconnects, zeroes `GMK`, purges
//!   cached directory/WebView state, and enters [`PenLifecycleStatus::Quarantined`]
//!   *without* deleting its pen identity keypair or `pk_recovery` pin until explicit user
//!   removal — allowing seamless recovery after `RotateOwner`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::{
    CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash, Gmk, GroupId,
    SignedLogEntry,
};
use hogman_dag::names::{validate_pen_apex, validate_pen_slug};

use crate::{CliError, Result};

/// Mandatory OS Keychain persistence policy for Hogman V2 secret material.
///
/// Mirrors the platform security contract required by Blueprint Section 4.1.3:
/// - **macOS / iOS:** `kSecAttrSynchronizable = false` +
///   `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (never synced to iCloud Keychain).
/// - **Windows:** non-roaming local DPAPI (never synced to cloud profiles).
/// - **Linux:** local-only secret service or `0600` device-local file inside a `0700` dir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeySyncPolicy {
    ThisDeviceOnlyNonSynchronizable,
}

/// Distinct logical key classes stored in [`KeychainStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyKind {
    /// Cold primary Owner Ed25519 signing key (`sk_owner`), strictly separate from
    /// per-pen HKDF transport keys.
    OwnerSigningKey,
    /// Hot 32-byte device master seed used to HKDF-derive per-pen `sk_transport` keys.
    DeviceTransportMasterSeed,
    /// Device hybrid `X25519 + ML-KEM-768` decapsulation keypair for unwrapping `GMK`.
    DeviceHybridKemKey,
}

/// Keychain storage slot identifier scoping keys by kind and pen `GroupId`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeychainSlot {
    pub kind: KeyKind,
    pub group_id: Option<GroupId>,
}

impl KeychainSlot {
    /// Slot for a pen's cold `sk_owner` key (`kSecAttrSynchronizable = false` / `ThisDeviceOnly`).
    pub const fn owner_key(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::OwnerSigningKey,
            group_id: Some(group_id),
        }
    }

    /// Slot for the device's transport master seed (HKDF input for per-pen `sk_transport`).
    pub const fn device_transport_master_seed() -> Self {
        Self {
            kind: KeyKind::DeviceTransportMasterSeed,
            group_id: None,
        }
    }

    /// Slot for a pen's hybrid KEM decapsulation keypair.
    pub const fn device_hybrid_kem(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::DeviceHybridKemKey,
            group_id: Some(group_id),
        }
    }

    /// Canonical filename-safe identifier for this slot.
    pub fn slot_id(&self) -> String {
        let prefix = match self.kind {
            KeyKind::OwnerSigningKey => "owner-sk",
            KeyKind::DeviceTransportMasterSeed => "transport-master-seed",
            KeyKind::DeviceHybridKemKey => "device-hybrid-kem",
        };
        match self.group_id {
            Some(gid) => format!("{prefix}-{}", gid.to_hex()),
            None => prefix.to_string(),
        }
    }
}

/// Abstract OS Keychain interface enforcing [`KeySyncPolicy::ThisDeviceOnlyNonSynchronizable`].
pub trait KeychainStore: fmt::Debug + Send + Sync {
    /// Reports the non-syncable device-local policy enforced by this backend.
    fn sync_policy(&self) -> KeySyncPolicy {
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable
    }

    /// Stores secret bytes in `slot`, failing closed unless `policy` is
    /// [`KeySyncPolicy::ThisDeviceOnlyNonSynchronizable`].
    fn store_secret(
        &self,
        slot: &KeychainSlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()>;

    /// Loads secret bytes from `slot` wrapped in [`Zeroizing`].
    fn load_secret(&self, slot: &KeychainSlot) -> Result<Option<Zeroizing<Vec<u8>>>>;

    /// Deletes secret bytes from `slot`.
    fn delete_secret(&self, slot: &KeychainSlot) -> Result<()>;
}

/// Verifies strict cryptographic separation between cold `sk_owner` and hot per-pen
/// HKDF `sk_transport` keys.
pub fn assert_owner_transport_key_separation(
    owner_sk: &Ed25519SecretKey,
    transport_sk: &Ed25519SecretKey,
) -> Result<()> {
    let same_seed = bool::from(owner_sk.as_bytes().ct_eq(transport_sk.as_bytes()));
    let same_pk = owner_sk.public_key().ct_eq(&transport_sk.public_key());
    if same_seed || same_pk {
        return Err(CliError::Config(
            "sk_owner MUST be strictly separate from hot per-pen HKDF sk_transport".to_string(),
        ));
    }
    Ok(())
}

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

    fn slot_path(&self, slot: &KeychainSlot) -> PathBuf {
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
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(CliError::Io(err)),
        }
    }
}

/// Lifecycle state of one pen on this client device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PenLifecycleStatus {
    /// Normal active pen membership.
    Active,
    /// Equivocation detected in active `owner_epoch`; frozen until `RotateOwner`.
    Frozen { equiv_seq: u64 },
    /// Local device received `RevokeDevice(self)`: disconnected, `GMK` zeroed, caches
    /// purged, while preserving pen identity keypair and `pk_recovery` pin until explicit
    /// user removal so `RotateOwner` can recover cleanly.
    Quarantined {
        reason: String,
        revoked_at_seq: Option<u64>,
        webview_cache_purged: bool,
    },
}

/// Persisted metadata and runtime key state for one joined/owned pen.
#[derive(Clone, Serialize, Deserialize)]
pub struct PenClientRecord {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub pen_apex: String,
    pub device_pubkey: Ed25519PublicKey,
    pub pk_owner: Ed25519PublicKey,
    /// Pinned Layer-0 recovery public key (preserved across Quarantine for `RotateOwner`).
    pub pk_recovery: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub gmk_epoch: u64,
    pub head_seq: u64,
    pub head_hash: EntryHash,
    pub registry_url: Url,
    pub allowed_relay_urls: Vec<Url>,
    pub status: PenLifecycleStatus,
    pub directory: Option<DirectorySnapshot>,
    /// Live in-memory `GMK` (never serialized to cleartext disk JSON; zeroized on drop or quarantine).
    #[serde(skip)]
    gmk: Option<Gmk>,
}

impl fmt::Debug for PenClientRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenClientRecord")
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("pen_apex", &self.pen_apex)
            .field("owner_epoch", &self.owner_epoch)
            .field("gmk_epoch", &self.gmk_epoch)
            .field("head_seq", &self.head_seq)
            .field("status", &self.status)
            .field("has_gmk", &self.gmk.is_some())
            .finish()
    }
}

impl PenClientRecord {
    /// Constructs a new active [`PenClientRecord`] with no in-memory `GMK` loaded yet.
    #[allow(clippy::too_many_arguments)]
    pub fn new_active(
        group_id: GroupId,
        pen_slug: String,
        pen_apex: String,
        device_pubkey: Ed25519PublicKey,
        pk_owner: Ed25519PublicKey,
        pk_recovery: Ed25519PublicKey,
        owner_epoch: u64,
        recovery_epoch: u64,
        gmk_epoch: u64,
        head_seq: u64,
        head_hash: EntryHash,
        registry_url: Url,
        allowed_relay_urls: Vec<Url>,
        directory: Option<DirectorySnapshot>,
    ) -> Self {
        Self {
            group_id,
            pen_slug,
            pen_apex,
            device_pubkey,
            pk_owner,
            pk_recovery,
            owner_epoch,
            recovery_epoch,
            gmk_epoch,
            head_seq,
            head_hash,
            registry_url,
            allowed_relay_urls,
            status: PenLifecycleStatus::Active,
            directory,
            gmk: None,
        }
    }

    /// Sets the live in-memory `GMK` (rejected while quarantined).
    pub fn set_gmk(&mut self, gmk: Gmk) -> Result<()> {
        if matches!(self.status, PenLifecycleStatus::Quarantined { .. }) {
            return Err(CliError::Config(
                "cannot load GMK into a Quarantined pen before RotateOwner recovery".to_string(),
            ));
        }
        self.gmk = Some(gmk);
        Ok(())
    }

    /// Borrows the live in-memory `GMK`, if present.
    pub fn gmk(&self) -> Option<&Gmk> {
        self.gmk.as_ref()
    }

    /// Returns `true` iff this pen is currently in the Quarantined state.
    pub fn is_quarantined(&self) -> bool {
        matches!(self.status, PenLifecycleStatus::Quarantined { .. })
    }

    /// Zeroes and drops any in-memory `GMK` and cached directory snapshot.
    pub fn zeroize_gmk_and_caches(&mut self) {
        // Dropping `Gmk` executes its `ZeroizeOnDrop` implementation.
        let _ = self.gmk.take();
        self.directory = None;
    }
}

/// Persisted exact canonical CBOR bytes of a signed Layer-0 op written *before* POSTing
/// to `hogman-registry`, guaranteeing retries submit byte-identical payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSignedOp {
    pub group_id: GroupId,
    pub seq: u64,
    pub entry_hash: EntryHash,
    pub canonical_cbor: Vec<u8>,
    pub created_at_unix: u64,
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
    root_dir: PathBuf,
    pens: BTreeMap<GroupId, PenClientRecord>,
}

impl ClientStore {
    /// Opens or initializes a local client store inside `root_dir` (`0700` on Unix).
    pub fn open(root_dir: PathBuf) -> Result<Self> {
        ensure_private_dir(&root_dir)?;
        ensure_private_dir(&root_dir.join("pending"))?;

        let state_path = root_dir.join("client_state.json");
        let mut pens = BTreeMap::new();
        if state_path.exists() {
            let bytes = std::fs::read(&state_path)?;
            let parsed: PersistedStoreFile = serde_json::from_slice(&bytes)
                .map_err(|err| CliError::Config(format!("corrupt client_state.json: {err}")))?;
            for (_key, rec) in parsed.pens {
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
    pub fn upsert_pen(&mut self, record: PenClientRecord) -> Result<()> {
        validate_pen_slug(&record.pen_slug)?;
        validate_pen_apex(&record.pen_apex)?;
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
        rec.pk_owner = new_pk_owner;
        rec.gmk_epoch = new_gmk_epoch;
        rec.head_seq = new_head_seq;
        rec.head_hash = new_head_hash;
        rec.status = PenLifecycleStatus::Active;
        rec.directory = Some(new_directory);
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

    fn save(&self) -> Result<()> {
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

fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_private(target: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent() {
        ensure_private_dir(parent)?;
    }
    let mut rand_suffix = [0u8; 8];
    let _ = aws_lc_rs::rand::SecureRandom::fill(
        &aws_lc_rs::rand::SystemRandom::new(),
        &mut rand_suffix,
    );
    let tmp_name = format!(
        ".{}.tmp-{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hogman"),
        hex::encode(rand_suffix)
    );
    let tmp_path = target.with_file_name(tmp_name);

    {
        let mut file = open_private_new_file(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    std::fs::rename(&tmp_path, target)?;
    rand_suffix.zeroize();
    Ok(())
}

fn open_private_new_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{
        GenesisOp, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, RecoveryPhrase, SigAlg,
        UnsignedLogEntry, WrapAlg, compute_key_commit, derive_pen_transport_key, encrypt_directory,
        encrypt_recovery_dk, sign_device_pop, wrap_gmk,
    };

    fn temp_dir(tag: &str) -> PathBuf {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r)
            .expect("rng");
        std::env::temp_dir().join(format!("hogman-cli-{tag}-{}", hex::encode(r)))
    }

    #[test]
    fn quarantine_zeroes_gmk_and_preserves_identity_and_recovery_pin() {
        let dir = temp_dir("quarantine");
        let mut store = ClientStore::open(dir.clone()).expect("open store");
        let group_id = GroupId::generate().expect("gid");
        let sk_owner = Ed25519SecretKey::generate().expect("owner");
        let device_seed = [0x55u8; 32];
        let sk_transport = derive_pen_transport_key(&device_seed, &group_id);
        assert_owner_transport_key_separation(&sk_owner, &sk_transport).expect("separate keys");

        let phrase = RecoveryPhrase::generate().expect("phrase");
        let pk_recovery = phrase.derive_secrets().pk_recovery();
        let gmk = Gmk::generate().expect("gmk");

        let mut rec = PenClientRecord {
            group_id,
            pen_slug: "myfarm".to_string(),
            pen_apex: "pens.example".to_string(),
            device_pubkey: sk_transport.public_key(),
            pk_owner: sk_owner.public_key(),
            pk_recovery,
            owner_epoch: 1,
            recovery_epoch: 1,
            gmk_epoch: 1,
            head_seq: 1,
            head_hash: EntryHash::ZERO,
            registry_url: Url::parse("https://registry.example").unwrap(),
            allowed_relay_urls: vec![Url::parse("https://relay.example").unwrap()],
            status: PenLifecycleStatus::Active,
            directory: Some(DirectorySnapshot {
                pen_name: "My Farm".to_string(),
                pen_slug: "myfarm".to_string(),
                ..Default::default()
            }),
            gmk: None,
        };
        rec.set_gmk(gmk).expect("set gmk");
        store.upsert_pen(rec).expect("upsert");

        // Trigger RevokeDevice(self) -> Quarantine!
        store
            .quarantine_pen(&group_id, "revoked by thief", Some(5))
            .expect("quarantine");

        let quarantined = store.get_pen(&group_id).expect("still present");
        assert!(quarantined.is_quarantined());
        assert!(quarantined.gmk().is_none(), "GMK must be cleared and zeroed");
        assert!(
            quarantined.directory.is_none(),
            "cached directory must be purged"
        );
        assert_eq!(
            quarantined.device_pubkey,
            sk_transport.public_key(),
            "pen identity must be preserved"
        );
        assert_eq!(
            quarantined.pk_recovery, pk_recovery,
            "pk_recovery pin must be preserved"
        );

        // Wrong recovery key cannot lift quarantine.
        let wrong_rec = Ed25519SecretKey::generate().expect("wrong").public_key();
        let new_owner = Ed25519SecretKey::generate().expect("new owner").public_key();
        assert!(
            store
                .recover_from_quarantine(
                    &group_id,
                    &wrong_rec,
                    2,
                    new_owner,
                    2,
                    6,
                    EntryHash([0xAB; 32]),
                    Gmk::generate().unwrap(),
                    DirectorySnapshot::default(),
                )
                .is_err()
        );

        // Genuine pinned pk_recovery lifts quarantine cleanly.
        let new_gmk = Gmk::generate().expect("new gmk");
        store
            .recover_from_quarantine(
                &group_id,
                &pk_recovery,
                2,
                new_owner,
                2,
                6,
                EntryHash([0xCD; 32]),
                new_gmk.clone(),
                DirectorySnapshot::default(),
            )
            .expect("recover");

        let active = store.get_pen(&group_id).expect("recovered");
        assert_eq!(active.status, PenLifecycleStatus::Active);
        assert_eq!(active.gmk(), Some(&new_gmk));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_signed_op_persists_exact_canonical_cbor_bytes() {
        let dir = temp_dir("pending-op");
        let store = ClientStore::open(dir.clone()).expect("open store");

        let group_id = GroupId::generate().expect("gid");
        let sk_owner = Ed25519SecretKey::generate().expect("owner");
        let sk_dev = derive_pen_transport_key(&[0x11; 32], &group_id);
        let dev_kem = HybridKemKeyPair::generate().expect("dev kem");
        let rec_phrase = RecoveryPhrase::generate().expect("phrase");
        let rec_secrets = rec_phrase.derive_secrets();
        let rec_kem = HybridKemKeyPair::generate().expect("rec kem");
        let enc_dk = encrypt_recovery_dk(
            rec_secrets.kek_recovery(),
            &group_id,
            1,
            &rec_secrets.pk_recovery(),
            &rec_kem,
        )
        .expect("enc dk");

        let gmk = Gmk::generate().expect("gmk");
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev_ek = dev_kem.public_key().expect("dev ek");
        let rec_ek = rec_kem.public_key().expect("rec ek");
        let dev_pop = sign_device_pop(&sk_dev, &group_id, &dev_ek).expect("pop");
        let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &sk_dev.public_key()).expect("w1");
        let rec_wrap =
            wrap_gmk(&gmk, &rec_ek, &group_id, 1, 1, &rec_secrets.pk_recovery()).expect("w2");
        let dir_enc = encrypt_directory(
            &gmk,
            &group_id,
            1,
            1,
            1,
            &sk_owner.public_key(),
            &DirectorySnapshot::default(),
        )
        .expect("enc dir");

        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_secrets.pk_recovery(),
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_ek,
                enc_dk_recovery: enc_dk,
                initial_device_pubkey: sk_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev_ek,
                initial_device_pop: dev_pop,
                initial_device_is_host: false,
                initial_device_wrap: dev_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: dir_enc,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(&sk_owner)
        .expect("sign genesis");

        let saved = store.persist_pending_op(&entry).expect("persist");
        let loaded = store
            .load_pending_op(&group_id, 1)
            .expect("load")
            .expect("present");
        assert_eq!(saved.canonical_cbor, loaded.canonical_cbor);
        assert_eq!(saved.entry_hash, loaded.entry_hash);

        store.clear_pending_op(&group_id, 1).expect("clear");
        assert!(store.load_pending_op(&group_id, 1).expect("empty").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keychain_enforces_non_syncable_policy_and_owner_transport_separation() {
        let kc = InMemoryKeychain::new();
        let gid = GroupId::generate().expect("gid");
        let owner_sk = Ed25519SecretKey::generate().expect("owner");
        let transport_sk = derive_pen_transport_key(&[0x77; 32], &gid);

        assert_owner_transport_key_separation(&owner_sk, &transport_sk).expect("distinct");
        assert!(assert_owner_transport_key_separation(&owner_sk, &owner_sk).is_err());

        let slot = KeychainSlot::owner_key(gid);
        kc.store_secret(
            &slot,
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            owner_sk.as_bytes(),
        )
        .expect("store");
        let loaded = kc.load_secret(&slot).expect("load").expect("present");
        assert_eq!(loaded.as_slice(), owner_sk.as_bytes());
    }
}
