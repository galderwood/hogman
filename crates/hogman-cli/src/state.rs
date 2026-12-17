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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::warn;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::{
    AuthorityState, BindKey, CanonicalCbor, CheckpointBlob, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, EntryHash, Gmk, GroupId, HybridKemKeyPair, InviteId, LogOp,
    ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN, SignedLogEntry, WrapAlg, X25519_KEY_LEN,
};
use hogman_dag::names::{validate_pen_apex, validate_pen_slug};

use crate::{CliError, Result};

/// Returns `true` iff `url`'s host is strictly a local loopback host
/// (`127.0.0.0/8`, `::1`, or `localhost`).
pub fn is_loopback_control_plane_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validates a remote control-plane URL (`registry_url`, `allowed_relay_urls`, `ns1_url`),
/// refusing plaintext `http://` unless `allow_insecure_http` is explicitly set AND the
/// target host is strictly loopback (`127.0.0.1`, `::1`, `localhost`) (`#4322 #12`, `#4324`).
pub fn validate_control_plane_url(
    label: &str,
    url: &Url,
    allow_insecure_http: bool,
) -> Result<()> {
    if url.host_str().is_none() {
        return Err(CliError::Config(format!("{label} missing host")));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CliError::Config(format!(
            "{label} must not embed username/password credentials"
        )));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if allow_insecure_http => {
            if !is_loopback_control_plane_host(url) {
                return Err(CliError::Config(format!(
                    "{label} plaintext http:// is restricted strictly to loopback hosts (127.0.0.1, ::1, localhost) even with --allow-insecure-http"
                )));
            }
            warn!(
                label,
                "--allow-insecure-http enabled for loopback plaintext http:// control-plane URL; do not use in production"
            );
            Ok(())
        }
        other => Err(CliError::Config(format!(
            "{label} must use https:// (got {other}://; pass --allow-insecure-http explicitly for local loopback tests)"
        ))),
    }
}

/// Device that was revoked after `rollback_to_seq` and is therefore reactivated when
/// executing a `RotateOwner(rollback_to_seq)` recovery rollback (`#4322` Low).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactivatedDevice {
    pub device_pubkey: Ed25519PublicKey,
    pub revoked_at_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

/// Computes the exact set of devices that were revoked after `rollback_to_seq` (via
/// `RevokeDevice` or `Relink`) and will be **reactivated** by rolling back `state` to
/// `rollback_to_seq` (`#4322` Low).
///
/// Devices revoked at or before `rollback_to_seq` remain revoked and are excluded.
/// Devices that were both added AND revoked strictly after `rollback_to_seq` were never
/// active at `rollback_to_seq` and are likewise excluded.
pub fn find_reactivated_devices_on_rollback(
    state: &AuthorityState,
    rollback_to_seq: u64,
    directory: Option<&DirectorySnapshot>,
) -> Result<Vec<ReactivatedDevice>> {
    if rollback_to_seq == 0 || rollback_to_seq > state.head_seq() {
        return Err(CliError::Config(format!(
            "rollback_to_seq {rollback_to_seq} out of range 1..={}",
            state.head_seq()
        )));
    }
    if rollback_to_seq < state.last_owner_rot_seq() || rollback_to_seq < state.last_rec_rot_seq() {
        return Err(CliError::Config(format!(
            "rollback_to_seq {rollback_to_seq} cannot cross prior owner/recovery rotation spine (owner={}, recovery={})",
            state.last_owner_rot_seq(),
            state.last_rec_rot_seq()
        )));
    }

    let mut active_at_target: BTreeSet<Ed25519PublicKey> =
        state.active_devices().keys().copied().collect();
    let mut revoked_after: BTreeMap<Ed25519PublicKey, u64> = BTreeMap::new();

    for seq in ((rollback_to_seq + 1)..=state.head_seq()).rev() {
        let Some(entry) = state.entry(seq) else {
            return Err(CliError::Config(format!(
                "missing authority log entry at seq {seq}; cannot compute rollback reactivation list"
            )));
        };
        match &entry.body.op {
            LogOp::AddDevice(op) => {
                active_at_target.remove(&op.device_pubkey);
            }
            LogOp::RevokeDevice(op) => {
                active_at_target.insert(op.device_pubkey);
                revoked_after.entry(op.device_pubkey).or_insert(seq);
            }
            LogOp::Relink(op) => {
                active_at_target.remove(&op.new_device_pubkey);
                active_at_target.insert(op.old_device_pubkey);
                revoked_after.entry(op.old_device_pubkey).or_insert(seq);
            }
            _ => {}
        }
    }

    let mut reactivated = Vec::new();
    for pk in active_at_target {
        if state.revoked_pubkeys().contains(&pk)
            && let Some(&revoked_at_seq) = revoked_after.get(&pk)
        {
            let profile = directory.and_then(|d| d.members.get(&pk));
            reactivated.push(ReactivatedDevice {
                device_pubkey: pk,
                revoked_at_seq,
                handle: profile.map(|p| p.handle.clone()),
                device_name: profile.map(|p| p.device_name.clone()),
            });
        }
    }
    reactivated.sort_by_key(|d| (d.revoked_at_seq, d.device_pubkey));
    Ok(reactivated)
}

/// Formats a prominent operator warning banner listing every device reactivated by a
/// `RotateOwner` rollback, reminding the operator to re-revoke any compromised devices.
pub fn format_reactivated_devices_warning(
    devices: &[ReactivatedDevice],
    rollback_to_seq: u64,
) -> Option<String> {
    if devices.is_empty() {
        return None;
    }
    let mut out = format!(
        "WARNING: Rolling back to seq {rollback_to_seq} will REACTIVATE {} previously revoked device(s):\n",
        devices.len()
    );
    for dev in devices {
        let label = match (&dev.handle, &dev.device_name) {
            (Some(h), Some(n)) => format!(" ({h} / {n})"),
            (Some(h), None) => format!(" ({h})"),
            (None, Some(n)) => format!(" ({n})"),
            (None, None) => String::new(),
        };
        out.push_str(&format!(
            "  - {}{} [was revoked at seq {}]\n",
            dev.device_pubkey.to_hex(),
            label,
            dev.revoked_at_seq
        ));
    }
    out.push_str(
        "ACTION REQUIRED: Immediately run `hogman kick --pen <pen> --device <pubkey> --confirm` \
         for any compromised or untrusted device listed above after recovery completes.",
    );
    Some(out)
}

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
    /// Per-pen 32-byte Group Metadata Key (`GMK`), stored `0600` in keychain and wiped on quarantine.
    PenGroupMetadataKey,
}

/// Exact serialized byte length of a persisted [`HybridKemKeyPair`]:
/// `wrap_alg(2) + dk_mlkem(2400) + ek_mlkem(1184) + sk_x25519(32) + ek_x25519(32)`.
pub const ENCODED_HYBRID_KEM_KEYPAIR_LEN: usize =
    2 + ML_KEM_768_DK_LEN + ML_KEM_768_EK_LEN + X25519_KEY_LEN + X25519_KEY_LEN;

/// Encodes a [`HybridKemKeyPair`] into a fixed-length zeroizing byte buffer for `0600` keychain storage.
pub fn encode_hybrid_kem_keypair(kp: &HybridKemKeyPair) -> Result<Zeroizing<Vec<u8>>> {
    let ek = kp.public_key()?;
    let mut out = Zeroizing::new(Vec::with_capacity(ENCODED_HYBRID_KEM_KEYPAIR_LEN));
    out.extend_from_slice(&kp.wrap_alg().as_u16().to_be_bytes());
    out.extend_from_slice(kp.mlkem().dk_bytes());
    out.extend_from_slice(kp.mlkem().ek().as_bytes());
    out.extend_from_slice(kp.x25519_secret().as_bytes());
    out.extend_from_slice(ek.ek_x25519.as_bytes());
    debug_assert_eq!(out.len(), ENCODED_HYBRID_KEM_KEYPAIR_LEN);
    Ok(out)
}

/// Decodes and cryptographically verifies a persisted [`HybridKemKeyPair`] from keychain bytes.
pub fn decode_hybrid_kem_keypair(bytes: &[u8]) -> Result<HybridKemKeyPair> {
    if bytes.len() != ENCODED_HYBRID_KEM_KEYPAIR_LEN {
        return Err(CliError::Config(format!(
            "corrupt persisted HybridKemKeyPair length: expected {ENCODED_HYBRID_KEM_KEYPAIR_LEN}, got {}",
            bytes.len()
        )));
    }
    let wrap_alg = WrapAlg::from_u16(u16::from_be_bytes([bytes[0], bytes[1]]))?;
    let mut cursor = 2usize;

    let mut dk_mlkem = Zeroizing::new([0u8; ML_KEM_768_DK_LEN]);
    dk_mlkem.copy_from_slice(&bytes[cursor..cursor + ML_KEM_768_DK_LEN]);
    cursor += ML_KEM_768_DK_LEN;

    let mut ek_mlkem = [0u8; ML_KEM_768_EK_LEN];
    ek_mlkem.copy_from_slice(&bytes[cursor..cursor + ML_KEM_768_EK_LEN]);
    cursor += ML_KEM_768_EK_LEN;

    let mut sk_x25519 = Zeroizing::new([0u8; X25519_KEY_LEN]);
    sk_x25519.copy_from_slice(&bytes[cursor..cursor + X25519_KEY_LEN]);
    cursor += X25519_KEY_LEN;

    let mut ek_x25519 = [0u8; X25519_KEY_LEN];
    ek_x25519.copy_from_slice(&bytes[cursor..cursor + X25519_KEY_LEN]);

    Ok(HybridKemKeyPair::from_raw_parts(
        wrap_alg, *dk_mlkem, ek_mlkem, *sk_x25519, ek_x25519,
    )?)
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

    /// Slot for a pen's current 32-byte Group Metadata Key (`GMK`).
    pub const fn pen_gmk(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::PenGroupMetadataKey,
            group_id: Some(group_id),
        }
    }

    /// Canonical filename-safe identifier for this slot.
    pub fn slot_id(&self) -> String {
        let prefix = match self.kind {
            KeyKind::OwnerSigningKey => "owner-sk",
            KeyKind::DeviceTransportMasterSeed => "transport-master-seed",
            KeyKind::DeviceHybridKemKey => "device-hybrid-kem",
            KeyKind::PenGroupMetadataKey => "pen-gmk",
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
        wipe_and_remove_private_file(&path)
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
    /// Pinned Layer-0 Genesis entry hash verified fail-closed on join, sync, and cold start (`#4322 #1`, `#4324 #2c`).
    pub genesis_hash: EntryHash,
    /// Pinned immutable Layer-0 Genesis `pk_owner` (epoch 1), never overwritten by `RotateOwner` (`#4324 #2c, #3`).
    pub genesis_pk_owner: Ed25519PublicKey,
    pub pen_slug: String,
    pub pen_apex: String,
    pub device_pubkey: Ed25519PublicKey,
    /// Current active `pk_owner` (equals `genesis_pk_owner` at epoch 1; updated on `RotateOwner`).
    pub pk_owner: Ed25519PublicKey,
    /// Pinned Layer-0 recovery public key (preserved across Quarantine for `RotateOwner`).
    pub pk_recovery: Ed25519PublicKey,
    pub owner_epoch: u64,
    /// Monotonic high-water `owner_epoch` floor (`>= 1`, never lowered, `#4324 #3`).
    pub min_owner_epoch: u64,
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
            .field("genesis_hash", &self.genesis_hash)
            .field("genesis_pk_owner", &self.genesis_pk_owner)
            .field("pen_slug", &self.pen_slug)
            .field("pen_apex", &self.pen_apex)
            .field("owner_epoch", &self.owner_epoch)
            .field("min_owner_epoch", &self.min_owner_epoch)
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
        genesis_hash: EntryHash,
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
        let min_owner_epoch = owner_epoch.max(1);
        Self {
            group_id,
            genesis_hash,
            genesis_pk_owner: pk_owner,
            pen_slug,
            pen_apex,
            device_pubkey,
            pk_owner,
            pk_recovery,
            owner_epoch,
            min_owner_epoch,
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

    /// Constructs a pinned [`PenClientRecord`] immediately on `hogman join` from the
    /// out-of-band verified `(group_id, genesis_hash, genesis_pk_owner)` with
    /// `min_owner_epoch = 1` (`#4324 #2c`).
    pub fn new_joined_pin(
        group_id: GroupId,
        genesis_hash: EntryHash,
        genesis_pk_owner: Ed25519PublicKey,
        device_pubkey: Ed25519PublicKey,
    ) -> Self {
        let placeholder_slug = format!("pen-{}", &group_id.to_hex()[..12]);
        Self {
            group_id,
            genesis_hash,
            genesis_pk_owner,
            pen_slug: placeholder_slug,
            pen_apex: hogman_dag::DEFAULT_PEN_APEX.to_string(),
            device_pubkey,
            pk_owner: genesis_pk_owner,
            pk_recovery: Ed25519PublicKey([0u8; 32]),
            owner_epoch: 1,
            min_owner_epoch: 1,
            recovery_epoch: 1,
            gmk_epoch: 0,
            head_seq: 0,
            head_hash: EntryHash::ZERO,
            registry_url: Url::parse(crate::cli::DEFAULT_REGISTRY_URL)
                .expect("default registry URL is valid"),
            allowed_relay_urls: Vec::new(),
            status: PenLifecycleStatus::Active,
            directory: None,
            gmk: None,
        }
    }

    /// Verifies that an [`AuthorityState`] loaded from disk or synced from `hogman-registry`
    /// strictly matches this record's `group_id`, pinned `(genesis_hash, genesis_pk_owner)`,
    /// monotonic `min_owner_epoch` (`#4324 #2c, #3`), AND monotonic intra-epoch `(head_seq,
    /// head_hash)` prefix pin (`R8-82-1`), rejecting fake-pen Genesis swaps, retired-owner
    /// epoch downgrades, intra-epoch log truncation/rollback, and intra-epoch forks fail-closed.
    pub fn verify_authority_state(&self, state: &AuthorityState) -> Result<()> {
        if state.group_id() != self.group_id {
            return Err(CliError::Config(
                "authority state group_id does not match pinned pen record".to_string(),
            ));
        }
        let pinned_min_epoch = self.min_owner_epoch.max(1);
        state.verify_genesis_and_epoch_pin(
            &self.genesis_hash,
            &self.genesis_pk_owner,
            pinned_min_epoch,
        )?;
        // Monotonic intra-epoch prefix pin: within the same owner_epoch, the authority log
        // MUST NEVER regress in head_seq or diverge at the pinned (head_seq, head_hash).
        // A verified RotateOwner advances `state.owner_epoch() > pinned_min_epoch` and is
        // legitimately permitted to roll back head_seq to rollback_to_seq.
        if self.head_seq > 0 && state.owner_epoch() == pinned_min_epoch {
            if state.head_seq() < self.head_seq {
                return Err(CliError::Config(format!(
                    "authority log rollback detected: incoming head_seq {} < pinned head_seq {} within owner_epoch {}",
                    state.head_seq(),
                    self.head_seq,
                    pinned_min_epoch
                )));
            }
            if let Some(entry) = state.entry(self.head_seq) {
                let entry_hash = entry.entry_hash()?;
                if entry_hash != self.head_hash {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected at seq {} within owner_epoch {}: incoming entry_hash {} != pinned head_hash {}",
                        self.head_seq,
                        pinned_min_epoch,
                        entry_hash.to_hex(),
                        self.head_hash.to_hex()
                    )));
                }
            } else if let Some(entry_hash) = state.entry_hash(self.head_seq) {
                if entry_hash != self.head_hash {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected at seq {} within owner_epoch {}: incoming entry_hash {} != pinned head_hash {}",
                        self.head_seq,
                        pinned_min_epoch,
                        entry_hash.to_hex(),
                        self.head_hash.to_hex()
                    )));
                }
            } else if self.head_seq == state.head_seq() {
                if state.head_hash() != self.head_hash {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected at head seq {} within owner_epoch {}: incoming head_hash {} != pinned head_hash {}",
                        self.head_seq,
                        pinned_min_epoch,
                        state.head_hash().to_hex(),
                        self.head_hash.to_hex()
                    )));
                }
            } else {
                // Entry at `self.head_seq` was pruned by compaction: require a verified newer
                // checkpoint strictly past `self.head_seq` AND `state.head_seq() > self.head_seq`.
                let Some(cp) = state.checkpoint() else {
                    return Err(CliError::Config(format!(
                        "authority log missing pinned entry at seq {} without a verified checkpoint (head_seq={}, owner_epoch={})",
                        self.head_seq,
                        state.head_seq(),
                        pinned_min_epoch
                    )));
                };
                if cp.blob.seq <= self.head_seq || state.head_seq() <= self.head_seq {
                    return Err(CliError::Config(format!(
                        "authority log missing pinned entry at seq {} without a newer verified checkpoint (checkpoint_seq={}, head_seq={}, owner_epoch={})",
                        self.head_seq,
                        cp.blob.seq,
                        state.head_seq(),
                        pinned_min_epoch
                    )));
                }
                if cp.blob.seq == self.head_seq.saturating_add(1)
                    && cp.blob.prev_hash != self.head_hash
                {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected before checkpoint at seq {} within owner_epoch {}: checkpoint prev_hash {} != pinned head_hash {}",
                        self.head_seq,
                        pinned_min_epoch,
                        cp.blob.prev_hash.to_hex(),
                        self.head_hash.to_hex()
                    )));
                }
            }
        }
        Ok(())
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

fn default_client_log_min_owner_epoch() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedClientAuthorityLog {
    entries_cbor_hex: Vec<String>,
    #[serde(default)]
    checkpoints_cbor_hex: BTreeMap<u64, String>,
    #[serde(default)]
    pinned_genesis_hash: Option<EntryHash>,
    #[serde(default)]
    pinned_pk_owner: Option<Ed25519PublicKey>,
    #[serde(default = "default_client_log_min_owner_epoch")]
    min_owner_epoch: u64,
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
        }
        self.pens.insert(record.group_id, record);
        self.save()
    }

    /// Monotonically advances a pinned pen record's `min_owner_epoch` and intra-epoch
    /// `(head_seq, head_hash)` prefix pin whenever verified authority state progresses
    /// (or transitions to a higher verified `owner_epoch` via `RotateOwner`).
    fn record_verified_state_progress(&mut self, state: &AuthorityState) -> Result<()> {
        let mut dirty = false;
        if let Some(rec) = self.pens.get_mut(&state.group_id()) {
            let observed_epoch = state.owner_epoch();
            let observed_seq = state.head_seq();
            let observed_hash = state.head_hash();
            if observed_epoch > rec.min_owner_epoch {
                rec.min_owner_epoch = observed_epoch;
                rec.owner_epoch = observed_epoch;
                rec.pk_owner = state.pk_owner();
                rec.recovery_epoch = state.recovery_epoch();
                rec.pk_recovery = state.pk_recovery();
                rec.gmk_epoch = state.gmk_epoch();
                rec.head_seq = observed_seq;
                rec.head_hash = observed_hash;
                dirty = true;
            } else if observed_epoch == rec.min_owner_epoch {
                if observed_epoch > rec.owner_epoch {
                    rec.owner_epoch = observed_epoch;
                    rec.pk_owner = state.pk_owner();
                    dirty = true;
                }
                if observed_seq > rec.head_seq
                    || (observed_seq == rec.head_seq
                        && observed_seq > 0
                        && rec.head_hash == EntryHash::ZERO)
                {
                    rec.head_seq = observed_seq;
                    rec.head_hash = observed_hash;
                    rec.recovery_epoch = state.recovery_epoch();
                    rec.pk_recovery = state.pk_recovery();
                    rec.gmk_epoch = state.gmk_epoch();
                    dirty = true;
                }
            }
            if rec.pk_recovery == Ed25519PublicKey([0u8; 32]) {
                rec.pk_recovery = state.pk_recovery();
                dirty = true;
            }
        }
        if dirty {
            self.save()?;
        }
        Ok(())
    }

    /// Reconstructs and verifies a pen's [`AuthorityState`] from a cold-start spine +
    /// checkpoint returned by `hogman-registry`, enforcing
    /// `AuthorityState::from_spine_and_checkpoint_with_pin` against the locally pinned
    /// `(genesis_hash, genesis_pk_owner, min_owner_epoch)` BEFORE accepting any entries
    /// (`#4322 #1`, `#4324 #3`), and monotonically bumping `min_owner_epoch` on higher epochs.
    pub fn verify_and_load_cold_start_spine(
        &mut self,
        group_id: &GroupId,
        genesis: &SignedLogEntry,
        spine_entries: &[SignedLogEntry],
        latest_checkpoint_entry: &SignedLogEntry,
        latest_checkpoint_blob: &CheckpointBlob,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
    ) -> Result<AuthorityState> {
        let (genesis_hash, genesis_pk_owner, min_owner_epoch) = {
            let Some(rec) = self.pens.get(group_id) else {
                return Err(CliError::Config("pen not found in client store".to_string()));
            };
            (rec.genesis_hash, rec.genesis_pk_owner, rec.min_owner_epoch.max(1))
        };
        let mut full_spine = Vec::with_capacity(1 + spine_entries.len());
        full_spine.push(genesis.clone());
        full_spine.extend_from_slice(spine_entries);

        let state = AuthorityState::from_spine_and_checkpoint_with_pin(
            &full_spine,
            Some(latest_checkpoint_entry),
            Some(latest_checkpoint_blob),
            &genesis_hash,
            &genesis_pk_owner,
            min_owner_epoch,
            tail_entries,
        )?;
        self.pens
            .get(group_id)
            .expect("checked present")
            .verify_authority_state(&state)?;
        self.record_verified_state_progress(&state)?;
        Ok(state)
    }

    /// Replays a contiguous list of synced Layer-0 entries from `hogman-registry`, enforcing
    /// `verify_genesis_and_epoch_pin` against the pinned `(genesis_hash, genesis_pk_owner,
    /// min_owner_epoch)` BEFORE accepting any entries (`#4322 #1`, `#4324 #3`) and
    /// monotonically bumping `min_owner_epoch` on higher epochs.
    pub fn verify_and_sync_entries(
        &mut self,
        group_id: &GroupId,
        entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    ) -> Result<AuthorityState> {
        let (genesis_hash, genesis_pk_owner) = {
            let Some(rec) = self.pens.get(group_id) else {
                return Err(CliError::Config("pen not found in client store".to_string()));
            };
            (rec.genesis_hash, rec.genesis_pk_owner)
        };
        let mut iter = entries.into_iter();
        let Some((genesis, _)) = iter.next() else {
            return Err(CliError::Config(
                "synced entries list is empty (missing Genesis)".to_string(),
            ));
        };
        let mut state = AuthorityState::from_genesis(genesis)?;
        if state.group_id() != *group_id {
            return Err(CliError::Config(
                "synced Genesis group_id does not match pinned pen record".to_string(),
            ));
        }
        state.verify_genesis_and_epoch_pin(&genesis_hash, &genesis_pk_owner, 1)?;
        for (entry, blob) in iter {
            state.apply_entry(entry, blob)?;
        }
        self.pens
            .get(group_id)
            .expect("checked present")
            .verify_authority_state(&state)?;
        self.record_verified_state_progress(&state)?;
        Ok(state)
    }

    /// Atomically persists a verified pen's Layer-0 authority log to `logs/<group_id>.json`
    /// with `0600` permissions on Unix.
    ///
    /// ALWAYS requires a matching pinned [`PenClientRecord`] (fails closed if unpinned),
    /// enforces `verify_genesis_and_epoch_pin`, and monotonically bumps `min_owner_epoch`
    /// when a higher verified `owner_epoch` is observed (`#4324 #2c, #3`).
    pub fn save_pen_authority_log(&mut self, state: &AuthorityState) -> Result<()> {
        let Some(rec) = self.pens.get(&state.group_id()) else {
            return Err(CliError::Config(
                "cannot save authority log for unpinned pen; init or join pen first".to_string(),
            ));
        };
        rec.verify_authority_state(state)?;
        let mut entries_cbor_hex = Vec::new();
        let mut checkpoints_cbor_hex = BTreeMap::new();
        let latest_cp = state.checkpoint();
        for seq in 1..=state.head_seq() {
            let Some(entry) = state.entry(seq) else {
                continue;
            };
            entries_cbor_hex.push(hex::encode(entry.to_canonical_cbor()?));
            if matches!(entry.body.op, LogOp::EmitCheckpoint(_))
                && let Some(cp) = latest_cp.filter(|c| c.blob.seq == seq)
            {
                checkpoints_cbor_hex.insert(seq, hex::encode(cp.blob.to_canonical_cbor()?));
            }
        }
        let effective_min_owner_epoch = rec.min_owner_epoch.max(state.owner_epoch()).max(1);
        let payload = PersistedClientAuthorityLog {
            entries_cbor_hex,
            checkpoints_cbor_hex,
            pinned_genesis_hash: Some(state.genesis_hash()),
            pinned_pk_owner: Some(state.genesis_pk_owner()),
            min_owner_epoch: effective_min_owner_epoch,
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|err| CliError::Config(format!("failed serializing authority log: {err}")))?;
        atomic_write_private(&self.authority_log_path(&state.group_id()), &bytes)?;
        self.record_verified_state_progress(state)?;
        Ok(())
    }

    /// Loads and cryptographically verifies a persisted pen authority log from disk.
    ///
    /// ALWAYS requires a matching pinned [`PenClientRecord`] (fails closed if unpinned),
    /// enforces `verify_genesis_and_epoch_pin` / `from_spine_and_checkpoint_with_pin`, and
    /// monotonically bumps `min_owner_epoch` when a higher verified `owner_epoch` is observed
    /// (`#4324 #2c, #3`).
    pub fn load_pen_authority_log(&mut self, group_id: &GroupId) -> Result<Option<AuthorityState>> {
        let (genesis_hash, genesis_pk_owner, min_owner_epoch) = {
            let Some(rec) = self.pens.get(group_id) else {
                return Err(CliError::Config(
                    "cannot load authority log for unpinned pen; init or join pen first".to_string(),
                ));
            };
            (rec.genesis_hash, rec.genesis_pk_owner, rec.min_owner_epoch.max(1))
        };
        let path = self.authority_log_path(group_id);
        if !path.exists() {
            return Ok(None);
        }
        let state = load_authority_state_from_file_with_pin(
            &path,
            &genesis_hash,
            &genesis_pk_owner,
            min_owner_epoch,
        )?;
        self.pens
            .get(group_id)
            .expect("checked present")
            .verify_authority_state(&state)?;
        self.record_verified_state_progress(&state)?;
        Ok(Some(state))
    }

    fn authority_log_path(&self, group_id: &GroupId) -> PathBuf {
        self.root_dir
            .join("logs")
            .join(format!("{}.json", group_id.to_hex()))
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

    fn pending_invite_bind_key_path(&self, group_id: &GroupId, invite_id: &InviteId) -> PathBuf {
        self.root_dir.join("invites").join(format!(
            "{}-{}.bind",
            group_id.to_hex(),
            hex::encode(invite_id.as_bytes())
        ))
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

/// Platform-exact `O_NONBLOCK` flag value for Unix `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0o4000
    }
}

/// Platform-exact `O_NOFOLLOW` flag value for Unix `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0o400_000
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

fn wipe_and_remove_private_file(path: &Path) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    match opts.open(path) {
        Ok(mut file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to wipe/remove non-regular private file {}",
                    path.display()
                )));
            }
            let len = meta.len();
            if len > 0 && len <= 1024 * 1024 {
                let zeros = vec![0u8; len as usize];
                let _ = file.write_all(&zeros);
                let _ = file.sync_all();
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing to wipe private file {} (O_NOFOLLOW|O_NONBLOCK open failed): {err}",
                path.display()
            )));
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::Io(err)),
    }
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

/// Loads and cryptographically verifies a persisted JSON Layer-0 authority log file
/// (either contiguous from Genesis or compacted spine + checkpoint + tail), enforcing
/// mandatory `(expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch)` pin
/// verification fail-closed (`#4324 #2c, #3`).
pub fn load_authority_state_from_file_with_pin(
    path: &Path,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<AuthorityState> {
    if min_owner_epoch < 1 {
        return Err(CliError::Config(
            "min_owner_epoch must be >= 1".to_string(),
        ));
    }
    if *expected_genesis_hash == EntryHash::ZERO {
        return Err(CliError::Config(
            "expected_genesis_hash pin must be non-zero".to_string(),
        ));
    }
    expected_genesis_pk_owner.validate()?;

    let raw = std::fs::read_to_string(path)?;
    let persisted: PersistedClientAuthorityLog = serde_json::from_str(&raw)
        .map_err(|err| CliError::Config(format!("invalid authority log {}: {err}", path.display())))?;
    if let Some(file_gh) = persisted.pinned_genesis_hash
        && file_gh != *expected_genesis_hash
    {
        return Err(CliError::Config(format!(
            "authority log {} pinned_genesis_hash mismatch",
            path.display()
        )));
    }
    if let Some(file_pk) = persisted.pinned_pk_owner
        && file_pk != *expected_genesis_pk_owner
    {
        return Err(CliError::Config(format!(
            "authority log {} pinned_pk_owner mismatch",
            path.display()
        )));
    }
    let effective_min_owner_epoch = min_owner_epoch.max(persisted.min_owner_epoch.max(1));
    if persisted.entries_cbor_hex.is_empty() {
        return Err(CliError::Config(format!(
            "authority log {} is empty",
            path.display()
        )));
    }
    let mut entries = Vec::with_capacity(persisted.entries_cbor_hex.len());
    for h in &persisted.entries_cbor_hex {
        let raw = hex::decode(h)
            .map_err(|err| CliError::Config(format!("invalid entry hex: {err}")))?;
        entries.push(SignedLogEntry::from_canonical_cbor(&raw)?);
    }
    let mut checkpoints = BTreeMap::new();
    for (&seq, h) in &persisted.checkpoints_cbor_hex {
        let raw = hex::decode(h)
            .map_err(|err| CliError::Config(format!("invalid checkpoint hex at seq {seq}: {err}")))?;
        checkpoints.insert(seq, CheckpointBlob::from_canonical_cbor(&raw)?);
    }
    let contiguous = entries
        .iter()
        .enumerate()
        .all(|(i, e)| e.body.seq == (i as u64) + 1);
    let reconstruct_from_checkpoint = || -> Result<AuthorityState> {
        let cp_idx = entries
            .iter()
            .enumerate()
            .skip(1)
            .rfind(|(_, e)| {
                matches!(e.body.op, LogOp::EmitCheckpoint(_))
                    && checkpoints.contains_key(&e.body.seq)
            })
            .map(|(i, _)| i)
            .ok_or_else(|| {
                CliError::Config("compacted authority log missing checkpoint entry/blob".to_string())
            })?;
        let mut spine = Vec::with_capacity(cp_idx);
        spine.push(entries[0].clone());
        spine.extend(
            entries[1..cp_idx]
                .iter()
                .filter(|e| e.body.op.is_spine_op())
                .cloned(),
        );
        let cp_entry = &entries[cp_idx];
        let cp_blob = checkpoints.get(&cp_entry.body.seq).ok_or_else(|| {
            CliError::Config("missing checkpoint blob for compacted log".to_string())
        })?;
        let tail: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = entries[cp_idx + 1..]
            .iter()
            .cloned()
            .map(|e| {
                let b = checkpoints.get(&e.body.seq).cloned();
                (e, b)
            })
            .collect();
        Ok(AuthorityState::from_spine_and_checkpoint_with_pin(
            &spine,
            Some(cp_entry),
            Some(cp_blob),
            expected_genesis_hash,
            expected_genesis_pk_owner,
            effective_min_owner_epoch,
            &tail,
        )?)
    };
    if contiguous {
        let replay_contiguous = || -> Result<AuthorityState> {
            let mut iter = entries.iter().cloned();
            let genesis = iter.next().expect("checked non-empty");
            let mut state = AuthorityState::from_genesis(genesis)?;
            state.verify_genesis_and_epoch_pin(
                expected_genesis_hash,
                expected_genesis_pk_owner,
                1,
            )?;
            for entry in iter {
                let blob = checkpoints.get(&entry.body.seq).cloned();
                state.apply_entry(entry, blob)?;
            }
            state.verify_genesis_and_epoch_pin(
                expected_genesis_hash,
                expected_genesis_pk_owner,
                effective_min_owner_epoch,
            )?;
            Ok(state)
        };
        match replay_contiguous() {
            Ok(state) => Ok(state),
            Err(CliError::Dag(hogman_dag::DagError::RollbackRejected(_)))
                if !checkpoints.is_empty() =>
            {
                // Active chain after a RotateOwner rollback past a GMK-rotating op may jump
                // over rolled-back gmk_epochs; reconstruct cleanly via verified spine + checkpoint.
                reconstruct_from_checkpoint()
            }
            Err(err) => Err(err),
        }
    } else {
        reconstruct_from_checkpoint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{
        AddDeviceOp, EmitCheckpointOp, GeneratedRecoveryBundle, GenesisOp, HybridKemKeyPair, LogOp,
        MemberProfile, PROTOCOL_VERSION, RecoveryPhrase, RelinkOp, RevokeDeviceOp, SigAlg,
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
            genesis_hash: EntryHash([0x11; 32]),
            genesis_pk_owner: sk_owner.public_key(),
            pen_slug: "myfarm".to_string(),
            pen_apex: "pens.example".to_string(),
            device_pubkey: sk_transport.public_key(),
            pk_owner: sk_owner.public_key(),
            pk_recovery,
            owner_epoch: 1,
            min_owner_epoch: 1,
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
        assert_eq!(active.min_owner_epoch, 2);
        assert_eq!(
            active.genesis_pk_owner,
            sk_owner.public_key(),
            "immutable genesis_pk_owner pin must stay anchored to Genesis epoch 1"
        );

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

    fn make_genesis_for_test(
        group_id: GroupId,
        sk_owner: &Ed25519SecretKey,
        rec_bundle: &GeneratedRecoveryBundle,
        sk_dev: &Ed25519SecretKey,
        dev_kem: &HybridKemKeyPair,
        gmk: &Gmk,
    ) -> SignedLogEntry {
        let dev_ek = dev_kem.public_key().unwrap();
        let dev_pop = sign_device_pop(sk_dev, &group_id, &dev_ek).unwrap();
        let dev_wrap = wrap_gmk(gmk, &dev_ek, &group_id, 1, 1, &sk_dev.public_key()).unwrap();
        let rec_wrap = wrap_gmk(
            gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let kc = compute_key_commit(&group_id, 1, 1, gmk);
        let dir = encrypt_directory(
            gmk,
            &group_id,
            1,
            1,
            1,
            &sk_owner.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        UnsignedLogEntry {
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
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: sk_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev_ek,
                initial_device_pop: dev_pop,
                initial_device_is_host: false,
                initial_device_wrap: dev_wrap,
                recovery_wrap: rec_wrap,
                key_commit: kc,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(sk_owner)
        .unwrap()
    }

    #[test]
    fn fake_pen_swap_forged_genesis_and_swapped_spine_rejected_fail_closed() {
        let dir = temp_dir("fake-pen-swap");
        let mut store = ClientStore::open(dir.clone()).expect("open store");

        let real_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, real_rec) = GeneratedRecoveryBundle::generate_for_genesis(
            &real_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let real_dev = derive_pen_transport_key(&[0x11; 32], &group_id);
        let real_kem = HybridKemKeyPair::generate().unwrap();
        let real_gmk = Gmk::generate().unwrap();
        let real_genesis =
            make_genesis_for_test(group_id, &real_owner, &real_rec, &real_dev, &real_kem, &real_gmk);
        let mut real_state = AuthorityState::from_genesis(real_genesis.clone()).unwrap();
        let real_cp_blob = real_state.build_checkpoint_blob().unwrap();
        let real_cp_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: real_state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: real_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: real_cp_blob.blob_hash().unwrap(),
            }),
        }
        .sign(&real_owner)
        .unwrap();
        real_state
            .apply_entry(real_cp_entry.clone(), Some(real_cp_blob.clone()))
            .unwrap();

        let rec = PenClientRecord::new_active(
            group_id,
            real_state.genesis_hash(),
            "realpen".to_string(),
            "pens.example".to_string(),
            real_dev.public_key(),
            real_owner.public_key(),
            real_rec.pk_recovery,
            1,
            1,
            1,
            real_state.head_seq(),
            real_state.head_hash(),
            Url::parse("https://registry.example").unwrap(),
            vec![Url::parse("https://relay.example").unwrap()],
            None,
        );
        store.upsert_pen(rec).unwrap();

        // Legitimate full sync and cold-start spine pass pin verification.
        store
            .verify_and_sync_entries(
                &group_id,
                vec![
                    (real_genesis.clone(), None),
                    (real_cp_entry.clone(), Some(real_cp_blob.clone())),
                ],
            )
            .expect("genuine full sync passes");
        // Truncating below pinned head_seq=2 within owner_epoch=1 MUST fail closed!
        let trunc_err = store
            .verify_and_sync_entries(&group_id, vec![(real_genesis.clone(), None)])
            .expect_err("truncated intra-epoch log below pinned head_seq MUST fail closed");
        assert!(
            trunc_err.to_string().contains("rollback"),
            "expected rollback error, got: {trunc_err}"
        );
        store
            .verify_and_load_cold_start_spine(
                &group_id,
                &real_genesis,
                &[],
                &real_cp_entry,
                &real_cp_blob,
                &[],
            )
            .expect("genuine cold-start spine passes");

        // 1. Wave-1 deterministic group_id check rejects forging a Genesis with different root keys under group_id!
        let fake_owner = Ed25519SecretKey::generate().unwrap();
        let fake_rec =
            GeneratedRecoveryBundle::generate(&group_id, 1, WrapAlg::X25519MlKem768).unwrap();
        let fake_dev = Ed25519SecretKey::generate().unwrap();
        let fake_kem = HybridKemKeyPair::generate().unwrap();
        let fake_gmk = Gmk::generate().unwrap();
        let fake_genesis =
            make_genesis_for_test(group_id, &fake_owner, &fake_rec, &fake_dev, &fake_kem, &fake_gmk);
        assert!(
            AuthorityState::from_genesis(fake_genesis.clone()).is_err(),
            "forged Genesis with mismatched root keys MUST be rejected by deterministic group_id check"
        );
        assert!(
            store
                .verify_and_sync_entries(&group_id, vec![(fake_genesis, None)])
                .is_err(),
            "forged Genesis under same group_id MUST be rejected fail-closed"
        );

        // 2. Alternate valid Genesis under the SAME (real_owner, real_rec) -> SAME group_id
        //    but DIFFERENT genesis_hash MUST still be rejected by Genesis hash pin!
        let alt_gmk = Gmk::generate().unwrap();
        let alt_genesis =
            make_genesis_for_test(group_id, &real_owner, &real_rec, &real_dev, &real_kem, &alt_gmk);
        let alt_state = AuthorityState::from_genesis(alt_genesis.clone()).unwrap();
        assert_ne!(alt_state.genesis_hash(), real_state.genesis_hash());
        let alt_cp_blob = alt_state.build_checkpoint_blob().unwrap();
        let alt_cp_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: alt_state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: real_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: alt_cp_blob.blob_hash().unwrap(),
            }),
        }
        .sign(&real_owner)
        .unwrap();

        assert!(
            store
                .verify_and_sync_entries(&group_id, vec![(alt_genesis.clone(), None)])
                .is_err(),
            "swapped Genesis with different genesis_hash MUST be rejected fail-closed"
        );
        assert!(
            store
                .verify_and_load_cold_start_spine(
                    &group_id,
                    &alt_genesis,
                    &[],
                    &alt_cp_entry,
                    &alt_cp_blob,
                    &[],
                )
                .is_err(),
            "swapped cold-start spine under same group_id MUST be rejected fail-closed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpinned_authority_log_and_retired_owner_cold_start_fork_fail_closed() {
        use hogman_dag::{RotateOwnerOp, sign_acme_owner_rotate};

        let dir = temp_dir("unpinned-and-epoch-pin");
        let mut store = ClientStore::open(dir.clone()).expect("open store");

        let owner1 = Ed25519SecretKey::generate().unwrap();
        let owner2 = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner1.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let dev = derive_pen_transport_key(&[0x33; 32], &group_id);
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        let gmk1 = Gmk::generate().unwrap();
        let genesis =
            make_genesis_for_test(group_id, &owner1, &rec_bundle, &dev, &dev_kem, &gmk1);
        let mut state_epoch1 = AuthorityState::from_genesis(genesis.clone()).unwrap();

        // 1. Calling save_pen_authority_log / load_pen_authority_log for an UNPINNED group_id MUST fail closed!
        assert!(
            store.save_pen_authority_log(&state_epoch1).is_err(),
            "save_pen_authority_log MUST fail closed when no PenClientRecord pin exists"
        );
        assert!(
            store.load_pen_authority_log(&group_id).is_err(),
            "load_pen_authority_log MUST fail closed when no PenClientRecord pin exists"
        );

        // Build an epoch-1 checkpoint (which a malicious registry might try to serve after RotateOwner!).
        let epoch1_cp_blob = state_epoch1.build_checkpoint_blob().unwrap();
        let epoch1_cp_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state_epoch1.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner1.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: epoch1_cp_blob.blob_hash().unwrap(),
            }),
        }
        .sign(&owner1)
        .unwrap();
        state_epoch1
            .apply_entry(epoch1_cp_entry.clone(), Some(epoch1_cp_blob.clone()))
            .unwrap();

        // Pin the pen at epoch 1.
        let rec = PenClientRecord::new_active(
            group_id,
            state_epoch1.genesis_hash(),
            "epochpen".to_string(),
            "pens.example".to_string(),
            dev.public_key(),
            owner1.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            state_epoch1.head_seq(),
            state_epoch1.head_hash(),
            Url::parse("https://registry.example").unwrap(),
            vec![Url::parse("https://relay.example").unwrap()],
            None,
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state_epoch1).unwrap();
        assert_eq!(store.get_pen(&group_id).unwrap().min_owner_epoch, 1);

        // Advance to owner_epoch = 2 via RotateOwner (seq 3) and checkpoint (seq 4).
        let mut state_epoch2 = state_epoch1.clone();
        let rec_secrets = rec_bundle.phrase.derive_secrets();
        let rec_sk = rec_secrets.sk_recovery();
        let gmk2 = Gmk::generate().unwrap();
        let rotate_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 3,
            prev_hash: state_epoch2.head_hash(),
            owner_epoch: 2,
            recovery_epoch: 1,
            author: rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: 2,
                pk_owner_new: owner2.public_key(),
                pk_owner_new_alg: SigAlg::Ed25519,
                rollback_to_seq: 2,
                revoked_device_pubkeys: BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    2,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &group_id,
                    3,
                    2,
                    2,
                    &owner2.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                ns1_rotate_sig: sign_acme_owner_rotate(
                    rec_sk,
                    &group_id,
                    2,
                    &owner2.public_key(),
                ),
            })),
        }
        .sign(rec_sk)
        .unwrap();
        state_epoch2.apply_entry(rotate_entry.clone(), None).unwrap();

        let epoch2_cp_blob = state_epoch2.build_checkpoint_blob().unwrap();
        let epoch2_cp_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 4,
            prev_hash: state_epoch2.head_hash(),
            owner_epoch: 2,
            recovery_epoch: 1,
            author: owner2.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: epoch2_cp_blob.blob_hash().unwrap(),
            }),
        }
        .sign(&owner2)
        .unwrap();
        state_epoch2
            .apply_entry(epoch2_cp_entry.clone(), Some(epoch2_cp_blob.clone()))
            .unwrap();

        // Saving epoch-2 state monotonically bumps min_owner_epoch from 1 -> 2 and persists it!
        store.save_pen_authority_log(&state_epoch2).unwrap();
        assert_eq!(store.get_pen(&group_id).unwrap().min_owner_epoch, 2);

        // Reload store from disk to prove min_owner_epoch=2 persisted!
        let mut reopened = ClientStore::open(dir.clone()).unwrap();
        assert_eq!(reopened.get_pen(&group_id).unwrap().min_owner_epoch, 2);

        // Legitimate epoch-2 cold-start spine succeeds!
        let loaded_epoch2 = reopened
            .verify_and_load_cold_start_spine(
                &group_id,
                &genesis,
                std::slice::from_ref(&rotate_entry),
                &epoch2_cp_entry,
                &epoch2_cp_blob,
                &[],
            )
            .expect("valid epoch-2 cold-start spine must pass");
        assert_eq!(loaded_epoch2.owner_epoch(), 2);

        // Retired-owner cold-start fork (owner_epoch=1 < min_owner_epoch=2) MUST FAIL CLOSED!
        assert!(
            reopened
                .verify_and_load_cold_start_spine(
                    &group_id,
                    &genesis,
                    &[],
                    &epoch1_cp_entry,
                    &epoch1_cp_blob,
                    &[],
                )
                .is_err(),
            "retired-owner cold-start fork with owner_epoch=1 < min_owner_epoch=2 MUST fail closed"
        );

        // Attempting to save older epoch-1 state back to disk MUST ALSO fail closed!
        assert!(
            reopened.save_pen_authority_log(&state_epoch1).is_err(),
            "saving downgraded owner_epoch=1 state after min_owner_epoch=2 MUST fail closed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_plane_url_refuses_plaintext_http_by_default_and_restricts_opt_in_to_loopback() {
        let https_url = Url::parse("https://registry.example").unwrap();
        let loopback_v4 = Url::parse("http://127.0.0.1:8080").unwrap();
        let loopback_v6 = Url::parse("http://[::1]:8080").unwrap();
        let loopback_host = Url::parse("http://localhost:8080").unwrap();

        assert!(validate_control_plane_url("registry", &https_url, false).is_ok());
        assert!(validate_control_plane_url("registry", &loopback_v4, false).is_err());
        assert!(validate_control_plane_url("registry", &loopback_v4, true).is_ok());
        assert!(validate_control_plane_url("registry", &loopback_v6, true).is_ok());
        assert!(validate_control_plane_url("registry", &loopback_host, true).is_ok());

        for non_loopback in [
            "http://registry.example.com",
            "http://192.168.1.50:8080",
            "http://10.0.0.1:8080",
            "http://0.0.0.0:8080",
            "http://localhost.example.com:8080",
        ] {
            let url = Url::parse(non_loopback).unwrap();
            assert!(
                validate_control_plane_url("registry", &url, true).is_err(),
                "non-loopback {non_loopback} MUST be rejected even with allow_insecure_http=true"
            );
        }
    }

    #[test]
    fn recover_rollback_identifies_and_surfaces_reactivated_devices() {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_dev = Ed25519SecretKey::generate().unwrap();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        let gmk1 = Gmk::generate().unwrap();
        let genesis =
            make_genesis_for_test(group_id, &sk_owner, &rec, &owner_dev, &owner_kem, &gmk1);
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let add_dev = |state: &mut AuthorityState,
                       dev_sk: &Ed25519SecretKey,
                       dev_kem: &HybridKemKeyPair,
                       gmk: &Gmk| {
            let ek = dev_kem.public_key().unwrap();
            let pop = sign_device_pop(dev_sk, &group_id, &ek).unwrap();
            let wrap = wrap_gmk(
                gmk,
                &ek,
                &group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &dev_sk.public_key(),
            )
            .unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: dev_sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek,
                    device_pop: pop,
                    is_host: false,
                    device_wrap: wrap,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(entry, None).unwrap();
        };

        let revoke_dev = |state: &mut AuthorityState, target: Ed25519PublicKey| -> Gmk {
            let next_gmk = Gmk::generate().unwrap();
            let next_epoch = state.max_seen_gmk_epoch() + 1;
            let kc = compute_key_commit(&group_id, state.owner_epoch(), next_epoch, &next_gmk);
            let rw = wrap_gmk(
                &next_gmk,
                &rec.ek_recovery,
                &group_id,
                state.owner_epoch(),
                next_epoch,
                &rec.pk_recovery,
            )
            .unwrap();
            let dir = encrypt_directory(
                &next_gmk,
                &group_id,
                state.head_seq() + 1,
                state.owner_epoch(),
                next_epoch,
                &sk_owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                    device_pubkey: target,
                    gmk_epoch: next_epoch,
                    key_commit: kc,
                    recovery_wrap: rw,
                    directory: dir,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(entry, None).unwrap();
            next_gmk
        };

        // seq 2: add early_kicked
        let early_sk = Ed25519SecretKey::generate().unwrap();
        let early_kem = HybridKemKeyPair::generate().unwrap();
        add_dev(&mut state, &early_sk, &early_kem, &gmk1);
        // seq 3: revoke early_kicked BEFORE rollback_to_seq (must STAY revoked!)
        let gmk2 = revoke_dev(&mut state, early_sk.public_key());
        // seq 4: add alice (active at rollback_to_seq = 5)
        let alice_sk = Ed25519SecretKey::generate().unwrap();
        let alice_kem = HybridKemKeyPair::generate().unwrap();
        add_dev(&mut state, &alice_sk, &alice_kem, &gmk2);
        // seq 5: add bob_old (active at rollback_to_seq = 5)
        let bob_old_sk = Ed25519SecretKey::generate().unwrap();
        let bob_old_kem = HybridKemKeyPair::generate().unwrap();
        add_dev(&mut state, &bob_old_sk, &bob_old_kem, &gmk2);

        let rollback_to_seq = state.head_seq(); // seq 5

        // seq 6: thief revokes alice (WILL be reactivated by rollback to seq 5!)
        let gmk3 = revoke_dev(&mut state, alice_sk.public_key());

        // seq 7: relink bob_old -> bob_new (bob_old WILL be reactivated by rollback to seq 5!)
        let bob_new_sk = Ed25519SecretKey::generate().unwrap();
        let bob_new_kem = HybridKemKeyPair::generate().unwrap();
        let bob_new_ek = bob_new_kem.public_key().unwrap();
        let bob_new_pop = sign_device_pop(&bob_new_sk, &group_id, &bob_new_ek).unwrap();
        let gmk4 = Gmk::generate().unwrap();
        let next_epoch = state.max_seen_gmk_epoch() + 1;
        let kc4 = compute_key_commit(&group_id, state.owner_epoch(), next_epoch, &gmk4);
        let relink_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Relink(Box::new(RelinkOp {
                old_device_pubkey: bob_old_sk.public_key(),
                new_device_pubkey: bob_new_sk.public_key(),
                new_device_key_alg: SigAlg::Ed25519,
                new_device_ek: bob_new_ek,
                new_device_pop: bob_new_pop,
                is_host: false,
                gmk_epoch: next_epoch,
                key_commit: kc4,
                recovery_wrap: wrap_gmk(
                    &gmk4,
                    &rec.ek_recovery,
                    &group_id,
                    state.owner_epoch(),
                    next_epoch,
                    &rec.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk4,
                    &group_id,
                    state.head_seq() + 1,
                    state.owner_epoch(),
                    next_epoch,
                    &sk_owner.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(relink_entry, None).unwrap();

        // seq 8 + seq 9: ephemeral device added AND revoked strictly AFTER rollback_to_seq
        // (was NOT active at seq 5 -> must NOT be reported as reactivated!).
        let eph_sk = Ed25519SecretKey::generate().unwrap();
        let eph_kem = HybridKemKeyPair::generate().unwrap();
        add_dev(&mut state, &eph_sk, &eph_kem, &gmk4);
        let _gmk5 = revoke_dev(&mut state, eph_sk.public_key());

        let mut dir_snap = DirectorySnapshot::default();
        dir_snap.members.insert(
            alice_sk.public_key(),
            MemberProfile {
                handle: "alice".to_string(),
                device_name: "laptop".to_string(),
            },
        );
        let _ = gmk3;

        let reactivated =
            find_reactivated_devices_on_rollback(&state, rollback_to_seq, Some(&dir_snap))
                .expect("compute reactivated");
        assert_eq!(reactivated.len(), 2);
        assert_eq!(reactivated[0].device_pubkey, alice_sk.public_key());
        assert_eq!(reactivated[0].revoked_at_seq, 6);
        assert_eq!(reactivated[0].handle.as_deref(), Some("alice"));
        assert_eq!(reactivated[1].device_pubkey, bob_old_sk.public_key());
        assert_eq!(reactivated[1].revoked_at_seq, 7);

        let warning = format_reactivated_devices_warning(&reactivated, rollback_to_seq)
            .expect("non-empty warning");
        assert!(warning.contains(&alice_sk.public_key().to_hex()));
        assert!(warning.contains("alice / laptop"));
        assert!(warning.contains(&bob_old_sk.public_key().to_hex()));
        assert!(warning.contains("hogman kick"));
    }

    #[test]
    fn hybrid_kem_gmk_and_pending_invite_bind_key_roundtrip_and_wipe() {
        use hogman_dag::{InviteSecret, unwrap_gmk};

        let dir = temp_dir("kem-bind-gmk");
        let store = ClientStore::open(dir.clone()).expect("open store");
        let kc = LocalFileKeychain::open(dir.join("keys")).expect("open keychain");
        let gid = GroupId::generate().expect("gid");
        let dev_sk = Ed25519SecretKey::generate().expect("dev");
        let kem = HybridKemKeyPair::generate().expect("kem");
        let ek = kem.public_key().expect("ek");

        // Hybrid KEM keypair encode/store/load/decode + PQ unwrap_gmk proof.
        let encoded = encode_hybrid_kem_keypair(&kem).expect("encode kem");
        assert_eq!(encoded.len(), ENCODED_HYBRID_KEM_KEYPAIR_LEN);
        kc.store_secret(
            &KeychainSlot::device_hybrid_kem(gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            &encoded,
        )
        .expect("store kem");
        let loaded_bytes = kc
            .load_secret(&KeychainSlot::device_hybrid_kem(gid))
            .expect("load kem")
            .expect("present");
        let decoded = decode_hybrid_kem_keypair(&loaded_bytes).expect("decode kem");
        assert_eq!(decoded.public_key().expect("decoded ek"), ek);

        let gmk = Gmk::generate().expect("gmk");
        let kc_commit = compute_key_commit(&gid, 1, 1, &gmk);
        let wrapped = wrap_gmk(&gmk, &ek, &gid, 1, 1, &dev_sk.public_key()).expect("wrap");
        let unwrapped = unwrap_gmk(&wrapped, &decoded, &gid, 1, 1, &dev_sk.public_key(), &kc_commit)
            .expect("unwrap with restored keypair");
        assert_eq!(unwrapped, gmk);

        // Tampered byte in persisted HybridKemKeyPair fails closed.
        let mut bad = loaded_bytes.to_vec();
        bad[10] ^= 0xff;
        assert!(decode_hybrid_kem_keypair(&bad).is_err());
        assert!(decode_hybrid_kem_keypair(&[0u8; 16]).is_err());

        // GMK persistence + wipe.
        let gmk_slot = KeychainSlot::pen_gmk(gid);
        kc.store_secret(
            &gmk_slot,
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            gmk.as_bytes(),
        )
        .expect("store gmk");
        assert_eq!(
            kc.load_secret(&gmk_slot).expect("load gmk").expect("present").as_slice(),
            gmk.as_bytes()
        );
        kc.delete_secret(&gmk_slot).expect("wipe gmk");
        assert!(kc.load_secret(&gmk_slot).expect("after wipe").is_none());

        // Pending invite bind_key save/load/delete.
        let inv_id = InviteId::generate().expect("inv");
        let inv_secret = InviteSecret::generate().expect("secret");
        let bind_key = inv_secret.bind_key();
        store
            .save_pending_invite_bind_key(&gid, &inv_id, &bind_key)
            .expect("save bind_key");
        let loaded_bk = store
            .load_pending_invite_bind_key(&gid, &inv_id)
            .expect("load bind_key")
            .expect("present");
        assert_eq!(loaded_bk.as_bytes(), bind_key.as_bytes());
        store
            .delete_pending_invite_bind_key(&gid, &inv_id)
            .expect("delete bind_key");
        assert!(
            store
                .load_pending_invite_bind_key(&gid, &inv_id)
                .expect("after delete")
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn monotonic_intra_epoch_prefix_pin_blocks_rollback_and_fork_and_allows_rotate_owner() {
        use hogman_dag::{RotateOwnerOp, sign_acme_owner_rotate};

        let dir = temp_dir("prefix-pin");
        let mut store = ClientStore::open(dir.clone()).expect("open store");

        let owner1 = Ed25519SecretKey::generate().unwrap();
        let owner2 = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner1.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_dev = derive_pen_transport_key(&[0x41; 32], &group_id);
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        let gmk1 = Gmk::generate().unwrap();
        let genesis =
            make_genesis_for_test(group_id, &owner1, &rec_bundle, &owner_dev, &owner_kem, &gmk1);
        let state_seq1 = AuthorityState::from_genesis(genesis.clone()).unwrap();

        // seq 2: AddDevice(bob)
        let bob_sk = Ed25519SecretKey::generate().unwrap();
        let bob_kem = HybridKemKeyPair::generate().unwrap();
        let bob_ek = bob_kem.public_key().unwrap();
        let add_bob = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state_seq1.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner1.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: bob_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: bob_ek.clone(),
                device_pop: sign_device_pop(&bob_sk, &group_id, &bob_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk1, &bob_ek, &group_id, 1, 1, &bob_sk.public_key())
                    .unwrap(),
            })),
        }
        .sign(&owner1)
        .unwrap();
        let mut state_seq2 = state_seq1.clone();
        state_seq2.apply_entry(add_bob.clone(), None).unwrap();

        // seq 3: RevokeDevice(bob)
        let gmk2 = Gmk::generate().unwrap();
        let revoke_bob = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 3,
            prev_hash: state_seq2.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner1.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: bob_sk.public_key(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &group_id,
                    1,
                    2,
                    3,
                    &owner1.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
            })),
        }
        .sign(&owner1)
        .unwrap();
        let mut state_seq3 = state_seq2.clone();
        state_seq3.apply_entry(revoke_bob.clone(), None).unwrap();
        let seq3_hash = state_seq3.head_hash();

        // Pin pen initially at seq 1, then advance monotonically to seq 3.
        let rec = PenClientRecord::new_active(
            group_id,
            state_seq1.genesis_hash(),
            "pinpen".to_string(),
            "pens.example".to_string(),
            owner_dev.public_key(),
            owner1.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            state_seq1.head_seq(),
            state_seq1.head_hash(),
            Url::parse("https://registry.example").unwrap(),
            vec![Url::parse("https://relay.example").unwrap()],
            None,
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state_seq3).unwrap();
        let pinned = store.get_pen(&group_id).unwrap();
        assert_eq!(pinned.head_seq, 3);
        assert_eq!(pinned.head_hash, seq3_hash);
        assert_eq!(pinned.min_owner_epoch, 1);

        // 1. Intra-epoch truncation rollback (dropping RevokeDevice at seq 3) MUST fail closed
        //    on BOTH verify_and_sync_entries AND save_pen_authority_log without touching local log!
        let err_sync = store
            .verify_and_sync_entries(&group_id, vec![(genesis.clone(), None), (add_bob.clone(), None)])
            .expect_err("truncated intra-epoch log MUST fail closed");
        assert!(err_sync.to_string().contains("rollback"), "got: {err_sync}");
        let err_save = store
            .save_pen_authority_log(&state_seq2)
            .expect_err("save_pen_authority_log MUST refuse intra-epoch rollback");
        assert!(err_save.to_string().contains("rollback"), "got: {err_save}");

        // Verify local record and persisted log remain intact at seq 3 with Bob revoked.
        let after_trunc = store.get_pen(&group_id).unwrap();
        assert_eq!(after_trunc.head_seq, 3);
        assert_eq!(after_trunc.head_hash, seq3_hash);
        let reloaded = store.load_pen_authority_log(&group_id).unwrap().unwrap();
        assert_eq!(reloaded.head_seq(), 3);
        assert!(reloaded.revoked_pubkeys().contains(&bob_sk.public_key()));

        // 2. Intra-epoch fork/equivocation (same head_seq=3 AND longer head_seq=4 on forked seq 3)
        //    MUST fail closed without overwriting local log!
        let charlie_sk = Ed25519SecretKey::generate().unwrap();
        let charlie_kem = HybridKemKeyPair::generate().unwrap();
        let charlie_ek = charlie_kem.public_key().unwrap();
        let fork_seq3 = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 3,
            prev_hash: state_seq2.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner1.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: charlie_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: charlie_ek.clone(),
                device_pop: sign_device_pop(&charlie_sk, &group_id, &charlie_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(
                    &gmk1,
                    &charlie_ek,
                    &group_id,
                    1,
                    1,
                    &charlie_sk.public_key(),
                )
                .unwrap(),
            })),
        }
        .sign(&owner1)
        .unwrap();
        let mut forked_state = state_seq2.clone();
        forked_state.apply_entry(fork_seq3.clone(), None).unwrap();
        let err_fork_same_seq = store
            .verify_and_sync_entries(
                &group_id,
                vec![
                    (genesis.clone(), None),
                    (add_bob.clone(), None),
                    (fork_seq3.clone(), None),
                ],
            )
            .expect_err("intra-epoch fork at pinned head_seq MUST fail closed");
        assert!(
            err_fork_same_seq.to_string().contains("fork/equivocation"),
            "got: {err_fork_same_seq}"
        );
        assert!(
            store.save_pen_authority_log(&forked_state).is_err(),
            "save_pen_authority_log MUST reject intra-epoch fork"
        );

        // Extend the fork to seq 4 (longer chain, still diverging at seq 3) -> MUST ALSO fail closed!
        let fork_cp_blob = forked_state.build_checkpoint_blob().unwrap();
        let fork_seq4_cp = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 4,
            prev_hash: forked_state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner1.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: fork_cp_blob.blob_hash().unwrap(),
            }),
        }
        .sign(&owner1)
        .unwrap();
        let err_fork_longer = store
            .verify_and_sync_entries(
                &group_id,
                vec![
                    (genesis.clone(), None),
                    (add_bob.clone(), None),
                    (fork_seq3.clone(), None),
                    (fork_seq4_cp.clone(), Some(fork_cp_blob.clone())),
                ],
            )
            .expect_err("longer intra-epoch fork diverging at seq 3 MUST fail closed");
        assert!(
            err_fork_longer.to_string().contains("fork/equivocation"),
            "got: {err_fork_longer}"
        );
        // Even compacted at seq 4 right after the forked seq 3, prev_hash != seq3_hash fails closed!
        let err_fork_compacted = store
            .verify_and_load_cold_start_spine(
                &group_id,
                &genesis,
                &[],
                &fork_seq4_cp,
                &fork_cp_blob,
                &[],
            )
            .expect_err("compacted checkpoint immediately after forked seq 3 MUST fail closed");
        assert!(
            err_fork_compacted.to_string().contains("fork/equivocation"),
            "got: {err_fork_compacted}"
        );

        // 3. Honest compacted checkpoint at seq 4 chained onto seq 3 passes cleanly!
        let honest_cp_blob = state_seq3.build_checkpoint_blob().unwrap();
        let honest_cp_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 4,
            prev_hash: state_seq3.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner1.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: honest_cp_blob.blob_hash().unwrap(),
            }),
        }
        .sign(&owner1)
        .unwrap();
        let compacted_ok = store
            .verify_and_load_cold_start_spine(
                &group_id,
                &genesis,
                &[],
                &honest_cp_entry,
                &honest_cp_blob,
                &[],
            )
            .expect("honest compacted checkpoint past pinned head_seq must succeed");
        assert_eq!(compacted_ok.head_seq(), 4);
        assert_eq!(store.get_pen(&group_id).unwrap().head_seq, 4);

        // 4. Genuine RotateOwner advancing owner_epoch 1 -> 2 and rolling back to seq 1
        //    (new head_seq = 2 < pinned head_seq = 4) MUST be accepted cleanly!
        let rec_secrets = rec_bundle.phrase.derive_secrets();
        let rec_sk = rec_secrets.sk_recovery();
        let gmk_rot = Gmk::generate().unwrap();
        let rotate_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state_seq1.head_hash(),
            owner_epoch: 2,
            recovery_epoch: 1,
            author: rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: 2,
                pk_owner_new: owner2.public_key(),
                pk_owner_new_alg: SigAlg::Ed25519,
                rollback_to_seq: 1,
                revoked_device_pubkeys: BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 2, 2, &gmk_rot),
                recovery_wrap: wrap_gmk(
                    &gmk_rot,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    2,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk_rot,
                    &group_id,
                    2,
                    2,
                    2,
                    &owner2.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                ns1_rotate_sig: sign_acme_owner_rotate(
                    rec_sk,
                    &group_id,
                    2,
                    &owner2.public_key(),
                ),
            })),
        }
        .sign(rec_sk)
        .unwrap();

        let rotated = store
            .verify_and_sync_entries(&group_id, vec![(genesis.clone(), None), (rotate_entry, None)])
            .expect("genuine RotateOwner with higher owner_epoch must be accepted even when head_seq rolls back");
        assert_eq!(rotated.owner_epoch(), 2);
        assert_eq!(rotated.head_seq(), 2);
        store.save_pen_authority_log(&rotated).unwrap();

        let after_rotate = store.get_pen(&group_id).unwrap();
        assert_eq!(after_rotate.min_owner_epoch, 2);
        assert_eq!(after_rotate.owner_epoch, 2);
        assert_eq!(after_rotate.head_seq, 2);
        assert_eq!(after_rotate.head_hash, rotated.head_hash());

        // Subsequent downgrade back to epoch 1 (even with higher seq=3) MUST fail closed!
        assert!(
            store
                .verify_and_sync_entries(
                    &group_id,
                    vec![(genesis, None), (add_bob, None), (revoke_bob, None)],
                )
                .is_err(),
            "replaying retired epoch-1 chain after RotateOwner MUST fail closed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_invite_bind_key_and_wipe_enforce_nofollow_mode_and_size_bounds() {
        let dir = temp_dir("l5-nofollow");
        let store = ClientStore::open(dir.clone()).expect("open store");
        let kc = LocalFileKeychain::open(dir.join("keys")).expect("open keychain");
        let gid = GroupId::generate().expect("gid");
        let inv_id = InviteId::generate().expect("inv");
        let bind_path = store.pending_invite_bind_key_path(&gid, &inv_id);

        // 1. Oversized bind_key file (> 32 bytes) fails closed via bounded .take(33).
        atomic_write_private(&bind_path, &[0xAAu8; 64]).unwrap();
        let err_big = store
            .load_pending_invite_bind_key(&gid, &inv_id)
            .expect_err("oversized bind_key must fail closed");
        assert!(err_big.to_string().contains("expected 32, got 33"), "got: {err_big}");

        // 2. Undersized bind_key file (< 32 bytes) fails closed.
        atomic_write_private(&bind_path, &[0xBBu8; 16]).unwrap();
        assert!(store.load_pending_invite_bind_key(&gid, &inv_id).is_err());

        // Clean up normal file via hardened wipe.
        store.delete_pending_invite_bind_key(&gid, &inv_id).unwrap();
        assert!(!bind_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            // 3. Overly permissive mode (0644) fails closed.
            atomic_write_private(&bind_path, &[0xCCu8; 32]).unwrap();
            std::fs::set_permissions(&bind_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err_mode = store
                .load_pending_invite_bind_key(&gid, &inv_id)
                .expect_err("0644 bind_key must fail closed");
            assert!(err_mode.to_string().contains("permissive mode"), "got: {err_mode}");
            std::fs::set_permissions(&bind_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            store.delete_pending_invite_bind_key(&gid, &inv_id).unwrap();

            // 4. Symlink pointing to a valid 0600 32-byte victim file fails closed on BOTH
            //    load_pending_invite_bind_key AND delete_pending_invite_bind_key without
            //    overwriting or removing the victim!
            let victim = dir.join("victim.dat");
            let victim_bytes = [0x42u8; 32];
            atomic_write_private(&victim, &victim_bytes).unwrap();
            symlink(&victim, &bind_path).unwrap();

            assert!(
                store.load_pending_invite_bind_key(&gid, &inv_id).is_err(),
                "symlink bind_key must fail closed via O_NOFOLLOW"
            );
            assert!(
                store.delete_pending_invite_bind_key(&gid, &inv_id).is_err(),
                "wipe_and_remove_private_file must refuse symlink via O_NOFOLLOW"
            );
            assert_eq!(
                std::fs::read(&victim).unwrap(),
                victim_bytes,
                "victim file behind symlink MUST NOT be wiped or modified"
            );
            std::fs::remove_file(&bind_path).unwrap();

            // 5. Same O_NOFOLLOW guarantee for LocalFileKeychain::delete_secret.
            let slot = KeychainSlot::pen_gmk(gid);
            let slot_path = kc.slot_path(&slot);
            symlink(&victim, &slot_path).unwrap();
            assert!(
                kc.delete_secret(&slot).is_err(),
                "LocalFileKeychain::delete_secret must refuse symlink via O_NOFOLLOW"
            );
            assert_eq!(
                std::fs::read(&victim).unwrap(),
                victim_bytes,
                "victim behind keychain symlink MUST NOT be wiped"
            );
            std::fs::remove_file(&slot_path).unwrap();

            // 6. Directory placed at bind_key path fails closed on both load and delete.
            std::fs::create_dir(&bind_path).unwrap();
            assert!(store.load_pending_invite_bind_key(&gid, &inv_id).is_err());
            assert!(store.delete_pending_invite_bind_key(&gid, &inv_id).is_err());
            std::fs::remove_dir(&bind_path).unwrap();
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
