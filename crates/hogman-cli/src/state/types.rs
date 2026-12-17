//! Core client state data structures, URL validation, keychain policies/slots,
//! and hybrid KEM keypair encoding.

use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::warn;
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::{
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash, Gmk, GroupId,
    HybridKemKeyPair, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN, WrapAlg, X25519_KEY_LEN,
};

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
    /// Whether this local device requested or holds server (`is_host`) authority in this pen.
    #[serde(default)]
    pub is_host: bool,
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
    /// Monotonic out-of-log directory sequence pin within `(owner_epoch, gmk_epoch)`.
    /// Reset to `0` whenever `(owner_epoch, gmk_epoch)` advances; prevents a rogue
    /// registry from rolling back a published directory within the same epoch.
    #[serde(default)]
    pub directory_seq: u64,
    /// Optional invite expiry timestamp (Unix seconds) recorded on `hogman join` while the
    /// pen awaits Owner approval (`head_seq == 0`). Cleared once synced (`head_seq > 0`), and
    /// used by `DaemonRuntime` to clean up expired pending joins automatically (`#4392`, `#4395`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_invite_expires_at_unix: Option<i64>,
    /// Live in-memory `GMK` (never serialized to cleartext disk JSON; zeroized on drop or quarantine).
    #[serde(skip)]
    pub(super) gmk: Option<Gmk>,
}

impl fmt::Debug for PenClientRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenClientRecord")
            .field("group_id", &self.group_id)
            .field("genesis_hash", &self.genesis_hash)
            .field("genesis_pk_owner", &self.genesis_pk_owner)
            .field("pen_slug", &self.pen_slug)
            .field("pen_apex", &self.pen_apex)
            .field("is_host", &self.is_host)
            .field("owner_epoch", &self.owner_epoch)
            .field("min_owner_epoch", &self.min_owner_epoch)
            .field("gmk_epoch", &self.gmk_epoch)
            .field("head_seq", &self.head_seq)
            .field("directory_seq", &self.directory_seq)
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
            is_host: false,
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
            directory_seq: 0,
            pending_invite_expires_at_unix: None,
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
            is_host: false,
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
            directory_seq: 0,
            pending_invite_expires_at_unix: None,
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
