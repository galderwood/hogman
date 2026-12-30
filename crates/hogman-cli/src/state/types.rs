//! Core client state data structures, URL validation, keychain policies/slots,
//! and hybrid KEM keypair encoding.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::warn;
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash,
    FreshnessAttestation, Gmk, GrantId, GroupId, HostShareEntry, HybridKemKeyPair, LogOp,
    ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN, PenSlugBinding, SigAlg, SignupAdmissionVoucher, WrapAlg,
    X25519_KEY_LEN,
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
pub fn validate_control_plane_url(label: &str, url: &Url, allow_insecure_http: bool) -> Result<()> {
    if url.host_str().is_none() {
        return Err(CliError::Config(format!("{label} missing host")));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CliError::Config(format!(
            "{label} must not embed username/password credentials"
        )));
    }
    crate::dev_guard::reject_prod_url_in_dev_client(label, url)?;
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
    /// Staged replacement Owner Ed25519 signing key persisted BEFORE posting `RotateOwner`
    /// and promoted to `OwnerSigningKey` only after registry acceptance.
    PendingOwnerSigningKey,
    /// Strictly owner-local hybrid `X25519 + ML-KEM-768` decapsulation keypair (`owner_dk` /
    /// `owner_ek`) used exclusively to open member-initiated own-device add envelopes.
    OwnerHybridKemKey,
    /// Staged Owner hybrid `X25519 + ML-KEM-768` decapsulation keypair persisted BEFORE
    /// posting `CommitOwnerEk` or `RotateOwner` and promoted only after registry acceptance.
    PendingOwnerHybridKemKey,
    /// Hot 32-byte device master seed used to HKDF-derive per-pen `sk_transport` keys.
    DeviceTransportMasterSeed,
    /// Device hybrid `X25519 + ML-KEM-768` decapsulation keypair for unwrapping `GMK`.
    DeviceHybridKemKey,
    /// Per-pen 32-byte Group Metadata Key (`GMK`), stored `0600` in keychain and wiped on quarantine.
    PenGroupMetadataKey,
    /// Ephemeral per-door hybrid `X25519 + ML-KEM-768` decapsulation keypair and
    /// registry-invisible `door_secret`, wiped on close or startup sweep after expiry.
    DoorHybridKem,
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

/// Keychain storage slot identifier scoping keys by kind, pen `GroupId`, or PO Box `door_id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeychainSlot {
    pub kind: KeyKind,
    pub group_id: Option<GroupId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub door_id: Option<[u8; 16]>,
}

impl KeychainSlot {
    /// Slot for a pen's cold `sk_owner` key (`kSecAttrSynchronizable = false` / `ThisDeviceOnly`).
    pub const fn owner_key(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::OwnerSigningKey,
            group_id: Some(group_id),
            door_id: None,
        }
    }

    /// Staged slot for a pending replacement `sk_owner` key prior to `RotateOwner` commit.
    pub const fn pending_owner_key(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::PendingOwnerSigningKey,
            group_id: Some(group_id),
            door_id: None,
        }
    }

    /// Slot for a pen Owner's local hybrid `X25519 + ML-KEM-768` KEM keypair (`owner_dk` /
    /// `owner_ek`, strictly owner-local and never synchronized off-device).
    pub const fn owner_kem_key(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::OwnerHybridKemKey,
            group_id: Some(group_id),
            door_id: None,
        }
    }

    /// Staged slot for a pending Owner hybrid KEM keypair prior to `CommitOwnerEk`/`RotateOwner`.
    pub const fn pending_owner_kem_key(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::PendingOwnerHybridKemKey,
            group_id: Some(group_id),
            door_id: None,
        }
    }

    /// Slot for the device's transport master seed (HKDF input for per-pen `sk_transport`).
    pub const fn device_transport_master_seed() -> Self {
        Self {
            kind: KeyKind::DeviceTransportMasterSeed,
            group_id: None,
            door_id: None,
        }
    }

    /// Slot for a pen's hybrid KEM decapsulation keypair.
    pub const fn device_hybrid_kem(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::DeviceHybridKemKey,
            group_id: Some(group_id),
            door_id: None,
        }
    }

    /// Slot for a pen's current 32-byte Group Metadata Key (`GMK`).
    pub const fn pen_gmk(group_id: GroupId) -> Self {
        Self {
            kind: KeyKind::PenGroupMetadataKey,
            group_id: Some(group_id),
            door_id: None,
        }
    }

    /// Slot for an ephemeral PO Box public door's hybrid KEM keypair and local `door_secret`.
    pub const fn door_hybrid_kem(door_id: [u8; 16]) -> Self {
        Self {
            kind: KeyKind::DoorHybridKem,
            group_id: None,
            door_id: Some(door_id),
        }
    }

    /// Canonical filename-safe identifier for this slot.
    pub fn slot_id(&self) -> String {
        let prefix = match self.kind {
            KeyKind::OwnerSigningKey => "owner-sk",
            KeyKind::PendingOwnerSigningKey => "pending-owner-sk",
            KeyKind::OwnerHybridKemKey => "owner-hybrid-kem",
            KeyKind::PendingOwnerHybridKemKey => "pending-owner-hybrid-kem",
            KeyKind::DeviceTransportMasterSeed => "transport-master-seed",
            KeyKind::DeviceHybridKemKey => "device-hybrid-kem",
            KeyKind::PenGroupMetadataKey => "pen-gmk",
            KeyKind::DoorHybridKem => "door-hybrid-kem",
        };
        match (self.group_id, self.door_id) {
            (Some(gid), _) => format!("{prefix}-{}", gid.to_hex()),
            (None, Some(did)) => format!("{prefix}-{}", hex::encode(did)),
            (None, None) => prefix.to_string(),
        }
    }
}

/// Keychain slot strictly restricted to the 4 hot daemon/device key classes.
///
/// Cannot represent or address any cold `sk_owner` / `owner_dk` / `pending_owner_*` key at
/// compile time (`I-137`, `#5608`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HotKeySlot {
    /// Hot 32-byte device transport master seed (HKDF input for per-pen `sk_transport`).
    DeviceTransportMasterSeed,
    /// Device hybrid `X25519 + ML-KEM-768` decapsulation keypair for unwrapping `GMK`.
    DeviceHybridKem(GroupId),
    /// Per-pen 32-byte Group Metadata Key (`GMK`).
    PenGmk(GroupId),
    /// Ephemeral per-door hybrid `X25519 + ML-KEM-768` keypair and `door_secret`.
    DoorHybridKem([u8; 16]),
}

impl HotKeySlot {
    /// Converts this hot slot into its underlying storage [`KeychainSlot`].
    pub(crate) const fn to_keychain_slot(&self) -> KeychainSlot {
        match *self {
            Self::DeviceTransportMasterSeed => KeychainSlot::device_transport_master_seed(),
            Self::DeviceHybridKem(gid) => KeychainSlot::device_hybrid_kem(gid),
            Self::PenGmk(gid) => KeychainSlot::pen_gmk(gid),
            Self::DoorHybridKem(door_id) => KeychainSlot::door_hybrid_kem(door_id),
        }
    }

    /// Canonical filename-safe identifier for this hot slot.
    pub fn slot_id(&self) -> String {
        self.to_keychain_slot().slot_id()
    }
}

/// Keychain slot strictly restricted to the 4 cold pen-owner key classes.
///
/// Disjoint from [`HotKeySlot`] so background daemon hot paths cannot reference owner slots.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnerKeySlot {
    /// Cold primary Owner Ed25519 signing key (`sk_owner`).
    OwnerSigningKey(GroupId),
    /// Staged replacement Owner Ed25519 signing key prior to `RotateOwner` commit.
    PendingOwnerSigningKey(GroupId),
    /// Strictly owner-local hybrid `X25519 + ML-KEM-768` KEM keypair (`owner_dk` / `owner_ek`).
    OwnerHybridKem(GroupId),
    /// Staged Owner hybrid KEM keypair prior to `CommitOwnerEk` / `RotateOwner` commit.
    PendingOwnerHybridKem(GroupId),
}

impl OwnerKeySlot {
    /// Converts this owner slot into its underlying storage [`KeychainSlot`].
    pub(crate) const fn to_keychain_slot(&self) -> KeychainSlot {
        match *self {
            Self::OwnerSigningKey(gid) => KeychainSlot::owner_key(gid),
            Self::PendingOwnerSigningKey(gid) => KeychainSlot::pending_owner_key(gid),
            Self::OwnerHybridKem(gid) => KeychainSlot::owner_kem_key(gid),
            Self::PendingOwnerHybridKem(gid) => KeychainSlot::pending_owner_kem_key(gid),
        }
    }

    /// Canonical filename-safe identifier for this owner slot.
    pub fn slot_id(&self) -> String {
        self.to_keychain_slot().slot_id()
    }
}

/// Narrow keychain interface restricted strictly to the 4 hot daemon/device slots
/// ([`HotKeySlot`]).
///
/// [`crate::state::HotKeychain`] implements ONLY this trait (never [`KeychainStore`] or
/// [`crate::state::OwnerKeyVaultStore`]), enforcing compile-time `sk_owner` exclusion on
/// daemon hot paths (`api_pobox.rs`, `hosting.rs`, `runtime.rs`, `ops/pobox.rs`,
/// `ops/sync/prepare.rs`, etc.).
pub trait HotKeychainStore: fmt::Debug + Send + Sync {
    /// Reports the non-syncable device-local policy enforced by this backend.
    fn hot_sync_policy(&self) -> KeySyncPolicy {
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable
    }

    /// Stores hot secret bytes in `slot`, failing closed unless `policy` is
    /// [`KeySyncPolicy::ThisDeviceOnlyNonSynchronizable`].
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()>;

    /// Loads hot secret bytes from `slot` wrapped in [`Zeroizing`].
    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>>;

    /// Deletes hot secret bytes from `slot`.
    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()>;
}

/// Abstract OS Keychain interface enforcing [`KeySyncPolicy::ThisDeviceOnlyNonSynchronizable`].
///
/// Supertraits [`HotKeychainStore`] and [`crate::state::OwnerKeyVaultStore`] allow unified
/// device keychains and test stores (`InMemoryKeychain`, `DeviceKeychains`) to upcast cleanly
/// into either narrow view while [`crate::state::HotKeychain`] and
/// [`crate::state::OwnerKeyVault`] remain strictly disjoint at compile time.
pub trait KeychainStore:
    HotKeychainStore + super::keychain::OwnerKeyVaultStore + fmt::Debug + Send + Sync
{
    /// Reports the non-syncable device-local policy enforced by this backend.
    fn sync_policy(&self) -> KeySyncPolicy {
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable
    }

    /// Stores secret bytes in `slot`, failing closed unless `policy` is
    /// [`KeySyncPolicy::ThisDeviceOnlyNonSynchronizable`].
    fn store_secret(&self, slot: &KeychainSlot, policy: KeySyncPolicy, secret: &[u8])
    -> Result<()>;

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
    /// Owner requested deletion (`DeletePen`): disconnected, `GMK` zeroed, caches purged,
    /// retaining keys until either `CancelDelete` within the 72-hour grace window or expiry.
    PendingDelete {
        delete_seq: u64,
        requested_at_unix: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delete_at_unix: Option<i64>,
    },
}

/// Maximum number of local `auto_renew_audit` entries retained per pen (`#4416`).
pub const MAX_AUTO_RENEW_AUDIT_ENTRIES: usize = 64;

/// Maximum number of persisted [`PendingNotice`] entries retained per pen (`N4`).
/// Additional `NewMemberDevice` notices beyond this cap fold into
/// [`PendingNotice::NewMemberDeviceOverflow`] so no notice is ever silently dropped.
pub const MAX_PENDING_NOTICES: usize = 256;

/// Builds the canonical anti-hijack share scope key (`"<slug>"`).
pub fn canonical_share_scope_key(share_slug: &str) -> String {
    share_slug.to_owned()
}

/// Narrow Layer-0 `CertGrant` scope eligible for local `0600` automatic 90-day renewal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutoRenewScope {
    RootPen,
}

impl AutoRenewScope {
    /// Human-readable scope label for audit logs and dashboard snapshots.
    pub fn label(&self) -> String {
        match self {
            Self::RootPen => "root".to_owned(),
        }
    }
}

/// Default renewal TTL (in days) for legacy `AutoRenewGrantRecord` entries missing `ttl_days`.
pub const DEFAULT_AUTO_RENEW_TTL_DAYS: u64 = 90;

const fn default_auto_renew_ttl_days() -> u64 {
    DEFAULT_AUTO_RENEW_TTL_DAYS
}

/// Strictly local `0600` owner auto-renew grant entry.
///
/// NEVER populated from `hogman-registry` — written strictly by local
/// owner CLI flows (`approve --server` unless `--no-auto-renew` is passed,
/// or explicit `issue-grant --auto-renew` opt-in). Preserves
/// the original grant's `ttl_days` (`1..=90`) so renewals never widen short-TTL grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRenewGrantRecord {
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub scope: AutoRenewScope,
    #[serde(default = "default_auto_renew_ttl_days")]
    pub ttl_days: u64,
    pub last_renewed_at_unix: i64,
    pub expires_at_unix: i64,
}

/// Structured audit record emitted on every automatic 90-day `CertGrant` renewal (`#4416`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRenewAuditEntry {
    pub timestamp_unix: i64,
    pub old_grant_id: GrantId,
    pub new_grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub scope_label: String,
    pub expires_at_unix: i64,
}

/// Persistent local notification queued during background or foreground sync so daemon
/// syncs never silently drop security/UX notices (`#4665` §2 `[MUST]`):
/// - Daemon emits a loud `tracing::warn!` and leaves notices queued.
/// - `hogman status` displays queued notices read-only without clearing them.
/// - `hogman sync` prints all queued notices and clears them atomically ONLY after printing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingNotice {
    /// A new active device was added under this device's own member handle (`#4665` §2).
    NewMemberDevice {
        handle: String,
        device_name: String,
        device_pubkey_hex: String,
        fingerprint: String,
    },
    /// Overflow marker counting additional `NewMemberDevice` notices once
    /// [`MAX_PENDING_NOTICES`] is reached (never silently drops notices, `N4`).
    NewMemberDeviceOverflow { count: u64 },
    /// Hosting (`is_host`) transitioned `false -> true` for this device (`#4665` §3).
    HostingEnabled,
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
    /// Whether `head_seq` itself was an `EmitCheckpoint` entry (checkpoint prefix pin).
    #[serde(default)]
    pub head_is_checkpoint: bool,
    /// Rolling prefix-chain commitment at `head_seq`, if recorded (checkpoint prefix pin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_chain_hash: Option<[u8; 32]>,
    /// Monotonic high-water `owner_epoch` observed on verified recovery-signed
    /// [`FreshnessAttestation`]s (`M1`, prevents replaying older-epoch attestations).
    #[serde(default)]
    pub max_attestation_owner_epoch: u64,
    /// Monotonic high-water `recovery_epoch` observed on verified recovery-signed
    /// [`FreshnessAttestation`]s (`M1`, prevents replaying older recovery-epoch attestations).
    #[serde(default)]
    pub max_attestation_recovery_epoch: u64,
    /// Monotonic minimum signature algorithm floor observed on verified authority states.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sig_alg: Option<SigAlg>,
    /// Monotonic minimum wrap algorithm floor observed on verified authority states.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_wrap_alg: Option<WrapAlg>,
    /// Revoked device public keys pinned within the current `owner_epoch` (monotonic
    /// non-decreasing on same-epoch updates and `+1` checkpoints; cleared on `RotateOwner`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    /// Revoked `CertGrant` IDs pinned within the current `owner_epoch` (monotonic
    /// non-decreasing on same-epoch updates and `+1` checkpoints; cleared on `RotateOwner`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_grants: BTreeSet<GrantId>,
    pub registry_url: Url,
    pub allowed_relay_urls: Vec<Url>,
    /// Owner-authenticated relay URLs (`L4`), populated from `hogman init --relay`,
    /// owner-encrypted `InviteBundle.relay_urls`, or verified owner-signed
    /// `DirectorySnapshot.allowed_relay_urls`. Once non-empty, unsigned registry
    /// `meta.allowed_relay_urls` MUST NEVER overwrite `allowed_relay_urls`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owner_signed_relay_urls: Vec<Url>,
    /// Latest verified owner-signed `PenSlugBinding` tying `(group_id, owner_epoch, pen_slug)`
    /// for `ns1` (`challenge-dns`) ACME DNS-01 issuance (`R3-ops-2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug_binding: Option<PenSlugBinding>,
    /// Optional Ed25519-signed V2 signup admission voucher persisted for `hostd.json`
    /// (`ns1` initial pen-slug binding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_voucher: Option<SignupAdmissionVoucher>,
    /// Latest recovery-signed zero-CBOR [`FreshnessAttestation`] (`M1`, 90-day TTL)
    /// proving minimum `(owner_epoch, recovery_epoch, head_seq, head_hash)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness_attestation: Option<FreshnessAttestation>,
    /// Optional persisted `hostd.json` output path written by `hogman hostd init-config`,
    /// updated automatically on sync when a newer epoch's verified `pen_slug_binding` arrives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostd_config_path: Option<PathBuf>,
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
    /// Monotonic `(gmk_epoch, shares_seq)` rollback pin per active host (`SignedHostShares`).
    #[serde(default)]
    pub host_shares_pins: BTreeMap<Ed25519PublicKey, (u64, u64)>,
    /// Verified decrypted `SignedHostShares` entries per active host.
    #[serde(default)]
    pub cached_host_shares: BTreeMap<Ed25519PublicKey, Vec<HostShareEntry>>,
    /// Monotonic local sequence counter for `hogman share` publications on this host.
    #[serde(default)]
    pub local_host_shares_seq: u64,
    /// Anti-hijack pin mapping canonical share scope key (`"<slug>"`)
    /// to its pinned owning `host_pubkey`. Never silently transferred when a host drops a slug.
    #[serde(default)]
    pub pinned_share_hosts: BTreeMap<String, Ed25519PublicKey>,
    /// Canonical share scope keys (`"<slug>"`) whose pinned host is no longer active in Layer-0
    /// (revoked or demoted). Orphaned slugs remain unresolved and blocked from `SignedHostShares`
    /// TOFU re-pinning until an Owner-signed `DirectorySnapshot.shares` assignment explicitly
    /// binds them to an active host.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub orphaned_share_slugs: BTreeSet<String>,
    /// TOFU anti-hijack pin mapping canonical listener slug (`"<name>"`) to its trusted
    /// hosting `Ed25519PublicKey` (`#6354`). Never silently transferred when a host drops a slug.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pinned_stream_hosts: BTreeMap<String, Ed25519PublicKey>,
    /// Listener slugs whose pinned host was revoked or demoted (`!state.is_host_active`).
    /// Remains fail-closed against automatic TOFU re-pinning until explicitly trusted via
    /// `hogman connect trust <name> --peer <64-hex>`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub orphaned_stream_slugs: BTreeSet<String>,
    /// Local-only `0600` auto-renew grant list (`#4402`, `#4416`, `#4433`). Never populated
    /// from registry or Admin UI.
    #[serde(default)]
    pub auto_renew_grants: Vec<AutoRenewGrantRecord>,
    /// Bounded audit trail of local automatic 90-day `CertGrant` renewals (last 64 entries).
    #[serde(default)]
    pub auto_renew_audit: Vec<AutoRenewAuditEntry>,
    /// Persistent queue of unread security/lifecycle notices recorded during sync (`#4665` §2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_notices: Vec<PendingNotice>,
    /// Persisted set of member device public keys already observed/notified under this device's
    /// own handle (preserved across `Frozen`/`Quarantine` recovery so devices added while frozen
    /// or compromised are still announced, `N4`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub notified_member_devices: BTreeSet<Ed25519PublicKey>,
    /// Whether [`Self::notified_member_devices`] has been seeded from an initial verified
    /// directory + authority baseline (`N4`).
    #[serde(default)]
    pub notified_member_devices_seeded: bool,
    /// Persisted anti-downgrade marker (`I-137` Phase 1): set `true` once this pen's local
    /// owner keys are sealed into `owner-vault-<gid>.key`, and only cleared by explicit
    /// `hogman key unlock-to-file --i-understand-same-uid-risk` or `hogman recover --no-lock`.
    #[serde(default)]
    pub owner_vault_sealed: bool,
    /// Persistent opt-in for background `ALPN_SEND` direct P2P file receive (`hogman receive enable`
    /// or `hogman.toml` `accept_incoming_sends = true`). Strictly `false` by default.
    #[serde(default)]
    pub accept_incoming_sends: bool,
    /// Whether the one-time public certificate-log visibility notice has already been shown for
    /// this pen on its first HTTPS (`Web` / `Folder`) share creation (`#6417`/`#6418`/`#6420`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ct_log_notice_shown: bool,
    /// Owner-local pending `hogman member restore <handle>` bindings mapping normalized handle to
    /// a bounded 7-day [`PendingMemberRestore`], consumed atomically when the returning member's
    /// replacement device is approved via `hogman approve` (`#6460`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_restored_member_ids: BTreeMap<String, PendingMemberRestore>,
    /// Live in-memory `GMK` (never serialized to cleartext disk JSON; zeroized on drop or quarantine).
    #[serde(skip)]
    pub(super) gmk: Option<Gmk>,
}

/// Maximum lifetime of an owner-local pending `hogman member restore <handle>` authorization
/// (`7 days`, `#6460`). After expiry, any knock for the retired handle fails closed.
pub const PENDING_MEMBER_RESTORE_TTL_SECS: i64 = 7 * 86_400;

fn serialize_pending_restore_member_id<S>(
    member_id: &[u8; hogman_dag::MEMBER_ID_LEN],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&hex::encode(member_id))
}

fn deserialize_pending_restore_member_id<'de, D>(
    deserializer: D,
) -> std::result::Result<[u8; hogman_dag::MEMBER_ID_LEN], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    let bytes = hex::decode(&raw).map_err(serde::de::Error::custom)?;
    let arr: [u8; hogman_dag::MEMBER_ID_LEN] = bytes
        .try_into()
        .map_err(|_| serde::de::Error::custom("member_id must be 32 hex chars (16 bytes)"))?;
    if arr == [0u8; hogman_dag::MEMBER_ID_LEN] {
        return Err(serde::de::Error::custom("member_id must not be all-zero"));
    }
    Ok(arr)
}

/// Bounded owner-local pending `hogman member restore <handle>` authorization (`#6460`).
///
/// The handle stays inside `DirectorySnapshot.retired_handles` while pending; `hogman approve`
/// atomically removes it from `retired_handles`, binds `member_id`, and deletes this record
/// only after explicit handle confirmation before `expires_at_unix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMemberRestore {
    #[serde(
        serialize_with = "serialize_pending_restore_member_id",
        deserialize_with = "deserialize_pending_restore_member_id"
    )]
    pub member_id: [u8; hogman_dag::MEMBER_ID_LEN],
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

impl PendingMemberRestore {
    /// Returns `true` iff this pending restore is well-formed, bounded within
    /// [`PENDING_MEMBER_RESTORE_TTL_SECS`], and strictly unexpired at `now_unix`.
    pub fn is_active_at(&self, now_unix: i64) -> bool {
        self.member_id != [0u8; hogman_dag::MEMBER_ID_LEN]
            && self.created_at_unix > 0
            && self.expires_at_unix > self.created_at_unix
            && self.expires_at_unix.saturating_sub(self.created_at_unix)
                <= PENDING_MEMBER_RESTORE_TTL_SECS
            && now_unix < self.expires_at_unix
    }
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
            .field("head_is_checkpoint", &self.head_is_checkpoint)
            .field("has_prefix_chain_hash", &self.prefix_chain_hash.is_some())
            .field(
                "max_attestation_owner_epoch",
                &self.max_attestation_owner_epoch,
            )
            .field(
                "max_attestation_recovery_epoch",
                &self.max_attestation_recovery_epoch,
            )
            .field("min_sig_alg", &self.min_sig_alg)
            .field("min_wrap_alg", &self.min_wrap_alg)
            .field("revoked_pubkeys_count", &self.revoked_pubkeys.len())
            .field("revoked_grants_count", &self.revoked_grants.len())
            .field(
                "owner_signed_relay_urls_count",
                &self.owner_signed_relay_urls.len(),
            )
            .field("has_pen_slug_binding", &self.pen_slug_binding.is_some())
            .field("has_admission_voucher", &self.admission_voucher.is_some())
            .field(
                "has_freshness_attestation",
                &self.freshness_attestation.is_some(),
            )
            .field("directory_seq", &self.directory_seq)
            .field("local_host_shares_seq", &self.local_host_shares_seq)
            .field(
                "orphaned_share_slugs_count",
                &self.orphaned_share_slugs.len(),
            )
            .field(
                "pinned_stream_hosts_count",
                &self.pinned_stream_hosts.len(),
            )
            .field(
                "orphaned_stream_slugs_count",
                &self.orphaned_stream_slugs.len(),
            )
            .field("auto_renew_grants_count", &self.auto_renew_grants.len())
            .field("pending_notices_count", &self.pending_notices.len())
            .field(
                "notified_member_devices_count",
                &self.notified_member_devices.len(),
            )
            .field(
                "notified_member_devices_seeded",
                &self.notified_member_devices_seeded,
            )
            .field("owner_vault_sealed", &self.owner_vault_sealed)
            .field("accept_incoming_sends", &self.accept_incoming_sends)
            .field("ct_log_notice_shown", &self.ct_log_notice_shown)
            .field(
                "pending_restored_member_ids_count",
                &self.pending_restored_member_ids.len(),
            )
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
            head_is_checkpoint: false,
            prefix_chain_hash: None,
            max_attestation_owner_epoch: min_owner_epoch,
            max_attestation_recovery_epoch: recovery_epoch.max(1),
            min_sig_alg: None,
            min_wrap_alg: None,
            revoked_pubkeys: BTreeSet::new(),
            revoked_grants: BTreeSet::new(),
            registry_url,
            allowed_relay_urls,
            owner_signed_relay_urls: Vec::new(),
            pen_slug_binding: None,
            admission_voucher: None,
            freshness_attestation: None,
            hostd_config_path: None,
            status: PenLifecycleStatus::Active,
            directory,
            directory_seq: 0,
            pending_invite_expires_at_unix: None,
            host_shares_pins: BTreeMap::new(),
            cached_host_shares: BTreeMap::new(),
            local_host_shares_seq: 0,
            pinned_share_hosts: BTreeMap::new(),
            orphaned_share_slugs: BTreeSet::new(),
            pinned_stream_hosts: BTreeMap::new(),
            orphaned_stream_slugs: BTreeSet::new(),
            auto_renew_grants: Vec::new(),
            auto_renew_audit: Vec::new(),
            pending_notices: Vec::new(),
            notified_member_devices: BTreeSet::new(),
            notified_member_devices_seeded: false,
            owner_vault_sealed: false,
            accept_incoming_sends: false,
            ct_log_notice_shown: false,
            pending_restored_member_ids: BTreeMap::new(),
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
            pen_apex: crate::cli::DEFAULT_PEN_APEX.to_string(),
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
            head_is_checkpoint: false,
            prefix_chain_hash: None,
            max_attestation_owner_epoch: 1,
            max_attestation_recovery_epoch: 1,
            min_sig_alg: None,
            min_wrap_alg: None,
            revoked_pubkeys: BTreeSet::new(),
            revoked_grants: BTreeSet::new(),
            registry_url: Url::parse(crate::cli::DEFAULT_REGISTRY_URL)
                .expect("default registry URL is valid"),
            allowed_relay_urls: Vec::new(),
            owner_signed_relay_urls: Vec::new(),
            pen_slug_binding: None,
            admission_voucher: None,
            freshness_attestation: None,
            hostd_config_path: None,
            status: PenLifecycleStatus::Active,
            directory: None,
            directory_seq: 0,
            pending_invite_expires_at_unix: None,
            host_shares_pins: BTreeMap::new(),
            cached_host_shares: BTreeMap::new(),
            local_host_shares_seq: 0,
            pinned_share_hosts: BTreeMap::new(),
            orphaned_share_slugs: BTreeSet::new(),
            pinned_stream_hosts: BTreeMap::new(),
            orphaned_stream_slugs: BTreeSet::new(),
            auto_renew_grants: Vec::new(),
            auto_renew_audit: Vec::new(),
            pending_notices: Vec::new(),
            notified_member_devices: BTreeSet::new(),
            notified_member_devices_seeded: false,
            owner_vault_sealed: false,
            accept_incoming_sends: false,
            ct_log_notice_shown: false,
            pending_restored_member_ids: BTreeMap::new(),
            gmk: None,
        }
    }

    /// Updates `(head_seq, head_hash, head_is_checkpoint, prefix_chain_hash)`,
    /// recovery freshness attestation high-water marks (`M1`), monotonic algorithm floors,
    /// and intra-epoch revocation sets from a cryptographically verified Layer-0
    /// [`AuthorityState`].
    pub fn record_verified_authority_head(&mut self, state: &AuthorityState) {
        let head_seq = state.head_seq();
        self.head_seq = head_seq;
        self.head_hash = state.head_hash();
        self.head_is_checkpoint = state.checkpoint().is_some_and(|cp| cp.blob.seq == head_seq)
            || state
                .entry(head_seq)
                .is_some_and(|e| matches!(e.body.op, LogOp::EmitCheckpoint(_)));
        let pch = state.prefix_chain_hash();
        self.prefix_chain_hash = if pch == EntryHash::ZERO {
            None
        } else {
            Some(pch.0)
        };
        let att = state.latest_freshness_attestation();
        self.max_attestation_owner_epoch = self
            .max_attestation_owner_epoch
            .max(att.owner_epoch)
            .max(state.owner_epoch());
        self.max_attestation_recovery_epoch = self
            .max_attestation_recovery_epoch
            .max(att.recovery_epoch)
            .max(state.recovery_epoch());
        self.min_sig_alg = Some(
            self.min_sig_alg
                .map_or(state.min_sig_alg(), |prev| prev.max(state.min_sig_alg())),
        );
        self.min_wrap_alg = Some(
            self.min_wrap_alg
                .map_or(state.min_wrap_alg(), |prev| prev.max(state.min_wrap_alg())),
        );
        self.revoked_pubkeys = state.revoked_pubkeys().clone();
        self.revoked_grants = state.revoked_grants().clone();
        let should_update_att = self.freshness_attestation.as_ref().is_none_or(|prev| {
            prev.owner_epoch < att.owner_epoch || prev.recovery_epoch < att.recovery_epoch
        });
        if should_update_att {
            self.freshness_attestation = Some(att.clone());
        }
    }

    /// Sets the live in-memory `GMK` (rejected while quarantined or pending deletion).
    pub fn set_gmk(&mut self, gmk: Gmk) -> Result<()> {
        if matches!(self.status, PenLifecycleStatus::Quarantined { .. }) {
            return Err(CliError::Config(
                "cannot load GMK into a Quarantined pen before RotateOwner recovery".to_string(),
            ));
        }
        if matches!(self.status, PenLifecycleStatus::PendingDelete { .. }) {
            return Err(CliError::Config(
                "cannot load GMK into a PendingDelete pen before CancelDelete".to_string(),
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

    /// Returns `true` iff this pen is currently in the PendingDelete grace window.
    pub fn is_pending_delete(&self) -> bool {
        matches!(self.status, PenLifecycleStatus::PendingDelete { .. })
    }

    /// Zeroes and drops any in-memory `GMK`, cached directory/host shares, and local auto-renew grants.
    /// Intentionally preserves `notified_member_devices` and `notified_member_devices_seeded` so
    /// devices added while `Frozen`/`Quarantined` are still detected and announced on recovery (`N4`).
    pub fn zeroize_gmk_and_caches(&mut self) {
        // Dropping `Gmk` executes its `ZeroizeOnDrop` implementation.
        let _ = self.gmk.take();
        self.directory = None;
        self.host_shares_pins.clear();
        self.cached_host_shares.clear();
        self.auto_renew_grants.clear();
    }

    /// Clears epoch-scoped host share pins, cached shares, and local publication seq on GMK/owner rotation.
    ///
    /// Intentionally preserves `pinned_share_hosts` and `orphaned_share_slugs` so pins for
    /// still-active hosts survive GMK rotations; call [`Self::reconcile_share_pins_with_state`]
    /// against verified Layer-0 state to move revoked/inactive host pins into
    /// `orphaned_share_slugs`.
    pub fn reset_host_shares_for_new_epoch(&mut self) {
        self.host_shares_pins.clear();
        self.cached_host_shares.clear();
        self.local_host_shares_seq = 0;
    }

    /// Reconciles `pinned_share_hosts` and `orphaned_share_slugs` against verified Layer-0
    /// `state` and any locally verified Owner-signed `DirectorySnapshot.shares`:
    ///
    /// - Step A: Moves every pin whose `host_pubkey` is no longer active in Layer-0
    ///   (`!state.is_host_active`) out of `pinned_share_hosts` and into `orphaned_share_slugs`,
    ///   preserving all pins pointing to still-active hosts (including across GMK rotations).
    /// - Step B: Applies valid Owner-signed `DirectorySnapshot.shares` assignments. Entries
    ///   targeting an active host update `pinned_share_hosts` and clear `orphaned_share_slugs`;
    ///   entries whose host is no longer active remain unpinned and marked orphaned so no other
    ///   host can hijack the slug via TOFU.
    pub fn reconcile_share_pins_with_state(&mut self, state: &AuthorityState) {
        let mut newly_orphaned = Vec::new();
        self.pinned_share_hosts.retain(|scope_key, pinned_pk| {
            if state.is_host_active(pinned_pk) {
                true
            } else {
                newly_orphaned.push(scope_key.clone());
                false
            }
        });
        for scope_key in newly_orphaned {
            self.orphaned_share_slugs.insert(scope_key);
        }

        if let Some(ref dir) = self.directory {
            for (share_key, def) in &dir.shares {
                let Ok(label) = hogman_dag::names::ShareLabel::new(&def.share_slug, &self.pen_slug)
                else {
                    continue;
                };
                if share_key.as_str() != label.as_label().as_str() {
                    continue;
                }
                let scope_key = canonical_share_scope_key(&def.share_slug);
                if state.is_host_active(&def.host_pubkey) {
                    self.pinned_share_hosts
                        .insert(scope_key.clone(), def.host_pubkey);
                    self.orphaned_share_slugs.remove(&scope_key);
                } else {
                    self.pinned_share_hosts.remove(&scope_key);
                    self.orphaned_share_slugs.insert(scope_key);
                }
            }
        }
    }

    /// Reconciles `pinned_stream_hosts` and `orphaned_stream_slugs` against verified Layer-0
    /// `state` (`#6354`): moves every pin whose `host_pubkey` fails `state.is_host_active`
    /// out of `pinned_stream_hosts` and into `orphaned_stream_slugs`, while preserving all
    /// still-active pins across GMK rotations.
    pub fn reconcile_stream_pins_with_state(&mut self, state: &AuthorityState) {
        let mut newly_orphaned = Vec::new();
        self.pinned_stream_hosts.retain(|slug, pinned_pk| {
            if state.is_host_active(pinned_pk) {
                true
            } else {
                newly_orphaned.push(slug.clone());
                false
            }
        });
        for slug in newly_orphaned {
            self.orphaned_stream_slugs.insert(slug);
        }
    }

    /// Upserts a local `0600` auto-renew grant record, replacing any prior grant for the same
    /// `(host_pubkey, scope)` or `grant_id`.
    pub fn record_auto_renew_grant(&mut self, record: AutoRenewGrantRecord) {
        self.auto_renew_grants.retain(|existing| {
            existing.grant_id != record.grant_id
                && !(existing.host_pubkey == record.host_pubkey && existing.scope == record.scope)
        });
        self.auto_renew_grants.push(record);
    }

    /// Appends an auto-renew audit entry, capping history to [`MAX_AUTO_RENEW_AUDIT_ENTRIES`].
    pub fn push_auto_renew_audit(&mut self, entry: AutoRenewAuditEntry) {
        self.auto_renew_audit.push(entry);
        if self.auto_renew_audit.len() > MAX_AUTO_RENEW_AUDIT_ENTRIES {
            let excess = self.auto_renew_audit.len() - MAX_AUTO_RENEW_AUDIT_ENTRIES;
            self.auto_renew_audit.drain(..excess);
        }
    }

    /// Removes all local auto-renew entries targeting `host_pubkey`.
    pub fn remove_auto_renew_for_host(&mut self, host_pubkey: &Ed25519PublicKey) {
        self.auto_renew_grants
            .retain(|g| g.host_pubkey != *host_pubkey);
    }

    /// Removes any local auto-renew entry matching `grant_id`.
    pub fn remove_auto_renew_for_grant(&mut self, grant_id: &GrantId) {
        self.auto_renew_grants.retain(|g| g.grant_id != *grant_id);
    }

    /// Enqueues a [`PendingNotice`] deduplicated by identity (`device_pubkey_hex` for
    /// `NewMemberDevice`, singleton for `HostingEnabled`) while bounding `pending_notices` to
    /// [`MAX_PENDING_NOTICES`] by folding excess `NewMemberDevice` entries into
    /// [`PendingNotice::NewMemberDeviceOverflow`] (never silently dropping a notice, `N4`).
    /// Returns `true` iff newly queued or folded.
    pub fn enqueue_pending_notice(&mut self, notice: PendingNotice) -> bool {
        match notice {
            PendingNotice::NewMemberDevice {
                ref device_pubkey_hex,
                ..
            } => {
                let already_present = self.pending_notices.iter().any(|existing| {
                    matches!(
                        existing,
                        PendingNotice::NewMemberDevice {
                            device_pubkey_hex: ex_pk,
                            ..
                        } if ex_pk == device_pubkey_hex
                    )
                });
                if already_present {
                    return false;
                }
                if self.pending_notices.len() < MAX_PENDING_NOTICES {
                    self.pending_notices.push(notice);
                    return true;
                }
                if let Some(PendingNotice::NewMemberDeviceOverflow { count }) = self
                    .pending_notices
                    .iter_mut()
                    .find(|n| matches!(n, PendingNotice::NewMemberDeviceOverflow { .. }))
                {
                    *count = count.saturating_add(1);
                    return true;
                }
                if let Some(pos) = self
                    .pending_notices
                    .iter()
                    .rposition(|n| matches!(n, PendingNotice::NewMemberDevice { .. }))
                {
                    self.pending_notices[pos] = PendingNotice::NewMemberDeviceOverflow { count: 2 };
                    return true;
                }
                self.pending_notices
                    .push(PendingNotice::NewMemberDeviceOverflow { count: 1 });
                true
            }
            PendingNotice::NewMemberDeviceOverflow { count } => {
                if count == 0 {
                    return false;
                }
                if let Some(PendingNotice::NewMemberDeviceOverflow { count: existing }) = self
                    .pending_notices
                    .iter_mut()
                    .find(|n| matches!(n, PendingNotice::NewMemberDeviceOverflow { .. }))
                {
                    *existing = existing.saturating_add(count);
                    return true;
                }
                if self.pending_notices.len() < MAX_PENDING_NOTICES {
                    self.pending_notices
                        .push(PendingNotice::NewMemberDeviceOverflow { count });
                    return true;
                }
                if let Some(pos) = self
                    .pending_notices
                    .iter()
                    .rposition(|n| matches!(n, PendingNotice::NewMemberDevice { .. }))
                {
                    self.pending_notices[pos] = PendingNotice::NewMemberDeviceOverflow {
                        count: count.saturating_add(1),
                    };
                    return true;
                }
                self.pending_notices
                    .push(PendingNotice::NewMemberDeviceOverflow { count });
                true
            }
            PendingNotice::HostingEnabled => {
                if self
                    .pending_notices
                    .iter()
                    .any(|existing| matches!(existing, PendingNotice::HostingEnabled))
                {
                    return false;
                }
                if self.pending_notices.len() >= MAX_PENDING_NOTICES
                    && let Some(pos) = self
                        .pending_notices
                        .iter()
                        .rposition(|n| matches!(n, PendingNotice::NewMemberDevice { .. }))
                {
                    self.pending_notices.remove(pos);
                    if let Some(PendingNotice::NewMemberDeviceOverflow { count }) = self
                        .pending_notices
                        .iter_mut()
                        .find(|n| matches!(n, PendingNotice::NewMemberDeviceOverflow { .. }))
                    {
                        *count = count.saturating_add(1);
                    } else if let Some(pos2) = self
                        .pending_notices
                        .iter()
                        .rposition(|n| matches!(n, PendingNotice::NewMemberDevice { .. }))
                    {
                        self.pending_notices[pos2] =
                            PendingNotice::NewMemberDeviceOverflow { count: 2 };
                    } else {
                        self.pending_notices
                            .push(PendingNotice::NewMemberDeviceOverflow { count: 1 });
                    }
                }
                self.pending_notices.push(PendingNotice::HostingEnabled);
                true
            }
        }
    }

    /// Prunes local `auto_renew_grants` against a verified Layer-0 [`AuthorityState`]:
    /// clears ALL grants if the pen is frozen or `owner_epoch` rotated, and removes any grant
    /// that was revoked or whose host is no longer active.
    pub fn prune_auto_renew_against_state(&mut self, state: &AuthorityState) {
        if state.is_frozen() || state.is_pending_delete() || state.owner_epoch() != self.owner_epoch
        {
            self.auto_renew_grants.clear();
            return;
        }
        self.auto_renew_grants.retain(|g| {
            if !state.is_host_active(&g.host_pubkey) {
                return false;
            }
            if state.revoked_grants().contains(&g.grant_id) {
                return false;
            }
            let Some(live) = state.active_grants().get(&g.grant_id) else {
                return false;
            };
            if !state.is_grant_valid(live) || live.host_pubkey != g.host_pubkey {
                return false;
            }
            true
        });
    }

    /// Prunes expired or malformed entries from `pending_restored_member_ids` at `now_unix`.
    /// Returns `true` iff any entries were removed.
    pub fn prune_expired_pending_restores(&mut self, now_unix: i64) -> bool {
        let before = self.pending_restored_member_ids.len();
        self.pending_restored_member_ids
            .retain(|_, pending| pending.is_active_at(now_unix));
        self.pending_restored_member_ids.len() != before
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
