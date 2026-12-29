//! Centralized keychain factory and compile-time custody split between hot daemon/device
//! secrets ([`HotKeychain`]) and cold pen-owner key custody ([`OwnerKeyVault`]) (`I-137`).
//!
//! Architecture contract:
//! - [`HotKeychain`] implements ONLY [`HotKeychainStore`] (strictly the 4 hot slots:
//!   `DeviceTransportMasterSeed`, `DeviceHybridKem`, `PenGmk`, `DoorHybridKem`). It has zero
//!   type-level access to `sk_owner`, `owner_dk`, or staged pending owner keys.
//! - [`OwnerKeyVault`] implements ONLY [`OwnerKeyVaultStore`]. It supports non-decrypting
//!   read-only inspection ([`OwnerKeyVaultStore::inspect_owner_state`]) for `status`/`doctor`/
//!   daemon snapshots and non-prompting unattended access
//!   ([`OwnerKeyVaultStore::try_load_unattended`]) for background daemon tasks.
//! - [`DeviceKeychains`] explicitly bundles both handles for interactive CLI / TUI owner flows.
//! - No production code outside `crate::state` constructs [`LocalFileKeychain`] directly or
//!   reads `<state_dir>/keys/` paths directly.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use zeroize::Zeroizing;
#[cfg(windows)]
use subtle::ConstantTimeEq;

#[cfg(any(windows, test))]
use hogman_dag::pobox::DoorOpenPayload;
#[cfg(any(windows, test))]
use hogman_dag::CanonicalCbor;
use hogman_dag::{
    Ed25519PublicKey, Ed25519SecretKey, GroupId, HybridKemKeyPair, compute_owner_ek_hash,
};

use crate::{CliError, Result};

use super::fs_security::{
    atomic_write_private, ensure_private_dir, read_private_file_bounded_readonly,
    wipe_and_remove_private_file,
};
use super::hgo1::{
    Hgo1BundleKind, Hgo1Header, UnlockedPendingOwnerKeys, parse_hgo1_header,
    unseal_active_hgo1_bundle, unseal_pending_hgo1_bundle,
};
#[cfg(any(windows, test))]
use super::pobox::StoredDoorSecret;
use super::storage::{LocalFileKeychain, MAX_KEYCHAIN_SECRET_FILE_BYTES};
use super::types::{
    HotKeySlot, HotKeychainStore, KeyKind, KeySyncPolicy, KeychainSlot, KeychainStore,
    OwnerKeySlot, decode_hybrid_kem_keypair, encode_hybrid_kem_keypair,
};

/// Magic prefix identifying an `HGO1` password-sealed owner vault bundle (Phase 1).
pub const HGO1_VAULT_MAGIC: &[u8; 4] = b"HGO1";

/// Magic prefix identifying a Windows DPAPI-protected hot key envelope (`I-137` Phase 2A).
pub const HGDP1_HOT_KEY_MAGIC: &[u8; 5] = b"HGDP1";

/// Canonical backend label for [`HotKeychain`] surfaced in `hogman status` and `hogman doctor`.
pub const fn hot_key_backend_name() -> &'static str {
    #[cfg(windows)]
    {
        "windows-dpapi"
    }
    #[cfg(not(windows))]
    {
        "local-file"
    }
}

/// Custody mode of a pen's active local owner signing key material.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OwnerCustodyKind {
    /// No local active owner key or sealed vault exists for this pen.
    #[default]
    Absent,
    /// Legacy/default `0600` plaintext owner key file (`owner-sk-<gid>.key`).
    PlaintextFile,
    /// Sealed `HGO1` owner vault bundle (`owner-vault-<gid>.key`).
    PasswordSealed,
}

impl OwnerCustodyKind {
    /// Canonical lowercase label for JSON status and `hogman doctor` output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::PlaintextFile => "plaintext-file",
            Self::PasswordSealed => "password-sealed",
        }
    }
}

/// Non-secret metadata for a staged `pending_owner_key` slot or sealed pending vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedOwnerKeySlotInfo {
    pub target_epoch: u64,
    pub pending_pk_owner: Option<Ed25519PublicKey>,
    pub sealed: bool,
}

/// Non-secret metadata for a staged `pending_owner_kem_key` slot or sealed pending vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedOwnerKemSlotInfo {
    pub target_epoch: u64,
    pub pending_owner_ek_hash: Option<[u8; 32]>,
    pub sealed: bool,
}

/// Read-only, non-secret inspection of a pen's active and staged owner key custody state.
///
/// Inspecting owner state NEVER returns secret key bytes and NEVER decrypts an `HGO1` sealed
/// vault, allowing `hogman daemon`, `hogman status`, `hogman doctor`, `hogman leave`, and
/// `hogman listen` to check ownership and staged recovery keys cleanly without prompting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerVaultInspection {
    pub custody: OwnerCustodyKind,
    pub active_pk_owner: Option<Ed25519PublicKey>,
    pub active_owner_ek_hash: Option<[u8; 32]>,
    pub active_error: Option<String>,
    pub staged_sk: Option<StagedOwnerKeySlotInfo>,
    pub staged_sk_error: Option<String>,
    pub staged_kem: Option<StagedOwnerKemSlotInfo>,
    pub staged_kem_error: Option<String>,
    pub sealed_pending_vault: bool,
    /// `true` when an active or pending sealed `HGO1` vault coexists on disk with leftover
    /// legacy plaintext owner key files (`owner-sk-*`, `owner-hybrid-kem-*`,
    /// `pending-owner-sk-*`, or `pending-owner-hybrid-kem-*`).
    pub leftover_plaintext_with_sealed_vault: bool,
}

impl OwnerVaultInspection {
    /// Returns `Ok(true)` iff local active owner key metadata matches `active_pk_owner`,
    /// `Ok(false)` when absent or retired, and `Err(msg)` fail-closed on unreadable/corrupt
    /// owner key files.
    pub fn matches_active_owner(
        &self,
        active_pk_owner: &Ed25519PublicKey,
    ) -> std::result::Result<bool, String> {
        if let Some(ref err) = self.active_error {
            return Err(err.clone());
        }
        Ok(self.active_pk_owner.as_ref() == Some(active_pk_owner))
    }

    /// Enforces the persisted `PenClientRecord::owner_vault_sealed` anti-downgrade guard
    /// (`Crypto P1-1`). Fails closed whenever local state expects a password-sealed owner
    /// vault yet only unencrypted plaintext owner key material is present on disk.
    pub fn verify_custody_consistency(
        &self,
        pen_slug: &str,
        rec_owner_vault_sealed: bool,
    ) -> Result<()> {
        if let Some(ref err) = self.active_error {
            return Err(CliError::Config(err.clone()));
        }
        let has_plaintext_without_sealed = self.custody == OwnerCustodyKind::PlaintextFile
            || (self.custody == OwnerCustodyKind::Absent
                && (self.active_owner_ek_hash.is_some()
                    || self.staged_sk.as_ref().is_some_and(|s| !s.sealed)
                    || self.staged_kem.as_ref().is_some_and(|s| !s.sealed)));
        if rec_owner_vault_sealed && has_plaintext_without_sealed {
            return Err(CliError::Config(format!(
                "owner vault anti-downgrade check failed for pen '{}': pen is marked password-sealed in local state, but only unencrypted plaintext owner key files exist on disk. Investigate local tampering, restore your sealed vault, or run 'hogman recover --pen {}' with your 24-word recovery phrase.",
                sanitize_err_display(pen_slug),
                sanitize_err_display(pen_slug),
            )));
        }
        Ok(())
    }

    /// Returns `true` when any staged `pending_owner_key` or sealed `pending-owner-vault` exists.
    pub fn has_staged_owner_signing_key(&self) -> bool {
        self.staged_sk.is_some() || self.sealed_pending_vault
    }

    /// Formats staged recovery key notes for `hogman status`, daemon Admin snapshots, and
    /// `hogman doctor` (when `pen_prefix` is `Some(slug)`).
    pub fn format_staged_recovery_notes(
        &self,
        current_owner_epoch: u64,
        pen_prefix: Option<&str>,
    ) -> Vec<String> {
        let mut notes = Vec::new();
        let push_note = |notes: &mut Vec<String>, label: &str, epoch: u64| match pen_prefix {
            Some(slug) => notes.push(format!(
                "{slug}: staged {label} for owner_epoch={epoch} (current={current_owner_epoch})"
            )),
            None => notes.push(format!(
                "{label} staged for owner_epoch={epoch} (current={current_owner_epoch})"
            )),
        };
        let push_err = |notes: &mut Vec<String>, err: &str| match pen_prefix {
            Some(slug) => notes.push(format!("{slug}: {err}")),
            None => notes.push(err.to_owned()),
        };

        if let Some(ref err) = self.staged_sk_error {
            push_err(&mut notes, err);
        } else if let Some(ref staged) = self.staged_sk {
            push_note(&mut notes, "pending_owner_key", staged.target_epoch);
        } else if self.sealed_pending_vault {
            match pen_prefix {
                Some(slug) => notes.push(format!(
                    "{slug}: sealed pending_owner_vault staged (current={current_owner_epoch})"
                )),
                None => notes.push(format!(
                    "pending_owner_vault staged (current={current_owner_epoch})"
                )),
            }
        }

        if let Some(ref err) = self.staged_kem_error {
            push_err(&mut notes, err);
        } else if let Some(ref staged) = self.staged_kem {
            push_note(&mut notes, "pending_owner_kem_key", staged.target_epoch);
        }

        notes
    }
}

/// Unlocked active pen-owner key material returned by [`OwnerKeyVaultStore::try_load_unattended`]
/// or [`OwnerKeyVault::unlock_active_vault`].
///
/// Always redacts key material in `Debug` output and relies on `Ed25519SecretKey` /
/// `HybridKemKeyPair` zeroization on drop.
#[derive(Clone)]
pub struct UnlockedOwnerKeys {
    pub sk_owner: Ed25519SecretKey,
    pub owner_kem: Option<HybridKemKeyPair>,
}

impl fmt::Debug for UnlockedOwnerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedOwnerKeys")
            .field("pk_owner", &self.sk_owner.public_key().to_hex())
            .field("sk_owner", &"[REDACTED]")
            .field("has_owner_kem", &self.owner_kem.is_some())
            .finish()
    }
}

/// Non-prompting outcome of [`OwnerKeyVaultStore::try_load_unattended`].
pub enum OwnerKeyAccess {
    /// No local active owner key exists for this pen.
    Absent,
    /// An active owner vault exists but requires interactive unlock (daemon MUST NOT prompt
    /// and MUST NOT prune tracked `auto_renew_grants`).
    Locked(Box<OwnerVaultInspection>),
    /// Active owner key material is available without interactive prompting.
    Unlocked(Box<UnlockedOwnerKeys>),
}

impl fmt::Debug for OwnerKeyAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => write!(f, "OwnerKeyAccess::Absent"),
            Self::Locked(info) => f.debug_tuple("OwnerKeyAccess::Locked").field(info).finish(),
            Self::Unlocked(keys) => f
                .debug_tuple("OwnerKeyAccess::Unlocked")
                .field(keys)
                .finish(),
        }
    }
}

/// Narrow custody interface restricted strictly to cold pen-owner key slots and vaults.
///
/// Disjoint from [`HotKeychainStore`] at compile time.
pub trait OwnerKeyVaultStore: fmt::Debug + Send + Sync {
    /// Reports the non-syncable device-local policy enforced by this backend.
    fn owner_sync_policy(&self) -> KeySyncPolicy {
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable
    }

    /// Inspects active and staged owner key state without decrypting sealed vaults or
    /// returning secret key bytes.
    fn inspect_owner_state(&self, group_id: GroupId) -> Result<OwnerVaultInspection>;

    /// Fast-path check for whether a sealed `pending-owner-vault-<gid>.key` bundle exists
    /// without touching active owner key slots (`G5`).
    fn has_sealed_pending_owner_vault(&self, _group_id: GroupId) -> Result<bool> {
        Ok(false)
    }

    /// Reads and validates ONLY the cleartext `HGO1` header of `pending-owner-vault-<gid>.key`
    /// without touching active owner key slots (`G5`) and without running Argon2id.
    fn inspect_sealed_pending_owner_vault(&self, _group_id: GroupId) -> Result<Option<Hgo1Header>> {
        Ok(None)
    }

    /// Wipes and deletes ONLY `pending-owner-vault-<gid>.key` (used by sync reconciliation
    /// when a staged sealed pending bundle is definitively stale/mismatched).
    fn delete_sealed_pending_owner_vault(&self, _group_id: GroupId) -> Result<()> {
        Ok(())
    }

    /// Atomically writes a validated active `HGO1` bundle to `owner-vault-<gid>.key`.
    fn write_sealed_active_owner_vault(
        &self,
        _group_id: GroupId,
        _sealed_bytes: &[u8],
    ) -> Result<()> {
        Err(CliError::Config(
            "owner vault backend does not support sealed HGO1 active bundles".to_owned(),
        ))
    }

    /// Atomically writes a validated pending `HGO1` bundle to `pending-owner-vault-<gid>.key`.
    fn write_sealed_pending_owner_vault(
        &self,
        _group_id: GroupId,
        _sealed_bytes: &[u8],
    ) -> Result<()> {
        Err(CliError::Config(
            "owner vault backend does not support sealed HGO1 pending bundles".to_owned(),
        ))
    }

    /// Wipes and deletes ONLY `owner-vault-<gid>.key`.
    fn delete_sealed_active_owner_vault(&self, _group_id: GroupId) -> Result<()> {
        Ok(())
    }

    /// Wipes legacy plaintext active + pending owner files for `group_id`, returning `true`
    /// if any leftover file existed.
    fn wipe_legacy_plaintext_owner_files(&self, _group_id: GroupId) -> Result<bool> {
        Ok(false)
    }

    /// Non-prompting load for unattended background daemon paths (`autorenew`, HTTP 403 sync
    /// fallback, `hostd init-config`). Returns [`OwnerKeyAccess::Locked`] instead of prompting
    /// whenever the active owner vault is sealed.
    fn try_load_unattended(&self, group_id: GroupId) -> Result<OwnerKeyAccess>;

    /// Stores raw secret bytes into an owner slot, failing closed unless `policy` is
    /// [`KeySyncPolicy::ThisDeviceOnlyNonSynchronizable`].
    fn store_owner_secret(
        &self,
        slot: &OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()>;

    /// Loads raw secret bytes from an owner slot wrapped in [`Zeroizing`].
    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>>;

    /// Deletes a single owner slot.
    fn delete_owner_secret(&self, slot: &OwnerKeySlot) -> Result<()>;

    /// Wipes and deletes ALL active, pending, and sealed owner key artifacts for `group_id`,
    /// attempting every artifact even if one fails and returning the first error encountered.
    fn delete_all_owner_keys_for_pen(&self, group_id: GroupId) -> Result<()> {
        let slots = [
            OwnerKeySlot::OwnerSigningKey(group_id),
            OwnerKeySlot::PendingOwnerSigningKey(group_id),
            OwnerKeySlot::OwnerHybridKem(group_id),
            OwnerKeySlot::PendingOwnerHybridKem(group_id),
        ];
        let mut first_err: Option<CliError> = None;
        for slot in &slots {
            if let Err(err) = self.delete_owner_secret(slot)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

/// Parses a `<state_dir>/keys/` filename into its exact [`HotKeySlot`], returning `None`
/// for non-hot files (such as owner keys/vaults) or malformed hex identifiers.
#[cfg(any(windows, test))]
pub(crate) fn parse_hot_key_slot_filename(file_name: &str) -> Option<HotKeySlot> {
    if file_name == "transport-master-seed.key" {
        return Some(HotKeySlot::DeviceTransportMasterSeed);
    }
    let stem = file_name.strip_suffix(".key")?;
    if let Some(hex_gid) = stem.strip_prefix("device-hybrid-kem-") {
        return GroupId::from_hex(hex_gid)
            .ok()
            .map(HotKeySlot::DeviceHybridKem);
    }
    if let Some(hex_gid) = stem.strip_prefix("pen-gmk-") {
        return GroupId::from_hex(hex_gid).ok().map(HotKeySlot::PenGmk);
    }
    if let Some(hex_did) = stem.strip_prefix("door-hybrid-kem-") {
        let bytes = hex::decode(hex_did).ok()?;
        let door_id: [u8; 16] = bytes.try_into().ok()?;
        return Some(HotKeySlot::DoorHybridKem(door_id));
    }
    None
}

/// Strictly validates that non-`HGDP1` raw bytes match the exact legacy plaintext encoding for
/// `slot` before permitting one-time Windows DPAPI migration or readonly legacy reads
/// (`#6075`, `#6078`).
///
/// Always rejects any payload starting with [`HGDP1_HOT_KEY_MAGIC`] (corrupt `HGDP1` envelopes
/// must fail closed and never fall through to legacy handling) and rejects wrong lengths,
/// all-zero 32-byte keys, invalid KEM keypairs, or malformed/mismatched door-secret CBOR.
#[cfg(any(windows, test))]
pub(crate) fn validate_legacy_hot_key_format(slot: &HotKeySlot, raw: &[u8]) -> Result<()> {
    let slot_id = slot.slot_id();
    if raw.starts_with(HGDP1_HOT_KEY_MAGIC) {
        return Err(CliError::Config(format!(
            "refusing legacy migration for hot key slot '{slot_id}': payload carries HGDP1 magic header"
        )));
    }
    match slot {
        HotKeySlot::DeviceTransportMasterSeed => {
            if raw.len() != 32 || !raw.iter().any(|&b| b != 0) {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': expected 32 non-zero bytes, got {} bytes",
                    raw.len()
                )));
            }
            Ok(())
        }
        HotKeySlot::PenGmk(_) => {
            if raw.len() != 32 || !raw.iter().any(|&b| b != 0) {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': expected 32 non-zero bytes, got {} bytes",
                    raw.len()
                )));
            }
            Ok(())
        }
        HotKeySlot::DeviceHybridKem(_) => {
            let kem = decode_hybrid_kem_keypair(raw).map_err(|err| {
                CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': invalid hybrid KEM keypair ({err})"
                ))
            })?;
            drop(kem);
            Ok(())
        }
        HotKeySlot::DoorHybridKem(expected_door_id) => {
            let secret = StoredDoorSecret::from_canonical_cbor(raw).map_err(|err| {
                CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': invalid canonical door secret CBOR ({err})"
                ))
            })?;
            if secret.door_id != *expected_door_id {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': door_id mismatch inside door secret"
                )));
            }
            if !secret.door_secret.as_bytes().iter().any(|&b| b != 0) {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': all-zero door_secret"
                )));
            }
            let kem = decode_hybrid_kem_keypair(&secret.door_dk).map_err(|err| {
                CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': invalid door hybrid KEM keypair ({err})"
                ))
            })?;
            drop(kem);
            let payload =
                DoorOpenPayload::from_canonical_cbor(&secret.door_open_payload_cbor).map_err(
                    |err| {
                        CliError::Config(format!(
                            "corrupt legacy hot key slot '{slot_id}': invalid DoorOpenPayload CBOR ({err})"
                        ))
                    },
                )?;
            if payload.door_id != *expected_door_id || payload.group_id != secret.group_id {
                return Err(CliError::Config(format!(
                    "corrupt legacy hot key slot '{slot_id}': DoorOpenPayload door_id/group_id mismatch"
                )));
            }
            drop(secret);
            Ok(())
        }
    }
}

/// Minimum age before an interrupted stray `atomic_write_private` temp file for a legacy
/// hot-key slot is eligible for cleanup during Windows migration (`60 s`), preventing any
/// concurrent writer's in-flight temp file from being deleted (`#6088`).
#[cfg(any(windows, test))]
pub(crate) const STRAY_SLOT_TEMP_MIN_AGE: Duration = Duration::from_secs(60);

/// Removes stray `atomic_write_private` temp files (`".<slot_id>.key.tmp-<hex>"`) left in
/// `keys_dir` by an interrupted earlier write/migration for `slot` (`#6078`, `#6088`) that are
/// at least [`STRAY_SLOT_TEMP_MIN_AGE`] (`60 s`) old, zero-wiping each regular file via
/// [`wipe_and_remove_private_file`] without touching any fresh temp file or other slot.
#[cfg(any(windows, test))]
pub(crate) fn cleanup_stray_slot_temp_files(keys_dir: &Path, slot: &HotKeySlot) -> Result<usize> {
    cleanup_stray_slot_temp_files_older_than(keys_dir, slot, STRAY_SLOT_TEMP_MIN_AGE)
}

/// Removes stray `atomic_write_private` temp files (`".<slot_id>.key.tmp-<hex>"`) for `slot`
/// whose `modified()` timestamp is at least `min_age` older than [`SystemTime::now()`].
///
/// Fails safe by skipping non-regular files, symlinks/reparse points, missing/unreadable
/// timestamps, future timestamps (clock skew), and files younger than `min_age`.
#[cfg(any(windows, test))]
pub(crate) fn cleanup_stray_slot_temp_files_older_than(
    keys_dir: &Path,
    slot: &HotKeySlot,
    min_age: Duration,
) -> Result<usize> {
    let meta = match std::fs::symlink_metadata(keys_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(CliError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory or symlink keys directory '{}'",
            keys_dir.display()
        )));
    }
    let prefix = format!(".{}.key.tmp-", slot.slot_id());
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in std::fs::read_dir(keys_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(&prefix) else {
            continue;
        };
        if suffix.is_empty()
            || suffix.len() > 64
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let path = entry.path();
        let entry_meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(CliError::Io(err)),
        };
        if entry_meta.file_type().is_symlink() || !entry_meta.file_type().is_file() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (entry_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
        }
        let Ok(modified) = entry_meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age < min_age {
            continue;
        }
        wipe_and_remove_private_file(&path)?;
        removed += 1;
    }
    Ok(removed)
}

/// Centralized production store for strictly hot daemon/device secrets.
///
/// Implements ONLY [`HotKeychainStore`] — never [`OwnerKeyVaultStore`] or [`KeychainStore`].
#[derive(Debug, Clone)]
pub struct HotKeychain {
    inner: LocalFileKeychain,
}

impl HotKeychain {
    /// Opens `<state_dir>/keys` (creating a `0700` private directory if needed) for hot keys.
    pub fn open(state_dir: &Path) -> Result<Self> {
        Ok(Self {
            inner: LocalFileKeychain::open(state_dir.join("keys"))?,
        })
    }

    /// Opens a read-only view of `<state_dir>/keys` for hot keys without creating directories.
    pub fn open_readonly(state_dir: &Path) -> Self {
        Self {
            inner: LocalFileKeychain::open_readonly(state_dir.join("keys")),
        }
    }

    /// Returns the active storage backend identifier (`"windows-dpapi"` on Windows,
    /// `"local-file"` elsewhere).
    pub const fn backend_name(&self) -> &'static str {
        hot_key_backend_name()
    }
}

impl HotKeychainStore for HotKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        #[cfg(not(windows))]
        {
            self.inner
                .store_secret(&slot.to_keychain_slot(), policy, secret)
        }
        #[cfg(windows)]
        {
            if policy != KeySyncPolicy::ThisDeviceOnlyNonSynchronizable {
                return Err(CliError::Config(
                    "refusing syncable keychain policy".to_owned(),
                ));
            }
            let slot_id = slot.slot_id();
            let entropy = hogman_win_proc::build_dpapi_entropy(
                super::hgo1::current_hgo1_env_tag(),
                &slot_id,
            )
            .map_err(|err| {
                CliError::Config(format!(
                    "failed building Windows DPAPI entropy for hot key slot '{slot_id}': {err}"
                ))
            })?;
            let ct = hogman_win_proc::dpapi_protect(secret, &entropy).map_err(|err| {
                CliError::Config(format!(
                    "failed protecting hot key slot '{slot_id}' with Windows DPAPI: {err}"
                ))
            })?;
            let total_len = HGDP1_HOT_KEY_MAGIC.len().saturating_add(ct.len());
            if total_len > MAX_KEYCHAIN_SECRET_FILE_BYTES {
                return Err(CliError::Config(format!(
                    "Windows DPAPI envelope for hot key slot '{slot_id}' ({total_len} bytes) exceeds {MAX_KEYCHAIN_SECRET_FILE_BYTES}-byte limit"
                )));
            }
            let mut framed = Vec::with_capacity(total_len);
            framed.extend_from_slice(HGDP1_HOT_KEY_MAGIC);
            framed.extend_from_slice(&ct);
            self.inner
                .store_secret(&slot.to_keychain_slot(), policy, &framed)
        }
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        #[cfg(not(windows))]
        {
            self.inner.load_secret(&slot.to_keychain_slot())
        }
        #[cfg(windows)]
        {
            let Some(raw) = self.inner.load_secret(&slot.to_keychain_slot())? else {
                return Ok(None);
            };
            let slot_id = slot.slot_id();
            if let Some(ct) = raw.strip_prefix(HGDP1_HOT_KEY_MAGIC) {
                // Corrupt/empty HGDP1 envelopes MUST ALWAYS fail closed — never fall through to
                // legacy plaintext migration!
                if ct.is_empty() {
                    return Err(CliError::Config(format!(
                        "corrupt Windows DPAPI hot key slot '{slot_id}': empty ciphertext payload"
                    )));
                }
                let entropy = hogman_win_proc::build_dpapi_entropy(
                    super::hgo1::current_hgo1_env_tag(),
                    &slot_id,
                )
                .map_err(|err| {
                    CliError::Config(format!(
                        "failed building Windows DPAPI entropy for hot key slot '{slot_id}': {err}"
                    ))
                })?;
                let plaintext = hogman_win_proc::dpapi_unprotect(ct, &entropy).map_err(|err| {
                    CliError::Config(format!(
                        "failed decrypting hot key slot '{slot_id}' with Windows DPAPI: {err}"
                    ))
                })?;
                return Ok(Some(plaintext));
            }

            // Strictly validate exact per-slot legacy raw format before allowing readonly load or
            // one-time migration (`#6075`, `#6078`). Any unrecognized/corrupt bytes fail closed.
            validate_legacy_hot_key_format(slot, &raw)?;

            if self.inner.is_readonly() {
                // Readonly HotKeychain: never mutate disk or touch temp files.
                return Ok(Some(raw));
            }

            // Crash-safe, lock-free one-time migration to Windows DPAPI (`HGDP1`):
            // discard any stray temp files from an interrupted earlier run, seal with DPAPI,
            // atomically replace `<slot_id>.key`, then re-read + decrypt + constant-time verify.
            cleanup_stray_slot_temp_files(self.inner.dir(), slot)?;

            let entropy = hogman_win_proc::build_dpapi_entropy(
                super::hgo1::current_hgo1_env_tag(),
                &slot_id,
            )
            .map_err(|err| {
                CliError::Config(format!(
                    "failed building Windows DPAPI entropy for hot key slot '{slot_id}': {err}"
                ))
            })?;
            let ct = hogman_win_proc::dpapi_protect(&raw, &entropy).map_err(|err| {
                CliError::Config(format!(
                    "failed protecting legacy hot key slot '{slot_id}' with Windows DPAPI during migration: {err}"
                ))
            })?;
            let total_len = HGDP1_HOT_KEY_MAGIC.len().saturating_add(ct.len());
            if total_len > MAX_KEYCHAIN_SECRET_FILE_BYTES {
                return Err(CliError::Config(format!(
                    "Windows DPAPI envelope for migrated hot key slot '{slot_id}' ({total_len} bytes) exceeds {MAX_KEYCHAIN_SECRET_FILE_BYTES}-byte limit"
                )));
            }
            let mut framed = Vec::with_capacity(total_len);
            framed.extend_from_slice(HGDP1_HOT_KEY_MAGIC);
            framed.extend_from_slice(&ct);

            self.inner.store_secret(
                &slot.to_keychain_slot(),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                &framed,
            )?;

            let reread = self
                .inner
                .load_secret(&slot.to_keychain_slot())?
                .ok_or_else(|| {
                    CliError::Config(format!(
                        "migrated Windows DPAPI hot key slot '{slot_id}' disappeared on verification re-read"
                    ))
                })?;
            let reread_ct = reread.strip_prefix(HGDP1_HOT_KEY_MAGIC).ok_or_else(|| {
                CliError::Config(format!(
                    "migrated Windows DPAPI hot key slot '{slot_id}' missing HGDP1 header on verification re-read"
                ))
            })?;
            if reread_ct.is_empty() {
                return Err(CliError::Config(format!(
                    "migrated Windows DPAPI hot key slot '{slot_id}' had empty ciphertext on verification re-read"
                )));
            }
            let verified_plaintext =
                hogman_win_proc::dpapi_unprotect(reread_ct, &entropy).map_err(|err| {
                    CliError::Config(format!(
                        "failed verifying migrated Windows DPAPI hot key slot '{slot_id}': {err}"
                    ))
                })?;
            let matches = verified_plaintext.len() == raw.len()
                && bool::from(verified_plaintext.as_slice().ct_eq(raw.as_slice()));
            drop(raw);
            if !matches {
                return Err(CliError::Config(format!(
                    "migrated Windows DPAPI hot key slot '{slot_id}' failed byte-for-byte verification"
                )));
            }
            tracing::info!(
                slot_id = %slot_id,
                "migrated legacy Windows hot key slot to DPAPI (HGDP1)"
            );
            Ok(Some(verified_plaintext))
        }
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.inner.delete_secret(&slot.to_keychain_slot())
    }
}

/// Centralized production store for cold pen-owner key material and sealed `HGO1` vaults.
///
/// Implements ONLY [`OwnerKeyVaultStore`] — never [`HotKeychainStore`] or [`KeychainStore`].
#[derive(Debug, Clone)]
pub struct OwnerKeyVault {
    dir: PathBuf,
    inner: LocalFileKeychain,
}

impl OwnerKeyVault {
    /// Opens `<state_dir>/keys` (creating a `0700` private directory if needed) for owner custody.
    pub fn open(state_dir: &Path) -> Result<Self> {
        let dir = state_dir.join("keys");
        ensure_private_dir(&dir)?;
        Ok(Self {
            inner: LocalFileKeychain::open_readonly(dir.clone()),
            dir,
        })
    }

    /// Opens a read-only view of `<state_dir>/keys` for owner custody without creating directories.
    pub fn open_readonly(state_dir: &Path) -> Self {
        let dir = state_dir.join("keys");
        Self {
            inner: LocalFileKeychain::open_readonly(dir.clone()),
            dir,
        }
    }

    /// Canonical path for the Phase 1 active `HGO1` sealed owner vault bundle.
    pub(crate) fn active_vault_path(&self, group_id: GroupId) -> PathBuf {
        self.dir.join(format!("owner-vault-{}.key", group_id.to_hex()))
    }

    /// Canonical path for the Phase 1 staged `HGO1` pending owner vault bundle.
    pub(crate) fn pending_vault_path(&self, group_id: GroupId) -> PathBuf {
        self.dir
            .join(format!("pending-owner-vault-{}.key", group_id.to_hex()))
    }

    fn legacy_slot_path(&self, slot: &OwnerKeySlot) -> PathBuf {
        self.dir.join(format!("{}.key", slot.slot_id()))
    }

    fn entry_exists_no_follow(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }

    /// Returns the underlying `<state_dir>/keys` directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Reads raw bytes of the active sealed `HGO1` vault bundle (`owner-vault-<gid>.key`).
    pub fn read_sealed_active_vault_bytes(
        &self,
        group_id: GroupId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        read_private_file_bounded_readonly(
            &self.active_vault_path(group_id),
            MAX_KEYCHAIN_SECRET_FILE_BYTES,
        )
    }

    /// Reads raw bytes of the staged sealed pending `HGO1` vault bundle
    /// (`pending-owner-vault-<gid>.key`).
    pub fn read_sealed_pending_vault_bytes(
        &self,
        group_id: GroupId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        read_private_file_bounded_readonly(
            &self.pending_vault_path(group_id),
            MAX_KEYCHAIN_SECRET_FILE_BYTES,
        )
    }

    /// Atomically writes a validated active `HGO1` bundle to `owner-vault-<gid>.key`.
    pub fn write_sealed_active_vault(&self, group_id: GroupId, sealed_bytes: &[u8]) -> Result<()> {
        let hdr = parse_hgo1_header(sealed_bytes)?;
        if hdr.bundle_kind != Hgo1BundleKind::Active {
            return Err(CliError::Config(
                "refusing to write non-Active HGO1 bundle into owner-vault".to_owned(),
            ));
        }
        ensure_private_dir(&self.dir)?;
        atomic_write_private(&self.active_vault_path(group_id), sealed_bytes)
    }

    /// Atomically writes a validated pending `HGO1` bundle to `pending-owner-vault-<gid>.key`.
    pub fn write_sealed_pending_vault(&self, group_id: GroupId, sealed_bytes: &[u8]) -> Result<()> {
        let hdr = parse_hgo1_header(sealed_bytes)?;
        if hdr.bundle_kind != Hgo1BundleKind::Pending {
            return Err(CliError::Config(
                "refusing to write non-Pending HGO1 bundle into pending-owner-vault".to_owned(),
            ));
        }
        ensure_private_dir(&self.dir)?;
        atomic_write_private(&self.pending_vault_path(group_id), sealed_bytes)
    }

    /// Unlocks the active `HGO1` vault bundle for `group_id` with `password`.
    pub fn unlock_active_vault(
        &self,
        group_id: GroupId,
        password: &str,
    ) -> Result<Option<UnlockedOwnerKeys>> {
        let Some(bytes) = self.read_sealed_active_vault_bytes(group_id)? else {
            return Ok(None);
        };
        Ok(Some(unseal_active_hgo1_bundle(group_id, &bytes, password)?))
    }

    /// Unlocks the staged pending `HGO1` vault bundle for `group_id` with `password`.
    pub fn unlock_pending_vault(
        &self,
        group_id: GroupId,
        password: &str,
    ) -> Result<Option<UnlockedPendingOwnerKeys>> {
        let Some(bytes) = self.read_sealed_pending_vault_bytes(group_id)? else {
            return Ok(None);
        };
        Ok(Some(unseal_pending_hgo1_bundle(
            group_id, &bytes, password,
        )?))
    }

    /// Wipes and deletes `owner-vault-<gid>.key`.
    pub fn delete_sealed_active_vault(&self, group_id: GroupId) -> Result<()> {
        wipe_and_remove_private_file(&self.active_vault_path(group_id))
    }

    /// Wipes and deletes `pending-owner-vault-<gid>.key`.
    pub fn delete_sealed_pending_vault(&self, group_id: GroupId) -> Result<()> {
        wipe_and_remove_private_file(&self.pending_vault_path(group_id))
    }

    /// Wipes and removes legacy plaintext active owner key files (`owner-sk-<gid>.key` and
    /// `owner-hybrid-kem-<gid>.key`), returning `true` if any leftover file existed.
    pub fn wipe_legacy_plaintext_active_owner_files(&self, group_id: GroupId) -> Result<bool> {
        let sk_path = self.legacy_slot_path(&OwnerKeySlot::OwnerSigningKey(group_id));
        let kem_path = self.legacy_slot_path(&OwnerKeySlot::OwnerHybridKem(group_id));
        let had_any =
            Self::entry_exists_no_follow(&sk_path) || Self::entry_exists_no_follow(&kem_path);
        let mut first_err: Option<CliError> = None;
        for path in [sk_path, kem_path] {
            if let Err(err) = wipe_and_remove_private_file(&path)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(had_any)
    }

    /// Wipes and removes legacy plaintext pending owner key files (`pending-owner-sk-<gid>.key`
    /// and `pending-owner-hybrid-kem-<gid>.key`), returning `true` if any leftover file existed.
    pub fn wipe_legacy_plaintext_pending_owner_files(&self, group_id: GroupId) -> Result<bool> {
        let sk_path = self.legacy_slot_path(&OwnerKeySlot::PendingOwnerSigningKey(group_id));
        let kem_path = self.legacy_slot_path(&OwnerKeySlot::PendingOwnerHybridKem(group_id));
        let had_any =
            Self::entry_exists_no_follow(&sk_path) || Self::entry_exists_no_follow(&kem_path);
        let mut first_err: Option<CliError> = None;
        for path in [sk_path, kem_path] {
            if let Err(err) = wipe_and_remove_private_file(&path)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(had_any)
    }

    /// Loads strictly legacy plaintext active owner keys (`owner-sk` + optional
    /// `owner-hybrid-kem`) directly without touching sealed `HGO1` vaults.
    pub fn load_plaintext_active_owner_keys(
        &self,
        group_id: GroupId,
    ) -> Result<Option<UnlockedOwnerKeys>> {
        let Some(raw_sk) = self
            .inner
            .load_secret(&OwnerKeySlot::OwnerSigningKey(group_id).to_keychain_slot())?
        else {
            return Ok(None);
        };
        let arr: [u8; 32] = raw_sk
            .as_slice()
            .try_into()
            .map_err(|_| CliError::Config("corrupt owner key length in local keychain".to_owned()))?;
        let sk_owner = Ed25519SecretKey::from_bytes(arr);
        let owner_kem = match self
            .inner
            .load_secret(&OwnerKeySlot::OwnerHybridKem(group_id).to_keychain_slot())?
        {
            Some(raw_kem) => Some(decode_hybrid_kem_keypair(&raw_kem)?),
            None => None,
        };
        Ok(Some(UnlockedOwnerKeys {
            sk_owner,
            owner_kem,
        }))
    }

    /// Explicitly writes active owner keys into legacy plaintext files (used ONLY by
    /// `hogman key unlock-to-file --i-understand-same-uid-risk` before wiping the sealed vault).
    pub fn write_plaintext_active_owner_keys(
        &self,
        group_id: GroupId,
        keys: &UnlockedOwnerKeys,
    ) -> Result<()> {
        ensure_private_dir(&self.dir)?;
        self.inner.store_secret(
            &OwnerKeySlot::OwnerSigningKey(group_id).to_keychain_slot(),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            keys.sk_owner.as_bytes(),
        )?;
        match keys.owner_kem {
            Some(ref kem) => {
                let encoded = encode_hybrid_kem_keypair(kem)?;
                self.inner.store_secret(
                    &OwnerKeySlot::OwnerHybridKem(group_id).to_keychain_slot(),
                    KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                    &encoded,
                )?;
            }
            None => {
                let _ = self
                    .inner
                    .delete_secret(&OwnerKeySlot::OwnerHybridKem(group_id).to_keychain_slot());
            }
        }
        Ok(())
    }

    /// Discovers 64-hex `GroupId`s owned by this machine by scanning `<state_dir>/keys/`
    /// filenames (`owner-sk-<64-hex>.key` and `owner-vault-<64-hex>.key`) without reading any
    /// secret bytes or following symlinks.
    pub fn discover_owned_group_ids(state_dir: &Path) -> BTreeSet<String> {
        let mut owned_gids = BTreeSet::new();
        let keys_dir = state_dir.join("keys");
        let Ok(meta) = std::fs::symlink_metadata(&keys_dir) else {
            return owned_gids;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return owned_gids;
        }
        let Ok(entries) = std::fs::read_dir(&keys_dir) else {
            return owned_gids;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let hex_opt = name_str
                .strip_prefix("owner-sk-")
                .or_else(|| name_str.strip_prefix("owner-vault-"))
                .and_then(|rest| rest.strip_suffix(".key"));
            if let Some(hex_gid) = hex_opt
                && hex_gid.len() == 64
                && hex_gid.bytes().all(|b| b.is_ascii_hexdigit())
            {
                owned_gids.insert(hex_gid.to_ascii_lowercase());
            }
        }
        owned_gids
    }
}

/// Backend-agnostic, non-decrypting check via [`OwnerKeyVaultStore::inspect_owner_state`]
/// returning `true` when `owner_store` holds any local owner custody (an `HGO1` sealed owner
/// vault, an unsealed plaintext owner key, a staged pending owner key/vault, or an
/// unreadable/corrupt owner-custody record) for `group_id`.
///
/// Strictly non-decrypting: NEVER unlocks the vault or accesses `sk_owner` bytes (`#5608`).
/// Fails closed (`true`) if inspection itself returns an error or reports any active/staged
/// inspection error so a corrupt or unreadable vault never bypasses owner-device gates.
pub fn owner_store_has_local_custody(
    owner_store: &dyn OwnerKeyVaultStore,
    group_id: &GroupId,
) -> bool {
    match owner_store.inspect_owner_state(*group_id) {
        Ok(info) => {
            info.custody != OwnerCustodyKind::Absent
                || info.active_error.is_some()
                || info.has_staged_owner_signing_key()
                || info.staged_sk_error.is_some()
                || info.staged_kem.is_some()
                || info.staged_kem_error.is_some()
        }
        Err(_) => true,
    }
}

/// Checks via non-decrypting [`OwnerKeyVaultStore::inspect_owner_state`] whether this device
/// holds local owner custody for `group_id` under `state_dir`.
///
/// Delegates through `open_owner_vault_readonly(state_dir)` + [`owner_store_has_local_custody`]
/// instead of hard-coding `keys/` filenames so future storage backends (e.g., OS keychain)
/// automatically honor the owner-device `accept_incoming_sends` warning/elevation gate without
/// decrypting `sk_owner` (`#5608`, `@swinherd` `#6272` Must-Fix #1 / `#6294` Nit 2).
pub fn pen_has_local_owner_custody(state_dir: &Path, group_id: &GroupId) -> bool {
    let vault = open_owner_vault_readonly(state_dir);
    owner_store_has_local_custody(&vault, group_id)
}

fn sanitize_err_display(raw: &str) -> String {
    crate::cli::sanitize_cli_display(raw)
}

impl OwnerKeyVaultStore for OwnerKeyVault {
    fn inspect_owner_state(&self, group_id: GroupId) -> Result<OwnerVaultInspection> {
        let mut info = OwnerVaultInspection::default();

        // 1. Check active sealed HGO1 vault bundle first (zero secret decryption).
        let active_vault_path = self.active_vault_path(group_id);
        match read_private_file_bounded_readonly(&active_vault_path, MAX_KEYCHAIN_SECRET_FILE_BYTES)
        {
            Ok(Some(bytes)) => {
                info.custody = OwnerCustodyKind::PasswordSealed;
                match parse_hgo1_header(&bytes) {
                    Ok(hdr) if hdr.bundle_kind == Hgo1BundleKind::Active => {
                        info.active_pk_owner = hdr.public_meta.pk_owner;
                        info.active_owner_ek_hash = hdr.public_meta.owner_ek_hash;
                    }
                    Ok(hdr) => {
                        info.active_error = Some(format!(
                            "owner key file '{}' has wrong HGO1 bundle_kind ({:?}; expected Active)",
                            sanitize_err_display(&active_vault_path.display().to_string()),
                            hdr.bundle_kind
                        ));
                    }
                    Err(err) => {
                        info.active_error = Some(format!(
                            "owner key file '{}' is corrupt or invalid HGO1 vault ({})",
                            sanitize_err_display(&active_vault_path.display().to_string()),
                            sanitize_err_display(&err.to_string())
                        ));
                    }
                }
                if Self::entry_exists_no_follow(
                    &self.legacy_slot_path(&OwnerKeySlot::OwnerSigningKey(group_id)),
                ) || Self::entry_exists_no_follow(
                    &self.legacy_slot_path(&OwnerKeySlot::OwnerHybridKem(group_id)),
                ) {
                    info.leftover_plaintext_with_sealed_vault = true;
                }
            }
            Ok(None) => {
                // Fall back to plaintext owner-sk-<gid>.key inspection.
                let sk_path = self.legacy_slot_path(&OwnerKeySlot::OwnerSigningKey(group_id));
                match read_private_file_bounded_readonly(&sk_path, MAX_KEYCHAIN_SECRET_FILE_BYTES) {
                    Ok(Some(bytes)) => {
                        info.custody = OwnerCustodyKind::PlaintextFile;
                        match <[u8; 32]>::try_from(bytes.as_slice()).map(Zeroizing::new) {
                            Ok(arr) => {
                                let sk = Ed25519SecretKey::from_bytes(*arr);
                                info.active_pk_owner = Some(sk.public_key());
                            }
                            Err(_) => {
                                info.active_error = Some(format!(
                                    "owner key file '{}' is corrupt or truncated (expected 32 bytes, got {})",
                                    sanitize_err_display(&sk_path.display().to_string()),
                                    bytes.len()
                                ));
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        info.active_error = Some(format!(
                            "owner key file '{}' could not be read safely ({})",
                            sanitize_err_display(&sk_path.display().to_string()),
                            sanitize_err_display(&err.to_string())
                        ));
                    }
                }

                // Best-effort inspect active plaintext owner hybrid KEM public hash (no secret leak).
                let kem_path = self.legacy_slot_path(&OwnerKeySlot::OwnerHybridKem(group_id));
                if let Ok(Some(bytes)) =
                    read_private_file_bounded_readonly(&kem_path, MAX_KEYCHAIN_SECRET_FILE_BYTES)
                    && let Ok(kem) = decode_hybrid_kem_keypair(&bytes)
                    && let Ok(ek) = kem.public_key()
                    && let Ok(hash) = compute_owner_ek_hash(&ek)
                {
                    info.active_owner_ek_hash = Some(hash);
                }
            }
            Err(err) => {
                info.custody = OwnerCustodyKind::PasswordSealed;
                info.active_error = Some(format!(
                    "owner key file '{}' could not be read safely ({})",
                    sanitize_err_display(&active_vault_path.display().to_string()),
                    sanitize_err_display(&err.to_string())
                ));
            }
        }

        // 2. Check staged sealed pending-owner-vault bundle first (zero secret decryption).
        let pending_vault_path = self.pending_vault_path(group_id);
        match read_private_file_bounded_readonly(
            &pending_vault_path,
            MAX_KEYCHAIN_SECRET_FILE_BYTES,
        ) {
            Ok(Some(bytes)) => {
                info.sealed_pending_vault = true;
                match parse_hgo1_header(&bytes) {
                    Ok(hdr) if hdr.bundle_kind == Hgo1BundleKind::Pending => {
                        let target_epoch = hdr.public_meta.staged_epoch.unwrap_or(0);
                        if hdr.public_meta.pk_owner.is_some() {
                            info.staged_sk = Some(StagedOwnerKeySlotInfo {
                                target_epoch,
                                pending_pk_owner: hdr.public_meta.pk_owner,
                                sealed: true,
                            });
                        }
                        if hdr.public_meta.owner_ek_hash.is_some() {
                            info.staged_kem = Some(StagedOwnerKemSlotInfo {
                                target_epoch,
                                pending_owner_ek_hash: hdr.public_meta.owner_ek_hash,
                                sealed: true,
                            });
                        }
                    }
                    Ok(hdr) => {
                        info.staged_sk_error = Some(format!(
                            "pending_owner_vault file has wrong HGO1 bundle_kind ({:?}; expected Pending)",
                            hdr.bundle_kind
                        ));
                    }
                    Err(err) => {
                        info.staged_sk_error = Some(format!(
                            "pending_owner_vault file is corrupt or invalid HGO1 vault ({})",
                            sanitize_err_display(&err.to_string())
                        ));
                    }
                }
                if Self::entry_exists_no_follow(
                    &self.legacy_slot_path(&OwnerKeySlot::PendingOwnerSigningKey(group_id)),
                ) || Self::entry_exists_no_follow(
                    &self.legacy_slot_path(&OwnerKeySlot::PendingOwnerHybridKem(group_id)),
                ) {
                    info.leftover_plaintext_with_sealed_vault = true;
                }
            }
            Ok(None) => {
                // 3. Inspect legacy plaintext staged pending_owner_key.
                let pending_sk_path =
                    self.legacy_slot_path(&OwnerKeySlot::PendingOwnerSigningKey(group_id));
                match read_private_file_bounded_readonly(
                    &pending_sk_path,
                    MAX_KEYCHAIN_SECRET_FILE_BYTES,
                ) {
                    Ok(None) => {}
                    Ok(Some(bytes)) => match bytes.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok())
                    {
                        Some(epoch_arr) => {
                            let target_epoch = u64::from_be_bytes(epoch_arr);
                            let pending_pk_owner = bytes
                                .get(8..40)
                                .and_then(|s| <[u8; 32]>::try_from(s).ok())
                                .map(Zeroizing::new)
                                .filter(|_| bytes.len() == 40)
                                .map(|arr| Ed25519SecretKey::from_bytes(*arr).public_key());
                            info.staged_sk = Some(StagedOwnerKeySlotInfo {
                                target_epoch,
                                pending_pk_owner,
                                sealed: false,
                            });
                        }
                        None => {
                            info.staged_sk_error = Some(format!(
                                "pending_owner_key file is corrupt or truncated (expected >= 8 bytes, got {})",
                                bytes.len()
                            ));
                        }
                    },
                    Err(err) => {
                        info.staged_sk_error = Some(format!(
                            "pending_owner_key file could not be read safely ({})",
                            sanitize_err_display(&err.to_string())
                        ));
                    }
                }

                // 4. Inspect legacy plaintext staged pending_owner_kem_key.
                let pending_kem_path =
                    self.legacy_slot_path(&OwnerKeySlot::PendingOwnerHybridKem(group_id));
                match read_private_file_bounded_readonly(
                    &pending_kem_path,
                    MAX_KEYCHAIN_SECRET_FILE_BYTES,
                ) {
                    Ok(None) => {}
                    Ok(Some(bytes)) => match bytes.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok())
                    {
                        Some(epoch_arr) => {
                            let target_epoch = u64::from_be_bytes(epoch_arr);
                            let pending_owner_ek_hash = decode_hybrid_kem_keypair(&bytes[8..])
                                .ok()
                                .and_then(|kem| kem.public_key().ok())
                                .and_then(|ek| compute_owner_ek_hash(&ek).ok());
                            info.staged_kem = Some(StagedOwnerKemSlotInfo {
                                target_epoch,
                                pending_owner_ek_hash,
                                sealed: false,
                            });
                        }
                        None => {
                            info.staged_kem_error = Some(format!(
                                "pending_owner_kem_key file is corrupt or truncated (expected >= 8 bytes, got {})",
                                bytes.len()
                            ));
                        }
                    },
                    Err(err) => {
                        info.staged_kem_error = Some(format!(
                            "pending_owner_kem_key file could not be read safely ({})",
                            sanitize_err_display(&err.to_string())
                        ));
                    }
                }
            }
            Err(err) => {
                info.sealed_pending_vault = true;
                info.staged_sk_error = Some(format!(
                    "pending_owner_vault file could not be read safely ({})",
                    sanitize_err_display(&err.to_string())
                ));
            }
        }

        Ok(info)
    }

    fn has_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<bool> {
        let pending_vault_path = self.pending_vault_path(group_id);
        match read_private_file_bounded_readonly(
            &pending_vault_path,
            MAX_KEYCHAIN_SECRET_FILE_BYTES,
        ) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn inspect_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<Option<Hgo1Header>> {
        let Some(bytes) = self.read_sealed_pending_vault_bytes(group_id)? else {
            return Ok(None);
        };
        let hdr = parse_hgo1_header(&bytes)?;
        if hdr.bundle_kind != Hgo1BundleKind::Pending {
            return Err(CliError::Config(format!(
                "pending-owner-vault has unexpected HGO1 bundle_kind {:?}",
                hdr.bundle_kind
            )));
        }
        Ok(Some(hdr))
    }

    fn delete_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<()> {
        self.delete_sealed_pending_vault(group_id)
    }

    fn write_sealed_active_owner_vault(
        &self,
        group_id: GroupId,
        sealed_bytes: &[u8],
    ) -> Result<()> {
        self.write_sealed_active_vault(group_id, sealed_bytes)
    }

    fn write_sealed_pending_owner_vault(
        &self,
        group_id: GroupId,
        sealed_bytes: &[u8],
    ) -> Result<()> {
        self.write_sealed_pending_vault(group_id, sealed_bytes)
    }

    fn delete_sealed_active_owner_vault(&self, group_id: GroupId) -> Result<()> {
        self.delete_sealed_active_vault(group_id)
    }

    fn wipe_legacy_plaintext_owner_files(&self, group_id: GroupId) -> Result<bool> {
        let active = self.wipe_legacy_plaintext_active_owner_files(group_id)?;
        let pending = self.wipe_legacy_plaintext_pending_owner_files(group_id)?;
        Ok(active || pending)
    }

    fn try_load_unattended(&self, group_id: GroupId) -> Result<OwnerKeyAccess> {
        let active_vault_path = self.active_vault_path(group_id);
        match read_private_file_bounded_readonly(&active_vault_path, MAX_KEYCHAIN_SECRET_FILE_BYTES)
        {
            Ok(Some(_)) => {
                let info = self.inspect_owner_state(group_id)?;
                return Ok(OwnerKeyAccess::Locked(Box::new(info)));
            }
            Ok(None) => {}
            Err(err) => return Err(err),
        }
        try_load_unattended_from_owner_slots(self, group_id)
    }

    fn store_owner_secret(
        &self,
        slot: &OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        match slot {
            OwnerKeySlot::OwnerSigningKey(gid) | OwnerKeySlot::OwnerHybridKem(gid) => {
                if Self::entry_exists_no_follow(&self.active_vault_path(*gid)) {
                    return Err(CliError::Config(
                        "refusing to write plaintext active owner slot while a sealed HGO1 owner vault exists for this pen"
                            .to_owned(),
                    ));
                }
            }
            OwnerKeySlot::PendingOwnerSigningKey(gid)
            | OwnerKeySlot::PendingOwnerHybridKem(gid) => {
                if Self::entry_exists_no_follow(&self.pending_vault_path(*gid)) {
                    return Err(CliError::Config(
                        "refusing to write plaintext pending owner slot while a sealed HGO1 pending owner vault exists for this pen"
                            .to_owned(),
                    ));
                }
            }
        }
        self.inner
            .store_secret(&slot.to_keychain_slot(), policy, secret)
    }

    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match slot {
            OwnerKeySlot::OwnerSigningKey(gid) | OwnerKeySlot::OwnerHybridKem(gid) => {
                if Self::entry_exists_no_follow(&self.active_vault_path(*gid)) {
                    return Err(CliError::OwnerVaultLocked { group_id: *gid });
                }
            }
            OwnerKeySlot::PendingOwnerSigningKey(gid)
            | OwnerKeySlot::PendingOwnerHybridKem(gid) => {
                if Self::entry_exists_no_follow(&self.pending_vault_path(*gid)) {
                    return Err(CliError::OwnerVaultLocked { group_id: *gid });
                }
            }
        }
        self.inner.load_secret(&slot.to_keychain_slot())
    }

    fn delete_owner_secret(&self, slot: &OwnerKeySlot) -> Result<()> {
        self.inner.delete_secret(&slot.to_keychain_slot())
    }

    fn delete_all_owner_keys_for_pen(&self, group_id: GroupId) -> Result<()> {
        let mut first_err: Option<CliError> = None;
        let slots = [
            OwnerKeySlot::OwnerSigningKey(group_id),
            OwnerKeySlot::PendingOwnerSigningKey(group_id),
            OwnerKeySlot::OwnerHybridKem(group_id),
            OwnerKeySlot::PendingOwnerHybridKem(group_id),
        ];
        for slot in &slots {
            if let Err(err) = self.delete_owner_secret(slot)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        for vault_path in [
            self.active_vault_path(group_id),
            self.pending_vault_path(group_id),
        ] {
            if let Err(err) = wipe_and_remove_private_file(&vault_path)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

/// Shared helper implementing [`OwnerKeyVaultStore::inspect_owner_state`] over slot-backed stores
/// (such as [`crate::state::InMemoryKeychain`] and [`LocalFileKeychain`] in tests).
pub(crate) fn inspect_owner_state_from_owner_slots<S: OwnerKeyVaultStore + ?Sized>(
    store: &S,
    group_id: GroupId,
) -> Result<OwnerVaultInspection> {
    let mut info = OwnerVaultInspection::default();

    match store.load_owner_secret(&OwnerKeySlot::OwnerSigningKey(group_id)) {
        Ok(Some(bytes)) => {
            info.custody = OwnerCustodyKind::PlaintextFile;
            match <[u8; 32]>::try_from(bytes.as_slice()).map(Zeroizing::new) {
                Ok(arr) => {
                    let sk = Ed25519SecretKey::from_bytes(*arr);
                    info.active_pk_owner = Some(sk.public_key());
                }
                Err(_) => {
                    info.active_error = Some(format!(
                        "owner key file is corrupt or truncated (expected 32 bytes, got {})",
                        bytes.len()
                    ));
                }
            }
        }
        Ok(None) => {}
        Err(err) => {
            info.active_error = Some(format!(
                "owner key file could not be read safely ({})",
                sanitize_err_display(&err.to_string())
            ));
        }
    }

    if let Ok(Some(bytes)) = store.load_owner_secret(&OwnerKeySlot::OwnerHybridKem(group_id))
        && let Ok(kem) = decode_hybrid_kem_keypair(&bytes)
        && let Ok(ek) = kem.public_key()
        && let Ok(hash) = compute_owner_ek_hash(&ek)
    {
        info.active_owner_ek_hash = Some(hash);
    }

    match store.load_owner_secret(&OwnerKeySlot::PendingOwnerSigningKey(group_id)) {
        Ok(None) => {}
        Ok(Some(bytes)) => match bytes.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()) {
            Some(epoch_arr) => {
                let target_epoch = u64::from_be_bytes(epoch_arr);
                let pending_pk_owner = bytes
                    .get(8..40)
                    .and_then(|s| <[u8; 32]>::try_from(s).ok())
                    .map(Zeroizing::new)
                    .filter(|_| bytes.len() == 40)
                    .map(|arr| Ed25519SecretKey::from_bytes(*arr).public_key());
                info.staged_sk = Some(StagedOwnerKeySlotInfo {
                    target_epoch,
                    pending_pk_owner,
                    sealed: false,
                });
            }
            None => {
                info.staged_sk_error = Some(format!(
                    "pending_owner_key file is corrupt or truncated (expected >= 8 bytes, got {})",
                    bytes.len()
                ));
            }
        },
        Err(err) => {
            info.staged_sk_error = Some(format!(
                "pending_owner_key file could not be read safely ({})",
                sanitize_err_display(&err.to_string())
            ));
        }
    }

    match store.load_owner_secret(&OwnerKeySlot::PendingOwnerHybridKem(group_id)) {
        Ok(None) => {}
        Ok(Some(bytes)) => match bytes.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()) {
            Some(epoch_arr) => {
                let target_epoch = u64::from_be_bytes(epoch_arr);
                let pending_owner_ek_hash = decode_hybrid_kem_keypair(&bytes[8..])
                    .ok()
                    .and_then(|kem| kem.public_key().ok())
                    .and_then(|ek| compute_owner_ek_hash(&ek).ok());
                info.staged_kem = Some(StagedOwnerKemSlotInfo {
                    target_epoch,
                    pending_owner_ek_hash,
                    sealed: false,
                });
            }
            None => {
                info.staged_kem_error = Some(format!(
                    "pending_owner_kem_key file is corrupt or truncated (expected >= 8 bytes, got {})",
                    bytes.len()
                ));
            }
        },
        Err(err) => {
            info.staged_kem_error = Some(format!(
                "pending_owner_kem_key file could not be read safely ({})",
                sanitize_err_display(&err.to_string())
            ));
        }
    }

    Ok(info)
}

/// Shared helper implementing [`OwnerKeyVaultStore::try_load_unattended`] over plaintext owner slots.
pub(crate) fn try_load_unattended_from_owner_slots<S: OwnerKeyVaultStore + ?Sized>(
    store: &S,
    group_id: GroupId,
) -> Result<OwnerKeyAccess> {
    let Some(raw_sk) = store.load_owner_secret(&OwnerKeySlot::OwnerSigningKey(group_id))? else {
        return Ok(OwnerKeyAccess::Absent);
    };
    let arr: [u8; 32] = raw_sk
        .as_slice()
        .try_into()
        .map_err(|_| CliError::Config("corrupt owner key length in local keychain".to_owned()))?;
    let sk_owner = Ed25519SecretKey::from_bytes(arr);
    let owner_kem = match store.load_owner_secret(&OwnerKeySlot::OwnerHybridKem(group_id))? {
        Some(raw_kem) => Some(decode_hybrid_kem_keypair(&raw_kem)?),
        None => None,
    };
    Ok(OwnerKeyAccess::Unlocked(Box::new(UnlockedOwnerKeys {
        sk_owner,
        owner_kem,
    })))
}

/// Explicit bundle combining a [`HotKeychain`] and [`OwnerKeyVault`] for interactive CLI / TUI
/// commands that legitimately need both hot device secrets and cold owner custody.
///
/// Background daemon hot paths (`api_pobox.rs`, `hosting.rs`, `runtime.rs`, etc.) MUST use
/// [`open_hot_keychain`] instead and MUST NOT construct `DeviceKeychains`.
#[derive(Debug, Clone)]
pub struct DeviceKeychains {
    hot: HotKeychain,
    owner: OwnerKeyVault,
}

impl DeviceKeychains {
    /// Opens both hot and owner custody stores under `<state_dir>/keys`.
    pub fn open(state_dir: &Path) -> Result<Self> {
        let hot = HotKeychain::open(state_dir)?;
        let owner = OwnerKeyVault::open(state_dir)?;
        Ok(Self { hot, owner })
    }

    /// Returns the strictly hot keychain handle (cannot access owner slots).
    pub fn hot(&self) -> &HotKeychain {
        &self.hot
    }

    /// Returns the strictly owner vault handle (cannot access hot slots).
    pub fn owner(&self) -> &OwnerKeyVault {
        &self.owner
    }
}

impl HotKeychainStore for DeviceKeychains {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.hot.store_hot_secret(slot, policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.hot.load_hot_secret(slot)
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.hot.delete_hot_secret(slot)
    }
}

impl OwnerKeyVaultStore for DeviceKeychains {
    fn inspect_owner_state(&self, group_id: GroupId) -> Result<OwnerVaultInspection> {
        self.owner.inspect_owner_state(group_id)
    }

    fn has_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<bool> {
        self.owner.has_sealed_pending_owner_vault(group_id)
    }

    fn inspect_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<Option<Hgo1Header>> {
        self.owner.inspect_sealed_pending_owner_vault(group_id)
    }

    fn delete_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<()> {
        self.owner.delete_sealed_pending_owner_vault(group_id)
    }

    fn write_sealed_active_owner_vault(
        &self,
        group_id: GroupId,
        sealed_bytes: &[u8],
    ) -> Result<()> {
        self.owner
            .write_sealed_active_owner_vault(group_id, sealed_bytes)
    }

    fn write_sealed_pending_owner_vault(
        &self,
        group_id: GroupId,
        sealed_bytes: &[u8],
    ) -> Result<()> {
        self.owner
            .write_sealed_pending_owner_vault(group_id, sealed_bytes)
    }

    fn delete_sealed_active_owner_vault(&self, group_id: GroupId) -> Result<()> {
        self.owner.delete_sealed_active_owner_vault(group_id)
    }

    fn wipe_legacy_plaintext_owner_files(&self, group_id: GroupId) -> Result<bool> {
        self.owner.wipe_legacy_plaintext_owner_files(group_id)
    }

    fn try_load_unattended(&self, group_id: GroupId) -> Result<OwnerKeyAccess> {
        self.owner.try_load_unattended(group_id)
    }

    fn store_owner_secret(
        &self,
        slot: &OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.owner.store_owner_secret(slot, policy, secret)
    }

    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.owner.load_owner_secret(slot)
    }

    fn delete_owner_secret(&self, slot: &OwnerKeySlot) -> Result<()> {
        self.owner.delete_owner_secret(slot)
    }

    fn delete_all_owner_keys_for_pen(&self, group_id: GroupId) -> Result<()> {
        self.owner.delete_all_owner_keys_for_pen(group_id)
    }
}

fn split_slot(slot: &KeychainSlot) -> Result<std::result::Result<HotKeySlot, OwnerKeySlot>> {
    match slot.kind {
        KeyKind::DeviceTransportMasterSeed => Ok(Ok(HotKeySlot::DeviceTransportMasterSeed)),
        KeyKind::DeviceHybridKemKey => {
            let gid = slot.group_id.ok_or_else(|| {
                CliError::Config("DeviceHybridKemKey slot missing group_id".to_owned())
            })?;
            Ok(Ok(HotKeySlot::DeviceHybridKem(gid)))
        }
        KeyKind::PenGroupMetadataKey => {
            let gid = slot.group_id.ok_or_else(|| {
                CliError::Config("PenGroupMetadataKey slot missing group_id".to_owned())
            })?;
            Ok(Ok(HotKeySlot::PenGmk(gid)))
        }
        KeyKind::DoorHybridKem => {
            let door_id = slot
                .door_id
                .ok_or_else(|| CliError::Config("DoorHybridKem slot missing door_id".to_owned()))?;
            Ok(Ok(HotKeySlot::DoorHybridKem(door_id)))
        }
        KeyKind::OwnerSigningKey => {
            let gid = slot.group_id.ok_or_else(|| {
                CliError::Config("OwnerSigningKey slot missing group_id".to_owned())
            })?;
            Ok(Err(OwnerKeySlot::OwnerSigningKey(gid)))
        }
        KeyKind::PendingOwnerSigningKey => {
            let gid = slot.group_id.ok_or_else(|| {
                CliError::Config("PendingOwnerSigningKey slot missing group_id".to_owned())
            })?;
            Ok(Err(OwnerKeySlot::PendingOwnerSigningKey(gid)))
        }
        KeyKind::OwnerHybridKemKey => {
            let gid = slot.group_id.ok_or_else(|| {
                CliError::Config("OwnerHybridKemKey slot missing group_id".to_owned())
            })?;
            Ok(Err(OwnerKeySlot::OwnerHybridKem(gid)))
        }
        KeyKind::PendingOwnerHybridKemKey => {
            let gid = slot.group_id.ok_or_else(|| {
                CliError::Config("PendingOwnerHybridKemKey slot missing group_id".to_owned())
            })?;
            Ok(Err(OwnerKeySlot::PendingOwnerHybridKem(gid)))
        }
    }
}

impl KeychainStore for DeviceKeychains {
    fn store_secret(
        &self,
        slot: &KeychainSlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        match split_slot(slot)? {
            Ok(hot) => self.hot.store_hot_secret(&hot, policy, secret),
            Err(owner) => self.owner.store_owner_secret(&owner, policy, secret),
        }
    }

    fn load_secret(&self, slot: &KeychainSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match split_slot(slot)? {
            Ok(hot) => self.hot.load_hot_secret(&hot),
            Err(owner) => self.owner.load_owner_secret(&owner),
        }
    }

    fn delete_secret(&self, slot: &KeychainSlot) -> Result<()> {
        match split_slot(slot)? {
            Ok(hot) => self.hot.delete_hot_secret(&hot),
            Err(owner) => self.owner.delete_owner_secret(&owner),
        }
    }
}

/// Centralized factory opening the hot daemon/device keychain for `state_dir`.
///
/// The returned [`HotKeychain`] implements ONLY [`HotKeychainStore`] and cannot access any
/// `sk_owner` or `owner_dk` slot at compile time.
pub fn open_hot_keychain(state_dir: &Path) -> Result<HotKeychain> {
    HotKeychain::open(state_dir)
}

/// Centralized factory opening a read-only hot daemon/device keychain view for `state_dir`.
pub fn open_hot_keychain_readonly(state_dir: &Path) -> HotKeychain {
    HotKeychain::open_readonly(state_dir)
}

/// Centralized factory opening the cold pen-owner key vault for `state_dir`.
///
/// The returned [`OwnerKeyVault`] implements ONLY [`OwnerKeyVaultStore`].
pub fn open_owner_vault(state_dir: &Path) -> Result<OwnerKeyVault> {
    OwnerKeyVault::open(state_dir)
}

/// Centralized factory opening a read-only cold pen-owner key vault view for `state_dir`.
pub fn open_owner_vault_readonly(state_dir: &Path) -> OwnerKeyVault {
    OwnerKeyVault::open_readonly(state_dir)
}

/// Default idle auto-lock timeout for unlocked owner vaults in `hogman vt100` (`5 minutes`).
pub const OWNER_UNLOCK_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Hard absolute cap for unlocked owner vaults in `hogman vt100` regardless of activity
/// (`30 minutes`).
pub const OWNER_UNLOCK_ABSOLUTE_CAP: Duration = Duration::from_secs(30 * 60);

struct CachedOwnerBundle {
    keys: UnlockedOwnerKeys,
    unlocked_at_wall: SystemTime,
    last_activity_mono: Instant,
    last_activity_wall: SystemTime,
}

impl fmt::Debug for CachedOwnerBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedOwnerBundle")
            .field("keys", &"[REDACTED]")
            .field("unlocked_at_wall", &self.unlocked_at_wall)
            .finish()
    }
}

/// Process-local, sleep-safe in-memory cache of unlocked [`UnlockedOwnerKeys`] (`Crypto P0-4`).
///
/// Tracks both monotonic (`Instant`) and wall-clock (`SystemTime`) timestamps so laptop lid
/// suspend (where monotonic clocks pause on macOS/Linux) and backward wall-clock jumps always
/// fail closed and zeroize cached keys immediately.
pub struct OwnerUnlockCache {
    entries: RwLock<HashMap<GroupId, CachedOwnerBundle>>,
    idle_timeout: Duration,
    absolute_cap: Duration,
}

impl Default for OwnerUnlockCache {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for OwnerUnlockCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("OwnerUnlockCache")
            .field("unlocked_pens", &count)
            .field("keys", &"[REDACTED]")
            .field("idle_timeout_secs", &self.idle_timeout.as_secs())
            .field("absolute_cap_secs", &self.absolute_cap.as_secs())
            .finish()
    }
}

impl Drop for OwnerUnlockCache {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.entries.write() {
            guard.clear();
        }
    }
}

impl OwnerUnlockCache {
    /// Creates an empty cache with the standard 5-minute idle timeout and 30-minute absolute cap.
    pub fn new() -> Self {
        Self::with_timeouts(OWNER_UNLOCK_IDLE_TIMEOUT, OWNER_UNLOCK_ABSOLUTE_CAP)
    }

    /// Creates an empty cache with explicit idle and absolute caps (used by unit tests).
    pub fn with_timeouts(idle_timeout: Duration, absolute_cap: Duration) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            idle_timeout,
            absolute_cap,
        }
    }

    fn is_expired(&self, entry: &CachedOwnerBundle, now_mono: Instant, now_wall: SystemTime) -> bool {
        if now_mono.saturating_duration_since(entry.last_activity_mono) >= self.idle_timeout {
            return true;
        }
        match now_wall.duration_since(entry.last_activity_wall) {
            Ok(elapsed) if elapsed < self.idle_timeout => {}
            _ => return true,
        }
        match now_wall.duration_since(entry.unlocked_at_wall) {
            Ok(elapsed) if elapsed < self.absolute_cap => {}
            _ => return true,
        }
        false
    }

    /// Caches freshly unlocked owner keys for `group_id`.
    pub fn insert_unlocked(&self, group_id: GroupId, keys: UnlockedOwnerKeys) {
        self.insert_unlocked_at(group_id, keys, Instant::now(), SystemTime::now());
    }

    pub(crate) fn insert_unlocked_at(
        &self,
        group_id: GroupId,
        keys: UnlockedOwnerKeys,
        now_mono: Instant,
        now_wall: SystemTime,
    ) {
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(
                group_id,
                CachedOwnerBundle {
                    keys,
                    unlocked_at_wall: now_wall,
                    last_activity_mono: now_mono,
                    last_activity_wall: now_wall,
                },
            );
        }
    }

    /// Returns a cloned copy of unlocked owner keys for `group_id` if present and unexpired,
    /// refreshing idle activity timestamps (never extending the 30-minute absolute cap).
    pub fn get_unlocked(&self, group_id: GroupId) -> Option<UnlockedOwnerKeys> {
        self.get_unlocked_at(group_id, Instant::now(), SystemTime::now())
    }

    pub(crate) fn get_unlocked_at(
        &self,
        group_id: GroupId,
        now_mono: Instant,
        now_wall: SystemTime,
    ) -> Option<UnlockedOwnerKeys> {
        let mut guard = self.entries.write().ok()?;
        let expired = match guard.get(&group_id) {
            Some(entry) => self.is_expired(entry, now_mono, now_wall),
            None => return None,
        };
        if expired {
            guard.remove(&group_id);
            return None;
        }
        if let Some(entry) = guard.get_mut(&group_id) {
            entry.last_activity_mono = now_mono;
            entry.last_activity_wall = now_wall;
            return Some(entry.keys.clone());
        }
        None
    }

    /// Checks whether `group_id` is currently unlocked without extending its idle timer.
    pub fn is_unlocked(&self, group_id: GroupId) -> bool {
        let now_mono = Instant::now();
        let now_wall = SystemTime::now();
        let Ok(mut guard) = self.entries.write() else {
            return false;
        };
        match guard.get(&group_id) {
            Some(entry) if !self.is_expired(entry, now_mono, now_wall) => true,
            Some(_) => {
                guard.remove(&group_id);
                false
            }
            None => false,
        }
    }

    /// Returns `true` if at least one pen is currently unlocked (after purging expired entries).
    pub fn has_any_unlocked(&self) -> bool {
        let _ = self.purge_if_expired();
        self.entries.read().map(|g| !g.is_empty()).unwrap_or(false)
    }

    /// Records interactive user input activity for all currently unexpired unlocked entries
    /// (extending only the idle timer, never the 30-minute absolute cap).
    pub fn touch_activity(&self) {
        self.touch_activity_at(Instant::now(), SystemTime::now());
    }

    pub(crate) fn touch_activity_at(&self, now_mono: Instant, now_wall: SystemTime) {
        if let Ok(mut guard) = self.entries.write() {
            guard.retain(|_, entry| !self.is_expired(entry, now_mono, now_wall));
            for entry in guard.values_mut() {
                entry.last_activity_mono = now_mono;
                entry.last_activity_wall = now_wall;
            }
        }
    }

    /// Evicts and zeroizes all expired entries, returning the number of pens locked.
    pub fn purge_if_expired(&self) -> usize {
        self.purge_if_expired_at(Instant::now(), SystemTime::now())
    }

    pub(crate) fn purge_if_expired_at(&self, now_mono: Instant, now_wall: SystemTime) -> usize {
        let Ok(mut guard) = self.entries.write() else {
            return 0;
        };
        let before = guard.len();
        guard.retain(|_, entry| !self.is_expired(entry, now_mono, now_wall));
        before.saturating_sub(guard.len())
    }

    /// Immediately locks and zeroizes cached keys for `group_id`.
    pub fn lock_pen(&self, group_id: GroupId) -> bool {
        self.entries
            .write()
            .map(|mut g| g.remove(&group_id).is_some())
            .unwrap_or(false)
    }

    /// Immediately locks and zeroizes all cached owner keys across all pens.
    pub fn lock_all(&self) -> usize {
        self.entries
            .write()
            .map(|mut g| {
                let n = g.len();
                g.clear();
                n
            })
            .unwrap_or(0)
    }
}

/// Interactive CLI / TUI keychain wrapper combining [`DeviceKeychains`] with a shared
/// [`OwnerUnlockCache`] so sealed `HGO1` vaults unlock once per command or TUI session.
#[derive(Debug, Clone)]
pub struct SessionDeviceKeychains {
    inner: DeviceKeychains,
    cache: Arc<OwnerUnlockCache>,
}

impl SessionDeviceKeychains {
    /// Wraps an existing [`DeviceKeychains`] and [`OwnerUnlockCache`].
    pub fn new(inner: DeviceKeychains, cache: Arc<OwnerUnlockCache>) -> Self {
        Self { inner, cache }
    }

    /// Opens [`DeviceKeychains`] for `state_dir` paired with a fresh [`OwnerUnlockCache`].
    pub fn open(state_dir: &Path) -> Result<Self> {
        Ok(Self {
            inner: DeviceKeychains::open(state_dir)?,
            cache: Arc::new(OwnerUnlockCache::new()),
        })
    }

    /// Opens [`DeviceKeychains`] for `state_dir` paired with an existing shared [`OwnerUnlockCache`].
    pub fn open_with_cache(state_dir: &Path, cache: Arc<OwnerUnlockCache>) -> Result<Self> {
        Ok(Self {
            inner: DeviceKeychains::open(state_dir)?,
            cache,
        })
    }

    /// Returns the strictly hot keychain handle.
    pub fn hot(&self) -> &HotKeychain {
        self.inner.hot()
    }

    /// Returns the underlying cold owner vault handle.
    pub fn owner(&self) -> &OwnerKeyVault {
        self.inner.owner()
    }

    /// Returns the shared process-local [`OwnerUnlockCache`].
    pub fn cache(&self) -> &Arc<OwnerUnlockCache> {
        &self.cache
    }
}

impl HotKeychainStore for SessionDeviceKeychains {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.inner.store_hot_secret(slot, policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.inner.load_hot_secret(slot)
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.inner.delete_hot_secret(slot)
    }
}

impl OwnerKeyVaultStore for SessionDeviceKeychains {
    fn inspect_owner_state(&self, group_id: GroupId) -> Result<OwnerVaultInspection> {
        self.inner.inspect_owner_state(group_id)
    }

    fn has_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<bool> {
        self.inner.has_sealed_pending_owner_vault(group_id)
    }

    fn inspect_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<Option<Hgo1Header>> {
        self.inner.inspect_sealed_pending_owner_vault(group_id)
    }

    fn delete_sealed_pending_owner_vault(&self, group_id: GroupId) -> Result<()> {
        self.inner.delete_sealed_pending_owner_vault(group_id)
    }

    fn write_sealed_active_owner_vault(
        &self,
        group_id: GroupId,
        sealed_bytes: &[u8],
    ) -> Result<()> {
        let _ = self.cache.lock_pen(group_id);
        self.inner
            .write_sealed_active_owner_vault(group_id, sealed_bytes)
    }

    fn write_sealed_pending_owner_vault(
        &self,
        group_id: GroupId,
        sealed_bytes: &[u8],
    ) -> Result<()> {
        self.inner
            .write_sealed_pending_owner_vault(group_id, sealed_bytes)
    }

    fn delete_sealed_active_owner_vault(&self, group_id: GroupId) -> Result<()> {
        let _ = self.cache.lock_pen(group_id);
        self.inner.delete_sealed_active_owner_vault(group_id)
    }

    fn wipe_legacy_plaintext_owner_files(&self, group_id: GroupId) -> Result<bool> {
        self.inner.wipe_legacy_plaintext_owner_files(group_id)
    }

    fn try_load_unattended(&self, group_id: GroupId) -> Result<OwnerKeyAccess> {
        if let Some(keys) = self.cache.get_unlocked(group_id) {
            return Ok(OwnerKeyAccess::Unlocked(Box::new(keys)));
        }
        self.inner.try_load_unattended(group_id)
    }

    fn store_owner_secret(
        &self,
        slot: &OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.inner.store_owner_secret(slot, policy, secret)
    }

    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match slot {
            OwnerKeySlot::OwnerSigningKey(gid) => {
                if let Some(keys) = self.cache.get_unlocked(*gid) {
                    return Ok(Some(Zeroizing::new(keys.sk_owner.as_bytes().to_vec())));
                }
            }
            OwnerKeySlot::OwnerHybridKem(gid) => {
                if let Some(keys) = self.cache.get_unlocked(*gid) {
                    return match keys.owner_kem {
                        Some(ref kem) => Ok(Some(encode_hybrid_kem_keypair(kem)?)),
                        None => Ok(None),
                    };
                }
            }
            OwnerKeySlot::PendingOwnerSigningKey(_) | OwnerKeySlot::PendingOwnerHybridKem(_) => {}
        }
        self.inner.load_owner_secret(slot)
    }

    fn delete_owner_secret(&self, slot: &OwnerKeySlot) -> Result<()> {
        match slot {
            OwnerKeySlot::OwnerSigningKey(gid) | OwnerKeySlot::OwnerHybridKem(gid) => {
                let _ = self.cache.lock_pen(*gid);
            }
            OwnerKeySlot::PendingOwnerSigningKey(_) | OwnerKeySlot::PendingOwnerHybridKem(_) => {}
        }
        self.inner.delete_owner_secret(slot)
    }

    fn delete_all_owner_keys_for_pen(&self, group_id: GroupId) -> Result<()> {
        let _ = self.cache.lock_pen(group_id);
        self.inner.delete_all_owner_keys_for_pen(group_id)
    }
}

impl KeychainStore for SessionDeviceKeychains {
    fn store_secret(
        &self,
        slot: &KeychainSlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        match split_slot(slot)? {
            Ok(hot) => self.store_hot_secret(&hot, policy, secret),
            Err(owner) => self.store_owner_secret(&owner, policy, secret),
        }
    }

    fn load_secret(&self, slot: &KeychainSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match split_slot(slot)? {
            Ok(hot) => self.load_hot_secret(&hot),
            Err(owner) => self.load_owner_secret(&owner),
        }
    }

    fn delete_secret(&self, slot: &KeychainSlot) -> Result<()> {
        match split_slot(slot)? {
            Ok(hot) => self.delete_hot_secret(&hot),
            Err(owner) => self.delete_owner_secret(&owner),
        }
    }
}

/// Centralized factory opening both hot and owner custody stores for interactive CLI / TUI
/// commands that genuinely need both.
pub fn open_device_keychains(state_dir: &Path) -> Result<DeviceKeychains> {
    DeviceKeychains::open(state_dir)
}

/// Centralized factory opening interactive session keychains paired with a shared
/// [`OwnerUnlockCache`].
pub fn open_session_keychains(
    state_dir: &Path,
    cache: Arc<OwnerUnlockCache>,
) -> Result<SessionDeviceKeychains> {
    SessionDeviceKeychains::open_with_cache(state_dir, cache)
}
