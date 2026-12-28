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

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use hogman_dag::{
    Ed25519PublicKey, Ed25519SecretKey, GroupId, HybridKemKeyPair, compute_owner_ek_hash,
};

use crate::{CliError, Result};

use super::fs_security::{
    ensure_private_dir, read_private_file_bounded_readonly, wipe_and_remove_private_file,
};
use super::storage::{LocalFileKeychain, MAX_KEYCHAIN_SECRET_FILE_BYTES};
use super::types::{
    HotKeySlot, HotKeychainStore, KeyKind, KeySyncPolicy, KeychainSlot, KeychainStore,
    OwnerKeySlot, decode_hybrid_kem_keypair,
};

/// Magic prefix identifying an `HGO1` password-sealed owner vault bundle (Phase 1).
pub const HGO1_VAULT_MAGIC: &[u8; 4] = b"HGO1";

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

/// Unlocked active pen-owner key material returned by [`OwnerKeyVaultStore::try_load_unattended`].
///
/// Always redacts key material in `Debug` output and relies on `Ed25519SecretKey` /
/// `HybridKemKeyPair` zeroization on drop.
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
}

impl HotKeychainStore for HotKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.inner
            .store_secret(&slot.to_keychain_slot(), policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.inner.load_secret(&slot.to_keychain_slot())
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

fn sanitize_err_display(raw: &str) -> String {
    crate::cli::sanitize_cli_display(raw)
}

impl OwnerKeyVaultStore for OwnerKeyVault {
    fn inspect_owner_state(&self, group_id: GroupId) -> Result<OwnerVaultInspection> {
        let mut info = OwnerVaultInspection::default();

        // 1. Check active sealed HGO1 vault bundle first (Phase 1 forward-compatibility).
        let active_vault_path = self.active_vault_path(group_id);
        match read_private_file_bounded_readonly(&active_vault_path, MAX_KEYCHAIN_SECRET_FILE_BYTES)
        {
            Ok(Some(bytes)) => {
                if bytes.starts_with(HGO1_VAULT_MAGIC) {
                    info.custody = OwnerCustodyKind::PasswordSealed;
                } else {
                    info.custody = OwnerCustodyKind::PasswordSealed;
                    info.active_error = Some(format!(
                        "owner key file '{}' is corrupt or truncated (missing HGO1 header, got {} bytes)",
                        sanitize_err_display(&active_vault_path.display().to_string()),
                        bytes.len()
                    ));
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
                info.active_error = Some(format!(
                    "owner key file '{}' could not be read safely ({})",
                    sanitize_err_display(&active_vault_path.display().to_string()),
                    sanitize_err_display(&err.to_string())
                ));
            }
        }

        // 2. Check staged sealed pending-owner-vault bundle first.
        let pending_vault_path = self.pending_vault_path(group_id);
        match read_private_file_bounded_readonly(
            &pending_vault_path,
            MAX_KEYCHAIN_SECRET_FILE_BYTES,
        ) {
            Ok(Some(bytes)) => {
                info.sealed_pending_vault = true;
                if !bytes.starts_with(HGO1_VAULT_MAGIC) {
                    info.staged_sk_error = Some(format!(
                        "pending_owner_vault file is corrupt or truncated (missing HGO1 header, got {} bytes)",
                        bytes.len()
                    ));
                }
            }
            Ok(None) => {}
            Err(err) => {
                info.sealed_pending_vault = true;
                info.staged_sk_error = Some(format!(
                    "pending_owner_vault file could not be read safely ({})",
                    sanitize_err_display(&err.to_string())
                ));
            }
        }

        // 3. Inspect legacy plaintext staged pending_owner_key.
        let pending_sk_path =
            self.legacy_slot_path(&OwnerKeySlot::PendingOwnerSigningKey(group_id));
        match read_private_file_bounded_readonly(&pending_sk_path, MAX_KEYCHAIN_SECRET_FILE_BYTES) {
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

        // 4. Inspect legacy plaintext staged pending_owner_kem_key.
        let pending_kem_path =
            self.legacy_slot_path(&OwnerKeySlot::PendingOwnerHybridKem(group_id));
        match read_private_file_bounded_readonly(&pending_kem_path, MAX_KEYCHAIN_SECRET_FILE_BYTES)
        {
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
        self.inner
            .store_secret(&slot.to_keychain_slot(), policy, secret)
    }

    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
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
        .map_err(|_| CliError::Config("corrupt sk_owner length in local keychain".to_owned()))?;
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

/// Centralized factory opening both hot and owner custody stores for interactive CLI / TUI
/// commands that genuinely need both.
pub fn open_device_keychains(state_dir: &Path) -> Result<DeviceKeychains> {
    DeviceKeychains::open(state_dir)
}
