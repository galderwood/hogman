//! Unified keychain traits and bundles (`KeychainStore`, `InMemoryKeychain`,
//! `LocalFileKeychain`, `DeviceKeychains`, `SessionDeviceKeychains`) combining hot device
//! secrets (`hogman-client-core::state::HotKeychain`) with cold owner custody
//! (`OwnerKeyVault`) for interactive CLI / TUI owner flows.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use hogman_client_core::state::{
    HotKeySlot, HotKeychain, HotKeychainStore, KeySyncPolicy, MAX_KEYCHAIN_SECRET_FILE_BYTES,
    atomic_write_private, encode_hybrid_kem_keypair, ensure_private_dir,
    read_private_file_bounded_readonly, wipe_and_remove_private_file,
};
use hogman_client_core::{CliError, Result};
use hogman_dag::GroupId;

use crate::hgo1::Hgo1Header;
use crate::owner_vault::{
    KeyKind, KeychainSlot, OwnerKeyAccess, OwnerKeySlot, OwnerKeyVault, OwnerKeyVaultStore,
    OwnerUnlockCache, OwnerVaultInspection, inspect_owner_state_from_owner_slots,
    try_load_unattended_from_owner_slots,
};

const fn hot_slot_to_keychain_slot(slot: &HotKeySlot) -> KeychainSlot {
    match *slot {
        HotKeySlot::DeviceTransportMasterSeed => KeychainSlot::device_transport_master_seed(),
        HotKeySlot::DeviceHybridKem(gid) => KeychainSlot::device_hybrid_kem(gid),
        HotKeySlot::PenGmk(gid) => KeychainSlot::pen_gmk(gid),
        HotKeySlot::DoorHybridKem(door_id) => KeychainSlot::door_hybrid_kem(door_id),
    }
}

/// Abstract OS Keychain interface enforcing [`KeySyncPolicy::ThisDeviceOnlyNonSynchronizable`].
///
/// Supertraits [`HotKeychainStore`] and [`OwnerKeyVaultStore`] allow unified device keychains
/// and test stores (`InMemoryKeychain`, `DeviceKeychains`) to upcast cleanly into either narrow
/// view while [`HotKeychain`] and [`OwnerKeyVault`] remain strictly disjoint at compile time.
pub trait KeychainStore: HotKeychainStore + OwnerKeyVaultStore + fmt::Debug + Send + Sync {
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
        self.store_secret(&hot_slot_to_keychain_slot(slot), policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&hot_slot_to_keychain_slot(slot))
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.delete_secret(&hot_slot_to_keychain_slot(slot))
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

    pub fn slot_path(&self, slot: &KeychainSlot) -> PathBuf {
        self.dir.join(format!("{}.key", slot.slot_id()))
    }
}

impl HotKeychainStore for LocalFileKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.store_secret(&hot_slot_to_keychain_slot(slot), policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&hot_slot_to_keychain_slot(slot))
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.delete_secret(&hot_slot_to_keychain_slot(slot))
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

/// Explicit bundle combining a [`HotKeychain`] and [`OwnerKeyVault`] for interactive CLI / TUI
/// commands that legitimately need both hot device secrets and cold owner custody.
///
/// Background daemon hot paths (`api_pobox.rs`, `hosting.rs`, `runtime.rs`, etc.) MUST use
/// `open_hot_keychain` instead and MUST NOT construct `DeviceKeychains`.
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
