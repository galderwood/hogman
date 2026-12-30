//! Dev-only strictly split in-memory and instrumented spy custody backends:
//! - [`InMemoryHotKeychain`] / [`SpyHotKeychain`] implementing ONLY [`HotKeychainStore`]
//! - [`InMemoryOwnerVault`] / [`SpyOwnerVault`] implementing ONLY [`OwnerKeyVaultStore`]
//!
//! Enforces `RT-15` hot/cold custody disjointness even in unit and integration tests.
//! Lives strictly in the dev-only `hogman-test-support` crate (never depended on by production
//! `[dependencies]` or lower-layer crates).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use hogman_client_core::state::{HotKeySlot, HotKeychainStore, KeySyncPolicy};
use hogman_client_core::{CliError, Result};
use hogman_dag::GroupId;
use hogman_owner_keys::{OwnerKeySlot, OwnerKeyVaultStore};

type LoadHook<S> = Arc<dyn Fn(&S) -> Result<()> + Send + Sync>;
type StoreHook<S> = Arc<dyn Fn(&S, KeySyncPolicy, &[u8]) -> Result<()> + Send + Sync>;
type DeleteHook<S> = Arc<dyn Fn(&S) -> Result<()> + Send + Sync>;

#[derive(Default)]
struct MemorySlotMap {
    entries: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl MemorySlotMap {
    fn len(&self) -> usize {
        self.entries.lock().expect("keychain mutex poisoned").len()
    }

    fn contains(&self, slot_id: &str) -> bool {
        self.entries
            .lock()
            .expect("keychain mutex poisoned")
            .contains_key(slot_id)
    }

    fn store(&self, slot_id: String, policy: KeySyncPolicy, secret: &[u8]) -> Result<()> {
        if policy != KeySyncPolicy::ThisDeviceOnlyNonSynchronizable {
            return Err(CliError::Config(
                "refusing syncable keychain policy".to_owned(),
            ));
        }
        self.entries
            .lock()
            .expect("keychain mutex poisoned")
            .insert(slot_id, Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn load(&self, slot_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .entries
            .lock()
            .expect("keychain mutex poisoned")
            .get(slot_id)
            .cloned())
    }

    fn delete(&self, slot_id: &str) -> Result<()> {
        self.entries
            .lock()
            .expect("keychain mutex poisoned")
            .remove(slot_id);
        Ok(())
    }
}

/// In-memory zeroizing [`HotKeychainStore`] (strictly hot slots only) for tests.
#[derive(Default)]
pub struct InMemoryHotKeychain {
    map: MemorySlotMap,
}

impl fmt::Debug for InMemoryHotKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryHotKeychain")
            .field("policy", &self.hot_sync_policy())
            .field("entry_count", &self.map.len())
            .finish()
    }
}

impl InMemoryHotKeychain {
    /// Creates an empty in-memory hot keychain.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored hot slots.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` iff no hot slots are currently stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` iff `slot` is currently populated.
    pub fn contains_slot(&self, slot: &HotKeySlot) -> bool {
        self.map.contains(&slot.slot_id())
    }
}

impl HotKeychainStore for InMemoryHotKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.map.store(slot.slot_id(), policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.map.load(&slot.slot_id())
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.map.delete(&slot.slot_id())
    }
}

/// In-memory zeroizing [`OwnerKeyVaultStore`] (strictly cold owner slots only) for tests.
#[derive(Default)]
pub struct InMemoryOwnerVault {
    map: MemorySlotMap,
}

impl fmt::Debug for InMemoryOwnerVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryOwnerVault")
            .field("policy", &self.owner_sync_policy())
            .field("entry_count", &self.map.len())
            .finish()
    }
}

impl InMemoryOwnerVault {
    /// Creates an empty in-memory owner vault.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored owner slots.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` iff no owner slots are currently stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` iff `slot` is currently populated.
    pub fn contains_slot(&self, slot: &OwnerKeySlot) -> bool {
        self.map.contains(&slot.slot_id())
    }
}

impl OwnerKeyVaultStore for InMemoryOwnerVault {
    fn store_owner_secret(
        &self,
        slot: &OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.map.store(slot.slot_id(), policy, secret)
    }

    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.map.load(&slot.slot_id())
    }

    fn delete_owner_secret(&self, slot: &OwnerKeySlot) -> Result<()> {
        self.map.delete(&slot.slot_id())
    }
}

/// Instrumented spy [`HotKeychainStore`] wrapping [`InMemoryHotKeychain`] with slot-load
/// accounting and optional `on_load` / `on_store` / `on_delete` hooks.
#[derive(Default)]
pub struct SpyHotKeychain {
    inner: InMemoryHotKeychain,
    loaded_slots: Mutex<Vec<HotKeySlot>>,
    on_load: Option<LoadHook<HotKeySlot>>,
    on_store: Option<StoreHook<HotKeySlot>>,
    on_delete: Option<DeleteHook<HotKeySlot>>,
}

impl fmt::Debug for SpyHotKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let recorded = self
            .loaded_slots
            .lock()
            .expect("spy hot keychain mutex poisoned")
            .len();
        f.debug_struct("SpyHotKeychain")
            .field("inner", &self.inner)
            .field("recorded_loads", &recorded)
            .field("has_on_load", &self.on_load.is_some())
            .field("has_on_store", &self.on_store.is_some())
            .field("has_on_delete", &self.on_delete.is_some())
            .finish()
    }
}

impl SpyHotKeychain {
    /// Creates an empty spy hot keychain with no hooks installed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a reference to the backing [`InMemoryHotKeychain`].
    pub fn inner(&self) -> &InMemoryHotKeychain {
        &self.inner
    }

    /// Installs a hook invoked before every hot secret load.
    pub fn with_on_load<F>(mut self, f: F) -> Self
    where
        F: Fn(&HotKeySlot) -> Result<()> + Send + Sync + 'static,
    {
        self.on_load = Some(Arc::new(f));
        self
    }

    /// Installs a hook invoked before every hot secret store.
    pub fn with_on_store<F>(mut self, f: F) -> Self
    where
        F: Fn(&HotKeySlot, KeySyncPolicy, &[u8]) -> Result<()> + Send + Sync + 'static,
    {
        self.on_store = Some(Arc::new(f));
        self
    }

    /// Installs a hook invoked before every hot secret delete.
    pub fn with_on_delete<F>(mut self, f: F) -> Self
    where
        F: Fn(&HotKeySlot) -> Result<()> + Send + Sync + 'static,
    {
        self.on_delete = Some(Arc::new(f));
        self
    }

    /// Returns the number of times `slot` has been loaded since construction or [`Self::reset_counts`].
    pub fn load_count(&self, slot: &HotKeySlot) -> usize {
        self.loaded_slots
            .lock()
            .expect("spy hot keychain mutex poisoned")
            .iter()
            .filter(|recorded| *recorded == slot)
            .count()
    }

    /// Returns the total number of hot secret loads since construction or [`Self::reset_counts`].
    pub fn total_loads(&self) -> usize {
        self.loaded_slots
            .lock()
            .expect("spy hot keychain mutex poisoned")
            .len()
    }

    /// Returns a snapshot of every [`HotKeySlot`] loaded in chronological order.
    pub fn loaded_slots(&self) -> Vec<HotKeySlot> {
        self.loaded_slots
            .lock()
            .expect("spy hot keychain mutex poisoned")
            .clone()
    }

    /// Clears all recorded hot slot-load counts.
    pub fn reset_counts(&self) {
        self.loaded_slots
            .lock()
            .expect("spy hot keychain mutex poisoned")
            .clear();
    }
}

impl HotKeychainStore for SpyHotKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        if let Some(ref hook) = self.on_store {
            hook(slot, policy, secret)?;
        }
        self.inner.store_hot_secret(slot, policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.loaded_slots
            .lock()
            .expect("spy hot keychain mutex poisoned")
            .push(slot.clone());
        if let Some(ref hook) = self.on_load {
            hook(slot)?;
        }
        self.inner.load_hot_secret(slot)
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        if let Some(ref hook) = self.on_delete {
            hook(slot)?;
        }
        self.inner.delete_hot_secret(slot)
    }
}

/// Instrumented spy [`OwnerKeyVaultStore`] wrapping [`InMemoryOwnerVault`] with slot-load
/// accounting and optional `on_load` / `on_store` / `on_delete` hooks.
#[derive(Default)]
pub struct SpyOwnerVault {
    inner: InMemoryOwnerVault,
    loaded_slots: Mutex<Vec<OwnerKeySlot>>,
    on_load: Option<LoadHook<OwnerKeySlot>>,
    on_store: Option<StoreHook<OwnerKeySlot>>,
    on_delete: Option<DeleteHook<OwnerKeySlot>>,
}

impl fmt::Debug for SpyOwnerVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let recorded = self
            .loaded_slots
            .lock()
            .expect("spy owner vault mutex poisoned")
            .len();
        f.debug_struct("SpyOwnerVault")
            .field("inner", &self.inner)
            .field("recorded_loads", &recorded)
            .field("has_on_load", &self.on_load.is_some())
            .field("has_on_store", &self.on_store.is_some())
            .field("has_on_delete", &self.on_delete.is_some())
            .finish()
    }
}

impl SpyOwnerVault {
    /// Creates an empty spy owner vault with no hooks installed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a reference to the backing [`InMemoryOwnerVault`].
    pub fn inner(&self) -> &InMemoryOwnerVault {
        &self.inner
    }

    /// Installs a hook invoked before every owner secret load.
    pub fn with_on_load<F>(mut self, f: F) -> Self
    where
        F: Fn(&OwnerKeySlot) -> Result<()> + Send + Sync + 'static,
    {
        self.on_load = Some(Arc::new(f));
        self
    }

    /// Installs a hook invoked before every owner secret store.
    pub fn with_on_store<F>(mut self, f: F) -> Self
    where
        F: Fn(&OwnerKeySlot, KeySyncPolicy, &[u8]) -> Result<()> + Send + Sync + 'static,
    {
        self.on_store = Some(Arc::new(f));
        self
    }

    /// Installs a hook invoked before every owner secret delete.
    pub fn with_on_delete<F>(mut self, f: F) -> Self
    where
        F: Fn(&OwnerKeySlot) -> Result<()> + Send + Sync + 'static,
    {
        self.on_delete = Some(Arc::new(f));
        self
    }

    /// Returns the number of times `slot` has been loaded since construction or [`Self::reset_counts`].
    pub fn load_count(&self, slot: &OwnerKeySlot) -> usize {
        self.loaded_slots
            .lock()
            .expect("spy owner vault mutex poisoned")
            .iter()
            .filter(|recorded| *recorded == slot)
            .count()
    }

    /// Returns the total number of owner secret loads since construction or [`Self::reset_counts`].
    pub fn total_loads(&self) -> usize {
        self.loaded_slots
            .lock()
            .expect("spy owner vault mutex poisoned")
            .len()
    }

    /// Returns a snapshot of every [`OwnerKeySlot`] loaded in chronological order.
    pub fn loaded_slots(&self) -> Vec<OwnerKeySlot> {
        self.loaded_slots
            .lock()
            .expect("spy owner vault mutex poisoned")
            .clone()
    }

    /// Returns the number of times the cold active owner signing key for `group_id` was loaded.
    pub fn owner_key_loads(&self, group_id: GroupId) -> usize {
        self.load_count(&OwnerKeySlot::OwnerSigningKey(group_id))
    }

    /// Clears all recorded owner slot-load counts.
    pub fn reset_counts(&self) {
        self.loaded_slots
            .lock()
            .expect("spy owner vault mutex poisoned")
            .clear();
    }
}

impl OwnerKeyVaultStore for SpyOwnerVault {
    fn store_owner_secret(
        &self,
        slot: &OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        if let Some(ref hook) = self.on_store {
            hook(slot, policy, secret)?;
        }
        self.inner.store_owner_secret(slot, policy, secret)
    }

    fn load_owner_secret(&self, slot: &OwnerKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.loaded_slots
            .lock()
            .expect("spy owner vault mutex poisoned")
            .push(slot.clone());
        if let Some(ref hook) = self.on_load {
            hook(slot)?;
        }
        self.inner.load_owner_secret(slot)
    }

    fn delete_owner_secret(&self, slot: &OwnerKeySlot) -> Result<()> {
        if let Some(ref hook) = self.on_delete {
            hook(slot)?;
        }
        self.inner.delete_owner_secret(slot)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hogman_client_core::CliError;
    use hogman_client_core::state::{HotKeySlot, HotKeychainStore, KeySyncPolicy};
    use hogman_dag::{Ed25519SecretKey, GroupId};
    use hogman_owner_keys::{OwnerCustodyKind, OwnerKeyAccess, OwnerKeySlot, OwnerKeyVaultStore};

    use super::{InMemoryHotKeychain, InMemoryOwnerVault, SpyHotKeychain, SpyOwnerVault};

    #[test]
    fn in_memory_split_stores_roundtrip_hot_and_owner_slots() {
        let hot = InMemoryHotKeychain::new();
        let owner = InMemoryOwnerVault::new();
        assert!(hot.is_empty());
        assert!(owner.is_empty());

        let gid = GroupId::generate().expect("gid");
        let owner_sk = Ed25519SecretKey::generate().expect("owner sk");

        // Store & read via HotKeychainStore.
        let hot_slot = HotKeySlot::PenGmk(gid);
        hot.store_hot_secret(
            &hot_slot,
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            &[0xAA; 32],
        )
        .expect("store hot gmk");
        assert_eq!(hot.len(), 1);
        assert!(hot.contains_slot(&hot_slot));
        assert_eq!(
            hot.load_hot_secret(&hot_slot)
                .expect("load hot")
                .expect("present")
                .as_slice(),
            &[0xAA; 32]
        );

        // Store via OwnerKeyVaultStore and inspect/load unattended.
        let owner_slot = OwnerKeySlot::OwnerSigningKey(gid);
        owner
            .store_owner_secret(
                &owner_slot,
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                owner_sk.as_bytes(),
            )
            .expect("store owner sk");
        assert!(owner.contains_slot(&owner_slot));
        let inspection = owner.inspect_owner_state(gid).expect("inspect owner state");
        assert_eq!(inspection.custody, OwnerCustodyKind::PlaintextFile);
        match owner.try_load_unattended(gid).expect("try_load_unattended") {
            OwnerKeyAccess::Unlocked(keys) => {
                assert_eq!(keys.sk_owner.public_key(), owner_sk.public_key());
                assert!(keys.owner_kem.is_none());
            }
            other => panic!("expected Unlocked owner keys, got {other:?}"),
        }

        // Delete hot and owner secrets cleanly.
        hot.delete_hot_secret(&hot_slot).expect("delete hot");
        owner
            .delete_owner_secret(&owner_slot)
            .expect("delete owner");
        assert!(hot.is_empty());
        assert!(owner.is_empty());
        assert!(matches!(
            owner
                .try_load_unattended(gid)
                .expect("absent after delete"),
            OwnerKeyAccess::Absent
        ));
    }

    #[test]
    fn spy_split_stores_count_loads_reset_and_invoke_hooks() {
        let gid = GroupId::generate().expect("gid");
        let owner_sk = Ed25519SecretKey::generate().expect("owner sk");

        let store_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let store_calls_hot = Arc::clone(&store_calls);
        let store_calls_owner = Arc::clone(&store_calls);
        let delete_calls_hot = Arc::clone(&delete_calls);

        let spy_hot = SpyHotKeychain::new()
            .with_on_store(move |_slot, _policy, _secret| {
                store_calls_hot.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .with_on_delete(move |_slot| {
                delete_calls_hot.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
        let spy_owner = SpyOwnerVault::new().with_on_store(move |_slot, _policy, _secret| {
            store_calls_owner.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });

        let gmk_slot = HotKeySlot::PenGmk(gid);
        let owner_slot = OwnerKeySlot::OwnerSigningKey(gid);

        spy_hot
            .store_hot_secret(
                &gmk_slot,
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                &[0x11; 32],
            )
            .expect("store hot");
        spy_owner
            .store_owner_secret(
                &owner_slot,
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                owner_sk.as_bytes(),
            )
            .expect("store owner");
        assert_eq!(store_calls.load(Ordering::SeqCst), 2);

        let _ = spy_hot.load_hot_secret(&gmk_slot).unwrap();
        let _ = spy_owner.load_owner_secret(&owner_slot).unwrap();
        let _ = spy_owner.load_owner_secret(&owner_slot).unwrap();

        assert_eq!(spy_hot.load_count(&gmk_slot), 1);
        assert_eq!(spy_hot.total_loads(), 1);
        assert_eq!(spy_hot.loaded_slots().len(), 1);
        assert_eq!(spy_owner.owner_key_loads(gid), 2);
        assert_eq!(spy_owner.total_loads(), 2);
        assert_eq!(spy_owner.loaded_slots().len(), 2);

        spy_hot.reset_counts();
        spy_owner.reset_counts();
        assert_eq!(spy_hot.total_loads(), 0);
        assert_eq!(spy_owner.owner_key_loads(gid), 0);

        spy_hot.delete_hot_secret(&gmk_slot).expect("delete gmk");
        assert_eq!(delete_calls.load(Ordering::SeqCst), 1);

        // Fault-injection via with_on_load aborts load while still recording the attempt.
        let failing_spy = SpyOwnerVault::new().with_on_load(|slot| {
            Err(CliError::Config(format!(
                "injected load failure for {}",
                slot.slot_id()
            )))
        });
        let err = failing_spy
            .load_owner_secret(&owner_slot)
            .expect_err("injected load failure must propagate");
        assert!(err.to_string().contains("injected load failure"));
        assert_eq!(failing_spy.owner_key_loads(gid), 1);
    }
}
