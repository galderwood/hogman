//! Dev-only in-memory and instrumented spy keychains ([`InMemoryKeychain`], [`SpyKeychain`])
//! implementing [`HotKeychainStore`], [`OwnerKeyVaultStore`], and [`KeychainStore`].
//!
//! Lives strictly in the dev-only `hogman-test-support` crate (never depended on by production
//! `[dependencies]` or lower-layer crates).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use hogman_client_core::state::{HotKeySlot, HotKeychainStore, KeySyncPolicy};
use hogman_client_core::{CliError, Result};
use hogman_dag::GroupId;
use hogman_owner_keys::{
    KeychainSlot, KeychainStore, OwnerKeyAccess, OwnerKeySlot, OwnerKeyVaultStore,
    OwnerVaultInspection, inspect_owner_state_from_owner_slots,
    try_load_unattended_from_owner_slots,
};

type LoadHook = Arc<dyn Fn(&KeychainSlot) -> Result<()> + Send + Sync>;
type StoreHook = Arc<dyn Fn(&KeychainSlot, KeySyncPolicy, &[u8]) -> Result<()> + Send + Sync>;
type DeleteHook = Arc<dyn Fn(&KeychainSlot) -> Result<()> + Send + Sync>;

/// In-memory zeroizing keychain implementing [`HotKeychainStore`], [`OwnerKeyVaultStore`], and
/// [`KeychainStore`] for deterministic unit and integration tests.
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

    /// Returns the number of stored slots.
    pub fn len(&self) -> usize {
        self.entries.lock().expect("keychain mutex poisoned").len()
    }

    /// Returns `true` iff no slots are currently stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` iff `slot` is currently populated.
    pub fn contains_slot(&self, slot: &KeychainSlot) -> bool {
        self.entries
            .lock()
            .expect("keychain mutex poisoned")
            .contains_key(&slot.slot_id())
    }
}

impl HotKeychainStore for InMemoryKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.store_secret(&KeychainSlot::from_hot_slot(slot), policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&KeychainSlot::from_hot_slot(slot))
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.delete_secret(&KeychainSlot::from_hot_slot(slot))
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
                "refusing syncable keychain policy".to_owned(),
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

/// Instrumented spy keychain wrapping [`InMemoryKeychain`] with slot-load accounting and
/// optional `on_load` / `on_store` / `on_delete` hooks for assertions and fault injection.
#[derive(Default)]
pub struct SpyKeychain {
    inner: InMemoryKeychain,
    loaded_slots: Mutex<Vec<KeychainSlot>>,
    on_load: Option<LoadHook>,
    on_store: Option<StoreHook>,
    on_delete: Option<DeleteHook>,
}

impl fmt::Debug for SpyKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let recorded = self
            .loaded_slots
            .lock()
            .expect("spy keychain mutex poisoned")
            .len();
        f.debug_struct("SpyKeychain")
            .field("inner", &self.inner)
            .field("recorded_loads", &recorded)
            .field("has_on_load", &self.on_load.is_some())
            .field("has_on_store", &self.on_store.is_some())
            .field("has_on_delete", &self.on_delete.is_some())
            .finish()
    }
}

impl SpyKeychain {
    /// Creates an empty spy keychain with no hooks installed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a reference to the backing [`InMemoryKeychain`].
    pub fn inner(&self) -> &InMemoryKeychain {
        &self.inner
    }

    /// Installs a hook invoked before every secret load (hot, owner, or unified).
    /// Returning `Err(_)` aborts the load with that error.
    pub fn with_on_load<F>(mut self, f: F) -> Self
    where
        F: Fn(&KeychainSlot) -> Result<()> + Send + Sync + 'static,
    {
        self.on_load = Some(Arc::new(f));
        self
    }

    /// Installs a hook invoked before every secret store (hot, owner, or unified).
    /// Returning `Err(_)` aborts the store with that error.
    pub fn with_on_store<F>(mut self, f: F) -> Self
    where
        F: Fn(&KeychainSlot, KeySyncPolicy, &[u8]) -> Result<()> + Send + Sync + 'static,
    {
        self.on_store = Some(Arc::new(f));
        self
    }

    /// Installs a hook invoked before every secret delete (hot, owner, or unified).
    /// Returning `Err(_)` aborts the delete with that error.
    pub fn with_on_delete<F>(mut self, f: F) -> Self
    where
        F: Fn(&KeychainSlot) -> Result<()> + Send + Sync + 'static,
    {
        self.on_delete = Some(Arc::new(f));
        self
    }

    /// Returns the number of times `slot` has been loaded since construction or the last
    /// [`Self::reset_counts`].
    pub fn load_count(&self, slot: &KeychainSlot) -> usize {
        self.loaded_slots
            .lock()
            .expect("spy keychain mutex poisoned")
            .iter()
            .filter(|recorded| *recorded == slot)
            .count()
    }

    /// Returns the total number of secret loads across all slots since construction or the last
    /// [`Self::reset_counts`].
    pub fn total_loads(&self) -> usize {
        self.loaded_slots
            .lock()
            .expect("spy keychain mutex poisoned")
            .len()
    }

    /// Returns a snapshot of every [`KeychainSlot`] loaded in chronological order.
    pub fn loaded_slots(&self) -> Vec<KeychainSlot> {
        self.loaded_slots
            .lock()
            .expect("spy keychain mutex poisoned")
            .clone()
    }

    /// Returns the number of times the cold active owner signing key for `group_id` was loaded.
    pub fn owner_key_loads(&self, group_id: GroupId) -> usize {
        self.load_count(&KeychainSlot::owner_key(group_id))
    }

    /// Clears all recorded slot-load counts.
    pub fn reset_counts(&self) {
        self.loaded_slots
            .lock()
            .expect("spy keychain mutex poisoned")
            .clear();
    }
}

impl HotKeychainStore for SpyKeychain {
    fn store_hot_secret(
        &self,
        slot: &HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        self.store_secret(&KeychainSlot::from_hot_slot(slot), policy, secret)
    }

    fn load_hot_secret(&self, slot: &HotKeySlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&KeychainSlot::from_hot_slot(slot))
    }

    fn delete_hot_secret(&self, slot: &HotKeySlot) -> Result<()> {
        self.delete_secret(&KeychainSlot::from_hot_slot(slot))
    }
}

impl OwnerKeyVaultStore for SpyKeychain {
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

impl KeychainStore for SpyKeychain {
    fn store_secret(
        &self,
        slot: &KeychainSlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> Result<()> {
        if let Some(ref hook) = self.on_store {
            hook(slot, policy, secret)?;
        }
        self.inner.store_secret(slot, policy, secret)
    }

    fn load_secret(&self, slot: &KeychainSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.loaded_slots
            .lock()
            .expect("spy keychain mutex poisoned")
            .push(slot.clone());
        if let Some(ref hook) = self.on_load {
            hook(slot)?;
        }
        self.inner.load_secret(slot)
    }

    fn delete_secret(&self, slot: &KeychainSlot) -> Result<()> {
        if let Some(ref hook) = self.on_delete {
            hook(slot)?;
        }
        self.inner.delete_secret(slot)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hogman_client_core::CliError;
    use hogman_client_core::state::{HotKeySlot, HotKeychainStore, KeySyncPolicy};
    use hogman_dag::{Ed25519SecretKey, GroupId};
    use hogman_owner_keys::{
        KeychainSlot, KeychainStore, OwnerCustodyKind, OwnerKeyAccess, OwnerKeySlot,
        OwnerKeyVaultStore,
    };

    use super::{InMemoryKeychain, SpyKeychain};

    #[test]
    fn in_memory_keychain_roundtrips_hot_owner_and_unified_slots() {
        let kc = InMemoryKeychain::new();
        assert!(kc.is_empty());

        let gid = GroupId::generate().expect("gid");
        let owner_sk = Ed25519SecretKey::generate().expect("owner sk");

        // Store via HotKeychainStore and read back via KeychainStore.
        let hot_slot = HotKeySlot::PenGmk(gid);
        kc.store_hot_secret(
            &hot_slot,
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            &[0xAA; 32],
        )
        .expect("store hot gmk");
        assert_eq!(kc.len(), 1);
        assert!(kc.contains_slot(&KeychainSlot::pen_gmk(gid)));
        assert_eq!(
            kc.load_secret(&KeychainSlot::pen_gmk(gid))
                .expect("load unified")
                .expect("present")
                .as_slice(),
            &[0xAA; 32]
        );

        // Store via OwnerKeyVaultStore and inspect/load unattended.
        let owner_slot = OwnerKeySlot::OwnerSigningKey(gid);
        kc.store_owner_secret(
            &owner_slot,
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            owner_sk.as_bytes(),
        )
        .expect("store owner sk");
        let inspection = kc.inspect_owner_state(gid).expect("inspect owner state");
        assert_eq!(inspection.custody, OwnerCustodyKind::PlaintextFile);
        match kc.try_load_unattended(gid).expect("try_load_unattended") {
            OwnerKeyAccess::Unlocked(keys) => {
                assert_eq!(keys.sk_owner.public_key(), owner_sk.public_key());
                assert!(keys.owner_kem.is_none());
            }
            other => panic!("expected Unlocked owner keys, got {other:?}"),
        }

        // Delete hot and owner secrets cleanly.
        kc.delete_hot_secret(&hot_slot).expect("delete hot");
        kc.delete_owner_secret(&owner_slot).expect("delete owner");
        assert!(kc.is_empty());
        assert!(matches!(
            kc.try_load_unattended(gid).expect("absent after delete"),
            OwnerKeyAccess::Absent
        ));
    }

    #[test]
    fn spy_keychain_counts_loads_resets_and_invokes_hooks() {
        let gid = GroupId::generate().expect("gid");
        let owner_sk = Ed25519SecretKey::generate().expect("owner sk");

        let store_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let store_calls_c = Arc::clone(&store_calls);
        let delete_calls_c = Arc::clone(&delete_calls);

        let spy = SpyKeychain::new()
            .with_on_store(move |_slot, _policy, _secret| {
                store_calls_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .with_on_delete(move |_slot| {
                delete_calls_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });

        let gmk_slot = KeychainSlot::pen_gmk(gid);
        let owner_slot = KeychainSlot::owner_key(gid);

        spy.store_hot_secret(
            &HotKeySlot::PenGmk(gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            &[0x11; 32],
        )
        .expect("store hot");
        spy.store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            owner_sk.as_bytes(),
        )
        .expect("store owner");
        assert_eq!(store_calls.load(Ordering::SeqCst), 2);

        let _ = spy.load_hot_secret(&HotKeySlot::PenGmk(gid)).unwrap();
        let _ = spy
            .load_owner_secret(&OwnerKeySlot::OwnerSigningKey(gid))
            .unwrap();
        let _ = spy.load_secret(&owner_slot).unwrap();

        assert_eq!(spy.load_count(&gmk_slot), 1);
        assert_eq!(spy.owner_key_loads(gid), 2);
        assert_eq!(spy.total_loads(), 3);
        assert_eq!(spy.loaded_slots().len(), 3);

        spy.reset_counts();
        assert_eq!(spy.total_loads(), 0);
        assert_eq!(spy.owner_key_loads(gid), 0);

        spy.delete_secret(&gmk_slot).expect("delete gmk");
        assert_eq!(delete_calls.load(Ordering::SeqCst), 1);

        // Fault-injection via with_on_load aborts load while still recording the attempt.
        let failing_spy = SpyKeychain::new().with_on_load(|slot| {
            Err(CliError::Config(format!(
                "injected load failure for {}",
                slot.slot_id()
            )))
        });
        let err = failing_spy
            .load_secret(&owner_slot)
            .expect_err("injected load failure must propagate");
        assert!(err.to_string().contains("injected load failure"));
        assert_eq!(failing_spy.owner_key_loads(gid), 1);
    }
}
