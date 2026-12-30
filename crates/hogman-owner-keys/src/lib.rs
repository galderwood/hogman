//! Hogman V2 cold pen-owner key custody, `HGO1` Argon2id password-sealed vaults, and unified
//! device keychains (`RT-15` / `#5608` / `I-137`).
//!
//! Strictly separated from hot-only `hogman-client-core` so background daemon hot paths and
//! API servers cannot reach `sk_owner`, `owner_dk`, `OwnerKeyVault`, `KeychainStore`,
//! `LocalFileKeychain`, `HGO1`, or `argon2` at the Cargo crate boundary.
//!
//! Defines NO `dev-client` feature flag (`RT-2` / `RT-12`); reads
//! `hogman_client_core::dev_guard::BUILD_CHANNEL_TAG` directly for `HGO1` AAD channel binding.

#![forbid(unsafe_code)]

mod hgo1;
mod owner_vault;
mod unified;

#[cfg(test)]
mod tests;

pub use hgo1::{
    DEFAULT_ARGON2_LANES, DEFAULT_ARGON2_MEM_KIB, DEFAULT_ARGON2_TIME_COST, HGO1_VERSION,
    Hgo1BundleKind, Hgo1Header, Hgo1KdfParams, Hgo1Provider, Hgo1PublicMeta, MAX_ARGON2_LANES,
    MAX_ARGON2_MEM_KIB, MAX_ARGON2_TIME_COST, MAX_HGO1_CIPHERTEXT_BYTES, MAX_OWNER_PASSWORD_BYTES,
    MIN_ARGON2_LANES, MIN_ARGON2_MEM_KIB, MIN_ARGON2_TIME_COST, MIN_HGO1_CIPHERTEXT_BYTES,
    MIN_OWNER_PASSWORD_CHARS, UnlockedPendingOwnerKeys, current_hgo1_env_tag, parse_hgo1_header,
    seal_active_hgo1_bundle, seal_pending_hgo1_bundle, strip_single_trailing_newline,
    unseal_active_hgo1_bundle, unseal_pending_hgo1_bundle, validate_new_owner_password,
    validate_unlock_owner_password,
};
pub use owner_vault::{
    HGO1_VAULT_MAGIC, KeyKind, KeychainSlot, OWNER_UNLOCK_ABSOLUTE_CAP, OWNER_UNLOCK_IDLE_TIMEOUT,
    OwnerCustodyKind, OwnerKeyAccess, OwnerKeySlot, OwnerKeyVault, OwnerKeyVaultStore,
    OwnerUnlockCache, OwnerVaultInspection, StagedOwnerKemSlotInfo, StagedOwnerKeySlotInfo,
    UnlockedOwnerKeys, inspect_owner_state_from_owner_slots, open_owner_vault,
    open_owner_vault_readonly, owner_store_has_local_custody, pen_has_local_owner_custody,
    try_load_unattended_from_owner_slots,
};
pub use unified::{
    DeviceKeychains, InMemoryKeychain, KeychainStore, LocalFileKeychain, SessionDeviceKeychains,
    open_device_keychains, open_session_keychains,
};
