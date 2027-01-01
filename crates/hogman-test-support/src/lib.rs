//! Dev-only shared test harnesses (`MockRegistry` and lightweight `pobox_door_mock`) for
//! Hogman V2 client crates. Never depended on by production `[dependencies]`.

#![forbid(unsafe_code)]

pub mod env;
pub mod fault_proxy;
pub mod mock_registry;
pub mod pobox_door_mock;

pub use env::{InMemoryHotKeychain, InMemoryOwnerVault, SpyHotKeychain, SpyOwnerVault};
pub use fault_proxy::spawn_selective_fault_proxy;
pub use mock_registry::{DEFAULT_MOCK_RELAY_URL, EntriesMetaOverride, MockFaults, MockRegistry};

#[cfg(test)]
mod tests {
    use super::MockRegistry;

    #[tokio::test]
    async fn mock_registry_starts_and_shuts_down() {
        let registry = MockRegistry::start().await;
        assert_eq!(registry.public_url().scheme(), "http");
        registry.shutdown().await;
    }
}
