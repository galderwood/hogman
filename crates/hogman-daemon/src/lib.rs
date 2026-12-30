//! Hogman V2 desktop client daemon runtime, blind PQ `CONNECT` SNI-pinning proxy, direct-only
//! game/stream/send planes, read-only Native Messaging host, and browser setup automation.
//!
//! Reads compile-time `dev-client` (`hogman-dev`, D-117) isolation directly from
//! [`hogman_client_core::dev_guard::IS_DEV_CLIENT`] without defining a local `dev-client`
//! feature (`RT-12a`).

#![forbid(unsafe_code)]

pub mod blind_proxy;
pub mod browser_setup;
pub mod daemon;
pub mod game_client;
pub mod native_host;
pub mod send;
pub mod stream_forward;

#[cfg(test)]
pub(crate) use hogman_client_core::{CliError, Result};
pub(crate) use hogman_client_core::{
    config, dev_guard, net_bind, peer_uid, registry_client, sanitize_cli_display,
};
pub(crate) use hogman_client_ops::{ops, service};

pub(crate) mod state {
    pub use hogman_client_core::state::*;
    pub use hogman_owner_keys::*;
}

#[cfg(test)]
pub(crate) use hogman_test_support::mock_registry;
