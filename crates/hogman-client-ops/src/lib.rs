//! Hogman V2 reusable pen, membership, directory, share, PO Box, wake, recovery, sync, and
//! per-user background service operations shared between the `hogman` CLI, `DaemonRuntime`, and
//! `hogman vt100`.
//!
//! Reads compile-time `dev-client` (`hogman-dev`, D-117) isolation directly from
//! [`hogman_client_core::dev_guard::IS_DEV_CLIENT`] without defining a local `dev-client`
//! feature (`RT-12a`).

#![forbid(unsafe_code)]

pub mod ops;
pub mod service;

#[cfg(unix)]
pub(crate) use hogman_client_core::peer_uid;
pub(crate) use hogman_client_core::{
    CliError, Result, config, dev_guard, lock_log, registry_client,
};

pub(crate) mod state {
    pub use hogman_client_core::state::*;
    pub use hogman_owner_keys::*;
}

#[cfg(test)]
pub(crate) use hogman_test_support::mock_registry;
