//! Hogman V2 desktop client daemon runtime, blind PQ `CONNECT` SNI-pinning proxy, direct-only
//! stream plane, read-only Native Messaging host, and browser setup automation.
//!
//! Reads compile-time `dev-client` (`hogman-dev`, D-117) isolation directly from
//! [`hogman_client_core::dev_guard::IS_DEV_CLIENT`] without defining a local `dev-client`
//! feature (`RT-12a`).

#![forbid(unsafe_code)]

pub mod blind_proxy;
pub mod browser_setup;
pub mod daemon;
pub mod native_host;
pub mod stream_forward;

#[cfg(test)]
pub(crate) use hogman_client_core::{CliError, Result};
pub(crate) use hogman_client_core::{config, dev_guard, registry_client};
pub(crate) use hogman_desktop_platform::{net_bind, peer_uid, service};

pub(crate) mod ops {
    pub use hogman_client_ops::ops::*;
    pub use hogman_host_ops::{
        AutoRepublishHostSharesOutcome, AutoRepublishHostSharesPlan, LocalShareKind,
        LocalShareSpec, LocalStreamsFile, commit_auto_republish_local_host_shares,
        default_shares_file_path, default_streams_file_path, load_local_shares_file_optional,
        prepare_auto_republish_local_host_shares,
    };
    #[cfg(test)]
    pub use hogman_host_ops::{
        LOCAL_SHARES_FILE_VERSION, LocalAllowedPeers, LocalSharesFile, LocalStreamSpec,
        PublishHostShareRequest, PublishHostStreamRequest, PublishShareTarget, publish_host_share,
        publish_host_stream_service, remove_host_share, remove_host_stream_service,
        save_local_shares_file, sync_pen_once, wipe_pen_local_state,
    };
}

pub(crate) mod state {
    pub use hogman_client_core::state::*;
    pub use hogman_owner_keys::*;
}

#[cfg(test)]
pub(crate) use hogman_test_support::mock_registry;

#[cfg(test)]
mod surface_area_lockfile_tests;
