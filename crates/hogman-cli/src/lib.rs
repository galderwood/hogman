//! Hogman V2 desktop client library: hardened blind `CONNECT` PQ SNI-pinning proxy,
//! direct `http://127.0.0.1:<ephemeral>/` pairing-code Admin UI with pre-`hyper`
//! streaming `Cookie:` discard filter, read-only Native Messaging host, static 1-line
//! PAC generator, client state/keychain/quarantine store, direct-only game tunnel
//! client, and `hogman doctor` diagnostics.

#![forbid(unsafe_code)]

pub mod admin_ui;
pub mod blind_proxy;
pub mod browser_setup;
pub mod cli;
pub mod config;
pub mod cookie_filter;
pub mod daemon;
pub mod doctor;
pub mod game_client;
pub mod native_host;
pub mod net_bind;
pub mod ops;
pub mod pac;
pub mod peer_uid;
pub mod registry_client;
pub mod service;
pub mod state;
pub mod tui;
pub mod update;

#[cfg(test)]
#[path = "../tests/common/mock_registry.rs"]
pub(crate) mod mock_registry;

use thiserror::Error;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Top-level error type for `hogman-cli`.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("transport error: {0}")]
    Net(#[from] hogman_net::NetError),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CliError>;
