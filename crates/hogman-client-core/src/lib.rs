//! Hogman V2 hot-only client core library:
//! - Hardened local client state, authority log verification, PO Box persistence, wakes store,
//!   and hot daemon/device keychain (`state`) — strictly zero cold `sk_owner` / `HGO1` / `argon2`
//! - User configuration (`config`), upstream HTTPS registry client (`registry_client`)
//! - Cross-process exclusive `daemon.lock` and rotating secret-scrubbing `daemon.log` (`lock_log`)
//! - Pure-safe loopback peer UID/SID verification (`peer_uid`), exclusive loopback socket binds
//!   (`net_bind`), static 1-line PAC generation (`pac`), Windows SDDL/ACL verifier (`windows_acl`),
//!   and compile-time `dev-client` (`hogman-dev`) isolation guards (`dev_guard`).

#![forbid(unsafe_code)]

pub mod config;
pub mod dev_guard;
pub mod lock_log;
pub mod net_bind;
pub mod pac;
pub mod peer_uid;
pub mod registry_client;
pub mod state;
pub mod windows_acl;

use std::time::{SystemTime, UNIX_EPOCH};

use hogman_dag::is_forbidden_display_char;
use thiserror::Error;
use url::Url;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Top-level error type for Hogman V2 client crates.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Config(String),

    #[error("corrupt client_state.json: {0}")]
    CorruptState(String),

    #[error("owner key vault is locked for pen {}", group_id.to_hex())]
    OwnerVaultLocked { group_id: hogman_dag::GroupId },

    #[error("incorrect owner password")]
    WrongOwnerPassword,

    #[error("{0}")]
    Net(#[from] hogman_net::NetError),

    #[error("{0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("{0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CliError>;

/// Returns the current Unix timestamp in whole seconds (clamped to `0` on pre-epoch clocks).
pub fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Escapes any forbidden control, BiDi, zero-width, variation-selector, or Unicode tag
/// character via the shared [`hogman_dag::is_forbidden_display_char`] predicate before writing
/// untrusted metadata to a terminal.
pub fn sanitize_cli_display(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_forbidden_display_char(ch) {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Formats a relay [`Url`] into its canonical string form (trimming a lone root trailing `/`
/// so `"https://relay.example/"` normalizes to `"https://relay.example"`).
pub fn canonical_relay_url_str(url: &Url) -> String {
    let raw = url.as_str();
    if url.path() == "/" && url.query().is_none() && url.fragment().is_none() {
        raw.trim_end_matches('/').to_owned()
    } else {
        raw.to_owned()
    }
}
