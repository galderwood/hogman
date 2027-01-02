//! Hogman V2 mobile-clean hot-only client core library:
//! - Hardened local client state, authority log verification, PO Box persistence,
//!   and hot daemon/device keychain (`state`) — strictly zero cold `sk_owner` / `HGO1` / `argon2`
//! - User configuration (`config`), upstream HTTPS registry client (`registry_client`)
//! - Share, certificate status, and PO Box query helpers (`share_query`, `cert_status`,
//!   `pobox_query`)
//! - Compile-time `dev-client` (`hogman-dev`) isolation guards (`dev_guard`).

#![forbid(unsafe_code)]

pub mod cert_status;
pub mod config;
pub mod dev_guard;
pub mod pobox_query;
pub mod registry_client;
pub mod share_query;
pub mod signup_client;
pub mod state;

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

/// Formats a Unix timestamp (seconds since 1970-01-01 00:00:00 UTC) as a concise human-readable
/// UTC date/time string like `2026-12-24 22:15 UTC` without external date-library dependencies.
pub fn format_unix_brief(ts_unix: i64) -> String {
    let days = ts_unix.div_euclid(86_400);
    let secs_of_day = ts_unix.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;

    // Howard Hinnant's proleptic Gregorian civil_from_days algorithm (exact for all i64 timestamps).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{minute:02} UTC")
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
