//! Read-only Chrome/Firefox Native Messaging host (`network.hogman.browser`) and
//! `0600` local Unix socket / Windows named-pipe daemon snapshot bridge.
//!
//! Security contracts:
//! - Strictly READ-ONLY: only `list_pens` and `watch` queries are permitted; any
//!   unknown or mutating operation is rejected.
//! - Uses Chrome/Firefox standard 4-byte little-endian (`u32 LE`) length-prefixed
//!   JSON framing on stdio with strict incoming (`<= 64 KiB`) and outgoing (`<= 1 MiB`)
//!   frame caps.
//! - Verifies daemon ownership over a `0600` local Unix domain socket (rejecting
//!   symlinks, non-sockets, group/world-accessible modes, and UID mismatches via
//!   `peer_cred()`) or an owner-pinned Windows named pipe (`first_pipe_instance` +
//!   `reject_remote_clients`).
//! - Pushes strictly read-only port-discovery snapshots:
//!   `{ "ok": true, "version": "2", "pens": [{ "pen": "...", "apex": "...", "port": 54321, "up": true }] }`.

mod origin;
mod protocol;
mod transport;

#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;

use thiserror::Error;

pub use origin::{
    AllowedOrigins, BrowserCallerOrigin, NATIVE_HOST_LAUNCHER_NAME, NATIVE_HOST_MANIFEST_FILENAME,
    OFFICIAL_CHROME_EXTENSION_IDS, OFFICIAL_CHROME_WEB_STORE_URL, OFFICIAL_EDGE_EXTENSION_IDS,
    OFFICIAL_FIREFOX_ADDONS_URL, OFFICIAL_FIREFOX_EXTENSION_IDS, is_native_host_argv0,
    validate_chrome_extension_id, validate_firefox_extension_id, verify_browser_caller_origin,
};

pub use protocol::{
    DaemonSnapshotSource, MAX_NATIVE_EXITS_TOTAL, MAX_NATIVE_SHARES_PER_PEN, NativeErrorResponse,
    NativeExitEntry, NativeHostSnapshot, NativePenEntry, NativeShareEntry, SnapshotFuture,
    read_native_frame, run_native_host_loop, write_native_frame,
};
#[cfg(windows)]
pub(crate) use transport::map_win_proc_pipe_bind_error;
#[cfg(windows)]
pub use transport::NamedPipeSnapshotSource;
#[cfg(unix)]
pub(crate) use transport::bind_hardened_unix_listener;
pub use transport::{
    DaemonSnapshotServer, MAX_DAEMON_IPC_BYTES, check_daemon_socket_status, daemon_snapshot_source,
    fetch_live_daemon_proxy_ports, proxy_ports_from_native_snapshot, spawn_native_snapshot_watcher,
    validate_windows_pipe_name,
};
#[cfg(unix)]
pub use transport::{
    UnixDaemonSnapshotServer, UnixSocketSnapshotSource, current_effective_uid,
    verify_unix_socket_ownership,
};

/// Registered Chrome and Firefox Native Messaging host identifier.
pub const NATIVE_HOST_NAME: &str = "network.hogman.browser";

/// Native Messaging wire protocol version emitted by Hogman V2.
pub const NATIVE_HOST_PROTOCOL_VERSION: &str = "2";

/// Maximum incoming Native Messaging JSON request payload size (64 KiB).
pub const MAX_INCOMING_NATIVE_FRAME_BYTES: usize = 64 * 1024;

/// Maximum outgoing Native Messaging JSON response payload size (1 MiB, Chrome limit).
pub const MAX_OUTGOING_NATIVE_FRAME_BYTES: usize = 1024 * 1024;

/// Errors returned by the Native Messaging host or local daemon IPC verifier.
#[derive(Debug, Error)]
pub enum NativeHostError {
    #[error("native messaging frame size {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },

    #[error("{0}")]
    InsecureDaemonSocket(String),

    #[error("unauthorized native messaging caller origin: {0}")]
    UnauthorizedCallerOrigin(String),

    #[error("invalid native messaging extension ID: {0}")]
    InvalidExtensionId(String),

    #[error("invalid snapshot data: {0}")]
    InvalidSnapshot(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Io(#[from] io::Error),
}

impl From<hogman_desktop_platform::unix_sock::UnixSocketError> for NativeHostError {
    fn from(err: hogman_desktop_platform::unix_sock::UnixSocketError) -> Self {
        match err {
            hogman_desktop_platform::unix_sock::UnixSocketError::InsecureDaemonSocket(msg) => {
                Self::InsecureDaemonSocket(msg)
            }
            hogman_desktop_platform::unix_sock::UnixSocketError::Io(io_err) => Self::Io(io_err),
        }
    }
}

fn is_absolute_manifest_path_str(path: &Path, path_str: &str) -> bool {
    if path.is_absolute() {
        return true;
    }
    let b = path_str.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/')
}

fn validate_manifest_binary_path(binary_path: &Path) -> Result<String, NativeHostError> {
    let clean = crate::service::strip_windows_verbatim_prefix(binary_path);
    let path_str = clean.to_str().ok_or_else(|| {
        NativeHostError::InvalidSnapshot(
            "native messaging host binary path must be valid UTF-8".to_owned(),
        )
    })?;
    if path_str.is_empty()
        || !is_absolute_manifest_path_str(&clean, path_str)
        || path_str.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(NativeHostError::InvalidSnapshot(format!(
            "native messaging host binary path must be an absolute path without control characters (got {path_str:?})"
        )));
    }
    Ok(path_str.to_owned())
}

/// Generates a Chrome/Chromium/Brave/Edge/Arc/Vivaldi Native Messaging manifest JSON for
/// `network.hogman.browser`, strictly validating the absolute path and every extension ID
/// (never allowing wildcards or empty allowlists).
pub fn chrome_native_manifest_json(
    binary_path: &Path,
    extension_ids: &[&str],
) -> Result<String, NativeHostError> {
    let path_str = validate_manifest_binary_path(binary_path)?;
    if extension_ids.is_empty() {
        return Err(NativeHostError::InvalidExtensionId(
            "Chrome Native Messaging manifest requires at least one validated extension ID"
                .to_owned(),
        ));
    }
    let mut origins = Vec::with_capacity(extension_ids.len());
    for &id in extension_ids {
        validate_chrome_extension_id(id)?;
        origins.push(format!("chrome-extension://{id}/"));
    }
    let json = serde_json::to_string_pretty(&serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Hogman V2 read-only local proxy port discovery host",
        "path": path_str,
        "type": "stdio",
        "allowed_origins": origins,
    }))?;
    Ok(format!("{json}\n"))
}

/// Generates a Firefox/LibreWolf Native Messaging manifest JSON for `network.hogman.browser`,
/// strictly validating the absolute path and every Gecko extension ID (never allowing wildcards
/// or empty allowlists).
pub fn firefox_native_manifest_json(
    binary_path: &Path,
    extension_ids: &[&str],
) -> Result<String, NativeHostError> {
    let path_str = validate_manifest_binary_path(binary_path)?;
    if extension_ids.is_empty() {
        return Err(NativeHostError::InvalidExtensionId(
            "Firefox Native Messaging manifest requires at least one validated extension ID"
                .to_owned(),
        ));
    }
    for &id in extension_ids {
        validate_firefox_extension_id(id)?;
    }
    let json = serde_json::to_string_pretty(&serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Hogman V2 read-only local proxy port discovery host",
        "path": path_str,
        "type": "stdio",
        "allowed_extensions": extension_ids,
    }))?;
    Ok(format!("{json}\n"))
}
