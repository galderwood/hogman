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

mod protocol;
mod transport;

#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;

use thiserror::Error;

pub use protocol::{
    DaemonSnapshotSource, NativeErrorResponse, NativeHostSnapshot, NativePenEntry, SnapshotFuture,
    read_native_frame, run_native_host_loop, write_native_frame,
};
#[cfg(windows)]
pub use transport::NamedPipeSnapshotSource;
pub use transport::validate_windows_pipe_name;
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

    #[error("daemon socket security check failed: {0}")]
    InsecureDaemonSocket(String),

    #[error("invalid snapshot data: {0}")]
    InvalidSnapshot(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Generates a Chrome Native Messaging manifest JSON for `network.hogman.browser`.
pub fn chrome_native_manifest_json(binary_path: &Path, extension_ids: &[&str]) -> String {
    let origins: Vec<String> = extension_ids
        .iter()
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Hogman V2 read-only local proxy port discovery host",
        "path": binary_path,
        "type": "stdio",
        "allowed_origins": origins,
    }))
    .expect("valid manifest JSON")
}

/// Generates a Firefox Native Messaging manifest JSON for `network.hogman.browser`.
pub fn firefox_native_manifest_json(binary_path: &Path, extension_ids: &[&str]) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Hogman V2 read-only local proxy port discovery host",
        "path": binary_path,
        "type": "stdio",
        "allowed_extensions": extension_ids,
    }))
    .expect("valid manifest JSON")
}
