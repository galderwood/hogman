//! Zero-internet 3-container sealed sidecar (`hogman-sidecar` + `hogman-bridge`)
//! Unix-socket security, `SO_PEERCRED` verification, and CA bundle freshness loader.
//!
//! Security contracts (V1 parity + V2 Blueprint Section 4.3.3):
//! - Default sealed container UID/GID is `65532:65532` with `0700` socket directory
//!   and `0600` Unix domain socket (optional `0750`/`0660` shared-GID mode for direct
//!   Unix-socket applications).
//! - Ancestor directory walk + `O_NOFOLLOW` parent verification + non-symlink socket
//!   verification + kernel `SO_PEERCRED` (`LOCAL_PEERCRED` on BSD/macOS) peer UID/GID
//!   verification on BOTH bridge accept and sidecar connect.
//! - `bridge` mode (`network_mode: none`) binds atomically via a private staging dir
//!   and forwards strictly to a loopback IP literal (`127.0.0.1:<port>` or `[::1]:<port>`).
//! - Runtime `SSL_CERT_FILE` and optional `:ro` host CA bind-mount take precedence over
//!   baked `/etc/ssl/certs/ca-certificates.crt` and compiled-in `webpki-roots`, logging
//!   a clear warning if the baked CA bundle build timestamp is older than 12 months.

mod bridge;
mod ca_bundle;
mod peercred;

#[cfg(test)]
mod tests;

#[cfg(unix)]
pub use bridge::{run_bridge, run_reverse_bridge};
pub use bridge::{
    BridgeConfig, DEFAULT_BRIDGE_MAX_CONNS, ReverseBridgeConfig, validate_reverse_bridge_peer_uid,
};
#[cfg(test)]
use ca_bundle::load_ca_bundle_with_env;
pub use ca_bundle::{
    BAKED_CA_STALE_THRESHOLD_SECS, CaBundleConfig, CaBundleReport, CaBundleSource,
    DEFAULT_BAKED_CA_PATH, DEFAULT_BAKED_CA_TIMESTAMP_PATH, load_ca_bundle,
};
pub use peercred::{
    PRIVATE_DIR_MODE, PRIVATE_SOCK_MODE, SHARED_GID_DIR_MODE, SHARED_GID_SOCK_MODE, SIDECAR_GID,
    SIDECAR_UID, UnixPeerCredPolicy, UnixSocketAccessMode, validate_loopback_tcp_addr,
    validate_loopback_tcp_target, validate_unix_socket_path,
};
#[cfg(unix)]
pub use peercred::{
    check_unix_socket_health, connect_verified_unix_socket, unix_o_directory, unix_o_nofollow,
    unix_o_nonblock, verify_safe_ancestor_dirs, verify_unix_socket_nofollow,
    verify_unix_socket_nofollow_for_policy, verify_unix_socket_parent_nofollow,
    verify_unix_socket_parent_nofollow_for_policy,
};
#[cfg(target_os = "linux")]
pub use peercred::unix_o_path;
