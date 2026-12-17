//! Strictly local-only configuration for `hogman-hostd` and sealed sidecars.
//!
//! Security invariant (V2 Blueprint Section 4.3.3):
//! - All upstream targets (`http://`, `https://`, `unix://`, static folder path,
//!   and `tcp:`/`udp:`/`tcp+udp:` game ports) live exclusively in local `hostd`
//!   configuration and are NEVER read from or mutated by remote Layer-0/1 logs.
//! - Every share FQDN is validated against the V2 flattened single-label grammar
//!   (`<share>--<pen>.<pen-apex>` or `<share>--<subpen>--<pen>.<pen-apex>`) and
//!   bound strictly to its configured `ShareScope`.

mod hostd;
mod secret_io;
mod share;

#[cfg(test)]
mod tests;

pub use hostd::{
    DEFAULT_HTTP_HEADER_TIMEOUT, DEFAULT_MAX_REQUESTS_PER_SHARE, DEFAULT_MAX_STREAMS_PER_PEER,
    DEFAULT_TLS_HANDSHAKE_TIMEOUT, HostdConfig, RegistryWatchConfig,
};
#[cfg(unix)]
pub use secret_io::current_effective_uid;
pub use secret_io::{
    MAX_HOSTD_CONFIG_FILE_BYTES, MAX_HOSTD_KEY_FILE_BYTES, is_loopback_control_plane_host,
    read_private_secret_file, validate_control_plane_url,
};
pub use share::{
    GAME_PORT_DENYLIST, GAME_PORT_MIN, GameProtocol, SetCookieGuardMode, ShareConfig, ShareScope,
    UpstreamTarget, is_denied_game_port, parse_spki_sha256_pin, validate_upstream_target,
};
