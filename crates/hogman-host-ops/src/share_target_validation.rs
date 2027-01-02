//! Strict local `shares.json` schema re-exports from [`hogman_hostd`] and `anyhow`-typed
//! wrappers around [`hogman_net::target_validation`] for `hogman share` (`#4395`, D-92).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use url::Url;

use hogman_dag::StreamProto;

pub use hogman_hostd::config::{
    LOCAL_SHARES_FILE_VERSION, LocalShareKind, LocalShareSpec, LocalSharesFile,
};
pub use hogman_net::target_validation::{
    GAME_PORT_DENYLIST, GAME_PORT_MIN, TargetValidationPolicy, is_denied_game_port,
};

/// Loads [`LocalSharesFile`] from `path` with `0600`/`0400` + `O_NOFOLLOW` + UID verification.
pub fn load_local_shares_file_optional(path: &Path) -> anyhow::Result<Option<LocalSharesFile>> {
    Ok(LocalSharesFile::load_from_file_optional(path)?)
}

/// Atomically writes [`LocalSharesFile`] to `path` with `0600` + `O_NOFOLLOW` + symlink refusal.
pub fn save_local_shares_file(path: &Path, file_data: &LocalSharesFile) -> anyhow::Result<()> {
    Ok(file_data.save_to_file(path)?)
}

/// Strictly validates a local Web share target URL (`http://` or `https://`).
pub fn validate_web_target(raw_url: &str, policy: &TargetValidationPolicy) -> anyhow::Result<Url> {
    Ok(hogman_net::target_validation::validate_web_target(
        raw_url, policy,
    )?)
}

/// Strictly validates a Direct-Only Game share backend (`<ip>:<port>` or `localhost:<port>`),
/// D-92 port restrictions, and strict `tcp|udp|tcp_udp` protocol.
pub fn validate_game_target(
    proto: StreamProto,
    backend_addr: &str,
    policy: &TargetValidationPolicy,
) -> anyhow::Result<(StreamProto, SocketAddr)> {
    Ok(hogman_net::target_validation::validate_game_target(
        proto,
        backend_addr,
        policy,
    )?)
}

/// Validates that `port` is non-zero, unprivileged, and outside [`GAME_PORT_DENYLIST`].
pub fn validate_game_port(port: u16) -> anyhow::Result<()> {
    Ok(hogman_net::target_validation::validate_game_port(port)?)
}

#[cfg(unix)]
fn open_folder_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(hogman_client_core::state::unix_o_nofollow() | hogman_client_core::state::unix_o_nonblock())
        .open(path)
}

#[cfg(windows)]
fn open_folder_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    hogman_net::target_validation::open_windows_folder_nofollow(path)
}

/// Strictly validates a static folder share target path with `O_NOFOLLOW | O_NONBLOCK` on Unix,
/// pure-safe ancestor/leaf reparse-point confinement on Windows, and failing closed on other
/// platforms.
pub fn validate_folder_target(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> anyhow::Result<PathBuf> {
    #[cfg(any(unix, windows))]
    {
        Ok(hogman_net::target_validation::validate_folder_target(
            path,
            policy,
            open_folder_nofollow,
        )?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, policy);
        anyhow::bail!("folder shares are not supported on this platform");
    }
}

#[cfg(all(test, unix))]
pub(crate) fn validate_folder_target_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    Ok(
        hogman_net::target_validation::validate_folder_target_with_home(
            path,
            policy,
            home_dir,
            open_folder_nofollow,
        )?,
    )
}
