//! Strict local target validation for `hogman-hostd` (`#4395`, D-92).
//!
//! Pure validation rules live in [`hogman_net::target_validation`]; this module provides
//! `HostdError`-typed wrappers, `GameProtocol` string parsing, and no-follow
//! `cap_std::fs::Dir` opening on Unix and Windows.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use url::Url;

pub use hogman_net::target_validation::TargetValidationPolicy;

use crate::config::GameProtocol;
use crate::{HostdError, Result};

/// Validates a target IP address against [`TargetValidationPolicy`], returning the
/// canonical unmapped [`IpAddr`].
pub fn validate_target_ip(ip: IpAddr, policy: &TargetValidationPolicy) -> Result<IpAddr> {
    Ok(hogman_net::target_validation::validate_target_ip(
        ip, policy,
    )?)
}

/// Checks whether `(ip, is_loopback, port)` collides with one of `hostd`'s own bound
/// or configured ports/addresses.
pub fn check_forbidden_self_target(
    ip: Option<IpAddr>,
    is_loopback: bool,
    port: u16,
    policy: &TargetValidationPolicy,
) -> Result<()> {
    Ok(hogman_net::target_validation::check_forbidden_self_target(
        ip,
        is_loopback,
        port,
        policy,
    )?)
}

/// Strictly validates a local Web share target URL (`http://` or `https://`).
pub fn validate_web_target(raw_url: &str, policy: &TargetValidationPolicy) -> Result<Url> {
    Ok(hogman_net::target_validation::validate_web_target(
        raw_url, policy,
    )?)
}

/// Strictly parses a Game share transport protocol string (`"tcp"`, `"udp"`, or `"tcp_udp"`).
pub fn parse_game_protocol(raw: &str) -> Result<GameProtocol> {
    match hogman_dag::GameProtocol::parse_strict(raw) {
        Ok(hogman_dag::GameProtocol::Tcp) => Ok(GameProtocol::Tcp),
        Ok(hogman_dag::GameProtocol::Udp) => Ok(GameProtocol::Udp),
        Ok(hogman_dag::GameProtocol::TcpUdp) => Ok(GameProtocol::TcpUdp),
        Err(err) => Err(HostdError::Config(err.to_string())),
    }
}

/// Strictly validates a Direct-Only Game share backend address (`<ip>:<port>` or
/// `localhost:<port>`) against D-92 port restrictions and [`TargetValidationPolicy`].
pub fn validate_game_backend_addr(
    raw: &str,
    policy: &TargetValidationPolicy,
) -> Result<SocketAddr> {
    Ok(hogman_net::target_validation::validate_game_backend_addr(
        raw, policy,
    )?)
}

/// Strictly validates both game transport protocol and backend address (`D-92`).
pub fn validate_game_target(
    game_proto: &str,
    backend_addr: &str,
    policy: &TargetValidationPolicy,
) -> Result<(GameProtocol, SocketAddr)> {
    let proto = parse_game_protocol(game_proto)?;
    let addr = validate_game_backend_addr(backend_addr, policy)?;
    Ok((proto, addr))
}

#[cfg(unix)]
pub(crate) fn verify_trusted_os_compat_symlink(
    cur: &Path,
    parent_dir: &Path,
    lmeta: &std::fs::Metadata,
) -> Result<bool> {
    Ok(hogman_net::target_validation::verify_trusted_os_compat_symlink(cur, parent_dir, lmeta)?)
}

pub(crate) fn validate_folder_path_policy(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> Result<()> {
    Ok(hogman_net::target_validation::validate_folder_path_policy(
        path, policy,
    )?)
}

#[cfg(unix)]
fn open_folder_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::unix_sock::unix_o_nofollow() | crate::unix_sock::unix_o_nonblock())
        .open(path)
}

#[cfg(windows)]
fn open_folder_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    hogman_net::target_validation::open_windows_folder_nofollow(path)
}

/// Validates a static folder share target path using `O_NOFOLLOW | O_NONBLOCK` on Unix,
/// pure-safe ancestor/leaf reparse-point confinement on Windows, and failing closed on
/// other platforms.
pub fn validate_folder_target(path: &Path, policy: &TargetValidationPolicy) -> Result<PathBuf> {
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
        Err(HostdError::Config(
            "folder shares are not supported on this platform".to_owned(),
        ))
    }
}

#[cfg(all(test, any(unix, windows)))]
pub(crate) fn validate_folder_target_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> Result<PathBuf> {
    Ok(
        hogman_net::target_validation::validate_folder_target_with_home(
            path,
            policy,
            home_dir,
            open_folder_nofollow,
        )?,
    )
}

/// Opaque identity of an opened static folder root directory (`(dev, ino)` on Unix;
/// unique monotonic generation on Windows/non-Unix) used by `ShareRouteKey` to detect
/// delete-and-recreate or atomic directory replacement at the same path during live reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
pub(crate) struct FolderRootIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    generation: u64,
}

/// Validates `path` with [`validate_folder_target`] and returns both the opened
/// `cap_std::fs::Dir` handle and its [`FolderRootIdentity`] read directly from the
/// validated no-follow directory handle on Unix and Windows.
pub(crate) fn open_validated_folder_dir_with_identity(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> Result<(cap_std::fs::Dir, FolderRootIdentity)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let home = std::env::var_os("HOME").map(PathBuf::from);
        let dir_file = hogman_net::target_validation::open_validated_folder_file_with_home(
            path,
            policy,
            home.as_deref(),
            open_folder_nofollow,
        )?;
        let meta = dir_file.metadata().map_err(|err| {
            HostdError::Config(format!(
                "failed to stat validated folder {}: {err}",
                path.display()
            ))
        })?;
        let identity = FolderRootIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        };
        Ok((cap_std::fs::Dir::from_std_file(dir_file), identity))
    }
    #[cfg(windows)]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_WIN_FOLDER_GEN: AtomicU64 = AtomicU64::new(1);

        let home = hogman_net::target_validation::default_user_home_dir();
        let dir_file = hogman_net::target_validation::open_validated_folder_file_with_home(
            path,
            policy,
            home.as_deref(),
            open_folder_nofollow,
        )?;
        let identity = FolderRootIdentity {
            generation: NEXT_WIN_FOLDER_GEN.fetch_add(1, Ordering::Relaxed),
        };
        Ok((cap_std::fs::Dir::from_std_file(dir_file), identity))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, policy);
        Err(HostdError::Config(
            "folder shares are not supported on this platform".to_owned(),
        ))
    }
}

/// Validates `path` with [`validate_folder_target`] and returns an already-opened
/// `cap_std::fs::Dir` handle created from the validated no-follow directory handle
/// on Unix and Windows.
pub fn open_validated_folder_dir(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> Result<cap_std::fs::Dir> {
    open_validated_folder_dir_with_identity(path, policy).map(|(dir, _)| dir)
}
