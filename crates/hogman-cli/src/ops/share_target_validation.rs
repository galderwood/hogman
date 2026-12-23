//! Strict local `shares.json` schema and `anyhow`-typed wrappers around
//! [`hogman_net::target_validation`] for `hogman share` (`#4395`, D-92).
//!
//! Mirrors `hogman-hostd`'s `LocalSharesFile` JSON schema byte-for-byte with zero
//! new dependencies and zero `unsafe` blocks.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use hogman_dag::GameProtocol;

pub use hogman_net::target_validation::{
    GAME_PORT_DENYLIST, GAME_PORT_MIN, TargetValidationPolicy, is_denied_game_port,
};

/// Current schema version for [`LocalSharesFile`] (matches `hogman-hostd`).
pub const LOCAL_SHARES_FILE_VERSION: u32 = 1;

/// Maximum allowed size of a local `shares.json` file (`256 KiB`).
pub const MAX_LOCAL_SHARES_FILE_BYTES: u64 = 256 * 1024;

/// Maximum allowed size of a local `hostd.pid` file (`64 bytes`).
pub const MAX_HOSTD_PID_FILE_BYTES: u64 = 64;

/// Mirror of `hogman_hostd::ssrf::IdentityHeaderConfig`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIdentityHeaderConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// Mirror of `hogman_hostd::config::SetCookieGuardMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSetCookieGuardMode {
    #[default]
    Strip,
    Reject,
}

/// Mirror of `hogman_hostd::config::LocalShareKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalShareKind {
    Web,
    Folder,
    Game,
}

/// Mirror of `hogman_hostd::config::LocalSharesFile` (exact JSON schema parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSharesFile {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug: Option<String>,
    #[serde(default)]
    pub shares: Vec<LocalShareSpec>,
}

fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Mirror of `hogman_hostd::config::LocalShareSpec` (exact JSON schema parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalShareSpec {
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    pub kind: LocalShareKind,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_ca_pem: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_cert_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_server_name: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub allow_directory_listing: bool,
    #[serde(default = "default_true")]
    pub download_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub trusted_site: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_proto: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_addr: Option<String>,

    #[serde(default)]
    pub identity_headers: LocalIdentityHeaderConfig,
    #[serde(default)]
    pub set_cookie_guard: LocalSetCookieGuardMode,
}

impl LocalSharesFile {
    pub fn empty(pen_slug: Option<String>) -> Self {
        Self {
            version: LOCAL_SHARES_FILE_VERSION,
            pen_slug,
            shares: Vec::new(),
        }
    }

    pub fn upsert_share(&mut self, spec: LocalShareSpec) {
        if let Some(existing) = self.shares.iter_mut().find(|s| s.slug == spec.slug) {
            *existing = spec;
        } else {
            self.shares.push(spec);
        }
    }

    pub fn remove_share(&mut self, slug: &str) -> bool {
        let before = self.shares.len();
        self.shares.retain(|s| s.slug != slug);
        self.shares.len() != before
    }
}

/// Strictly validates a local Web share target URL (`http://` or `https://`).
pub fn validate_web_target(raw_url: &str, policy: &TargetValidationPolicy) -> anyhow::Result<Url> {
    Ok(hogman_net::target_validation::validate_web_target(raw_url, policy)?)
}

/// Strictly validates a Direct-Only Game share backend (`<ip>:<port>` or `localhost:<port>`),
/// D-92 port restrictions, and strict `tcp|udp|tcp_udp` protocol.
pub fn validate_game_target(
    proto: GameProtocol,
    backend_addr: &str,
    policy: &TargetValidationPolicy,
) -> anyhow::Result<(GameProtocol, SocketAddr)> {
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
pub(super) fn is_allowed_os_compat_symlink(
    cur: &Path,
    parent_dir: &Path,
    lmeta: &std::fs::Metadata,
) -> anyhow::Result<bool> {
    Ok(hogman_net::target_validation::verify_trusted_os_compat_symlink(
        cur, parent_dir, lmeta,
    )?)
}

#[cfg(unix)]
fn open_folder_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock())
        .open(path)
}

/// Strictly validates a static folder share target path with `O_NOFOLLOW | O_NONBLOCK` on Unix;
/// fails closed on non-Unix platforms.
pub fn validate_folder_target(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    {
        Ok(hogman_net::target_validation::validate_folder_target(
            path,
            policy,
            open_folder_nofollow,
        )?)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, policy);
        anyhow::bail!(
            "folder shares are not yet supported on non-Unix platforms (pending native reparse-point confinement)"
        );
    }
}

#[cfg(all(test, unix))]
pub(crate) fn validate_folder_target_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    Ok(hogman_net::target_validation::validate_folder_target_with_home(
        path,
        policy,
        home_dir,
        open_folder_nofollow,
    )?)
}
