//! Strictly local `0600` `O_NOFOLLOW` shares file (`LocalSharesFile`) and PID file
//! (`PidFileGuard`) for GMK-free `hogman-hostd` live `SIGHUP` reloading (`#4393`, `#4395`, `#4402`).
//!
//! Exported publicly from `hogman_hostd::config` so `hogman-cli` (`hogman share`)
//! shares the exact same validated JSON schema, strict `0600` atomic writer, PID file
//! reader, and target validation rules without any control socket.

use std::collections::HashSet;
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;

use hogman_acme::ShareFqdn;
use serde::{Deserialize, Serialize};

use super::secret_io::CONFIG_TMP_NONCE;
#[cfg(unix)]
use super::secret_io::current_effective_uid;
#[cfg(unix)]
use super::target_validation::verify_trusted_os_compat_symlink;
use super::target_validation::{
    TargetValidationPolicy, validate_folder_target, validate_game_target, validate_web_target,
};
use super::{SetCookieGuardMode, ShareConfig, ShareScope, UpstreamTarget, parse_spki_sha256_pin};
use crate::ssrf::IdentityHeaderConfig;
use crate::{HostdError, Result};

/// Current schema version for [`LocalSharesFile`].
pub const LOCAL_SHARES_FILE_VERSION: u32 = 1;

/// Maximum allowed size of a local `shares.json` file (`256 KiB`).
pub const MAX_LOCAL_SHARES_FILE_BYTES: u64 = 256 * 1024;

/// Maximum allowed size of a local `hostd.pid` file (`64 bytes`).
pub const MAX_HOSTD_PID_FILE_BYTES: u64 = 64;

/// Current schema version for [`HostdRuntimeModeFile`].
pub const HOSTD_RUNTIME_MODE_FILE_VERSION: u32 = 1;

/// Maximum allowed size of a local `<pid_file>.mode.json` runtime mode file (`4 KiB`).
pub const MAX_HOSTD_RUNTIME_MODE_FILE_BYTES: u64 = 4096;

const fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Local share kind in [`LocalShareSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalShareKind {
    /// Local `http://` or `https://` reverse-proxy web share.
    Web,
    /// Confined static folder share served via `cap-std`.
    Folder,
    /// Direct-Only `ALPN_GAME` TCP/UDP game server share.
    Game,
}

/// Complete local shares file persisted as `0600` JSON alongside `hostd.json`.
///
/// `hogman-hostd` remains 100% GMK-free: this file stores only local routing targets
/// and public scope metadata (`slug`, `fqdn`),
/// never Layer-1 encrypted payloads or GMK secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSharesFile {
    /// Schema version (must equal [`LOCAL_SHARES_FILE_VERSION`] = `1`).
    pub version: u32,
    /// Optional pen slug used to derive FQDNs (`<slug>--<pen_slug>.<pen_apex>`)
    /// when `LocalShareSpec::fqdn` is omitted, and cross-checked against `fqdn`
    /// when both are set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug: Option<String>,
    /// Local share entries served by `hogman-hostd`.
    #[serde(default)]
    pub shares: Vec<LocalShareSpec>,
}

/// A single local share entry in [`LocalSharesFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalShareSpec {
    /// Canonical lowercase V2 share slug (`3..=20` chars, `[a-z0-9-]`, no `--`).
    pub slug: String,
    /// Optional explicit canonical V2 FQDN (`<slug>--<pen>.<apex>`). When omitted,
    /// derived from `slug`, `LocalSharesFile::pen_slug`, and `HostdConfig::pen_apex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// Share kind (`web`, `folder`, or `game`).
    pub kind: LocalShareKind,

    /// Local `http://` or `https://` upstream URL (Web shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_url: Option<String>,
    /// Optional explicit `Host` header sent upstream (Web shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_host: Option<String>,
    /// Optional PEM CA certificate path for `https://` upstream verification (Web shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_ca_pem: Option<PathBuf>,
    /// Optional 64-hex SHA-256 SPKI pin for `https://` upstream verification (Web shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_cert_sha256: Option<String>,
    /// Optional TLS SNI override for `https://` upstream verification (Web shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_server_name: Option<String>,

    /// Absolute non-symlink directory root served via `cap-std` (Folder shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_dir: Option<PathBuf>,
    /// Whether to render a directory listing for directories without an `index.html` (Folder shares only).
    #[serde(default = "default_true")]
    pub allow_directory_listing: bool,
    /// Strict download-only drop mode (Folder shares only): disables `index.html` auto-serving
    /// and enforces `Content-Disposition: attachment` on active web types plus `FOLDER_SANDBOX_CSP`.
    /// Defaults to `true` when omitted during deserialization so legacy pre-v0.2.1 `shares.json`
    /// entries keep their original strict download-only posture on upgrade.
    #[serde(default = "default_true")]
    pub download_only: bool,
    /// Opt-in flag disabling `STATIC_SITE_SANDBOX_CSP` for fully trusted static sites
    /// (Folder shares only; conflicts with `download_only`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub trusted_site: bool,

    /// Game transport protocol (`"tcp"`, `"udp"`, or `"tcp_udp"`; Game shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_proto: Option<String>,
    /// Local game server target (`<ip>:<port>` or `localhost:<port>`; Game shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_addr: Option<String>,

    /// Opt-in identity header forwarding (`X-Hogman-*` is ALWAYS stripped on ingress first).
    #[serde(default)]
    pub identity_headers: IdentityHeaderConfig,
    /// Optional per-share override of `Set-Cookie` wider-domain handling.
    #[serde(default)]
    pub set_cookie_guard: SetCookieGuardMode,
    /// Host-local direct-P2P-only enforcement for Web and Folder shares.
    /// Never published in `SignedHostShares`. Forbidden on `LocalShareKind::Game`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub direct_only: bool,
    /// Host-local trusted `X-Forwarded-Proto: https` and `X-Forwarded-Host: <share-fqdn>`
    /// injection for Web shares only (`None | Some(true)` = enabled, `Some(false)` = opt-out).
    /// Never published in `SignedHostShares`. Rejected fail-closed on Folder and Game shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded_headers: Option<bool>,
}

impl LocalShareSpec {
    /// Constructs a local Web (`http://` or `https://`) share specification.
    pub fn web(slug: impl Into<String>, upstream_url: impl Into<String>) -> Self {
        Self {
            slug: slug.into(),
            fqdn: None,
            kind: LocalShareKind::Web,
            upstream_url: Some(upstream_url.into()),
            upstream_host: None,
            upstream_ca_pem: None,
            upstream_cert_sha256: None,
            upstream_server_name: None,
            root_dir: None,
            allow_directory_listing: false,
            download_only: false,
            trusted_site: false,
            game_proto: None,
            backend_addr: None,
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: None,
        }
    }

    /// Constructs a local confined Folder share specification.
    pub fn folder(
        slug: impl Into<String>,
        root_dir: impl Into<PathBuf>,
        allow_directory_listing: bool,
    ) -> Self {
        Self {
            slug: slug.into(),
            fqdn: None,
            kind: LocalShareKind::Folder,
            upstream_url: None,
            upstream_host: None,
            upstream_ca_pem: None,
            upstream_cert_sha256: None,
            upstream_server_name: None,
            root_dir: Some(root_dir.into()),
            allow_directory_listing,
            download_only: false,
            trusted_site: false,
            game_proto: None,
            backend_addr: None,
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: None,
        }
    }

    /// Constructs a local Direct-Only Game share specification.
    pub fn game(
        slug: impl Into<String>,
        game_proto: impl Into<String>,
        backend_addr: impl Into<String>,
    ) -> Self {
        Self {
            slug: slug.into(),
            fqdn: None,
            kind: LocalShareKind::Game,
            upstream_url: None,
            upstream_host: None,
            upstream_ca_pem: None,
            upstream_cert_sha256: None,
            upstream_server_name: None,
            root_dir: None,
            allow_directory_listing: false,
            download_only: false,
            trusted_site: false,
            game_proto: Some(game_proto.into()),
            backend_addr: Some(backend_addr.into()),
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: None,
        }
    }

    /// Enables or disables strict download-only drop mode on a folder share spec.
    pub fn with_download_only(mut self, download_only: bool) -> Self {
        self.download_only = download_only;
        self
    }

    /// Enables or disables trusted-site mode (omits `STATIC_SITE_SANDBOX_CSP`) on a folder share spec.
    pub fn with_trusted_site(mut self, trusted_site: bool) -> Self {
        self.trusted_site = trusted_site;
        self
    }

    /// Enables or disables host-local `direct_only` enforcement on a Web or Folder share spec.
    pub fn with_direct_only(mut self, direct_only: bool) -> Self {
        self.direct_only = direct_only;
        self
    }

    /// Enables or disables trusted `X-Forwarded-Proto` / `X-Forwarded-Host` injection on a Web
    /// share spec (default: enabled).
    ///
    /// Stores `None` when `true` so default `shares.json` omits the field cleanly, and
    /// `Some(false)` when opting out.
    pub fn with_forwarded_headers(mut self, forwarded_headers: bool) -> Self {
        self.forwarded_headers = if forwarded_headers { None } else { Some(false) };
        self
    }

    /// Sets an explicit canonical V2 FQDN on this share spec.
    pub fn with_fqdn(mut self, fqdn: impl Into<String>) -> Self {
        self.fqdn = Some(fqdn.into());
        self
    }

    /// Validates this local share spec against `pen_apex` and [`TargetValidationPolicy`],
    /// converting it into a runtime [`ShareConfig`].
    pub fn to_share_config(
        &self,
        default_pen_slug: Option<&str>,
        pen_apex: &str,
        policy: &TargetValidationPolicy,
    ) -> Result<ShareConfig> {
        let scope = ShareScope::RootPen;

        let fqdn_str = match (&self.fqdn, default_pen_slug) {
            (Some(explicit), _) => explicit.clone(),
            (None, Some(pen_slug)) => format!("{}--{pen_slug}.{pen_apex}", self.slug),
            (None, None) => {
                return Err(HostdError::Config(format!(
                    "share {:?} omits fqdn and LocalSharesFile has no pen_slug to derive it",
                    self.slug
                )));
            }
        };

        let parsed = ShareFqdn::parse(&fqdn_str, pen_apex)
            .map_err(|err| HostdError::Config(format!("invalid share FQDN {fqdn_str:?}: {err}")))?;

        if parsed.share() != self.slug {
            return Err(HostdError::Config(format!(
                "share FQDN {:?} share slug {:?} does not match spec slug {:?}",
                parsed.as_str(),
                parsed.share(),
                self.slug
            )));
        }
        if let Some(pen_slug) = default_pen_slug
            && parsed.pen() != pen_slug
        {
            return Err(HostdError::Config(format!(
                "share FQDN {:?} pen slug {:?} does not match file pen_slug {:?}",
                parsed.as_str(),
                parsed.pen(),
                pen_slug
            )));
        }

        let target = match self.kind {
            LocalShareKind::Web => {
                if self.root_dir.is_some()
                    || self.game_proto.is_some()
                    || self.backend_addr.is_some()
                {
                    return Err(HostdError::Config(format!(
                        "web share {:?} must not set folder or game target fields",
                        self.slug
                    )));
                }
                let raw_url = self.upstream_url.as_deref().ok_or_else(|| {
                    HostdError::Config(format!("web share {:?} missing upstream_url", self.slug))
                })?;
                let url = validate_web_target(raw_url, policy)?;
                if url.scheme() == "https" {
                    if let Some(ref pin) = self.upstream_cert_sha256 {
                        parse_spki_sha256_pin(pin)?;
                    }
                    UpstreamTarget::Https {
                        url,
                        upstream_host: self.upstream_host.clone(),
                        upstream_ca_pem: self.upstream_ca_pem.clone(),
                        upstream_cert_sha256: self.upstream_cert_sha256.clone(),
                        upstream_server_name: self.upstream_server_name.clone(),
                    }
                } else {
                    if self.upstream_ca_pem.is_some()
                        || self.upstream_cert_sha256.is_some()
                        || self.upstream_server_name.is_some()
                    {
                        return Err(HostdError::Config(format!(
                            "http:// web share {:?} must not set HTTPS-only TLS pinning/CA fields",
                            self.slug
                        )));
                    }
                    UpstreamTarget::Http {
                        url,
                        upstream_host: self.upstream_host.clone(),
                    }
                }
            }
            LocalShareKind::Folder => {
                if self.forwarded_headers.is_some() {
                    return Err(HostdError::Config(format!(
                        "folder share {:?}: forwarded_headers is only valid on web shares",
                        self.slug
                    )));
                }
                if self.upstream_url.is_some()
                    || self.upstream_host.is_some()
                    || self.upstream_ca_pem.is_some()
                    || self.upstream_cert_sha256.is_some()
                    || self.upstream_server_name.is_some()
                    || self.game_proto.is_some()
                    || self.backend_addr.is_some()
                {
                    return Err(HostdError::Config(format!(
                        "folder share {:?} must not set web or game target fields",
                        self.slug
                    )));
                }
                if self.download_only && self.trusted_site {
                    return Err(HostdError::Config(format!(
                        "folder share {:?} cannot enable both download_only and trusted_site",
                        self.slug
                    )));
                }
                let root_dir = self.root_dir.as_deref().ok_or_else(|| {
                    HostdError::Config(format!("folder share {:?} missing root_dir", self.slug))
                })?;
                let validated_dir = validate_folder_target(root_dir, policy)?;
                UpstreamTarget::StaticFolder {
                    root_dir: validated_dir,
                    allow_directory_listing: self.allow_directory_listing,
                    download_only: self.download_only,
                    trusted_site: self.trusted_site,
                }
            }
            LocalShareKind::Game => {
                if self.direct_only {
                    return Err(HostdError::Config(format!(
                        "game share {:?}: game shares are already direct-only",
                        self.slug
                    )));
                }
                if self.forwarded_headers.is_some() {
                    return Err(HostdError::Config(format!(
                        "game share {:?}: forwarded_headers is only valid on web shares",
                        self.slug
                    )));
                }
                if self.upstream_url.is_some()
                    || self.upstream_host.is_some()
                    || self.upstream_ca_pem.is_some()
                    || self.upstream_cert_sha256.is_some()
                    || self.upstream_server_name.is_some()
                    || self.root_dir.is_some()
                {
                    return Err(HostdError::Config(format!(
                        "game share {:?} must not set web or folder target fields",
                        self.slug
                    )));
                }
                let proto_str = self.game_proto.as_deref().ok_or_else(|| {
                    HostdError::Config(format!("game share {:?} missing game_proto", self.slug))
                })?;
                let backend_str = self.backend_addr.as_deref().ok_or_else(|| {
                    HostdError::Config(format!("game share {:?} missing backend_addr", self.slug))
                })?;
                let (protocol, target) = validate_game_target(proto_str, backend_str, policy)?;
                UpstreamTarget::Game { protocol, target }
            }
        };

        Ok(ShareConfig {
            fqdn: parsed.as_str().to_owned(),
            scope,
            target,
            identity_headers: self.identity_headers,
            set_cookie_guard: self.set_cookie_guard,
            direct_only: self.direct_only,
            forwarded_headers: self.forwarded_headers.unwrap_or(true),
        })
    }
}

impl Default for LocalSharesFile {
    fn default() -> Self {
        Self {
            version: LOCAL_SHARES_FILE_VERSION,
            pen_slug: None,
            shares: Vec::new(),
        }
    }
}

impl LocalSharesFile {
    /// Creates a new v1 [`LocalSharesFile`].
    pub fn new(pen_slug: Option<String>, shares: Vec<LocalShareSpec>) -> Self {
        Self {
            version: LOCAL_SHARES_FILE_VERSION,
            pen_slug,
            shares,
        }
    }

    /// Creates an empty v1 [`LocalSharesFile`].
    pub fn empty(pen_slug: Option<String>) -> Self {
        Self::new(pen_slug, Vec::new())
    }

    /// Inserts or replaces a share entry matched by `slug`.
    pub fn upsert_share(&mut self, spec: LocalShareSpec) {
        if let Some(existing) = self.shares.iter_mut().find(|s| s.slug == spec.slug) {
            *existing = spec;
        } else {
            self.shares.push(spec);
        }
    }

    /// Removes a share entry matched by `slug`, returning `true` if removed.
    pub fn remove_share(&mut self, slug: &str) -> bool {
        let before = self.shares.len();
        self.shares.retain(|s| s.slug != slug);
        self.shares.len() != before
    }

    /// Loads and parses a [`LocalSharesFile`] from disk with strict security checks:
    /// - zero symlink traversal on ancestor directories and target file (`O_NOFOLLOW | O_NONBLOCK`)
    /// - `fstat` regular file, owner UID == current `euid`, mode `0600` or `0400` (`(mode & 0o7177) == 0`)
    /// - bounded size `<= 256 KiB`
    /// - schema `version == 1`
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = read_strict_owner_file(path, MAX_LOCAL_SHARES_FILE_BYTES)?;
        parse_local_shares_json(path, &raw)
    }

    /// Loads a [`LocalSharesFile`] if it exists, returning `Ok(None)` ONLY when `path`
    /// genuinely does not exist (`ENOENT`). Any symlink (including dangling symlinks),
    /// unsafe permission bits, wrong owner UID, oversized file, or invalid JSON fails closed.
    pub fn load_from_file_optional(path: &Path) -> Result<Option<Self>> {
        let Some(raw) = read_strict_owner_file_optional(path, MAX_LOCAL_SHARES_FILE_BYTES)? else {
            return Ok(None);
        };
        Ok(Some(parse_local_shares_json(path, &raw)?))
    }

    /// Atomically writes this [`LocalSharesFile`] to `path` with strict `0600` permissions,
    /// `O_NOFOLLOW`, zero symlink traversal, and `<= 256 KiB` size enforcement.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        if self.version != LOCAL_SHARES_FILE_VERSION {
            return Err(HostdError::Config(format!(
                "refusing to write LocalSharesFile with unsupported version {} (expected {LOCAL_SHARES_FILE_VERSION})",
                self.version
            )));
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|err| {
            HostdError::Config(format!("failed to serialize local shares file: {err}"))
        })?;
        write_strict_owner_file(path, &bytes, MAX_LOCAL_SHARES_FILE_BYTES)
    }

    /// Validates all share entries against `pen_apex` and [`TargetValidationPolicy`],
    /// rejecting duplicate FQDNs, and converts them to runtime [`ShareConfig`]s.
    pub fn to_share_configs(
        &self,
        pen_apex: &str,
        policy: &TargetValidationPolicy,
    ) -> Result<Vec<ShareConfig>> {
        if self.version != LOCAL_SHARES_FILE_VERSION {
            return Err(HostdError::Config(format!(
                "unsupported LocalSharesFile version {} (expected {LOCAL_SHARES_FILE_VERSION})",
                self.version
            )));
        }
        let mut out = Vec::with_capacity(self.shares.len());
        let mut seen_fqdns = HashSet::with_capacity(self.shares.len());
        for spec in &self.shares {
            let cfg = spec.to_share_config(self.pen_slug.as_deref(), pen_apex, policy)?;
            if !seen_fqdns.insert(cfg.fqdn.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate share FQDN {:?} in local shares file",
                    cfg.fqdn
                )));
            }
            out.push(cfg);
        }
        Ok(out)
    }
}

fn parse_local_shares_json(path: &Path, raw: &str) -> Result<LocalSharesFile> {
    let parsed: LocalSharesFile = serde_json::from_str(raw).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse local shares file {}: {err}",
            path.display()
        ))
    })?;
    if parsed.version != LOCAL_SHARES_FILE_VERSION {
        return Err(HostdError::Config(format!(
            "unsupported local shares file {} version {} (expected {LOCAL_SHARES_FILE_VERSION})",
            path.display(),
            parsed.version
        )));
    }
    Ok(parsed)
}

/// Returns the sibling exclusive lock file path for a `hostd.pid` file (`<pid_path>.lock`).
pub fn pid_lock_path(pid_path: &Path) -> PathBuf {
    let mut os = pid_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Returns the sibling effective runtime mode file path for a `hostd.pid` file
/// (`<pid_path>.mode.json`), written atomically (`0600` owner-only) under [`PidFileGuard`]
/// (`@swinherd` `#6211`).
pub fn pid_mode_path(pid_path: &Path) -> PathBuf {
    let mut os = pid_path.as_os_str().to_os_string();
    os.push(".mode.json");
    PathBuf::from(os)
}

/// Truthful effective runtime mode published by standalone `hogman-hostd` alongside
/// `hostd.pid` (`<pid_file>.mode.json`, `0600` owner-only, `<= 4 KiB`) so `hogman apply`
/// and `hogman export` can observe whether standalone `hogman-hostd` is running in
/// `sealed_sidecar` mode (even when forced in memory by `hogman hostd sidecar` rather than
/// set in `hostd.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostdRuntimeModeFile {
    /// Schema version (must equal [`HOSTD_RUNTIME_MODE_FILE_VERSION`] = `1`).
    pub version: u32,
    /// Effective `sealed_sidecar` mode of the running standalone `hogman-hostd` process.
    pub sealed_sidecar: bool,
    /// Share kinds accepted by this standalone `hogman-hostd` instance.
    pub accepted_share_kinds: Vec<String>,
    /// `ALPN_STREAM` listener target kinds accepted by this standalone `hogman-hostd` instance.
    pub accepted_listener_targets: Vec<String>,
}

impl HostdRuntimeModeFile {
    /// Constructs the canonical effective runtime mode document for `sealed_sidecar`.
    pub fn for_sealed_sidecar(sealed_sidecar: bool) -> Self {
        if sealed_sidecar {
            Self {
                version: HOSTD_RUNTIME_MODE_FILE_VERSION,
                sealed_sidecar: true,
                accepted_share_kinds: vec!["unix_socket".to_owned()],
                accepted_listener_targets: vec!["unix".to_owned()],
            }
        } else {
            Self {
                version: HOSTD_RUNTIME_MODE_FILE_VERSION,
                sealed_sidecar: false,
                accepted_share_kinds: vec!["web".to_owned(), "folder".to_owned(), "game".to_owned()],
                accepted_listener_targets: vec!["tcp".to_owned(), "unix".to_owned()],
            }
        }
    }

    /// Validates schema version and mode consistency fail-closed.
    pub fn validate(&self) -> Result<()> {
        if self.version != HOSTD_RUNTIME_MODE_FILE_VERSION {
            return Err(HostdError::Config(format!(
                "unsupported HostdRuntimeModeFile version {} (expected {HOSTD_RUNTIME_MODE_FILE_VERSION})",
                self.version
            )));
        }
        if self.accepted_share_kinds.is_empty() {
            return Err(HostdError::Config(
                "HostdRuntimeModeFile accepted_share_kinds must not be empty".to_owned(),
            ));
        }
        if self.accepted_listener_targets.is_empty() {
            return Err(HostdError::Config(
                "HostdRuntimeModeFile accepted_listener_targets must not be empty".to_owned(),
            ));
        }
        for kind in &self.accepted_share_kinds {
            let valid = if self.sealed_sidecar {
                kind == "unix_socket"
            } else {
                matches!(kind.as_str(), "web" | "folder" | "game" | "unix_socket")
            };
            if !valid {
                return Err(HostdError::Config(format!(
                    "HostdRuntimeModeFile invalid accepted_share_kinds entry {kind:?} for sealed_sidecar={}",
                    self.sealed_sidecar
                )));
            }
        }
        for target in &self.accepted_listener_targets {
            let valid = if self.sealed_sidecar {
                target == "unix"
            } else {
                matches!(target.as_str(), "tcp" | "unix")
            };
            if !valid {
                return Err(HostdError::Config(format!(
                    "HostdRuntimeModeFile invalid accepted_listener_targets entry {target:?} for sealed_sidecar={}",
                    self.sealed_sidecar
                )));
            }
        }
        Ok(())
    }

    /// Loads and strictly validates a `0600`/`0400` `O_NOFOLLOW` `<pid_file>.mode.json` (`<= 4 KiB`).
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = read_strict_owner_file(path, MAX_HOSTD_RUNTIME_MODE_FILE_BYTES)?;
        parse_hostd_runtime_mode_json(path, &raw)
    }

    /// Loads `<pid_file>.mode.json` if it exists, returning `Ok(None)` ONLY on genuine `ENOENT`.
    pub fn load_from_file_optional(path: &Path) -> Result<Option<Self>> {
        let Some(raw) = read_strict_owner_file_optional(path, MAX_HOSTD_RUNTIME_MODE_FILE_BYTES)?
        else {
            return Ok(None);
        };
        Ok(Some(parse_hostd_runtime_mode_json(path, &raw)?))
    }

    /// Atomically writes this [`HostdRuntimeModeFile`] with strict `0600` + `O_NOFOLLOW`.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self).map_err(|err| {
            HostdError::Config(format!("failed to serialize hostd runtime mode file: {err}"))
        })?;
        write_strict_owner_file(path, &bytes, MAX_HOSTD_RUNTIME_MODE_FILE_BYTES)
    }
}

fn parse_hostd_runtime_mode_json(path: &Path, raw: &str) -> Result<HostdRuntimeModeFile> {
    let parsed: HostdRuntimeModeFile = serde_json::from_str(raw).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse hostd runtime mode file {}: {err}",
            path.display()
        ))
    })?;
    parsed.validate()?;
    Ok(parsed)
}

/// RAII guard for a `0600` `O_NOFOLLOW` `hostd.pid` file, its sibling `<pid_file>.mode.json`
/// effective runtime mode file, and its exclusively `flock`-locked sibling `<pid_file>.lock`
/// file held for the entire lifetime of `hogman-hostd` (`87a-L2`, `@swinherd` `#6211`).
///
/// The 0-byte `0600` `<pid_file>.lock` inode is intentionally NOT unlinked on drop or error
/// (matching `daemon.lock`) to prevent POSIX `flock` inode-swap races.
#[derive(Debug)]
pub struct PidFileGuard {
    path: PathBuf,
    lock_path: PathBuf,
    mode_path: PathBuf,
    pid: u32,
    lock_file: Option<std::fs::File>,
    removed: bool,
}

impl PidFileGuard {
    /// Returns the PID file path managed by this guard.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the sibling `<pid_file>.lock` path held by this guard.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Returns the sibling `<pid_file>.mode.json` effective runtime mode file path.
    pub fn mode_path(&self) -> &Path {
        &self.mode_path
    }

    /// Returns the PID recorded in this PID file.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Atomically writes or refreshes the sibling `<pid_file>.mode.json` (`0600`) to reflect
    /// the standalone `hogman-hostd` instance's effective `sealed_sidecar` mode.
    pub fn write_runtime_mode(&self, sealed_sidecar: bool) -> Result<()> {
        HostdRuntimeModeFile::for_sealed_sidecar(sealed_sidecar).save_to_file(&self.mode_path)
    }

    /// Removes `hostd.pid` and `<pid_file>.mode.json` (if `hostd.pid` still belongs to this
    /// process) and releases the exclusive lock on `<pid_file>.lock` while preserving the
    /// 0-byte `0600` `.lock` inode to avoid POSIX `flock` inode-swap races. Safe to call
    /// multiple times.
    pub fn remove(&mut self) {
        if self.removed {
            return;
        }
        self.removed = true;
        if let Ok(recorded) = read_pid_file(&self.path)
            && recorded == self.pid
        {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_file(&self.mode_path);
        }
        if let Some(lock_file) = self.lock_file.take() {
            let _ = lock_file.unlock();
            drop(lock_file);
        }
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Atomically writes the current process's PID to `path` (and `<path>.mode.json` with
/// `sealed_sidecar = false`) with `0600` permissions and `O_NOFOLLOW` symlink defense,
/// acquiring and holding an exclusive `flock` on sibling `<path>.lock` (`0600`, `O_NOFOLLOW`,
/// owner-UID verified) for the lifetime of the returned [`PidFileGuard`].
pub fn write_pid_file(path: &Path) -> Result<PidFileGuard> {
    write_pid_file_with_mode(path, false)
}

/// Like [`write_pid_file`], recording the standalone `hogman-hostd` instance's effective
/// `sealed_sidecar` runtime mode in sibling `<path>.mode.json` (`0600`, `O_NOFOLLOW`) under
/// the exact same [`PidFileGuard`] lifecycle.
pub fn write_pid_file_with_mode(path: &Path, sealed_sidecar: bool) -> Result<PidFileGuard> {
    validate_file_path_basic(path)?;
    let lock_path = pid_lock_path(path);
    validate_file_path_basic(&lock_path)?;
    let mode_path = pid_mode_path(path);
    validate_file_path_basic(&mode_path)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let _ = verify_ancestors_no_symlinks(parent)?;
    create_dir_all_owner_only(parent)?;
    let _ = verify_ancestors_no_symlinks(parent)?;

    // Refuse overwriting an existing symlink, non-regular file, or foreign-owned PID/mode file
    // before touching `<path>.lock`.
    for target in [path, mode_path.as_path()] {
        match std::fs::symlink_metadata(target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(HostdError::Config(format!(
                        "refusing to write {}: destination is a symlink",
                        target.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(HostdError::Config(format!(
                        "refusing to write {}: destination is not a regular file",
                        target.display()
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let expected_uid = current_effective_uid()?;
                    if meta.uid() != expected_uid {
                        return Err(HostdError::Config(format!(
                            "refusing to overwrite {}: owned by UID {}, expected current UID {expected_uid}",
                            target.display(),
                            meta.uid()
                        )));
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(HostdError::Config(format!(
                    "failed to stat destination {}: {err}",
                    target.display()
                )));
            }
        }
    }

    let mut lock_opts = std::fs::OpenOptions::new();
    lock_opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_opts.mode(0o600);
        lock_opts
            .custom_flags(crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock());
    }
    let lock_file = lock_opts.open(&lock_path).map_err(|err| {
        HostdError::Config(format!(
            "failed to open PID lock file {} with O_NOFOLLOW: {err}",
            lock_path.display()
        ))
    })?;
    let lock_meta = lock_file.metadata().map_err(|err| {
        HostdError::Config(format!(
            "failed to fstat PID lock file {}: {err}",
            lock_path.display()
        ))
    })?;
    if !lock_meta.file_type().is_file() {
        return Err(HostdError::Config(format!(
            "PID lock path {} must be a regular file",
            lock_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = lock_meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(HostdError::Config(format!(
                "PID lock file {} has unsafe permissions {:04o}; require 0600",
                lock_path.display(),
                mode
            )));
        }
        let expected_uid = current_effective_uid()?;
        if lock_meta.uid() != expected_uid {
            return Err(HostdError::Config(format!(
                "PID lock file {} is owned by UID {}, expected current UID {expected_uid}",
                lock_path.display(),
                lock_meta.uid()
            )));
        }
        if mode != 0o600 {
            lock_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }

    match lock_file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(HostdError::Config(format!(
                "PID lock file {} is already held by another running hogman-hostd instance",
                lock_path.display()
            )));
        }
        Err(std::fs::TryLockError::Error(err)) => {
            return Err(HostdError::Config(format!(
                "failed to lock PID lock file {}: {err}",
                lock_path.display()
            )));
        }
    }

    let pid = std::process::id();
    let payload = format!("{pid}\n");
    if let Err(err) = write_strict_owner_file(path, payload.as_bytes(), MAX_HOSTD_PID_FILE_BYTES) {
        // Preserve the `.lock` inode so concurrent contenders never hit a POSIX flock inode swap.
        let _ = lock_file.unlock();
        return Err(err);
    }

    if let Err(err) = HostdRuntimeModeFile::for_sealed_sidecar(sealed_sidecar).save_to_file(&mode_path) {
        let _ = std::fs::remove_file(path);
        let _ = lock_file.unlock();
        return Err(err);
    }

    Ok(PidFileGuard {
        path: path.to_path_buf(),
        lock_path,
        mode_path,
        pid,
        lock_file: Some(lock_file),
        removed: false,
    })
}

/// Reads and strictly validates a `0600`/`0400` `O_NOFOLLOW` same-UID PID file, returning
/// the positive numeric PID so `hogman share` can safely `SIGHUP` the local same-UID
/// `hogman-hostd` without any control socket.
pub fn read_pid_file(path: &Path) -> Result<u32> {
    let raw = read_strict_owner_file(path, MAX_HOSTD_PID_FILE_BYTES)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HostdError::Config(format!(
            "invalid PID file {} contents",
            path.display()
        )));
    }
    let pid: u32 = trimmed
        .parse()
        .map_err(|err| HostdError::Config(format!("invalid PID in {}: {err}", path.display())))?;
    if pid == 0 {
        return Err(HostdError::Config(format!(
            "PID file {} must contain a positive PID, got 0",
            path.display()
        )));
    }
    Ok(pid)
}

/// Opens a strict owner-only local file (`shares.json`, `hostd.pid`) on Unix with
/// `O_NOFOLLOW | O_NONBLOCK`, verifying zero symlink traversal along ancestor directories,
/// `fstat` regular file, owner UID == current `euid`, mode `0600` or `0400`
/// (`(mode & 0o7177) == 0`, rejecting any group/world/exec/special bits), and bounded size
/// `<= max_bytes`.
pub fn read_strict_owner_file(path: &Path, max_bytes: u64) -> Result<String> {
    read_strict_owner_file_optional(path, max_bytes)?
        .ok_or_else(|| HostdError::Config(format!("file {} does not exist", path.display())))
}

/// Like [`read_strict_owner_file`], returning `Ok(None)` ONLY when `path` genuinely does
/// not exist (`ENOENT`) and no existing ancestor is a forbidden symlink. Dangling symlinks
/// fail closed (`ELOOP`).
pub fn read_strict_owner_file_optional(path: &Path, max_bytes: u64) -> Result<Option<String>> {
    validate_file_path_basic(path)?;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match verify_ancestors_no_symlinks(parent)? {
            AncestorCheck::AllExist => {}
            AncestorCheck::MissingSuffix => return Ok(None),
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock());
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(HostdError::Config(format!(
                "failed to open local owner-only file {} with O_NOFOLLOW: {err}",
                path.display()
            )));
        }
    };

    let meta = file.metadata().map_err(|err| {
        HostdError::Config(format!(
            "failed to fstat local owner-only file {}: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(HostdError::Config(format!(
            "local owner-only path {} must be a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        // Strict 0600 or 0400: forbid group/world (0o077), owner exec (0o100), and setuid/setgid/sticky (0o7000).
        if (mode & 0o7177) != 0 {
            return Err(HostdError::Config(format!(
                "local owner-only file {} has unsafe permissions {:04o}; require 0600 or 0400 ((mode & 0o177) == 0)",
                path.display(),
                mode
            )));
        }
        let expected_uid = current_effective_uid()?;
        let file_uid = meta.uid();
        if file_uid != expected_uid {
            return Err(HostdError::Config(format!(
                "local owner-only file {} is owned by UID {file_uid}, expected current UID {expected_uid}",
                path.display()
            )));
        }
    }

    let limit = max_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        HostdError::Config(format!(
            "failed to read local owner-only file {}: {err}",
            path.display()
        ))
    })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(HostdError::Config(format!(
            "local owner-only file {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }

    String::from_utf8(bytes).map(Some).map_err(|err| {
        HostdError::Config(format!(
            "local owner-only file {} is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

/// Atomically writes `bytes` to `path` with `0600` permissions, `O_NOFOLLOW`, zero symlink
/// traversal on ancestor directories or target file, and `<= max_bytes` cap.
pub fn write_strict_owner_file(path: &Path, bytes: &[u8], max_bytes: u64) -> Result<()> {
    validate_file_path_basic(path)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(HostdError::Config(format!(
            "refusing to write {}: payload size {} exceeds maximum {max_bytes} bytes",
            path.display(),
            bytes.len()
        )));
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Check existing ancestors for forbidden symlinks before creating any missing parent dirs.
    let _ = verify_ancestors_no_symlinks(parent)?;
    create_dir_all_owner_only(parent)?;
    // Re-verify parent after creation to guarantee zero symlink traversal.
    let _ = verify_ancestors_no_symlinks(parent)?;

    // Refuse overwriting an existing symlink, non-regular file, or foreign-owned file.
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HostdError::Config(format!(
                    "refusing to write {}: destination is a symlink",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(HostdError::Config(format!(
                    "refusing to write {}: destination is not a regular file",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let expected_uid = current_effective_uid()?;
                if meta.uid() != expected_uid {
                    return Err(HostdError::Config(format!(
                        "refusing to overwrite {}: owned by UID {}, expected current UID {expected_uid}",
                        path.display(),
                        meta.uid()
                    )));
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(HostdError::Config(format!(
                "failed to stat destination {}: {err}",
                path.display()
            )));
        }
    }

    let base_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        HostdError::Config(format!(
            "destination path {} has invalid filename",
            path.display()
        ))
    })?;
    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{base_name}.tmp.{}.{nonce}", std::process::id()));

    let write_res: io::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(
                crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock(),
            );
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut dir_opts = std::fs::OpenOptions::new();
            dir_opts.read(true).custom_flags(
                crate::sidecar::unix_o_directory() | crate::sidecar::unix_o_nofollow(),
            );
            if let Ok(dir) = dir_opts.open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(HostdError::Io(err));
    }
    Ok(())
}

fn validate_file_path_basic(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(HostdError::Config("file path must not be empty".to_owned()));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(HostdError::Config(
            "file path must not contain NUL bytes".to_owned(),
        ));
    }
    if path.file_name().is_none() {
        return Err(HostdError::Config(format!(
            "file path {} must name a file",
            path.display()
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(HostdError::Config(format!(
                "file path {} must not contain '..' traversal components",
                path.display()
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AncestorCheck {
    AllExist,
    MissingSuffix,
}

fn verify_ancestors_no_symlinks(dir: &Path) -> Result<AncestorCheck> {
    if dir == Path::new(".") || dir == Path::new("/") {
        return Ok(AncestorCheck::AllExist);
    }

    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(HostdError::Config(format!(
                    "directory path {} must not contain '..'",
                    dir.display()
                )));
            }
            Component::Normal(seg) => {
                let parent_dir = if cur.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    cur.clone()
                };
                cur.push(seg);

                let lmeta = match std::fs::symlink_metadata(&cur) {
                    Ok(m) => m,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        return Ok(AncestorCheck::MissingSuffix);
                    }
                    Err(err) => {
                        return Err(HostdError::Config(format!(
                            "failed to stat ancestor directory {}: {err}",
                            cur.display()
                        )));
                    }
                };

                let is_symlink_or_reparse = {
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                        lmeta.file_type().is_symlink()
                            || (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    }
                    #[cfg(not(windows))]
                    {
                        lmeta.file_type().is_symlink()
                    }
                };
                if is_symlink_or_reparse {
                    #[cfg(unix)]
                    {
                        if verify_trusted_os_compat_symlink(&cur, &parent_dir, &lmeta)? {
                            let rmeta = std::fs::metadata(&cur).map_err(|err| {
                                HostdError::Config(format!(
                                    "failed to resolve OS compatibility symlink {}: {err}",
                                    cur.display()
                                ))
                            })?;
                            if !rmeta.is_dir() {
                                return Err(HostdError::Config(format!(
                                    "ancestor {} is not a directory",
                                    cur.display()
                                )));
                            }
                            continue;
                        }
                    }
                    #[cfg(not(unix))]
                    let _ = &parent_dir;

                    return Err(HostdError::Config(format!(
                        "refusing symlink traversal through ancestor directory {}",
                        cur.display()
                    )));
                }

                if !lmeta.is_dir() {
                    return Err(HostdError::Config(format!(
                        "ancestor path {} is not a directory",
                        cur.display()
                    )));
                }
            }
        }
    }

    Ok(AncestorCheck::AllExist)
}

fn create_dir_all_owner_only(dir: &Path) -> Result<()> {
    if dir == Path::new(".") || dir == Path::new("/") {
        return Ok(());
    }
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(HostdError::Config(format!(
                    "directory path {} must not contain '..'",
                    dir.display()
                )));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        match std::fs::create_dir(&cur) {
                            Ok(()) => {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    std::fs::set_permissions(
                                        &cur,
                                        std::fs::Permissions::from_mode(0o700),
                                    )?;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                                let meta = std::fs::symlink_metadata(&cur)?;
                                if meta.file_type().is_symlink() || !meta.is_dir() {
                                    return Err(HostdError::Config(format!(
                                        "ancestor path {} is not a real directory",
                                        cur.display()
                                    )));
                                }
                            }
                            Err(e) => return Err(HostdError::Io(e)),
                        }
                    }
                    Err(err) => return Err(HostdError::Io(err)),
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod shares_file_pid_lock_tests {
    use super::*;

    #[test]
    fn pid_file_guard_preserves_lock_inode_across_drop_and_allows_relock() {
        let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hm-pid-lock-inode-{}-{nonce}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let pid_path = dir.join("hostd.pid");
        let lock_path = pid_lock_path(&pid_path);

        let guard1 = write_pid_file(&pid_path).expect("first write_pid_file");
        #[cfg(unix)]
        let ino1 = {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(&lock_path).unwrap().ino()
        };
        drop(guard1);

        assert!(
            !pid_path.exists(),
            "hostd.pid must be removed when PidFileGuard drops"
        );
        assert!(
            lock_path.exists(),
            "hostd.pid.lock inode must be preserved across drop to prevent flock inode-swap races"
        );
        let probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open preserved lock file");
        probe
            .try_lock()
            .expect("preserved lock file must be unlocked after PidFileGuard drop");
        probe.unlock().unwrap();
        drop(probe);

        let guard2 =
            write_pid_file(&pid_path).expect("second write_pid_file reuses preserved inode");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ino2 = std::fs::symlink_metadata(&lock_path).unwrap().ino();
            assert_eq!(
                ino1, ino2,
                "re-acquired PidFileGuard must reuse the exact same .lock inode"
            );
        }
        drop(guard2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pid_file_guard_writes_and_cleans_runtime_mode_file_for_serve_and_sealed_sidecar() {
        let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hm-pid-mode-file-{}-{nonce}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let pid_path = dir.join("hostd.pid");
        let lock_path = pid_lock_path(&pid_path);
        let mode_path = pid_mode_path(&pid_path);

        // 1. Standard standalone mode (sealed_sidecar = false).
        {
            let guard = write_pid_file_with_mode(&pid_path, false).expect("write normal mode");
            assert_eq!(guard.mode_path(), mode_path.as_path());
            assert!(mode_path.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = std::fs::symlink_metadata(&mode_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777;
                assert_eq!(perms, 0o600, "mode file must be 0600 owner-only");
            }
            let loaded = HostdRuntimeModeFile::load_from_file(&mode_path).unwrap();
            assert_eq!(loaded.version, HOSTD_RUNTIME_MODE_FILE_VERSION);
            assert!(!loaded.sealed_sidecar);
            assert_eq!(loaded.accepted_share_kinds, vec!["web", "folder", "game"]);
            assert_eq!(loaded.accepted_listener_targets, vec!["tcp", "unix"]);
        }
        assert!(!pid_path.exists(), "hostd.pid removed on drop");
        assert!(!mode_path.exists(), "hostd.pid.mode.json removed on drop");
        assert!(lock_path.exists(), "hostd.pid.lock inode preserved on drop");

        // 2. Sealed sidecar mode (e.g. forced in memory by `hogman hostd sidecar`).
        {
            let guard =
                write_pid_file_with_mode(&pid_path, true).expect("write sealed_sidecar mode");
            let loaded = HostdRuntimeModeFile::load_from_file(guard.mode_path()).unwrap();
            assert_eq!(loaded.version, HOSTD_RUNTIME_MODE_FILE_VERSION);
            assert!(loaded.sealed_sidecar);
            assert_eq!(loaded.accepted_share_kinds, vec!["unix_socket"]);
            assert_eq!(loaded.accepted_listener_targets, vec!["unix"]);

            // Unknown fields or oversized/wrong-mode files fail closed.
            let bad_path = dir.join("bad.mode.json");
            write_strict_owner_file(
                &bad_path,
                br#"{"version":1,"sealed_sidecar":true,"accepted_share_kinds":["unix_socket"],"accepted_listener_targets":["unix"],"extra":1}"#,
                MAX_HOSTD_RUNTIME_MODE_FILE_BYTES,
            )
            .unwrap();
            assert!(HostdRuntimeModeFile::load_from_file(&bad_path).is_err());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let link_path = dir.join("link.mode.json");
                std::os::unix::fs::symlink(&mode_path, &link_path).unwrap();
                assert!(HostdRuntimeModeFile::load_from_file(&link_path).is_err());

                let loose_path = dir.join("loose.mode.json");
                std::fs::copy(&mode_path, &loose_path).unwrap();
                std::fs::set_permissions(&loose_path, std::fs::Permissions::from_mode(0o644))
                    .unwrap();
                assert!(HostdRuntimeModeFile::load_from_file(&loose_path).is_err());
            }
        }
        assert!(!pid_path.exists());
        assert!(!mode_path.exists());
        assert!(lock_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
