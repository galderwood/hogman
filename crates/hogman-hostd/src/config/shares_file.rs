//! Strictly local `0600` `O_NOFOLLOW` shares file (`LocalSharesFile`) for embedded
//! `hogman-hostd` live share reloading (`#4393`, `#4395`, `#4402`).
//!
//! Exported publicly from `hogman_hostd::config` so `hogman-cli` (`hogman share`)
//! and `hogman-daemon` share the exact same validated JSON schema, strict `0600` atomic
//! writer, and target validation rules.

use std::collections::HashSet;
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;

use hogman_acme::ShareFqdn;
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::secret_io::CONFIG_TMP_NONCE;
#[cfg(unix)]
use super::secret_io::current_effective_uid;
#[cfg(unix)]
use super::target_validation::verify_trusted_os_compat_symlink;
use super::target_validation::{
    TargetValidationPolicy, validate_folder_target, validate_web_target,
};
use super::{ShareConfig, UpstreamTarget, parse_spki_sha256_pin};
use crate::{HostdError, Result};

/// Current schema version for [`LocalSharesFile`] (`v0.2.15` slimmed opinionated format).
pub const LOCAL_SHARES_FILE_VERSION: u32 = 2;

/// Maximum allowed size of a local `shares.json` file (`256 KiB`).
pub const MAX_LOCAL_SHARES_FILE_BYTES: u64 = 256 * 1024;

const fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Local share kind in [`LocalShareSpec`] (strictly HTTPS `Web` or confined `Folder`;
/// TCP/UDP/TCP+UDP port listeners live in `streams.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalShareKind {
    /// Local `http://` or `https://` reverse-proxy web share.
    Web,
    /// Confined static folder share served via `cap-std`.
    Folder,
}

/// Complete local shares file persisted as `0600` JSON under `<state_dir>/pens/<gid>/shares.json`.
///
/// `hogman-hostd` remains 100% GMK-free: this file stores only local routing targets
/// and public scope metadata (`slug`, `fqdn`),
/// never Layer-1 encrypted payloads or GMK secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSharesFile {
    /// Schema version (must equal [`LOCAL_SHARES_FILE_VERSION`] = `2`).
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

/// A single local HTTPS web or confined folder share entry in [`LocalSharesFile`] (`v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalShareSpec {
    /// Canonical lowercase V2 share slug (`3..=20` chars, `[a-z0-9-]`, no `--`).
    pub slug: String,
    /// Optional explicit canonical V2 FQDN (`<slug>--<pen>.<apex>`). When omitted,
    /// derived from `slug`, `LocalSharesFile::pen_slug`, and `HostdConfig::pen_apex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// Share kind (`web` or `folder`).
    pub kind: LocalShareKind,

    /// Local `http://` or `https://` upstream URL (Web shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_url: Option<String>,
    /// Optional SPKI SHA-256 pin (`64` hex chars or `"sha256:<64-hex>"`) for `https://`
    /// upstream verification (Web HTTPS shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_pin: Option<String>,

    /// Absolute non-symlink directory root served via `cap-std` (Folder shares only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_dir: Option<PathBuf>,

    /// Host-local direct-P2P-only enforcement for Web and Folder shares (default `false`).
    /// Never published in `SignedHostShares`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub direct_only: bool,
}

impl LocalShareSpec {
    /// Constructs a local Web (`http://` or `https://`) share specification.
    pub fn web(slug: impl Into<String>, upstream_url: impl Into<String>) -> Self {
        Self {
            slug: slug.into(),
            fqdn: None,
            kind: LocalShareKind::Web,
            upstream_url: Some(upstream_url.into()),
            tls_pin: None,
            root_dir: None,
            direct_only: false,
        }
    }

    /// Constructs a local confined Folder share specification.
    pub fn folder(slug: impl Into<String>, root_dir: impl Into<PathBuf>) -> Self {
        Self {
            slug: slug.into(),
            fqdn: None,
            kind: LocalShareKind::Folder,
            upstream_url: None,
            tls_pin: None,
            root_dir: Some(root_dir.into()),
            direct_only: false,
        }
    }

    /// Sets an optional SPKI SHA-256 TLS pin on an HTTPS Web share spec.
    pub fn with_tls_pin(mut self, tls_pin: Option<String>) -> Self {
        self.tls_pin = tls_pin;
        self
    }

    /// Enables or disables host-local `direct_only` enforcement on a Web or Folder share spec.
    pub fn with_direct_only(mut self, direct_only: bool) -> Self {
        self.direct_only = direct_only;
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
                if self.root_dir.is_some() {
                    return Err(HostdError::Config(format!(
                        "web share {:?} must not set folder root_dir",
                        self.slug
                    )));
                }
                let raw_url = self.upstream_url.as_deref().ok_or_else(|| {
                    HostdError::Config(format!("web share {:?} missing upstream_url", self.slug))
                })?;
                let url = validate_web_target(raw_url, policy)?;
                if url.scheme() == "https" {
                    if let Some(ref pin) = self.tls_pin {
                        parse_spki_sha256_pin(pin)?;
                    }
                    UpstreamTarget::Https {
                        url,
                        tls_pin: self.tls_pin.clone(),
                    }
                } else {
                    if self.tls_pin.is_some() {
                        return Err(HostdError::Config(format!(
                            "http:// web share {:?} must not set HTTPS-only tls_pin",
                            self.slug
                        )));
                    }
                    UpstreamTarget::Http { url }
                }
            }
            LocalShareKind::Folder => {
                if self.upstream_url.is_some() || self.tls_pin.is_some() {
                    return Err(HostdError::Config(format!(
                        "folder share {:?} must not set web target fields",
                        self.slug
                    )));
                }
                let root_dir = self.root_dir.as_deref().ok_or_else(|| {
                    HostdError::Config(format!("folder share {:?} missing root_dir", self.slug))
                })?;
                let validated_dir = validate_folder_target(root_dir, policy)?;
                UpstreamTarget::StaticFolder {
                    root_dir: validated_dir,
                }
            }
        };

        Ok(ShareConfig {
            fqdn: parsed.as_str().to_owned(),
            target,
            direct_only: self.direct_only,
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
    /// Creates a new v2 [`LocalSharesFile`].
    pub fn new(pen_slug: Option<String>, shares: Vec<LocalShareSpec>) -> Self {
        Self {
            version: LOCAL_SHARES_FILE_VERSION,
            pen_slug,
            shares,
        }
    }

    /// Creates an empty v2 [`LocalSharesFile`].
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
    /// - schema `version == 2` (or lossless in-memory upgrade from authentic `version == 1`)
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = read_strict_owner_file(path, MAX_LOCAL_SHARES_FILE_BYTES)?;
        parse_local_shares_json_with_source_version(path, &raw).map(|(file, _)| file)
    }

    /// Loads a [`LocalSharesFile`] if it exists, returning `Ok(None)` ONLY when `path`
    /// genuinely does not exist (`ENOENT`). Any symlink (including dangling symlinks),
    /// unsafe permission bits, wrong owner UID, oversized file, invalid JSON, or
    /// un-migratable legacy v1 file fails closed.
    pub fn load_from_file_optional(path: &Path) -> Result<Option<Self>> {
        Ok(Self::load_from_file_optional_with_source_version(path)?.map(|(file, _)| file))
    }

    /// Like [`Self::load_from_file_optional`], also returning the on-disk schema version
    /// (`1` when losslessly upgraded in memory, `2` when already current) so `hogman apply`
    /// can persist the upgraded `version: 2` file even when share entries are unchanged.
    pub fn load_from_file_optional_with_source_version(
        path: &Path,
    ) -> Result<Option<(Self, u32)>> {
        let Some(raw) = read_strict_owner_file_optional(path, MAX_LOCAL_SHARES_FILE_BYTES)? else {
            return Ok(None);
        };
        Ok(Some(parse_local_shares_json_with_source_version(
            path, &raw,
        )?))
    }

    /// Atomically writes this [`LocalSharesFile`] to `path` with strict `0600` permissions,
    /// `O_NOFOLLOW`, zero symlink traversal, and `<= 256 KiB` size enforcement.
    ///
    /// When replacing an existing on-disk `version: 1` file, preserves the original v1 bytes
    /// at `<path>.v1.bak` (`0600`, `O_NOFOLLOW`, rejecting symlink targets) first if no
    /// backup already exists (`I-181`).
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
        let _ = preserve_v1_backup_before_v2_overwrite(path, MAX_LOCAL_SHARES_FILE_BYTES)?;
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

/// Private v0.2.14 `shares.json` (`version = 1`) schema for strict lossless read-only upgrade.
/// Never serialized — [`LocalSharesFile::save_to_file`] always writes `version = 2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LocalShareKindV1 {
    Web,
    Folder,
    Game,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityHeaderConfigV1 {
    #[serde(default)]
    enabled: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SetCookieGuardModeV1 {
    #[default]
    Strip,
    Reject,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalSharesFileV1 {
    version: u32,
    #[serde(default)]
    pen_slug: Option<String>,
    #[serde(default)]
    shares: Vec<LocalShareSpecV1>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalShareSpecV1 {
    slug: String,
    #[serde(default)]
    fqdn: Option<String>,
    kind: LocalShareKindV1,

    #[serde(default)]
    upstream_url: Option<String>,
    #[serde(default)]
    upstream_host: Option<String>,
    #[serde(default)]
    upstream_ca_pem: Option<PathBuf>,
    #[serde(default)]
    upstream_cert_sha256: Option<String>,
    #[serde(default)]
    upstream_server_name: Option<String>,

    #[serde(default)]
    root_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    allow_directory_listing: bool,
    #[serde(default = "default_true")]
    download_only: bool,
    #[serde(default)]
    trusted_site: bool,

    #[serde(default)]
    game_proto: Option<String>,
    #[serde(default)]
    backend_addr: Option<String>,

    #[serde(default)]
    identity_headers: IdentityHeaderConfigV1,
    #[serde(default)]
    set_cookie_guard: SetCookieGuardModeV1,
    #[serde(default)]
    direct_only: bool,
    #[serde(default)]
    forwarded_headers: Option<bool>,
}

fn upgrade_v1_shares_file(path: &Path, v1: LocalSharesFileV1) -> Result<LocalSharesFile> {
    if v1.version != 1 {
        return Err(HostdError::Config(format!(
            "unsupported local shares file {} version {} (expected {LOCAL_SHARES_FILE_VERSION})",
            path.display(),
            v1.version
        )));
    }

    let mut upgraded_shares = Vec::with_capacity(v1.shares.len());
    for spec in v1.shares {
        match spec.kind {
            LocalShareKindV1::Web => {
                if spec.root_dir.is_some()
                    || spec.game_proto.is_some()
                    || spec.backend_addr.is_some()
                {
                    return Err(HostdError::Config(format!(
                        "local shares file {} web share {:?} must not set folder or game target fields",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.upstream_ca_pem.is_some() {
                    return Err(HostdError::LegacySchemaVersion(format!(
                        "legacy local shares file {} (version 1) web share {:?} sets removed 'upstream_ca_pem' option (replace with SPKI 'tls_pin' in hogman.toml and run 'hogman apply' to write v{LOCAL_SHARES_FILE_VERSION})",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.upstream_host.is_some() {
                    return Err(HostdError::LegacySchemaVersion(format!(
                        "legacy local shares file {} (version 1) web share {:?} sets removed 'upstream_host' option; update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.upstream_server_name.is_some() {
                    return Err(HostdError::LegacySchemaVersion(format!(
                        "legacy local shares file {} (version 1) web share {:?} sets removed 'upstream_server_name' option; update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.set_cookie_guard != SetCookieGuardModeV1::Strip {
                    return Err(HostdError::LegacySchemaVersion(format!(
                        "legacy local shares file {} (version 1) web share {:?} sets non-default 'set_cookie_guard' (v{LOCAL_SHARES_FILE_VERSION} always strips wider-domain Set-Cookie headers); update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.forwarded_headers == Some(false) {
                    return Err(HostdError::LegacySchemaVersion(format!(
                        "legacy local shares file {} (version 1) web share {:?} disables 'forwarded_headers' (v{LOCAL_SHARES_FILE_VERSION} always sends X-Forwarded-Proto/Host); update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.identity_headers.enabled {
                    let raw_url = spec.upstream_url.as_deref().ok_or_else(|| {
                        HostdError::Config(format!(
                            "local shares file {} web share {:?} missing upstream_url",
                            path.display(),
                            spec.slug
                        ))
                    })?;
                    let parsed_url = url::Url::parse(raw_url).map_err(|err| {
                        HostdError::Config(format!(
                            "local shares file {} web share {:?} has invalid upstream_url {raw_url:?}: {err}",
                            path.display(),
                            spec.slug
                        ))
                    })?;
                    let is_loopback = parsed_url
                        .host_str()
                        .is_some_and(crate::ssrf::is_configured_loopback_host);
                    if !is_loopback {
                        return Err(HostdError::LegacySchemaVersion(format!(
                            "legacy local shares file {} (version 1) web share {:?} enables 'identity_headers' on non-loopback target {raw_url:?} (v{LOCAL_SHARES_FILE_VERSION} injects identity headers only for loopback/UDS targets); update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                            path.display(),
                            spec.slug
                        )));
                    }
                }
                upgraded_shares.push(LocalShareSpec {
                    slug: spec.slug,
                    fqdn: spec.fqdn,
                    kind: LocalShareKind::Web,
                    upstream_url: spec.upstream_url,
                    tls_pin: spec.upstream_cert_sha256,
                    root_dir: None,
                    direct_only: spec.direct_only,
                });
            }
            LocalShareKindV1::Folder => {
                if spec.forwarded_headers.is_some() {
                    return Err(HostdError::Config(format!(
                        "local shares file {} folder share {:?}: forwarded_headers is only valid on web shares",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.upstream_url.is_some()
                    || spec.upstream_host.is_some()
                    || spec.upstream_ca_pem.is_some()
                    || spec.upstream_cert_sha256.is_some()
                    || spec.upstream_server_name.is_some()
                    || spec.game_proto.is_some()
                    || spec.backend_addr.is_some()
                {
                    return Err(HostdError::Config(format!(
                        "local shares file {} folder share {:?} must not set web or game target fields",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.download_only {
                    return Err(HostdError::LegacySchemaVersion(format!(
                        "legacy local shares file {} (version 1) folder share {:?} uses removed 'download_only = true' mode (v{LOCAL_SHARES_FILE_VERSION} serves folders with sandboxed static-site CSP); update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                        path.display(),
                        spec.slug
                    )));
                }
                if spec.trusted_site {
                    return Err(HostdError::LegacySchemaVersion(format!(
                        "legacy local shares file {} (version 1) folder share {:?} uses removed 'trusted_site = true' mode (v{LOCAL_SHARES_FILE_VERSION} always applies sandboxed static-site CSP); update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                        path.display(),
                        spec.slug
                    )));
                }
                if !spec.allow_directory_listing {
                    return Err(HostdError::LegacySchemaVersion(format!(
                        "legacy local shares file {} (version 1) folder share {:?} sets removed 'allow_directory_listing = false' (v{LOCAL_SHARES_FILE_VERSION} always renders directory listings when index.html is absent); update hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                        path.display(),
                        spec.slug
                    )));
                }
                upgraded_shares.push(LocalShareSpec {
                    slug: spec.slug,
                    fqdn: spec.fqdn,
                    kind: LocalShareKind::Folder,
                    upstream_url: None,
                    tls_pin: None,
                    root_dir: spec.root_dir,
                    direct_only: spec.direct_only,
                });
            }
            LocalShareKindV1::Game => {
                return Err(HostdError::LegacySchemaVersion(format!(
                    "legacy local shares file {} (version 1) contains retired game share {:?}; move game shares to 'hogman listen' / [pens.<slug>.listeners] in hogman.toml and re-run 'hogman apply' to replace with v{LOCAL_SHARES_FILE_VERSION}",
                    path.display(),
                    spec.slug
                )));
            }
        }
    }

    warn!(
        path = %path.display(),
        shares = upgraded_shares.len(),
        "loaded legacy v1 shares.json and upgraded in memory to v{LOCAL_SHARES_FILE_VERSION}; run 'hogman apply' or 'hogman share' to persist v{LOCAL_SHARES_FILE_VERSION}"
    );
    Ok(LocalSharesFile {
        version: LOCAL_SHARES_FILE_VERSION,
        pen_slug: v1.pen_slug,
        shares: upgraded_shares,
    })
}

fn parse_local_shares_json_with_source_version(
    path: &Path,
    raw: &str,
) -> Result<(LocalSharesFile, u32)> {
    // Inspect schema version before typed deserialization so authentic v1 files can be
    // losslessly upgraded in memory or rejected with typed `HostdError::LegacySchemaVersion`,
    // while corrupt JSON and unknown/future versions fail closed with `HostdError::Config`.
    let raw_val: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse local shares file {}: {err}",
            path.display()
        ))
    })?;
    if let Some(ver) = raw_val.get("version").and_then(|v| v.as_u64())
        && ver != u64::from(LOCAL_SHARES_FILE_VERSION)
    {
        if ver == 1 {
            let v1: LocalSharesFileV1 = serde_json::from_value(raw_val).map_err(|err| {
                HostdError::Config(format!(
                    "failed to parse legacy v1 local shares file {}: {err}",
                    path.display()
                ))
            })?;
            return Ok((upgrade_v1_shares_file(path, v1)?, 1));
        }
        return Err(HostdError::Config(format!(
            "unsupported local shares file {} version {ver} (expected {LOCAL_SHARES_FILE_VERSION})",
            path.display()
        )));
    }
    let parsed: LocalSharesFile = serde_json::from_value(raw_val).map_err(|err| {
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
    Ok((parsed, LOCAL_SHARES_FILE_VERSION))
}

/// Maximum attempts for atomic file replacement on Windows when Defender or the search
/// indexer briefly holds the target file open (`I-169`).
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS: usize = 6;

/// Short per-retry backoff schedule (milliseconds) between Windows rename retries.
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_ATOMIC_RENAME_BACKOFF_MS: [u64; 5] = [10, 15, 20, 25, 25];

/// Returns `true` iff `err` matches a transient Windows Defender / search-indexer sharing
/// violation (`ERROR_SHARING_VIOLATION` = 32, `ERROR_ACCESS_DENIED` = 5, or
/// `ErrorKind::PermissionDenied`).
#[cfg_attr(not(windows), allow(dead_code))]
fn is_transient_windows_rename_error(err: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    matches!(
        err.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
    ) || err.kind() == io::ErrorKind::PermissionDenied
}

#[cfg_attr(not(windows), allow(dead_code))]
fn retry_windows_rename_with<F, S>(mut op: F, mut sleep: S) -> io::Result<()>
where
    F: FnMut() -> io::Result<()>,
    S: FnMut(std::time::Duration),
{
    for attempt in 0..WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS {
        match op() {
            Ok(()) => return Ok(()),
            Err(err)
                if attempt + 1 < WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS
                    && is_transient_windows_rename_error(&err) =>
            {
                let delay_ms = WINDOWS_ATOMIC_RENAME_BACKOFF_MS
                    .get(attempt)
                    .copied()
                    .unwrap_or(25);
                sleep(std::time::Duration::from_millis(delay_ms));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS >= 1")
}

/// Atomically replaces `dst` with `src`, retrying briefly ONLY on Windows for transient
/// Defender / search-indexer sharing violations (`ERROR_SHARING_VIOLATION` /
/// `ERROR_ACCESS_DENIED` / `PermissionDenied`). Propagates all errors strictly once
/// retries exhaust or on any non-transient error.
pub(crate) fn rename_replace_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        retry_windows_rename_with(|| std::fs::rename(src, dst), std::thread::sleep)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst)
    }
}

/// Opens a strict owner-only local file (`shares.json`, `streams.json`, `cert_status.json`) on Unix with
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
        opts.custom_flags(crate::unix_sock::unix_o_nofollow() | crate::unix_sock::unix_o_nonblock());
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

/// Returns the sibling one-time backup path (`<path>.v1.bak`) used to preserve an
/// existing on-disk `version: 1` `shares.json` or `streams.json` before replacing it
/// with `version: 2` (`I-181`).
pub fn legacy_v1_backup_path(path: &Path) -> Result<PathBuf> {
    validate_file_path_basic(path)?;
    let base_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        HostdError::Config(format!("file path {} has invalid filename", path.display()))
    })?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!("{base_name}.v1.bak")))
}

fn check_not_symlink_or_reparse(path: &Path, meta: &std::fs::Metadata) -> Result<()> {
    let is_symlink_or_reparse = {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        }
        #[cfg(not(windows))]
        {
            meta.file_type().is_symlink()
        }
    };
    if is_symlink_or_reparse {
        return Err(HostdError::Config(format!(
            "refusing legacy v1 backup {}: destination is a symlink",
            path.display()
        )));
    }
    Ok(())
}

/// Validates that `<path>.v1.bak` (if it already exists) is a regular, non-symlink,
/// owner-only file. Returns `Ok(true)` if a valid backup already exists (so callers preserve
/// it without overwriting), `Ok(false)` if absent, or `Err(HostdError::Config)` fail-closed
/// on symlink, non-regular file, unsafe permissions, or foreign owner (`I-181`).
pub fn validate_legacy_v1_backup_slot(path: &Path) -> Result<bool> {
    let backup_path = legacy_v1_backup_path(path)?;
    if let Some(parent) = backup_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = verify_ancestors_no_symlinks(parent)?;
    }
    match std::fs::symlink_metadata(&backup_path) {
        Ok(meta) => {
            check_not_symlink_or_reparse(&backup_path, &meta)?;
            if !meta.file_type().is_file() {
                return Err(HostdError::Config(format!(
                    "refusing legacy v1 backup {}: existing path is not a regular file",
                    backup_path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let mode = meta.permissions().mode() & 0o7777;
                if (mode & 0o7177) != 0 {
                    return Err(HostdError::Config(format!(
                        "refusing legacy v1 backup {}: existing backup has unsafe permissions {:04o}; require 0600 or 0400",
                        backup_path.display(),
                        mode
                    )));
                }
                let expected_uid = current_effective_uid()?;
                if meta.uid() != expected_uid {
                    return Err(HostdError::Config(format!(
                        "refusing legacy v1 backup {}: existing backup is owned by UID {}, expected current UID {expected_uid}",
                        backup_path.display(),
                        meta.uid()
                    )));
                }
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(HostdError::Config(format!(
            "failed to stat legacy v1 backup {}: {err}",
            backup_path.display()
        ))),
    }
}

/// Preserves an existing on-disk `version: 1` owner-only file at `<path>.v1.bak` (`0600`,
/// `O_NOFOLLOW`, rejecting symlink targets) BEFORE overwriting `path` with `version: 2` (`I-181`).
///
/// - Returns `Ok(None)` when `path` does not exist, is not `version: 1`, or a valid
///   `<path>.v1.bak` already exists (never overwriting the original v1 backup).
/// - Fails closed if `<path>.v1.bak` is a symlink (including a dangling symlink),
///   non-regular file, foreign-owned, or has unsafe permissions.
pub fn preserve_v1_backup_before_v2_overwrite(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<PathBuf>> {
    let Some(existing_raw) = read_strict_owner_file_optional(path, max_bytes)? else {
        return Ok(None);
    };
    let is_v1 = serde_json::from_str::<serde_json::Value>(&existing_raw)
        .ok()
        .and_then(|v| v.get("version").and_then(|ver| ver.as_u64()))
        == Some(1);
    if !is_v1 {
        return Ok(None);
    }

    let backup_path = legacy_v1_backup_path(path)?;
    if validate_legacy_v1_backup_slot(path)? {
        return Ok(None);
    }

    #[cfg(unix)]
    let parent = backup_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Atomic `create_new` (`O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK`, mode 0600):
    // fails closed if a symlink or file races into place at `backup_path`.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(
            crate::unix_sock::unix_o_nofollow() | crate::unix_sock::unix_o_nonblock(),
        );
    }
    let mut file = match opts.open(&backup_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = validate_legacy_v1_backup_slot(path)?;
            return Ok(None);
        }
        Err(err) => {
            return Err(HostdError::Config(format!(
                "failed creating legacy v1 backup {} with O_NOFOLLOW: {err}",
                backup_path.display()
            )));
        }
    };

    let write_res: io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(existing_raw.as_bytes())?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut dir_opts = std::fs::OpenOptions::new();
            dir_opts.read(true).custom_flags(
                crate::unix_sock::unix_o_directory() | crate::unix_sock::unix_o_nofollow(),
            );
            if let Ok(dir) = dir_opts.open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&backup_path);
        return Err(HostdError::Io(err));
    }

    Ok(Some(backup_path))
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
                crate::unix_sock::unix_o_nofollow() | crate::unix_sock::unix_o_nonblock(),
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
        rename_replace_atomic(&tmp_path, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut dir_opts = std::fs::OpenOptions::new();
            dir_opts.read(true).custom_flags(
                crate::unix_sock::unix_o_directory() | crate::unix_sock::unix_o_nofollow(),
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
mod rename_retry_tests {
    use super::*;

    #[test]
    fn i169_windows_rename_retry_recovers_after_transient_sharing_violations() {
        let mut attempts = 0usize;
        let mut sleeps = Vec::new();
        let res = retry_windows_rename_with(
            || {
                attempts += 1;
                match attempts {
                    1 => Err(std::io::Error::from_raw_os_error(32)),
                    2 => Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "defender scan lock",
                    )),
                    _ => Ok(()),
                }
            },
            |d| sleeps.push(d),
        );
        assert!(res.is_ok(), "attempt 3 should succeed: {res:?}");
        assert_eq!(attempts, 3);
        assert_eq!(
            sleeps,
            vec![
                std::time::Duration::from_millis(10),
                std::time::Duration::from_millis(15),
            ]
        );
    }

    #[test]
    fn i169_windows_rename_retry_propagates_after_exhaustion_and_non_transient_immediately() {
        let mut exhausted_attempts = 0usize;
        let mut exhausted_sleeps = Vec::new();
        let exhausted = retry_windows_rename_with(
            || {
                exhausted_attempts += 1;
                Err(std::io::Error::from_raw_os_error(5))
            },
            |d| exhausted_sleeps.push(d),
        );
        let err = exhausted.expect_err("exhausted retries must propagate final error");
        assert_eq!(err.raw_os_error(), Some(5));
        assert_eq!(exhausted_attempts, WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS);
        assert_eq!(exhausted_sleeps.len(), WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS - 1);

        let mut non_transient_attempts = 0usize;
        let mut non_transient_sleeps = 0usize;
        let non_transient = retry_windows_rename_with(
            || {
                non_transient_attempts += 1;
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "missing temp file",
                ))
            },
            |_| non_transient_sleeps += 1,
        );
        assert_eq!(
            non_transient.expect_err("NotFound must fail immediately").kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(non_transient_attempts, 1);
        assert_eq!(non_transient_sleeps, 0);
    }
}
