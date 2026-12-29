//! Canonical `hogman.toml` (`version = 1`) schema, BOM sniffing, absolute-path enforcement,
//! and deterministic canonical TOML serialization.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Component, Path};

use anyhow::bail;
use hogman_hostd::config::SetCookieGuardMode;
use hogman_hostd::stream_host::{
    DEFAULT_STREAM_MAX_BODY_BYTES, DEFAULT_STREAM_MAX_CONCURRENT, DEFAULT_STREAM_MAX_PER_PEER,
    DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
};
use serde::{Deserialize, Serialize};

/// Supported `hogman.toml` schema version.
pub const MANIFEST_VERSION: u32 = 1;

/// Maximum `hogman.toml` file size accepted by `hogman apply` (`256 KiB`).
pub const MAX_MANIFEST_FILE_BYTES: usize = 256 * 1024;

/// Exact actionable error message emitted when a manifest path is relative or uses `~`
/// (v1.1 Design §2).
pub const ABSOLUTE_PATH_ERROR_MSG: &str =
    "hogman.toml requires an absolute path (relative paths and '~' are not expanded), e.g. /srv/media/drops";

/// Exact actionable error message emitted when `hogman.toml` carries a UTF-16 BOM
/// (`@shepherd` `#6203`).
pub const UTF16_BOM_ERROR_MSG: &str = "hogman.toml appears to be UTF-16 encoded (common when redirecting with '>' in Windows PowerShell). Re-export with 'hogman export -o hogman.toml' or save the file as UTF-8.";

fn is_false(v: &bool) -> bool {
    !*v
}

const fn default_listener_max_concurrent() -> usize {
    DEFAULT_STREAM_MAX_CONCURRENT
}

fn is_default_listener_max_concurrent(v: &usize) -> bool {
    *v == DEFAULT_STREAM_MAX_CONCURRENT
}

const fn default_listener_max_per_peer() -> usize {
    DEFAULT_STREAM_MAX_PER_PEER
}

fn is_default_listener_max_per_peer(v: &usize) -> bool {
    *v == DEFAULT_STREAM_MAX_PER_PEER
}

const fn default_listener_max_body_bytes() -> u64 {
    DEFAULT_STREAM_MAX_BODY_BYTES
}

fn is_default_listener_max_body_bytes(v: &u64) -> bool {
    *v == DEFAULT_STREAM_MAX_BODY_BYTES
}

const fn default_listener_response_header_timeout() -> u64 {
    DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
}

fn is_default_listener_response_header_timeout(v: &u64) -> bool {
    *v == DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
}

/// Top-level `hogman.toml` (`version = 1`) manifest.
///
/// Structurally secret-free: never carries keys, secrets, `group_id`s, `grant_id`s,
/// `device_pubkey`s, or webhook credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HogmanManifest {
    /// Required schema version (must equal [`MANIFEST_VERSION`] = `1`).
    pub version: u32,
    /// Per-pen declarative configuration keyed strictly by `pen_slug` in deterministic sorted order.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pens: BTreeMap<String, PenManifest>,
}

impl HogmanManifest {
    /// Creates an empty `version = 1` manifest.
    pub fn empty() -> Self {
        Self {
            version: MANIFEST_VERSION,
            pens: BTreeMap::new(),
        }
    }

    /// Serializes this manifest to deterministic, BOM-free canonical TOML.
    pub fn to_canonical_toml(&self) -> anyhow::Result<String> {
        if self.version != MANIFEST_VERSION {
            bail!(
                "unsupported hogman.toml version {} (expected {MANIFEST_VERSION})",
                self.version
            );
        }
        let mut rendered = toml::to_string_pretty(self)
            .map_err(|err| anyhow::anyhow!("failed to serialize hogman.toml: {err}"))?;
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        Ok(rendered)
    }
}

/// Declarative per-pen configuration under `[pens.<pen_slug>]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PenManifest {
    /// Optional persistent opt-in for background `ALPN_SEND` P2P file receiving on this pen
    /// (defaults to `false`; enabling on an owner-vault machine triggers the elevation gate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_incoming_sends: Option<bool>,
    /// Web, folder, and game shares under `[pens.<pen_slug>.shares.<share_slug>]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub shares: BTreeMap<String, ShareManifestEntry>,
    /// Persistent `ALPN_STREAM` listeners under `[pens.<pen_slug>.listeners.<service_slug>]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub listeners: BTreeMap<String, ListenerManifestEntry>,
    /// Persistent `ALPN_STREAM` dials under `[pens.<pen_slug>.dials.<dial_name>]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dials: BTreeMap<String, DialManifestEntry>,
}

impl PenManifest {
    pub fn is_empty(&self) -> bool {
        self.accept_incoming_sends.is_none()
            && self.shares.is_empty()
            && self.listeners.is_empty()
            && self.dials.is_empty()
    }
}

/// Share kind discriminator in `[pens.<pen_slug>.shares.<share_slug>]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareKindManifest {
    Web,
    Folder,
    Game,
}

/// `Set-Cookie` wider-domain guard mode for web shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetCookieGuardManifest {
    Strip,
    Reject,
}

impl From<SetCookieGuardManifest> for SetCookieGuardMode {
    fn from(mode: SetCookieGuardManifest) -> Self {
        match mode {
            SetCookieGuardManifest::Strip => Self::Strip,
            SetCookieGuardManifest::Reject => Self::Reject,
        }
    }
}

impl From<SetCookieGuardMode> for SetCookieGuardManifest {
    fn from(mode: SetCookieGuardMode) -> Self {
        match mode {
            SetCookieGuardMode::Strip => Self::Strip,
            SetCookieGuardMode::Reject => Self::Reject,
        }
    }
}

/// One share declaration under `[pens.<pen_slug>.shares.<share_slug>]`.
///
/// Kind-specific fields use `Option<...>` so setting a field belonging to another `kind`
/// (e.g. `direct_only` on `kind = "game"` or `identity_headers` on `kind = "folder"`) is
/// detected and rejected fail-closed with an explicit field-level error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareManifestEntry {
    /// Required share kind (`"web"`, `"folder"`, or `"game"`).
    pub kind: ShareKindManifest,
    /// Optional human-readable display name published in `SignedHostShares`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,

    // Web (`http://`/`https://` URL) or Game (`<ip>:<port>` / `localhost:<port>`) target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    // Web-only optional fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_ca_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_cert_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_headers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_lan_identity_headers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_cookie_guard: Option<SetCookieGuardManifest>,
    /// Trusted `X-Forwarded-Proto: https` and `X-Forwarded-Host: <share-fqdn>` injection
    /// (Web shares only; defaults to `true`, set `false` to opt out for strict host-allowlist
    /// apps such as Rails `config.hosts`). Note: on LAN `http://` upstreams,
    /// `X-Forwarded-Host` carries the share FQDN in plaintext on the local network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded_headers: Option<bool>,

    // Folder-only fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_directory_listing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_site: Option<bool>,

    // Game-only fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_port: Option<u16>,

    // Host-local direct-P2P-only enforcement (Web and Folder ONLY; forbidden on Game).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_only: Option<bool>,
}

/// One persistent `ALPN_STREAM` listener declaration under `[pens.<pen_slug>.listeners.<service>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerManifestEntry {
    /// Loopback TCP target (`127.0.0.1:<port>` or `[::1]:<port>`). XOR with `target_unix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Strictly absolute Unix socket path (`<= 103` B, never `unix://`). XOR with `target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_unix: Option<String>,
    /// Explicit remote peers (`@handle/device` or 64-hex peer_id; `1..=128`, no `"*"`).
    pub allow_peers: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub http_identity: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_loopback_identity_headers: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_relay: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_sensitive_port: bool,
    #[serde(
        default = "default_listener_max_concurrent",
        skip_serializing_if = "is_default_listener_max_concurrent"
    )]
    pub max_concurrent_streams: usize,
    #[serde(
        default = "default_listener_max_per_peer",
        skip_serializing_if = "is_default_listener_max_per_peer"
    )]
    pub max_streams_per_peer: usize,
    #[serde(
        default = "default_listener_max_body_bytes",
        skip_serializing_if = "is_default_listener_max_body_bytes"
    )]
    pub max_body_bytes: u64,
    #[serde(
        default = "default_listener_response_header_timeout",
        skip_serializing_if = "is_default_listener_response_header_timeout"
    )]
    pub response_header_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub log_requests: bool,
}

/// One persistent `ALPN_STREAM` dial declaration under `[pens.<pen_slug>.dials.<dial_name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DialManifestEntry {
    /// Remote `ALPN_STREAM` service slug (`3..=32` chars).
    pub service: String,
    /// Explicit remote host peer (`@handle/device` or 64-hex peer_id).
    pub peer: String,
    /// Fixed loopback TCP bind (`127.0.0.1:<port>` or `[::1]:<port>`, port `>= 1024`). XOR with `bind_unix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// Strictly absolute Unix socket bind path (`<= 103` B, never `unix://`). XOR with `bind`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_unix: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub http: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_relay: bool,
}

/// Sniffs leading BOM bytes before UTF-8 decoding (`@shepherd` `#6203`):
/// - UTF-16LE (`FF FE`) or UTF-16BE (`FE FF`) -> fails closed with [`UTF16_BOM_ERROR_MSG`].
/// - UTF-8 BOM (`EF BB BF`) -> stripped cleanly.
pub fn sniff_and_decode_manifest_utf8(raw: &[u8]) -> anyhow::Result<&str> {
    if raw.len() >= 2
        && ((raw[0] == 0xFF && raw[1] == 0xFE) || (raw[0] == 0xFE && raw[1] == 0xFF))
    {
        bail!("{UTF16_BOM_ERROR_MSG}");
    }
    let body = if raw.len() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
        &raw[3..]
    } else {
        raw
    };
    std::str::from_utf8(body)
        .map_err(|err| anyhow::anyhow!("hogman.toml is not valid UTF-8: {err}"))
}

/// Decodes (with BOM handling), parses strictly (`deny_unknown_fields`), and validates
/// `version == 1` for a `hogman.toml` byte slice.
pub fn parse_manifest_bytes(raw: &[u8]) -> anyhow::Result<HogmanManifest> {
    if raw.len() > MAX_MANIFEST_FILE_BYTES {
        bail!(
            "hogman.toml size {} exceeds maximum allowed size ({MAX_MANIFEST_FILE_BYTES} bytes)",
            raw.len()
        );
    }
    let text = sniff_and_decode_manifest_utf8(raw)?;
    let manifest: HogmanManifest = toml::from_str(text)
        .map_err(|err| anyhow::anyhow!("failed to parse hogman.toml: {err}"))?;
    if manifest.version != MANIFEST_VERSION {
        bail!(
            "unsupported hogman.toml version {} (expected version = {MANIFEST_VERSION})",
            manifest.version
        );
    }
    Ok(manifest)
}

/// Validates that a manifest filesystem path (`path`, `target_unix`, `bind_unix`,
/// `upstream_ca_pem`) is strictly absolute, never uses `~` / `$VAR` / `%VAR%` / `unix://`,
/// and contains zero NUL bytes or `..` traversal components.
pub fn validate_manifest_absolute_path(field_label: &str, raw: &str) -> anyhow::Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw != trimmed
        || raw.as_bytes().contains(&0)
        || raw.starts_with('~')
        || raw.starts_with('$')
        || raw.starts_with('%')
        || raw.starts_with("unix://")
    {
        bail!("{field_label}: {ABSOLUTE_PATH_ERROR_MSG} (got {raw:?})");
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        bail!("{field_label}: {ABSOLUTE_PATH_ERROR_MSG} (got {raw:?})");
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            bail!(
                "{field_label}: path must not contain '..' traversal components ({ABSOLUTE_PATH_ERROR_MSG})"
            );
        }
    }
    Ok(())
}
