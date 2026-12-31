//! Canonical 13-field `hogman.toml` (`version = 1`) schema, BOM sniffing, built-in
//! `{home}` / `{state_dir}` path placeholder expansion/shortening, absolute-path enforcement,
//! and deterministic canonical TOML serialization.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use anyhow::bail;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::service::{resolve_clean_absolute_path, strip_windows_verbatim_prefix};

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

const fn default_true() -> bool {
    true
}

/// Top-level `hogman.toml` (`version = 1`) manifest.
///
/// Structurally secret-free: never carries keys, secrets, `group_id`s, `grant_id`s,
/// `device_pubkey`s, or inline environment variable maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HogmanManifest {
    /// Required schema version (must equal [`MANIFEST_VERSION`] = `1`).
    pub version: u32,
    /// Optional host-wide declarative OS-native addon services (`[services.<name>]`).
    ///
    /// When `None` (section omitted), `hogman apply` leaves existing managed addon services
    /// untouched. When `Some(map)`, `hogman apply` reconciles to that exact set (`services = {}`
    /// removes all managed addon services).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<BTreeMap<String, ServiceManifestEntry>>,
    /// Per-pen declarative configuration keyed strictly by `pen_slug` in deterministic sorted order.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pens: BTreeMap<String, PenManifest>,
}

impl HogmanManifest {
    /// Creates an empty `version = 1` manifest.
    pub fn empty() -> Self {
        Self {
            version: MANIFEST_VERSION,
            services: None,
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

/// One declarative OS-native addon service under `[services.<name>]` (`D-129`).
///
/// Trust model: `[services.<name>]` runs arbitrary local code as your OS user at every login.
/// Hogman passes `exec` directly as an OS `argv` array (avoiding shell word-splitting bugs),
/// enforces `#4401` binary/`cwd` ownership checks and OS-unit isolation, and keeps `hogman.toml`
/// structurally secret-free (no inline `env` map) — it does NOT claim a command/shell denylist
/// or sandbox as a security boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceManifestEntry {
    /// OS `argv` array (`1..=64` entries).
    /// Supports strictly `{home}` and `{state_dir}` placeholders plus `{{` / `}}` literal-brace
    /// escapes (other `{...}`, stray braces, or `$` fail closed).
    pub exec: Vec<String>,
    /// Optional absolute working directory (supports strictly `{home}` and `{state_dir}` plus
    /// `{{` / `}}` literal-brace escapes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// Declarative per-pen configuration under `[pens.<pen_slug>]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PenManifest {
    /// HTTPS Web and Folder shares under `[pens.<pen_slug>.shares.<share_slug>]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub shares: BTreeMap<String, ShareManifestEntry>,
    /// Persistent TCP / UDP / TCP+UDP / Unix-socket listeners under `[pens.<pen_slug>.listeners.<service>]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub listeners: BTreeMap<String, ListenerManifestEntry>,
    /// Persistent local connects (TCP / UDP / TCP+UDP / Unix-socket) under `[pens.<pen_slug>.connects.<name>]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub connects: BTreeMap<String, ConnectManifestEntry>,
}

impl PenManifest {
    pub fn is_empty(&self) -> bool {
        self.shares.is_empty() && self.listeners.is_empty() && self.connects.is_empty()
    }
}

/// One Web or Folder share declaration under `[pens.<pen_slug>.shares.<share_slug>]`.
///
/// Kind is inferred cleanly from `target` (Web: `http://`/`https://` URL) XOR `path`
/// (Folder: absolute filesystem path). Setting both or neither fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareManifestEntry {
    /// Web share upstream URL (`http://...` or `https://...`). Mutually exclusive with `path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Folder share absolute root directory path. Mutually exclusive with `target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional host-local direct-P2P-only enforcement (default `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_only: Option<bool>,
    /// Optional leaf SPKI SHA-256 pin (`sha256:<64-hex>` or `<64-hex>`) for `https://` Web shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_pin: Option<String>,
}

/// Declarative listener peer allowlist value in `[pens.<pen_slug>.listeners.<service>]`:
/// either `"all"` (every verified active pen member) or an explicit array of `1..=128`
/// `@handle/device` or 64-hex peer IDs. Wildcards (`"*"`) and `"pen"` fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowManifestValue {
    All,
    Explicit(Vec<String>),
}

impl Serialize for AllowManifestValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::All => serializer.serialize_str("all"),
            Self::Explicit(peers) => peers.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for AllowManifestValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawAllow {
            Str(String),
            List(Vec<String>),
        }

        match RawAllow::deserialize(deserializer)? {
            RawAllow::Str(s) => match s.trim() {
                "all" => Ok(Self::All),
                "*" => Err(serde::de::Error::custom(
                    "wildcard '*' is forbidden in 'allow' — use \"all\" for all pen members or an explicit list like [\"@alice/laptop\"]",
                )),
                "pen" => Err(serde::de::Error::custom(
                    "use \"all\" (not \"pen\") to allow all active pen members",
                )),
                other => Err(serde::de::Error::custom(format!(
                    "invalid string value {other:?} for 'allow' — expected \"all\" or a list of peers like [\"@alice/laptop\"]"
                ))),
            },
            RawAllow::List(list) => {
                if list.is_empty() {
                    return Err(serde::de::Error::custom(
                        "'allow' list must contain at least one peer (or use allow = \"all\")",
                    ));
                }
                for item in &list {
                    let trimmed = item.trim();
                    if trimmed == "*" {
                        return Err(serde::de::Error::custom(
                            "wildcard '*' is forbidden in 'allow' — use allow = \"all\" for all pen members or explicit [\"@handle/device\"] entries",
                        ));
                    }
                    if trimmed.eq_ignore_ascii_case("all") {
                        return Err(serde::de::Error::custom(
                            "use allow = \"all\" (a string), not [\"all\"], to allow all active pen members",
                        ));
                    }
                    if trimmed.eq_ignore_ascii_case("pen") {
                        return Err(serde::de::Error::custom(
                            "use allow = \"all\" (not \"pen\") to allow all active pen members",
                        ));
                    }
                }
                Ok(Self::Explicit(list))
            }
        }
    }
}

/// One persistent listener declaration under `[pens.<pen_slug>.listeners.<service>]`.
///
/// Supports TCP (`ALPN_STREAM`, loopback TCP or absolute Unix socket), UDP (`ALPN_STREAM`
/// datagram mode, loopback only, direct-only), and TCP+UDP (`ALPN_STREAM` datagram + stream
/// mode, loopback only, direct-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerManifestEntry {
    /// Loopback `host:port` (`127.0.0.1:<port>` / `[::1]:<port>`) OR absolute Unix socket path (`/abs/path.sock`).
    pub target: String,
    /// Required peer allowlist: `"all"` OR `["@handle/device", "<64-hex>", ...]`.
    pub allow: AllowManifestValue,
    /// Optional protocol: `"tcp"` (default), `"udp"`, or `"tcp_udp"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    /// Direct-P2P-only enforcement (default `true`; ALWAYS serialized explicitly by `hogman export`).
    #[serde(default = "default_true")]
    pub direct_only: bool,
    /// Optional HTTP/1.1 identity-header injection (TCP listeners only; forbidden with `allow = "all"`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub http_identity: bool,
    /// Optional raw absolute path to a 32-byte `0600` HMAC-SHA256 key file for Unix-socket
    /// `HGPI\x01` peer-identity preambles (`D-130` / `T-47`; TCP Unix-socket listeners only;
    /// supports `{home}` placeholder and `{{`/`}}` escapes; forbidden alongside `http_identity = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_identity_key: Option<String>,
}

/// One persistent connect declaration under `[pens.<pen_slug>.connects.<name>]`.
///
/// Framing (`http_identity`), protocol (`tcp`/`udp`/`tcp_udp`), and transport (`direct_only`)
/// are auto-detected from the TOFU-pinned or explicitly specified host's verified `SignedHostShares`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectManifestEntry {
    /// Remote listener service slug (`3..=32` chars).
    pub service: String,
    /// Fixed loopback TCP/UDP bind (`127.0.0.1:<port >= 1024>` / `[::1]:<port>`) OR absolute Unix socket path (`/abs/path.sock`).
    pub bind: String,
    /// Optional explicit remote host peer (`@handle/device` or 64-hex); TOFU-pinned automatically when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Optional flag advertising this persistent IPv4 loopback TCP connect (`127.0.0.1:<1024..=65535>`)
    /// as a Browser Exit in the Chrome/Firefox browser extension (`D-131`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub browser_exit: bool,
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
/// `version == 1` for a `hogman.toml` slice.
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

/// Validates that a manifest filesystem path (`path`, Unix-socket `target`, Unix-socket `bind`)
/// is strictly absolute, never uses `~` / `$VAR` / `%VAR%` / `unix://`, and contains zero
/// NUL bytes or `..` traversal components.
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

/// Resolves the current OS user's home directory (`HOME` on Unix; `USERPROFILE` or `HOME` on Windows).
pub fn resolve_system_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

fn normalize_placeholder_base(path: &Path) -> Option<String> {
    let clean = strip_windows_verbatim_prefix(path);
    let mut s = clean.to_str()?.to_owned();
    if s.is_empty() {
        return None;
    }
    while s.len() > 1
        && (s.ends_with('/') || s.ends_with('\\'))
        && !s.ends_with(":/")
        && !s.ends_with(":\\")
    {
        s.pop();
    }
    Some(s)
}

fn resolve_placeholder_base(
    field_label: &str,
    token: &str,
    path: &Path,
) -> anyhow::Result<String> {
    let clean = resolve_clean_absolute_path(path)?;
    normalize_placeholder_base(&clean).ok_or_else(|| {
        anyhow::anyhow!(
            "{field_label}: cannot expand '{token}': resolved path is not valid UTF-8"
        )
    })
}

/// Deterministically expands ONLY exact built-in `{home}` and `{state_dir}` tokens and
/// `{{` / `}}` literal-brace escapes in a `[services.<name>]` `exec` argument or `cwd` value
/// (strictly single-pass with zero re-scanning, normalizing both bases uniformly via
/// [`resolve_clean_absolute_path`] and stripping any Windows `\\?\` prefix), and FAILS CLOSED
/// on any other `{...}` placeholder (e.g. `{HOME}`, `{foo}`, `{handle}`, `{}`), unclosed `{`,
/// stray single `}`, or any `$` environment-variable syntax (e.g. `$HOME`, `${USER}`) instead of
/// silently passing them through (`#6792`).
pub fn expand_service_placeholders(
    field_label: &str,
    raw: &str,
    home_dir: Option<&Path>,
    state_dir: &Path,
) -> anyhow::Result<String> {
    const HOME_TOKEN: &str = "{home}";
    const STATE_DIR_TOKEN: &str = "{state_dir}";

    if !raw.contains('{') && !raw.contains('}') && !raw.contains('$') {
        return Ok(raw.to_owned());
    }

    let mut cached_home_str: Option<String> = None;
    let mut cached_state_str: Option<String> = None;
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let rest = &raw[i..];
        if rest.starts_with("{{") {
            out.push('{');
            i += 2;
        } else if rest.starts_with("}}") {
            out.push('}');
            i += 2;
        } else if rest.starts_with(HOME_TOKEN) {
            let home_str = match cached_home_str {
                Some(ref s) => s.as_str(),
                None => {
                    let home_path = home_dir.ok_or_else(|| {
                        anyhow::anyhow!(
                            "{field_label}: cannot expand '{HOME_TOKEN}': HOME / USERPROFILE is unset"
                        )
                    })?;
                    let normalized = resolve_placeholder_base(field_label, HOME_TOKEN, home_path)?;
                    cached_home_str.insert(normalized).as_str()
                }
            };
            out.push_str(home_str);
            i += HOME_TOKEN.len();
        } else if rest.starts_with(STATE_DIR_TOKEN) {
            let state_str = match cached_state_str {
                Some(ref s) => s.as_str(),
                None => {
                    let normalized =
                        resolve_placeholder_base(field_label, STATE_DIR_TOKEN, state_dir)?;
                    cached_state_str.insert(normalized).as_str()
                }
            };
            out.push_str(state_str);
            i += STATE_DIR_TOKEN.len();
        } else if rest.starts_with('{') {
            let token_end = rest.find('}').map(|pos| pos + 1).unwrap_or(rest.len());
            let bad_token = &rest[..token_end];
            bail!(
                "{field_label}: unsupported placeholder {bad_token:?} (only '{{home}}' and '{{state_dir}}' are supported in [services.<name>]; use '{{{{' and '}}}}' for literal braces)"
            );
        } else if rest.starts_with('}') {
            bail!(
                "{field_label}: stray closing brace '}}' (only '{{home}}' and '{{state_dir}}' are supported in [services.<name>]; use '}}}}' for a literal '}}')"
            );
        } else if rest.starts_with('$') {
            bail!(
                "{field_label}: environment variable syntax '$' is not supported in [services.<name>] (only '{{home}}' and '{{state_dir}}' placeholders are supported)"
            );
        } else {
            let ch = rest.chars().next().expect("non-empty slice");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

fn escape_service_braces(raw: &str) -> String {
    if !raw.contains('{') && !raw.contains('}') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        match ch {
            '{' => out.push_str("{{"),
            '}' => out.push_str("}}"),
            other => out.push(other),
        }
    }
    out
}

fn try_shorten_prefix(value: &str, prefix: &str, token: &str) -> Option<String> {
    if prefix.is_empty() || prefix == "/" || prefix.ends_with(":\\") || prefix.ends_with(":/") {
        return None;
    }
    let matched_len = if value.starts_with(prefix) {
        Some(prefix.len())
    } else {
        #[cfg(windows)]
        {
            if value.len() >= prefix.len()
                && value.is_char_boundary(prefix.len())
                && value[..prefix.len()].eq_ignore_ascii_case(prefix)
            {
                Some(prefix.len())
            } else {
                None
            }
        }
        #[cfg(not(windows))]
        {
            None
        }
    }?;
    let rest = &value[matched_len..];
    if rest.is_empty() {
        Some(token.to_owned())
    } else if rest.starts_with('/') || rest.starts_with('\\') {
        Some(format!("{token}{rest}"))
    } else {
        None
    }
}

fn collect_prefix_candidates(path: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(clean) = resolve_clean_absolute_path(path)
        && let Some(s) = normalize_placeholder_base(&clean)
    {
        out.push(s);
    }
    if let Some(s) = normalize_placeholder_base(path)
        && !out.contains(&s)
    {
        out.push(s);
    }
    out
}

fn shorten_single_path_value(
    value: &str,
    state_prefixes: &[String],
    home_prefixes: &[String],
) -> Option<String> {
    // Shorten `<state_dir>` prefix FIRST, then `$HOME` prefix, strictly on path boundaries.
    for prefix in state_prefixes {
        if let Some(short) = try_shorten_prefix(value, prefix, "{state_dir}") {
            return Some(short);
        }
    }
    for prefix in home_prefixes {
        if let Some(short) = try_shorten_prefix(value, prefix, "{home}") {
            return Some(short);
        }
    }
    None
}

/// Deterministically expands ONLY exact built-in `{home}` and `{{` / `}}` literal-brace
/// escapes in `[pens.<pen>.listeners.<service>]` `target` and `peer_identity_key` values
/// (single-pass, zero re-scanning). Fails closed on `{state_dir}` (state directory is
/// forbidden for listener Unix sockets and keys), any other `{...}`, stray `}`, or `$`.
///
/// Literal loopback `host:port` values (`127.0.0.1:8080`, `[::1]:8080`) contain no `{`, `}`,
/// or `$` and pass through unchanged.
pub fn expand_listener_placeholders(
    field_label: &str,
    raw: &str,
    home_dir: Option<&Path>,
) -> anyhow::Result<String> {
    const HOME_TOKEN: &str = "{home}";

    if !raw.contains('{') && !raw.contains('}') && !raw.contains('$') {
        return Ok(raw.to_owned());
    }

    let mut cached_home_str: Option<String> = None;
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let rest = &raw[i..];
        if rest.starts_with("{{") {
            out.push('{');
            i += 2;
        } else if rest.starts_with("}}") {
            out.push('}');
            i += 2;
        } else if rest.starts_with(HOME_TOKEN) {
            let home_str = match cached_home_str {
                Some(ref s) => s.as_str(),
                None => {
                    let home_path = home_dir.ok_or_else(|| {
                        anyhow::anyhow!(
                            "{field_label}: cannot expand '{HOME_TOKEN}': HOME / USERPROFILE is unset"
                        )
                    })?;
                    let normalized = resolve_placeholder_base(field_label, HOME_TOKEN, home_path)?;
                    cached_home_str.insert(normalized).as_str()
                }
            };
            out.push_str(home_str);
            i += HOME_TOKEN.len();
        } else if rest.starts_with('{') {
            let token_end = rest.find('}').map(|pos| pos + 1).unwrap_or(rest.len());
            let bad_token = &rest[..token_end];
            bail!(
                "{field_label}: unsupported placeholder {bad_token:?} (only '{{home}}' is supported in listeners; use '{{{{' and '}}}}' for literal braces)"
            );
        } else if rest.starts_with('}') {
            bail!(
                "{field_label}: stray closing brace '}}' (only '{{home}}' is supported in listeners; use '}}}}' for a literal '}}')"
            );
        } else if rest.starts_with('$') {
            bail!(
                "{field_label}: environment variable syntax '$' is not supported in listeners (only '{{home}}' placeholder is supported)"
            );
        } else {
            let ch = rest.chars().next().expect("non-empty slice");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

/// Escapes literal `{` -> `{{` and `}` -> `}}` FIRST, then shortens `$HOME` prefix on strict
/// path boundaries to `{home}` for lossless, portable `hogman export` -> `hogman apply`
/// round-trips on listener Unix `target` and `peer_identity_key` paths.
pub fn shorten_listener_home_placeholder(raw: &str, home_dir: Option<&Path>) -> String {
    let escaped = escape_service_braces(raw);
    let home_prefixes: Vec<String> = home_dir
        .map(collect_prefix_candidates)
        .unwrap_or_default()
        .into_iter()
        .map(|p| escape_service_braces(&p))
        .collect();

    if let Some(short) = shorten_single_path_value(&escaped, &[], &home_prefixes) {
        return short;
    }
    escaped
}

/// Escapes literal `{` -> `{{` and `}` -> `}}` FIRST, then shortens `<state_dir>` prefix
/// (on strict `/` / `\` / exact-match path boundaries) to `{state_dir}` and `$HOME` prefix
/// to `{home}` for lossless, portable `hogman export` -> `hogman apply` round-trips.
pub fn shorten_service_placeholders(
    raw: &str,
    home_dir: Option<&Path>,
    state_dir: &Path,
) -> String {
    let escaped = escape_service_braces(raw);
    let state_prefixes: Vec<String> = collect_prefix_candidates(state_dir)
        .into_iter()
        .map(|p| escape_service_braces(&p))
        .collect();
    let home_prefixes: Vec<String> = home_dir
        .map(collect_prefix_candidates)
        .unwrap_or_default()
        .into_iter()
        .map(|p| escape_service_braces(&p))
        .collect();

    if let Some(short) = shorten_single_path_value(&escaped, &state_prefixes, &home_prefixes) {
        return short;
    }
    // Also shorten `--flag=<path>` arguments cleanly on strict path boundaries.
    if escaped.starts_with("--")
        && let Some((flag, val)) = escaped.split_once('=')
        && let Some(short_val) = shorten_single_path_value(val, &state_prefixes, &home_prefixes)
    {
        return format!("{flag}={short_val}");
    }
    escaped
}
