//! Canonical 11-field `hogman.toml` (`version = 1`) schema, BOM sniffing, pre-deserialization
//! migration error diagnostics for removed `v0.2.14` keys, absolute-path enforcement, and
//! deterministic canonical TOML serialization.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Component, Path};

use anyhow::bail;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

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
        self.accept_incoming_sends.is_none()
            && self.shares.is_empty()
            && self.listeners.is_empty()
            && self.connects.is_empty()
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
/// Supports TCP (`ALPN_STREAM`, loopback TCP or absolute Unix socket), UDP (`ALPN_GAME`,
/// loopback TCP/UDP only, direct-only), and TCP+UDP (`ALPN_GAME`, loopback only, direct-only).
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

/// Inspects a parsed `toml::Table` BEFORE typed deserialization so every retired `v0.2.14`
/// key emits a crisp, actionable one-line migration hint instead of a raw serde `unknown field`.
fn check_removed_v0214_keys(root: &toml::Table) -> anyhow::Result<()> {
    let Some(pens) = root.get("pens").and_then(toml::Value::as_table) else {
        return Ok(());
    };

    for (pen_slug, pen_val) in pens {
        let Some(pen_tbl) = pen_val.as_table() else {
            continue;
        };

        if pen_tbl.contains_key("dials") {
            bail!(
                "'[pens.{pen_slug}.dials]' was renamed to '[pens.{pen_slug}.connects]' — rename the section and re-run 'hogman apply'."
            );
        }

        if let Some(shares) = pen_tbl.get("shares").and_then(toml::Value::as_table) {
            for (share_slug, share_val) in shares {
                let Some(tbl) = share_val.as_table() else {
                    continue;
                };
                let ctx = format!("[pens.{pen_slug}.shares.{share_slug}]");
                if tbl.contains_key("kind") {
                    bail!(
                        "{ctx}: 'kind' was removed — web vs folder shares are inferred from 'target' vs 'path' (move game shares to '[pens.{pen_slug}.listeners.{share_slug}]')."
                    );
                }
                if tbl.contains_key("display_name") {
                    bail!(
                        "{ctx}: 'display_name' was removed — the share slug '{share_slug}' is now used as its display name; delete 'display_name' from hogman.toml."
                    );
                }
                if tbl.contains_key("upstream_cert_sha256")
                    || tbl.contains_key("upstream_ca_pem")
                    || tbl.contains_key("upstream_server_name")
                {
                    bail!(
                        "{ctx}: 'upstream_cert_sha256' was renamed to 'tls_pin' (CA PEM and SNI overrides were removed; pin the leaf SPKI with 'tls_pin')."
                    );
                }
                if tbl.contains_key("trusted_site") || tbl.contains_key("static_site") {
                    bail!(
                        "{ctx}: 'trusted_site' was removed — folder shares are strictly sandboxed; run a local web server and share its 'target' for active HTML/JS sites."
                    );
                }
                if tbl.contains_key("upstream_host") {
                    bail!(
                        "{ctx}: 'upstream_host' was removed — hogman always forwards the target host header; delete 'upstream_host' from hogman.toml."
                    );
                }
                if tbl.contains_key("forwarded_headers") {
                    bail!(
                        "{ctx}: 'forwarded_headers' was removed — X-Forwarded-Proto and X-Forwarded-Host are always enabled on web shares; delete 'forwarded_headers' from hogman.toml."
                    );
                }
                if tbl.contains_key("set_cookie_guard") {
                    bail!(
                        "{ctx}: 'set_cookie_guard' was removed — wider-domain Set-Cookie headers are always stripped; delete 'set_cookie_guard' from hogman.toml."
                    );
                }
                if tbl.contains_key("identity_headers")
                    || tbl.contains_key("allow_lan_identity_headers")
                {
                    bail!(
                        "{ctx}: 'identity_headers' and 'allow_lan_identity_headers' were removed — identity headers are always ON for loopback/Unix upstreams and always OFF for LAN IPs; delete them from hogman.toml."
                    );
                }
                if tbl.contains_key("allow_directory_listing") {
                    bail!(
                        "{ctx}: 'allow_directory_listing' was removed — folder shares always serve index.html when present or a sandboxed directory listing otherwise; delete 'allow_directory_listing' from hogman.toml."
                    );
                }
                if tbl.contains_key("download_only") {
                    bail!(
                        "{ctx}: 'download_only' was removed — folder shares always sandbox HTML/SVG and attach active scripts while rendering safe media inline; delete 'download_only' from hogman.toml."
                    );
                }
                if tbl.contains_key("proto") || tbl.contains_key("default_port") {
                    bail!(
                        "{ctx}: game shares were moved to listeners — move '{share_slug}' under '[pens.{pen_slug}.listeners.{share_slug}]' with 'target', 'proto', and 'allow' (default_port is derived automatically from target)."
                    );
                }
            }
        }

        if let Some(listeners) = pen_tbl.get("listeners").and_then(toml::Value::as_table) {
            for (svc_slug, listener_val) in listeners {
                let Some(tbl) = listener_val.as_table() else {
                    continue;
                };
                let ctx = format!("[pens.{pen_slug}.listeners.{svc_slug}]");
                if tbl.contains_key("target_unix") {
                    bail!(
                        "{ctx}: 'target_unix' was merged into 'target' — pass the absolute '/path/to.sock' directly in 'target'."
                    );
                }
                if tbl.contains_key("allow_peers") {
                    bail!(
                        "{ctx}: 'allow_peers' was renamed to 'allow' (accepts \"all\" or [\"@handle/device\", ...])."
                    );
                }
                if tbl.contains_key("allow_relay") {
                    bail!(
                        "{ctx}: 'allow_relay' was removed — set 'direct_only = false' on the listener instead (connects inherit host policy automatically)."
                    );
                }
                if tbl.contains_key("allow_sensitive_port") {
                    bail!(
                        "{ctx}: 'allow_sensitive_port' was removed — sensitive ports now use explicit 'allow' peers + 'hogman apply' confirmation."
                    );
                }
                if tbl.contains_key("allow_loopback_identity_headers") {
                    bail!(
                        "{ctx}: 'allow_loopback_identity_headers' was removed — 'http_identity = true' on loopback TCP now uses 'hogman apply' confirmation."
                    );
                }
                if tbl.contains_key("default_port") {
                    bail!(
                        "{ctx}: 'default_port' was removed — client advisory port is now derived automatically from 'target'."
                    );
                }
                for removed_knob in [
                    "max_concurrent_streams",
                    "max_streams_per_peer",
                    "max_body_bytes",
                    "response_header_timeout_secs",
                    "log_requests",
                ] {
                    if tbl.contains_key(removed_knob) {
                        bail!(
                            "{ctx}: '{removed_knob}' was removed — listeners now use fixed internal limits (32 concurrent, 8/peer, 64 MiB body, 30 s response timeout); delete '{removed_knob}' from hogman.toml."
                        );
                    }
                }
            }
        }

        if let Some(connects) = pen_tbl.get("connects").and_then(toml::Value::as_table) {
            for (conn_name, conn_val) in connects {
                let Some(tbl) = conn_val.as_table() else {
                    continue;
                };
                let ctx = format!("[pens.{pen_slug}.connects.{conn_name}]");
                if tbl.contains_key("bind_unix") {
                    bail!(
                        "{ctx}: 'bind_unix' was merged into 'bind' — pass the absolute '/path/to.sock' directly in 'bind'."
                    );
                }
                if tbl.contains_key("http") {
                    bail!(
                        "{ctx}: 'http' was removed — HTTP mode is now auto-detected from the host's verified listener metadata; delete 'http' from hogman.toml."
                    );
                }
                if tbl.contains_key("allow_relay") {
                    bail!(
                        "{ctx}: 'allow_relay' was removed — connects automatically honor the listening host's 'direct_only' policy; delete 'allow_relay' from hogman.toml."
                    );
                }
            }
        }
    }

    Ok(())
}

/// Decodes (with BOM handling), checks removed `v0.2.14` keys for actionable migration hints,
/// parses strictly (`deny_unknown_fields`), and validates `version == 1` for a `hogman.toml` slice.
pub fn parse_manifest_bytes(raw: &[u8]) -> anyhow::Result<HogmanManifest> {
    if raw.len() > MAX_MANIFEST_FILE_BYTES {
        bail!(
            "hogman.toml size {} exceeds maximum allowed size ({MAX_MANIFEST_FILE_BYTES} bytes)",
            raw.len()
        );
    }
    let text = sniff_and_decode_manifest_utf8(raw)?;
    let raw_table: toml::Table = toml::from_str(text)
        .map_err(|err| anyhow::anyhow!("failed to parse hogman.toml: {err}"))?;
    check_removed_v0214_keys(&raw_table)?;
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
