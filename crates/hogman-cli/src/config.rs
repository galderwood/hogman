//! User-level `<state_dir>/config.json` persistence, validation, proxy scoping,
//! and shared default-pen resolution (`#4649`, `#4651`).
//!
//! Security invariants enforced fail-closed (`#4651`):
//! 1. State dir MUST be `0700` owned by current UID (never silently `chmod`); `config.json`
//!    MUST be opened with `O_NOFOLLOW | O_NONBLOCK`, owned by current UID, regular file,
//!    mode `0600`/`0400` (`mode & 0o7177 == 0`, never silently `chmod`). Owner-only DACL on Windows.
//! 2. Atomic writes (`0600` temp file in same dir + `sync_all()` + `rename()` + dir sync).
//! 3. Strict 64 KiB cap (`MAX_CONFIG_BYTES = 65_536`) — read at most `MAX_CONFIG_BYTES + 1`
//!    bytes and reject without truncating.
//! 4. `#[serde(deny_unknown_fields)]` — JSON parse errors report only category and line/column
//!    without echoing raw file contents (no credential/secret leaks).
//! 5. Exact same HTTPS-only validators as CLI flags for all URL overrides (`registry_url`,
//!    `signup_url`, `relays`).
//! 6. Non-default overrides (`registry_url`, `signup_url`, `apex`, `socket`, `relays`, redacted
//!    `proxy`) produce a concise 1-line notice on stderr (including under `--json`) and in `doctor`.
//! 7. `proxy` accepts only `http://` and `https://`; requires `https://` when userinfo
//!    credentials are present on a non-loopback host; applied strictly to upstream HTTPS clients
//!    (never loopback/sidecar/daemon socket/admin UI, and `.no_proxy()` when unset so ambient
//!    proxy env vars are never silently used); redacted as `scheme://***@host:port` in logs,
//!    stderr, doctor, and JSON.
//! 8. Precedence: explicit CLI flag > env var > `config.json` > built-in default.
//! 9. Never exposes `allow_insecure_http`, trust anchors, or pinned keys as config keys.

use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{DEFAULT_PEN_APEX, MAX_DIRECTORY_RELAY_URLS, normalize_and_validate_device_name};

use crate::cli::{DEFAULT_REGISTRY_URL, DEFAULT_SIGNUP_URL};
use crate::state::{
    ClientStore, PenLifecycleStatus, is_loopback_control_plane_host, validate_control_plane_url,
};
use crate::{CliError, Result};

/// Filename of the user configuration file inside `<state_dir>`.
pub const CONFIG_FILENAME: &str = "config.json";

/// Strict upper bound on `<state_dir>/config.json` file size (`64 KiB`).
pub const MAX_CONFIG_BYTES: usize = 65_536;

/// Supported user-level Hogman CLI configuration loaded from `<state_dir>/config.json`.
///
/// Strictly rejects unknown keys (`#[serde(deny_unknown_fields)]`) including any
/// `allow_insecure_http`, trust anchor, or pinned key override.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HogmanConfig {
    /// Default active pen slug used when `--pen` is omitted and multiple active pens exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_pen: Option<String>,

    /// Default device display name proposed during `hogman init` and `hogman join`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,

    /// Whether to install/start per-user background services automatically on enrollment (default `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_service: Option<bool>,

    /// Whether to register browser Native Messaging manifests automatically on enrollment (default `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_browser_setup: Option<bool>,

    /// Optional upstream proxy URL (`http://` or `https://`) applied strictly to upstream HTTPS
    /// clients (registry, signup, updater, daemon SSE) — never to loopback/IPC/Admin UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,

    /// Optional registry base URL override (strictly HTTPS unless CLI `--allow-insecure-http` + loopback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_url: Option<String>,

    /// Optional signup admission base URL override (strictly HTTPS unless CLI `--allow-insecure-http` + loopback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signup_url: Option<String>,

    /// Optional dedicated pen apex domain override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apex: Option<String>,

    /// Optional local daemon socket path override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,

    /// Optional local relay preferences (strictly local preference only — NEVER owner-signed
    /// or published to `DirectorySnapshot` / `InviteBundle`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relays: Option<Vec<String>>,
}

impl fmt::Debug for HogmanConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_proxy = self.proxy.as_deref().map(redact_proxy_str);
        f.debug_struct("HogmanConfig")
            .field("default_pen", &self.default_pen)
            .field("device_name", &self.device_name)
            .field("auto_service", &self.auto_service)
            .field("auto_browser_setup", &self.auto_browser_setup)
            .field("proxy", &redacted_proxy)
            .field("registry_url", &self.registry_url)
            .field("signup_url", &self.signup_url)
            .field("apex", &self.apex)
            .field("socket", &self.socket)
            .field("relays", &self.relays)
            .finish()
    }
}

/// Returns `<state_dir>/config.json`.
pub fn config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CONFIG_FILENAME)
}

/// Formats a proxy [`Url`] redacting any userinfo credentials as `scheme://***@host[:port]`.
pub fn redact_proxy_url(url: &Url) -> String {
    let scheme = url.scheme();
    let host = match url.host() {
        Some(url::Host::Ipv6(v6)) => format!("[{v6}]"),
        Some(url::Host::Ipv4(v4)) => v4.to_string(),
        Some(url::Host::Domain(d)) => d.to_owned(),
        None => "<invalid>".to_owned(),
    };
    let port = match url.port() {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    if !url.username().is_empty() || url.password().is_some() {
        format!("{scheme}://***@{host}{port}")
    } else {
        format!("{scheme}://{host}{port}")
    }
}

/// Redacts a raw proxy URL string without leaking credentials even on malformed input.
pub fn redact_proxy_str(raw: &str) -> String {
    match Url::parse(raw.trim()) {
        Ok(url) => redact_proxy_url(&url),
        Err(_) => "<redacted-invalid-proxy>".to_owned(),
    }
}

/// Strictly validates a proxy URL according to `#4651` Invariant 7:
/// - Must be valid URL without surrounding whitespace, control characters, query, or fragment
/// - Must have a host
/// - Scheme MUST be `http` or `https` (SOCKS schemes are rejected because `reqwest` does not
///   enable the `socks` feature)
/// - If userinfo credentials (`username` or `password`) are present AND host is NOT loopback
///   (`127.0.0.1`, `::1`, `localhost`), scheme MUST be `https://`.
///
/// Error messages NEVER echo raw userinfo credentials.
pub fn validate_proxy_url(raw: &str) -> Result<Url> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CliError::Config(
            "config.proxy must be a non-empty URL without whitespace or control characters"
                .to_owned(),
        ));
    }
    let url = Url::parse(raw).map_err(|_| {
        CliError::Config("config.proxy is not a valid URL (raw value omitted)".to_owned())
    })?;
    if url.host_str().is_none() {
        return Err(CliError::Config("config.proxy missing host".to_owned()));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(CliError::Config(format!(
            "config.proxy {} must not contain query string or fragment",
            redact_proxy_url(&url)
        )));
    }
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(CliError::Config(format!(
            "config.proxy scheme '{scheme}://' is not allowed (accepted: http://, https://)"
        )));
    }
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    if has_userinfo && !is_loopback_control_plane_host(&url) && scheme != "https" {
        return Err(CliError::Config(format!(
            "config.proxy {} contains credentials over non-HTTPS non-loopback scheme '{scheme}://'; use https:// for authenticated remote proxies",
            redact_proxy_url(&url)
        )));
    }
    Ok(url)
}

/// Applies `proxy` ONLY when targeting a non-loopback upstream URL; explicitly disables proxy
/// routing (`no_proxy`) both for loopback targets (`127.0.0.1`, `::1`, `localhost`) AND whenever
/// `proxy` is `None` so ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables are
/// never silently picked up without validation (`#4651` #7).
pub fn apply_proxy_for_upstream(
    builder: reqwest::ClientBuilder,
    target_url: &Url,
    proxy: Option<&Url>,
) -> Result<reqwest::ClientBuilder> {
    if is_loopback_control_plane_host(target_url) {
        return Ok(builder.no_proxy());
    }
    let Some(proxy_url) = proxy else {
        return Ok(builder.no_proxy());
    };
    let validated = validate_proxy_url(proxy_url.as_str())?;
    let no_proxy = reqwest::NoProxy::from_string("localhost,127.0.0.1,::1");
    let reqwest_proxy = reqwest::Proxy::all(validated.as_str())
        .map_err(|_| {
            CliError::Config(format!(
                "failed configuring upstream HTTP proxy {} (check proxy scheme support)",
                redact_proxy_url(&validated)
            ))
        })?
        .no_proxy(no_proxy);
    Ok(builder.no_proxy().proxy(reqwest_proxy))
}

fn validate_endpoint_url_str(label: &str, raw: &str, allow_insecure_http: bool) -> Result<Url> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CliError::Config(format!(
            "{label} must be a non-empty URL without whitespace or control characters"
        )));
    }
    let url =
        Url::parse(raw).map_err(|err| CliError::Config(format!("invalid {label} URL: {err}")))?;
    validate_control_plane_url(label, &url, allow_insecure_http)?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(CliError::Config(format!(
            "{label} must not contain query string or fragment"
        )));
    }
    Ok(url)
}

fn validate_plain_path_str(label: &str, raw: &str) -> Result<()> {
    if raw.is_empty() || raw != raw.trim() || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(CliError::Config(format!(
            "{label} must be a non-empty path without surrounding whitespace or control characters"
        )));
    }
    Ok(())
}

fn canonical_url_for_compare(raw: &str) -> String {
    match Url::parse(raw.trim()) {
        Ok(u) => crate::ops::canonical_relay_url_str(&u)
            .trim_end_matches('/')
            .to_ascii_lowercase(),
        Err(_) => raw.trim().trim_end_matches('/').to_ascii_lowercase(),
    }
}

impl HogmanConfig {
    /// Returns `true` when automatic per-user service installation is enabled (default `true`).
    pub const fn auto_service_enabled(&self) -> bool {
        match self.auto_service {
            Some(v) => v,
            None => true,
        }
    }

    /// Returns `true` when automatic browser Native Messaging setup is enabled (default `true`).
    pub const fn auto_browser_setup_enabled(&self) -> bool {
        match self.auto_browser_setup {
            Some(v) => v,
            None => true,
        }
    }

    /// Validates every configured field strictly against `#4651` invariants.
    pub fn validate(&self, allow_insecure_http: bool) -> Result<()> {
        if let Some(ref pen) = self.default_pen {
            validate_pen_slug(pen)
                .map_err(|err| CliError::Config(format!("invalid config.default_pen: {err}")))?;
        }
        if let Some(ref dn) = self.device_name {
            normalize_and_validate_device_name(dn)
                .map_err(|err| CliError::Config(format!("invalid config.device_name: {err}")))?;
        }
        if let Some(ref proxy) = self.proxy {
            validate_proxy_url(proxy)?;
        }
        if let Some(ref reg) = self.registry_url {
            validate_endpoint_url_str("config.registry_url", reg, allow_insecure_http)?;
        }
        if let Some(ref signup) = self.signup_url {
            validate_endpoint_url_str("config.signup_url", signup, allow_insecure_http)?;
        }
        if let Some(ref apex) = self.apex {
            validate_pen_apex(apex)
                .map_err(|err| CliError::Config(format!("invalid config.apex: {err}")))?;
        }
        if let Some(ref sock) = self.socket {
            validate_plain_path_str("config.socket", sock)?;
        }
        if let Some(ref relays) = self.relays {
            if relays.len() > MAX_DIRECTORY_RELAY_URLS {
                return Err(CliError::Config(format!(
                    "config.relays exceeds maximum of {MAX_DIRECTORY_RELAY_URLS} URLs (got {})",
                    relays.len()
                )));
            }
            for relay in relays {
                validate_endpoint_url_str("config.relays", relay, allow_insecure_http)?;
            }
        }
        Ok(())
    }

    /// Parses and validates `config.proxy`, if present.
    pub fn validated_proxy_url(&self) -> Result<Option<Url>> {
        self.proxy.as_deref().map(validate_proxy_url).transpose()
    }

    /// Returns the redacted proxy string (`scheme://***@host[:port]`) safe for logs/UI/JSON.
    pub fn redacted_proxy_display(&self) -> Option<String> {
        self.proxy.as_deref().map(redact_proxy_str)
    }

    /// Parses and validates `config.registry_url`, if present.
    pub fn validated_registry_url(&self, allow_insecure_http: bool) -> Result<Option<Url>> {
        self.registry_url
            .as_deref()
            .map(|raw| validate_endpoint_url_str("config.registry_url", raw, allow_insecure_http))
            .transpose()
    }

    /// Parses and validates `config.signup_url`, if present.
    pub fn validated_signup_url(&self, allow_insecure_http: bool) -> Result<Option<Url>> {
        self.signup_url
            .as_deref()
            .map(|raw| validate_endpoint_url_str("config.signup_url", raw, allow_insecure_http))
            .transpose()
    }

    /// Parses and validates local relay preferences from `config.relays` (strictly local
    /// preference only; NEVER owner-signed or published to directory).
    pub fn validated_relays(&self, allow_insecure_http: bool) -> Result<Vec<Url>> {
        let Some(ref raw_relays) = self.relays else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(raw_relays.len());
        for raw in raw_relays {
            out.push(validate_endpoint_url_str(
                "config.relays",
                raw,
                allow_insecure_http,
            )?);
        }
        Ok(out)
    }

    /// Returns the validated normalized `device_name` from `config.json`, if configured.
    pub fn normalized_device_name(&self) -> Result<Option<String>> {
        self.device_name
            .as_deref()
            .map(|dn| {
                normalize_and_validate_device_name(dn)
                    .map_err(|err| CliError::Config(format!("invalid config.device_name: {err}")))
            })
            .transpose()
    }

    /// Returns all active non-default endpoint/transport overrides from `config.json` (`#4651` #6):
    /// `registry_url`, `signup_url`, `apex`, `socket`, `relays`, and redacted `proxy`.
    pub fn non_default_endpoint_overrides(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        if let Some(ref reg) = self.registry_url
            && canonical_url_for_compare(reg) != canonical_url_for_compare(DEFAULT_REGISTRY_URL)
        {
            out.push(("registry_url", reg.clone()));
        }
        if let Some(ref signup) = self.signup_url
            && canonical_url_for_compare(signup) != canonical_url_for_compare(DEFAULT_SIGNUP_URL)
        {
            out.push(("signup_url", signup.clone()));
        }
        if let Some(ref apex) = self.apex
            && apex != DEFAULT_PEN_APEX
        {
            out.push(("apex", apex.clone()));
        }
        if let Some(ref sock) = self.socket {
            out.push(("socket", sock.clone()));
        }
        if let Some(ref relays) = self.relays
            && !relays.is_empty()
        {
            out.push(("relays", relays.join(",")));
        }
        if let Some(ref proxy) = self.proxy {
            out.push(("proxy", redact_proxy_str(proxy)));
        }
        out
    }

    /// Formats a concise 1-line stderr notice when any non-default endpoint override is active.
    pub fn format_non_default_endpoint_notice(&self) -> Option<String> {
        let overrides = self.non_default_endpoint_overrides();
        if overrides.is_empty() {
            return None;
        }
        let parts: Vec<String> = overrides
            .into_iter()
            .map(|(k, v)| format!("{k}={}", crate::cli::sanitize_cli_display(&v)))
            .collect();
        Some(format!(
            "Note: non-default endpoint override(s) active in config.json: {}",
            parts.join(", ")
        ))
    }
}

/// Opens an existing `state_dir` on Unix with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`
/// (failing closed on symlinks/non-directories) and returns `Ok(None)` when `state_dir` does not
/// exist yet.
#[cfg(unix)]
fn open_state_dir_unix(state_dir: &Path) -> Result<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).custom_flags(
        crate::state::unix_o_directory()
            | crate::state::unix_o_nofollow()
            | crate::state::unix_o_nonblock(),
    );
    match opts.open(state_dir) {
        Ok(f) => Ok(Some(f)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CliError::Config(format!(
            "refusing unsafe state directory '{}' (O_DIRECTORY|O_NOFOLLOW open failed): {err}",
            state_dir.display()
        ))),
    }
}

/// Verifies via `fstat` on an already-opened directory handle that `state_dir` is a real
/// directory owned by the current UID with strict `0700` owner-only permissions
/// (`mode & 0o077 == 0`) — NEVER silently `chmod`ing an overly permissive directory (`#4651` #1).
/// Returns `(dev, ino)` for pre/post TOCTOU pinning.
#[cfg(unix)]
fn verify_open_state_dir_unix(state_dir: &Path, dir_file: &std::fs::File) -> Result<(u64, u64)> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = dir_file.metadata()?;
    if !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory state path '{}'",
            state_dir.display()
        )));
    }
    let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
    if meta.uid() != expected_uid {
        return Err(CliError::Config(format!(
            "refusing state directory '{}' owned by UID {} (expected UID {expected_uid})",
            state_dir.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o077) != 0 {
        return Err(CliError::Config(format!(
            "refusing state directory '{}' with insecure mode {:04o} (must be 0700; fix permissions manually with `chmod 700`)",
            state_dir.display(),
            mode
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn open_and_verify_existing_state_dir_unix(state_dir: &Path) -> Result<(std::fs::File, u64, u64)> {
    let dir_file = open_state_dir_unix(state_dir)?.ok_or_else(|| {
        CliError::Config(format!(
            "state directory '{}' disappeared during operation",
            state_dir.display()
        ))
    })?;
    let (dev, ino) = verify_open_state_dir_unix(state_dir, &dir_file)?;
    Ok((dir_file, dev, ino))
}

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` flag (`0x0400`) covering symlinks, junctions, and
/// mount points (`#4651` #1).
#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
fn verify_windows_not_reparse_point(path: &Path, meta: &std::fs::Metadata) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(CliError::Config(format!(
            "refusing Windows symlink or reparse point '{}'",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn verify_windows_owner_only_path(path: &Path, expect_dir: bool) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    verify_windows_not_reparse_point(path, &meta)?;
    if expect_dir && !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing non-directory state path '{}'",
            path.display()
        )));
    }
    if !expect_dir && !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular config file '{}'",
            path.display()
        )));
    }
    crate::service::windows_acl::verify_windows_owner_only_dacl(path)
        .map_err(|err| CliError::Config(err.to_string()))
}

#[cfg(all(not(unix), not(windows)))]
fn verify_existing_state_dir_other(state_dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(state_dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CliError::Config(format!(
            "refusing symlink or non-directory state path '{}'",
            state_dir.display()
        )));
    }
    Ok(())
}

/// Applies an owner-only protected Windows DACL on `path` without `unsafe` code (`#4651` #1).
#[cfg(windows)]
fn apply_windows_owner_only_dacl(path: &Path) -> Result<()> {
    let clean = crate::service::strip_windows_verbatim_prefix(path);
    let path_str = clean.to_str().ok_or_else(|| {
        CliError::Config(format!(
            "refusing non-UTF-8 Windows config path '{}'",
            clean.display()
        ))
    })?;
    let powershell_exe =
        if let Some(sys_root) = std::env::var_os("SystemRoot").filter(|v| !v.is_empty()) {
            let candidate = PathBuf::from(sys_root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");
            if candidate.is_file() {
                candidate
            } else {
                PathBuf::from("powershell.exe")
            }
        } else {
            PathBuf::from("powershell.exe")
        };
    let script = r#"
$ErrorActionPreference = 'Stop'
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = Get-Acl -LiteralPath $env:HOGMAN_CFG_PATH
$acl.SetAccessRuleProtection($true, $false)
foreach ($rule in @($acl.Access)) {
    [void]$acl.RemoveAccessRule($rule)
}
$ownerRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    $user,
    [System.Security.AccessControl.FileSystemRights]::FullControl,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$acl.SetAccessRule($ownerRule)
Set-Acl -LiteralPath $env:HOGMAN_CFG_PATH -AclObject $acl
"#;
    let output = std::process::Command::new(&powershell_exe)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("HOGMAN_CFG_PATH", path_str)
        .output()?;
    if !output.status.success() {
        return Err(CliError::Config(format!(
            "failed applying owner-only Windows DACL to '{}'",
            clean.display()
        )));
    }
    Ok(())
}

/// Formats a `serde_json::Error` reporting ONLY error category and line/column — strictly
/// omitting raw file contents, field names, or secret values (`#4651` #4).
fn format_redacted_json_error(path: &Path, err: &serde_json::Error) -> CliError {
    let line = err.line();
    let col = err.column();
    let kind = match err.classify() {
        serde_json::error::Category::Io => "I/O error while reading",
        serde_json::error::Category::Syntax => "invalid JSON syntax in",
        serde_json::error::Category::Data => "unknown field or invalid value type in",
        serde_json::error::Category::Eof => "unexpected end of JSON in",
    };
    CliError::Config(format!(
        "{kind} {} at line {line} column {col} (file contents omitted for safety)",
        path.display()
    ))
}

/// Loads and strictly validates `<state_dir>/config.json` enforcing all `#4651` invariants.
///
/// Returns `Ok(HogmanConfig::default())` when `config.json` does not exist.
pub fn load_config(state_dir: &Path, allow_insecure_http: bool) -> Result<HogmanConfig> {
    let path = config_path(state_dir);

    #[cfg(unix)]
    let (pre_dir_file, pre_dir_dev_ino) = {
        let Some(dir_file) = open_state_dir_unix(state_dir)? else {
            return Ok(HogmanConfig::default());
        };
        use std::os::unix::fs::MetadataExt;
        let dir_meta = dir_file.metadata()?;
        (dir_file, (dir_meta.dev(), dir_meta.ino()))
    };

    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(state_dir) {
            Ok(dir_meta) => {
                verify_windows_not_reparse_point(state_dir, &dir_meta)?;
                if !dir_meta.file_type().is_dir() {
                    return Err(CliError::Config(format!(
                        "refusing non-directory state path '{}'",
                        state_dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(HogmanConfig::default());
            }
            Err(err) => return Err(CliError::Io(err)),
        }
        match std::fs::symlink_metadata(&path) {
            Ok(file_meta) => {
                verify_windows_not_reparse_point(&path, &file_meta)?;
                if !file_meta.file_type().is_file() {
                    return Err(CliError::Config(format!(
                        "refusing non-regular config file '{}'",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(HogmanConfig::default());
            }
            Err(err) => return Err(CliError::Io(err)),
        }
        // Verify strict owner-only DACL on BOTH state_dir and config.json before reading.
        verify_windows_owner_only_path(state_dir, true)?;
        verify_windows_owner_only_path(&path, false)?;
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        match std::fs::symlink_metadata(state_dir) {
            Ok(_) => verify_existing_state_dir_other(state_dir)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(HogmanConfig::default());
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }

    let file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HogmanConfig::default());
        }
        Err(err) => {
            return Err(CliError::Config(format!(
                "refusing to open config file '{}' (O_NOFOLLOW): {err}",
                path.display()
            )));
        }
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular config file '{}'",
            path.display()
        )));
    }
    #[cfg(windows)]
    verify_windows_not_reparse_point(&path, &meta)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Enforce strict 0700 + owner UID on the pre-opened state_dir fd (never silently chmod!).
        let verified_dir_id = verify_open_state_dir_unix(state_dir, &pre_dir_file)?;
        if verified_dir_id != pre_dir_dev_ino {
            return Err(CliError::Config(format!(
                "state directory '{}' changed identity during config load",
                state_dir.display()
            )));
        }
        let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
        if meta.uid() != expected_uid {
            return Err(CliError::Config(format!(
                "refusing config file '{}' owned by UID {} (expected UID {expected_uid})",
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(CliError::Config(format!(
                "refusing config file '{}' with insecure mode {:04o} (must be 0600; fix permissions manually with `chmod 600`)",
                path.display(),
                mode
            )));
        }
        // Post-open TOCTOU verification: confirm state_dir was not swapped between dir open and
        // config.json open, and that lstat(path) still identifies the exact opened inode.
        let (_post_dir_file, post_dev, post_ino) =
            open_and_verify_existing_state_dir_unix(state_dir)?;
        if (post_dev, post_ino) != verified_dir_id {
            return Err(CliError::Config(format!(
                "refusing config load: state directory '{}' was replaced concurrently",
                state_dir.display()
            )));
        }
        let lstat_meta = std::fs::symlink_metadata(&path)?;
        if lstat_meta.file_type().is_symlink()
            || (lstat_meta.dev(), lstat_meta.ino()) != (meta.dev(), meta.ino())
        {
            return Err(CliError::Config(format!(
                "refusing config load: '{}' was replaced concurrently",
                path.display()
            )));
        }
    }

    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(CliError::Config(format!(
            "config file '{}' exceeds maximum {MAX_CONFIG_BYTES}-byte limit",
            path.display()
        )));
    }

    let mut raw = Zeroizing::new(Vec::new());
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_CONFIG_BYTES {
        return Err(CliError::Config(format!(
            "config file '{}' exceeds maximum {MAX_CONFIG_BYTES}-byte limit",
            path.display()
        )));
    }

    let cfg: HogmanConfig =
        serde_json::from_slice(&raw).map_err(|err| format_redacted_json_error(&path, &err))?;
    cfg.validate(allow_insecure_http)?;
    Ok(cfg)
}

/// Loads the optional validated upstream proxy URL from `<state_dir>/config.json`.
pub fn load_configured_proxy(state_dir: &Path, allow_insecure_http: bool) -> Result<Option<Url>> {
    let cfg = load_config(state_dir, allow_insecure_http)?;
    cfg.validated_proxy_url()
}

/// Atomically persists `config` to `<state_dir>/config.json` (`0600` temp file + `sync_all()` +
/// `rename()` + dir sync on Unix; owner-only DACL on Windows), refusing to silently `chmod`
/// overly permissive existing directories or files and refusing symlinks (`#4651` #1–#3).
pub fn save_config(
    state_dir: &Path,
    config: &HogmanConfig,
    allow_insecure_http: bool,
) -> Result<()> {
    config.validate(allow_insecure_http)?;

    let mut bytes = Zeroizing::new(
        serde_json::to_vec_pretty(config)
            .map_err(|err| CliError::Config(format!("failed serializing config.json: {err}")))?,
    );
    bytes.push(b'\n');
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(CliError::Config(format!(
            "serialized config.json ({} bytes) exceeds maximum {MAX_CONFIG_BYTES}-byte limit",
            bytes.len()
        )));
    }

    #[cfg(unix)]
    let (state_dir_fd, state_dir_id) = match std::fs::symlink_metadata(state_dir) {
        Ok(_) => {
            // Existing state_dir MUST already satisfy 0700 + current UID (NEVER silently chmod!).
            let (fd, dev, ino) = open_and_verify_existing_state_dir_unix(state_dir)?;
            (fd, (dev, ino))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(state_dir)?;
            let (fd, dev, ino) = open_and_verify_existing_state_dir_unix(state_dir)?;
            (fd, (dev, ino))
        }
        Err(err) => return Err(CliError::Io(err)),
    };

    #[cfg(windows)]
    match std::fs::symlink_metadata(state_dir) {
        Ok(_) => {
            verify_windows_owner_only_path(state_dir, true)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(state_dir)?;
            apply_windows_owner_only_dacl(state_dir)?;
            verify_windows_owner_only_path(state_dir, true)?;
        }
        Err(err) => return Err(CliError::Io(err)),
    }

    #[cfg(all(not(unix), not(windows)))]
    match std::fs::symlink_metadata(state_dir) {
        Ok(_) => verify_existing_state_dir_other(state_dir)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(state_dir)?;
            verify_existing_state_dir_other(state_dir)?;
        }
        Err(err) => return Err(CliError::Io(err)),
    }

    let target = config_path(state_dir);
    match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to overwrite symlink or non-regular config file '{}'",
                    target.display()
                )));
            }
            #[cfg(windows)]
            {
                verify_windows_not_reparse_point(&target, &meta)?;
                verify_windows_owner_only_path(&target, false)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let expected_uid = crate::peer_uid::current_uid().map_err(CliError::Config)?;
                if meta.uid() != expected_uid {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite config file '{}' owned by UID {} (expected UID {expected_uid})",
                        target.display(),
                        meta.uid()
                    )));
                }
                let mode = meta.permissions().mode() & 0o7777;
                if (mode & 0o7177) != 0 {
                    return Err(CliError::Config(format!(
                        "refusing to overwrite config file '{}' with insecure mode {:04o} (must be 0600)",
                        target.display(),
                        mode
                    )));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| CliError::Config("OS CSPRNG failed generating config temp name".to_owned()))?;
    let tmp_path = state_dir.join(format!(
        ".{CONFIG_FILENAME}.tmp-{}",
        hex::encode(rand_suffix)
    ));
    rand_suffix.zeroize();

    let write_res: Result<()> = (|| {
        #[cfg(windows)]
        {
            // Create empty temp file and enforce protected owner-only DACL BEFORE writing
            // any config bytes so credentials never hit disk under inherited ACLs (`#4651` #1).
            let created = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            drop(created);
            apply_windows_owner_only_dacl(&tmp_path)?;
            verify_windows_owner_only_path(&tmp_path, false)?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            let meta = file.metadata()?;
            verify_windows_not_reparse_point(&tmp_path, &meta)?;
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing non-regular temp config file '{}'",
                    tmp_path.display()
                )));
            }
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, &target)?;
        }
        #[cfg(not(windows))]
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            #[cfg(unix)]
            {
                let (_check_fd, check_dev, check_ino) =
                    open_and_verify_existing_state_dir_unix(state_dir)?;
                if (check_dev, check_ino) != state_dir_id {
                    return Err(CliError::Config(format!(
                        "refusing config save: state directory '{}' was replaced concurrently",
                        state_dir.display()
                    )));
                }
            }
            std::fs::rename(&tmp_path, &target)?;
            #[cfg(unix)]
            state_dir_fd.sync_all()?;
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Clears `default_pen` in `<state_dir>/config.json` when it matches `pen_slug` (best-effort
/// cleanup when a pen is removed, quarantined, or self-kicked; logs a warning on error).
pub fn clear_default_pen_if_matches(state_dir: &Path, pen_slug: &str, allow_insecure_http: bool) {
    let path = config_path(state_dir);
    if !path.exists() {
        return;
    }
    match load_config(state_dir, allow_insecure_http) {
        Ok(mut cfg) => {
            if cfg.default_pen.as_deref() == Some(pen_slug) {
                cfg.default_pen = None;
                if let Err(err) = save_config(state_dir, &cfg, allow_insecure_http) {
                    tracing::warn!(
                        pen = %pen_slug,
                        %err,
                        "failed clearing stale default_pen from config.json"
                    );
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                pen = %pen_slug,
                %err,
                "failed reading config.json while checking stale default_pen"
            );
        }
    }
}

/// Result of resolving an optional `--pen` CLI argument against local `ClientStore` + `HogmanConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPenArg {
    /// Resolved pen slug (or explicit `<pen>/<subpen>` / 64-hex GroupId passed by the user).
    pub pen: String,
    /// `true` iff resolved implicitly without an explicit `--pen` flag.
    pub implicit: bool,
}

/// Shared default-pen resolver (`#4649`):
/// 1. Explicit `--pen` argument -> returned directly (`implicit = false`).
/// 2. If `store` has a **sole active pen**, return it (`implicit = true`).
/// 3. If `allow_multi_default` is `true` and `config.default_pen` is set, **re-verify** it is
///    active in `store` on every read (fail closed if stale, missing, or quarantined/frozen,
///    instructing the user to run `hogman pen use --clear` or pass `--pen`).
/// 4. Otherwise fail closed listing active pen slugs (or telling user to `init`/`join`).
pub fn resolve_effective_pen_arg(
    store: &ClientStore,
    config: &HogmanConfig,
    explicit_pen: Option<&str>,
    allow_multi_default: bool,
) -> anyhow::Result<ResolvedPenArg> {
    if let Some(raw) = explicit_pen {
        return Ok(ResolvedPenArg {
            pen: raw.to_owned(),
            implicit: false,
        });
    }

    let mut active_slugs: Vec<String> = store
        .list_pens()
        .into_iter()
        .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
        .map(|r| r.pen_slug.clone())
        .collect();
    active_slugs.sort();

    if active_slugs.len() == 1 {
        return Ok(ResolvedPenArg {
            pen: active_slugs.remove(0),
            implicit: true,
        });
    }

    if allow_multi_default && let Some(ref configured) = config.default_pen {
        match store.find_by_slug(configured) {
            Some(rec) if matches!(rec.status, PenLifecycleStatus::Active) => {
                return Ok(ResolvedPenArg {
                    pen: rec.pen_slug.clone(),
                    implicit: true,
                });
            }
            Some(rec) => {
                let state_desc = match &rec.status {
                    PenLifecycleStatus::Quarantined { .. } => "quarantined",
                    PenLifecycleStatus::Frozen { .. } => "frozen",
                    PenLifecycleStatus::Active => unreachable!(),
                };
                bail!(
                    "configured default_pen '{}' in config.json is {state_desc}; run `hogman pen use --clear` or pass --pen <slug>",
                    crate::cli::sanitize_cli_display(configured)
                );
            }
            None => {
                bail!(
                    "configured default_pen '{}' in config.json is no longer present in local state; run `hogman pen use --clear` or pass --pen <slug>",
                    crate::cli::sanitize_cli_display(configured)
                );
            }
        }
    }

    if active_slugs.is_empty() {
        bail!(
            "no active pens found locally; run `hogman init` or `hogman join` first, or pass --pen <slug>"
        );
    }

    if allow_multi_default {
        bail!(
            "multiple active pens found ({}); pass --pen <slug> or set a default with `hogman pen use <slug>`",
            active_slugs.join(", ")
        );
    } else {
        bail!(
            "multiple active pens found ({}); pass --pen <slug> explicitly",
            active_slugs.join(", ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId};

    use crate::doctor::{
        CheckStatus, DoctorConfig, PrivateRelayObservation, PrivateRelayProbe, run_doctor,
    };
    use crate::mock_registry::MockRegistry;
    use crate::registry_client::RegistryClient;
    use crate::state::PenClientRecord;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let mut rnd = [0u8; 8];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .expect("rng");
            let path = std::env::temp_dir().join(format!("hm-cfg-{label}-{}", hex::encode(rnd)));
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug)]
    struct StaticRelayProbe;

    impl PrivateRelayProbe for StaticRelayProbe {
        fn probe(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = PrivateRelayObservation> + Send + '_>>
        {
            Box::pin(async { PrivateRelayObservation::NotApplicable })
        }
    }

    fn make_pen_record(slug: &str, status: PenLifecycleStatus) -> PenClientRecord {
        let owner = Ed25519SecretKey::generate().unwrap();
        let rec_key = Ed25519SecretKey::generate().unwrap();
        let dev = Ed25519SecretKey::generate().unwrap();
        let gid = GroupId::from_bytes(*blake3::hash(slug.as_bytes()).as_bytes());
        let ghash = EntryHash::from_bytes(*blake3::hash(format!("g:{slug}").as_bytes()).as_bytes());
        let mut rec = PenClientRecord::new_active(
            gid,
            ghash,
            slug.to_owned(),
            DEFAULT_PEN_APEX.to_owned(),
            dev.public_key(),
            owner.public_key(),
            rec_key.public_key(),
            1,
            1,
            1,
            1,
            ghash,
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            None,
        );
        rec.status = status;
        rec
    }

    #[test]
    fn missing_config_returns_empty_defaults_without_creating_files() {
        let work = TempDirGuard::new("missing");
        let missing_dir = work.path().join("does-not-exist");
        let cfg = load_config(&missing_dir, false).expect("missing dir yields defaults");
        assert_eq!(cfg, HogmanConfig::default());
        assert!(cfg.auto_service_enabled());
        assert!(cfg.auto_browser_setup_enabled());
        assert!(
            !missing_dir.exists(),
            "load_config must not create state_dir"
        );
    }

    #[cfg(unix)]
    #[test]
    fn invariant1_unix_permissions_fail_closed_and_never_silently_chmod() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let work = TempDirGuard::new("perms");
        let state_dir = work.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let cfg_file = config_path(&state_dir);
        std::fs::write(&cfg_file, b"{}\n").unwrap();

        // 1. Insecure config.json modes MUST fail closed AND remain un-chmodded!
        for bad_mode in [0o644u32, 0o660, 0o604, 0o666, 0o700] {
            std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            let Err(err) = load_config(&state_dir, false) else {
                panic!("mode {:04o} config.json must fail closed", bad_mode);
            };
            assert!(err.to_string().contains("insecure mode"), "{err}");
            let after_mode = std::fs::metadata(&cfg_file).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                after_mode, bad_mode,
                "load_config MUST NEVER silently chmod config.json"
            );

            let Err(save_err) = save_config(&state_dir, &HogmanConfig::default(), false) else {
                panic!("save over mode {:04o} config.json must fail", bad_mode);
            };
            assert!(save_err.to_string().contains("insecure mode"), "{save_err}");
            let after_save_mode =
                std::fs::metadata(&cfg_file).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                after_save_mode, bad_mode,
                "save_config MUST NEVER silently chmod config.json"
            );
        }

        // Valid 0600 and 0400 succeed on load.
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o400)).unwrap();
        load_config(&state_dir, false).expect("0400 config.json readable");
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        load_config(&state_dir, false).expect("0600 config.json readable");

        // 2. Insecure state_dir modes MUST fail closed AND remain un-chmodded!
        for bad_dir_mode in [0o755u32, 0o770, 0o777] {
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(bad_dir_mode))
                .unwrap();
            let Err(err) = load_config(&state_dir, false) else {
                panic!("mode {:04o} state_dir must fail closed", bad_dir_mode);
            };
            assert!(err.to_string().contains("insecure mode"), "{err}");
            let after_mode = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                after_mode, bad_dir_mode,
                "load_config MUST NEVER silently chmod state_dir"
            );

            let Err(save_err) = save_config(&state_dir, &HogmanConfig::default(), false) else {
                panic!(
                    "save in mode {:04o} state_dir must fail closed",
                    bad_dir_mode
                );
            };
            assert!(save_err.to_string().contains("insecure mode"), "{save_err}");
            let after_save_mode =
                std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                after_save_mode, bad_dir_mode,
                "save_config MUST NEVER silently chmod state_dir"
            );
        }
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 3. Symlinked config.json (both live and dangling) MUST be refused via O_NOFOLLOW.
        let real_target = work.path().join("other.json");
        std::fs::write(&real_target, b"{}\n").unwrap();
        std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&cfg_file).unwrap();
        symlink(&real_target, &cfg_file).unwrap();
        assert!(
            load_config(&state_dir, false).is_err(),
            "live symlink config.json must fail closed"
        );
        assert!(
            save_config(&state_dir, &HogmanConfig::default(), false).is_err(),
            "save_config must refuse symlink config.json"
        );

        std::fs::remove_file(&real_target).unwrap();
        assert!(
            load_config(&state_dir, false).is_err(),
            "dangling symlink config.json must fail closed (ELOOP)"
        );

        // 4. Symlinked state_dir MUST be refused.
        std::fs::remove_file(&cfg_file).unwrap();
        std::fs::write(&cfg_file, b"{}\n").unwrap();
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sym_dir = work.path().join("state-link");
        symlink(&state_dir, &sym_dir).unwrap();
        assert!(
            load_config(&sym_dir, false).is_err(),
            "symlinked state_dir must fail closed on load"
        );
        assert!(
            save_config(&sym_dir, &HogmanConfig::default(), false).is_err(),
            "symlinked state_dir must fail closed on save"
        );
    }

    #[test]
    fn invariant2_atomic_save_creates_private_files_and_cleans_temps() {
        let work = TempDirGuard::new("atomic");
        let state_dir = work.path().join("nested").join("state");
        let cfg1 = HogmanConfig {
            default_pen: Some("myfarm".to_owned()),
            device_name: Some("laptop-1".to_owned()),
            auto_service: Some(false),
            auto_browser_setup: Some(true),
            ..Default::default()
        };
        save_config(&state_dir, &cfg1, false).expect("first atomic save");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(config_path(&state_dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let loaded1 = load_config(&state_dir, false).expect("reload 1");
        assert_eq!(loaded1, cfg1);
        assert!(!loaded1.auto_service_enabled());
        assert!(loaded1.auto_browser_setup_enabled());

        let mut cfg2 = cfg1;
        cfg2.default_pen = Some("otherfarm".to_owned());
        save_config(&state_dir, &cfg2, false).expect("second atomic overwrite");
        let loaded2 = load_config(&state_dir, false).expect("reload 2");
        assert_eq!(loaded2, cfg2);

        let leftovers: Vec<_> = std::fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files left behind");
    }

    #[test]
    fn invariant3_strict_64kib_size_cap_rejects_without_truncation() {
        let work = TempDirGuard::new("sizecap");
        let state_dir = work.path().join("state");
        save_config(&state_dir, &HogmanConfig::default(), false).unwrap();

        let cfg_file = config_path(&state_dir);

        // Exactly 65_536 bytes succeeds.
        let mut exact = b"{}".to_vec();
        exact.resize(MAX_CONFIG_BYTES, b' ');
        std::fs::write(&cfg_file, &exact).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            load_config(&state_dir, false).expect("65536-byte config passes"),
            HogmanConfig::default()
        );

        // 65_537 bytes MUST fail closed (never truncated!).
        let mut over = b"{}".to_vec();
        over.resize(MAX_CONFIG_BYTES + 1, b' ');
        std::fs::write(&cfg_file, &over).unwrap();
        let err = load_config(&state_dir, false).expect_err("65537-byte config must fail");
        assert!(err.to_string().contains("65536"), "{err}");
    }

    #[test]
    fn invariant4_deny_unknown_fields_and_redacted_parse_errors_never_leak_secrets() {
        let work = TempDirGuard::new("unknown");
        let state_dir = work.path().join("state");
        save_config(&state_dir, &HogmanConfig::default(), false).unwrap();
        let cfg_file = config_path(&state_dir);

        let sentinel = "TOPSECRET_PROXY_PASS_9988";
        let cases = [
            // allow_insecure_http MUST NOT exist as a config key.
            format!(
                "{{\n  \"proxy\": \"https://u:{sentinel}@proxy.example:8443\",\n  \"allow_insecure_http\": true\n}}\n"
            ),
            // Trust anchors / pinned keys are NEVER configurable.
            format!(
                "{{\n  \"proxy\": \"https://u:{sentinel}@proxy.example:8443\",\n  \"pinned_keys\": [\"deadbeef\"]\n}}\n"
            ),
            // Invalid syntax containing secret sentinel.
            format!("{{\n  \"proxy\": \"https://u:{sentinel}@proxy.example:8443\", INVALID\n}}\n"),
            // Wrong field type containing secret sentinel.
            format!("{{\n  \"auto_service\": \"{sentinel}\"\n}}\n"),
        ];

        for body in cases {
            std::fs::write(&cfg_file, body.as_bytes()).unwrap();
            let err = load_config(&state_dir, true)
                .expect_err("unknown key / syntax / type error must fail closed");
            let msg = err.to_string();
            assert!(
                msg.contains("line ") && msg.contains("column "),
                "parse error must report line & column: {msg}"
            );
            assert!(
                !msg.contains(sentinel),
                "parse error MUST NEVER leak file contents or secrets: {msg}"
            );
            assert!(
                !msg.contains("allow_insecure_http") && !msg.contains("pinned_keys"),
                "parse error MUST NOT echo unknown field names or raw input: {msg}"
            );
        }
    }

    #[test]
    fn invariant5_url_overrides_enforce_https_unless_cli_allow_insecure_http_and_loopback() {
        let loopback_http = "http://127.0.0.1:8080".to_owned();
        let remote_http = "http://registry.hogman.example:8080".to_owned();
        let query_https = "https://registry.hogman.example/?foo=1".to_owned();
        let userinfo_https = "https://user:pass@registry.hogman.example".to_owned();

        let builders: Vec<fn(String) -> HogmanConfig> = vec![
            |u| HogmanConfig {
                registry_url: Some(u),
                ..Default::default()
            },
            |u| HogmanConfig {
                signup_url: Some(u),
                ..Default::default()
            },
            |u| HogmanConfig {
                relays: Some(vec![u]),
                ..Default::default()
            },
        ];

        for build in builders {
            assert!(
                build(loopback_http.clone()).validate(false).is_err(),
                "loopback http:// must fail without --allow-insecure-http"
            );
            assert!(
                build(loopback_http.clone()).validate(true).is_ok(),
                "loopback http:// allowed only with explicit --allow-insecure-http"
            );
            assert!(
                build("http://localhost:8080".to_owned())
                    .validate(true)
                    .is_ok(),
                "localhost http:// allowed with --allow-insecure-http"
            );
            assert!(
                build("http://[::1]:8080".to_owned()).validate(true).is_ok(),
                "[::1] http:// allowed with --allow-insecure-http"
            );
            assert!(
                build(remote_http.clone()).validate(true).is_err(),
                "remote http:// MUST fail even with --allow-insecure-http"
            );
            assert!(
                build(query_https.clone()).validate(false).is_err(),
                "query string must fail"
            );
            assert!(
                build(userinfo_https.clone()).validate(false).is_err(),
                "userinfo must fail on endpoint URLs"
            );
            assert!(
                build("https://valid.hogman.example".to_owned())
                    .validate(false)
                    .is_ok(),
                "valid https:// passes"
            );
        }

        // Relays cap validation + dead ACME keys rejected via deny_unknown_fields.
        let too_many_relays = HogmanConfig {
            relays: Some(
                (0..=MAX_DIRECTORY_RELAY_URLS)
                    .map(|i| format!("https://relay-{i}.hogman.example"))
                    .collect(),
            ),
            ..Default::default()
        };
        assert!(too_many_relays.validate(false).is_err());

        for dead_key in ["acme_ns1", "acme_dir", "acme_storage_dir", "acme_contact"] {
            let raw = format!("{{\"{dead_key}\": \"https://acme.hogman.example\"}}");
            assert!(
                serde_json::from_str::<HogmanConfig>(&raw).is_err(),
                "dead ACME config key '{dead_key}' must be rejected by deny_unknown_fields"
            );
        }
    }

    #[tokio::test]
    async fn invariant6_non_default_endpoint_notice_and_doctor_visibility() {
        let default_cfg = HogmanConfig {
            registry_url: Some(DEFAULT_REGISTRY_URL.to_owned()),
            signup_url: Some(DEFAULT_SIGNUP_URL.to_owned()),
            apex: Some(DEFAULT_PEN_APEX.to_owned()),
            ..Default::default()
        };
        assert!(default_cfg.non_default_endpoint_overrides().is_empty());
        assert!(default_cfg.format_non_default_endpoint_notice().is_none());

        let work = TempDirGuard::new("doctor-vis");
        let state_dir = work.path().join("state");
        let custom_cfg = HogmanConfig {
            registry_url: Some("https://custom-reg.hogman.example".to_owned()),
            signup_url: Some("https://custom-signup.hogman.example".to_owned()),
            apex: Some("p.custom.example".to_owned()),
            socket: Some("/tmp/custom-hogman.sock".to_owned()),
            relays: Some(vec!["https://relay-custom.hogman.example".to_owned()]),
            proxy: Some("https://u:SUPERSECRET_PASS@proxy.custom.example:8443".to_owned()),
            ..Default::default()
        };
        save_config(&state_dir, &custom_cfg, false).unwrap();

        let notice = custom_cfg
            .format_non_default_endpoint_notice()
            .expect("non-default notice present");
        assert!(notice.contains("registry_url=https://custom-reg.hogman.example"));
        assert!(notice.contains("signup_url=https://custom-signup.hogman.example"));
        assert!(notice.contains("apex=p.custom.example"));
        assert!(notice.contains("socket=/tmp/custom-hogman.sock"));
        assert!(notice.contains("relays=https://relay-custom.hogman.example"));
        assert!(notice.contains("proxy=https://***@proxy.custom.example:8443"));
        assert!(
            !notice.contains("SUPERSECRET_PASS"),
            "override notice must redact proxy credentials: {notice}"
        );
        assert!(
            !notice.contains('\n'),
            "notice must be a concise 1-line message"
        );

        let report = run_doctor(&DoctorConfig {
            state_dir: Some(state_dir.clone()),
            private_relay_probe: Arc::new(StaticRelayProbe),
            ..Default::default()
        })
        .await;
        let ep_check = report
            .checks
            .iter()
            .find(|c| c.name == "config_endpoints")
            .expect("doctor must display non-default config endpoints");
        assert_eq!(ep_check.status, CheckStatus::Warn);
        assert!(ep_check.detail.contains("custom-reg.hogman.example"));
        assert!(ep_check.detail.contains("p.custom.example"));
        assert!(ep_check.detail.contains("socket=/tmp/custom-hogman.sock"));
        assert!(
            ep_check
                .detail
                .contains("relays=https://relay-custom.hogman.example")
        );
        assert!(
            ep_check
                .detail
                .contains("proxy=https://***@proxy.custom.example:8443")
        );
        assert!(!ep_check.detail.contains("SUPERSECRET_PASS"));

        // Verify doctor fails closed on insecure state_dir WITHOUT silently chmodding it!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let bad_report = run_doctor(&DoctorConfig {
                state_dir: Some(state_dir.clone()),
                private_relay_probe: Arc::new(StaticRelayProbe),
                ..Default::default()
            })
            .await;
            let cfg_check = bad_report
                .checks
                .iter()
                .find(|c| c.name == "config")
                .expect("doctor must report config FAIL");
            assert_eq!(cfg_check.status, CheckStatus::Fail);
            let mode_after = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode_after, 0o755,
                "hogman doctor MUST NOT silently chmod state_dir"
            );
        }
    }

    #[tokio::test]
    async fn invariant7_proxy_validation_redaction_and_upstream_only_scoping() {
        let secret_user = "corpuser";
        let secret_pass = "S3CR3T_PROXY_PW_4651";

        // Accepted forms (http:// and https:// only).
        for ok in [
            "http://proxy.corp.example:8080",
            "https://proxy.corp.example:8443",
            &format!("https://{secret_user}:{secret_pass}@proxy.corp.example:8443"),
            &format!("http://{secret_user}:{secret_pass}@127.0.0.1:8080"),
            &format!("http://{secret_user}:{secret_pass}@[::1]:8080"),
            &format!("http://{secret_user}:{secret_pass}@localhost:8080"),
        ] {
            validate_proxy_url(ok).unwrap_or_else(|e| panic!("proxy {ok} should be valid: {e}"));
        }

        // Rejected forms (credentials over non-HTTPS non-loopback, forbidden schemes including socks5/socks5h, query/fragment).
        for bad in [
            "ftp://proxy.corp.example:21",
            "file:///etc/passwd",
            "socks4://proxy.corp.example:1080",
            "socks5://127.0.0.1:1080",
            "socks5h://localhost:1080",
            &format!("socks5://{secret_user}:{secret_pass}@localhost:1080"),
            &format!("http://{secret_user}:{secret_pass}@proxy.corp.example:8080"),
            &format!("socks5://{secret_user}:{secret_pass}@proxy.corp.example:1080"),
            &format!("socks5h://{secret_user}:{secret_pass}@proxy.corp.example:1080"),
            &format!("https://{secret_user}:{secret_pass}@proxy.corp.example:8443/?q=1"),
        ] {
            let Err(err) = validate_proxy_url(bad) else {
                panic!("proxy must be rejected: {bad}");
            };
            let msg = err.to_string();
            assert!(
                !msg.contains(secret_user) && !msg.contains(secret_pass),
                "proxy validation error MUST redact credentials: {msg}"
            );
        }

        // Redaction across Debug, helper, and doctor (plain + JSON).
        let auth_proxy = format!("https://{secret_user}:{secret_pass}@proxy.corp.example:8443");
        let parsed = validate_proxy_url(&auth_proxy).unwrap();
        assert_eq!(
            redact_proxy_url(&parsed),
            "https://***@proxy.corp.example:8443"
        );
        assert_eq!(
            redact_proxy_str(&auth_proxy),
            "https://***@proxy.corp.example:8443"
        );

        let cfg = HogmanConfig {
            proxy: Some(auth_proxy.clone()),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("https://***@proxy.corp.example:8443"), "{dbg}");
        assert!(
            !dbg.contains(secret_user) && !dbg.contains(secret_pass),
            "{dbg}"
        );

        let work = TempDirGuard::new("proxy-doc");
        let state_dir = work.path().join("state");
        save_config(&state_dir, &cfg, false).unwrap();
        let doc_cfg = DoctorConfig {
            state_dir: Some(state_dir),
            private_relay_probe: Arc::new(StaticRelayProbe),
            ..Default::default()
        };
        let doc_dbg = format!("{doc_cfg:?}");
        assert!(!doc_dbg.contains(secret_pass), "{doc_dbg}");
        let report = run_doctor(&doc_cfg).await;
        let plain = report.render_plain();
        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(
            plain.contains("https://***@proxy.corp.example:8443"),
            "{plain}"
        );
        assert!(
            json.contains("https://***@proxy.corp.example:8443"),
            "{json}"
        );
        assert!(
            !plain.contains(secret_user) && !plain.contains(secret_pass),
            "{plain}"
        );
        assert!(
            !json.contains(secret_user) && !json.contains(secret_pass),
            "{json}"
        );

        // Scoping: loopback target NEVER hits the configured proxy; non-loopback HTTPS DOES!
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen_connect = Arc::new(tokio::sync::Mutex::new(String::new()));
        let hits_bg = Arc::clone(&proxy_hits);
        let connect_bg = Arc::clone(&seen_connect);
        let proxy_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = proxy_listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 512];
                if let Ok(n) = sock.read(&mut buf).await {
                    let first_line = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_owned();
                    *connect_bg.lock().await = first_line;
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let proxy_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();

        // 1. Loopback registry MUST bypass the proxy completely!
        let mock_reg = MockRegistry::start().await;
        let loopback_client =
            RegistryClient::new_with_proxy(mock_reg.public_url().clone(), true, Some(&proxy_url))
                .expect("loopback client with proxy configured");
        let sk = Ed25519SecretKey::generate().unwrap();
        let gid = GroupId::from_bytes([0x11; 32]);
        let probe_res = loopback_client.probe_pen_exists(&sk, &gid).await;
        assert!(
            probe_res.is_ok(),
            "loopback request must reach local registry directly: {probe_res:?}"
        );
        assert_eq!(
            proxy_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "loopback target MUST NEVER traverse config.proxy"
        );

        // 2. Non-loopback upstream HTTPS registry MUST route through config.proxy!
        let upstream_url = Url::parse("https://upstream-registry.hogman.example").unwrap();
        let upstream_client = RegistryClient::new_with_proxy(upstream_url, false, Some(&proxy_url))
            .expect("upstream client with proxy");
        let _ = upstream_client.probe_pen_exists(&sk, &gid).await;
        assert_eq!(
            proxy_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "non-loopback HTTPS client MUST route through config.proxy"
        );
        let connect_req = seen_connect.lock().await.clone();
        assert!(
            connect_req.starts_with("CONNECT upstream-registry.hogman.example:443"),
            "expected CONNECT to upstream host via proxy, got: {connect_req:?}"
        );

        proxy_task.abort();
        mock_reg.shutdown().await;
    }

    #[test]
    fn resolve_effective_pen_arg_order_stale_detection_and_multi_pen_gate() {
        let work = TempDirGuard::new("resolve-pen");
        let mut store = ClientStore::open(work.path().join("state")).unwrap();

        // 0 pens -> fail closed.
        assert!(resolve_effective_pen_arg(&store, &HogmanConfig::default(), None, true).is_err());

        // Explicit --pen always wins (even with 0 local pens).
        let explicit =
            resolve_effective_pen_arg(&store, &HogmanConfig::default(), Some("manual"), true)
                .unwrap();
        assert_eq!(explicit.pen, "manual");
        assert!(!explicit.implicit);

        // Sole active pen resolves implicitly without default_pen (even when allow_multi_default=false).
        store
            .upsert_pen(make_pen_record("alpha", PenLifecycleStatus::Active))
            .unwrap();
        let sole =
            resolve_effective_pen_arg(&store, &HogmanConfig::default(), None, false).unwrap();
        assert_eq!(sole.pen, "alpha");
        assert!(sole.implicit);

        // Two active pens without default_pen -> fail closed listing both slugs.
        store
            .upsert_pen(make_pen_record("beta", PenLifecycleStatus::Active))
            .unwrap();
        let multi_err = resolve_effective_pen_arg(&store, &HogmanConfig::default(), None, true)
            .expect_err("2 active pens without default_pen must fail closed");
        assert!(
            multi_err.to_string().contains("alpha") && multi_err.to_string().contains("beta"),
            "{multi_err}"
        );

        // Valid config.default_pen resolves when allow_multi_default=true.
        let cfg_beta = HogmanConfig {
            default_pen: Some("beta".to_owned()),
            ..Default::default()
        };
        let from_cfg = resolve_effective_pen_arg(&store, &cfg_beta, None, true).unwrap();
        assert_eq!(from_cfg.pen, "beta");
        assert!(from_cfg.implicit);

        // With allow_multi_default=false (`kick`), 2 active pens STILL require explicit --pen!
        let kick_err = resolve_effective_pen_arg(&store, &cfg_beta, None, false)
            .expect_err("kick on 2 active pens must require explicit --pen");
        assert!(kick_err.to_string().contains("--pen"), "{kick_err}");

        // Stale (missing) default_pen fails closed telling user to run `hogman pen use --clear`.
        let cfg_stale = HogmanConfig {
            default_pen: Some("deletedpen".to_owned()),
            ..Default::default()
        };
        let stale_err = resolve_effective_pen_arg(&store, &cfg_stale, None, true)
            .expect_err("stale default_pen must fail closed");
        assert!(
            stale_err.to_string().contains("hogman pen use --clear"),
            "{stale_err}"
        );

        // Quarantined default_pen fails closed telling user to run `hogman pen use --clear`.
        store
            .upsert_pen(make_pen_record(
                "gamma",
                PenLifecycleStatus::Quarantined {
                    revoked_at_seq: Some(5),
                    reason: "kicked".to_owned(),
                    webview_cache_purged: true,
                },
            ))
            .unwrap();
        let cfg_q = HogmanConfig {
            default_pen: Some("gamma".to_owned()),
            ..Default::default()
        };
        let q_err = resolve_effective_pen_arg(&store, &cfg_q, None, true)
            .expect_err("quarantined default_pen must fail closed");
        assert!(
            q_err.to_string().contains("quarantined")
                && q_err.to_string().contains("hogman pen use --clear"),
            "{q_err}"
        );
    }
}
