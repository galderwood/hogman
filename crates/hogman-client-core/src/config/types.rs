use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    MAX_DIRECTORY_RELAY_URLS, normalize_and_validate_device_name, normalize_member_handle,
};

use crate::dev_guard::{DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, DEFAULT_SIGNUP_URL};
use crate::state::validate_control_plane_url;
use crate::{CliError, Result, canonical_relay_url_str, sanitize_cli_display};

use super::proxy::{redact_proxy_str, validate_proxy_url};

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

    /// Default member handle proposed during `hogman init` and `hogman knock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_handle: Option<String>,

    /// Default device display name proposed during `hogman init` and `hogman knock`.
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
            .field("default_handle", &self.default_handle)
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

/// Returns the platform default local daemon snapshot socket / named-pipe path for `state_dir`
/// without creating `state_dir`:
/// - Unix: `<state_dir>/daemon.sock`
/// - Windows: deterministic per-`(current_user_sid, normalized_state_dir)` local named pipe
///   `\\.\pipe\hogman-daemon-<32-hex>`.
pub fn default_daemon_socket_path(state_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        state_dir.join("daemon.sock")
    }
    #[cfg(windows)]
    {
        hogman_win_proc::default_windows_pipe_name(
            hogman_win_proc::WindowsPipeRole::DaemonSnapshot,
            state_dir,
        )
        .map(PathBuf::from)
        .unwrap_or_else(|err| {
            // Never fall back to a static shared pipe name; return an invalid sentinel that
            // validate_windows_pipe_name rejects fail-closed if current user SID lookup failed.
            PathBuf::from(format!("invalid-windows-daemon-pipe:{err}"))
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        state_dir.join("daemon.sock")
    }
}

/// Resolves the local daemon socket/pipe path from `<state_dir>/config.json` read-only
/// (defaulting cleanly when `config.json` or `state_dir` is absent) and honoring
/// `config.socket`.
pub fn resolve_daemon_socket_path_from_config(state_dir: &Path) -> Result<PathBuf> {
    let config = super::load_config(state_dir, false)?;
    Ok(config.resolved_daemon_socket_path(state_dir))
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
        Ok(u) => canonical_relay_url_str(&u)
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

    /// Resolves the local daemon socket/pipe path, honoring `config.socket` when set and
    /// otherwise returning [`default_daemon_socket_path`].
    pub fn resolved_daemon_socket_path(&self, state_dir: &Path) -> PathBuf {
        self.socket
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| default_daemon_socket_path(state_dir))
    }

    /// Validates every configured field strictly against `#4651` invariants.
    pub fn validate(&self, allow_insecure_http: bool) -> Result<()> {
        if let Some(ref pen) = self.default_pen {
            validate_pen_slug(pen)
                .map_err(|err| CliError::Config(format!("invalid config.default_pen: {err}")))?;
        }
        if let Some(ref handle) = self.default_handle {
            normalize_member_handle(handle)
                .map_err(|err| CliError::Config(format!("invalid config.default_handle: {err}")))?;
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
            crate::dev_guard::reject_prod_domain_in_dev_client("config.apex", apex)?;
        }
        if let Some(ref sock) = self.socket {
            validate_plain_path_str("config.socket", sock)?;
            #[cfg(windows)]
            hogman_win_proc::validate_windows_pipe_name(sock)
                .map_err(|err| CliError::Config(format!("invalid config.socket: {err}")))?;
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

    /// Returns the validated normalized `default_handle` from `config.json`, if configured.
    pub fn normalized_default_handle(&self) -> Result<Option<String>> {
        self.default_handle
            .as_deref()
            .map(|h| {
                normalize_member_handle(h).map_err(|err| {
                    CliError::Config(format!("invalid config.default_handle: {err}"))
                })
            })
            .transpose()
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
            .map(|(k, v)| format!("{k}={}", sanitize_cli_display(&v)))
            .collect();
        Some(format!(
            "Note: non-default endpoint override(s) active in config.json: {}",
            parts.join(", ")
        ))
    }
}
