use std::path::Path;

use url::Url;
use zeroize::Zeroizing;

use crate::state::{
    acquire_state_lock_exclusive, atomic_write_private_strict_in_dir,
    read_private_file_strict_with_dir_pin, verify_or_create_private_dir_strict,
};
use crate::{CliError, Result};

use super::types::{CONFIG_FILENAME, HogmanConfig, MAX_CONFIG_BYTES, config_path};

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
    crate::dev_guard::ensure_not_prod_state_dir(state_dir)?;
    let path = config_path(state_dir);
    let Some(raw) =
        read_private_file_strict_with_dir_pin(state_dir, CONFIG_FILENAME, MAX_CONFIG_BYTES)?
    else {
        return Ok(HogmanConfig::default());
    };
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
/// `rename()` + dir sync on Unix; protected Windows DACL granting Full Control strictly to
/// `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`),
/// serialized behind `<state_dir>/.state.lock`, refusing to silently `chmod` overly permissive
/// existing directories or files and refusing symlinks (`#4651` #1–#3, `CC-10`).
pub fn save_config(
    state_dir: &Path,
    config: &HogmanConfig,
    allow_insecure_http: bool,
) -> Result<()> {
    crate::dev_guard::ensure_not_prod_state_dir(state_dir)?;
    let bytes = serialize_validated_config(config, allow_insecure_http)?;
    let dir_guard = verify_or_create_private_dir_strict(state_dir)?;
    let _lock = acquire_state_lock_exclusive(state_dir)?;
    atomic_write_private_strict_in_dir(state_dir, &dir_guard, &config_path(state_dir), &bytes)
}

/// Atomically loads `<state_dir>/config.json`, applies `mutate`, validates, and persists the
/// updated configuration while holding exclusive `<state_dir>/.state.lock` across the entire
/// read-modify-write cycle (`CC-10`).
///
/// When `config.json` does not exist yet and `mutate` makes no change to the default config, no
/// file is created on disk.
pub fn mutate_config_atomic<F>(
    state_dir: &Path,
    allow_insecure_http: bool,
    mutate: F,
) -> Result<HogmanConfig>
where
    F: FnOnce(&mut HogmanConfig) -> Result<()>,
{
    let dir_guard = verify_or_create_private_dir_strict(state_dir)?;
    let _lock = acquire_state_lock_exclusive(state_dir)?;
    let target = config_path(state_dir);
    let existed = match std::fs::symlink_metadata(&target) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };
    let mut cfg = load_config(state_dir, allow_insecure_http)?;
    let before = cfg.clone();
    mutate(&mut cfg)?;
    if !existed && cfg == before {
        return Ok(cfg);
    }
    let bytes = serialize_validated_config(&cfg, allow_insecure_http)?;
    atomic_write_private_strict_in_dir(state_dir, &dir_guard, &target, &bytes)?;
    Ok(cfg)
}

fn serialize_validated_config(
    config: &HogmanConfig,
    allow_insecure_http: bool,
) -> Result<Zeroizing<Vec<u8>>> {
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
    Ok(bytes)
}

impl HogmanConfig {
    /// Same as [`clear_default_pen_if_matches`] for callers ALREADY holding exclusive
    /// `<state_dir>/.state.lock` (never re-acquires `.state.lock`).
    pub fn clear_default_pen_if_matches_locked(
        state_dir: &Path,
        pen_slug: &str,
        allow_insecure_http: bool,
    ) {
        let path = config_path(state_dir);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                tracing::warn!(
                    pen = %pen_slug,
                    %err,
                    "failed inspecting config.json while checking stale default_pen"
                );
                return;
            }
        }
        match load_config(state_dir, allow_insecure_http) {
            Ok(mut cfg) => {
                if cfg.default_pen.as_deref() == Some(pen_slug) {
                    cfg.default_pen = None;
                    let save_res =
                        serialize_validated_config(&cfg, allow_insecure_http).and_then(|bytes| {
                            let dir_guard = verify_or_create_private_dir_strict(state_dir)?;
                            atomic_write_private_strict_in_dir(state_dir, &dir_guard, &path, &bytes)
                        });
                    if let Err(err) = save_res {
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
}

/// Clears `default_pen` in `<state_dir>/config.json` when it matches `pen_slug` (best-effort
/// cleanup when a pen is removed, quarantined, or self-kicked; serialized behind
/// `<state_dir>/.state.lock`; logs a warning on error).
///
/// Callers already holding `<state_dir>/.state.lock` MUST call
/// [`HogmanConfig::clear_default_pen_if_matches_locked`] instead to avoid re-entrant locking.
pub fn clear_default_pen_if_matches(state_dir: &Path, pen_slug: &str, allow_insecure_http: bool) {
    let path = config_path(state_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            tracing::warn!(
                pen = %pen_slug,
                %err,
                "failed inspecting config.json while checking stale default_pen"
            );
            return;
        }
    }
    // Verify state_dir strictly BEFORE acquiring `.state.lock` so an insecure existing dir is
    // never silently chmodded.
    if let Err(err) = verify_or_create_private_dir_strict(state_dir) {
        tracing::warn!(
            pen = %pen_slug,
            %err,
            "refusing config.json default_pen cleanup due to unsafe state_dir"
        );
        return;
    }
    let _lock = match acquire_state_lock_exclusive(state_dir) {
        Ok(l) => l,
        Err(err) => {
            tracing::warn!(
                pen = %pen_slug,
                %err,
                "failed locking state_dir while clearing stale default_pen from config.json"
            );
            return;
        }
    };
    HogmanConfig::clear_default_pen_if_matches_locked(state_dir, pen_slug, allow_insecure_http);
}
