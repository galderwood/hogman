//! Isolated, 100% non-executable preferences for `hogman vt100` (`<state_dir>/vt100.json`).
//!
//! Security invariants:
//! - Strictly isolated from fail-closed `<state_dir>/config.json` so a syntax error or typo in UI
//!   preferences can never brick `hogman daemon`, `RegistryClient`, or emergency `hogman kick`.
//! - Loaded read-only via [`crate::client_state::read_private_file_bounded_readonly`] (`O_NOFOLLOW |
//!   O_NONBLOCK`, owner UID + `0600`/`0400` on Unix, non-reparse-point on Windows, `64 KiB` cap).
//! - Deserialized with `#[serde(default, deny_unknown_fields)]`; zero executable hooks, shell
//!   commands, or scripts exist in the schema.
//! - On missing file: silently uses built-in defaults.
//! - On bad permissions, oversize, invalid field/value, or JSON parse error: never fails `vt100`
//!   startup — falls back to built-in defaults and returns a strictly redacted warning message
//!   (omitting raw file contents, unknown field names, and values) for the `Activity` log.

use std::path::{Path, PathBuf};

use hogman_dag::names::validate_pen_slug;
use serde::{Deserialize, Serialize};

use super::sanitize::sanitize_single_line;
use super::state::{FocusPanel, RightTab};

/// Filename of the isolated `hogman vt100` preferences file inside `<state_dir>`.
pub const VT100_CONFIG_FILENAME: &str = "vt100.json";

/// Hard upper bound on `<state_dir>/vt100.json` size (`64 KiB`).
pub const MAX_VT100_CONFIG_BYTES: usize = 64 * 1024;

/// Minimum allowed periodic refresh interval in seconds.
pub const MIN_REFRESH_SECS: u64 = 2;

/// Maximum allowed periodic refresh interval in seconds.
pub const MAX_REFRESH_SECS: u64 = 300;

/// Built-in default periodic refresh interval in seconds.
pub const DEFAULT_REFRESH_SECS: u64 = 5;

/// Hard upper bound on `muted_pens` entries in `vt100.json`.
pub const MAX_MUTED_PENS: usize = 256;

/// Color palette preset for `hogman vt100`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Vt100ThemePreset {
    #[default]
    Amber,
    Green,
    White,
    Terminal,
}

/// Initial focused left-rail panel at `hogman vt100` startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Vt100DefaultPanel {
    #[default]
    Pens,
    Members,
    Shares,
    Doors,
}

impl Vt100DefaultPanel {
    /// Converts this config value into the corresponding [`FocusPanel`].
    pub const fn to_focus_panel(self) -> FocusPanel {
        match self {
            Self::Pens => FocusPanel::Pens,
            Self::Members => FocusPanel::Members,
            Self::Shares => FocusPanel::Shares,
            Self::Doors => FocusPanel::DoorsRequests,
        }
    }
}

/// Initial active right-pane tab at `hogman vt100` startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Vt100DefaultTab {
    #[default]
    Details,
    Messages,
    Activity,
}

impl Vt100DefaultTab {
    /// Converts this config value into the corresponding [`RightTab`].
    pub const fn to_right_tab(self) -> RightTab {
        match self {
            Self::Details => RightTab::Details,
            Self::Messages => RightTab::Messages,
            Self::Activity => RightTab::Activity,
        }
    }
}

/// Timezone mode for rendered message and activity timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Vt100Timezone {
    #[default]
    Local,
    Utc,
}

/// Clock format for rendered message and activity timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Vt100TimeFormat {
    #[default]
    #[serde(rename = "24h")]
    H24,
    #[serde(rename = "12h")]
    H12,
}

/// Clipboard behavior for the `y` hotkey in `hogman vt100`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Vt100ClipboardMode {
    #[default]
    Auto,
    Osc52,
    Off,
}

/// Non-executable UI preferences loaded from `<state_dir>/vt100.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Vt100Config {
    pub theme: Vt100ThemePreset,
    pub default_panel: Vt100DefaultPanel,
    pub default_tab: Vt100DefaultTab,
    pub refresh_secs: u64,
    pub timezone: Vt100Timezone,
    pub time_format: Vt100TimeFormat,
    pub clipboard: Vt100ClipboardMode,
    pub bell_on_message: bool,
    pub muted_pens: Vec<String>,
    pub show_app_envelopes: bool,
}

impl Default for Vt100Config {
    fn default() -> Self {
        Self {
            theme: Vt100ThemePreset::Amber,
            default_panel: Vt100DefaultPanel::Pens,
            default_tab: Vt100DefaultTab::Details,
            refresh_secs: DEFAULT_REFRESH_SECS,
            timezone: Vt100Timezone::Local,
            time_format: Vt100TimeFormat::H24,
            clipboard: Vt100ClipboardMode::Auto,
            bell_on_message: false,
            muted_pens: Vec::new(),
            show_app_envelopes: false,
        }
    }
}

impl Vt100Config {
    /// Validates semantic constraints on all fields, returning a strictly redacted reason string
    /// (never echoing raw field values) on failure.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_REFRESH_SECS..=MAX_REFRESH_SECS).contains(&self.refresh_secs) {
            return Err(format!(
                "invalid refresh_secs (must be {MIN_REFRESH_SECS}..={MAX_REFRESH_SECS})"
            ));
        }
        if self.muted_pens.len() > MAX_MUTED_PENS {
            return Err(format!(
                "muted_pens exceeds maximum {MAX_MUTED_PENS} entries"
            ));
        }
        for (idx, slug) in self.muted_pens.iter().enumerate() {
            if validate_pen_slug(slug).is_err() {
                return Err(format!(
                    "invalid pen slug in muted_pens at index {idx} (value omitted for safety)"
                ));
            }
        }
        Ok(())
    }

    /// Returns `true` when `pen_slug` is muted for `bell_on_message` alerts.
    pub fn is_pen_muted(&self, pen_slug: &str) -> bool {
        self.muted_pens.iter().any(|s| s == pen_slug)
    }

    /// Resolves the effective refresh interval in seconds with strict precedence:
    /// CLI `--refresh-secs` override > `vt100.json` `refresh_secs` > built-in default `5`,
    /// clamped to `2..=300` as defense-in-depth.
    pub fn effective_refresh_secs(&self, cli_override: Option<u64>) -> u64 {
        cli_override
            .unwrap_or(self.refresh_secs)
            .clamp(MIN_REFRESH_SECS, MAX_REFRESH_SECS)
    }
}

/// Result of loading `<state_dir>/vt100.json`.
///
/// Always carries a valid [`Vt100Config`] (falling back to built-in defaults on error), plus an
/// optional redacted warning to log in `vt100`'s `Activity` tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vt100ConfigLoad {
    pub config: Vt100Config,
    pub warning: Option<String>,
}

/// Returns `<state_dir>/vt100.json`.
pub fn vt100_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(VT100_CONFIG_FILENAME)
}

/// Formats a `serde_json::Error` reporting ONLY error category and line/column — strictly
/// omitting raw file contents, unknown field names, or values (matching `config/io.rs`).
fn format_redacted_vt100_json_error(err: &serde_json::Error) -> String {
    let line = err.line();
    let col = err.column();
    let kind = match err.classify() {
        serde_json::error::Category::Io => "I/O error while reading",
        serde_json::error::Category::Syntax => "invalid JSON syntax in",
        serde_json::error::Category::Data => "unknown field or invalid value type in",
        serde_json::error::Category::Eof => "unexpected end of JSON in",
    };
    format!(
        "Ignoring {VT100_CONFIG_FILENAME} ({kind} {VT100_CONFIG_FILENAME} at line {line} column {col}; file contents omitted for safety); using built-in defaults."
    )
}

/// Loads and validates `<state_dir>/vt100.json` without ever failing startup.
///
/// - Missing file: silently returns defaults with `warning: None`.
/// - Insecure permissions, symlink/reparse point, wrong owner UID, oversize (`> 64 KiB`), JSON
///   parse error, unknown field, or semantic validation failure: falls back to built-in defaults
///   and returns a redacted warning string suitable for `vt100`'s `Activity` log.
pub fn load_vt100_config(state_dir: &Path) -> Vt100ConfigLoad {
    let path = vt100_config_path(state_dir);
    let raw = match crate::client_state::read_private_file_bounded_readonly(&path, MAX_VT100_CONFIG_BYTES)
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Vt100ConfigLoad {
                config: Vt100Config::default(),
                warning: None,
            };
        }
        Err(err) => {
            return Vt100ConfigLoad {
                config: Vt100Config::default(),
                warning: Some(format!(
                    "Ignoring {VT100_CONFIG_FILENAME} ({}); using built-in defaults.",
                    sanitize_single_line(&err.to_string())
                )),
            };
        }
    };

    let cfg: Vt100Config = match serde_json::from_slice(&raw) {
        Ok(cfg) => cfg,
        Err(err) => {
            return Vt100ConfigLoad {
                config: Vt100Config::default(),
                warning: Some(format_redacted_vt100_json_error(&err)),
            };
        }
    };

    if let Err(reason) = cfg.validate() {
        return Vt100ConfigLoad {
            config: Vt100Config::default(),
            warning: Some(format!(
                "Ignoring {VT100_CONFIG_FILENAME} ({reason}); using built-in defaults."
            )),
        };
    }

    Vt100ConfigLoad {
        config: cfg,
        warning: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_state_dir(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("csprng");
        let dir = std::env::temp_dir().join(format!(
            "hm-vt100-cfg-{tag}-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        dir
    }

    fn write_private_vt100_json(dir: &Path, content: &[u8]) -> PathBuf {
        let path = vt100_config_path(dir);
        std::fs::write(&path, content).expect("write vt100.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }
        path
    }

    #[test]
    fn missing_vt100_json_silently_uses_defaults() {
        let dir = make_temp_state_dir("missing");
        let loaded = load_vt100_config(&dir);
        assert_eq!(loaded.config, Vt100Config::default());
        assert!(loaded.warning.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_full_and_partial_vt100_json_loads_cleanly() {
        let dir = make_temp_state_dir("valid");
        write_private_vt100_json(
            &dir,
            br#"{
                "theme": "terminal",
                "default_panel": "shares",
                "default_tab": "messages",
                "refresh_secs": 15,
                "timezone": "utc",
                "time_format": "12h",
                "clipboard": "osc52",
                "bell_on_message": true,
                "muted_pens": ["dev-lab", "noisy-pen"],
                "show_app_envelopes": true
            }"#,
        );
        let loaded = load_vt100_config(&dir);
        assert!(loaded.warning.is_none());
        assert_eq!(loaded.config.theme, Vt100ThemePreset::Terminal);
        assert_eq!(loaded.config.default_panel, Vt100DefaultPanel::Shares);
        assert_eq!(loaded.config.default_tab, Vt100DefaultTab::Messages);
        assert_eq!(loaded.config.refresh_secs, 15);
        assert_eq!(loaded.config.timezone, Vt100Timezone::Utc);
        assert_eq!(loaded.config.time_format, Vt100TimeFormat::H12);
        assert_eq!(loaded.config.clipboard, Vt100ClipboardMode::Osc52);
        assert!(loaded.config.bell_on_message);
        assert_eq!(loaded.config.muted_pens, vec!["dev-lab", "noisy-pen"]);
        assert!(loaded.config.show_app_envelopes);
        assert!(loaded.config.is_pen_muted("dev-lab"));
        assert!(!loaded.config.is_pen_muted("other-pen"));

        // Partial file fills omitted fields with defaults.
        write_private_vt100_json(&dir, br#"{"theme": "green", "clipboard": "off"}"#);
        let partial = load_vt100_config(&dir);
        assert!(partial.warning.is_none());
        assert_eq!(partial.config.theme, Vt100ThemePreset::Green);
        assert_eq!(partial.config.clipboard, Vt100ClipboardMode::Off);
        assert_eq!(partial.config.refresh_secs, DEFAULT_REFRESH_SECS);
        assert_eq!(partial.config.default_panel, Vt100DefaultPanel::Pens);
        assert_eq!(partial.config.default_tab, Vt100DefaultTab::Details);
        assert_eq!(partial.config.timezone, Vt100Timezone::Local);
        assert_eq!(partial.config.time_format, Vt100TimeFormat::H24);
        assert!(!partial.config.bell_on_message);
        assert!(!partial.config.show_app_envelopes);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_field_and_syntax_error_fallback_with_redacted_warning() {
        let dir = make_temp_state_dir("unknown");
        write_private_vt100_json(
            &dir,
            br#"{"theme": "green", "secret_unknown_field": "TOP_SECRET_VALUE_999"}"#,
        );
        let loaded = load_vt100_config(&dir);
        assert_eq!(loaded.config, Vt100Config::default());
        let warn = loaded.warning.expect("must warn on unknown field");
        assert!(warn.contains("unknown field or invalid value type"));
        assert!(warn.contains("file contents omitted for safety"));
        assert!(!warn.contains("secret_unknown_field"));
        assert!(!warn.contains("TOP_SECRET_VALUE_999"));

        // Invalid syntax must also redact raw content.
        write_private_vt100_json(&dir, br#"{"theme": "amber", BROKEN_TOKEN_XYZ"#);
        let syntax = load_vt100_config(&dir);
        assert_eq!(syntax.config, Vt100Config::default());
        let warn = syntax.warning.expect("must warn on syntax error");
        assert!(warn.contains("invalid JSON syntax"));
        assert!(!warn.contains("BROKEN_TOKEN_XYZ"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn out_of_range_refresh_secs_falls_back_to_defaults_with_warning() {
        let dir = make_temp_state_dir("refresh-range");

        for bad in [0u64, 1, 301, 9999] {
            write_private_vt100_json(
                &dir,
                format!(r#"{{"theme": "white", "refresh_secs": {bad}}}"#).as_bytes(),
            );
            let loaded = load_vt100_config(&dir);
            assert_eq!(
                loaded.config,
                Vt100Config::default(),
                "refresh_secs={bad} must fall back to defaults"
            );
            let warn = loaded
                .warning
                .expect("out-of-range refresh_secs must produce warning");
            assert!(warn.contains("refresh_secs"));
        }

        // Exact boundaries 2 and 300 are accepted.
        for ok in [2u64, 300] {
            write_private_vt100_json(&dir, format!(r#"{{"refresh_secs": {ok}}}"#).as_bytes());
            let loaded = load_vt100_config(&dir);
            assert!(loaded.warning.is_none());
            assert_eq!(loaded.config.refresh_secs, ok);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_or_oversized_muted_pens_falls_back_with_redacted_warning() {
        let dir = make_temp_state_dir("muted-pens");

        // Invalid slug (uppercase / spaces / double-dash) must redact the invalid value.
        write_private_vt100_json(
            &dir,
            br#"{"theme": "green", "muted_pens": ["good-pen", "SECRET--BAD_SLUG"]}"#,
        );
        let loaded = load_vt100_config(&dir);
        assert_eq!(loaded.config, Vt100Config::default());
        let warn = loaded.warning.expect("invalid muted_pens slug must warn");
        assert!(warn.contains("muted_pens"));
        assert!(warn.contains("index 1"));
        assert!(!warn.contains("SECRET--BAD_SLUG"));

        // Exceeding MAX_MUTED_PENS (256) must fall back cleanly.
        let too_many: Vec<String> = (0..=MAX_MUTED_PENS).map(|i| format!("pen-{i}")).collect();
        let raw = serde_json::to_vec(&serde_json::json!({ "muted_pens": too_many })).unwrap();
        write_private_vt100_json(&dir, &raw);
        let over = load_vt100_config(&dir);
        assert_eq!(over.config, Vt100Config::default());
        let warn = over.warning.expect("too many muted_pens must warn");
        assert!(warn.contains("exceeds maximum"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversize_vt100_json_falls_back_with_warning() {
        let dir = make_temp_state_dir("oversize");
        let mut raw = b"{\"theme\":\"amber\"}".to_vec();
        raw.resize(MAX_VT100_CONFIG_BYTES + 1, b' ');
        write_private_vt100_json(&dir, &raw);

        let loaded = load_vt100_config(&dir);
        assert_eq!(loaded.config, Vt100Config::default());
        let warn = loaded.warning.expect("oversize file must warn");
        assert!(warn.contains("65536"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn insecure_permissions_and_symlink_fall_back_with_warning() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = make_temp_state_dir("unix-perms");
        let path = write_private_vt100_json(&dir, br#"{"theme": "green"}"#);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let bad_perm = load_vt100_config(&dir);
        assert_eq!(bad_perm.config, Vt100Config::default());
        let warn = bad_perm.warning.expect("0644 file must warn");
        assert!(warn.contains("0644"));

        // Symlink must be refused via O_NOFOLLOW.
        let real = dir.join("real.json");
        std::fs::write(&real, br#"{"theme": "white"}"#).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&path).unwrap();
        symlink(&real, &path).unwrap();

        let sym_load = load_vt100_config(&dir);
        assert_eq!(sym_load.config, Vt100Config::default());
        assert!(sym_load.warning.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_secs_precedence_cli_over_config_over_default() {
        let default_cfg = Vt100Config::default();
        assert_eq!(default_cfg.effective_refresh_secs(None), 5);
        assert_eq!(default_cfg.effective_refresh_secs(Some(12)), 12);

        let custom_cfg = Vt100Config {
            refresh_secs: 30,
            ..Vt100Config::default()
        };
        assert_eq!(custom_cfg.effective_refresh_secs(None), 30);
        assert_eq!(custom_cfg.effective_refresh_secs(Some(7)), 7);
    }
}
