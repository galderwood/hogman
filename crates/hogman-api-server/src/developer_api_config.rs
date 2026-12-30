//! Isolated `<state_dir>/developer_api.json` configuration for the opt-in local `api.sock`
//! and `dial.sock` daemon sockets (`§3.2`, Compute Substrate v4 §4.2).
//!
//! Security invariants:
//! - Strictly isolated from `<state_dir>/config.json` so a syntax or permission error in
//!   `developer_api.json` can NEVER break `hogman daemon` sync or emergency `hogman kick`.
//! - Loaded once at daemon startup via `read_private_file_bounded_readonly` (`O_NOFOLLOW | O_NONBLOCK`,
//!   regular file, owner UID, `0600`/`0400` on Unix, non-reparse-point on Windows, `<= 64 KiB` cap).
//!   Editing `developer_api.json` requires restarting `hogman daemon`.
//! - Missing file -> disabled (`enabled = false`), no warning.
//! - Any permission, size, syntax, unknown-field, or allowlist validation error -> fails closed
//!   to `enabled = false` with a redacted diagnostic warning (never echoing raw file contents).
//! - Every `allowed_pens` entry MUST be `"*"`, a canonical 64-char lowercase hex `GroupId`, or
//!   a valid `pen_slug` (`validate_pen_slug`), bounded to `<= MAX_ALLOWED_PENS` (`256`).
//! - Every `allowed_dial_services` entry MUST be `"*"` or a valid `ALPN_STREAM` service slug
//!   (`validate_stream_service_slug`, `3..=32` chars), bounded to `<= MAX_ALLOWED_DIAL_SERVICES` (`256`).
//! - `allow_dial_relay` defaults to `false` (fail-closed).
//! - `is_pen_allowed` fails closed whenever `!enabled` or `allowed_pens.is_empty()`;
//!   `pen_allow_match` distinguishes explicit (`"*"` / 64-hex `GroupId`) from slug-only matches so
//!   callers can fail closed with `409 Conflict` / `"conflict"` whenever `> 1` active pen shares a
//!   slug-only allowlist entry (`Sec P1-2`).

use std::path::{Path, PathBuf};

use hogman_dag::GroupId;
use hogman_dag::names::validate_pen_slug;
use hogman_net::stream::validate_stream_service_slug;
use serde::{Deserialize, Serialize};

use hogman_client_core::state::read_private_file_bounded_readonly;

/// Filename of the isolated opt-in developer API config inside `<state_dir>`.
pub const DEVELOPER_API_CONFIG_FILENAME: &str = "developer_api.json";

/// Maximum permitted byte size of `<state_dir>/developer_api.json` (`64 KiB`).
pub const MAX_DEVELOPER_API_CONFIG_BYTES: usize = 64 * 1024;

/// Maximum permitted number of entries in `DeveloperApiConfig::allowed_pens`.
pub const MAX_ALLOWED_PENS: usize = 256;

/// Maximum permitted number of entries in `DeveloperApiConfig::allowed_dial_services`.
pub const MAX_ALLOWED_DIAL_SERVICES: usize = 256;

/// Returns `<state_dir>/developer_api.json`.
pub fn developer_api_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DEVELOPER_API_CONFIG_FILENAME)
}

/// Classification of how `(group_id, pen_slug)` matched [`DeveloperApiConfig::allowed_pens`]
/// (`Sec P1-2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PenAllowMatch {
    /// Pen is not permitted (or developer API is disabled / `allowed_pens` is empty).
    Denied,
    /// Pen is permitted via `"*"` or an explicit canonical 64-hex `GroupId` entry.
    Explicit,
    /// Pen is permitted ONLY via a `pen_slug` entry and MUST fail closed (`409 Conflict` /
    /// `"conflict"`) if more than one active pen shares that slug.
    SlugOnly,
}

/// Opt-in configuration for the local `<state_dir>/api/api.sock` and `<state_dir>/api/dial.sock`
/// daemon sockets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeveloperApiConfig {
    /// Master enable switch (disabled by default; fails closed to `false` on any load error).
    pub enabled: bool,
    /// Allowlisted pens exposed over `api.sock` and `dial.sock`: each entry must be `"*"`,
    /// a 64-hex `GroupId`, or a validated `pen_slug`. Empty list fails closed (exposes zero pens).
    #[serde(default)]
    pub allowed_pens: Vec<String>,
    /// Opt-in allowlisted `ALPN_STREAM` service slugs permitted over `<state_dir>/api/dial.sock`:
    /// each entry must be `"*"` or a valid `validate_stream_service_slug` (`3..=32` chars).
    /// Empty list fails closed (`dial.sock` is not bound).
    #[serde(default)]
    pub allowed_dial_services: Vec<String>,
    /// Opt-in switch allowing `allow_relay: true` requests on `<state_dir>/api/dial.sock`
    /// and `direct_only: false` on `<state_dir>/api/listen.sock` (default `false`, fail-closed).
    #[serde(default)]
    pub allow_dial_relay: bool,
    /// Opt-in switch enabling ephemeral peer-authenticated `ALPN_STREAM` tokens on
    /// `<state_dir>/api/dial.sock` AND binding `<state_dir>/api/listen.sock`
    /// (default `false`, fail-closed so containers cannot dial offers from `agent_results`).
    #[serde(default)]
    pub allow_ephemeral_streams: bool,
}

fn is_canonical_group_id_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_allowed_pen_entry(entry: &str) -> bool {
    entry == "*" || is_canonical_group_id_hex(entry) || validate_pen_slug(entry).is_ok()
}

fn is_valid_allowed_dial_service_entry(entry: &str) -> bool {
    entry == "*" || validate_stream_service_slug(entry).is_ok()
}

impl DeveloperApiConfig {
    /// Returns a fail-closed disabled configuration (`enabled = false`, empty allowlists,
    /// `allow_dial_relay = false`, `allow_ephemeral_streams = false`).
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            allowed_pens: Vec::new(),
            allowed_dial_services: Vec::new(),
            allow_dial_relay: false,
            allow_ephemeral_streams: false,
        }
    }

    /// Classifies whether `(group_id, pen_slug)` is denied, explicitly permitted (`"*"` or
    /// exact 64-hex `GroupId`), or permitted only via a `pen_slug` entry (`Sec P1-2`).
    pub fn pen_allow_match(&self, group_id: &GroupId, pen_slug: &str) -> PenAllowMatch {
        if !self.enabled || self.allowed_pens.is_empty() {
            return PenAllowMatch::Denied;
        }
        let mut slug_matched = false;
        for entry in &self.allowed_pens {
            if entry == "*" {
                return PenAllowMatch::Explicit;
            }
            if is_canonical_group_id_hex(entry) {
                if let Ok(parsed_gid) = GroupId::from_hex(entry)
                    && parsed_gid == *group_id
                {
                    return PenAllowMatch::Explicit;
                }
                continue;
            }
            if !pen_slug.is_empty() && validate_pen_slug(entry).is_ok() && entry == pen_slug {
                slug_matched = true;
            }
        }
        if slug_matched {
            PenAllowMatch::SlugOnly
        } else {
            PenAllowMatch::Denied
        }
    }

    /// Returns `true` iff `self.enabled` is true and `(group_id, pen_slug)` is explicitly
    /// permitted by `self.allowed_pens`.
    ///
    /// Fails closed (`false`) whenever `!self.enabled`, `self.allowed_pens.is_empty()`, or no
    /// validated entry matches. Callers serving active pens SHOULD prefer
    /// [`Self::pen_allow_match`] to fail closed on colliding slug-only allowlist entries.
    pub fn is_pen_allowed(&self, group_id: &GroupId, pen_slug: &str) -> bool {
        self.pen_allow_match(group_id, pen_slug) != PenAllowMatch::Denied
    }

    /// Returns `true` iff ephemeral peer-authenticated `ALPN_STREAM` dials and
    /// `<state_dir>/api/listen.sock` are explicitly enabled (fail-closed unless
    /// `enabled == true`, `!allowed_pens.is_empty()`, and `allow_ephemeral_streams == true`).
    pub fn is_ephemeral_streams_enabled(&self) -> bool {
        self.enabled && !self.allowed_pens.is_empty() && self.allow_ephemeral_streams
    }

    /// Returns `true` iff `<state_dir>/api/dial.sock` should be enabled (fail-closed unless
    /// `enabled == true`, `!allowed_pens.is_empty()`, and either `!allowed_dial_services.is_empty()`
    /// or `allow_ephemeral_streams == true`).
    pub fn is_dial_enabled(&self) -> bool {
        self.enabled
            && !self.allowed_pens.is_empty()
            && (!self.allowed_dial_services.is_empty() || self.allow_ephemeral_streams)
    }

    /// Returns `true` iff named-service dialing is enabled and `service` is a valid stream
    /// service slug permitted by `self.allowed_dial_services`.
    pub fn is_dial_service_allowed(&self, service: &str) -> bool {
        if !self.enabled
            || self.allowed_pens.is_empty()
            || self.allowed_dial_services.is_empty()
            || validate_stream_service_slug(service).is_err()
        {
            return false;
        }
        self.allowed_dial_services.iter().any(|entry| {
            entry == "*" || (validate_stream_service_slug(entry).is_ok() && entry == service)
        })
    }
}

fn format_redacted_json_warning(path: &Path, err: &serde_json::Error) -> String {
    let line = err.line();
    let col = err.column();
    let kind = match err.classify() {
        serde_json::error::Category::Io => "I/O error while reading",
        serde_json::error::Category::Syntax => "invalid JSON syntax in",
        serde_json::error::Category::Data => "unknown field or invalid value type in",
        serde_json::error::Category::Eof => "unexpected end of JSON in",
    };
    format!(
        "{kind} {} at line {line} column {col} (file contents omitted for safety); api.sock disabled",
        path.display()
    )
}

/// Loads and validates `<state_dir>/developer_api.json` fail-closed.
///
/// - Missing file -> `(DeveloperApiConfig::disabled(), None)`.
/// - Bad permissions, symlink/FIFO, oversize (`> 64 KiB`), invalid JSON, unknown field,
///   `> 256` entries, invalid `allowed_pens` entry, or invalid `allowed_dial_services` entry
///   -> `(DeveloperApiConfig::disabled(), Some(warning))`.
/// - Valid config with `enabled == true` and empty `allowed_pens` -> returns the parsed config
///   (whose [`DeveloperApiConfig::is_pen_allowed`] returns `false` for all pens and whose
///   [`DeveloperApiConfig::is_dial_enabled`] returns `false`) plus a warning.
pub fn load_developer_api_config(state_dir: &Path) -> (DeveloperApiConfig, Option<String>) {
    let path = developer_api_config_path(state_dir);
    let raw = match read_private_file_bounded_readonly(&path, MAX_DEVELOPER_API_CONFIG_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return (DeveloperApiConfig::disabled(), None),
        Err(err) => {
            return (
                DeveloperApiConfig::disabled(),
                Some(format!(
                    "failed loading {}: {err}; api.sock disabled",
                    path.display()
                )),
            );
        }
    };

    let cfg: DeveloperApiConfig = match serde_json::from_slice(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                DeveloperApiConfig::disabled(),
                Some(format_redacted_json_warning(&path, &err)),
            );
        }
    };

    if cfg.allowed_pens.len() > MAX_ALLOWED_PENS {
        return (
            DeveloperApiConfig::disabled(),
            Some(format!(
                "{} has {} allowed_pens entries (max {MAX_ALLOWED_PENS}); api.sock disabled",
                path.display(),
                cfg.allowed_pens.len()
            )),
        );
    }

    for (idx, entry) in cfg.allowed_pens.iter().enumerate() {
        if !is_valid_allowed_pen_entry(entry) {
            return (
                DeveloperApiConfig::disabled(),
                Some(format!(
                    "invalid allowed_pens entry at index {idx} in {} (expected '*', 64-hex group_id, or valid pen slug; value omitted for safety); api.sock disabled",
                    path.display()
                )),
            );
        }
    }

    if cfg.allowed_dial_services.len() > MAX_ALLOWED_DIAL_SERVICES {
        return (
            DeveloperApiConfig::disabled(),
            Some(format!(
                "{} has {} allowed_dial_services entries (max {MAX_ALLOWED_DIAL_SERVICES}); api.sock disabled",
                path.display(),
                cfg.allowed_dial_services.len()
            )),
        );
    }

    for (idx, entry) in cfg.allowed_dial_services.iter().enumerate() {
        if !is_valid_allowed_dial_service_entry(entry) {
            return (
                DeveloperApiConfig::disabled(),
                Some(format!(
                    "invalid allowed_dial_services entry at index {idx} in {} (expected '*' or valid 3..=32 char stream service slug; value omitted for safety); api.sock disabled",
                    path.display()
                )),
            );
        }
    }

    if cfg.enabled && cfg.allowed_pens.is_empty() {
        return (
            cfg,
            Some(format!(
                "{} has enabled=true with empty allowed_pens; api.sock will expose zero pens (fail-closed)",
                path.display()
            )),
        );
    }

    (cfg, None)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_state_dir(tag: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hm-dev-api-cfg-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn write_private_file(path: &Path, content: &[u8]) {
        fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn missing_file_returns_disabled_with_no_warning() {
        let dir = temp_state_dir("missing");
        let (cfg, warn) = load_developer_api_config(&dir);
        assert_eq!(cfg, DeveloperApiConfig::disabled());
        assert!(warn.is_none());
        let gid = GroupId::generate().unwrap();
        assert!(!cfg.is_pen_allowed(&gid, "dev-lab"));
        assert_eq!(cfg.pen_allow_match(&gid, "dev-lab"), PenAllowMatch::Denied);
        assert!(!cfg.is_dial_enabled());
        assert!(!cfg.is_dial_service_allowed("ollama"));
        assert!(!cfg.allow_dial_relay);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_load_and_matching_for_slug_group_id_wildcard_and_dial_services() {
        let dir = temp_state_dir("valid");
        let gid_a = GroupId::generate().unwrap();
        let gid_b = GroupId::generate().unwrap();
        let gid_c = GroupId::generate().unwrap();

        let json = serde_json::json!({
            "enabled": true,
            "allowed_pens": ["dev-lab", gid_b.to_hex()]
        });
        write_private_file(
            &developer_api_config_path(&dir),
            serde_json::to_vec_pretty(&json).unwrap().as_slice(),
        );

        let (cfg, warn) = load_developer_api_config(&dir);
        assert!(warn.is_none(), "unexpected warning: {warn:?}");
        assert!(cfg.enabled);
        assert!(!cfg.allow_dial_relay, "allow_dial_relay defaults false");
        assert!(
            !cfg.is_dial_enabled(),
            "dial.sock MUST fail closed when allowed_dial_services is omitted/empty"
        );
        assert!(!cfg.is_dial_service_allowed("ollama"));
        // Matches by pen slug -> SlugOnly
        assert!(cfg.is_pen_allowed(&gid_a, "dev-lab"));
        assert_eq!(
            cfg.pen_allow_match(&gid_a, "dev-lab"),
            PenAllowMatch::SlugOnly
        );
        // Matches by pinned 64-hex group_id even if slug differs -> Explicit
        assert!(cfg.is_pen_allowed(&gid_b, "renamed-pen"));
        assert_eq!(
            cfg.pen_allow_match(&gid_b, "renamed-pen"),
            PenAllowMatch::Explicit
        );
        // If a pen matches BOTH slug and pinned group_id, Explicit takes precedence.
        assert_eq!(
            cfg.pen_allow_match(&gid_b, "dev-lab"),
            PenAllowMatch::Explicit
        );
        // Unlisted pen denied fail-closed
        assert!(!cfg.is_pen_allowed(&gid_c, "other-pen"));
        assert_eq!(
            cfg.pen_allow_match(&gid_c, "other-pen"),
            PenAllowMatch::Denied
        );

        // Dial services opt-in + allow_dial_relay opt-in
        let dial_json = serde_json::json!({
            "enabled": true,
            "allowed_pens": ["dev-lab"],
            "allowed_dial_services": ["ollama", "whisper-v2"],
            "allow_dial_relay": true
        });
        write_private_file(
            &developer_api_config_path(&dir),
            serde_json::to_vec(&dial_json).unwrap().as_slice(),
        );
        let (dial_cfg, dial_warn) = load_developer_api_config(&dir);
        assert!(dial_warn.is_none(), "unexpected warning: {dial_warn:?}");
        assert!(dial_cfg.is_dial_enabled());
        assert!(dial_cfg.allow_dial_relay);
        assert!(dial_cfg.is_dial_service_allowed("ollama"));
        assert!(dial_cfg.is_dial_service_allowed("whisper-v2"));
        assert!(!dial_cfg.is_dial_service_allowed("ssh"));
        assert!(!dial_cfg.is_dial_service_allowed("INVALID"));

        // Wildcard "*" permits any pen/service when enabled=true, and denies all when enabled=false.
        let wild_json = serde_json::json!({
            "enabled": true,
            "allowed_pens": ["*"],
            "allowed_dial_services": ["*"]
        });
        write_private_file(
            &developer_api_config_path(&dir),
            serde_json::to_vec(&wild_json).unwrap().as_slice(),
        );
        let (wild_cfg, wild_warn) = load_developer_api_config(&dir);
        assert!(wild_warn.is_none());
        assert!(wild_cfg.is_pen_allowed(&gid_c, "anything"));
        assert_eq!(
            wild_cfg.pen_allow_match(&gid_c, "anything"),
            PenAllowMatch::Explicit
        );
        assert!(wild_cfg.is_dial_enabled());
        assert!(wild_cfg.is_dial_service_allowed("anything-svc"));
        assert!(!wild_cfg.is_dial_service_allowed("ab"));
        assert!(!wild_cfg.allow_dial_relay);

        let disabled_wild = DeveloperApiConfig {
            enabled: false,
            allowed_pens: vec!["*".to_owned()],
            allowed_dial_services: vec!["*".to_owned()],
            allow_dial_relay: true,
            allow_ephemeral_streams: true,
        };
        assert!(!disabled_wild.is_pen_allowed(&gid_c, "anything"));
        assert_eq!(
            disabled_wild.pen_allow_match(&gid_c, "anything"),
            PenAllowMatch::Denied
        );
        assert!(!disabled_wild.is_dial_enabled());
        assert!(!disabled_wild.is_ephemeral_streams_enabled());
        assert!(!disabled_wild.is_dial_service_allowed("anything-svc"));

        // Ephemeral-only opt-in enables dial.sock (for ephemeral tokens) and listen.sock
        // while keeping named services strictly fail-closed when allowed_dial_services is empty.
        let eph_json = serde_json::json!({
            "enabled": true,
            "allowed_pens": ["dev-lab"],
            "allow_ephemeral_streams": true
        });
        write_private_file(
            &developer_api_config_path(&dir),
            serde_json::to_vec(&eph_json).unwrap().as_slice(),
        );
        let (eph_cfg, eph_warn) = load_developer_api_config(&dir);
        assert!(eph_warn.is_none(), "unexpected warning: {eph_warn:?}");
        assert!(eph_cfg.is_ephemeral_streams_enabled());
        assert!(eph_cfg.is_dial_enabled());
        assert!(!eph_cfg.is_dial_service_allowed("ollama"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_allowed_pens_fails_closed() {
        let dir = temp_state_dir("empty-pens");
        let gid = GroupId::generate().unwrap();

        write_private_file(&developer_api_config_path(&dir), br#"{"enabled": true}"#);
        let (cfg, warn) = load_developer_api_config(&dir);
        assert!(cfg.enabled);
        assert!(cfg.allowed_pens.is_empty());
        assert!(warn.is_some());
        assert!(!cfg.is_pen_allowed(&gid, "dev-lab"));
        assert!(!cfg.is_dial_enabled());

        write_private_file(
            &developer_api_config_path(&dir),
            br#"{"enabled": true, "allowed_pens": [], "allowed_dial_services": ["ollama"]}"#,
        );
        let (cfg2, warn2) = load_developer_api_config(&dir);
        assert!(warn2.is_some());
        assert!(!cfg2.is_pen_allowed(&gid, "dev-lab"));
        assert!(
            !cfg2.is_dial_enabled(),
            "dial.sock MUST fail closed when allowed_pens is empty"
        );
        assert!(!cfg2.is_dial_service_allowed("ollama"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_error_unknown_field_bad_slug_oversize_and_bad_perms_fail_closed_redacted() {
        let dir = temp_state_dir("fail-closed");
        let path = developer_api_config_path(&dir);

        // 1. Invalid JSON syntax (must not leak secret token in warning)
        write_private_file(&path, b"{ secret_canary_12345");
        let (cfg, warn) = load_developer_api_config(&dir);
        assert!(!cfg.enabled);
        let msg = warn.expect("syntax error must warn");
        assert!(
            !msg.contains("secret_canary_12345"),
            "leaked raw content: {msg}"
        );

        // 2. Unknown field rejected via deny_unknown_fields (redacted)
        write_private_file(
            &path,
            br#"{"enabled": true, "allowed_pens": ["dev-lab"], "secret_key_field": "canary_xyz"}"#,
        );
        let (cfg, warn) = load_developer_api_config(&dir);
        assert!(!cfg.enabled);
        let msg = warn.expect("unknown field must warn");
        assert!(!msg.contains("canary_xyz"), "leaked value: {msg}");
        assert!(
            !msg.contains("secret_key_field"),
            "leaked field name: {msg}"
        );

        // 2b. Omitted `enabled` field (`#5618`) fails closed with api.sock OFF (no `#[serde(default)]`).
        let gid = GroupId::generate().unwrap();
        write_private_file(&path, br#"{"allowed_pens": ["dev-lab"]}"#);
        let (cfg, warn) = load_developer_api_config(&dir);
        assert!(
            !cfg.enabled,
            "developer_api.json omitting `enabled` MUST fail closed with api.sock OFF"
        );
        assert!(cfg.allowed_pens.is_empty());
        assert!(!cfg.is_pen_allowed(&gid, "dev-lab"));
        assert!(!cfg.is_dial_enabled());
        let msg = warn.expect("omitted `enabled` field must emit a redacted warning");
        assert!(!msg.contains("dev-lab"), "leaked raw value: {msg}");

        // 3. Invalid allowed_pens entry (bad slug / uppercase hex / path traversal / whitespace)
        for bad_entry in [
            "UPPERCASE",
            "../evil",
            "has space",
            "xy",
            "double--hyphen",
            &"A".repeat(64),
            &"0".repeat(63),
        ] {
            let payload = serde_json::json!({
                "enabled": true,
                "allowed_pens": ["dev-lab", bad_entry]
            });
            write_private_file(&path, &serde_json::to_vec(&payload).unwrap());
            let (cfg, warn) = load_developer_api_config(&dir);
            assert!(
                !cfg.enabled,
                "bad allowed_pens entry {bad_entry:?} must fail closed"
            );
            let msg = warn.expect("bad entry must produce warning");
            assert!(
                msg.contains("index 1") && !msg.contains(bad_entry),
                "warning must report index without leaking raw value {bad_entry:?}: {msg}"
            );
        }

        // 3b. Invalid allowed_dial_services entry fails closed redacted (entire config disabled)
        for bad_svc in [
            "",
            "xy",
            "UPPER",
            "has space",
            "../evil",
            "-leading",
            "trailing-",
            "a_b",
            &"a".repeat(33),
        ] {
            let payload = serde_json::json!({
                "enabled": true,
                "allowed_pens": ["dev-lab"],
                "allowed_dial_services": ["ollama", bad_svc],
                "allow_dial_relay": true
            });
            write_private_file(&path, &serde_json::to_vec(&payload).unwrap());
            let (cfg, warn) = load_developer_api_config(&dir);
            assert!(
                !cfg.enabled && !cfg.is_dial_enabled() && !cfg.allow_dial_relay,
                "bad allowed_dial_services entry {bad_svc:?} must fail closed"
            );
            let msg = warn.expect("bad dial service entry must produce warning");
            assert!(
                msg.contains("index 1") && (bad_svc.is_empty() || !msg.contains(bad_svc)),
                "warning must report index without leaking raw value {bad_svc:?}: {msg}"
            );
        }

        // 4. Too many allowed_pens (> MAX_ALLOWED_PENS)
        let too_many: Vec<String> = (0..=MAX_ALLOWED_PENS)
            .map(|i| format!("pen-{i:04}"))
            .collect();
        let payload = serde_json::json!({
            "enabled": true,
            "allowed_pens": too_many
        });
        write_private_file(&path, &serde_json::to_vec(&payload).unwrap());
        let (cfg, warn) = load_developer_api_config(&dir);
        assert!(!cfg.enabled);
        assert!(warn.is_some());

        // 4b. Too many allowed_dial_services (> MAX_ALLOWED_DIAL_SERVICES)
        let too_many_svcs: Vec<String> = (0..=MAX_ALLOWED_DIAL_SERVICES)
            .map(|i| format!("svc-{i:04}"))
            .collect();
        let payload = serde_json::json!({
            "enabled": true,
            "allowed_pens": ["dev-lab"],
            "allowed_dial_services": too_many_svcs
        });
        write_private_file(&path, &serde_json::to_vec(&payload).unwrap());
        let (cfg, warn) = load_developer_api_config(&dir);
        assert!(!cfg.enabled && !cfg.is_dial_enabled());
        assert!(warn.is_some());

        // 5. Oversize (> 64 KiB)
        let mut oversized = vec![b' '; MAX_DEVELOPER_API_CONFIG_BYTES + 64];
        let prefix = br#"{"enabled":true,"allowed_pens":["dev-lab"]}"#;
        oversized[..prefix.len()].copy_from_slice(prefix);
        write_private_file(&path, &oversized);
        let (cfg, warn) = load_developer_api_config(&dir);
        assert!(!cfg.enabled);
        assert!(warn.is_some());

        // 6. Insecure permissions (0644) and symlink fail closed on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write_private_file(&path, br#"{"enabled": true, "allowed_pens": ["dev-lab"]}"#);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            let (cfg, warn) = load_developer_api_config(&dir);
            assert!(!cfg.enabled, "0644 developer_api.json must fail closed");
            assert!(warn.is_some());

            let target = dir.join("real_target.json");
            write_private_file(
                &target,
                br#"{"enabled": true, "allowed_pens": ["dev-lab"]}"#,
            );
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let (cfg, warn) = load_developer_api_config(&dir);
            assert!(!cfg.enabled, "symlink developer_api.json must fail closed");
            assert!(warn.is_some());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
