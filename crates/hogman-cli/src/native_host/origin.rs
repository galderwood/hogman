//! Compiled-in official browser extension allowlist and fail-closed caller origin
//! verification for the Hogman V2 Native Messaging host (`network.hogman.browser`, `#4401`).
//!
//! Security contracts:
//! - Release builds (`#[cfg(not(debug_assertions))]`) ONLY permit the compiled-in official
//!   Chrome Web Store and Firefox Add-ons extension IDs — zero wildcards, zero dev/unpacked
//!   IDs, zero disk-loaded allowlists.
//! - Before touching the local `0600` daemon socket or reading/writing stdio frames, the
//!   native host verifies the browser-supplied `argv` caller origin fail-closed.
//! - Multi-call `argv[0]` dispatch recognizes `hogman-native-host` (and `.exe` on Windows)
//!   before `clap` parsing so browsers can launch a single path with no extra wrapper args.

use std::ffi::OsStr;
use std::path::Path;

use super::NativeHostError;

/// Exact Native Messaging manifest filename owned directly by Hogman V2 (pure V2, no `.v2` shim).
pub const NATIVE_HOST_MANIFEST_FILENAME: &str = "network.hogman.browser.json";

/// Multi-call launcher basename recognized in `argv[0]` before `clap` argument parsing.
pub const NATIVE_HOST_LAUNCHER_NAME: &str = "hogman-native-host";

/// Compiled-in official Chrome Web Store extension ID(s) (`#4401`).
///
/// Covers Chrome, Brave, Edge (when installed from the Chrome Web Store), Arc, Vivaldi,
/// and Chromium. Never contains wildcards or dev/unpacked IDs.
pub const OFFICIAL_CHROME_EXTENSION_IDS: &[&str] = &["mgokdogedagoejnjmjpmbcmicbmhplkk"];

/// Compiled-in official Microsoft Edge Add-ons Store extension ID(s).
///
/// Edge installs Hogman from the Chrome Web Store today; if Hogman later ships a dedicated
/// Edge Add-ons listing with its own 32-char ID, add it here (never a wildcard).
pub const OFFICIAL_EDGE_EXTENSION_IDS: &[&str] = &[];

/// Compiled-in official Firefox Add-ons (AMO) extension ID(s) (`#4401`).
///
/// Covers Firefox (140+) and LibreWolf. Never contains wildcards or staging/dev IDs.
pub const OFFICIAL_FIREFOX_EXTENSION_IDS: &[&str] = &["hogman-browser@hogman.network"];

/// Hardcoded official Chrome Web Store listing URL (never read from invites or registry).
pub const OFFICIAL_CHROME_WEB_STORE_URL: &str =
    "https://chromewebstore.google.com/detail/hogman/mgokdogedagoejnjmjpmbcmicbmhplkk";

/// Hardcoded official Firefox Add-ons listing URL (never read from invites or registry).
pub const OFFICIAL_FIREFOX_ADDONS_URL: &str =
    "https://addons.mozilla.org/firefox/addon/hogman-browser/";

/// Verified caller origin parsed from browser-supplied Native Messaging `argv[1..]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserCallerOrigin {
    /// Chromium-family caller (`chrome-extension://<32-char-id>/`, optional `--parent-window=<hwnd>`).
    Chrome {
        extension_id: String,
        parent_window: Option<String>,
    },
    /// Gecko-family caller (`<abs-path>/network.hogman.browser.json <gecko-id>`).
    Firefox {
        manifest_path: String,
        extension_id: String,
    },
}

/// Allowlist of permitted browser extension IDs for manifests and runtime caller verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedOrigins {
    chrome_ids: Vec<String>,
    firefox_ids: Vec<String>,
}

/// Debug/test-only environment variable naming comma-separated unpacked Chrome/Firefox
/// extension IDs to merge into the runtime caller allowlist (compiled completely out of
/// release builds).
#[cfg(any(test, debug_assertions))]
pub const DEV_EXT_IDS_ENV: &str = "HOGMAN_DEV_EXT_IDS";

impl AllowedOrigins {
    /// Returns the compiled-in official Chrome/Edge/Firefox allowlist (used exclusively in
    /// release builds and by default everywhere).
    pub fn official() -> Self {
        let mut chrome_ids: Vec<String> = OFFICIAL_CHROME_EXTENSION_IDS
            .iter()
            .chain(OFFICIAL_EDGE_EXTENSION_IDS.iter())
            .map(|id| (*id).to_owned())
            .collect();
        chrome_ids.sort();
        chrome_ids.dedup();

        let mut firefox_ids: Vec<String> = OFFICIAL_FIREFOX_EXTENSION_IDS
            .iter()
            .map(|id| (*id).to_owned())
            .collect();
        firefox_ids.sort();
        firefox_ids.dedup();

        Self {
            chrome_ids,
            firefox_ids,
        }
    }

    /// Debug/test-only helper allowing strictly validated dev/unpacked extension IDs in
    /// addition to the official allowlist. Compiled completely out of release builds (`#4401`).
    #[cfg(any(test, debug_assertions))]
    pub fn with_dev_overrides(
        extra_chrome_ids: &[String],
        extra_firefox_ids: &[String],
    ) -> Result<Self, NativeHostError> {
        let mut allowed = Self::official();
        for id in extra_chrome_ids {
            validate_chrome_extension_id(id)?;
            if !allowed.chrome_ids.iter().any(|existing| existing == id) {
                allowed.chrome_ids.push(id.clone());
            }
        }
        for id in extra_firefox_ids {
            validate_firefox_extension_id(id)?;
            if !allowed.firefox_ids.iter().any(|existing| existing == id) {
                allowed.firefox_ids.push(id.clone());
            }
        }
        Ok(allowed)
    }

    /// Debug/test-only parser for `HOGMAN_DEV_EXT_IDS` (comma-separated validated Chrome 32-char
    /// IDs and/or Firefox Gecko IDs). Compiled completely out of release builds (`#4401`).
    #[cfg(any(test, debug_assertions))]
    pub fn from_dev_env_str(raw: &str) -> Result<Self, NativeHostError> {
        let mut extra_chrome = Vec::new();
        let mut extra_firefox = Vec::new();
        for token in raw.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if validate_chrome_extension_id(trimmed).is_ok() {
                extra_chrome.push(trimmed.to_owned());
            } else if validate_firefox_extension_id(trimmed).is_ok() {
                extra_firefox.push(trimmed.to_owned());
            } else {
                return Err(NativeHostError::InvalidExtensionId(format!(
                    "invalid extension ID {trimmed:?} in {DEV_EXT_IDS_ENV}"
                )));
            }
        }
        Self::with_dev_overrides(&extra_chrome, &extra_firefox)
    }

    /// Returns the active runtime allowlist for `hogman-native-host`:
    /// - Release builds: ALWAYS returns [`Self::official()`] (zero env overrides).
    /// - Debug/test builds: merges validated `HOGMAN_DEV_EXT_IDS` when set.
    pub fn for_runtime() -> Result<Self, NativeHostError> {
        #[cfg(any(test, debug_assertions))]
        {
            if let Ok(raw) = std::env::var(DEV_EXT_IDS_ENV)
                && !raw.trim().is_empty()
            {
                return Self::from_dev_env_str(&raw);
            }
        }
        Ok(Self::official())
    }

    /// Permitted Chromium-family 32-character extension IDs.
    pub fn chrome_ids(&self) -> &[String] {
        &self.chrome_ids
    }

    /// Permitted Gecko/Firefox extension IDs.
    pub fn firefox_ids(&self) -> &[String] {
        &self.firefox_ids
    }
}

/// Validates a Chromium extension ID strictly against `^[a-p]{32}$` (no wildcards, no uppercase).
pub fn validate_chrome_extension_id(id: &str) -> Result<(), NativeHostError> {
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(NativeHostError::InvalidExtensionId(format!(
            "Chrome extension ID must be exactly 32 lowercase characters in [a-p] (got {id:?})"
        )));
    }
    Ok(())
}

/// Validates a Firefox Gecko extension ID strictly as either an email-like add-on ID
/// (`local@domain.tld`) or a curly-braced UUID (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`).
pub fn validate_firefox_extension_id(id: &str) -> Result<(), NativeHostError> {
    if id.is_empty()
        || id.len() > 255
        || id
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'*' | b'/' | b'\\' | b'"' | b'\''))
    {
        return Err(NativeHostError::InvalidExtensionId(format!(
            "invalid Firefox extension ID {id:?}"
        )));
    }

    if is_valid_curly_uuid(id) {
        return Ok(());
    }

    let Some((local, domain)) = id.split_once('@') else {
        return Err(NativeHostError::InvalidExtensionId(format!(
            "Firefox extension ID {id:?} must be an email-style Gecko ID or curly-braced UUID"
        )));
    };
    if domain.contains('@')
        || local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(NativeHostError::InvalidExtensionId(format!(
            "invalid Firefox extension ID local part in {id:?}"
        )));
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(NativeHostError::InvalidExtensionId(format!(
            "Firefox extension ID domain must contain a dot in {id:?}"
        )));
    }
    for label in &labels {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(NativeHostError::InvalidExtensionId(format!(
                "invalid Firefox extension ID domain label {label:?} in {id:?}"
            )));
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(NativeHostError::InvalidExtensionId(format!(
            "invalid Firefox extension ID TLD {tld:?} in {id:?}"
        )));
    }
    Ok(())
}

fn is_valid_curly_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    let inner = &b[1..37];
    for (idx, &ch) in inner.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Returns `true` when `argv0` names the multi-call `hogman-native-host` launcher
/// (case-insensitive basename, stripping an optional `.exe` suffix).
pub fn is_native_host_argv0(argv0: &OsStr) -> bool {
    let Some(raw) = argv0.to_str() else {
        return false;
    };
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let stem = basename
        .strip_suffix(".exe")
        .or_else(|| basename.strip_suffix(".EXE"))
        .unwrap_or(basename);
    stem.eq_ignore_ascii_case(NATIVE_HOST_LAUNCHER_NAME)
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_parent_window_arg(arg: &str) -> Option<String> {
    let val = arg.strip_prefix("--parent-window=")?;
    if val.is_empty() || val.len() > 20 || !val.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    val.parse::<u64>().ok()?;
    Some(val.to_owned())
}

fn validate_firefox_manifest_arg(manifest_path: &str) -> Result<(), NativeHostError> {
    if manifest_path.is_empty() || contains_control_chars(manifest_path) {
        return Err(NativeHostError::UnauthorizedCallerOrigin(
            "Firefox manifest path argument is empty or contains control characters".to_owned(),
        ));
    }

    #[cfg(unix)]
    let is_abs = manifest_path.starts_with('/');
    #[cfg(windows)]
    let is_abs = {
        let b = manifest_path.as_bytes();
        b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/')
    };
    #[cfg(not(any(unix, windows)))]
    let is_abs = Path::new(manifest_path).is_absolute();

    if !is_abs {
        return Err(NativeHostError::UnauthorizedCallerOrigin(format!(
            "Firefox manifest path must be an absolute local path (got {manifest_path:?})"
        )));
    }
    #[cfg(windows)]
    let is_sep = |c: char| matches!(c, '/' | '\\');
    #[cfg(not(windows))]
    let is_sep = |c: char| c == '/';

    if manifest_path.split(is_sep).any(|seg| seg == "..") {
        return Err(NativeHostError::UnauthorizedCallerOrigin(
            "Firefox manifest path must not contain '..' traversal segments".to_owned(),
        ));
    }
    let basename = manifest_path.rsplit(is_sep).next().unwrap_or("");
    if basename != NATIVE_HOST_MANIFEST_FILENAME {
        return Err(NativeHostError::UnauthorizedCallerOrigin(format!(
            "Firefox manifest path must end with '{NATIVE_HOST_MANIFEST_FILENAME}' (got {basename:?})"
        )));
    }
    let _ = Path::new(manifest_path);
    Ok(())
}

/// Parses and strictly verifies the browser-supplied caller origin arguments (`argv[1..]`)
/// against `allowed` BEFORE any daemon socket connection or stdio I/O (`#4401`).
pub fn verify_browser_caller_origin(
    args: &[String],
    allowed: &AllowedOrigins,
) -> Result<BrowserCallerOrigin, NativeHostError> {
    if args.is_empty() {
        return Err(NativeHostError::UnauthorizedCallerOrigin(
            "missing browser caller origin argument (refusing direct/unauthenticated launch)"
                .to_owned(),
        ));
    }
    for arg in args {
        if arg.is_empty() || contains_control_chars(arg) {
            return Err(NativeHostError::UnauthorizedCallerOrigin(
                "caller origin argument is empty or contains control characters".to_owned(),
            ));
        }
    }

    let looks_chromium = args.iter().any(|a| {
        a.starts_with("chrome-extension://")
            || a.starts_with("chrome-extension:")
            || a.starts_with("extension://")
            || a.starts_with("--parent-window=")
    });

    if looks_chromium {
        if args.len() > 2 {
            return Err(NativeHostError::UnauthorizedCallerOrigin(format!(
                "unexpected argument count ({}) for Chromium Native Messaging caller",
                args.len()
            )));
        }
        let mut ext_id: Option<String> = None;
        let mut parent_window: Option<String> = None;

        for arg in args {
            if let Some(rest) = arg.strip_prefix("chrome-extension://") {
                if ext_id.is_some() {
                    return Err(NativeHostError::UnauthorizedCallerOrigin(
                        "duplicate chrome-extension:// caller origin argument".to_owned(),
                    ));
                }
                let Some(raw_id) = rest.strip_suffix('/') else {
                    return Err(NativeHostError::UnauthorizedCallerOrigin(format!(
                        "Chromium caller origin must end with '/' (got {arg:?})"
                    )));
                };
                validate_chrome_extension_id(raw_id).map_err(|e| {
                    NativeHostError::UnauthorizedCallerOrigin(format!(
                        "malformed Chromium caller origin {arg:?}: {e}"
                    ))
                })?;
                if !allowed.chrome_ids.iter().any(|id| id == raw_id) {
                    return Err(NativeHostError::UnauthorizedCallerOrigin(format!(
                        "Chromium extension ID '{raw_id}' is not in the compiled-in official allowlist"
                    )));
                }
                ext_id = Some(raw_id.to_owned());
            } else if arg.starts_with("--parent-window=") {
                if parent_window.is_some() {
                    return Err(NativeHostError::UnauthorizedCallerOrigin(
                        "duplicate --parent-window argument".to_owned(),
                    ));
                }
                let Some(hwnd) = is_valid_parent_window_arg(arg) else {
                    return Err(NativeHostError::UnauthorizedCallerOrigin(format!(
                        "invalid --parent-window argument {arg:?}"
                    )));
                };
                parent_window = Some(hwnd);
            } else {
                return Err(NativeHostError::UnauthorizedCallerOrigin(format!(
                    "unexpected Chromium Native Messaging argument {arg:?}"
                )));
            }
        }

        let Some(extension_id) = ext_id else {
            return Err(NativeHostError::UnauthorizedCallerOrigin(
                "missing chrome-extension://<id>/ caller origin argument".to_owned(),
            ));
        };
        return Ok(BrowserCallerOrigin::Chrome {
            extension_id,
            parent_window,
        });
    }

    // Firefox / LibreWolf Native Messaging passes: `<abs-manifest-path> <gecko-extension-id>`.
    if args.len() == 2 {
        let manifest_path = &args[0];
        let ext_id = &args[1];
        validate_firefox_manifest_arg(manifest_path)?;
        validate_firefox_extension_id(ext_id).map_err(|e| {
            NativeHostError::UnauthorizedCallerOrigin(format!(
                "malformed Firefox extension ID {ext_id:?}: {e}"
            ))
        })?;
        if !allowed.firefox_ids.iter().any(|id| id == ext_id) {
            return Err(NativeHostError::UnauthorizedCallerOrigin(format!(
                "Firefox extension ID '{ext_id}' is not in the compiled-in official allowlist"
            )));
        }
        return Ok(BrowserCallerOrigin::Firefox {
            manifest_path: manifest_path.clone(),
            extension_id: ext_id.clone(),
        });
    }

    Err(NativeHostError::UnauthorizedCallerOrigin(format!(
        "unrecognized browser caller origin arguments (count={})",
        args.len()
    )))
}
