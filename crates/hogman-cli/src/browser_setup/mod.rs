//! Pure V2 automatic browser Native Messaging registration (`hogman browser-setup`,
//! `#4396`, `#4401`, `#4404`).
//!
//! Security & product contracts:
//! - Owns `network.hogman.browser.json` directly and atomically overwrites existing
//!   owner-owned regular files in place (`0644`, `O_NOFOLLOW`, zero `--force` friction,
//!   zero `.v2` coexistence shims).
//! - Verifies the `hogman` executable (`verify_executable_binary`: absolute canonical regular
//!   file, owned by user or root, `mode & 0o022 == 0`, safe parent directories) BEFORE
//!   creating `<state_dir>/bin/hogman-native-host` or writing any browser manifest.
//! - Release builds embed ONLY the compiled-in official Chrome Web Store and Firefox AMO
//!   extension IDs — never wildcards and never dev/unpacked IDs.

pub mod unix;
pub mod windows;

#[cfg(test)]
mod tests;

use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use anyhow::Context;
use anyhow::bail;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::native_host::{
    AllowedOrigins, NATIVE_HOST_LAUNCHER_NAME, NATIVE_HOST_NAME, chrome_native_manifest_json,
    firefox_native_manifest_json,
};
use crate::service::{
    CommandRunner, create_dir_all_with_mode, path_to_safe_utf8, resolve_clean_absolute_path,
    strip_windows_verbatim_prefix, verify_executable_binary,
};

/// Supported desktop browser families for Native Messaging host registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserKind {
    Chrome,
    Chromium,
    Brave,
    Edge,
    Arc,
    Vivaldi,
    Firefox,
    LibreWolf,
}

impl BrowserKind {
    /// Human-readable display name printed in CLI and doctor summaries.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Chromium => "Chromium",
            Self::Brave => "Brave",
            Self::Edge => "Edge",
            Self::Arc => "Arc",
            Self::Vivaldi => "Vivaldi",
            Self::Firefox => "Firefox",
            Self::LibreWolf => "LibreWolf",
        }
    }

    /// Native Messaging manifest schema used by this browser.
    pub const fn manifest_format(self) -> ManifestFormat {
        match self {
            Self::Chrome
            | Self::Chromium
            | Self::Brave
            | Self::Edge
            | Self::Arc
            | Self::Vivaldi => ManifestFormat::Chrome,
            Self::Firefox | Self::LibreWolf => ManifestFormat::Firefox,
        }
    }
}

/// Native Messaging manifest JSON format (`allowed_origins` vs `allowed_extensions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ManifestFormat {
    Chrome,
    Firefox,
}

/// Target desktop OS layout (injectable for cross-platform unit tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserPlatform {
    MacOs,
    Linux,
    Windows,
}

impl BrowserPlatform {
    /// Returns the desktop browser layout for the current OS.
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }
}

/// Injectable environment controlling browser profile discovery and launcher placement.
///
/// Unit and integration tests construct a `TempDir`-backed [`BrowserSetupEnv`] so real
/// user browser directories (`~/Library/Application Support`, `~/.config`, `HKCU`) are never touched.
#[derive(Debug, Clone)]
pub struct BrowserSetupEnv {
    pub platform: BrowserPlatform,
    pub home_dir: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub app_data: Option<PathBuf>,
    pub state_dir: PathBuf,
}

impl BrowserSetupEnv {
    /// Builds a [`BrowserSetupEnv`] from the current OS environment.
    pub fn from_system(state_dir: PathBuf) -> Self {
        Self {
            platform: BrowserPlatform::current(),
            home_dir: std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            xdg_config_home: std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            local_app_data: std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            app_data: std::env::var_os("APPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            state_dir,
        }
    }

    /// Returns the expected `<state_dir>/bin/hogman-native-host[.exe]` launcher path.
    pub fn launcher_path(&self) -> anyhow::Result<PathBuf> {
        let abs_state = resolve_clean_absolute_path(&self.state_dir)?;
        let bin_name = match self.platform {
            BrowserPlatform::Windows => format!("{NATIVE_HOST_LAUNCHER_NAME}.exe"),
            BrowserPlatform::MacOs | BrowserPlatform::Linux => {
                NATIVE_HOST_LAUNCHER_NAME.to_owned()
            }
        };
        Ok(strip_windows_verbatim_prefix(&abs_state.join("bin").join(bin_name)))
    }
}

/// Request options for installing browser Native Messaging manifests.
#[derive(Debug, Clone)]
pub struct BrowserSetupInstallRequest {
    pub binary_path: PathBuf,
    pub register_all: bool,
    pub allowed_origins: AllowedOrigins,
}

/// One browser manifest registration written during install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredBrowserEntry {
    pub browser: BrowserKind,
    pub display_name: String,
    pub manifest_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_key: Option<String>,
}

/// Outcome returned by [`install_browser_setup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSetupInstallOutcome {
    pub launcher_path: String,
    pub target_binary: String,
    pub registered: Vec<RegisteredBrowserEntry>,
    pub skipped_undetected: Vec<String>,
}

/// Per-browser inspection record returned by [`inspect_browser_setup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserRegistrationStatus {
    pub browser: BrowserKind,
    pub display_name: String,
    pub detected: bool,
    pub registered: bool,
    pub valid: bool,
    pub manifest_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_key: Option<String>,
    pub detail: String,
}

/// Complete read-only inspection summary returned by [`inspect_browser_setup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSetupStatus {
    pub launcher_path: String,
    pub launcher_present: bool,
    pub launcher_valid: bool,
    pub launcher_detail: String,
    pub browsers: Vec<BrowserRegistrationStatus>,
}

/// Outcome returned by [`uninstall_browser_setup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSetupUninstallOutcome {
    pub launcher_path: String,
    pub launcher_removed: bool,
    pub removed_manifests: Vec<String>,
    pub removed_registry_keys: Vec<String>,
}

/// Renders the exact Native Messaging manifest JSON for `format` using `launcher_path` and `allowed`.
pub(crate) fn render_manifest_for_format(
    format: ManifestFormat,
    launcher_path: &Path,
    allowed: &AllowedOrigins,
) -> anyhow::Result<String> {
    match format {
        ManifestFormat::Chrome => {
            let ids: Vec<&str> = allowed.chrome_ids().iter().map(String::as_str).collect();
            Ok(chrome_native_manifest_json(launcher_path, &ids)?)
        }
        ManifestFormat::Firefox => {
            let ids: Vec<&str> = allowed.firefox_ids().iter().map(String::as_str).collect();
            Ok(firefox_native_manifest_json(launcher_path, &ids)?)
        }
    }
}

/// Validates and atomically installs `<state_dir>/bin/hogman-native-host[.exe]` pointing to
/// the verified canonical `hogman` binary.
pub(crate) fn install_native_host_launcher(
    env: &BrowserSetupEnv,
    binary_path: &Path,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    let verified_target = verify_executable_binary(binary_path)?;
    let _ = path_to_safe_utf8("verified hogman binary", &verified_target)?;

    let abs_state = resolve_clean_absolute_path(&env.state_dir)?;
    let bin_dir = abs_state.join("bin");
    create_dir_all_with_mode(&bin_dir, 0o700)?;

    let bin_meta = std::fs::symlink_metadata(&bin_dir)?;
    if bin_meta.file_type().is_symlink() || !bin_meta.is_dir() {
        bail!(
            "refusing to install native-host launcher: '{}' is a symlink or not a directory",
            bin_dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let my_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if bin_meta.uid() != my_uid {
            bail!(
                "refusing to install native-host launcher: '{}' is owned by UID {} (expected {my_uid})",
                bin_dir.display(),
                bin_meta.uid()
            );
        }
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let canon_bin_dir =
        strip_windows_verbatim_prefix(&std::fs::canonicalize(&bin_dir).unwrap_or(bin_dir));
    let launcher_name = match env.platform {
        BrowserPlatform::Windows => format!("{NATIVE_HOST_LAUNCHER_NAME}.exe"),
        BrowserPlatform::MacOs | BrowserPlatform::Linux => NATIVE_HOST_LAUNCHER_NAME.to_owned(),
    };
    let launcher_path = strip_windows_verbatim_prefix(&canon_bin_dir.join(&launcher_name));
    let _ = path_to_safe_utf8("native-host launcher", &launcher_path)?;

    verify_replaceable_launcher(&launcher_path)?;

    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(
        &aws_lc_rs::rand::SystemRandom::new(),
        &mut rand_suffix,
    )
    .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating temp launcher suffix"))?;
    let tmp_path = canon_bin_dir.join(format!(".{launcher_name}.tmp-{}", hex::encode(rand_suffix)));
    rand_suffix.zeroize();

    #[cfg(unix)]
    let install_res: anyhow::Result<()> = match env.platform {
        BrowserPlatform::MacOs | BrowserPlatform::Linux => {
            std::os::unix::fs::symlink(&verified_target, &tmp_path).with_context(|| {
                format!(
                    "failed creating symlink '{}' -> '{}'",
                    tmp_path.display(),
                    verified_target.display()
                )
            })?;
            verify_replaceable_launcher(&launcher_path)?;
            std::fs::rename(&tmp_path, &launcher_path)?;
            Ok(())
        }
        BrowserPlatform::Windows => {
            // Cross-platform unit test on Unix targeting Windows layout: stage regular copy.
            std::fs::copy(&verified_target, &tmp_path)?;
            verify_replaceable_launcher(&launcher_path)?;
            std::fs::rename(&tmp_path, &launcher_path)?;
            Ok(())
        }
    };

    #[cfg(not(unix))]
    let install_res: anyhow::Result<()> = {
        std::fs::copy(&verified_target, &tmp_path)?;
        verify_replaceable_launcher(&launcher_path)?;
        std::fs::rename(&tmp_path, &launcher_path)?;
        Ok(())
    };

    if let Err(err) = install_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok((launcher_path, verified_target))
}

fn verify_replaceable_launcher(launcher_path: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(launcher_path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if !ft.is_symlink() && !ft.is_file() {
                bail!(
                    "refusing to replace non-file/non-symlink launcher path '{}'",
                    launcher_path.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let my_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != my_uid {
                    bail!(
                        "refusing to replace launcher '{}' owned by UID {} (expected {my_uid})",
                        launcher_path.display(),
                        meta.uid()
                    );
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Safely removes `<state_dir>/bin/hogman-native-host[.exe]` if present and owned by current user.
pub(crate) fn remove_native_host_launcher(env: &BrowserSetupEnv) -> anyhow::Result<(PathBuf, bool)> {
    let launcher_path = env.launcher_path()?;
    if let Some(parent) = launcher_path.parent()
        && let Ok(pmeta) = std::fs::symlink_metadata(parent)
        && (pmeta.file_type().is_symlink() || !pmeta.is_dir())
    {
        bail!(
            "refusing to remove launcher inside non-directory/symlink '{}'",
            parent.display()
        );
    }
    match std::fs::symlink_metadata(&launcher_path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if !ft.is_symlink() && !ft.is_file() {
                bail!(
                    "refusing to remove non-file/non-symlink launcher '{}'",
                    launcher_path.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let my_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != my_uid {
                    bail!(
                        "refusing to remove launcher '{}' owned by UID {} (expected {my_uid})",
                        launcher_path.display(),
                        meta.uid()
                    );
                }
            }
            std::fs::remove_file(&launcher_path)?;
            Ok((launcher_path, true))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok((launcher_path, false)),
        Err(err) => Err(err.into()),
    }
}

/// Inspects `<state_dir>/bin/hogman-native-host[.exe]` read-only.
pub(crate) fn inspect_launcher(env: &BrowserSetupEnv) -> anyhow::Result<(PathBuf, bool, bool, String)> {
    let launcher_path = env.launcher_path()?;
    match std::fs::symlink_metadata(&launcher_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            Ok((launcher_path, false, false, "not installed".to_owned()))
        }
        Err(err) => Ok((launcher_path, false, false, format!("cannot stat: {err}"))),
        Ok(meta) => {
            let ft = meta.file_type();
            if !ft.is_symlink() && !ft.is_file() {
                return Ok((
                    launcher_path,
                    true,
                    false,
                    "path is neither a symlink nor a regular file".to_owned(),
                ));
            }
            match verify_executable_binary(&launcher_path) {
                Ok(target) => Ok((
                    launcher_path,
                    true,
                    true,
                    format!("verified -> {}", target.display()),
                )),
                Err(err) => Ok((
                    launcher_path,
                    true,
                    false,
                    format!("security verification failed: {err}"),
                )),
            }
        }
    }
}

/// Validates an on-disk `network.hogman.browser.json` file read-only (`O_NOFOLLOW`, regular file,
/// owner-verified, exact `name == "network.hogman.browser"`, `type == "stdio"`, matching
/// `path`, and non-wildcard official allowlist).
pub(crate) fn inspect_manifest_file(
    path: &Path,
    format: ManifestFormat,
    expected_launcher: &Path,
) -> (bool, bool, String) {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return (false, false, "not registered".to_owned());
        }
        Err(err) => return (false, false, format!("cannot stat manifest: {err}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return (
            true,
            false,
            "manifest path is a symlink or non-regular file".to_owned(),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(my_uid) = crate::peer_uid::current_uid()
            && meta.uid() != my_uid
        {
            return (
                true,
                false,
                format!("manifest owned by UID {} (expected {my_uid})", meta.uid()),
            );
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) => return (true, false, format!("O_NOFOLLOW open failed: {err}")),
    };
    let mut raw = String::new();
    if let Err(err) = io::Read::read_to_string(&mut io::Read::take(&mut file, 64 * 1024), &mut raw) {
        return (true, false, format!("read failed: {err}"));
    }
    let val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => return (true, false, format!("invalid JSON: {err}")),
    };
    if val.get("name").and_then(|v| v.as_str()) != Some(NATIVE_HOST_NAME) {
        return (
            true,
            false,
            format!("manifest name is not '{NATIVE_HOST_NAME}'"),
        );
    }
    if val.get("type").and_then(|v| v.as_str()) != Some("stdio") {
        return (true, false, "manifest type is not 'stdio'".to_owned());
    }
    let manifest_bin = val.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let expected_clean = strip_windows_verbatim_prefix(expected_launcher);
    let expected_str = expected_clean.to_string_lossy();
    if manifest_bin != expected_str {
        return (
            true,
            false,
            format!("manifest path points to '{manifest_bin}' (expected '{expected_str}')"),
        );
    }
    let list_key = match format {
        ManifestFormat::Chrome => "allowed_origins",
        ManifestFormat::Firefox => "allowed_extensions",
    };
    let Some(items) = val.get(list_key).and_then(|v| v.as_array()) else {
        return (true, false, format!("missing '{list_key}' array"));
    };
    let mut actual_entries = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return (
                true,
                false,
                format!("non-string entry in '{list_key}'"),
            );
        };
        if s.is_empty() || s.contains('*') {
            return (
                true,
                false,
                format!("invalid or wildcard entries in '{list_key}'"),
            );
        }
        actual_entries.push(s.to_owned());
    }
    let official = AllowedOrigins::official();
    let expected_entries: Vec<String> = match format {
        ManifestFormat::Chrome => official
            .chrome_ids()
            .iter()
            .map(|id| format!("chrome-extension://{id}/"))
            .collect(),
        ManifestFormat::Firefox => official.firefox_ids().to_vec(),
    };
    let actual_set: std::collections::BTreeSet<&str> =
        actual_entries.iter().map(String::as_str).collect();
    let expected_set: std::collections::BTreeSet<&str> =
        expected_entries.iter().map(String::as_str).collect();
    if actual_entries.len() != expected_entries.len() || actual_set != expected_set {
        return (
            true,
            false,
            format!("'{list_key}' does not match the official Hogman extension allowlist"),
        );
    }
    (true, true, "registered (V2 verified)".to_owned())
}

/// Installs the `hogman-native-host` launcher and writes `network.hogman.browser.json` for
/// all detected browsers (or every known browser when `req.register_all` is `true`).
pub fn install_browser_setup(
    env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
    req: &BrowserSetupInstallRequest,
) -> anyhow::Result<BrowserSetupInstallOutcome> {
    match env.platform {
        BrowserPlatform::MacOs | BrowserPlatform::Linux => unix::install(env, req),
        BrowserPlatform::Windows => windows::install(env, runner, req),
    }
}

/// Inspects the launcher and all browser Native Messaging registrations read-only.
pub fn inspect_browser_setup(
    env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
) -> anyhow::Result<BrowserSetupStatus> {
    match env.platform {
        BrowserPlatform::MacOs | BrowserPlatform::Linux => unix::inspect(env),
        BrowserPlatform::Windows => windows::inspect(env, runner),
    }
}

/// Removes all `network.hogman.browser.json` manifests (and `HKCU` keys on Windows) plus the
/// `<state_dir>/bin/hogman-native-host` launcher.
pub fn uninstall_browser_setup(
    env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
) -> anyhow::Result<BrowserSetupUninstallOutcome> {
    match env.platform {
        BrowserPlatform::MacOs | BrowserPlatform::Linux => unix::uninstall(env),
        BrowserPlatform::Windows => windows::uninstall(env, runner),
    }
}
