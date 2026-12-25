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

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::native_host::{
    AllowedOrigins, NATIVE_HOST_LAUNCHER_NAME, NATIVE_HOST_NAME, chrome_native_manifest_json,
    firefox_native_manifest_json,
};
use crate::service::{
    CommandRunner, create_dir_all_with_mode, path_to_safe_utf8, resolve_clean_absolute_path,
    strip_windows_verbatim_prefix, verify_executable_binary, verify_windows_staging_dir_acl,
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
            BrowserPlatform::MacOs | BrowserPlatform::Linux => NATIVE_HOST_LAUNCHER_NAME.to_owned(),
        };
        Ok(strip_windows_verbatim_prefix(
            &abs_state.join("bin").join(bin_name),
        ))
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

#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink()
        || (meta.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg_attr(all(unix, not(test)), allow(dead_code))]
const NATIVE_HOST_BACKUP_PREFIX: &str = ".hogman-native-host-old-";
#[cfg_attr(all(unix, not(test)), allow(dead_code))]
const NATIVE_HOST_BACKUP_SUFFIX: &str = ".exe";

/// Best-effort sweep of stale `.hogman-native-host-old-*.exe` backup binaries left behind from
/// previous Windows in-use `hogman-native-host.exe` swaps (`T4-10`). Refuses symlinks, directories,
/// and Windows reparse points.
#[cfg_attr(all(unix, not(test)), allow(dead_code))]
fn cleanup_stale_native_host_backups(bin_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(bin_dir) else {
        return;
    };
    #[cfg(unix)]
    let my_uid = crate::peer_uid::current_uid().ok();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !(name_str.starts_with(NATIVE_HOST_BACKUP_PREFIX)
            && name_str.ends_with(NATIVE_HOST_BACKUP_SUFFIX))
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        #[cfg(windows)]
        if is_windows_reparse_point(&meta) {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some(uid) = my_uid
                && meta.uid() != uid
            {
                continue;
            }
        }
        let _ = std::fs::remove_file(&path);
    }
}

/// Replaces `launcher_path` with `tmp_path` using a rename-aside random sibling backup
/// (`.hogman-native-host-old-<hex>.exe`) so an in-use Windows `hogman-native-host.exe` held open
/// by Chrome/Firefox can be upgraded without failing with `ERROR_ACCESS_DENIED`, rolling back if
/// the final rename fails and sweeping stale backups best-effort (`T4-10`).
#[cfg_attr(all(unix, not(test)), allow(dead_code))]
fn replace_native_host_binary_with_backup(
    tmp_path: &Path,
    launcher_path: &Path,
    bin_dir: &Path,
) -> anyhow::Result<()> {
    cleanup_stale_native_host_backups(bin_dir);
    verify_replaceable_launcher(launcher_path)?;

    let launcher_exists = match std::fs::symlink_metadata(launcher_path) {
        Ok(_) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(err.into()),
    };
    if !launcher_exists {
        return std::fs::rename(tmp_path, launcher_path).with_context(|| {
            format!(
                "failed moving staged native-host launcher '{}' into '{}'",
                tmp_path.display(),
                launcher_path.display()
            )
        });
    }

    let mut backup_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut backup_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating native-host backup suffix"))?;
    let backup_path = bin_dir.join(format!(
        "{NATIVE_HOST_BACKUP_PREFIX}{}{NATIVE_HOST_BACKUP_SUFFIX}",
        hex::encode(backup_suffix)
    ));
    backup_suffix.zeroize();

    match std::fs::symlink_metadata(&backup_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            bail!(
                "refusing to overwrite unexpected existing backup path '{}'",
                backup_path.display()
            );
        }
        Err(err) => return Err(err.into()),
    }

    match std::fs::rename(launcher_path, &backup_path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return std::fs::rename(tmp_path, launcher_path).with_context(|| {
                format!(
                    "failed moving staged native-host launcher '{}' into '{}'",
                    tmp_path.display(),
                    launcher_path.display()
                )
            });
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed moving existing native-host launcher '{}' aside to '{}'",
                    launcher_path.display(),
                    backup_path.display()
                )
            });
        }
    }

    if let Err(err) = std::fs::rename(tmp_path, launcher_path) {
        if let Err(rollback_err) = std::fs::rename(&backup_path, launcher_path) {
            return Err(err).with_context(|| {
                format!(
                    "failed moving staged native-host launcher '{}' into '{}' AND rollback from backup '{}' failed ({rollback_err}); restore '{}' manually",
                    tmp_path.display(),
                    launcher_path.display(),
                    backup_path.display(),
                    backup_path.display()
                )
            });
        }
        return Err(err).with_context(|| {
            format!(
                "failed moving staged native-host launcher '{}' into '{}' (previous launcher restored from '{}')",
                tmp_path.display(),
                launcher_path.display(),
                backup_path.display()
            )
        });
    }
    let _ = std::fs::remove_file(&backup_path);
    Ok(())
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
    #[cfg(windows)]
    if is_windows_reparse_point(&bin_meta) {
        bail!(
            "refusing to install native-host launcher: '{}' is a Windows reparse point",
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
    verify_windows_staging_dir_acl(&canon_bin_dir)?;
    #[cfg(windows)]
    {
        crate::service::windows_acl::apply_windows_owner_only_dacl(&canon_bin_dir)?;
        crate::service::windows_acl::verify_windows_owner_only_dacl(&canon_bin_dir)?;
    }

    let launcher_name = match env.platform {
        BrowserPlatform::Windows => format!("{NATIVE_HOST_LAUNCHER_NAME}.exe"),
        BrowserPlatform::MacOs | BrowserPlatform::Linux => NATIVE_HOST_LAUNCHER_NAME.to_owned(),
    };
    let launcher_path = strip_windows_verbatim_prefix(&canon_bin_dir.join(&launcher_name));
    let _ = path_to_safe_utf8("native-host launcher", &launcher_path)?;

    verify_replaceable_launcher(&launcher_path)?;

    let mut rand_suffix = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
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
    let install_res: anyhow::Result<()> = (|| -> anyhow::Result<()> {
        let mut src = std::fs::File::open(&verified_target).with_context(|| {
            format!(
                "failed opening verified binary '{}'",
                verified_target.display()
            )
        })?;
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| {
                format!(
                    "failed creating temporary native-host launcher '{}'",
                    tmp_path.display()
                )
            })?;
        drop(created);
        #[cfg(windows)]
        {
            crate::service::windows_acl::apply_windows_owner_only_dacl(&tmp_path)?;
            crate::service::windows_acl::verify_windows_owner_only_dacl(&tmp_path)?;
        }
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .with_context(|| {
                format!(
                    "failed reopening temporary native-host launcher '{}'",
                    tmp_path.display()
                )
            })?;
        let dst_meta = dst.metadata()?;
        #[cfg(windows)]
        if is_windows_reparse_point(&dst_meta) {
            bail!(
                "refusing Windows reparse point temporary launcher '{}'",
                tmp_path.display()
            );
        }
        if !dst_meta.file_type().is_file() {
            bail!(
                "refusing non-regular temporary launcher '{}'",
                tmp_path.display()
            );
        }
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        drop(dst);
        replace_native_host_binary_with_backup(&tmp_path, &launcher_path, &canon_bin_dir)
    })();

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
            #[cfg(windows)]
            {
                if is_windows_reparse_point(&meta) || !ft.is_file() {
                    bail!(
                        "refusing to replace symlink, reparse point, or non-regular launcher path '{}'",
                        launcher_path.display()
                    );
                }
                crate::service::windows_acl::verify_windows_path_and_ancestors_acl(
                    launcher_path,
                    true,
                )?;
            }
            #[cfg(not(windows))]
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
pub(crate) fn remove_native_host_launcher(
    env: &BrowserSetupEnv,
) -> anyhow::Result<(PathBuf, bool)> {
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
pub(crate) fn inspect_launcher(
    env: &BrowserSetupEnv,
) -> anyhow::Result<(PathBuf, bool, bool, String)> {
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
        match crate::peer_uid::current_uid() {
            Ok(my_uid) => {
                if meta.uid() != my_uid {
                    return (
                        true,
                        false,
                        format!("manifest owned by UID {} (expected {my_uid})", meta.uid()),
                    );
                }
            }
            Err(err) => {
                return (
                    true,
                    false,
                    format!("cannot verify manifest owner UID: {err}"),
                );
            }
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
    if let Err(err) = io::Read::read_to_string(&mut io::Read::take(&mut file, 64 * 1024), &mut raw)
    {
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
            return (true, false, format!("non-string entry in '{list_key}'"));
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

#[cfg(test)]
mod backup_swap_tests {
    use super::*;

    fn make_swap_dir(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-nh-swap-{tag}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn replace_native_host_binary_with_backup_installs_replaces_sweeps_and_rolls_back() {
        let dir = make_swap_dir("lifecycle");
        let launcher = dir.join("hogman-native-host.exe");

        // 1. Fresh install (launcher does not exist yet).
        let staged_v1 = dir.join(".hogman-native-host.exe.tmp-1");
        std::fs::write(&staged_v1, b"launcher-v1").unwrap();
        replace_native_host_binary_with_backup(&staged_v1, &launcher, &dir)
            .expect("fresh install succeeds");
        assert_eq!(std::fs::read(&launcher).unwrap(), b"launcher-v1");
        assert!(!staged_v1.exists());

        // 2. Replace existing launcher + sweep stale `.hogman-native-host-old-*.exe` regular
        //    files while preserving unrelated files and symlinks.
        let stale_backup = dir.join(".hogman-native-host-old-deadbeef.exe");
        let unrelated = dir.join("keep-me.exe");
        std::fs::write(&stale_backup, b"stale").unwrap();
        std::fs::write(&unrelated, b"unrelated").unwrap();
        #[cfg(unix)]
        let symlink_backup = {
            let link = dir.join(".hogman-native-host-old-symlink.exe");
            std::os::unix::fs::symlink(&unrelated, &link).unwrap();
            link
        };

        let staged_v2 = dir.join(".hogman-native-host.exe.tmp-2");
        std::fs::write(&staged_v2, b"launcher-v2").unwrap();
        replace_native_host_binary_with_backup(&staged_v2, &launcher, &dir)
            .expect("replacement succeeds");
        assert_eq!(std::fs::read(&launcher).unwrap(), b"launcher-v2");
        assert!(!stale_backup.exists(), "stale regular backup must be swept");
        assert!(unrelated.exists(), "unrelated files must remain untouched");
        #[cfg(unix)]
        assert!(
            std::fs::symlink_metadata(&symlink_backup)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink matching backup pattern must never be unlinked"
        );

        // 3. Rollback: if the final rename fails (e.g. missing staged temp file), the original
        //    launcher must be restored intact and no stray backup left behind.
        let missing_staged = dir.join(".hogman-native-host.exe.tmp-missing");
        let err = replace_native_host_binary_with_backup(&missing_staged, &launcher, &dir)
            .expect_err("missing staged file must fail and roll back");
        assert!(err.to_string().contains("failed moving staged"), "{err}");
        assert_eq!(
            std::fs::read(&launcher).unwrap(),
            b"launcher-v2",
            "original launcher must be restored on final rename failure"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
