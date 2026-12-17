//! macOS and Linux browser Native Messaging manifest discovery, atomic `0644` `O_NOFOLLOW`
//! registration, inspection, and uninstall.

use std::path::PathBuf;

use anyhow::bail;

use crate::native_host::NATIVE_HOST_MANIFEST_FILENAME;
use crate::service::{atomic_write_verified_file, remove_verified_regular_file};

use super::{
    BrowserKind, BrowserPlatform, BrowserRegistrationStatus, BrowserSetupEnv,
    BrowserSetupInstallOutcome, BrowserSetupInstallRequest, BrowserSetupStatus,
    BrowserSetupUninstallOutcome, RegisteredBrowserEntry, inspect_launcher, inspect_manifest_file,
    install_native_host_launcher, remove_native_host_launcher, render_manifest_for_format,
};

#[derive(Debug, Clone)]
pub(crate) struct UnixBrowserTarget {
    pub browser: BrowserKind,
    pub profile_roots: Vec<PathBuf>,
    pub manifest_dir: PathBuf,
}

impl UnixBrowserTarget {
    pub fn manifest_path(&self) -> PathBuf {
        self.manifest_dir.join(NATIVE_HOST_MANIFEST_FILENAME)
    }

    pub fn is_detected(&self) -> bool {
        self.profile_roots.iter().any(|p| p.is_dir()) || self.manifest_dir.is_dir()
    }
}

/// Returns the ordered list of known macOS or Linux browser Native Messaging targets.
pub(crate) fn browser_targets(env: &BrowserSetupEnv) -> anyhow::Result<Vec<UnixBrowserTarget>> {
    match env.platform {
        BrowserPlatform::MacOs => {
            let home = env.home_dir.as_ref().ok_or_else(|| {
                anyhow::anyhow!("cannot determine macOS browser directories: HOME is unset")
            })?;
            let app_support = home.join("Library").join("Application Support");
            Ok(vec![
                UnixBrowserTarget {
                    browser: BrowserKind::Chrome,
                    profile_roots: vec![app_support.join("Google").join("Chrome")],
                    manifest_dir: app_support
                        .join("Google")
                        .join("Chrome")
                        .join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Chromium,
                    profile_roots: vec![app_support.join("Chromium")],
                    manifest_dir: app_support.join("Chromium").join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Brave,
                    profile_roots: vec![app_support.join("BraveSoftware").join("Brave-Browser")],
                    manifest_dir: app_support
                        .join("BraveSoftware")
                        .join("Brave-Browser")
                        .join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Edge,
                    profile_roots: vec![app_support.join("Microsoft Edge")],
                    manifest_dir: app_support
                        .join("Microsoft Edge")
                        .join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Arc,
                    profile_roots: vec![app_support.join("Arc").join("User Data")],
                    manifest_dir: app_support
                        .join("Arc")
                        .join("User Data")
                        .join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Vivaldi,
                    profile_roots: vec![app_support.join("Vivaldi")],
                    manifest_dir: app_support.join("Vivaldi").join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Firefox,
                    profile_roots: vec![app_support.join("Firefox"), app_support.join("Mozilla")],
                    manifest_dir: app_support.join("Mozilla").join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::LibreWolf,
                    profile_roots: vec![app_support.join("LibreWolf")],
                    manifest_dir: app_support.join("LibreWolf").join("NativeMessagingHosts"),
                },
            ])
        }
        BrowserPlatform::Linux => {
            let home = env.home_dir.as_ref().ok_or_else(|| {
                anyhow::anyhow!("cannot determine Linux browser directories: HOME is unset")
            })?;
            let cfg_root = env
                .xdg_config_home
                .clone()
                .unwrap_or_else(|| home.join(".config"));
            Ok(vec![
                UnixBrowserTarget {
                    browser: BrowserKind::Chrome,
                    profile_roots: vec![cfg_root.join("google-chrome")],
                    manifest_dir: cfg_root.join("google-chrome").join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Chromium,
                    profile_roots: vec![cfg_root.join("chromium")],
                    manifest_dir: cfg_root.join("chromium").join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Brave,
                    profile_roots: vec![cfg_root.join("BraveSoftware").join("Brave-Browser")],
                    manifest_dir: cfg_root
                        .join("BraveSoftware")
                        .join("Brave-Browser")
                        .join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Edge,
                    profile_roots: vec![cfg_root.join("microsoft-edge")],
                    manifest_dir: cfg_root.join("microsoft-edge").join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Vivaldi,
                    profile_roots: vec![cfg_root.join("vivaldi")],
                    manifest_dir: cfg_root.join("vivaldi").join("NativeMessagingHosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::Firefox,
                    profile_roots: vec![home.join(".mozilla").join("firefox"), home.join(".mozilla")],
                    manifest_dir: home.join(".mozilla").join("native-messaging-hosts"),
                },
                UnixBrowserTarget {
                    browser: BrowserKind::LibreWolf,
                    profile_roots: vec![home.join(".librewolf")],
                    manifest_dir: home.join(".librewolf").join("native-messaging-hosts"),
                },
            ])
        }
        BrowserPlatform::Windows => {
            bail!("unix browser_setup backend called with Windows platform")
        }
    }
}

pub(super) fn install(
    env: &BrowserSetupEnv,
    req: &BrowserSetupInstallRequest,
) -> anyhow::Result<BrowserSetupInstallOutcome> {
    let (launcher_path, target_binary) = install_native_host_launcher(env, &req.binary_path)?;
    let targets = browser_targets(env)?;

    let mut registered = Vec::new();
    let mut skipped_undetected = Vec::new();

    for target in &targets {
        if !req.register_all && !target.is_detected() {
            skipped_undetected.push(target.browser.display_name().to_owned());
            continue;
        }
        let manifest_json = render_manifest_for_format(
            target.browser.manifest_format(),
            &launcher_path,
            &req.allowed_origins,
        )?;
        let manifest_path = target.manifest_path();
        atomic_write_verified_file(&manifest_path, manifest_json.as_bytes(), 0o644, 0o755)?;
        registered.push(RegisteredBrowserEntry {
            browser: target.browser,
            display_name: target.browser.display_name().to_owned(),
            manifest_path: manifest_path.display().to_string(),
            registry_key: None,
        });
    }

    Ok(BrowserSetupInstallOutcome {
        launcher_path: launcher_path.display().to_string(),
        target_binary: target_binary.display().to_string(),
        registered,
        skipped_undetected,
    })
}

pub(super) fn inspect(env: &BrowserSetupEnv) -> anyhow::Result<BrowserSetupStatus> {
    let (launcher_path, launcher_present, launcher_valid, launcher_detail) = inspect_launcher(env)?;
    let targets = browser_targets(env)?;

    let mut browsers = Vec::with_capacity(targets.len());
    for target in &targets {
        let manifest_path = target.manifest_path();
        let detected = target.is_detected();
        let (registered, valid, detail) = inspect_manifest_file(
            &manifest_path,
            target.browser.manifest_format(),
            &launcher_path,
        );
        browsers.push(BrowserRegistrationStatus {
            browser: target.browser,
            display_name: target.browser.display_name().to_owned(),
            detected,
            registered,
            valid,
            manifest_path: manifest_path.display().to_string(),
            registry_key: None,
            detail,
        });
    }

    Ok(BrowserSetupStatus {
        launcher_path: launcher_path.display().to_string(),
        launcher_present,
        launcher_valid,
        launcher_detail,
        browsers,
    })
}

pub(super) fn uninstall(env: &BrowserSetupEnv) -> anyhow::Result<BrowserSetupUninstallOutcome> {
    let targets = browser_targets(env)?;
    let mut removed_manifests = Vec::new();
    for target in &targets {
        let manifest_path = target.manifest_path();
        if remove_verified_regular_file(&manifest_path)? {
            removed_manifests.push(manifest_path.display().to_string());
        }
    }
    let (launcher_path, launcher_removed) = remove_native_host_launcher(env)?;
    Ok(BrowserSetupUninstallOutcome {
        launcher_path: launcher_path.display().to_string(),
        launcher_removed,
        removed_manifests,
        removed_registry_keys: Vec::new(),
    })
}
