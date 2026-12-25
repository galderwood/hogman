//! Windows per-user `HKCU\Software\...` Native Messaging registration via `reg.exe`
//! argv arrays (zero UAC elevation, never `cmd /c`, pure V2 `network.hogman.browser`).

use std::path::PathBuf;

use anyhow::{Context, bail};

use crate::native_host::{NATIVE_HOST_MANIFEST_FILENAME, NATIVE_HOST_NAME};
use crate::service::{
    CmdOutput, CommandRunner, atomic_write_verified_file, path_to_safe_utf8,
    remove_verified_regular_file, resolve_clean_absolute_path,
};

use super::{
    BrowserKind, BrowserRegistrationStatus, BrowserSetupEnv, BrowserSetupInstallOutcome,
    BrowserSetupInstallRequest, BrowserSetupStatus, BrowserSetupUninstallOutcome, ManifestFormat,
    RegisteredBrowserEntry, inspect_launcher, inspect_manifest_file, install_native_host_launcher,
    remove_native_host_launcher, render_manifest_for_format,
};

const REG_PROGRAM: &str = "reg.exe";

#[derive(Debug, Clone)]
pub(crate) struct WindowsBrowserTarget {
    pub browser: BrowserKind,
    pub parent_registry_key: &'static str,
    pub host_registry_key: String,
    pub profile_roots: Vec<PathBuf>,
}

struct WindowsBrowserSpec {
    browser: BrowserKind,
    parent_key: &'static str,
    hosts_base: &'static str,
    local_rel: Option<&'static str>,
    roaming_rel: Option<&'static str>,
}

const WINDOWS_BROWSER_SPECS: &[WindowsBrowserSpec] = &[
    WindowsBrowserSpec {
        browser: BrowserKind::Chrome,
        parent_key: r"HKCU\Software\Google\Chrome",
        hosts_base: r"HKCU\Software\Google\Chrome\NativeMessagingHosts",
        local_rel: Some(r"Google\Chrome\User Data"),
        roaming_rel: None,
    },
    WindowsBrowserSpec {
        browser: BrowserKind::Chromium,
        parent_key: r"HKCU\Software\Chromium",
        hosts_base: r"HKCU\Software\Chromium\NativeMessagingHosts",
        local_rel: Some(r"Chromium\User Data"),
        roaming_rel: None,
    },
    WindowsBrowserSpec {
        browser: BrowserKind::Brave,
        parent_key: r"HKCU\Software\BraveSoftware\Brave-Browser",
        hosts_base: r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
        local_rel: Some(r"BraveSoftware\Brave-Browser\User Data"),
        roaming_rel: None,
    },
    WindowsBrowserSpec {
        browser: BrowserKind::Edge,
        parent_key: r"HKCU\Software\Microsoft\Edge",
        hosts_base: r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts",
        local_rel: Some(r"Microsoft\Edge\User Data"),
        roaming_rel: None,
    },
    WindowsBrowserSpec {
        browser: BrowserKind::Vivaldi,
        parent_key: r"HKCU\Software\Vivaldi",
        hosts_base: r"HKCU\Software\Vivaldi\NativeMessagingHosts",
        local_rel: Some(r"Vivaldi\User Data"),
        roaming_rel: None,
    },
    WindowsBrowserSpec {
        browser: BrowserKind::Firefox,
        parent_key: r"HKCU\Software\Mozilla",
        hosts_base: r"HKCU\Software\Mozilla\NativeMessagingHosts",
        local_rel: None,
        roaming_rel: Some(r"Mozilla\Firefox"),
    },
    WindowsBrowserSpec {
        browser: BrowserKind::LibreWolf,
        parent_key: r"HKCU\Software\LibreWolf",
        hosts_base: r"HKCU\Software\LibreWolf\NativeMessagingHosts",
        local_rel: None,
        roaming_rel: Some(r"librewolf"),
    },
];

pub(crate) fn windows_targets(env: &BrowserSetupEnv) -> Vec<WindowsBrowserTarget> {
    let local = env.local_app_data.as_deref();
    let roaming = env.app_data.as_deref();

    let mut targets = Vec::with_capacity(WINDOWS_BROWSER_SPECS.len());
    for spec in WINDOWS_BROWSER_SPECS {
        let mut profile_roots = Vec::new();
        if let (Some(base), Some(rel)) = (local, spec.local_rel) {
            profile_roots.push(base.join(rel));
        }
        if let (Some(base), Some(rel)) = (roaming, spec.roaming_rel) {
            profile_roots.push(base.join(rel));
        }
        targets.push(WindowsBrowserTarget {
            browser: spec.browser,
            parent_registry_key: spec.parent_key,
            host_registry_key: format!(r"{}\{NATIVE_HOST_NAME}", spec.hosts_base),
            profile_roots,
        });
    }
    targets
}

fn manifest_file_path(env: &BrowserSetupEnv, format: ManifestFormat) -> anyhow::Result<PathBuf> {
    let abs_state = resolve_clean_absolute_path(&env.state_dir)?;
    let subdir = match format {
        ManifestFormat::Chrome => "chrome",
        ManifestFormat::Firefox => "firefox",
    };
    Ok(abs_state
        .join("native-messaging")
        .join(subdir)
        .join(NATIVE_HOST_MANIFEST_FILENAME))
}

fn run_reg(runner: &dyn CommandRunner, args: &[&str]) -> anyhow::Result<CmdOutput> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    runner
        .run(REG_PROGRAM, &owned)
        .with_context(|| format!("failed executing {REG_PROGRAM} {}", args.join(" ")))
}

fn is_browser_detected(target: &WindowsBrowserTarget, runner: &dyn CommandRunner) -> bool {
    if target.profile_roots.iter().any(|p| p.is_dir()) {
        return true;
    }
    run_reg(runner, &["query", target.parent_registry_key]).is_ok_and(|out| out.success)
}

pub(super) fn install(
    env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
    req: &BrowserSetupInstallRequest,
) -> anyhow::Result<BrowserSetupInstallOutcome> {
    let (launcher_path, target_binary) = install_native_host_launcher(env, &req.binary_path)?;
    let targets = windows_targets(env);

    let mut registered = Vec::new();
    let mut skipped_undetected = Vec::new();
    let mut wrote_chrome = false;
    let mut wrote_firefox = false;

    let chrome_manifest_path = manifest_file_path(env, ManifestFormat::Chrome)?;
    let firefox_manifest_path = manifest_file_path(env, ManifestFormat::Firefox)?;

    for target in &targets {
        if !req.register_all && !is_browser_detected(target, runner) {
            skipped_undetected.push(target.browser.display_name().to_owned());
            continue;
        }
        let format = target.browser.manifest_format();
        let mpath = match format {
            ManifestFormat::Chrome => {
                if !wrote_chrome {
                    let body =
                        render_manifest_for_format(format, &launcher_path, &req.allowed_origins)?;
                    atomic_write_verified_file(
                        &chrome_manifest_path,
                        body.as_bytes(),
                        0o644,
                        0o700,
                    )?;
                    wrote_chrome = true;
                }
                &chrome_manifest_path
            }
            ManifestFormat::Firefox => {
                if !wrote_firefox {
                    let body =
                        render_manifest_for_format(format, &launcher_path, &req.allowed_origins)?;
                    atomic_write_verified_file(
                        &firefox_manifest_path,
                        body.as_bytes(),
                        0o644,
                        0o700,
                    )?;
                    wrote_firefox = true;
                }
                &firefox_manifest_path
            }
        };
        let mpath_str = path_to_safe_utf8("Windows manifest path", mpath)?;
        let out = run_reg(
            runner,
            &[
                "add",
                &target.host_registry_key,
                "/ve",
                "/t",
                "REG_SZ",
                "/d",
                mpath_str,
                "/f",
            ],
        )?;
        if !out.success {
            bail!(
                "reg.exe add failed for {}: {}",
                target.host_registry_key,
                out.stderr.trim()
            );
        }
        registered.push(RegisteredBrowserEntry {
            browser: target.browser,
            display_name: target.browser.display_name().to_owned(),
            manifest_path: mpath_str.to_owned(),
            registry_key: Some(target.host_registry_key.clone()),
        });
    }

    Ok(BrowserSetupInstallOutcome {
        launcher_path: launcher_path.display().to_string(),
        target_binary: target_binary.display().to_string(),
        registered,
        skipped_undetected,
    })
}

/// Extracts the exact `REG_SZ` data value from `reg.exe query <key> /ve` stdout.
///
/// Tolerates localized `(Default)` value names on non-English Windows (e.g., `(Standard)`) by
/// anchoring on the whitespace-delimited `REG_SZ` type token returned by `/ve` (`RX-04`).
pub(crate) fn parse_reg_query_default_sz(stdout: &str) -> Option<String> {
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let bytes = line.as_bytes();
        let mut pos = 0usize;
        while let Some(rel) = line[pos..].find("REG_SZ") {
            let idx = pos + rel;
            let before_ok = idx > 0 && bytes[idx - 1].is_ascii_whitespace();
            let after = idx + "REG_SZ".len();
            let after_ok = after < bytes.len() && bytes[after].is_ascii_whitespace();
            if before_ok && after_ok {
                let data = line[after..].trim();
                return (!data.is_empty()).then(|| data.to_owned());
            }
            pos = after;
        }
    }
    None
}

/// Normalizes a Windows path for exact case-insensitive comparison (`/` -> `\`, strips `\\?\`,
/// trims outer quotes and redundant interior/trailing separators) (`RX-04`).
pub(crate) fn normalize_windows_reg_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let stripped = crate::service::strip_windows_verbatim_prefix_str(trimmed);
    let mut out = String::with_capacity(stripped.len());
    let mut prev_sep = false;
    for ch in stripped.chars() {
        let mapped = if ch == '/' { '\\' } else { ch };
        if mapped == '\\' {
            if !prev_sep || out.len() <= 1 {
                out.push('\\');
            }
            prev_sep = true;
        } else {
            out.push(mapped);
            prev_sep = false;
        }
    }
    while out.len() > 3 && out.ends_with('\\') {
        out.pop();
    }
    out.to_ascii_lowercase()
}

pub(super) fn inspect(
    env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
) -> anyhow::Result<BrowserSetupStatus> {
    let (launcher_path, launcher_present, launcher_valid, launcher_detail) = inspect_launcher(env)?;
    let targets = windows_targets(env);
    let chrome_manifest_path = manifest_file_path(env, ManifestFormat::Chrome)?;
    let firefox_manifest_path = manifest_file_path(env, ManifestFormat::Firefox)?;

    let mut browsers = Vec::with_capacity(targets.len());
    for target in &targets {
        let format = target.browser.manifest_format();
        let expected_manifest = match format {
            ManifestFormat::Chrome => &chrome_manifest_path,
            ManifestFormat::Firefox => &firefox_manifest_path,
        };
        let detected = is_browser_detected(target, runner);
        let query = run_reg(runner, &["query", &target.host_registry_key, "/ve"])?;
        let (registered, valid, detail) = if query.success {
            let expected_norm = normalize_windows_reg_path(&expected_manifest.to_string_lossy());
            let points_here = parse_reg_query_default_sz(&query.stdout)
                .is_some_and(|actual| normalize_windows_reg_path(&actual) == expected_norm);
            let (file_exists, file_valid, file_detail) =
                inspect_manifest_file(expected_manifest, format, &launcher_path);
            if points_here && file_exists && file_valid {
                (
                    true,
                    true,
                    "registered (HKCU + V2 manifest verified)".to_owned(),
                )
            } else if !points_here {
                (
                    true,
                    false,
                    "HKCU key points to a different manifest path".to_owned(),
                )
            } else {
                (true, false, file_detail)
            }
        } else {
            (false, false, "not registered".to_owned())
        };

        browsers.push(BrowserRegistrationStatus {
            browser: target.browser,
            display_name: target.browser.display_name().to_owned(),
            detected,
            registered,
            valid,
            manifest_path: expected_manifest.display().to_string(),
            registry_key: Some(target.host_registry_key.clone()),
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

pub(super) fn uninstall(
    env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
) -> anyhow::Result<BrowserSetupUninstallOutcome> {
    let targets = windows_targets(env);
    let mut removed_registry_keys = Vec::new();
    for target in &targets {
        let del = run_reg(runner, &["delete", &target.host_registry_key, "/f"])?;
        if del.success {
            removed_registry_keys.push(target.host_registry_key.clone());
        }
    }

    let mut removed_manifests = Vec::new();
    for fmt in [ManifestFormat::Chrome, ManifestFormat::Firefox] {
        let mpath = manifest_file_path(env, fmt)?;
        if remove_verified_regular_file(&mpath)? {
            removed_manifests.push(mpath.display().to_string());
        }
    }
    let (launcher_path, launcher_removed) = remove_native_host_launcher(env)?;

    Ok(BrowserSetupUninstallOutcome {
        launcher_path: launcher_path.display().to_string(),
        launcher_removed,
        removed_manifests,
        removed_registry_keys,
    })
}
