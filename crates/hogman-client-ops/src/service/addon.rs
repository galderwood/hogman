//! Declarative OS-native addon services (`[services.<name>]` in `hogman.toml`, `D-129`)
//! and local `0600` state ledger (`<state_dir>/services.json`).
//!
//! Trust model:
//! - `[services.<name>]` runs arbitrary local code as your OS user at every login (Hogman does
//!   NOT claim a command/shell denylist or sandbox as a security boundary).
//!
//! Hardening invariants:
//! - Refuses root (`euid == 0` or non-empty `SUDO_UID` on Unix) for per-user addon service management.
//! - Local `0600` ledger `<state_dir>/services.json` (`O_NOFOLLOW`, `<= 64 KiB`, `version = 1`,
//!   `deny_unknown_fields`) stores only `(exec, cwd)` per service slug and NEVER stores OS unit
//!   file paths.
//! - Every OS unit path is derived strictly in code from `(slug, IS_DEV_CLIENT)` inside the
//!   reserved per-user OS service directory (refusing symlinks via `lstat`).
//! - Canonicalizes `exec[0]` (verified via `#4401` `verify_executable_binary`) and optional `cwd`
//!   (verified non-symlink real directory passing `verify_ancestor_dir_policy` / Windows ACLs).
//! - macOS/Linux units inject fixed `HOGMAN_STATE_DIR` and `HOGMAN_BIN` (never editing `PATH`);
//!   Windows Task Scheduler XML 1.2 has no `<Environment>` block so addons on Windows fall back to
//!   the default state directory / `PATH`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use super::{
    ServiceEnv, ServicePlatform, path_to_safe_utf8, resolve_clean_absolute_path,
    strip_windows_verbatim_prefix, validate_no_control_chars, verify_executable_binary,
};

/// Filename of the slug-only managed addon services ledger inside `<state_dir>`.
pub const SERVICES_LEDGER_FILENAME: &str = "services.json";

/// Schema version for `<state_dir>/services.json`.
pub const SERVICES_LEDGER_VERSION: u32 = 1;

/// Hard upper bound (`64 KiB`) for `<state_dir>/services.json` (`D-56`).
pub const MAX_SERVICES_LEDGER_BYTES: usize = 64 * 1024;

/// Maximum number of managed addon services per host.
pub const MAX_ADDON_SERVICES: usize = 16;

/// Maximum number of `exec` arguments per addon service (`1..=64`).
pub const MAX_ADDON_EXEC_ARGS: usize = 64;

/// Size threshold (`10 MiB`) above which macOS `<state_dir>/logs/addon-<name>.log` is truncated
/// during `hogman apply` and `hogman service start|restart` (logs are not rotated at runtime).
pub const ADDON_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// One managed addon service entry persisted in `<state_dir>/services.json`.
///
/// Structurally secret-free and path-isolated: stores ONLY `exec` and optional `cwd` —
/// NEVER OS unit paths or environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedAddonServiceSpec {
    pub exec: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// Canonicalized, `#4401`-verified addon service spec ready for OS unit rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAddonServiceSpec {
    pub name: String,
    pub exec: Vec<String>,
    pub cwd: Option<String>,
}

/// Slug-only ledger persisted at `<state_dir>/services.json` (`0600`, `O_NOFOLLOW`, `<= 64 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedServicesLedger {
    pub version: u32,
    #[serde(default)]
    pub services: BTreeMap<String, ManagedAddonServiceSpec>,
}

impl ManagedServicesLedger {
    pub fn empty() -> Self {
        Self {
            version: SERVICES_LEDGER_VERSION,
            services: BTreeMap::new(),
        }
    }
}

/// Structured outcome returned by [`super::install_addon_service`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AddonServiceInstallOutcome {
    Installed {
        name: String,
        platform: ServicePlatform,
        label: String,
        unit_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wants_symlink_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        log_path: Option<String>,
        exec: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        started: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Skipped {
        name: String,
        platform: ServicePlatform,
        reason: String,
    },
}

/// Structured status returned by [`super::addon_service_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddonServiceStatus {
    pub name: String,
    pub platform: ServicePlatform,
    pub label: String,
    pub unit_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    pub installed: bool,
    pub running: bool,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub detail: String,
}

/// Structured outcome returned by [`super::uninstall_addon_service`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddonServiceUninstallOutcome {
    pub name: String,
    pub platform: ServicePlatform,
    pub label: String,
    pub unit_path: String,
    pub removed: bool,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Validates an addon service slug (`3..=32` chars `[a-z0-9-]`, starts/ends alphanumeric,
/// no `--`, rejecting reserved names `daemon`, `dev-daemon`, `all`).
pub fn validate_addon_service_slug(slug: &str) -> anyhow::Result<()> {
    if slug.len() < 3 || slug.len() > 32 {
        bail!(
            "invalid service name {slug:?}: must be 3..=32 lowercase ASCII characters [a-z0-9-]"
        );
    }
    let bytes = slug.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        bail!(
            "invalid service name {slug:?}: must start with a lowercase letter or digit [a-z0-9]"
        );
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        bail!(
            "invalid service name {slug:?}: must end with a lowercase letter or digit [a-z0-9]"
        );
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        bail!(
            "invalid service name {slug:?}: only lowercase ASCII letters, digits, and '-' are allowed"
        );
    }
    if slug.contains("--") {
        bail!("invalid service name {slug:?}: consecutive '--' hyphens are forbidden");
    }
    if matches!(slug, "daemon" | "dev-daemon" | "all") {
        bail!("service name {slug:?} is reserved");
    }
    Ok(())
}

/// Refuses root (`euid == 0`) or `sudo` (`SUDO_UID` set) whenever managing per-user Unix addon
/// services. Normal users invoking root-owned system binaries remain allowed.
pub fn refuse_root_for_addon_service(env: &ServiceEnv) -> anyhow::Result<()> {
    if env.platform == ServicePlatform::Windows {
        return Ok(());
    }
    if env
        .sudo_uid
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        bail!(
            "refusing to manage per-user addon services under sudo (SUDO_UID is set); run as your normal user account without sudo"
        );
    }
    if let Ok(uid) = env.effective_uid()
        && uid == 0
    {
        bail!(
            "refusing to manage per-user addon services as root (euid == 0); run as your normal user account"
        );
    }
    Ok(())
}

/// Verifies that a reserved OS service directory (e.g. `~/Library/LaunchAgents` or
/// `~/.config/systemd/user`), if it already exists, is a real non-symlink user-owned directory.
pub(crate) fn verify_service_dir_not_symlink(dir: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if crate::state::is_symlink_or_reparse_point(&meta) {
                bail!(
                    "refusing service directory '{}': must be a real directory, not a symlink",
                    dir.display()
                );
            }
            if !meta.file_type().is_dir() {
                bail!(
                    "refusing service directory '{}': path is not a directory",
                    dir.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let expected_uid =
                    crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != expected_uid {
                    bail!(
                        "refusing service directory '{}' owned by UID {} (expected {expected_uid})",
                        dir.display(),
                        meta.uid()
                    );
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed inspecting service directory '{}'",
                dir.display()
            )
        }),
    }
}

/// Verifies an addon service `cwd` directory:
/// - Absolute path, UTF-8, zero NUL/control characters, zero `..` components.
/// - Real existing non-symlink directory (`lstat` check on `raw_path` and canonicalized path).
/// - On Unix: owned by current UID or root, NOT group- or world-writable (`(mode & 0o022) == 0`),
///   and every ancestor directory passes `verify_ancestor_dir_policy`.
/// - On Windows: passes `verify_windows_path_and_ancestors_acl(&canon, false)`.
///
/// Returns the canonicalized path (with any Windows `\\?\` verbatim prefix stripped).
pub fn verify_addon_cwd(raw_path: &Path) -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    {
        let my_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        verify_addon_cwd_for_uid(raw_path, my_uid)
    }
    #[cfg(not(unix))]
    {
        verify_addon_cwd_non_unix(raw_path)
    }
}

#[cfg(unix)]
pub(crate) fn verify_addon_cwd_for_uid(
    raw_path: &Path,
    expected_uid: u32,
) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let raw_str = path_to_safe_utf8("addon service cwd", raw_path)?;
    if !raw_path.is_absolute() {
        bail!("refusing non-absolute addon service cwd '{raw_str}'");
    }
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("refusing addon service cwd '{raw_str}': must not contain '..'");
    }

    let raw_lmeta = std::fs::symlink_metadata(raw_path)
        .with_context(|| format!("cannot stat addon service cwd '{}'", raw_path.display()))?;
    if raw_lmeta.file_type().is_symlink() || !raw_lmeta.file_type().is_dir() {
        bail!(
            "refusing addon service cwd '{}': must be a real existing directory (not a symlink)",
            raw_path.display()
        );
    }

    let canon = strip_windows_verbatim_prefix(
        &std::fs::canonicalize(raw_path)
            .with_context(|| format!("cannot resolve addon service cwd '{}'", raw_path.display()))?,
    );
    let _ = path_to_safe_utf8("canonical addon service cwd", &canon)?;
    if !canon.is_absolute() {
        bail!("canonical addon service cwd '{}' is not absolute", canon.display());
    }

    // Open with O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK and inspect fstat metadata to prevent TOCTOU.
    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            crate::state::unix_o_directory()
                | crate::state::unix_o_nofollow()
                | crate::state::unix_o_nonblock(),
        )
        .open(&canon)
        .with_context(|| {
            format!(
                "failed opening addon service cwd '{}' with O_DIRECTORY|O_NOFOLLOW",
                canon.display()
            )
        })?;
    let meta = dir_file.metadata()?;
    let mode = meta.permissions().mode() & 0o7777;
    super::verify_ancestor_dir_policy_for(
        "cwd",
        &canon,
        &canon,
        true,
        meta.file_type().is_dir(),
        false,
        meta.uid(),
        mode,
        expected_uid,
    )?;

    let mut cur = canon.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        let dmeta = std::fs::symlink_metadata(dir).with_context(|| {
            format!(
                "cannot stat ancestor directory '{}' for addon service cwd '{}'",
                dir.display(),
                canon.display()
            )
        })?;
        let dmode = dmeta.permissions().mode() & 0o7777;
        super::verify_ancestor_dir_policy_for(
            "cwd",
            &canon,
            dir,
            false,
            dmeta.file_type().is_dir(),
            dmeta.file_type().is_symlink(),
            dmeta.uid(),
            dmode,
            expected_uid,
        )?;
        cur = dir.parent();
    }

    Ok(canon)
}

#[cfg(not(unix))]
fn verify_addon_cwd_non_unix(raw_path: &Path) -> anyhow::Result<PathBuf> {
    let raw_str = path_to_safe_utf8("addon service cwd", raw_path)?;
    if !raw_path.is_absolute() {
        bail!("refusing non-absolute addon service cwd '{raw_str}'");
    }
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("refusing addon service cwd '{raw_str}': must not contain '..'");
    }
    let raw_lmeta = std::fs::symlink_metadata(raw_path)
        .with_context(|| format!("cannot stat addon service cwd '{}'", raw_path.display()))?;
    if crate::state::is_symlink_or_reparse_point(&raw_lmeta) || !raw_lmeta.file_type().is_dir() {
        bail!(
            "refusing addon service cwd '{}': must be a real existing directory (not a symlink or reparse point)",
            raw_path.display()
        );
    }
    let canon = strip_windows_verbatim_prefix(
        &std::fs::canonicalize(raw_path)
            .with_context(|| format!("cannot resolve addon service cwd '{}'", raw_path.display()))?,
    );
    let _ = path_to_safe_utf8("canonical addon service cwd", &canon)?;
    let lmeta = std::fs::symlink_metadata(&canon)
        .with_context(|| format!("cannot stat canonical addon service cwd '{}'", canon.display()))?;
    if crate::state::is_symlink_or_reparse_point(&lmeta) || !lmeta.file_type().is_dir() {
        bail!(
            "refusing addon service cwd '{}': must be a real existing directory (not a symlink or reparse point)",
            canon.display()
        );
    }
    #[cfg(windows)]
    super::windows_acl::verify_windows_path_and_ancestors_acl(&canon, false)?;
    Ok(canon)
}

/// Validates and canonicalizes an addon service `(name, spec)`:
/// - Valid slug (`validate_addon_service_slug`)
/// - `exec` length `1..=64`, zero NUL/control characters in any arg
/// - `exec[0]` absolute path passing `#4401` `verify_executable_binary` (canonicalized)
/// - `cwd` (when `Some`) verified via [`verify_addon_cwd`] (canonicalized)
pub fn verify_addon_service_spec(
    name: &str,
    spec: &ManagedAddonServiceSpec,
) -> anyhow::Result<VerifiedAddonServiceSpec> {
    validate_addon_service_slug(name)?;
    if spec.exec.is_empty() || spec.exec.len() > MAX_ADDON_EXEC_ARGS {
        bail!(
            "service '{name}': exec must contain 1..={MAX_ADDON_EXEC_ARGS} arguments (got {})",
            spec.exec.len()
        );
    }
    for (idx, arg) in spec.exec.iter().enumerate() {
        validate_no_control_chars(&format!("service '{name}' exec[{idx}]"), arg)?;
        #[cfg(windows)]
        if arg.contains('%') {
            bail!(
                "service '{name}' exec[{idx}] must not contain '%' on Windows (Task Scheduler expands %VAR% references)"
            );
        }
    }
    #[cfg(windows)]
    if let Some(ref raw_cwd) = spec.cwd
        && raw_cwd.contains('%')
    {
        bail!(
            "service '{name}' cwd must not contain '%' on Windows (Task Scheduler expands %VAR% references)"
        );
    }

    let canon_bin = verify_executable_binary(Path::new(&spec.exec[0]))
        .with_context(|| format!("service '{name}' exec[0] failed binary security check"))?;
    let clean_bin = strip_windows_verbatim_prefix(&canon_bin);
    let bin_str = path_to_safe_utf8(&format!("service '{name}' exec[0]"), &clean_bin)?.to_owned();
    #[cfg(windows)]
    if bin_str.contains('%') {
        bail!(
            "service '{name}' canonical exec[0] must not contain '%' on Windows (Task Scheduler expands %VAR% references)"
        );
    }

    let mut verified_exec = Vec::with_capacity(spec.exec.len());
    verified_exec.push(bin_str);
    verified_exec.extend(spec.exec.iter().skip(1).cloned());

    let verified_cwd = match spec.cwd.as_deref() {
        Some(raw_cwd) => {
            validate_no_control_chars(&format!("service '{name}' cwd"), raw_cwd)?;
            let canon_cwd = verify_addon_cwd(Path::new(raw_cwd))
                .with_context(|| format!("service '{name}' cwd failed security check"))?;
            let clean_cwd = strip_windows_verbatim_prefix(&canon_cwd);
            let cwd_str = path_to_safe_utf8(&format!("service '{name}' cwd"), &clean_cwd)?.to_owned();
            #[cfg(windows)]
            if cwd_str.contains('%') {
                bail!(
                    "service '{name}' canonical cwd must not contain '%' on Windows (Task Scheduler expands %VAR% references)"
                );
            }
            Some(cwd_str)
        }
        None => None,
    };

    Ok(VerifiedAddonServiceSpec {
        name: name.to_owned(),
        exec: verified_exec,
        cwd: verified_cwd,
    })
}

/// Resolves the fixed non-secret environment variables injected into macOS and Linux addon units:
/// `(HOGMAN_STATE_DIR, HOGMAN_BIN)`. Never modifies `PATH` (`#6784`).
pub(crate) fn resolve_addon_fixed_env(env: &ServiceEnv) -> anyhow::Result<(String, String)> {
    crate::dev_guard::ensure_not_prod_state_dir(&env.state_dir)?;
    let abs_state = resolve_clean_absolute_path(&env.state_dir)?;
    let state_str = path_to_safe_utf8("HOGMAN_STATE_DIR", &abs_state)?.to_owned();

    let raw_bin = match env.hogman_bin {
        Some(ref p) => p.clone(),
        None => std::env::current_exe()
            .context("cannot determine current hogman executable path for HOGMAN_BIN")?,
    };
    let canon_bin = verify_executable_binary(&raw_bin)
        .context("hogman binary failed #4401 security check for HOGMAN_BIN")?;
    let clean_bin = strip_windows_verbatim_prefix(&canon_bin);
    let bin_str = path_to_safe_utf8("HOGMAN_BIN", &clean_bin)?.to_owned();
    Ok((state_str, bin_str))
}

/// Canonical path to the slug-only managed addon services ledger (`<state_dir>/services.json`).
pub fn services_ledger_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SERVICES_LEDGER_FILENAME)
}

fn validate_ledger_invariants(ledger: &ManagedServicesLedger) -> anyhow::Result<()> {
    if ledger.version != SERVICES_LEDGER_VERSION {
        bail!(
            "unsupported services.json version {} (expected {SERVICES_LEDGER_VERSION})",
            ledger.version
        );
    }
    if ledger.services.len() > MAX_ADDON_SERVICES {
        bail!(
            "services.json contains {} services (maximum allowed is {MAX_ADDON_SERVICES})",
            ledger.services.len()
        );
    }
    for (slug, spec) in &ledger.services {
        validate_addon_service_slug(slug)
            .with_context(|| format!("invalid slug in services.json: {slug:?}"))?;
        if spec.exec.is_empty() || spec.exec.len() > MAX_ADDON_EXEC_ARGS {
            bail!(
                "services.json entry '{slug}': exec must contain 1..={MAX_ADDON_EXEC_ARGS} arguments"
            );
        }
        for (idx, arg) in spec.exec.iter().enumerate() {
            validate_no_control_chars(&format!("services.json '{slug}' exec[{idx}]"), arg)?;
        }
        if let Some(ref cwd) = spec.cwd {
            validate_no_control_chars(&format!("services.json '{slug}' cwd"), cwd)?;
        }
    }
    Ok(())
}

/// Loads `<state_dir>/services.json` safely (`0600`, `O_NOFOLLOW`, `<= 64 KiB`, `version = 1`,
/// `deny_unknown_fields`, slug validation). Returns an empty ledger when the file does not exist.
pub fn load_services_ledger_optional(state_dir: &Path) -> anyhow::Result<ManagedServicesLedger> {
    let path = services_ledger_path(state_dir);
    #[cfg(windows)]
    if std::fs::symlink_metadata(&path).is_ok() {
        super::windows_acl::verify_windows_owner_only_dacl(&path)
            .with_context(|| format!("refusing insecure services ledger '{}'", path.display()))?;
    }
    let Some(raw) =
        crate::state::read_private_file_bounded_readonly(&path, MAX_SERVICES_LEDGER_BYTES)
            .with_context(|| format!("failed reading services ledger '{}'", path.display()))?
    else {
        return Ok(ManagedServicesLedger::empty());
    };
    let ledger: ManagedServicesLedger = serde_json::from_slice(&raw)
        .with_context(|| format!("failed parsing services ledger '{}'", path.display()))?;
    validate_ledger_invariants(&ledger)?;
    Ok(ledger)
}

/// Atomically writes `<state_dir>/services.json` (`0600` on Unix / protected owner-only DACL on
/// Windows, `O_NOFOLLOW`, `<= 64 KiB`).
pub fn save_services_ledger(
    state_dir: &Path,
    ledger: &ManagedServicesLedger,
) -> anyhow::Result<()> {
    crate::dev_guard::ensure_not_prod_state_dir(state_dir)?;
    validate_ledger_invariants(ledger)?;
    let mut bytes = serde_json::to_vec_pretty(ledger)
        .context("failed serializing services.json")?;
    bytes.push(b'\n');
    if bytes.len() > MAX_SERVICES_LEDGER_BYTES {
        bail!(
            "serialized services.json size {} exceeds maximum allowed ({MAX_SERVICES_LEDGER_BYTES} bytes)",
            bytes.len()
        );
    }
    let path = services_ledger_path(state_dir);
    crate::state::atomic_write_private(&path, &bytes)
        .with_context(|| format!("failed writing services ledger '{}'", path.display()))?;
    Ok(())
}
