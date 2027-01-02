//! macOS `launchd` per-user LaunchAgent backend (`~/Library/LaunchAgents`, zero `sudo`).

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

use super::addon::{
    ADDON_LOG_MAX_BYTES, AddonServiceInstallOutcome, AddonServiceStatus,
    AddonServiceUninstallOutcome, ManagedAddonServiceSpec, VerifiedAddonServiceSpec,
    refuse_root_for_addon_service, resolve_addon_fixed_env, validate_addon_service_slug,
    verify_addon_service_spec, verify_service_dir_not_symlink,
};
use super::{
    CommandRunner, ServiceEnv, ServiceInstallOutcome, ServiceInstallRequest, ServiceKind,
    ServicePlatform, ServiceStatus, ServiceUninstallOutcome, atomic_write_verified_file,
    build_service_program_args, path_to_safe_utf8, remove_verified_regular_file,
    resolve_clean_absolute_path, verify_executable_binary, xml_escape_text,
};

const LAUNCHCTL_PATH: &str = "/bin/launchctl";

/// LaunchAgent job label (`network.hogman.daemon` in prod;
/// `network.hogman.dev.daemon` under `--features dev-client`).
pub const fn launchd_label(kind: ServiceKind) -> &'static str {
    if hogman_client_core::dev_guard::IS_DEV_CLIENT {
        match kind {
            ServiceKind::Daemon => "network.hogman.dev.daemon",
        }
    } else {
        match kind {
            ServiceKind::Daemon => "network.hogman.daemon",
        }
    }
}

/// LaunchAgent job label for a managed addon service (`network.hogman.addon.<name>` in prod;
/// `network.hogman.dev.addon.<name>` under `--features dev-client`).
pub fn launchd_addon_label(name: &str) -> anyhow::Result<String> {
    validate_addon_service_slug(name)?;
    if hogman_client_core::dev_guard::IS_DEV_CLIENT {
        Ok(format!("network.hogman.dev.addon.{name}"))
    } else {
        Ok(format!("network.hogman.addon.{name}"))
    }
}

fn launch_agents_dir(env: &ServiceEnv) -> anyhow::Result<PathBuf> {
    if let Some(ref override_dir) = env.service_dir_override {
        Ok(override_dir.clone())
    } else {
        let home = env.home_dir.as_ref().ok_or_else(|| {
            anyhow::anyhow!("cannot determine LaunchAgents directory: HOME is unset")
        })?;
        Ok(home.join("Library").join("LaunchAgents"))
    }
}

/// Resolves the LaunchAgent `.plist` path (`~/Library/LaunchAgents/<label>.plist`).
pub fn plist_path(env: &ServiceEnv, kind: ServiceKind) -> anyhow::Result<PathBuf> {
    Ok(launch_agents_dir(env)?.join(format!("{}.plist", launchd_label(kind))))
}

/// Resolves the LaunchAgent `.plist` path for a managed addon service.
pub fn addon_plist_path(env: &ServiceEnv, name: &str) -> anyhow::Result<PathBuf> {
    let label = launchd_addon_label(name)?;
    Ok(launch_agents_dir(env)?.join(format!("{label}.plist")))
}

/// Resolves the macOS log path (`<state_dir>/logs/addon-<name>.log`) for a managed addon service.
pub fn addon_log_path(state_dir: &Path, name: &str) -> anyhow::Result<PathBuf> {
    validate_addon_service_slug(name)?;
    let abs_state = resolve_clean_absolute_path(state_dir)?;
    Ok(abs_state.join("logs").join(format!("addon-{name}.log")))
}

/// Ensures `<state_dir>/logs/` (`0700`) and `<state_dir>/logs/addon-<name>.log` (`0600`,
/// `O_NOFOLLOW`, rejecting symlinks) exist, truncating the log file above [`ADDON_LOG_MAX_BYTES`]
/// (`10 MiB`) during `hogman apply` and `hogman service start|restart` (logs are not rotated at
/// runtime).
pub fn prepare_addon_log_file(state_dir: &Path, name: &str) -> anyhow::Result<PathBuf> {
    validate_addon_service_slug(name)?;
    let abs_state = resolve_clean_absolute_path(state_dir)?;
    crate::state::ensure_private_dir(&abs_state)?;
    let logs_dir = abs_state.join("logs");
    crate::state::ensure_private_dir(&logs_dir)?;
    let log_path = logs_dir.join(format!("addon-{name}.log"));
    let file = crate::state::open_verified_owner_0600_file(&log_path, true, false)
        .with_context(|| format!("failed preparing addon log file '{}'", log_path.display()))?;
    let meta = file.metadata()?;
    if meta.len() > ADDON_LOG_MAX_BYTES {
        file.set_len(0)?;
        file.sync_all()?;
    }
    Ok(log_path)
}

/// XML-escapes an interpolated plist string after rejecting NUL and ASCII control characters.
pub fn xml_escape_plist_string(label: &str, value: &str) -> anyhow::Result<String> {
    xml_escape_text(label, value)
}

/// Renders a hardened macOS LaunchAgent `.plist` for [`ServiceKind::Daemon`]
/// (`RunAtLoad=true`, `KeepAlive=true`, `Umask=0077`, XML-escaped, control chars rejected).
pub fn render_launchd_plist(kind: ServiceKind, program_args: &[String]) -> anyhow::Result<String> {
    if program_args.is_empty() {
        bail!("LaunchAgent ProgramArguments must not be empty");
    }
    let escaped_label = xml_escape_plist_string("plist label", launchd_label(kind))?;
    let mut args_xml = String::new();
    for (idx, arg) in program_args.iter().enumerate() {
        let escaped = xml_escape_plist_string(&format!("ProgramArguments[{idx}]"), arg)?;
        args_xml.push_str(&format!("        <string>{escaped}</string>\n"));
    }

    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    out.push_str("<plist version=\"1.0\">\n");
    out.push_str("<dict>\n");
    out.push_str("    <key>Label</key>\n");
    out.push_str(&format!("    <string>{escaped_label}</string>\n"));
    out.push_str("    <key>ProgramArguments</key>\n");
    out.push_str("    <array>\n");
    out.push_str(&args_xml);
    out.push_str("    </array>\n");
    out.push_str("    <key>RunAtLoad</key>\n");
    out.push_str("    <true/>\n");
    out.push_str("    <key>KeepAlive</key>\n");
    out.push_str("    <true/>\n");
    out.push_str("    <key>ProcessType</key>\n");
    out.push_str("    <string>Background</string>\n");
    out.push_str("    <key>Umask</key>\n");
    out.push_str("    <integer>63</integer>\n");
    out.push_str("</dict>\n");
    out.push_str("</plist>\n");
    Ok(out)
}

/// Renders a hardened macOS LaunchAgent `.plist` for a managed addon service (`D-129`):
/// - `ProgramArguments` array (never `Program`), XML-escaped
/// - `RunAtLoad=true`, `KeepAlive={SuccessfulExit=false}`, `ThrottleInterval=5`
/// - `ProcessType=Background`, `Umask=63` (`0077`)
/// - Fixed `EnvironmentVariables`: `HOGMAN_BIN` + `HOGMAN_STATE_DIR` (NEVER edits `PATH`)
/// - Optional `WorkingDirectory`
/// - `StandardOutPath` + `StandardErrorPath` -> `<state_dir>/logs/addon-<name>.log`
pub fn render_launchd_addon_plist(
    name: &str,
    program_args: &[String],
    cwd: Option<&str>,
    hogman_state_dir: &str,
    hogman_bin: &str,
    log_path: &str,
) -> anyhow::Result<String> {
    if program_args.is_empty() {
        bail!("LaunchAgent ProgramArguments must not be empty");
    }
    let label = launchd_addon_label(name)?;
    let escaped_label = xml_escape_plist_string("plist label", &label)?;
    let mut args_xml = String::new();
    for (idx, arg) in program_args.iter().enumerate() {
        let escaped = xml_escape_plist_string(&format!("ProgramArguments[{idx}]"), arg)?;
        args_xml.push_str(&format!("        <string>{escaped}</string>\n"));
    }
    let escaped_state_dir =
        xml_escape_plist_string("EnvironmentVariables[HOGMAN_STATE_DIR]", hogman_state_dir)?;
    let escaped_hogman_bin =
        xml_escape_plist_string("EnvironmentVariables[HOGMAN_BIN]", hogman_bin)?;
    let escaped_log_path = xml_escape_plist_string("StandardOutPath", log_path)?;
    let escaped_cwd = match cwd {
        Some(dir) => Some(xml_escape_plist_string("WorkingDirectory", dir)?),
        None => None,
    };

    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    out.push_str("<plist version=\"1.0\">\n");
    out.push_str("<dict>\n");
    out.push_str("    <key>Label</key>\n");
    out.push_str(&format!("    <string>{escaped_label}</string>\n"));
    out.push_str("    <key>ProgramArguments</key>\n");
    out.push_str("    <array>\n");
    out.push_str(&args_xml);
    out.push_str("    </array>\n");
    if let Some(cwd_xml) = escaped_cwd {
        out.push_str("    <key>WorkingDirectory</key>\n");
        out.push_str(&format!("    <string>{cwd_xml}</string>\n"));
    }
    out.push_str("    <key>EnvironmentVariables</key>\n");
    out.push_str("    <dict>\n");
    out.push_str("        <key>HOGMAN_BIN</key>\n");
    out.push_str(&format!("        <string>{escaped_hogman_bin}</string>\n"));
    out.push_str("        <key>HOGMAN_STATE_DIR</key>\n");
    out.push_str(&format!("        <string>{escaped_state_dir}</string>\n"));
    out.push_str("    </dict>\n");
    out.push_str("    <key>RunAtLoad</key>\n");
    out.push_str("    <true/>\n");
    out.push_str("    <key>KeepAlive</key>\n");
    out.push_str("    <dict>\n");
    out.push_str("        <key>SuccessfulExit</key>\n");
    out.push_str("        <false/>\n");
    out.push_str("    </dict>\n");
    out.push_str("    <key>ThrottleInterval</key>\n");
    out.push_str("    <integer>5</integer>\n");
    out.push_str("    <key>ProcessType</key>\n");
    out.push_str("    <string>Background</string>\n");
    out.push_str("    <key>Umask</key>\n");
    out.push_str("    <integer>63</integer>\n");
    out.push_str("    <key>StandardOutPath</key>\n");
    out.push_str(&format!("    <string>{escaped_log_path}</string>\n"));
    out.push_str("    <key>StandardErrorPath</key>\n");
    out.push_str(&format!("    <string>{escaped_log_path}</string>\n"));
    out.push_str("</dict>\n");
    out.push_str("</plist>\n");
    Ok(out)
}

fn domain_target(env: &ServiceEnv) -> anyhow::Result<String> {
    let uid = env.effective_uid()?;
    Ok(format!("gui/{uid}"))
}

fn service_target(env: &ServiceEnv, kind: ServiceKind) -> anyhow::Result<String> {
    let uid = env.effective_uid()?;
    Ok(format!("gui/{uid}/{}", launchd_label(kind)))
}

fn run_launchctl(runner: &dyn CommandRunner, args: &[String]) -> anyhow::Result<super::CmdOutput> {
    runner
        .run(LAUNCHCTL_PATH, args)
        .with_context(|| format!("failed executing {LAUNCHCTL_PATH} {}", args.join(" ")))
}

fn is_not_loaded_error(out: &super::CmdOutput) -> bool {
    let combined = format!("{} {}", out.stdout, out.stderr).to_ascii_lowercase();
    combined.contains("could not find service")
        || combined.contains("no such process")
        || combined.contains("service not found")
        || matches!(out.exit_code, Some(3 | 113))
}

/// Parses `launchctl print gui/<uid>/<label>` output into `(running, pid)`.
pub fn parse_launchctl_print(stdout: &str) -> (bool, Option<u32>) {
    let mut running = false;
    let mut pid = None;
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("state =") {
            if rest.trim().eq_ignore_ascii_case("running") {
                running = true;
            }
        } else if let Some(rest) = line.strip_prefix("pid =")
            && let Ok(parsed) = rest.trim().parse::<u32>()
            && parsed > 0
        {
            pid = Some(parsed);
            running = true;
        }
    }
    (running, pid)
}

pub(super) fn install(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    req: &ServiceInstallRequest,
) -> anyhow::Result<ServiceInstallOutcome> {
    let verified_bin = verify_executable_binary(&req.binary_path)?;
    let program_args = build_service_program_args(env, req, &verified_bin)?;
    let label = launchd_label(req.kind);
    let plist = render_launchd_plist(req.kind, &program_args)?;
    let path = plist_path(env, req.kind)?;
    let path_str = path_to_safe_utf8("launchd plist", &path)?.to_owned();

    atomic_write_verified_file(&path, plist.as_bytes(), 0o600, 0o700)?;

    let domain = domain_target(env)?;
    let target = service_target(env, req.kind)?;

    // Unload any previously loaded copy so `bootstrap` applies the new plist atomically.
    let _ = run_launchctl(runner, &["bootout".to_owned(), target.clone()]);

    let boot = run_launchctl(
        runner,
        &["bootstrap".to_owned(), domain.clone(), path_str.clone()],
    )?;
    if !boot.success {
        // Fallback: if launchd still had a cached handle, try bootout by plist path + retry once.
        let _ = run_launchctl(
            runner,
            &["bootout".to_owned(), domain.clone(), path_str.clone()],
        );
        let retry = run_launchctl(runner, &["bootstrap".to_owned(), domain, path_str.clone()])?;
        if !retry.success {
            bail!(
                "launchctl bootstrap failed for {label} ({path_str}): {}",
                retry.stderr.trim()
            );
        }
    }

    Ok(ServiceInstallOutcome::Installed {
        kind: req.kind,
        platform: ServicePlatform::Launchd,
        label: label.to_owned(),
        unit_path: path_str,
        wants_symlink_path: None,
        binary_path: verified_bin.display().to_string(),
        started: true,
        note: None,
    })
}

pub(super) fn status(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceStatus> {
    let label = launchd_label(kind).to_owned();
    let path = plist_path(env, kind)?;
    let installed = std::fs::symlink_metadata(&path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());
    let target = service_target(env, kind)?;
    let out = run_launchctl(runner, &["print".to_owned(), target])?;

    let (running, pid, enabled, detail) = if out.success {
        let (is_running, parsed_pid) = parse_launchctl_print(&out.stdout);
        let detail = if is_running {
            match parsed_pid {
                Some(p) => format!("loaded and running (pid {p})"),
                None => "loaded and running".to_owned(),
            }
        } else {
            "loaded (not currently running)".to_owned()
        };
        (is_running, parsed_pid, true, detail)
    } else if installed {
        (false, None, false, "installed (not loaded)".to_owned())
    } else {
        (false, None, false, "not installed".to_owned())
    };

    Ok(ServiceStatus {
        kind,
        platform: ServicePlatform::Launchd,
        label,
        unit_path: path.display().to_string(),
        installed,
        running,
        enabled,
        pid,
        detail,
    })
}

pub(super) fn start(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    let label = launchd_label(kind);
    let path = plist_path(env, kind)?;
    if !std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        bail!(
            "LaunchAgent {} is not installed ({}); run `hogman service install` first",
            label,
            path.display(),
        );
    }
    let path_str = path_to_safe_utf8("launchd plist", &path)?.to_owned();
    let domain = domain_target(env)?;
    let target = service_target(env, kind)?;

    let loaded = run_launchctl(runner, &["print".to_owned(), target.clone()])?.success;
    let out = if loaded {
        run_launchctl(runner, &["kickstart".to_owned(), "-k".to_owned(), target])?
    } else {
        run_launchctl(runner, &["bootstrap".to_owned(), domain, path_str])?
    };
    if !out.success {
        bail!("failed starting LaunchAgent {label}: {}", out.stderr.trim());
    }
    Ok(format!("Started LaunchAgent {label}."))
}

pub(super) fn stop(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    let label = launchd_label(kind);
    let path = plist_path(env, kind)?;
    let target = service_target(env, kind)?;
    let out = run_launchctl(runner, &["bootout".to_owned(), target])?;
    if out.success || is_not_loaded_error(&out) {
        return Ok(format!("Stopped LaunchAgent {label}."));
    }
    if path.is_file() {
        let domain = domain_target(env)?;
        let path_str = path_to_safe_utf8("launchd plist", &path)?.to_owned();
        let fallback = run_launchctl(runner, &["bootout".to_owned(), domain, path_str])?;
        if fallback.success || is_not_loaded_error(&fallback) {
            return Ok(format!("Stopped LaunchAgent {label}."));
        }
    }
    bail!("failed stopping LaunchAgent {label}: {}", out.stderr.trim())
}

pub(super) fn restart(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    start(env, runner, kind).map(|_| format!("Restarted LaunchAgent {}.", launchd_label(kind)))
}

pub(super) fn uninstall(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceUninstallOutcome> {
    let label = launchd_label(kind).to_owned();
    let path = plist_path(env, kind)?;
    let target = service_target(env, kind)?;

    let bootout = run_launchctl(runner, &["bootout".to_owned(), target])?;
    if !bootout.success
        && !is_not_loaded_error(&bootout)
        && path.is_file()
        && let Ok(domain) = domain_target(env)
        && let Ok(path_str) = path_to_safe_utf8("launchd plist", &path)
    {
        let _ = run_launchctl(runner, &["bootout".to_owned(), domain, path_str.to_owned()]);
    }

    let removed = remove_verified_regular_file(&path)?;
    let detail = if removed {
        format!("unloaded and removed {}", path.display())
    } else {
        format!("already absent ({})", path.display())
    };
    Ok(ServiceUninstallOutcome {
        kind,
        platform: ServicePlatform::Launchd,
        label,
        unit_path: path.display().to_string(),
        removed,
        detail,
        warnings: Vec::new(),
    })
}

fn addon_service_target(env: &ServiceEnv, label: &str) -> anyhow::Result<String> {
    let uid = env.effective_uid()?;
    Ok(format!("gui/{uid}/{label}"))
}

pub(super) fn validate_addon_platform(
    env: &ServiceEnv,
    verified: &VerifiedAddonServiceSpec,
) -> anyhow::Result<()> {
    refuse_root_for_addon_service(env)?;
    let dir = launch_agents_dir(env)?;
    verify_service_dir_not_symlink(&dir)?;
    let (state_dir_env, hogman_bin_env) = resolve_addon_fixed_env(env)?;
    let log_path = addon_log_path(&env.state_dir, &verified.name)?;
    let log_str = path_to_safe_utf8("addon log path", &log_path)?;
    let _ = render_launchd_addon_plist(
        &verified.name,
        &verified.exec,
        verified.cwd.as_deref(),
        &state_dir_env,
        &hogman_bin_env,
        log_str,
    )?;
    Ok(())
}

pub(super) fn install_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
    spec: &ManagedAddonServiceSpec,
) -> anyhow::Result<AddonServiceInstallOutcome> {
    refuse_root_for_addon_service(env)?;
    let verified = verify_addon_service_spec(name, spec)?;
    let (state_dir_env, hogman_bin_env) = resolve_addon_fixed_env(env)?;

    let dir = launch_agents_dir(env)?;
    verify_service_dir_not_symlink(&dir)?;
    let label = launchd_addon_label(name)?;
    let path = dir.join(format!("{label}.plist"));
    let path_str = path_to_safe_utf8("launchd addon plist", &path)?.to_owned();

    let log_path = prepare_addon_log_file(&env.state_dir, name)?;
    let log_str = path_to_safe_utf8("addon log path", &log_path)?.to_owned();

    let plist = render_launchd_addon_plist(
        name,
        &verified.exec,
        verified.cwd.as_deref(),
        &state_dir_env,
        &hogman_bin_env,
        &log_str,
    )?;
    atomic_write_verified_file(&path, plist.as_bytes(), 0o600, 0o700)?;

    let domain = domain_target(env)?;
    let target = addon_service_target(env, &label)?;

    let _ = run_launchctl(runner, &["bootout".to_owned(), target]);
    let boot = run_launchctl(
        runner,
        &["bootstrap".to_owned(), domain.clone(), path_str.clone()],
    )?;
    if !boot.success {
        let _ = run_launchctl(
            runner,
            &["bootout".to_owned(), domain.clone(), path_str.clone()],
        );
        let retry = run_launchctl(runner, &["bootstrap".to_owned(), domain, path_str.clone()])?;
        if !retry.success {
            bail!(
                "launchctl bootstrap failed for {label} ({path_str}): {}",
                retry.stderr.trim()
            );
        }
    }

    Ok(AddonServiceInstallOutcome::Installed {
        name: verified.name,
        platform: ServicePlatform::Launchd,
        label,
        unit_path: path_str,
        wants_symlink_path: None,
        log_path: Some(log_str),
        exec: verified.exec,
        cwd: verified.cwd,
        started: true,
        note: None,
    })
}

pub(super) fn status_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<AddonServiceStatus> {
    refuse_root_for_addon_service(env)?;
    let label = launchd_addon_label(name)?;
    let dir = launch_agents_dir(env)?;
    verify_service_dir_not_symlink(&dir)?;
    let path = dir.join(format!("{label}.plist"));
    let log_path = addon_log_path(&env.state_dir, name)?.display().to_string();

    let installed = std::fs::symlink_metadata(&path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());
    let target = addon_service_target(env, &label)?;
    let out = run_launchctl(runner, &["print".to_owned(), target])?;

    let (running, pid, enabled, detail) = if out.success {
        let (is_running, parsed_pid) = parse_launchctl_print(&out.stdout);
        let detail = if is_running {
            match parsed_pid {
                Some(p) => format!("loaded and running (pid {p})"),
                None => "loaded and running".to_owned(),
            }
        } else {
            "loaded (not currently running)".to_owned()
        };
        (is_running, parsed_pid, true, detail)
    } else if installed {
        (false, None, false, "installed (not loaded)".to_owned())
    } else {
        (false, None, false, "not installed".to_owned())
    };

    Ok(AddonServiceStatus {
        name: name.to_owned(),
        platform: ServicePlatform::Launchd,
        label,
        unit_path: path.display().to_string(),
        log_path: Some(log_path),
        installed,
        running,
        enabled,
        pid,
        detail,
    })
}

pub(super) fn start_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    refuse_root_for_addon_service(env)?;
    let label = launchd_addon_label(name)?;
    let dir = launch_agents_dir(env)?;
    verify_service_dir_not_symlink(&dir)?;
    let path = dir.join(format!("{label}.plist"));
    if !std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        bail!(
            "LaunchAgent {label} is not installed ({}); configure [services.{name}] in hogman.toml and run `hogman apply`",
            path.display(),
        );
    }
    let _ = prepare_addon_log_file(&env.state_dir, name)?;
    let path_str = path_to_safe_utf8("launchd addon plist", &path)?.to_owned();
    let domain = domain_target(env)?;
    let target = addon_service_target(env, &label)?;

    let loaded = run_launchctl(runner, &["print".to_owned(), target.clone()])?.success;
    let out = if loaded {
        run_launchctl(runner, &["kickstart".to_owned(), "-k".to_owned(), target])?
    } else {
        run_launchctl(runner, &["bootstrap".to_owned(), domain, path_str])?
    };
    if !out.success {
        bail!("failed starting LaunchAgent {label}: {}", out.stderr.trim());
    }
    Ok(format!("Started LaunchAgent {label}."))
}

pub(super) fn stop_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    refuse_root_for_addon_service(env)?;
    let label = launchd_addon_label(name)?;
    let dir = launch_agents_dir(env)?;
    verify_service_dir_not_symlink(&dir)?;
    let path = dir.join(format!("{label}.plist"));
    let target = addon_service_target(env, &label)?;
    let out = run_launchctl(runner, &["bootout".to_owned(), target])?;
    if out.success || is_not_loaded_error(&out) {
        return Ok(format!("Stopped LaunchAgent {label}."));
    }
    if std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        let domain = domain_target(env)?;
        let path_str = path_to_safe_utf8("launchd addon plist", &path)?.to_owned();
        let fallback = run_launchctl(runner, &["bootout".to_owned(), domain, path_str])?;
        if fallback.success || is_not_loaded_error(&fallback) {
            return Ok(format!("Stopped LaunchAgent {label}."));
        }
    }
    bail!("failed stopping LaunchAgent {label}: {}", out.stderr.trim())
}

pub(super) fn restart_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    let label = launchd_addon_label(name)?;
    start_addon(env, runner, name).map(|_| format!("Restarted LaunchAgent {label}."))
}

pub(super) fn uninstall_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<AddonServiceUninstallOutcome> {
    refuse_root_for_addon_service(env)?;
    let label = launchd_addon_label(name)?;
    let dir = launch_agents_dir(env)?;
    verify_service_dir_not_symlink(&dir)?;
    let path = dir.join(format!("{label}.plist"));
    let target = addon_service_target(env, &label)?;

    let bootout = run_launchctl(runner, &["bootout".to_owned(), target])?;
    if !bootout.success
        && !is_not_loaded_error(&bootout)
        && std::fs::symlink_metadata(&path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        && let Ok(domain) = domain_target(env)
        && let Ok(path_str) = path_to_safe_utf8("launchd addon plist", &path)
    {
        let _ = run_launchctl(runner, &["bootout".to_owned(), domain, path_str.to_owned()]);
    }

    let removed = remove_verified_regular_file(&path)?;
    let detail = if removed {
        format!("unloaded and removed {}", path.display())
    } else {
        format!("already absent ({})", path.display())
    };
    Ok(AddonServiceUninstallOutcome {
        name: name.to_owned(),
        platform: ServicePlatform::Launchd,
        label,
        unit_path: path.display().to_string(),
        removed,
        detail,
        warnings: Vec::new(),
    })
}
