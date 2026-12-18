//! macOS `launchd` per-user LaunchAgent backend (`~/Library/LaunchAgents`, zero `sudo`).

use std::path::PathBuf;

use anyhow::{Context, bail};

use super::{
    CommandRunner, ServiceEnv, ServiceInstallOutcome, ServiceInstallRequest, ServiceKind,
    ServicePlatform, ServiceStatus, ServiceUninstallOutcome, atomic_write_verified_file,
    build_service_program_args, path_to_safe_utf8, remove_verified_regular_file,
    validate_no_control_chars, verify_executable_binary,
};

const LAUNCHCTL_PATH: &str = "/bin/launchctl";

/// LaunchAgent job label (`network.hogman.daemon` or `network.hogman.hostd`).
pub const fn launchd_label(kind: ServiceKind) -> &'static str {
    match kind {
        ServiceKind::Daemon => "network.hogman.daemon",
        ServiceKind::Hostd => "network.hogman.hostd",
    }
}

/// Resolves the LaunchAgent `.plist` path (`~/Library/LaunchAgents/<label>.plist`).
pub fn plist_path(env: &ServiceEnv, kind: ServiceKind) -> anyhow::Result<PathBuf> {
    let dir = if let Some(ref override_dir) = env.service_dir_override {
        override_dir.clone()
    } else {
        let home = env.home_dir.as_ref().ok_or_else(|| {
            anyhow::anyhow!("cannot determine LaunchAgents directory: HOME is unset")
        })?;
        home.join("Library").join("LaunchAgents")
    };
    Ok(dir.join(format!("{}.plist", launchd_label(kind))))
}

/// XML-escapes an interpolated plist string after rejecting NUL and ASCII control characters.
pub fn xml_escape_plist_string(label: &str, value: &str) -> anyhow::Result<String> {
    validate_no_control_chars(label, value)?;
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Renders a hardened macOS LaunchAgent `.plist` (`Umask=0077`, XML-escaped, control chars
/// rejected):
/// - [`ServiceKind::Daemon`]: `RunAtLoad=true` and `KeepAlive=true`.
/// - [`ServiceKind::Hostd`]: `KeepAlive.PathState.<abs_hostd_json>=true` (instead of unconditional
///   `KeepAlive=true`) so `hogman-hostd` does not crash-loop before owner approval creates
///   `hostd.json`, and starts automatically once `hostd.json` exists.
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
    match kind {
        ServiceKind::Daemon => {
            out.push_str("    <key>RunAtLoad</key>\n");
            out.push_str("    <true/>\n");
            out.push_str("    <key>KeepAlive</key>\n");
            out.push_str("    <true/>\n");
        }
        ServiceKind::Hostd => {
            let cfg_path = program_args
                .windows(2)
                .find(|pair| pair[0] == "--config")
                .map(|pair| pair[1].as_str())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Hostd LaunchAgent ProgramArguments must contain '--config <abs_hostd_json>'"
                    )
                })?;
            let escaped_cfg = xml_escape_plist_string("KeepAlive.PathState", cfg_path)?;
            out.push_str("    <key>KeepAlive</key>\n");
            out.push_str("    <dict>\n");
            out.push_str("        <key>PathState</key>\n");
            out.push_str("        <dict>\n");
            out.push_str(&format!("            <key>{escaped_cfg}</key>\n"));
            out.push_str("            <true/>\n");
            out.push_str("        </dict>\n");
            out.push_str("    </dict>\n");
        }
    }
    out.push_str("    <key>ProcessType</key>\n");
    out.push_str("    <string>Background</string>\n");
    out.push_str("    <key>Umask</key>\n");
    out.push_str("    <integer>63</integer>\n");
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
        let retry = run_launchctl(
            runner,
            &["bootstrap".to_owned(), domain, path_str.clone()],
        )?;
        if !retry.success {
            bail!(
                "launchctl bootstrap failed for {label} ({path_str}): {}",
                retry.stderr.trim()
            );
        }
    }

    let (started, note) = if req.kind == ServiceKind::Hostd {
        let cfg_path = req
            .hostd_config
            .clone()
            .unwrap_or_else(|| env.state_dir.join("hostd.json"));
        let cfg_exists = cfg_path.exists();
        let note = if !cfg_exists {
            Some(format!(
                "hostd config {} does not exist yet; run `hogman hostd init-config` once approved",
                cfg_path.display()
            ))
        } else {
            None
        };
        (cfg_exists, note)
    } else {
        (true, None)
    };

    Ok(ServiceInstallOutcome::Installed {
        kind: req.kind,
        platform: ServicePlatform::Launchd,
        label: label.to_owned(),
        unit_path: path_str,
        wants_symlink_path: None,
        binary_path: verified_bin.display().to_string(),
        started,
        note,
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
            "LaunchAgent {} is not installed ({}); run `hogman service install{}` first",
            label,
            path.display(),
            if kind == ServiceKind::Hostd {
                " --hostd"
            } else {
                ""
            }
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
        let _ = run_launchctl(
            runner,
            &["bootout".to_owned(), domain, path_str.to_owned()],
        );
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
