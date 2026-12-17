//! Linux `systemd --user` per-user service backend (`~/.config/systemd/user`, zero `sudo`,
//! quiet skip when no user systemd session bus is available).

use std::io;
use std::path::PathBuf;

use anyhow::{Context, bail};

use super::{
    CmdOutput, CommandRunner, ServiceEnv, ServiceInstallOutcome, ServiceInstallRequest,
    ServiceKind, ServicePlatform, ServiceStatus, ServiceUninstallOutcome,
    atomic_write_verified_file, build_service_program_args, remove_verified_regular_file,
    validate_no_control_chars, verify_executable_binary,
};

const SYSTEMCTL_PROGRAM: &str = "systemctl";

/// Linux systemd user unit filename (`hogman-daemon.service` or `hogman-hostd.service`).
pub const fn systemd_unit_name(kind: ServiceKind) -> &'static str {
    match kind {
        ServiceKind::Daemon => "hogman-daemon.service",
        ServiceKind::Hostd => "hogman-hostd.service",
    }
}

/// Resolves the systemd user unit path (`~/.config/systemd/user/<unit>`).
pub fn unit_path(env: &ServiceEnv, kind: ServiceKind) -> anyhow::Result<PathBuf> {
    let dir = if let Some(ref override_dir) = env.service_dir_override {
        override_dir.clone()
    } else if let Some(ref xdg) = env.xdg_config_home {
        xdg.join("systemd").join("user")
    } else {
        let home = env.home_dir.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "cannot determine systemd user unit directory: neither XDG_CONFIG_HOME nor HOME is set"
            )
        })?;
        home.join(".config").join("systemd").join("user")
    };
    Ok(dir.join(systemd_unit_name(kind)))
}

/// Escapes one `ExecStart` argument according to `systemd.syntax(7)`, rejecting control chars
/// (`\r`, `\n`, `\0`, `< 0x20`, `0x7f`) and escaping `%` specifiers (`%%`) and `$` env expansion (`$$`).
pub fn escape_systemd_arg(label: &str, arg: &str) -> anyhow::Result<String> {
    validate_no_control_chars(label, arg)?;
    let needs_quotes = arg.is_empty()
        || arg.bytes().any(|b| {
            !(b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'/' | b':' | b'@' | b'+' | b'-'))
        });
    if !needs_quotes {
        return Ok(arg.to_owned());
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// Renders a hardened `systemd --user` unit (`UMask=0077`, `NoNewPrivileges=yes`,
/// `PrivateTmp=yes`, `Restart=on-failure`, `RestartSec=5`).
pub fn render_systemd_unit(kind: ServiceKind, program_args: &[String]) -> anyhow::Result<String> {
    if program_args.is_empty() {
        bail!("systemd ExecStart arguments must not be empty");
    }
    let mut escaped_parts = Vec::with_capacity(program_args.len());
    for (idx, arg) in program_args.iter().enumerate() {
        escaped_parts.push(escape_systemd_arg(&format!("ExecStart[{idx}]"), arg)?);
    }
    let exec_start = escaped_parts.join(" ");
    let desc = kind.description();

    Ok(format!(
        "[Unit]\n\
         Description={desc}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SystemdAvailability {
    Available,
    Unavailable(String),
}

fn run_systemctl(runner: &dyn CommandRunner, args: &[&str]) -> io::Result<CmdOutput> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    runner.run(SYSTEMCTL_PROGRAM, &owned)
}

fn check_systemd_user_available(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
) -> SystemdAvailability {
    if env.xdg_runtime_dir.is_none() {
        match run_systemctl(runner, &["--user", "show-environment"]) {
            Ok(out) if out.success => return SystemdAvailability::Available,
            Ok(out) => {
                let msg = out.stderr.trim();
                let reason = if msg.is_empty() {
                    "XDG_RUNTIME_DIR is unset and user systemd bus is unreachable".to_owned()
                } else {
                    format!("XDG_RUNTIME_DIR is unset ({msg})")
                };
                return SystemdAvailability::Unavailable(reason);
            }
            Err(err) => {
                return SystemdAvailability::Unavailable(format!(
                    "systemctl is unavailable ({err})"
                ));
            }
        }
    }

    match run_systemctl(runner, &["--user", "show-environment"]) {
        Ok(out) if out.success => SystemdAvailability::Available,
        Ok(out) => {
            let msg = out.stderr.trim();
            let reason = if msg.is_empty() {
                "systemd --user bus is not active".to_owned()
            } else {
                msg.to_owned()
            };
            SystemdAvailability::Unavailable(reason)
        }
        Err(err) => SystemdAvailability::Unavailable(format!("systemctl is unavailable ({err})")),
    }
}

fn unavailable_hint(kind: ServiceKind) -> String {
    format!(
        "systemd --user is not available here; run '{}' in the foreground when needed.",
        kind.foreground_command()
    )
}

/// Parses `systemctl --user show --property=ActiveState,UnitFileState,MainPID --value <unit>`.
pub fn parse_systemd_show_values(stdout: &str) -> (bool, bool, Option<u32>, String) {
    let mut lines = stdout.lines().map(str::trim);
    let active_state = lines.next().unwrap_or("");
    let unit_file_state = lines.next().unwrap_or("");
    let main_pid_raw = lines.next().unwrap_or("");

    let running = active_state.eq_ignore_ascii_case("active");
    let enabled = unit_file_state.eq_ignore_ascii_case("enabled");
    let pid = main_pid_raw.parse::<u32>().ok().filter(|&p| p > 0);
    let detail = if running {
        match pid {
            Some(p) => format!("active (pid {p}, {unit_file_state})"),
            None => format!("active ({unit_file_state})"),
        }
    } else if active_state.is_empty() {
        "inactive".to_owned()
    } else if unit_file_state.is_empty() {
        active_state.to_owned()
    } else {
        format!("{active_state} ({unit_file_state})")
    };
    (running, enabled, pid, detail)
}

pub(super) fn install(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    req: &ServiceInstallRequest,
) -> anyhow::Result<ServiceInstallOutcome> {
    // Always enforce #4401 binary ownership & permission rules first, even on headless hosts.
    let verified_bin = verify_executable_binary(&req.binary_path)?;

    if let SystemdAvailability::Unavailable(reason) = check_systemd_user_available(env, runner) {
        return Ok(ServiceInstallOutcome::Skipped {
            kind: req.kind,
            platform: ServicePlatform::Systemd,
            reason,
            hint: unavailable_hint(req.kind),
        });
    }

    let program_args = build_service_program_args(env, req, &verified_bin)?;
    let unit_contents = render_systemd_unit(req.kind, &program_args)?;
    let path = unit_path(env, req.kind)?;
    let unit_name = systemd_unit_name(req.kind);

    atomic_write_verified_file(&path, unit_contents.as_bytes(), 0o644, 0o755)?;

    let reload = run_systemctl(runner, &["--user", "daemon-reload"])
        .context("failed executing `systemctl --user daemon-reload`")?;
    if !reload.success {
        bail!(
            "systemctl --user daemon-reload failed: {}",
            reload.stderr.trim()
        );
    }

    let enable = run_systemctl(runner, &["--user", "enable", "--now", unit_name])
        .with_context(|| format!("failed executing `systemctl --user enable --now {unit_name}`"))?;
    if !enable.success {
        bail!(
            "systemctl --user enable --now {unit_name} failed: {}",
            enable.stderr.trim()
        );
    }

    let note = if req.kind == ServiceKind::Hostd {
        let cfg_path = req
            .hostd_config
            .clone()
            .unwrap_or_else(|| env.state_dir.join("hostd.json"));
        if !cfg_path.exists() {
            Some(format!(
                "hostd config {} does not exist yet; run `hogman hostd init-config` once approved",
                cfg_path.display()
            ))
        } else {
            None
        }
    } else {
        None
    };

    Ok(ServiceInstallOutcome::Installed {
        kind: req.kind,
        platform: ServicePlatform::Systemd,
        label: unit_name.to_owned(),
        unit_path: path.display().to_string(),
        binary_path: verified_bin.display().to_string(),
        started: true,
        note,
    })
}

pub(super) fn status(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceStatus> {
    let unit_name = systemd_unit_name(kind);
    let path = unit_path(env, kind)?;
    let installed = std::fs::symlink_metadata(&path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());

    if let SystemdAvailability::Unavailable(_) = check_systemd_user_available(env, runner) {
        return Ok(ServiceStatus {
            kind,
            platform: ServicePlatform::Systemd,
            label: unit_name.to_owned(),
            unit_path: path.display().to_string(),
            installed,
            running: false,
            enabled: false,
            pid: None,
            detail: unavailable_hint(kind),
        });
    }

    if !installed {
        return Ok(ServiceStatus {
            kind,
            platform: ServicePlatform::Systemd,
            label: unit_name.to_owned(),
            unit_path: path.display().to_string(),
            installed: false,
            running: false,
            enabled: false,
            pid: None,
            detail: "not installed".to_owned(),
        });
    }

    let show = run_systemctl(
        runner,
        &[
            "--user",
            "show",
            "--property=ActiveState,UnitFileState,MainPID",
            "--value",
            unit_name,
        ],
    )
    .with_context(|| format!("failed executing `systemctl --user show {unit_name}`"))?;

    let (running, enabled, pid, detail) = if show.success {
        parse_systemd_show_values(&show.stdout)
    } else {
        (false, false, None, "installed (status unavailable)".to_owned())
    };

    Ok(ServiceStatus {
        kind,
        platform: ServicePlatform::Systemd,
        label: unit_name.to_owned(),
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
    if let SystemdAvailability::Unavailable(_) = check_systemd_user_available(env, runner) {
        bail!("{}", unavailable_hint(kind));
    }
    let unit_name = systemd_unit_name(kind);
    let path = unit_path(env, kind)?;
    if !std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        bail!(
            "systemd unit {} is not installed ({}); run `hogman service install{}` first",
            unit_name,
            path.display(),
            if kind == ServiceKind::Hostd {
                " --hostd"
            } else {
                ""
            }
        );
    }
    let out = run_systemctl(runner, &["--user", "start", unit_name])?;
    if !out.success {
        bail!("systemctl --user start {unit_name} failed: {}", out.stderr.trim());
    }
    Ok(format!("Started systemd user service {unit_name}."))
}

pub(super) fn stop(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    if let SystemdAvailability::Unavailable(_) = check_systemd_user_available(env, runner) {
        bail!("{}", unavailable_hint(kind));
    }
    let unit_name = systemd_unit_name(kind);
    let out = run_systemctl(runner, &["--user", "stop", unit_name])?;
    if !out.success {
        bail!("systemctl --user stop {unit_name} failed: {}", out.stderr.trim());
    }
    Ok(format!("Stopped systemd user service {unit_name}."))
}

pub(super) fn restart(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    if let SystemdAvailability::Unavailable(_) = check_systemd_user_available(env, runner) {
        bail!("{}", unavailable_hint(kind));
    }
    let unit_name = systemd_unit_name(kind);
    let path = unit_path(env, kind)?;
    if !std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        bail!(
            "systemd unit {} is not installed ({}); run `hogman service install{}` first",
            unit_name,
            path.display(),
            if kind == ServiceKind::Hostd {
                " --hostd"
            } else {
                ""
            }
        );
    }
    let out = run_systemctl(runner, &["--user", "restart", unit_name])?;
    if !out.success {
        bail!(
            "systemctl --user restart {unit_name} failed: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Restarted systemd user service {unit_name}."))
}

pub(super) fn uninstall(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceUninstallOutcome> {
    let unit_name = systemd_unit_name(kind);
    let path = unit_path(env, kind)?;
    let systemd_ok =
        matches!(check_systemd_user_available(env, runner), SystemdAvailability::Available);

    if systemd_ok {
        let _ = run_systemctl(runner, &["--user", "disable", "--now", unit_name]);
    }
    let removed = remove_verified_regular_file(&path)?;
    if systemd_ok {
        let _ = run_systemctl(runner, &["--user", "daemon-reload"]);
    }

    let detail = if removed {
        format!("disabled and removed {}", path.display())
    } else {
        format!("already absent ({})", path.display())
    };
    Ok(ServiceUninstallOutcome {
        kind,
        platform: ServicePlatform::Systemd,
        label: unit_name.to_owned(),
        unit_path: path.display().to_string(),
        removed,
        detail,
    })
}
