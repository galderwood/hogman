//! Windows per-user Scheduled Task backend (`schtasks.exe`, `ONLOGON`, zero UAC elevation,
//! pure argv arrays — NEVER `cmd /c`).

use anyhow::{Context, bail};

use super::{
    CmdOutput, CommandRunner, ServiceEnv, ServiceInstallOutcome, ServiceInstallRequest,
    ServiceKind, ServicePlatform, ServiceStatus, ServiceUninstallOutcome,
    UNIFIED_HOSTD_SERVICE_ERROR, build_service_program_args, strip_windows_verbatim_prefix_str,
    validate_no_control_chars, verify_executable_binary,
};

const SCHTASKS_PROGRAM: &str = "schtasks.exe";

/// Windows per-user Scheduled Task name (`\Hogman{Daemon,Hostd}` in prod;
/// `\HogmanDev{Daemon,Hostd}` under `--features dev-client`).
pub const fn windows_task_name(kind: ServiceKind) -> &'static str {
    #[cfg(not(feature = "dev-client"))]
    {
        match kind {
            ServiceKind::Daemon => r"\HogmanDaemon",
            ServiceKind::Hostd => r"\HogmanHostd",
        }
    }
    #[cfg(feature = "dev-client")]
    {
        match kind {
            ServiceKind::Daemon => r"\HogmanDevDaemon",
            ServiceKind::Hostd => r"\HogmanDevHostd",
        }
    }
}

/// Formats the `/TR` command string passed as a direct argv element to `schtasks.exe`
/// (rejecting NUL, control chars, `%` environment-expansion markers, and embedded double quotes,
/// stripping any Windows `\\?\` verbatim path prefix, and escaping trailing backslashes per
/// Windows `CommandLineToArgvW` rules; never invokes `cmd /c`).
pub fn format_schtasks_command(program_args: &[String]) -> anyhow::Result<String> {
    if program_args.is_empty() {
        bail!("Scheduled Task command arguments must not be empty");
    }
    let mut parts = Vec::with_capacity(program_args.len());
    for (idx, raw_arg) in program_args.iter().enumerate() {
        let arg = strip_windows_verbatim_prefix_str(raw_arg);
        validate_no_control_chars(&format!("schtasks arg[{idx}]"), &arg)?;
        if arg.contains('"') {
            bail!("refusing double-quote character in Scheduled Task argument[{idx}] ({arg:?})");
        }
        if arg.contains('%') {
            bail!(
                "refusing '%' character in Scheduled Task argument[{idx}] ({arg:?}): Windows Task Scheduler expands %VAR% references"
            );
        }
        if idx == 0
            || arg.is_empty()
            || arg
                .chars()
                .any(|c| c.is_whitespace() || c == '\\' || c == '/')
        {
            let mut quoted = String::with_capacity(arg.len() + 4);
            quoted.push('"');
            let mut pending_backslashes = 0usize;
            for ch in arg.chars() {
                match ch {
                    '\\' => pending_backslashes += 1,
                    '"' => {
                        for _ in 0..(pending_backslashes * 2 + 1) {
                            quoted.push('\\');
                        }
                        pending_backslashes = 0;
                        quoted.push('"');
                    }
                    other => {
                        for _ in 0..pending_backslashes {
                            quoted.push('\\');
                        }
                        pending_backslashes = 0;
                        quoted.push(other);
                    }
                }
            }
            // Per Windows CommandLineToArgvW rules, double trailing backslashes before
            // the closing quote so they cannot escape it.
            for _ in 0..(pending_backslashes * 2) {
                quoted.push('\\');
            }
            quoted.push('"');
            parts.push(quoted);
        } else {
            parts.push(arg);
        }
    }
    Ok(parts.join(" "))
}

fn run_schtasks(runner: &dyn CommandRunner, args: &[&str]) -> anyhow::Result<CmdOutput> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    runner
        .run(SCHTASKS_PROGRAM, &owned)
        .with_context(|| format!("failed executing {SCHTASKS_PROGRAM} {}", args.join(" ")))
}

/// Parses `schtasks.exe /Query /TN <name> /FO LIST` output into `(running, enabled, detail)`.
pub fn parse_schtasks_query_list(stdout: &str) -> (bool, bool, String) {
    let mut status_val = String::new();
    for raw_line in stdout.lines() {
        if let Some((k, v)) = raw_line.split_once(':')
            && k.trim().eq_ignore_ascii_case("Status")
        {
            status_val = v.trim().to_owned();
            break;
        }
    }
    let lower = status_val.to_ascii_lowercase();
    let running = lower == "running";
    let enabled = lower != "disabled";
    let detail = if status_val.is_empty() {
        "installed".to_owned()
    } else {
        format!("status: {status_val}")
    };
    (running, enabled, detail)
}

pub(super) fn install(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    req: &ServiceInstallRequest,
) -> anyhow::Result<ServiceInstallOutcome> {
    if req.kind == ServiceKind::Hostd {
        bail!("{UNIFIED_HOSTD_SERVICE_ERROR}");
    }
    let verified_bin = verify_executable_binary(&req.binary_path)?;
    let program_args = build_service_program_args(env, req, &verified_bin)?;
    let tr_cmd = format_schtasks_command(&program_args)?;
    let task_name = windows_task_name(req.kind);

    // Strictly per-user ONLOGON with zero UAC elevation (never pass /RL HIGHEST or cmd /c).
    let create = run_schtasks(
        runner,
        &[
            "/Create", "/F", "/SC", "ONLOGON", "/TN", task_name, "/TR", &tr_cmd,
        ],
    )?;
    if !create.success {
        bail!(
            "schtasks.exe /Create failed for {task_name}: {}",
            create.stderr.trim()
        );
    }

    let run_out = run_schtasks(runner, &["/Run", "/TN", task_name])?;
    let started = run_out.success;
    let note = if !started {
        Some(format!(
            "task created but immediate start failed: {}",
            run_out.stderr.trim()
        ))
    } else {
        None
    };

    Ok(ServiceInstallOutcome::Installed {
        kind: req.kind,
        platform: ServicePlatform::Windows,
        label: task_name.to_owned(),
        unit_path: format!("Task Scheduler ({task_name})"),
        wants_symlink_path: None,
        binary_path: verified_bin.display().to_string(),
        started,
        note,
    })
}

pub(super) fn status(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceStatus> {
    let task_name = windows_task_name(kind);
    let out = run_schtasks(runner, &["/Query", "/TN", task_name, "/FO", "LIST"])?;
    let (installed, running, enabled, detail) = if out.success {
        let (r, e, d) = parse_schtasks_query_list(&out.stdout);
        (true, r, e, d)
    } else {
        (false, false, false, "not installed".to_owned())
    };
    Ok(ServiceStatus {
        kind,
        platform: ServicePlatform::Windows,
        label: task_name.to_owned(),
        unit_path: format!("Task Scheduler ({task_name})"),
        installed,
        running,
        enabled,
        pid: None,
        detail,
    })
}

pub(super) fn start(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    if kind == ServiceKind::Hostd {
        bail!("{UNIFIED_HOSTD_SERVICE_ERROR}");
    }
    let task_name = windows_task_name(kind);
    let out = run_schtasks(runner, &["/Run", "/TN", task_name])?;
    if !out.success {
        bail!(
            "schtasks.exe /Run failed for {task_name}: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Started Scheduled Task {task_name}."))
}

pub(super) fn stop(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    let task_name = windows_task_name(kind);
    let out = run_schtasks(runner, &["/End", "/TN", task_name])?;
    if !out.success {
        bail!(
            "schtasks.exe /End failed for {task_name}: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Stopped Scheduled Task {task_name}."))
}

pub(super) fn restart(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    if kind == ServiceKind::Hostd {
        bail!("{UNIFIED_HOSTD_SERVICE_ERROR}");
    }
    let task_name = windows_task_name(kind);
    let _ = run_schtasks(runner, &["/End", "/TN", task_name]);
    let out = run_schtasks(runner, &["/Run", "/TN", task_name])?;
    if !out.success {
        bail!(
            "schtasks.exe /Run failed for {task_name}: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Restarted Scheduled Task {task_name}."))
}

pub(super) fn uninstall(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceUninstallOutcome> {
    let task_name = windows_task_name(kind);
    let _ = run_schtasks(runner, &["/End", "/TN", task_name]);
    let del = run_schtasks(runner, &["/Delete", "/TN", task_name, "/F"])?;
    let removed = del.success;
    let detail = if removed {
        format!("deleted Scheduled Task {task_name}")
    } else {
        // Locale-independent absence check: query Task Scheduler exit status rather than relying
        // on English-only stderr prose (`RX-07`).
        let still_exists = run_schtasks(runner, &["/Query", "/TN", task_name])?.success;
        if !still_exists {
            format!("already absent ({task_name})")
        } else {
            bail!(
                "schtasks.exe /Delete failed for {task_name}: {}",
                del.stderr.trim()
            );
        }
    };
    Ok(ServiceUninstallOutcome {
        kind,
        platform: ServicePlatform::Windows,
        label: task_name.to_owned(),
        unit_path: format!("Task Scheduler ({task_name})"),
        removed,
        detail,
        warnings: Vec::new(),
    })
}
