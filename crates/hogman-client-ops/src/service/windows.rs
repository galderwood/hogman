//! Windows per-user Scheduled Task backend (`schtasks.exe`, `ONLOGON`, zero UAC elevation,
//! pure argv arrays — NEVER `cmd /c`).

use std::path::PathBuf;

use anyhow::{Context, bail};

use super::addon::{
    AddonServiceInstallOutcome, AddonServiceStatus, AddonServiceUninstallOutcome,
    ManagedAddonServiceSpec, VerifiedAddonServiceSpec, validate_addon_service_slug,
    verify_addon_service_spec,
};
use super::{
    CmdOutput, CommandRunner, ServiceEnv, ServiceInstallOutcome, ServiceInstallRequest,
    ServiceKind, ServicePlatform, ServiceStatus, ServiceUninstallOutcome,
    build_service_program_args, path_to_safe_utf8, resolve_clean_absolute_path,
    strip_windows_verbatim_prefix, strip_windows_verbatim_prefix_str, validate_no_control_chars,
    verify_executable_binary, xml_escape_text,
};

const SCHTASKS_PROGRAM: &str = "schtasks.exe";

/// Windows per-user Scheduled Task name (`\HogmanDaemon` in prod;
/// `\HogmanDevDaemon` under `--features dev-client`).
pub const fn windows_task_name(kind: ServiceKind) -> &'static str {
    if hogman_client_core::dev_guard::IS_DEV_CLIENT {
        match kind {
            ServiceKind::Daemon => r"\HogmanDevDaemon",
        }
    } else {
        match kind {
            ServiceKind::Daemon => r"\HogmanDaemon",
        }
    }
}

/// Windows per-user Scheduled Task name for a managed addon service
/// (`\HogmanAddon-<name>` in prod; `\HogmanDevAddon-<name>` under `--features dev-client`).
pub fn windows_addon_task_name(name: &str) -> anyhow::Result<String> {
    validate_addon_service_slug(name)?;
    if hogman_client_core::dev_guard::IS_DEV_CLIENT {
        Ok(format!(r"\HogmanDevAddon-{name}"))
    } else {
        Ok(format!(r"\HogmanAddon-{name}"))
    }
}

/// Formats `exec[1..]` for Task Scheduler XML `<Arguments>` using exact Windows
/// `CommandLineToArgvW` quoting rules, rejecting NUL, ASCII control characters, and `%`.
pub fn format_windows_xml_arguments(args: &[String]) -> anyhow::Result<String> {
    let mut parts = Vec::with_capacity(args.len());
    for (idx, raw_arg) in args.iter().enumerate() {
        let arg = strip_windows_verbatim_prefix_str(raw_arg);
        validate_no_control_chars(&format!("task XML arg[{idx}]"), &arg)?;
        if arg.contains('%') {
            bail!(
                "refusing '%' character in Scheduled Task argument[{idx}] ({arg:?}): Windows Task Scheduler expands %VAR% references"
            );
        }
        if arg.is_empty()
            || arg
                .chars()
                .any(|c| c.is_whitespace() || c == '"' || c == '\\' || c == '/')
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

/// Encodes an XML string as UTF-16LE with leading BOM (`0xFF, 0xFE`) as required by Windows
/// Task Scheduler XML 1.2 (`encoding="UTF-16"`).
pub fn encode_utf16le_with_bom(xml: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + xml.len() * 2);
    bytes.push(0xFF);
    bytes.push(0xFE);
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Renders a hardened Windows Task Scheduler XML 1.2 task definition for a managed addon service:
/// - Explicit current-user SID in BOTH `<LogonTrigger><UserId>` and `<Principals><Principal id="Author"><UserId>`
/// - `<LogonType>InteractiveToken</LogonType>`, `<RunLevel>LeastPrivilege</RunLevel>`
/// - `<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`
/// - `<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`, `<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`
/// - `<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`, `<RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>`
/// - `<Enabled>true</Enabled>`
/// - `<Exec>`: raw XML-escaped canonical `<Command>`, optional CommandLineToArgvW-quoted `<Arguments>`,
///   optional raw XML-escaped `<WorkingDirectory>` — rejecting `%` in ALL THREE (`<Command>`,
///   `<Arguments>`, `<WorkingDirectory>`) because Task Scheduler expands `%VAR%` references.
/// - Task Scheduler XML 1.2 has no `<Environment>` block; addons on Windows fall back to the
///   default state directory / `PATH`.
pub fn render_windows_addon_task_xml(
    name: &str,
    user_sid: &str,
    program_args: &[String],
    cwd: Option<&str>,
) -> anyhow::Result<String> {
    validate_addon_service_slug(name)?;
    super::windows_acl::validate_windows_sid(user_sid)
        .with_context(|| format!("invalid Windows user SID '{user_sid}'"))?;
    if program_args.is_empty() {
        bail!("Scheduled Task command arguments must not be empty");
    }

    let raw_cmd = strip_windows_verbatim_prefix_str(&program_args[0]);
    if raw_cmd.contains('%') {
        bail!(
            "refusing '%' character in Scheduled Task Command ({raw_cmd:?}): Windows Task Scheduler expands %VAR% references"
        );
    }
    let escaped_cmd = xml_escape_text("task XML Command", &raw_cmd)?;
    let escaped_sid = xml_escape_text("task XML UserId", user_sid)?;
    let escaped_name = xml_escape_text("task XML Description", name)?;

    let arguments_xml = if program_args.len() > 1 {
        let formatted_args = format_windows_xml_arguments(&program_args[1..])?;
        let escaped_args = xml_escape_text("task XML Arguments", &formatted_args)?;
        format!("      <Arguments>{escaped_args}</Arguments>\r\n")
    } else {
        String::new()
    };

    let cwd_xml = match cwd {
        Some(raw_cwd) => {
            let clean_cwd = strip_windows_verbatim_prefix_str(raw_cwd);
            if clean_cwd.contains('%') {
                bail!(
                    "refusing '%' character in Scheduled Task WorkingDirectory ({clean_cwd:?}): Windows Task Scheduler expands %VAR% references"
                );
            }
            let escaped_cwd = xml_escape_text("task XML WorkingDirectory", &clean_cwd)?;
            format!("      <WorkingDirectory>{escaped_cwd}</WorkingDirectory>\r\n")
        }
        None => String::new(),
    };

    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
           <RegistrationInfo>\r\n\
             <Description>Hogman addon service ({escaped_name})</Description>\r\n\
           </RegistrationInfo>\r\n\
           <Triggers>\r\n\
             <LogonTrigger>\r\n\
               <Enabled>true</Enabled>\r\n\
               <UserId>{escaped_sid}</UserId>\r\n\
             </LogonTrigger>\r\n\
           </Triggers>\r\n\
           <Principals>\r\n\
             <Principal id=\"Author\">\r\n\
               <UserId>{escaped_sid}</UserId>\r\n\
               <LogonType>InteractiveToken</LogonType>\r\n\
               <RunLevel>LeastPrivilege</RunLevel>\r\n\
             </Principal>\r\n\
           </Principals>\r\n\
           <Settings>\r\n\
             <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
             <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
             <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
             <AllowHardTerminate>true</AllowHardTerminate>\r\n\
             <StartWhenAvailable>false</StartWhenAvailable>\r\n\
             <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
             <IdleSettings>\r\n\
               <StopOnIdleEnd>false</StopOnIdleEnd>\r\n\
               <RestartOnIdle>false</RestartOnIdle>\r\n\
             </IdleSettings>\r\n\
             <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
             <Enabled>true</Enabled>\r\n\
             <Hidden>false</Hidden>\r\n\
             <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n\
             <WakeToRun>false</WakeToRun>\r\n\
             <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
             <Priority>7</Priority>\r\n\
             <RestartOnFailure>\r\n\
               <Interval>PT1M</Interval>\r\n\
               <Count>999</Count>\r\n\
             </RestartOnFailure>\r\n\
           </Settings>\r\n\
           <Actions Context=\"Author\">\r\n\
             <Exec>\r\n\
               <Command>{escaped_cmd}</Command>\r\n\
         {arguments_xml}\
         {cwd_xml}\
             </Exec>\r\n\
           </Actions>\r\n\
         </Task>\r\n"
    ))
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

fn resolve_windows_user_sid(env: &ServiceEnv) -> anyhow::Result<String> {
    let sid = if let Some(ref injected) = env.windows_user_sid {
        injected.clone()
    } else {
        #[cfg(windows)]
        {
            super::windows_acl::current_windows_user_sid()
                .context("failed resolving current Windows user SID for Task Scheduler XML")?
        }
        #[cfg(not(windows))]
        {
            bail!(
                "Windows user SID is unavailable on this platform (set ServiceEnv::windows_user_sid in cross-platform tests)"
            )
        }
    };
    super::windows_acl::validate_windows_sid(&sid)
        .with_context(|| format!("invalid Windows user SID '{sid}'"))?;
    Ok(sid)
}

struct TempTaskXmlGuard(PathBuf);

impl Drop for TempTaskXmlGuard {
    fn drop(&mut self) {
        let _ = crate::state::wipe_and_remove_private_file(&self.0);
    }
}

pub(super) fn validate_addon_platform(
    env: &ServiceEnv,
    verified: &VerifiedAddonServiceSpec,
) -> anyhow::Result<()> {
    let sid = resolve_windows_user_sid(env)?;
    let _ = render_windows_addon_task_xml(
        &verified.name,
        &sid,
        &verified.exec,
        verified.cwd.as_deref(),
    )?;
    Ok(())
}

pub(super) fn install_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
    spec: &ManagedAddonServiceSpec,
) -> anyhow::Result<AddonServiceInstallOutcome> {
    let verified = verify_addon_service_spec(name, spec)?;
    let user_sid = resolve_windows_user_sid(env)?;
    let task_name = windows_addon_task_name(name)?;
    let xml = render_windows_addon_task_xml(
        name,
        &user_sid,
        &verified.exec,
        verified.cwd.as_deref(),
    )?;
    let utf16_bytes = encode_utf16le_with_bom(&xml);

    let abs_state = resolve_clean_absolute_path(&env.state_dir)?;
    crate::state::ensure_private_dir(&abs_state)?;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating temp task XML filename"))?;
    let xml_path = strip_windows_verbatim_prefix(
        &abs_state.join(format!(".hogman-task-{}.xml", hex::encode(rnd))),
    );
    let xml_path_str = path_to_safe_utf8("temp task XML", &xml_path)?.to_owned();

    // Create exclusively (`create_new(true)`) with `0600` / protected user-only ACL before writing.
    crate::state::write_private_file_exclusive(&xml_path, &utf16_bytes)
        .with_context(|| format!("failed writing temp task XML '{}'", xml_path.display()))?;
    let _xml_guard = TempTaskXmlGuard(xml_path);

    let create = run_schtasks(
        runner,
        &["/Create", "/F", "/TN", &task_name, "/XML", &xml_path_str],
    )?;
    if !create.success {
        bail!(
            "schtasks.exe /Create /XML failed for {task_name}: {}",
            create.stderr.trim()
        );
    }

    let run_out = run_schtasks(runner, &["/Run", "/TN", &task_name])?;
    let started = run_out.success;
    let note = if !started {
        Some(format!(
            "task created but immediate start failed: {}",
            run_out.stderr.trim()
        ))
    } else {
        None
    };

    Ok(AddonServiceInstallOutcome::Installed {
        name: verified.name,
        platform: ServicePlatform::Windows,
        label: task_name.clone(),
        unit_path: format!("Task Scheduler ({task_name})"),
        wants_symlink_path: None,
        log_path: None,
        exec: verified.exec,
        cwd: verified.cwd,
        started,
        note,
    })
}

pub(super) fn status_addon(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<AddonServiceStatus> {
    let task_name = windows_addon_task_name(name)?;
    let out = run_schtasks(runner, &["/Query", "/TN", &task_name, "/FO", "LIST"])?;
    let (installed, running, enabled, detail) = if out.success {
        let (r, e, d) = parse_schtasks_query_list(&out.stdout);
        (true, r, e, d)
    } else {
        (false, false, false, "not installed".to_owned())
    };
    Ok(AddonServiceStatus {
        name: name.to_owned(),
        platform: ServicePlatform::Windows,
        label: task_name.clone(),
        unit_path: format!("Task Scheduler ({task_name})"),
        log_path: None,
        installed,
        running,
        enabled,
        pid: None,
        detail,
    })
}

pub(super) fn start_addon(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    let task_name = windows_addon_task_name(name)?;
    let out = run_schtasks(runner, &["/Run", "/TN", &task_name])?;
    if !out.success {
        bail!(
            "schtasks.exe /Run failed for {task_name}: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Started Scheduled Task {task_name}."))
}

pub(super) fn stop_addon(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    let task_name = windows_addon_task_name(name)?;
    let out = run_schtasks(runner, &["/End", "/TN", &task_name])?;
    if !out.success {
        bail!(
            "schtasks.exe /End failed for {task_name}: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Stopped Scheduled Task {task_name}."))
}

pub(super) fn restart_addon(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    let task_name = windows_addon_task_name(name)?;
    let _ = run_schtasks(runner, &["/End", "/TN", &task_name]);
    let out = run_schtasks(runner, &["/Run", "/TN", &task_name])?;
    if !out.success {
        bail!(
            "schtasks.exe /Run failed for {task_name}: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Restarted Scheduled Task {task_name}."))
}

pub(super) fn uninstall_addon(
    _env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<AddonServiceUninstallOutcome> {
    let task_name = windows_addon_task_name(name)?;
    let _ = run_schtasks(runner, &["/End", "/TN", &task_name]);
    let del = run_schtasks(runner, &["/Delete", "/TN", &task_name, "/F"])?;
    let removed = del.success;
    let detail = if removed {
        format!("deleted Scheduled Task {task_name}")
    } else {
        // Locale-independent absence check (`RX-07`).
        let still_exists = run_schtasks(runner, &["/Query", "/TN", &task_name])?.success;
        if !still_exists {
            format!("already absent ({task_name})")
        } else {
            bail!(
                "schtasks.exe /Delete failed for {task_name}: {}",
                del.stderr.trim()
            );
        }
    };
    Ok(AddonServiceUninstallOutcome {
        name: name.to_owned(),
        platform: ServicePlatform::Windows,
        label: task_name.clone(),
        unit_path: format!("Task Scheduler ({task_name})"),
        removed,
        detail,
        warnings: Vec::new(),
    })
}
