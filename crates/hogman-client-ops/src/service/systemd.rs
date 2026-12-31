//! Linux `systemd --user` per-user service backend (`~/.config/systemd/user`, zero `sudo`,
//! quiet skip when no user systemd session bus is available).

use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

use super::addon::{
    AddonServiceInstallOutcome, AddonServiceStatus, AddonServiceUninstallOutcome,
    ManagedAddonServiceSpec, VerifiedAddonServiceSpec, refuse_root_for_addon_service,
    resolve_addon_fixed_env, validate_addon_service_slug, verify_addon_service_spec,
    verify_service_dir_not_symlink,
};
use super::{
    CmdOutput, CommandRunner, ServiceEnv, ServiceInstallOutcome, ServiceInstallRequest,
    ServiceKind, ServicePlatform, ServiceStatus, ServiceUninstallOutcome, atomic_write_verified_file,
    build_service_program_args, remove_verified_regular_file, validate_no_control_chars,
    verify_executable_binary,
};

/// Resolves an absolute system `systemctl` path (`/usr/bin/systemctl` or `/bin/systemctl`)
/// when present so PATH hijacking cannot intercept user systemd management.
pub(crate) fn resolve_systemctl_program() -> &'static str {
    for candidate in ["/usr/bin/systemctl", "/bin/systemctl"] {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "systemctl"
}

/// Linux systemd user unit filename (`hogman-daemon.service` in prod;
/// `hogman-dev-daemon.service` under `--features dev-client`).
pub const fn systemd_unit_name(kind: ServiceKind) -> &'static str {
    if hogman_client_core::dev_guard::IS_DEV_CLIENT {
        match kind {
            ServiceKind::Daemon => "hogman-dev-daemon.service",
        }
    } else {
        match kind {
            ServiceKind::Daemon => "hogman-daemon.service",
        }
    }
}

/// Linux systemd user unit filename for a managed addon service
/// (`hogman-addon-<name>.service` in prod; `hogman-dev-addon-<name>.service` under `dev-client`).
pub fn systemd_addon_unit_name(name: &str) -> anyhow::Result<String> {
    validate_addon_service_slug(name)?;
    if hogman_client_core::dev_guard::IS_DEV_CLIENT {
        Ok(format!("hogman-dev-addon-{name}.service"))
    } else {
        Ok(format!("hogman-addon-{name}.service"))
    }
}

/// Resolves the systemd user unit directory (`~/.config/systemd/user`).
fn unit_dir(env: &ServiceEnv) -> anyhow::Result<PathBuf> {
    if let Some(ref override_dir) = env.service_dir_override {
        Ok(override_dir.clone())
    } else if let Some(ref xdg) = env.xdg_config_home {
        Ok(xdg.join("systemd").join("user"))
    } else {
        let home = env.home_dir.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "cannot determine systemd user unit directory: neither XDG_CONFIG_HOME nor HOME is set"
            )
        })?;
        Ok(home.join(".config").join("systemd").join("user"))
    }
}

fn verify_systemd_unit_dir_safe(env: &ServiceEnv) -> anyhow::Result<PathBuf> {
    let dir = unit_dir(env)?;
    if env.service_dir_override.is_none()
        && let Some(parent) = dir.parent()
    {
        verify_service_dir_not_symlink(parent)?;
    }
    verify_service_dir_not_symlink(&dir)?;
    Ok(dir)
}

/// Resolves the systemd user unit path (`~/.config/systemd/user/<unit>`).
pub fn unit_path(env: &ServiceEnv, kind: ServiceKind) -> anyhow::Result<PathBuf> {
    Ok(unit_dir(env)?.join(systemd_unit_name(kind)))
}

/// Resolves the systemd user unit path for a managed addon service.
pub fn addon_unit_path(env: &ServiceEnv, name: &str) -> anyhow::Result<PathBuf> {
    Ok(unit_dir(env)?.join(systemd_addon_unit_name(name)?))
}

/// Resolves the exact systemd `default.target.wants` symlink path
/// (`~/.config/systemd/user/default.target.wants/<unit>`).
pub fn wants_symlink_path(env: &ServiceEnv, kind: ServiceKind) -> anyhow::Result<PathBuf> {
    Ok(unit_dir(env)?
        .join("default.target.wants")
        .join(systemd_unit_name(kind)))
}

/// Resolves the exact systemd `default.target.wants` symlink path for a managed addon service.
pub fn addon_wants_symlink_path(env: &ServiceEnv, name: &str) -> anyhow::Result<PathBuf> {
    Ok(unit_dir(env)?
        .join("default.target.wants")
        .join(systemd_addon_unit_name(name)?))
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

/// Escapes a `systemd.exec(5)` `WorkingDirectory=` path: rejects empty strings, NUL, and ASCII
/// control characters (`\r`, `\n`, `< 0x20`, `0x7f`) and escapes `%` specifiers as `%%` WITHOUT
/// adding surrounding quotes or backslash-escaping spaces (`systemd` does not strip C-style
/// quotes from `WorkingDirectory=`).
pub fn escape_systemd_working_directory(label: &str, dir: &str) -> anyhow::Result<String> {
    validate_no_control_chars(label, dir)?;
    let mut out = String::with_capacity(dir.len());
    for ch in dir.chars() {
        if ch == '%' {
            out.push_str("%%");
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Renders a hardened `systemd --user` unit for [`ServiceKind::Daemon`] (`UMask=0077`,
/// `NoNewPrivileges=yes`, `PrivateTmp=yes`, `Restart=on-failure`, `RestartSec=5`).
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

/// Renders a hardened `systemd --user` unit for a managed addon service (`D-129`):
/// - Dynamic `After=<daemon_unit>` / `Wants=<daemon_unit>` (prod vs `dev-client`)
/// - `escape_systemd_arg` (`%%`/`$$`) on every `ExecStart` arg and `Environment=`
/// - `escape_systemd_working_directory` (`%%`, unquoted) on `WorkingDirectory=`
/// - Fixed non-secret env `HOGMAN_BIN` + `HOGMAN_STATE_DIR` (NEVER edits `PATH`)
/// - `Restart=on-failure`, `RestartSec=5`, `UMask=0077`, `NoNewPrivileges=yes`
/// - Deliberately OMITS `PrivateTmp=yes` so `/tmp` sockets remain reachable by addons.
pub fn render_systemd_addon_unit(
    name: &str,
    program_args: &[String],
    cwd: Option<&str>,
    hogman_state_dir: &str,
    hogman_bin: &str,
) -> anyhow::Result<String> {
    validate_addon_service_slug(name)?;
    if program_args.is_empty() {
        bail!("systemd ExecStart arguments must not be empty");
    }
    let mut escaped_parts = Vec::with_capacity(program_args.len());
    for (idx, arg) in program_args.iter().enumerate() {
        escaped_parts.push(escape_systemd_arg(&format!("ExecStart[{idx}]"), arg)?);
    }
    let exec_start = escaped_parts.join(" ");
    let daemon_unit = systemd_unit_name(ServiceKind::Daemon);
    let escaped_hogman_bin = escape_systemd_arg(
        "Environment[HOGMAN_BIN]",
        &format!("HOGMAN_BIN={hogman_bin}"),
    )?;
    let escaped_state_dir = escape_systemd_arg(
        "Environment[HOGMAN_STATE_DIR]",
        &format!("HOGMAN_STATE_DIR={hogman_state_dir}"),
    )?;
    let cwd_line = match cwd {
        Some(dir) => format!(
            "WorkingDirectory={}\n",
            escape_systemd_working_directory("WorkingDirectory", dir)?
        ),
        None => String::new(),
    };

    Ok(format!(
        "[Unit]\n\
         Description=Hogman addon service ({name})\n\
         After={daemon_unit}\n\
         Wants={daemon_unit}\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         {cwd_line}\
         Environment={escaped_hogman_bin}\n\
         Environment={escaped_state_dir}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SystemdAvailability {
    Available,
    Unavailable(String),
    TimedOut(String),
}

fn run_systemctl(runner: &dyn CommandRunner, args: &[&str]) -> io::Result<CmdOutput> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    runner.run(resolve_systemctl_program(), &owned)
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
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                return SystemdAvailability::TimedOut(err.to_string());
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
        Err(err) if err.kind() == io::ErrorKind::TimedOut => {
            SystemdAvailability::TimedOut(err.to_string())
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

/// Parses `systemctl --user show --property=ActiveState,UnitFileState,MainPID <unit>`
/// `Key=Value` output in any property order (real `systemd` emits D-Bus interface order such as
/// `MainPID=...`, `ActiveState=...`, `UnitFileState=...`, ignoring `--property=` order).
pub fn parse_systemd_show_values(stdout: &str) -> (bool, bool, Option<u32>, String) {
    let mut active_state = "";
    let mut unit_file_state = "";
    let mut main_pid_raw = "";

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let val = val.trim();
        match key.trim() {
            "ActiveState" => active_state = val,
            "UnitFileState" => unit_file_state = val,
            "MainPID" => main_pid_raw = val,
            _ => {}
        }
    }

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

    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(reason) => {
            return Ok(ServiceInstallOutcome::Skipped {
                kind: req.kind,
                platform: ServicePlatform::Systemd,
                reason,
                hint: unavailable_hint(req.kind),
            });
        }
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user availability check timed out: {msg}");
        }
    }

    let program_args = build_service_program_args(env, req, &verified_bin)?;
    let unit_contents = render_systemd_unit(req.kind, &program_args)?;
    let path = unit_path(env, req.kind)?;
    let wants_path = wants_symlink_path(env, req.kind)?;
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

    Ok(ServiceInstallOutcome::Installed {
        kind: req.kind,
        platform: ServicePlatform::Systemd,
        label: unit_name.to_owned(),
        unit_path: path.display().to_string(),
        wants_symlink_path: Some(wants_path.display().to_string()),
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
    let unit_name = systemd_unit_name(kind);
    let path = unit_path(env, kind)?;
    let installed = std::fs::symlink_metadata(&path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());

    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(_) => {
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
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user status check timed out: {msg}");
        }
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
            unit_name,
        ],
    )
    .with_context(|| format!("failed executing `systemctl --user show {unit_name}`"))?;

    let (running, enabled, pid, detail) = if show.success {
        parse_systemd_show_values(&show.stdout)
    } else {
        (
            false,
            false,
            None,
            "installed (status unavailable)".to_owned(),
        )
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
    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(_) => bail!("{}", unavailable_hint(kind)),
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user availability check timed out: {msg}");
        }
    }
    let unit_name = systemd_unit_name(kind);
    let path = unit_path(env, kind)?;
    if !std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        bail!(
            "systemd unit {} is not installed ({}); run `hogman service install` first",
            unit_name,
            path.display(),
        );
    }
    let out = run_systemctl(runner, &["--user", "start", unit_name])?;
    if !out.success {
        bail!(
            "systemctl --user start {unit_name} failed: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Started systemd user service {unit_name}."))
}

pub(super) fn stop(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(_) => bail!("{}", unavailable_hint(kind)),
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user availability check timed out: {msg}");
        }
    }
    let unit_name = systemd_unit_name(kind);
    let out = run_systemctl(runner, &["--user", "stop", unit_name])?;
    if !out.success {
        bail!(
            "systemctl --user stop {unit_name} failed: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Stopped systemd user service {unit_name}."))
}

pub(super) fn restart(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<String> {
    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(_) => bail!("{}", unavailable_hint(kind)),
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user availability check timed out: {msg}");
        }
    }
    let unit_name = systemd_unit_name(kind);
    let path = unit_path(env, kind)?;
    if !std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        bail!(
            "systemd unit {} is not installed ({}); run `hogman service install` first",
            unit_name,
            path.display(),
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

/// Safely removes `<unit_dir>/default.target.wants/<unit_name>` if present, strictly verifying
/// that `default.target.wants` is a user-owned non-symlink directory and the target itself is a
/// user-owned symlink (B6).
fn remove_verified_wants_symlink(wants_path: &Path) -> anyhow::Result<bool> {
    let Some(wants_dir) = wants_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(false);
    };
    let dir_meta = match std::fs::symlink_metadata(wants_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        bail!(
            "refusing to unlink '{}': parent '{}' is a symlink or not a directory",
            wants_path.display(),
            wants_dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
        if dir_meta.uid() != expected_uid {
            bail!(
                "refusing to unlink '{}': directory '{}' is owned by UID {} (expected {expected_uid})",
                wants_path.display(),
                wants_dir.display(),
                dir_meta.uid()
            );
        }
    }

    match std::fs::symlink_metadata(wants_path) {
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                bail!(
                    "refusing to unlink '{}': expected a systemd wants symlink",
                    wants_path.display()
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let expected_uid =
                    crate::peer_uid::current_uid().map_err(|e| anyhow::anyhow!("{e}"))?;
                if meta.uid() != expected_uid {
                    bail!(
                        "refusing to unlink symlink '{}' owned by UID {} (expected {expected_uid})",
                        wants_path.display(),
                        meta.uid()
                    );
                }
            }
            std::fs::remove_file(wants_path)?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

pub(super) fn uninstall(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    kind: ServiceKind,
) -> anyhow::Result<ServiceUninstallOutcome> {
    let unit_name = systemd_unit_name(kind);
    let path = unit_path(env, kind)?;
    let wants_path = wants_symlink_path(env, kind)?;

    let availability = check_systemd_user_available(env, runner);
    let systemd_ok = matches!(availability, SystemdAvailability::Available);
    let mut warnings: Vec<String> = Vec::new();
    let mut disable_succeeded = false;

    if systemd_ok {
        match run_systemctl(runner, &["--user", "disable", "--now", unit_name]) {
            Ok(out) if out.success => {
                disable_succeeded = true;
            }
            Ok(out) => {
                let msg = out.stderr.trim();
                let detail = if msg.is_empty() {
                    format!("exit code {:?}", out.exit_code)
                } else {
                    msg.to_owned()
                };
                warnings.push(format!(
                    "systemctl --user disable --now {unit_name} failed ({detail}); removed unit/wants files directly"
                ));
            }
            Err(err) => {
                warnings.push(format!(
                    "failed executing systemctl --user disable --now {unit_name} ({err}); removed unit/wants files directly"
                ));
            }
        }
    }

    let removed_wants = remove_verified_wants_symlink(&wants_path)?;
    let removed_unit = remove_verified_regular_file(&path)?;
    let removed = removed_unit || removed_wants;

    match availability {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(reason) if removed => {
            warnings.push(format!(
                "systemd --user bus unavailable ({reason}); removed unit/wants files directly without stopping any running process via systemctl"
            ));
        }
        SystemdAvailability::TimedOut(msg) if removed => {
            warnings.push(format!(
                "systemd --user timed out ({msg}); removed unit/wants files directly without stopping any running process via systemctl"
            ));
        }
        SystemdAvailability::Unavailable(_) | SystemdAvailability::TimedOut(_) => {}
    }

    if systemd_ok {
        match run_systemctl(runner, &["--user", "daemon-reload"]) {
            Ok(out) if out.success => {}
            Ok(out) => {
                let msg = out.stderr.trim();
                warnings.push(format!(
                    "systemctl --user daemon-reload failed: {}",
                    if msg.is_empty() { "non-zero exit" } else { msg }
                ));
            }
            Err(err) => {
                warnings.push(format!(
                    "failed executing systemctl --user daemon-reload: {err}"
                ));
            }
        }
    }

    let mut removed_paths = Vec::new();
    if removed_unit {
        removed_paths.push(path.display().to_string());
    }
    if removed_wants {
        removed_paths.push(wants_path.display().to_string());
    }
    let detail = if removed {
        let joined = removed_paths.join(" and ");
        if disable_succeeded && warnings.is_empty() {
            format!("disabled and removed {joined}")
        } else {
            format!("removed {joined} (warning: {})", warnings.join("; "))
        }
    } else if warnings.is_empty() {
        format!("already absent ({})", path.display())
    } else {
        format!(
            "already absent ({}; warning: {})",
            path.display(),
            warnings.join("; ")
        )
    };

    Ok(ServiceUninstallOutcome {
        kind,
        platform: ServicePlatform::Systemd,
        label: unit_name.to_owned(),
        unit_path: path.display().to_string(),
        removed,
        detail,
        warnings,
    })
}

pub(super) fn validate_addon_platform(
    env: &ServiceEnv,
    verified: &VerifiedAddonServiceSpec,
) -> anyhow::Result<()> {
    refuse_root_for_addon_service(env)?;
    let _ = verify_systemd_unit_dir_safe(env)?;
    let (state_dir_env, hogman_bin_env) = resolve_addon_fixed_env(env)?;
    let _ = render_systemd_addon_unit(
        &verified.name,
        &verified.exec,
        verified.cwd.as_deref(),
        &state_dir_env,
        &hogman_bin_env,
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
    // Enforce #4401 binary, cwd, and service directory checks first, even on headless hosts.
    let verified = verify_addon_service_spec(name, spec)?;
    let (state_dir_env, hogman_bin_env) = resolve_addon_fixed_env(env)?;
    let dir = verify_systemd_unit_dir_safe(env)?;
    let unit_name = systemd_addon_unit_name(name)?;
    let unit_contents = render_systemd_addon_unit(
        name,
        &verified.exec,
        verified.cwd.as_deref(),
        &state_dir_env,
        &hogman_bin_env,
    )?;

    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(reason) => {
            return Ok(AddonServiceInstallOutcome::Skipped {
                name: verified.name,
                platform: ServicePlatform::Systemd,
                reason,
            });
        }
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user availability check timed out: {msg}");
        }
    }

    let path = dir.join(&unit_name);
    let wants_path = dir.join("default.target.wants").join(&unit_name);

    atomic_write_verified_file(&path, unit_contents.as_bytes(), 0o644, 0o755)?;

    let reload = run_systemctl(runner, &["--user", "daemon-reload"])
        .context("failed executing `systemctl --user daemon-reload`")?;
    if !reload.success {
        bail!(
            "systemctl --user daemon-reload failed: {}",
            reload.stderr.trim()
        );
    }

    let enable = run_systemctl(runner, &["--user", "enable", &unit_name])
        .with_context(|| format!("failed executing `systemctl --user enable {unit_name}`"))?;
    if !enable.success {
        bail!(
            "systemctl --user enable {unit_name} failed: {}",
            enable.stderr.trim()
        );
    }

    let restart = run_systemctl(runner, &["--user", "restart", &unit_name])
        .with_context(|| format!("failed executing `systemctl --user restart {unit_name}`"))?;
    if !restart.success {
        bail!(
            "systemctl --user restart {unit_name} failed: {}",
            restart.stderr.trim()
        );
    }

    Ok(AddonServiceInstallOutcome::Installed {
        name: verified.name,
        platform: ServicePlatform::Systemd,
        label: unit_name,
        unit_path: path.display().to_string(),
        wants_symlink_path: Some(wants_path.display().to_string()),
        log_path: None,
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
    let dir = verify_systemd_unit_dir_safe(env)?;
    let unit_name = systemd_addon_unit_name(name)?;
    let path = dir.join(&unit_name);
    let installed = std::fs::symlink_metadata(&path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());

    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(reason) => {
            return Ok(AddonServiceStatus {
                name: name.to_owned(),
                platform: ServicePlatform::Systemd,
                label: unit_name,
                unit_path: path.display().to_string(),
                log_path: None,
                installed,
                running: false,
                enabled: false,
                pid: None,
                detail: format!("systemd --user unavailable ({reason})"),
            });
        }
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user status check timed out: {msg}");
        }
    }

    if !installed {
        return Ok(AddonServiceStatus {
            name: name.to_owned(),
            platform: ServicePlatform::Systemd,
            label: unit_name,
            unit_path: path.display().to_string(),
            log_path: None,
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
            &unit_name,
        ],
    )
    .with_context(|| format!("failed executing `systemctl --user show {unit_name}`"))?;

    let (running, enabled, pid, detail) = if show.success {
        parse_systemd_show_values(&show.stdout)
    } else {
        (
            false,
            false,
            None,
            "installed (status unavailable)".to_owned(),
        )
    };

    Ok(AddonServiceStatus {
        name: name.to_owned(),
        platform: ServicePlatform::Systemd,
        label: unit_name,
        unit_path: path.display().to_string(),
        log_path: None,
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
    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(reason) => {
            bail!("systemd --user is not available ({reason})");
        }
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user availability check timed out: {msg}");
        }
    }
    let dir = verify_systemd_unit_dir_safe(env)?;
    let unit_name = systemd_addon_unit_name(name)?;
    let path = dir.join(&unit_name);
    if !std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        bail!(
            "systemd unit {unit_name} is not installed ({}); configure [services.{name}] in hogman.toml and run `hogman apply`",
            path.display(),
        );
    }
    let out = run_systemctl(runner, &["--user", "start", &unit_name])?;
    if !out.success {
        bail!(
            "systemctl --user start {unit_name} failed: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Started systemd user service {unit_name}."))
}

pub(super) fn stop_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    refuse_root_for_addon_service(env)?;
    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(reason) => {
            bail!("systemd --user is not available ({reason})");
        }
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user availability check timed out: {msg}");
        }
    }
    let _ = verify_systemd_unit_dir_safe(env)?;
    let unit_name = systemd_addon_unit_name(name)?;
    let out = run_systemctl(runner, &["--user", "stop", &unit_name])?;
    if !out.success {
        bail!(
            "systemctl --user stop {unit_name} failed: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Stopped systemd user service {unit_name}."))
}

pub(super) fn restart_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<String> {
    refuse_root_for_addon_service(env)?;
    match check_systemd_user_available(env, runner) {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(reason) => {
            bail!("systemd --user is not available ({reason})");
        }
        SystemdAvailability::TimedOut(msg) => {
            bail!("systemd --user availability check timed out: {msg}");
        }
    }
    let dir = verify_systemd_unit_dir_safe(env)?;
    let unit_name = systemd_addon_unit_name(name)?;
    let path = dir.join(&unit_name);
    if !std::fs::symlink_metadata(&path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        bail!(
            "systemd unit {unit_name} is not installed ({}); configure [services.{name}] in hogman.toml and run `hogman apply`",
            path.display(),
        );
    }
    let out = run_systemctl(runner, &["--user", "restart", &unit_name])?;
    if !out.success {
        bail!(
            "systemctl --user restart {unit_name} failed: {}",
            out.stderr.trim()
        );
    }
    Ok(format!("Restarted systemd user service {unit_name}."))
}

pub(super) fn uninstall_addon(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    name: &str,
) -> anyhow::Result<AddonServiceUninstallOutcome> {
    refuse_root_for_addon_service(env)?;
    let dir = verify_systemd_unit_dir_safe(env)?;
    let unit_name = systemd_addon_unit_name(name)?;
    let path = dir.join(&unit_name);
    let wants_path = dir.join("default.target.wants").join(&unit_name);

    let availability = check_systemd_user_available(env, runner);
    let systemd_ok = matches!(availability, SystemdAvailability::Available);
    let mut warnings: Vec<String> = Vec::new();
    let mut disable_succeeded = false;

    if systemd_ok {
        match run_systemctl(runner, &["--user", "disable", "--now", &unit_name]) {
            Ok(out) if out.success => {
                disable_succeeded = true;
            }
            Ok(out) => {
                let msg = out.stderr.trim();
                let detail = if msg.is_empty() {
                    format!("exit code {:?}", out.exit_code)
                } else {
                    msg.to_owned()
                };
                warnings.push(format!(
                    "systemctl --user disable --now {unit_name} failed ({detail}); removed unit/wants files directly"
                ));
            }
            Err(err) => {
                warnings.push(format!(
                    "failed executing systemctl --user disable --now {unit_name} ({err}); removed unit/wants files directly"
                ));
            }
        }
    }

    let removed_wants = remove_verified_wants_symlink(&wants_path)?;
    let removed_unit = remove_verified_regular_file(&path)?;
    let removed = removed_unit || removed_wants;

    match availability {
        SystemdAvailability::Available => {}
        SystemdAvailability::Unavailable(reason) if removed => {
            warnings.push(format!(
                "systemd --user bus unavailable ({reason}); removed unit/wants files directly without stopping any running process via systemctl"
            ));
        }
        SystemdAvailability::TimedOut(msg) if removed => {
            warnings.push(format!(
                "systemd --user timed out ({msg}); removed unit/wants files directly without stopping any running process via systemctl"
            ));
        }
        SystemdAvailability::Unavailable(_) | SystemdAvailability::TimedOut(_) => {}
    }

    if systemd_ok {
        match run_systemctl(runner, &["--user", "daemon-reload"]) {
            Ok(out) if out.success => {}
            Ok(out) => {
                let msg = out.stderr.trim();
                warnings.push(format!(
                    "systemctl --user daemon-reload failed: {}",
                    if msg.is_empty() { "non-zero exit" } else { msg }
                ));
            }
            Err(err) => {
                warnings.push(format!(
                    "failed executing systemctl --user daemon-reload: {err}"
                ));
            }
        }
    }

    let mut removed_paths = Vec::new();
    if removed_unit {
        removed_paths.push(path.display().to_string());
    }
    if removed_wants {
        removed_paths.push(wants_path.display().to_string());
    }
    let detail = if removed {
        let joined = removed_paths.join(" and ");
        if disable_succeeded && warnings.is_empty() {
            format!("disabled and removed {joined}")
        } else {
            format!("removed {joined} (warning: {})", warnings.join("; "))
        }
    } else if warnings.is_empty() {
        format!("already absent ({})", path.display())
    } else {
        format!(
            "already absent ({}; warning: {})",
            path.display(),
            warnings.join("; ")
        )
    };

    Ok(AddonServiceUninstallOutcome {
        name: name.to_owned(),
        platform: ServicePlatform::Systemd,
        label: unit_name,
        unit_path: path.display().to_string(),
        removed,
        detail,
        warnings,
    })
}
