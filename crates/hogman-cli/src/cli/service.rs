//! CLI command handlers for `hogman service {install,status,start,stop,restart,uninstall}`
//! and non-fatal post-enrollment auto-setup helpers for `hogman init` and `hogman join`.

use std::path::Path;

use crate::browser_setup::{BrowserSetupEnv, BrowserSetupInstallRequest, install_browser_setup};
use crate::native_host::AllowedOrigins;
use crate::service::{
    CommandRunner, ServiceEnv, ServiceInstallOutcome, ServiceInstallRequest, ServiceKind,
    SystemCommandRunner, find_sibling_hostd_binary, install_service, resolve_service_binary,
    restart_service, service_status, start_service, stop_service, uninstall_service,
};

use super::{CliContext, ServiceCommand};

/// Non-fatal summary produced by automatic per-user service & browser registration on
/// `hogman init` and `hogman join`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoSetupReport {
    pub info_lines: Vec<String>,
    pub warning_lines: Vec<String>,
}

fn env_var_truthy(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|v| {
        let trimmed = v.trim();
        !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
            && !trimmed.eq_ignore_ascii_case("no")
    })
}

/// Runs post-enrollment service & browser Native Messaging auto-setup using injectable
/// environments and command runner (never fails the caller's completed `init`/`join`).
#[allow(clippy::too_many_arguments)]
pub fn run_post_enrollment_setup(
    svc_env: &ServiceEnv,
    browser_env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
    install_daemon: bool,
    install_hostd: bool,
    run_browser_setup: bool,
    hogman_bin: &Path,
    hostd_bin: Option<&Path>,
) -> AutoSetupReport {
    let mut report = AutoSetupReport::default();

    if install_daemon {
        match install_service(
            svc_env,
            runner,
            &ServiceInstallRequest {
                kind: ServiceKind::Daemon,
                binary_path: hogman_bin.to_path_buf(),
                hostd_config: None,
            },
        ) {
            Ok(ServiceInstallOutcome::Installed {
                label,
                unit_path,
                wants_symlink_path,
                ..
            }) => {
                let extra = match wants_symlink_path {
                    Some(wants) => format!(", wants symlink: {wants}"),
                    None => String::new(),
                };
                report.info_lines.push(format!(
                    "Background service installed: {label} ({unit_path}{extra}) — manage with `hogman service status|stop|uninstall`."
                ));
            }
            Ok(ServiceInstallOutcome::Skipped { hint, .. }) => {
                report.info_lines.push(hint);
            }
            Err(err) => {
                report.warning_lines.push(format!(
                    "Warning: could not auto-install hogman-daemon service ({err}); run `hogman service install` or `hogman daemon` manually."
                ));
            }
        }
    }

    if install_hostd {
        match hostd_bin {
            Some(path) => match install_service(
                svc_env,
                runner,
                &ServiceInstallRequest {
                    kind: ServiceKind::Hostd,
                    binary_path: path.to_path_buf(),
                    hostd_config: None,
                },
            ) {
                Ok(ServiceInstallOutcome::Installed {
                    label,
                    unit_path,
                    wants_symlink_path,
                    ..
                }) => {
                    let extra = match wants_symlink_path {
                        Some(wants) => format!(", wants symlink: {wants}"),
                        None => String::new(),
                    };
                    report.info_lines.push(format!(
                        "Background service installed: {label} ({unit_path}{extra}) — manage with `hogman service status --hostd|stop --hostd|uninstall --hostd`."
                    ));
                }
                Ok(ServiceInstallOutcome::Skipped { hint, .. }) => {
                    report.info_lines.push(hint);
                }
                Err(err) => {
                    report.warning_lines.push(format!(
                        "Warning: could not auto-install hogman-hostd service ({err}); run `hogman service install --hostd` or `hogman-hostd serve` manually."
                    ));
                }
            },
            None => {
                report.info_lines.push(
                    "Hint: sibling `hogman-hostd` binary not found next to `hogman`; install `hogman-hostd` and run `hogman service install --hostd` once approved."
                        .to_owned(),
                );
            }
        }
    }

    if run_browser_setup {
        match install_browser_setup(
            browser_env,
            runner,
            &BrowserSetupInstallRequest {
                binary_path: hogman_bin.to_path_buf(),
                register_all: false,
                allowed_origins: AllowedOrigins::official(),
            },
        ) {
            Ok(outcome) if !outcome.registered.is_empty() => {
                let names: Vec<&str> = outcome
                    .registered
                    .iter()
                    .map(|e| e.display_name.as_str())
                    .collect();
                report.info_lines.push(format!(
                    "Browser Native Messaging registered for: {} (manage with `hogman browser-setup --status|--uninstall`).",
                    names.join(", ")
                ));
            }
            Ok(_) => {
                report.warning_lines.push(
                    "Note: no supported browsers detected for automatic Native Messaging setup; open Chrome/Firefox once and run `hogman browser-setup`."
                        .to_owned(),
                );
            }
            Err(err) => {
                report.warning_lines.push(format!(
                    "Warning: could not auto-register browser Native Messaging ({err}); run `hogman browser-setup` manually."
                ));
            }
        }
    }

    report
}

/// Formats `AutoSetupReport.info_lines` into concise checkmarks for default (`verbose == false`)
/// human output while preserving actionable non-fatal skip hints.
pub(crate) fn format_concise_auto_setup_lines(info_lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut services_ready_emitted = false;
    for line in info_lines {
        if line.starts_with("Background service installed:") {
            if !services_ready_emitted {
                out.push("✓ Background services running".to_owned());
                services_ready_emitted = true;
            }
        } else if let Some(rest) = line.strip_prefix("Browser Native Messaging registered for: ") {
            let names = rest.split(" (manage with ").next().unwrap_or(rest).trim();
            out.push(format!("✓ Browser extension bridge ready ({names})"));
        } else if line.starts_with("Hint: sibling `hogman-hostd`") {
            continue;
        } else {
            out.push(line.clone());
        }
    }
    out
}

/// Returns `true` when post-enrollment auto-service setup is permitted for this invocation.
pub(super) fn is_auto_service_enabled(ctx: &CliContext, no_service: bool) -> bool {
    ctx.using_default_state_dir
        && !no_service
        && !env_var_truthy("HOGMAN_NO_SERVICE")
        && ctx.config.auto_service_enabled()
}

/// Guarded production entry point called after `hogman init` or `hogman knock`.
///
/// Strictly skips touching host user directories whenever `--state-dir` / `HOGMAN_STATE_DIR`
/// is overridden, `--offline` or `--no-service` is passed, or `HOGMAN_NO_SERVICE=1` is set.
pub(super) fn maybe_auto_setup_after_enrollment(
    ctx: &CliContext,
    offline: bool,
    no_service: bool,
    no_browser_setup: bool,
    install_daemon: bool,
    install_hostd: bool,
) {
    maybe_auto_setup_after_enrollment_with_verbosity(
        ctx,
        offline,
        no_service,
        no_browser_setup,
        install_daemon,
        install_hostd,
        false,
    );
}

/// Verbosity-aware variant of [`maybe_auto_setup_after_enrollment`]:
/// when `verbose == false`, prints concise `✓` lines; when `verbose == true`, prints the full
/// `report.info_lines` verbatim (including unit labels, plist paths, and manage commands).
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_auto_setup_after_enrollment_with_verbosity(
    ctx: &CliContext,
    offline: bool,
    no_service: bool,
    no_browser_setup: bool,
    install_daemon: bool,
    install_hostd: bool,
    verbose: bool,
) {
    if !ctx.using_default_state_dir || offline || no_service || env_var_truthy("HOGMAN_NO_SERVICE")
    {
        return;
    }
    let effective_install_daemon = install_daemon && ctx.config.auto_service_enabled();
    let effective_install_hostd = install_hostd && ctx.config.auto_service_enabled();
    let run_browser =
        install_daemon && !no_browser_setup && ctx.config.auto_browser_setup_enabled();
    if !effective_install_daemon && !effective_install_hostd && !run_browser {
        return;
    }
    let Ok(hogman_bin) = std::env::current_exe() else {
        if !ctx.json {
            eprintln!(
                "Warning: could not determine current `hogman` path for automatic service setup; run `hogman service install` manually."
            );
        }
        return;
    };
    let hostd_bin = if effective_install_hostd {
        find_sibling_hostd_binary()
    } else {
        None
    };
    let svc_env = ServiceEnv::from_system(ctx.state_dir.clone());
    let browser_env = BrowserSetupEnv::from_system(ctx.state_dir.clone());
    let runner = SystemCommandRunner::new();

    let report = run_post_enrollment_setup(
        &svc_env,
        &browser_env,
        &runner,
        effective_install_daemon,
        effective_install_hostd,
        run_browser,
        &hogman_bin,
        hostd_bin.as_deref(),
    );

    if ctx.json {
        // Never pollute JSON stdout; surface non-fatal warnings on stderr only.
        for warn_line in &report.warning_lines {
            eprintln!("{warn_line}");
        }
    } else {
        if verbose {
            for line in &report.info_lines {
                println!("{line}");
            }
        } else {
            for line in format_concise_auto_setup_lines(&report.info_lines) {
                println!("{line}");
            }
        }
        for warn_line in &report.warning_lines {
            eprintln!("{warn_line}");
        }
    }
}

/// Ensures the per-user `hogman-hostd` background service is installed and running locally when
/// the user invokes `hogman share` on a verified host device (`#4665` §3, `#4669`).
///
/// Strictly skips touching host user directories whenever `--state-dir` / `HOGMAN_STATE_DIR`
/// is overridden, `--offline` is set, or `HOGMAN_NO_SERVICE=1` is set.
pub(super) fn maybe_auto_setup_hostd_on_share(ctx: &CliContext, offline: bool) {
    if !ctx.using_default_state_dir
        || offline
        || env_var_truthy("HOGMAN_NO_SERVICE")
        || !ctx.config.auto_service_enabled()
    {
        return;
    }
    let svc_env = ServiceEnv::from_system(ctx.state_dir.clone());
    let runner = SystemCommandRunner::new();
    match service_status(&svc_env, &runner, ServiceKind::Hostd) {
        Ok(st) if st.installed && st.running => {}
        Ok(st) if st.installed => match start_service(&svc_env, &runner, ServiceKind::Hostd) {
            Ok(_) => {
                if !ctx.json {
                    eprintln!("Started hogman-hostd background service.");
                }
            }
            Err(err) => {
                eprintln!(
                    "Warning: could not auto-start hogman-hostd service ({err}); run `hogman service start --hostd` manually."
                );
            }
        },
        _ => match find_sibling_hostd_binary() {
            Some(path) => match install_service(
                &svc_env,
                &runner,
                &ServiceInstallRequest {
                    kind: ServiceKind::Hostd,
                    binary_path: path,
                    hostd_config: None,
                },
            ) {
                Ok(ServiceInstallOutcome::Installed {
                    label, unit_path, ..
                }) => {
                    if !ctx.json {
                        eprintln!(
                            "Background service installed: {label} ({unit_path}) — manage with `hogman service status --hostd|stop --hostd|uninstall --hostd`."
                        );
                    }
                }
                Ok(ServiceInstallOutcome::Skipped { hint, .. }) => {
                    if !ctx.json {
                        eprintln!("{hint}");
                    }
                }
                Err(err) => {
                    eprintln!(
                        "Warning: could not auto-install hogman-hostd service ({err}); run `hogman service install --hostd` or `hogman-hostd serve` manually."
                    );
                }
            },
            None => {
                if !ctx.json {
                    eprintln!(
                        "Hint: sibling `hogman-hostd` binary not found next to `hogman`; install `hogman-hostd` and run `hogman service install --hostd`."
                    );
                }
            }
        },
    }
}

pub(super) fn run_service(ctx: &CliContext, action: ServiceCommand) -> anyhow::Result<()> {
    let env = ServiceEnv::from_system(ctx.state_dir.clone());
    let runner = SystemCommandRunner::new();

    match action {
        ServiceCommand::Install {
            hostd,
            binary,
            hostd_binary,
            config,
        } => {
            let kind = if hostd {
                ServiceKind::Hostd
            } else {
                ServiceKind::Daemon
            };
            let binary_path = resolve_service_binary(kind, binary, hostd_binary)?;
            let outcome = install_service(
                &env,
                &runner,
                &ServiceInstallRequest {
                    kind,
                    binary_path,
                    hostd_config: config,
                },
            )?;
            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                match outcome {
                    ServiceInstallOutcome::Installed {
                        label,
                        unit_path,
                        wants_symlink_path,
                        started,
                        note,
                        ..
                    } => {
                        let verb = if started {
                            "Installed and started"
                        } else {
                            "Installed"
                        };
                        let flag = if hostd { " --hostd" } else { "" };
                        println!(
                            "{verb} {} service ({label}) at {unit_path}. Manage with: hogman service status{flag} | stop{flag} | uninstall{flag}",
                            kind.service_name()
                        );
                        if let Some(wants) = wants_symlink_path {
                            println!("  Wants symlink: {wants}");
                        }
                        if let Some(msg) = note {
                            println!("Note: {msg}");
                        }
                    }
                    ServiceInstallOutcome::Skipped { hint, .. } => {
                        println!("{hint}");
                    }
                }
            }
            Ok(())
        }
        ServiceCommand::Status { hostd } => {
            let kind = if hostd {
                ServiceKind::Hostd
            } else {
                ServiceKind::Daemon
            };
            let status = service_status(&env, &runner, kind)?;
            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "{} ({}, {}): {} — {}",
                    kind.service_name(),
                    status.label,
                    status.platform.as_str(),
                    if status.running {
                        "running"
                    } else if status.installed {
                        "stopped"
                    } else {
                        "not installed"
                    },
                    status.detail
                );
                println!("  Unit/Path: {}", status.unit_path);
            }
            Ok(())
        }
        ServiceCommand::Start { hostd } => {
            let kind = if hostd {
                ServiceKind::Hostd
            } else {
                ServiceKind::Daemon
            };
            let msg = start_service(&env, &runner, kind)?;
            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "service": kind.service_name(),
                        "message": msg,
                    }))?
                );
            } else {
                println!("{msg}");
            }
            Ok(())
        }
        ServiceCommand::Stop { hostd } => {
            let kind = if hostd {
                ServiceKind::Hostd
            } else {
                ServiceKind::Daemon
            };
            let msg = stop_service(&env, &runner, kind)?;
            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "service": kind.service_name(),
                        "message": msg,
                    }))?
                );
            } else {
                println!("{msg}");
            }
            Ok(())
        }
        ServiceCommand::Restart { hostd } => {
            let kind = if hostd {
                ServiceKind::Hostd
            } else {
                ServiceKind::Daemon
            };
            let msg = restart_service(&env, &runner, kind)?;
            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "service": kind.service_name(),
                        "message": msg,
                    }))?
                );
            } else {
                println!("{msg}");
            }
            Ok(())
        }
        ServiceCommand::Uninstall { hostd, all } => {
            let kinds: Vec<ServiceKind> = if all {
                vec![ServiceKind::Daemon, ServiceKind::Hostd]
            } else if hostd {
                vec![ServiceKind::Hostd]
            } else {
                vec![ServiceKind::Daemon]
            };
            let mut outcomes = Vec::with_capacity(kinds.len());
            for kind in kinds {
                outcomes.push(uninstall_service(&env, &runner, kind)?);
            }
            if ctx.json {
                if outcomes.len() == 1 {
                    println!("{}", serde_json::to_string_pretty(&outcomes[0])?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&outcomes)?);
                }
            } else {
                for out in &outcomes {
                    println!(
                        "{} ({}): {}",
                        out.kind.service_name(),
                        out.label,
                        out.detail
                    );
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::format_concise_auto_setup_lines;

    #[test]
    fn format_concise_auto_setup_lines_summarizes_and_dedupes() {
        let info = vec![
            "Background service installed: network.hogman.daemon (/tmp/daemon.plist) — manage with `hogman service status|stop|uninstall`.".to_owned(),
            "Background service installed: network.hogman.hostd (/tmp/hostd.plist) — manage with `hogman service status --hostd|stop --hostd|uninstall --hostd`.".to_owned(),
            "Hint: sibling `hogman-hostd` binary not found next to `hogman`; install `hogman-hostd` and run `hogman service install --hostd` once approved.".to_owned(),
            "Browser Native Messaging registered for: Chrome, Firefox (manage with `hogman browser-setup --status|--uninstall`).".to_owned(),
            "systemd --user is not available here; run 'hogman daemon' in the foreground when needed.".to_owned(),
        ];
        assert_eq!(
            format_concise_auto_setup_lines(&info),
            vec![
                "✓ Background services running".to_owned(),
                "✓ Browser extension bridge ready (Chrome, Firefox)".to_owned(),
                "systemd --user is not available here; run 'hogman daemon' in the foreground when needed.".to_owned(),
            ]
        );
    }
}
