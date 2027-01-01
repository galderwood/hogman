//! CLI command handlers for `hogman service {install,status,start,stop,restart,uninstall}`
//! and non-fatal post-enrollment auto-setup helpers for `hogman init`, `hogman knock`,
//! and `hogman share`.

use std::path::Path;

use anyhow::bail;
use serde::Serialize;

use crate::browser_setup::{
    BrowserSetupEnv, BrowserSetupInstallRequest, BrowserSetupUninstallOutcome,
    install_browser_setup, uninstall_browser_setup,
};
use crate::native_host::AllowedOrigins;
use crate::service::{
    AddonServiceStatus, CommandRunner, ManagedServicesLedger, ServiceEnv, ServiceInstallOutcome,
    ServiceInstallRequest, ServiceKind, ServiceStatus, SystemCommandRunner, addon_service_status,
    install_service, load_services_ledger_optional, resolve_service_binary, restart_addon_service,
    restart_service, save_services_ledger, service_status, start_addon_service, start_service,
    stop_addon_service, stop_service, uninstall_addon_service, uninstall_service,
    validate_addon_service_slug,
};

use super::{CliContext, ServiceCommand};

/// Non-fatal summary produced by automatic per-user service & browser registration on
/// `hogman init` and `hogman knock`.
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

/// Runs post-enrollment unified `hogman-daemon` service & browser Native Messaging auto-setup
/// using injectable environments and command runner (never fails the caller's completed
/// `init`/`knock`).
pub fn run_post_enrollment_setup(
    svc_env: &ServiceEnv,
    browser_env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
    install_daemon: bool,
    run_browser_setup: bool,
    hogman_bin: &Path,
) -> AutoSetupReport {
    let mut report = AutoSetupReport::default();

    if install_daemon {
        match install_service(
            svc_env,
            runner,
            &ServiceInstallRequest {
                kind: ServiceKind::Daemon,
                binary_path: hogman_bin.to_path_buf(),
            },
        ) {
            Ok(outcome) => match outcome {
                ServiceInstallOutcome::Installed {
                    label,
                    unit_path,
                    wants_symlink_path,
                    ..
                } => {
                    let extra = match wants_symlink_path {
                        Some(wants) => format!(", wants symlink: {wants}"),
                        None => String::new(),
                    };
                    report.info_lines.push(format!(
                        "Background service installed: {label} ({unit_path}{extra}) — manage with `hogman service status|stop|uninstall`."
                    ));
                }
                ServiceInstallOutcome::Skipped { hint, .. } => {
                    report.info_lines.push(hint);
                }
            },
            Err(err) => {
                report.warning_lines.push(format!(
                    "Warning: could not auto-install hogman-daemon service ({err}); run `hogman service install` or `hogman daemon` manually."
                ));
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
                    "Browser Native Messaging registered for: {} (repair with `hogman doctor --fix`; removed on `hogman service uninstall`).",
                    names.join(", ")
                ));
            }
            Ok(_) => {
                report.warning_lines.push(
                    "Note: no supported browsers detected for automatic Native Messaging setup; open Chrome/Firefox once and run `hogman doctor --fix`."
                        .to_owned(),
                );
            }
            Err(err) => {
                report.warning_lines.push(format!(
                    "Warning: could not auto-register browser Native Messaging ({err}); run `hogman doctor --fix` manually."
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
                out.push("✓ Background service running".to_owned());
                services_ready_emitted = true;
            }
        } else if let Some(rest) = line.strip_prefix("Browser Native Messaging registered for: ") {
            let names = rest
                .split(" (manage with ")
                .next()
                .and_then(|s| s.split(" (repair with ").next())
                .unwrap_or(rest)
                .trim();
            out.push(format!("✓ Browser extension bridge ready ({names})"));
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

/// Verbosity-aware post-enrollment setup called after `hogman init` or `hogman knock`.
///
/// Strictly skips touching host user directories whenever `--state-dir` / `HOGMAN_STATE_DIR`
/// is overridden, `--offline` or `--no-service` is passed, or `HOGMAN_NO_SERVICE=1` is set.
/// When `verbose == false`, prints concise `✓` lines; when `verbose == true`, prints the full
/// `report.info_lines` verbatim (including unit labels, plist paths, and manage commands).
pub(crate) fn maybe_auto_setup_after_enrollment_with_verbosity(
    ctx: &CliContext,
    offline: bool,
    no_service: bool,
    no_browser_setup: bool,
    install_daemon: bool,
    verbose: bool,
) {
    if !ctx.using_default_state_dir || offline || no_service || env_var_truthy("HOGMAN_NO_SERVICE")
    {
        return;
    }
    let effective_install_daemon = install_daemon && ctx.config.auto_service_enabled();
    // Under `dev-client`, do not auto-overwrite the user's prod `network.hogman.browser.json`
    // Native Messaging manifest during post-enrollment setup.
    #[cfg(feature = "dev-client")]
    let run_browser = {
        let _ = no_browser_setup;
        false
    };
    #[cfg(not(feature = "dev-client"))]
    let run_browser =
        install_daemon && !no_browser_setup && ctx.config.auto_browser_setup_enabled();
    if !effective_install_daemon && !run_browser {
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
    let svc_env = ServiceEnv::from_system(ctx.state_dir.clone());
    let browser_env = BrowserSetupEnv::from_system(ctx.state_dir.clone());
    let runner = SystemCommandRunner::new();

    let report = run_post_enrollment_setup(
        &svc_env,
        &browser_env,
        &runner,
        effective_install_daemon,
        run_browser,
        &hogman_bin,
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

/// Ensures the unified per-user `hogman-daemon` background service is installed and running
/// locally when the user invokes `hogman share` on a verified host device (`#4665` §3, `G9`).
///
/// Strictly skips touching host user directories whenever `--state-dir` / `HOGMAN_STATE_DIR`
/// is overridden, `--offline` is set, or `HOGMAN_NO_SERVICE=1` is set.
pub(super) fn maybe_auto_setup_daemon_on_share(ctx: &CliContext, offline: bool) {
    if !ctx.using_default_state_dir
        || offline
        || env_var_truthy("HOGMAN_NO_SERVICE")
        || !ctx.config.auto_service_enabled()
    {
        return;
    }
    let svc_env = ServiceEnv::from_system(ctx.state_dir.clone());
    let runner = SystemCommandRunner::new();
    match service_status(&svc_env, &runner, ServiceKind::Daemon) {
        Ok(st) if st.installed && st.running => {}
        Ok(st) if st.installed => {
            match start_service(&svc_env, &runner, ServiceKind::Daemon) {
                Ok(_) => {
                    if !ctx.json {
                        eprintln!("Started hogman-daemon background service.");
                    }
                }
                Err(err) => {
                    eprintln!(
                        "Warning: could not auto-start hogman-daemon service ({err}); run `hogman service start` manually."
                    );
                }
            }
        }
        _ => match std::env::current_exe() {
            Ok(hogman_bin) => match install_service(
                &svc_env,
                &runner,
                &ServiceInstallRequest {
                    kind: ServiceKind::Daemon,
                    binary_path: hogman_bin,
                },
            ) {
                Ok(ServiceInstallOutcome::Installed {
                    label, unit_path, ..
                }) => {
                    if !ctx.json {
                        eprintln!(
                            "Background service installed: {label} ({unit_path}) — manage with `hogman service status|stop|uninstall`."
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
                        "Warning: could not auto-install hogman-daemon service ({err}); run `hogman service install` or `hogman daemon` manually."
                    );
                }
            },
            Err(err) => {
                eprintln!(
                    "Warning: could not determine current `hogman` path ({err}); run `hogman service install` manually."
                );
            }
        },
    }
}

#[derive(Debug, Serialize)]
struct ServiceStatusJson<'a> {
    #[serde(flatten)]
    daemon: &'a ServiceStatus,
    #[serde(skip_serializing_if = "slice_is_empty")]
    addons: &'a [AddonServiceStatus],
}

fn slice_is_empty<T>(items: &&[T]) -> bool {
    items.is_empty()
}

fn validate_and_resolve_addon_target(
    state_dir: &Path,
    raw_name: &str,
) -> anyhow::Result<(String, ManagedServicesLedger)> {
    let trimmed = raw_name.trim();
    if matches!(trimmed, "daemon" | "dev-daemon" | "hogman-daemon" | "hogman-dev-daemon") {
        bail!(
            "omit the service name argument to target {} (e.g. `hogman service restart`)",
            ServiceKind::Daemon.service_name()
        );
    }
    validate_addon_service_slug(trimmed)?;
    let ledger = load_services_ledger_optional(state_dir)?;
    if !ledger.services.contains_key(trimmed) {
        let configured: Vec<&str> = ledger.services.keys().map(String::as_str).collect();
        if configured.is_empty() {
            bail!(
                "managed addon service '{trimmed}' is not registered (no addon services in services.json; configure [services.{trimmed}] in hogman.toml and run `hogman apply`)"
            );
        }
        bail!(
            "managed addon service '{trimmed}' is not registered in services.json (configured: {})",
            configured.join(", ")
        );
    }
    Ok((trimmed.to_owned(), ledger))
}

fn reject_name_and_all(name: &Option<String>, all: bool) -> anyhow::Result<()> {
    if name.is_some() && all {
        bail!("cannot specify both a service <name> and --all");
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct DaemonUninstallJson<'a> {
    #[serde(flatten)]
    daemon: &'a crate::service::ServiceUninstallOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    browser_setup: Option<&'a BrowserSetupUninstallOutcome>,
}

fn format_browser_uninstall_lines(outcome: &BrowserSetupUninstallOutcome) -> Vec<String> {
    let mut lines = Vec::new();
    for m in &outcome.removed_manifests {
        lines.push(format!("Removed browser manifest: {m}"));
    }
    for k in &outcome.removed_registry_keys {
        lines.push(format!("Removed browser registry key: {k}"));
    }
    if outcome.launcher_removed {
        lines.push(format!("Removed browser launcher: {}", outcome.launcher_path));
    }
    lines
}

pub(crate) fn execute_service_command(
    env: &ServiceEnv,
    browser_env: Option<&BrowserSetupEnv>,
    runner: &dyn CommandRunner,
    action: ServiceCommand,
    json: bool,
    use_color: bool,
) -> anyhow::Result<String> {
    let mut out_buf = String::new();

    match action {
        ServiceCommand::Install { binary } => {
            let binary_path = resolve_service_binary(ServiceKind::Daemon, binary)?;
            let outcome = install_service(
                env,
                runner,
                &ServiceInstallRequest {
                    kind: ServiceKind::Daemon,
                    binary_path,
                },
            )?;
            if json {
                out_buf.push_str(&serde_json::to_string_pretty(&outcome)?);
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
                        out_buf.push_str(&format!(
                            "{} {} ({label})\n",
                            super::style::ok(verb, use_color),
                            ServiceKind::Daemon.service_name(),
                        ));
                        out_buf.push_str(&format!("  Unit:   {unit_path}\n"));
                        if let Some(wants) = wants_symlink_path {
                            out_buf.push_str(&format!("  Wants:  {wants}\n"));
                        }
                        out_buf.push_str("  Manage: hogman service status | stop | uninstall");
                        if let Some(msg) = note {
                            out_buf.push_str(&format!("\n\nNote: {msg}"));
                        }
                    }
                    ServiceInstallOutcome::Skipped { hint, .. } => {
                        out_buf.push_str(&hint);
                    }
                }
            }
            Ok(out_buf)
        }
        ServiceCommand::Status => {
            let kind = ServiceKind::Daemon;
            let status = service_status(env, runner, kind)?;
            let ledger = load_services_ledger_optional(&env.state_dir)?;
            let mut addons = Vec::with_capacity(ledger.services.len());
            for name in ledger.services.keys() {
                addons.push(addon_service_status(env, runner, name)?);
            }

            if json {
                let payload = ServiceStatusJson {
                    daemon: &status,
                    addons: &addons,
                };
                out_buf.push_str(&serde_json::to_string_pretty(&payload)?);
            } else {
                let state_badge = if status.running {
                    super::style::ok("[RUNNING]", use_color)
                } else if status.installed {
                    super::style::warn("[STOPPED]", use_color)
                } else {
                    super::style::dim("[NOT INSTALLED]", use_color)
                };
                out_buf.push_str(&format!(
                    "{state_badge} {} ({}, {}) — {}\n",
                    kind.service_name(),
                    status.label,
                    status.platform.as_str(),
                    status.detail
                ));
                out_buf.push_str(&format!("  Unit/Path: {}", status.unit_path));

                for addon in &addons {
                    let badge = if addon.running {
                        super::style::ok("[RUNNING]", use_color)
                    } else if addon.installed {
                        super::style::warn("[STOPPED]", use_color)
                    } else {
                        super::style::dim("[NOT INSTALLED]", use_color)
                    };
                    out_buf.push_str(&format!(
                        "\n{badge} addon {} ({}, {}) — {}\n",
                        super::sanitize_cli_display(&addon.name),
                        addon.label,
                        addon.platform.as_str(),
                        addon.detail
                    ));
                    out_buf.push_str(&format!("  Unit/Path: {}", addon.unit_path));
                    if let Some(ref lp) = addon.log_path {
                        out_buf.push_str(&format!("\n  Log:       {lp}"));
                    }
                }
            }
            Ok(out_buf)
        }
        ServiceCommand::Start { name, all } => {
            reject_name_and_all(&name, all)?;
            if let Some(raw_name) = name {
                let (slug, _) = validate_and_resolve_addon_target(&env.state_dir, &raw_name)?;
                let msg = start_addon_service(env, runner, &slug)?;
                if json {
                    out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "service": slug,
                        "message": msg,
                    }))?);
                } else {
                    out_buf.push_str(&msg);
                }
                return Ok(out_buf);
            }
            if all {
                let ledger = load_services_ledger_optional(&env.state_dir)?;
                let mut results = Vec::new();
                let mut errors = Vec::new();
                match start_service(env, runner, ServiceKind::Daemon) {
                    Ok(msg) => results.push((ServiceKind::Daemon.service_name().to_owned(), msg)),
                    Err(err) => errors.push(format!("{}: {err}", ServiceKind::Daemon.service_name())),
                }
                for slug in ledger.services.keys() {
                    match start_addon_service(env, runner, slug) {
                        Ok(msg) => results.push((slug.clone(), msg)),
                        Err(err) => errors.push(format!("{slug}: {err}")),
                    }
                }
                if !errors.is_empty() {
                    bail!("failed starting service(s): {}", errors.join("; "));
                }
                if json {
                    let entries: Vec<_> = results
                        .iter()
                        .map(|(svc, msg)| serde_json::json!({ "service": svc, "message": msg }))
                        .collect();
                    out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "services": entries,
                    }))?);
                } else {
                    let lines: Vec<&str> = results.iter().map(|(_, m)| m.as_str()).collect();
                    out_buf.push_str(&lines.join("\n"));
                }
                return Ok(out_buf);
            }

            let msg = start_service(env, runner, ServiceKind::Daemon)?;
            if json {
                out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "service": ServiceKind::Daemon.service_name(),
                    "message": msg,
                }))?);
            } else {
                out_buf.push_str(&msg);
            }
            Ok(out_buf)
        }
        ServiceCommand::Stop { name, all } => {
            reject_name_and_all(&name, all)?;
            if let Some(raw_name) = name {
                let (slug, _) = validate_and_resolve_addon_target(&env.state_dir, &raw_name)?;
                let msg = stop_addon_service(env, runner, &slug)?;
                if json {
                    out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "service": slug,
                        "message": msg,
                    }))?);
                } else {
                    out_buf.push_str(&msg);
                }
                return Ok(out_buf);
            }
            if all {
                let ledger = load_services_ledger_optional(&env.state_dir)?;
                let mut results = Vec::new();
                let mut errors = Vec::new();
                for slug in ledger.services.keys() {
                    match stop_addon_service(env, runner, slug) {
                        Ok(msg) => results.push((slug.clone(), msg)),
                        Err(err) => errors.push(format!("{slug}: {err}")),
                    }
                }
                match stop_service(env, runner, ServiceKind::Daemon) {
                    Ok(msg) => results.push((ServiceKind::Daemon.service_name().to_owned(), msg)),
                    Err(err) => errors.push(format!("{}: {err}", ServiceKind::Daemon.service_name())),
                }
                if !errors.is_empty() {
                    bail!("failed stopping service(s): {}", errors.join("; "));
                }
                if json {
                    let entries: Vec<_> = results
                        .iter()
                        .map(|(svc, msg)| serde_json::json!({ "service": svc, "message": msg }))
                        .collect();
                    out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "services": entries,
                    }))?);
                } else {
                    let lines: Vec<&str> = results.iter().map(|(_, m)| m.as_str()).collect();
                    out_buf.push_str(&lines.join("\n"));
                }
                return Ok(out_buf);
            }

            let kind = ServiceKind::Daemon;
            let msg = stop_service(env, runner, kind)?;
            if json {
                out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "service": kind.service_name(),
                    "message": msg,
                }))?);
            } else {
                out_buf.push_str(&msg);
            }
            Ok(out_buf)
        }
        ServiceCommand::Restart { name, all } => {
            reject_name_and_all(&name, all)?;
            if let Some(raw_name) = name {
                let (slug, _) = validate_and_resolve_addon_target(&env.state_dir, &raw_name)?;
                let msg = restart_addon_service(env, runner, &slug)?;
                if json {
                    out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "service": slug,
                        "message": msg,
                    }))?);
                } else {
                    out_buf.push_str(&msg);
                }
                return Ok(out_buf);
            }
            if all {
                let ledger = load_services_ledger_optional(&env.state_dir)?;
                let mut results = Vec::new();
                let mut errors = Vec::new();
                match restart_service(env, runner, ServiceKind::Daemon) {
                    Ok(msg) => results.push((ServiceKind::Daemon.service_name().to_owned(), msg)),
                    Err(err) => errors.push(format!("{}: {err}", ServiceKind::Daemon.service_name())),
                }
                for slug in ledger.services.keys() {
                    match restart_addon_service(env, runner, slug) {
                        Ok(msg) => results.push((slug.clone(), msg)),
                        Err(err) => errors.push(format!("{slug}: {err}")),
                    }
                }
                if !errors.is_empty() {
                    bail!("failed restarting service(s): {}", errors.join("; "));
                }
                if json {
                    let entries: Vec<_> = results
                        .iter()
                        .map(|(svc, msg)| serde_json::json!({ "service": svc, "message": msg }))
                        .collect();
                    out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "services": entries,
                    }))?);
                } else {
                    let lines: Vec<&str> = results.iter().map(|(_, m)| m.as_str()).collect();
                    out_buf.push_str(&lines.join("\n"));
                }
                return Ok(out_buf);
            }

            let msg = restart_service(env, runner, ServiceKind::Daemon)?;
            if json {
                out_buf.push_str(&serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "service": ServiceKind::Daemon.service_name(),
                    "message": msg,
                }))?);
            } else {
                out_buf.push_str(&msg);
            }
            Ok(out_buf)
        }
        ServiceCommand::Uninstall { name, all } => {
            reject_name_and_all(&name, all)?;
            if let Some(raw_name) = name {
                let (slug, mut ledger) = validate_and_resolve_addon_target(&env.state_dir, &raw_name)?;
                let out = uninstall_addon_service(env, runner, &slug)?;
                ledger.services.remove(&slug);
                save_services_ledger(&env.state_dir, &ledger)?;
                if json {
                    out_buf.push_str(&serde_json::to_string_pretty(&out)?);
                } else {
                    out_buf.push_str(&format!("addon {} ({}): {}", out.name, out.label, out.detail));
                }
                return Ok(out_buf);
            }
            if all {
                let mut ledger = load_services_ledger_optional(&env.state_dir)?;
                let slugs: Vec<String> = ledger.services.keys().cloned().collect();
                let mut addon_outs = Vec::new();
                let mut errors = Vec::new();
                for slug in slugs {
                    match uninstall_addon_service(env, runner, &slug) {
                        Ok(out) => {
                            ledger.services.remove(&slug);
                            if let Err(err) = save_services_ledger(&env.state_dir, &ledger) {
                                errors.push(format!("{slug}: failed updating services.json: {err}"));
                            } else {
                                addon_outs.push(out);
                            }
                        }
                        Err(err) => errors.push(format!("{slug}: {err}")),
                    }
                }
                let daemon_out = match uninstall_service(env, runner, ServiceKind::Daemon) {
                    Ok(out) => Some(out),
                    Err(err) => {
                        errors.push(format!("{}: {err}", ServiceKind::Daemon.service_name()));
                        None
                    }
                };
                let browser_out = match browser_env {
                    Some(b_env) => match uninstall_browser_setup(b_env, runner) {
                        Ok(out) => Some(out),
                        Err(err) => {
                            errors.push(format!("browser-setup: {err}"));
                            None
                        }
                    },
                    None => None,
                };
                if !errors.is_empty() {
                    bail!("failed uninstalling service(s): {}", errors.join("; "));
                }
                if json {
                    let mut obj = serde_json::json!({
                        "daemon": daemon_out,
                        "addons": addon_outs,
                    });
                    if let Some(ref b_out) = browser_out
                        && let Some(map) = obj.as_object_mut()
                    {
                        map.insert("browser_setup".to_owned(), serde_json::to_value(b_out)?);
                    }
                    out_buf.push_str(&serde_json::to_string_pretty(&obj)?);
                } else {
                    let mut lines = Vec::new();
                    for a in &addon_outs {
                        lines.push(format!("addon {} ({}): {}", a.name, a.label, a.detail));
                    }
                    if let Some(d) = daemon_out {
                        lines.push(format!("{} ({}): {}", d.kind.service_name(), d.label, d.detail));
                    }
                    if let Some(ref b_out) = browser_out {
                        lines.extend(format_browser_uninstall_lines(b_out));
                    }
                    out_buf.push_str(&lines.join("\n"));
                }
                return Ok(out_buf);
            }

            let out = uninstall_service(env, runner, ServiceKind::Daemon)?;
            let browser_out = match browser_env {
                Some(b_env) => Some(uninstall_browser_setup(b_env, runner)?),
                None => None,
            };
            let remaining_addons: Vec<String> = load_services_ledger_optional(&env.state_dir)
                .map(|l| l.services.keys().cloned().collect())
                .unwrap_or_default();
            if json {
                let payload = DaemonUninstallJson {
                    daemon: &out,
                    browser_setup: browser_out.as_ref(),
                };
                out_buf.push_str(&serde_json::to_string_pretty(&payload)?);
            } else {
                out_buf.push_str(&format!(
                    "{} ({}): {}",
                    out.kind.service_name(),
                    out.label,
                    out.detail
                ));
                if let Some(ref b_out) = browser_out {
                    for line in format_browser_uninstall_lines(b_out) {
                        out_buf.push('\n');
                        out_buf.push_str(&line);
                    }
                }
                if !remaining_addons.is_empty() {
                    out_buf.push_str(&format!(
                        "\nNote: {} managed addon service(s) remain installed ({}). Run `hogman service uninstall --all` or `hogman service uninstall <name>` to remove them.",
                        remaining_addons.len(),
                        remaining_addons.join(", ")
                    ));
                }
            }
            Ok(out_buf)
        }
    }
}

pub(super) fn run_service(ctx: &CliContext, action: ServiceCommand) -> anyhow::Result<()> {
    let env = ServiceEnv::from_system(ctx.state_dir.clone());
    let browser_env = ctx
        .using_default_state_dir
        .then(|| BrowserSetupEnv::from_system(ctx.state_dir.clone()));
    let runner = SystemCommandRunner::new();
    let use_color = super::style::stdout_color(ctx.json);
    let rendered = execute_service_command(
        &env,
        browser_env.as_ref(),
        &runner,
        action,
        ctx.json,
        use_color,
    )?;
    println!("{rendered}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use crate::cli::{Cli, Commands};

    use super::format_concise_auto_setup_lines;

    #[test]
    fn format_concise_auto_setup_lines_summarizes_and_dedupes() {
        let info = vec![
            "Background service installed: network.hogman.daemon (/tmp/daemon.plist) — manage with `hogman service status|stop|uninstall`.".to_owned(),
            "Browser Native Messaging registered for: Chrome, Firefox (manage with `hogman browser-setup --status|--uninstall`).".to_owned(),
            "systemd --user is not available here; run 'hogman daemon' in the foreground when needed.".to_owned(),
        ];
        assert_eq!(
            format_concise_auto_setup_lines(&info),
            vec![
                "✓ Background service running".to_owned(),
                "✓ Browser extension bridge ready (Chrome, Firefox)".to_owned(),
                "systemd --user is not available here; run 'hogman daemon' in the foreground when needed.".to_owned(),
            ]
        );
    }

    #[cfg(unix)]
    struct TestRunner {
        calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    }

    #[cfg(unix)]
    impl TestRunner {
        fn new() -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[cfg(unix)]
    impl crate::service::CommandRunner for TestRunner {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<crate::service::CmdOutput> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_owned(), args.to_vec()));
            let stdout = if args.first().map(String::as_str) == Some("print") {
                let target = args.get(1).map(String::as_str).unwrap_or("");
                let pid = if target.contains("auth-bridge") {
                    4411
                } else {
                    4400
                };
                format!("{target} = {{\n  state = running\n  pid = {pid}\n}}\n")
            } else {
                String::new()
            };
            Ok(crate::service::CmdOutput {
                success: true,
                exit_code: Some(0),
                stdout,
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn d129_cli_service_subcommands_help_and_arg_conflicts() {
        // Exact subcommands under `hogman service` — ZERO new subcommands!
        let root = Cli::command();
        let svc_cmd = root
            .get_subcommands()
            .find(|c| c.get_name() == "service")
            .expect("service subcommand");
        let sub_names: Vec<&str> = svc_cmd.get_subcommands().map(|c| c.get_name()).collect();
        assert_eq!(
            sub_names,
            vec!["install", "status", "start", "stop", "restart", "uninstall"]
        );

        // Parse default, named addon, and --all forms cleanly.
        for argv in [
            vec!["hogman", "service", "status"],
            vec!["hogman", "service", "start"],
            vec!["hogman", "service", "start", "auth-bridge"],
            vec!["hogman", "service", "start", "--all"],
            vec!["hogman", "service", "stop", "auth-bridge"],
            vec!["hogman", "service", "stop", "--all"],
            vec!["hogman", "service", "restart", "auth-bridge"],
            vec!["hogman", "service", "restart", "--all"],
            vec!["hogman", "service", "uninstall", "auth-bridge"],
            vec!["hogman", "service", "uninstall", "--all"],
        ] {
            let parsed = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
            assert!(matches!(parsed.command, Commands::Service { .. }));
        }

        // Reject passing BOTH <name> AND --all on start|stop|restart|uninstall!
        for sub in ["start", "stop", "restart", "uninstall"] {
            assert!(
                Cli::try_parse_from(["hogman", "service", sub, "auth-bridge", "--all"]).is_err(),
                "`hogman service {sub} <name> --all` must be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn d129_cli_service_targeting_status_daemon_addon_and_all() {
        use std::path::PathBuf;

        use crate::cli::ServiceCommand;
        use crate::service::{
            ManagedAddonServiceSpec, ManagedServicesLedger, ServiceEnv, ServiceKind,
            ServicePlatform, load_services_ledger_optional, save_services_ledger,
        };

        use super::execute_service_command;
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let tmp = std::env::temp_dir().join(format!("hm-cli-svc-{}", hex::encode(rnd)));
        let state_dir = tmp.join("state");
        let agents_dir = tmp.join("LaunchAgents");
        std::fs::create_dir_all(&agents_dir).unwrap();

        let daemon_label = crate::service::launchd::launchd_label(ServiceKind::Daemon);
        let addon_label = crate::service::launchd::launchd_addon_label("auth-bridge").unwrap();
        let daemon_plist = agents_dir.join(format!("{daemon_label}.plist"));
        let addon_plist = agents_dir.join(format!("{addon_label}.plist"));
        std::fs::write(&daemon_plist, b"<plist/>").unwrap();
        std::fs::write(&addon_plist, b"<plist/>").unwrap();

        let env = ServiceEnv {
            platform: ServicePlatform::Launchd,
            home_dir: Some(tmp.clone()),
            xdg_config_home: None,
            xdg_runtime_dir: None,
            state_dir: state_dir.clone(),
            service_dir_override: Some(agents_dir),
            uid: Some(501),
            sudo_uid: None,
            windows_user_sid: None,
            hogman_bin: None,
        };

        // 1. With zero addons, status --json stays flat (no "addons" key).
        let r0 = TestRunner::new();
        let json_no_addons =
            execute_service_command(&env, None, &r0, ServiceCommand::Status, true, false).unwrap();
        let val0: serde_json::Value = serde_json::from_str(&json_no_addons).unwrap();
        assert_eq!(val0["running"], true);
        assert!(val0.get("addons").is_none());

        // Seed services.json with `auth-bridge`.
        let mut ledger = ManagedServicesLedger::empty();
        ledger.services.insert(
            "auth-bridge".to_owned(),
            ManagedAddonServiceSpec {
                exec: vec!["/usr/local/bin/auth-bridge".to_owned()],
                cwd: None,
            },
        );
        save_services_ledger(&state_dir, &ledger).unwrap();

        // 2. Status displays daemon + managed addon (PID + macOS log path) in human & JSON!
        let r_st = TestRunner::new();
        let status_human =
            execute_service_command(&env, None, &r_st, ServiceCommand::Status, false, false)
                .unwrap();
        assert!(status_human.contains(ServiceKind::Daemon.service_name()));
        assert!(status_human.contains("addon auth-bridge"));
        assert!(status_human.contains("pid 4411"));
        assert!(status_human.contains("addon-auth-bridge.log"));

        let status_json =
            execute_service_command(&env, None, &r_st, ServiceCommand::Status, true, false)
                .unwrap();
        let val_st: serde_json::Value = serde_json::from_str(&status_json).unwrap();
        assert_eq!(val_st["addons"][0]["name"], "auth-bridge");
        assert_eq!(val_st["addons"][0]["pid"], 4411);
        assert!(
            val_st["addons"][0]["log_path"]
                .as_str()
                .unwrap()
                .ends_with("addon-auth-bridge.log")
        );

        // 3. Default `restart` (no arg) targets ONLY daemon (never bounces addons!).
        let r_def = TestRunner::new();
        execute_service_command(
            &env,
            None,
            &r_def,
            ServiceCommand::Restart {
                name: None,
                all: false,
            },
            false,
            false,
        )
        .unwrap();
        assert!(
            r_def
                .calls()
                .iter()
                .all(|(_, args)| !args.iter().any(|a| a.contains("auth-bridge"))),
            "default restart must target ONLY daemon"
        );

        // 4. Named `restart auth-bridge` targets ONLY auth-bridge; unknown addon & `daemon` rejected!
        let r_named = TestRunner::new();
        execute_service_command(
            &env,
            None,
            &r_named,
            ServiceCommand::Restart {
                name: Some("auth-bridge".to_owned()),
                all: false,
            },
            false,
            false,
        )
        .unwrap();
        assert!(
            r_named
                .calls()
                .iter()
                .any(|(_, args)| args.iter().any(|a| a.contains("auth-bridge")))
        );
        assert!(
            execute_service_command(
                &env,
                None,
                &TestRunner::new(),
                ServiceCommand::Restart {
                    name: Some("unknown-svc".to_owned()),
                    all: false,
                },
                false,
                false,
            )
            .is_err()
        );
        assert!(
            execute_service_command(
                &env,
                None,
                &TestRunner::new(),
                ServiceCommand::Restart {
                    name: Some("daemon".to_owned()),
                    all: false,
                },
                false,
                false,
            )
            .is_err()
        );

        // 5. Default `uninstall` removes daemon ONLY and prints hint about remaining managed addons!
        let r_un_def = TestRunner::new();
        let un_msg = execute_service_command(
            &env,
            None,
            &r_un_def,
            ServiceCommand::Uninstall {
                name: None,
                all: false,
            },
            false,
            false,
        )
        .unwrap();
        assert!(!daemon_plist.exists());
        assert!(addon_plist.exists(), "default uninstall must leave addon intact");
        assert!(
            un_msg.contains("auth-bridge") && un_msg.contains("--all"),
            "default uninstall must print remaining-addons hint: {un_msg}"
        );

        // 6. `uninstall --all` removes both addons (updating services.json) and daemon!
        std::fs::write(&daemon_plist, b"<plist/>").unwrap();
        let r_un_all = TestRunner::new();
        execute_service_command(
            &env,
            None,
            &r_un_all,
            ServiceCommand::Uninstall {
                name: None,
                all: true,
            },
            false,
            false,
        )
        .unwrap();
        assert!(!daemon_plist.exists());
        assert!(!addon_plist.exists());
        assert!(
            load_services_ledger_optional(&state_dir)
                .unwrap()
                .services
                .is_empty(),
            "uninstall --all must clear removed addons from services.json"
        );

        let _ = PathBuf::from(&tmp);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn service_uninstall_removes_browser_setup_on_daemon_only_not_single_addon() {
        use std::os::unix::fs::PermissionsExt;

        use crate::cli::ServiceCommand;
        use crate::browser_setup::{
            BrowserPlatform, BrowserSetupEnv, BrowserSetupInstallRequest, inspect_browser_setup,
            install_browser_setup,
        };
        use crate::native_host::AllowedOrigins;
        use crate::service::{
            ManagedAddonServiceSpec, ManagedServicesLedger, ServiceEnv, ServiceKind,
            ServicePlatform, save_services_ledger,
        };

        use super::execute_service_command;

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let tmp = std::env::temp_dir().join(format!("hm-cli-svc-bs-{}", hex::encode(rnd)));
        let home_dir = tmp.join("home");
        let state_dir = tmp.join("state");
        let agents_dir = tmp.join("LaunchAgents");
        std::fs::create_dir_all(&agents_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let fake_bin = tmp.join("hogman");
        std::fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let browser_env = BrowserSetupEnv {
            platform: BrowserPlatform::MacOs,
            home_dir: Some(home_dir.clone()),
            xdg_config_home: None,
            local_app_data: None,
            app_data: None,
            state_dir: state_dir.clone(),
        };
        install_browser_setup(
            &browser_env,
            &TestRunner::new(),
            &BrowserSetupInstallRequest {
                binary_path: fake_bin,
                register_all: true,
                allowed_origins: AllowedOrigins::for_runtime().unwrap(),
            },
        )
        .expect("install browser setup in tempdir");
        let before = inspect_browser_setup(&browser_env, &TestRunner::new()).expect("inspect before");
        assert!(before.launcher_present);
        assert!(before.browsers.iter().any(|b| b.registered));

        let daemon_label = crate::service::launchd::launchd_label(ServiceKind::Daemon);
        let addon_label = crate::service::launchd::launchd_addon_label("auth-bridge").unwrap();
        std::fs::write(agents_dir.join(format!("{daemon_label}.plist")), b"<plist/>").unwrap();
        std::fs::write(agents_dir.join(format!("{addon_label}.plist")), b"<plist/>").unwrap();

        let mut ledger = ManagedServicesLedger::empty();
        ledger.services.insert(
            "auth-bridge".to_owned(),
            ManagedAddonServiceSpec {
                exec: vec!["/usr/local/bin/auth-bridge".to_owned()],
                cwd: None,
            },
        );
        save_services_ledger(&state_dir, &ledger).unwrap();

        let env = ServiceEnv {
            platform: ServicePlatform::Launchd,
            home_dir: Some(home_dir),
            xdg_config_home: None,
            xdg_runtime_dir: None,
            state_dir: state_dir.clone(),
            service_dir_override: Some(agents_dir),
            uid: Some(501),
            sudo_uid: None,
            windows_user_sid: None,
            hogman_bin: None,
        };

        // 1. Uninstalling a single addon MUST leave browser Native Messaging manifests intact!
        execute_service_command(
            &env,
            Some(&browser_env),
            &TestRunner::new(),
            ServiceCommand::Uninstall {
                name: Some("auth-bridge".to_owned()),
                all: false,
            },
            false,
            false,
        )
        .expect("single addon uninstall");
        let after_addon =
            inspect_browser_setup(&browser_env, &TestRunner::new()).expect("inspect after addon");
        assert!(
            after_addon.launcher_present && after_addon.browsers.iter().any(|b| b.registered),
            "single addon uninstall must not remove browser Native Messaging manifests"
        );

        // 2. Uninstalling the daemon (`name: None`) MUST clean up browser setup manifests & launcher!
        execute_service_command(
            &env,
            Some(&browser_env),
            &TestRunner::new(),
            ServiceCommand::Uninstall {
                name: None,
                all: false,
            },
            false,
            false,
        )
        .expect("daemon uninstall");
        let after_daemon =
            inspect_browser_setup(&browser_env, &TestRunner::new()).expect("inspect after daemon");
        assert!(
            !after_daemon.launcher_present && after_daemon.browsers.iter().all(|b| !b.registered),
            "daemon uninstall must remove browser Native Messaging manifests and launcher"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
