//! CLI handler for `hogman update [--check-only] [--version <tag>] [--releases-base-url <url>]`.

#![cfg_attr(feature = "dev-client", allow(dead_code, unused_imports))]

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use serde::Serialize;
use url::Url;

use crate::service::{
    CommandRunner, DEFAULT_COMMAND_TIMEOUT, ServiceEnv, ServiceInstallOutcome,
    ServiceInstallRequest, ServiceKind, SystemCommandRunner, format_timeout_duration,
    install_service, remove_stale_sibling_hostd_binary, restart_service, retire_legacy_user_hostd,
    service_status, start_service,
};
use crate::update::{
    PromotionKeyring, ReleaseKeyring, UpdateOutcome, UpdateProgressEvent,
    apply_update_with_progress, check_for_update_with_progress,
};

use super::CliContext;

/// Outcome of attempting to restart a running per-user background service after `hogman update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ServiceRestartResult {
    pub service: String,
    pub restarted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Serialize)]
struct UpdateJsonOutput<'a> {
    #[serde(flatten)]
    outcome: &'a UpdateOutcome,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    restarted_services: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    restart_warnings: Vec<&'a str>,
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

fn restart_manual_command() -> &'static str {
    "hogman service restart"
}

fn sanitize_service_warning(raw: &str) -> String {
    let redacted = crate::registry_client::redact_invite_tokens(raw);
    super::terminal::sanitize_cli_display(&redacted)
}

fn format_byte_size(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", (bytes as f64) / MIB)
    } else if bytes >= 1024 {
        format!("{:.0} KB", (bytes as f64) / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Renders live `hogman update` progress lines to stderr (TTY in-place progress bar/MB counter
/// or clean single-line status transitions when piped; suppressed completely under `--json`).
struct UpdateProgressRenderer<W: Write> {
    writer: W,
    is_tty: bool,
    inline_dirty: bool,
}

impl<W: Write> UpdateProgressRenderer<W> {
    fn new(writer: W, is_tty: bool) -> Self {
        Self {
            writer,
            is_tty,
            inline_dirty: false,
        }
    }

    fn on_event(&mut self, event: UpdateProgressEvent<'_>) {
        match event {
            UpdateProgressEvent::CheckingForUpdates => {
                self.finish_inline();
                let _ = writeln!(self.writer, "Checking for updates...");
                let _ = self.writer.flush();
            }
            UpdateProgressEvent::VerifyingSignatures { version } => {
                self.finish_inline();
                let _ = writeln!(
                    self.writer,
                    "Verifying Ed25519 + ML-DSA-87 signatures for {version}..."
                );
                let _ = self.writer.flush();
            }
            UpdateProgressEvent::Downloading {
                label,
                version,
                downloaded_bytes,
                total_bytes,
            } => {
                if self.is_tty {
                    match total_bytes {
                        Some(total) if total > 0 => {
                            let pct = downloaded_bytes
                                .saturating_mul(100)
                                .checked_div(total)
                                .unwrap_or(0)
                                .min(100);
                            let _ = write!(
                                self.writer,
                                "\r\x1b[2KDownloading {label} {version}... {} / {} ({pct}%)",
                                format_byte_size(downloaded_bytes),
                                format_byte_size(total)
                            );
                        }
                        _ if downloaded_bytes == 0 => {
                            let _ =
                                write!(self.writer, "\r\x1b[2KDownloading {label} {version}...");
                        }
                        _ => {
                            let _ = write!(
                                self.writer,
                                "\r\x1b[2KDownloading {label} {version}... {}",
                                format_byte_size(downloaded_bytes)
                            );
                        }
                    }
                    let _ = self.writer.flush();
                    self.inline_dirty = true;
                } else if downloaded_bytes == 0 {
                    let _ = writeln!(self.writer, "Downloading {label} {version}...");
                    let _ = self.writer.flush();
                }
            }
            UpdateProgressEvent::RetryingDownload {
                label,
                attempt,
                max_attempts,
                retry_in,
            } => {
                self.finish_inline();
                let _ = writeln!(
                    self.writer,
                    "Download of {label} interrupted; retrying (attempt {attempt}/{max_attempts}) in {}...",
                    format_timeout_duration(retry_in)
                );
                let _ = self.writer.flush();
            }
            UpdateProgressEvent::DownloadFinished {
                label,
                version,
                total_bytes,
            } => {
                let size = format_byte_size(total_bytes);
                if self.is_tty {
                    let _ = writeln!(
                        self.writer,
                        "\r\x1b[2KDownloaded {label} {version} ({size}, SHA-256 verified)."
                    );
                    self.inline_dirty = false;
                } else {
                    let _ = writeln!(
                        self.writer,
                        "Downloaded {label} {version} ({size}, SHA-256 verified)."
                    );
                }
                let _ = self.writer.flush();
            }
            UpdateProgressEvent::Installing { label, version } => {
                self.finish_inline();
                let _ = writeln!(self.writer, "Installing {label} {version}...");
                let _ = self.writer.flush();
            }
        }
    }

    fn on_restarting_service(&mut self, service_name: &str) {
        self.finish_inline();
        let _ = writeln!(self.writer, "Restarting {service_name} service...");
        let _ = self.writer.flush();
    }

    fn finish_inline(&mut self) {
        if self.inline_dirty {
            let _ = writeln!(self.writer);
            let _ = self.writer.flush();
            self.inline_dirty = false;
        }
    }
}

impl<W: Write> Drop for UpdateProgressRenderer<W> {
    fn drop(&mut self) {
        self.finish_inline();
    }
}

/// Outer thread-watchdog deadline for each service status/restart step in `hogman update`.
///
/// Allows 1 second of grace beyond [`DEFAULT_COMMAND_TIMEOUT`] (`30s`) so [`SystemCommandRunner`]
/// always kills and reaps a timed-out `launchctl`/`systemctl`/`schtasks.exe` subprocess cleanly
/// before the watchdog returns, while still bounding multi-command service operations and hung
/// custom [`CommandRunner`] implementations.
const SERVICE_STEP_WATCHDOG_TIMEOUT: Duration =
    Duration::from_secs(DEFAULT_COMMAND_TIMEOUT.as_secs() + 1);

fn run_with_timeout<T, F>(timeout: Duration, operation: &str, f: F) -> anyhow::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> anyhow::Result<T> + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("hogman-svc-op".to_owned())
        .spawn(move || {
            let res = f();
            let _ = tx.send(res);
        })
        .with_context(|| format!("failed spawning worker thread for {operation}"))?;

    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            anyhow::bail!(
                "{operation} timed out after {}",
                format_timeout_duration(timeout)
            );
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            anyhow::bail!("{operation} worker exited unexpectedly");
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn restart_updated_services_with_env<R: CommandRunner + 'static>(
    svc_env: &ServiceEnv,
    using_default_state_dir: bool,
    no_service: bool,
    check_only: bool,
    updated: bool,
    runner: Arc<R>,
    on_restart: Option<&mut dyn FnMut(&str)>,
) -> Vec<ServiceRestartResult> {
    restart_updated_services_with_env_and_timeout(
        svc_env,
        using_default_state_dir,
        no_service,
        check_only,
        updated,
        None,
        runner,
        DEFAULT_COMMAND_TIMEOUT,
        on_restart,
    )
}

#[allow(clippy::too_many_arguments)]
fn restart_updated_services_with_env_and_timeout<R: CommandRunner + 'static>(
    svc_env: &ServiceEnv,
    using_default_state_dir: bool,
    no_service: bool,
    check_only: bool,
    updated: bool,
    daemon_binary: Option<PathBuf>,
    runner: Arc<R>,
    timeout: Duration,
    on_restart: Option<&mut dyn FnMut(&str)>,
) -> Vec<ServiceRestartResult> {
    if check_only || !using_default_state_dir || no_service || !updated {
        return Vec::new();
    }

    let mut results = Vec::new();
    let manual_cmd = restart_manual_command();
    let daemon_service_name = ServiceKind::Daemon.service_name();

    let daemon_status = {
        let env_clone = svc_env.clone();
        let runner_clone = Arc::clone(&runner);
        match run_with_timeout(
            timeout,
            "inspecting hogman-daemon service status",
            move || service_status(&env_clone, runner_clone.as_ref(), ServiceKind::Daemon),
        ) {
            Ok(st) => Some(st),
            Err(err) => {
                results.push(ServiceRestartResult {
                    service: daemon_service_name.to_owned(),
                    restarted: false,
                    message: None,
                    warning: Some(sanitize_service_warning(&format!(
                        "could not inspect {daemon_service_name} service status after update ({err:#}); run `{manual_cmd}` manually if it is running."
                    ))),
                });
                None
            }
        }
    };

    let hostd_status = {
        let env_clone = svc_env.clone();
        let runner_clone = Arc::clone(&runner);
        match run_with_timeout(
            timeout,
            "inspecting legacy hogman-hostd service status",
            move || service_status(&env_clone, runner_clone.as_ref(), ServiceKind::Hostd),
        ) {
            Ok(st) => Some(st),
            Err(err) => {
                results.push(ServiceRestartResult {
                    service: ServiceKind::Hostd.service_name().to_owned(),
                    restarted: false,
                    message: None,
                    warning: Some(sanitize_service_warning(&format!(
                        "could not inspect legacy hogman-hostd service status after update ({err:#}); run `hogman service install` or `{manual_cmd}` manually."
                    ))),
                });
                None
            }
        }
    };

    let daemon_installed = daemon_status.as_ref().is_some_and(|s| s.installed);
    let daemon_was_running = daemon_status.as_ref().is_some_and(|s| s.running);
    let hostd_installed = hostd_status.as_ref().is_some_and(|s| s.installed);
    let hostd_was_running = hostd_status.as_ref().is_some_and(|s| s.running);
    let hostd_was_enabled = hostd_status.as_ref().is_some_and(|s| s.enabled);
    let has_legacy_hostd = hostd_installed || hostd_was_running || hostd_was_enabled;
    let should_run_daemon = daemon_was_running || hostd_was_running;

    // Step 1 (S6 / #5413): Retire any installed/running legacy per-user hogman-hostd unit FIRST
    // and fail closed if it refuses to stop — never deleting the legacy binary or starting
    // unified hogman-daemon while legacy hogman-hostd may still be running.
    let mut retired_hostd_note = String::new();
    let mut legacy_hostd_confirmed_stopped = hostd_status.is_some();
    if has_legacy_hostd {
        let env_clone = svc_env.clone();
        let runner_clone = Arc::clone(&runner);
        match run_with_timeout(timeout, "retiring legacy hogman-hostd service", move || {
            retire_legacy_user_hostd(&env_clone, runner_clone.as_ref())
        }) {
            Ok(ret) => {
                for warn_msg in ret.warnings {
                    results.push(ServiceRestartResult {
                        service: ServiceKind::Hostd.service_name().to_owned(),
                        restarted: false,
                        message: None,
                        warning: Some(sanitize_service_warning(&warn_msg)),
                    });
                }
                if ret.retired {
                    retired_hostd_note = if ret.removed_paths.is_empty() {
                        " Retired legacy per-user hogman-hostd service.".to_owned()
                    } else {
                        format!(
                            " Retired legacy per-user hogman-hostd (removed: {}).",
                            ret.removed_paths.join(", ")
                        )
                    };
                }
            }
            Err(err) => {
                legacy_hostd_confirmed_stopped = false;
                results.push(ServiceRestartResult {
                    service: ServiceKind::Hostd.service_name().to_owned(),
                    restarted: false,
                    message: None,
                    warning: Some(sanitize_service_warning(&format!(
                        "could not confirm legacy hogman-hostd stopped after update ({err:#}); refusing to remove legacy hogman-hostd binary or start {daemon_service_name} — stop hogman-hostd manually and run `{manual_cmd}`."
                    ))),
                });
            }
        }
    }

    if !legacy_hostd_confirmed_stopped {
        return results;
    }

    // Step 2 (S6 / #5413): Strictly AFTER confirming legacy ServiceKind::Hostd is stopped,
    // remove any stale regular-file same-UID sibling hogman-hostd / hogman-hostd.exe binary
    // (O_NOFOLLOW, never following symlinks).
    let mut removed_binary_note = String::new();
    if let Some(ref bin_path) = daemon_binary {
        match remove_stale_sibling_hostd_binary(bin_path) {
            Ok(Some(removed_path)) => {
                removed_binary_note =
                    format!(" Removed stale legacy binary {}.", removed_path.display());
            }
            Ok(None) => {}
            Err(err) => {
                results.push(ServiceRestartResult {
                    service: ServiceKind::Hostd.service_name().to_owned(),
                    restarted: false,
                    message: None,
                    warning: Some(sanitize_service_warning(&format!(
                        "could not remove stale legacy hogman-hostd binary after update ({err:#})."
                    ))),
                });
            }
        }
    }

    // Step 3 (S6 / #5413): Install/start/restart unified hogman-daemon strictly AFTER legacy
    // hostd retirement and stale binary cleanup completed.
    if daemon_status.is_some() && !daemon_installed && should_run_daemon {
        if let Some(cb) = on_restart {
            cb(daemon_service_name);
        }
        let bin_res = match daemon_binary {
            Some(path) => Ok(path),
            None => std::env::current_exe().context(
                "cannot determine hogman binary path to install unified hogman-daemon service",
            ),
        };
        match bin_res {
            Ok(bin_path) => {
                let env_clone = svc_env.clone();
                let runner_clone = Arc::clone(&runner);
                let install_res = run_with_timeout(
                    timeout,
                    "installing unified hogman-daemon service",
                    move || {
                        let mut outcome = install_service(
                            &env_clone,
                            runner_clone.as_ref(),
                            &ServiceInstallRequest {
                                kind: ServiceKind::Daemon,
                                binary_path: bin_path,
                            },
                        )?;
                        if let ServiceInstallOutcome::Installed {
                            ref mut started, ..
                        } = outcome
                            && !*started
                        {
                            start_service(&env_clone, runner_clone.as_ref(), ServiceKind::Daemon)?;
                            *started = true;
                        }
                        Ok(outcome)
                    },
                );
                match install_res {
                    Ok(ServiceInstallOutcome::Installed {
                        label,
                        started: true,
                        ..
                    }) => {
                        let mut msg = format!("Installed and started unified {label} service.");
                        msg.push_str(&retired_hostd_note);
                        msg.push_str(&removed_binary_note);
                        results.push(ServiceRestartResult {
                            service: daemon_service_name.to_owned(),
                            restarted: true,
                            message: Some(msg),
                            warning: None,
                        });
                    }
                    Ok(ServiceInstallOutcome::Installed {
                        label,
                        started: false,
                        note,
                        ..
                    }) => {
                        let extra = note.map(|n| format!(" ({n})")).unwrap_or_default();
                        results.push(ServiceRestartResult {
                            service: daemon_service_name.to_owned(),
                            restarted: false,
                            message: None,
                            warning: Some(sanitize_service_warning(&format!(
                                "installed unified {label} service{retired_hostd_note}{removed_binary_note} but could not confirm startup{extra}; run `hogman service start` manually."
                            ))),
                        });
                    }
                    Ok(ServiceInstallOutcome::Skipped { reason, hint, .. }) => {
                        results.push(ServiceRestartResult {
                            service: daemon_service_name.to_owned(),
                            restarted: false,
                            message: None,
                            warning: Some(sanitize_service_warning(&format!(
                                "skipped unified {daemon_service_name} service install ({reason}); {hint}"
                            ))),
                        });
                    }
                    Err(err) => {
                        results.push(ServiceRestartResult {
                            service: daemon_service_name.to_owned(),
                            restarted: false,
                            message: None,
                            warning: Some(sanitize_service_warning(&format!(
                                "could not migrate legacy hogman-hostd to unified {daemon_service_name} after update ({err:#}); run `hogman service install` manually."
                            ))),
                        });
                    }
                }
            }
            Err(err) => {
                results.push(ServiceRestartResult {
                    service: daemon_service_name.to_owned(),
                    restarted: false,
                    message: None,
                    warning: Some(sanitize_service_warning(&format!(
                        "could not migrate legacy hogman-hostd to unified {daemon_service_name} after update ({err:#}); run `hogman service install` manually."
                    ))),
                });
            }
        }
        return results;
    }

    if daemon_installed && should_run_daemon {
        if let Some(cb) = on_restart {
            cb(daemon_service_name);
        }
        let op_label = if daemon_was_running {
            "restarting hogman-daemon service"
        } else {
            "starting hogman-daemon service"
        };
        let env_clone = svc_env.clone();
        let runner_clone = Arc::clone(&runner);
        let action_res = run_with_timeout(timeout, op_label, move || {
            if daemon_was_running {
                restart_service(&env_clone, runner_clone.as_ref(), ServiceKind::Daemon)
            } else {
                start_service(&env_clone, runner_clone.as_ref(), ServiceKind::Daemon)
            }
        });
        match action_res {
            Ok(mut msg) => {
                msg.push_str(&retired_hostd_note);
                msg.push_str(&removed_binary_note);
                results.push(ServiceRestartResult {
                    service: daemon_service_name.to_owned(),
                    restarted: true,
                    message: Some(msg),
                    warning: None,
                });
            }
            Err(err) => {
                results.push(ServiceRestartResult {
                    service: daemon_service_name.to_owned(),
                    restarted: false,
                    message: None,
                    warning: Some(sanitize_service_warning(&format!(
                        "could not confirm restart of {daemon_service_name} service after update ({err:#}); the service may be stopped — run `{manual_cmd}` manually."
                    ))),
                });
            }
        }
    }

    results
}

pub(super) async fn run_update(
    ctx: &CliContext,
    check_only: bool,
    version: Option<String>,
    releases_base_url: Option<Url>,
) -> anyhow::Result<()> {
    #[cfg(feature = "dev-client")]
    {
        let _ = (ctx, check_only, version, releases_base_url);
        anyhow::bail!("{}", crate::dev_guard::DEV_CLIENT_UPDATE_REFUSED_MSG);
    }

    #[cfg(not(feature = "dev-client"))]
    {
        let keyring = ReleaseKeyring::production()?;
    let promotion_keyring = PromotionKeyring::production()?;
    let proxy = ctx.config.validated_proxy_url()?;
    let emit_progress = !ctx.json;
    let mut progress_renderer = emit_progress.then(|| {
        let stderr = std::io::stderr();
        let is_tty = stderr.is_terminal();
        UpdateProgressRenderer::new(stderr, is_tty)
    });
    let outcome = {
        let mut on_event = |ev: UpdateProgressEvent<'_>| {
            if let Some(ref mut renderer) = progress_renderer {
                renderer.on_event(ev);
            }
        };
        let progress_cb = emit_progress
            .then_some(&mut on_event as &mut (dyn FnMut(UpdateProgressEvent<'_>) + Send));
        if check_only {
            check_for_update_with_progress(
                &ctx.state_dir,
                releases_base_url.as_ref(),
                version.as_deref(),
                crate::CRATE_VERSION,
                proxy.as_ref(),
                &keyring,
                &promotion_keyring,
                progress_cb,
            )
            .await?
        } else {
            let current_exe = std::env::current_exe()
                .context("cannot determine current hogman executable path for self-update")?;
            apply_update_with_progress(
                &ctx.state_dir,
                &current_exe,
                releases_base_url.as_ref(),
                version.as_deref(),
                crate::CRATE_VERSION,
                proxy.as_ref(),
                &keyring,
                &promotion_keyring,
                progress_cb,
            )
            .await?
        }
    };

    let svc_env = ServiceEnv::from_system(ctx.state_dir.clone());
    let runner = Arc::new(SystemCommandRunner::new());
    let daemon_binary = outcome
        .target_path
        .clone()
        .or_else(|| std::env::current_exe().ok());
    let restart_results = {
        let mut on_restart = |service_name: &str| {
            if let Some(ref mut renderer) = progress_renderer {
                renderer.on_restarting_service(service_name);
            }
        };
        let restart_cb = emit_progress.then_some(&mut on_restart as &mut dyn FnMut(&str));
        restart_updated_services_with_env_and_timeout(
            &svc_env,
            ctx.using_default_state_dir,
            env_var_truthy("HOGMAN_NO_SERVICE"),
            check_only,
            outcome.updated,
            daemon_binary,
            runner,
            SERVICE_STEP_WATCHDOG_TIMEOUT,
            restart_cb,
        )
    };
    drop(progress_renderer);

    if ctx.json {
        let restarted_services: Vec<&str> = restart_results
            .iter()
            .filter(|r| r.restarted)
            .map(|r| r.service.as_str())
            .collect();
        let restart_warnings: Vec<&str> = restart_results
            .iter()
            .filter_map(|r| r.warning.as_deref())
            .collect();
        let json_out = UpdateJsonOutput {
            outcome: &outcome,
            restarted_services,
            restart_warnings,
        };
        println!("{}", serde_json::to_string_pretty(&json_out)?);
    } else if outcome.check_only {
        let use_color = super::style::stdout_color(ctx.json);
        if outcome.up_to_date {
            println!(
                "{} hogman {} is up to date (release serial {}).",
                super::style::ok("✓", use_color),
                outcome.current_version,
                outcome.release_serial,
            );
        } else {
            let sha_short = if outcome.sha256.len() >= 16 {
                format!("{}…", &outcome.sha256[..16])
            } else {
                outcome.sha256.clone()
            };
            println!(
                "Update available: {} -> {} (serial {})",
                outcome.current_version,
                super::style::ok(&outcome.available_version, use_color),
                outcome.release_serial,
            );
            println!("  Asset:  {}", outcome.asset_name);
            println!("  SHA256: {sha_short}");
            println!("\nRun `hogman update` to verify and install.");
        }
    } else if outcome.up_to_date {
        let use_color = super::style::stdout_color(ctx.json);
        println!(
            "{} hogman {} is already up to date (release serial {}).",
            super::style::ok("✓", use_color),
            outcome.current_version,
            outcome.release_serial,
        );
    } else {
        let use_color = super::style::stdout_color(ctx.json);
        let target = outcome
            .target_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "hogman".to_owned());
        println!(
            "{} Updated hogman {} -> {} (serial {}).",
            super::style::ok("✓", use_color),
            outcome.current_version,
            super::style::ok(&outcome.available_version, use_color),
            outcome.release_serial,
        );
        println!("  Path:     {target}");
        println!("  Verified: Ed25519 + ML-DSA-87 + SHA-256");
    }

    if !ctx.json {
        for r in &restart_results {
            if r.restarted {
                if let Some(ref msg) = r.message {
                    println!("{msg}");
                } else {
                    println!("Restarted {} service.", r.service);
                }
            } else if let Some(ref warn) = r.warning {
                eprintln!("Warning: {}", sanitize_service_warning(warn));
            }
        }
    }
    Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use crate::service::{CmdOutput, ServicePlatform};

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
            let dir =
                std::env::temp_dir().join(format!("hm-update-test-{label}-{}", hex::encode(rnd)));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct FakeRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        order_observations: Mutex<Vec<String>>,
        observed_sibling_hostd: Option<PathBuf>,
        daemon_running: bool,
        hostd_running: std::sync::atomic::AtomicBool,
        hostd_refuses_stop: bool,
        fail_restart: bool,
    }

    impl FakeRunner {
        fn new(daemon_running: bool, hostd_running: bool, fail_restart: bool) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                order_observations: Mutex::new(Vec::new()),
                observed_sibling_hostd: None,
                daemon_running,
                hostd_running: std::sync::atomic::AtomicBool::new(hostd_running),
                hostd_refuses_stop: false,
                fail_restart,
            }
        }

        fn with_sibling_observer(mut self, sibling_hostd: PathBuf) -> Self {
            self.observed_sibling_hostd = Some(sibling_hostd);
            self
        }

        fn with_hostd_refusing_stop(daemon_running: bool, hostd_running: bool) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                order_observations: Mutex::new(Vec::new()),
                observed_sibling_hostd: None,
                daemon_running,
                hostd_running: std::sync::atomic::AtomicBool::new(hostd_running),
                hostd_refuses_stop: true,
                fail_restart: false,
            }
        }

        fn recorded_calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().expect("lock").clone()
        }

        fn recorded_observations(&self) -> Vec<String> {
            self.order_observations.lock().expect("lock").clone()
        }
    }

    impl CommandRunner for FakeRunner {
        fn bootout_poll_budget(&self) -> (Duration, Duration) {
            (Duration::ZERO, Duration::ZERO)
        }

        fn run(&self, program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
            self.calls
                .lock()
                .expect("lock")
                .push((program.to_owned(), args.to_vec()));
            let joined = args.join(" ");
            let daemon_label = crate::service::launchd::launchd_label(ServiceKind::Daemon);
            let hostd_label = crate::service::launchd::launchd_label(ServiceKind::Hostd);
            if args.first().map(String::as_str) == Some("print") {
                let is_daemon = joined.contains(daemon_label);
                let is_hostd = joined.contains(hostd_label);
                let hostd_live = self.hostd_running.load(std::sync::atomic::Ordering::SeqCst);
                let running = (is_daemon && self.daemon_running) || (is_hostd && hostd_live);
                return Ok(CmdOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: if running {
                        "state = running\npid = 4242\n".to_owned()
                    } else {
                        "state = waiting\n".to_owned()
                    },
                    stderr: String::new(),
                });
            }
            if args.first().map(String::as_str) == Some("bootout") {
                if joined.contains(hostd_label) {
                    if let Some(ref p) = self.observed_sibling_hostd {
                        self.order_observations.lock().expect("lock").push(format!(
                            "bootout_hostd:sibling_exists={}",
                            std::fs::symlink_metadata(p).is_ok()
                        ));
                    }
                    if !self.hostd_refuses_stop {
                        self.hostd_running
                            .store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                return Ok(CmdOutput {
                    success: !self.hostd_refuses_stop || !joined.contains(hostd_label),
                    exit_code: Some(
                        if self.hostd_refuses_stop && joined.contains(hostd_label) {
                            5
                        } else {
                            0
                        },
                    ),
                    stdout: String::new(),
                    stderr: if self.hostd_refuses_stop && joined.contains(hostd_label) {
                        "Boot-out failed: 5: Input/output error".to_owned()
                    } else {
                        String::new()
                    },
                });
            }
            if args.first().map(String::as_str) == Some("bootstrap")
                || args.first().map(String::as_str) == Some("kickstart")
            {
                if joined.contains(daemon_label)
                    && let Some(ref p) = self.observed_sibling_hostd
                {
                    self.order_observations.lock().expect("lock").push(format!(
                        "{}_daemon:sibling_exists={}",
                        args[0],
                        std::fs::symlink_metadata(p).is_ok()
                    ));
                }
                if self.fail_restart {
                    return Ok(CmdOutput {
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: "simulated kickstart error".to_owned(),
                    });
                }
                return Ok(CmdOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            Ok(CmdOutput {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: format!("unexpected fake command: {program} {joined}"),
            })
        }
    }

    fn daemon_plist_name() -> String {
        format!(
            "{}.plist",
            crate::service::launchd::launchd_label(ServiceKind::Daemon)
        )
    }

    fn hostd_plist_name() -> String {
        format!(
            "{}.plist",
            crate::service::launchd::launchd_label(ServiceKind::Hostd)
        )
    }

    fn setup_launchd_env(tmp: &Path, install_daemon: bool, install_hostd: bool) -> ServiceEnv {
        if install_daemon {
            std::fs::write(tmp.join(daemon_plist_name()), b"plist").expect("write plist");
        }
        if install_hostd {
            std::fs::write(tmp.join(hostd_plist_name()), b"plist").expect("write plist");
        }
        ServiceEnv {
            platform: ServicePlatform::Launchd,
            home_dir: Some(tmp.to_path_buf()),
            xdg_config_home: None,
            xdg_runtime_dir: None,
            state_dir: tmp.to_path_buf(),
            service_dir_override: Some(tmp.to_path_buf()),
            uid: Some(501),
        }
    }

    #[test]
    fn restarts_running_daemon_and_retires_legacy_hostd_on_update() {
        let tmp = TestDir::new("daemon-cutover");
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = Arc::new(FakeRunner::new(true, true, false));

        let results = restart_updated_services_with_env(
            &env,
            true,
            false,
            false,
            true,
            Arc::clone(&runner),
            None,
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].service, ServiceKind::Daemon.service_name());
        assert!(results[0].restarted);
        assert!(results[0].warning.is_none());
        assert!(
            !tmp.path().join(hostd_plist_name()).exists(),
            "legacy per-user hostd plist must be retired during update"
        );
        assert!(
            results[0]
                .message
                .as_deref()
                .is_some_and(|m| m.contains("Retired legacy per-user hogman-hostd")),
            "expected retirement notice in message: {:?}",
            results[0].message
        );

        let calls = runner.recorded_calls();
        let hostd_label = crate::service::launchd::launchd_label(ServiceKind::Hostd);
        assert!(
            calls.iter().any(
                |(_, args)| args.first().map(String::as_str) == Some("bootout")
                    && args.iter().any(|s| s.contains(hostd_label))
            ),
            "expected legacy hostd bootout call, got: {calls:?}"
        );
        assert!(
            calls.iter().any(
                |(_, args)| args.first().map(String::as_str) == Some("kickstart")
                    && args.last().is_some_and(|s| s.contains("daemon"))
            ),
            "expected daemon kickstart call, got: {calls:?}"
        );
        assert!(
            !calls.iter().any(
                |(_, args)| args.first().map(String::as_str) == Some("kickstart")
                    && args.iter().any(|s| s.contains("hostd"))
            ),
            "legacy hostd must never be restarted: {calls:?}"
        );
    }

    #[test]
    fn s6_cutover_daemon_stopped_and_legacy_hostd_running_retires_hostd_and_starts_daemon() {
        // Regression for P1-4 / I-151: workstation with daemon installed & stopped while
        // legacy per-user hogman-hostd is running -> must retire hostd AND start daemon!
        let tmp = TestDir::new("s6-daemon-stopped-hostd-running");
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = Arc::new(FakeRunner::new(false, true, false));
        let mut restarted_events = Vec::new();
        let mut cb = |svc: &str| restarted_events.push(svc.to_owned());

        let results = restart_updated_services_with_env(
            &env,
            true,
            false,
            false,
            true,
            Arc::clone(&runner),
            Some(&mut cb),
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].service, ServiceKind::Daemon.service_name());
        assert!(results[0].restarted);
        assert!(results[0].warning.is_none());
        assert_eq!(
            restarted_events,
            vec![ServiceKind::Daemon.service_name().to_owned()]
        );
        assert!(
            !tmp.path().join(hostd_plist_name()).exists(),
            "legacy hostd plist must be retired and unlinked"
        );
        assert!(
            tmp.path().join(daemon_plist_name()).is_file(),
            "unified daemon plist must remain installed"
        );

        let calls = runner.recorded_calls();
        let hostd_label = crate::service::launchd::launchd_label(ServiceKind::Hostd);
        let daemon_label = crate::service::launchd::launchd_label(ServiceKind::Daemon);
        let hostd_bootout_idx = calls
            .iter()
            .position(|(_, args)| {
                args.first().map(String::as_str) == Some("bootout")
                    && args.iter().any(|s| s.contains(hostd_label))
            })
            .expect("legacy hostd must be booted out");
        let daemon_start_idx = calls
            .iter()
            .position(|(_, args)| {
                matches!(
                    args.first().map(String::as_str),
                    Some("kickstart" | "bootstrap")
                ) && args.iter().any(|s| s.contains(daemon_label))
            })
            .expect("unified daemon must be started");
        assert!(
            hostd_bootout_idx < daemon_start_idx,
            "legacy hostd must be retired BEFORE starting unified daemon: {calls:?}"
        );
    }

    #[test]
    fn s6_cutover_daemon_uninstalled_and_legacy_hostd_running_installs_and_starts_unified_daemon() {
        let tmp = TestDir::new("s6-daemon-missing-hostd-running");
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).expect("create bin dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let fake_bin = bin_dir.join("hogman");
        std::fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").expect("write fake binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let env = setup_launchd_env(tmp.path(), false, true);
        let runner = Arc::new(FakeRunner::new(false, true, false));

        let results = restart_updated_services_with_env_and_timeout(
            &env,
            true,
            false,
            false,
            true,
            Some(fake_bin),
            Arc::clone(&runner),
            DEFAULT_COMMAND_TIMEOUT,
            None,
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].service, ServiceKind::Daemon.service_name());
        assert!(
            results[0].restarted,
            "expected unified daemon install+start: {:?}",
            results[0]
        );
        assert!(results[0].warning.is_none());
        assert!(
            !tmp.path().join(hostd_plist_name()).exists(),
            "legacy hostd plist must be removed"
        );
        assert!(
            tmp.path().join(daemon_plist_name()).is_file(),
            "unified daemon plist must be created"
        );
    }

    #[test]
    fn does_not_start_installed_but_stopped_hostd_and_retires_stale_unit() {
        let tmp = TestDir::new("hostd-stopped");
        let env = setup_launchd_env(tmp.path(), false, true);
        let runner = Arc::new(FakeRunner::new(false, false, false));

        let results = restart_updated_services_with_env(
            &env,
            true,
            false,
            false,
            true,
            Arc::clone(&runner),
            None,
        );
        assert!(results.is_empty(), "stopped hostd must not start daemon");
        assert!(
            !tmp.path().join(hostd_plist_name()).exists(),
            "obsolete stopped legacy hostd plist should be retired cleanly"
        );

        let calls = runner.recorded_calls();
        assert!(
            !calls.iter().any(|(_, args)| args
                .first()
                .is_some_and(|a| a == "kickstart" || a == "bootstrap")),
            "stopped service must never be started: {calls:?}"
        );
    }

    #[test]
    fn skips_when_no_service_non_default_state_dir_or_check_only() {
        let tmp = TestDir::new("skip");
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = Arc::new(FakeRunner::new(true, true, false));

        assert!(
            restart_updated_services_with_env(
                &env,
                true,
                true,
                false,
                true,
                Arc::clone(&runner),
                None,
            )
            .is_empty()
        );
        assert!(
            restart_updated_services_with_env(
                &env,
                false,
                false,
                false,
                true,
                Arc::clone(&runner),
                None,
            )
            .is_empty()
        );
        assert!(
            restart_updated_services_with_env(
                &env,
                true,
                false,
                true,
                true,
                Arc::clone(&runner),
                None,
            )
            .is_empty()
        );
        assert!(
            restart_updated_services_with_env(
                &env,
                true,
                false,
                false,
                false,
                Arc::clone(&runner),
                None,
            )
            .is_empty()
        );
        assert!(
            runner.recorded_calls().is_empty(),
            "runner must never be called when skipped"
        );
    }

    #[test]
    fn restart_failure_produces_non_fatal_warning_without_removed_hostd_restart_flag() {
        let tmp = TestDir::new("fail");
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = Arc::new(FakeRunner::new(true, true, true));

        let results =
            restart_updated_services_with_env(&env, true, false, false, true, runner, None);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].service, ServiceKind::Daemon.service_name());
        assert!(!results[0].restarted);
        let warn_msg = results[0].warning.as_deref().expect("daemon warning");
        assert!(
            warn_msg.contains("hogman service restart")
                && warn_msg.contains("simulated kickstart error")
                && !warn_msg.contains("--hostd"),
            "unexpected warning: {warn_msg}"
        );
    }

    #[test]
    fn progress_renderer_formats_tty_inline_updates_and_clean_error_newline() {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = UpdateProgressRenderer::new(&mut buf, true);
            r.on_event(UpdateProgressEvent::CheckingForUpdates);
            r.on_event(UpdateProgressEvent::VerifyingSignatures { version: "0.2.7" });
            r.on_event(UpdateProgressEvent::Downloading {
                label: "hogman",
                version: "0.2.7",
                downloaded_bytes: 0,
                total_bytes: Some(2 * 1024 * 1024),
            });
            r.on_event(UpdateProgressEvent::Downloading {
                label: "hogman",
                version: "0.2.7",
                downloaded_bytes: 1024 * 1024,
                total_bytes: Some(2 * 1024 * 1024),
            });
            r.on_event(UpdateProgressEvent::DownloadFinished {
                label: "hogman",
                version: "0.2.7",
                total_bytes: 2 * 1024 * 1024,
            });
            r.on_event(UpdateProgressEvent::Downloading {
                label: "hogman",
                version: "0.2.8",
                downloaded_bytes: 512 * 1024,
                total_bytes: None,
            });
            // Dropping while inline_dirty=true simulates an interrupted download error.
        }
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("Checking for updates...\n"));
        assert!(out.contains("Verifying Ed25519 + ML-DSA-87 signatures for 0.2.7...\n"));
        assert!(out.contains("\r\x1b[2KDownloading hogman 0.2.7... 1.0 MB / 2.0 MB (50%)"));
        assert!(out.contains("\r\x1b[2KDownloaded hogman 0.2.7 (2.0 MB, SHA-256 verified).\n"));
        assert!(out.contains("\r\x1b[2KDownloading hogman 0.2.8... 512 KB\n"));
        assert!(
            out.ends_with('\n'),
            "interrupted TTY line must terminate with newline"
        );
    }

    #[test]
    fn progress_renderer_non_tty_emits_single_lines_without_ansi_or_chunk_spam() {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut r = UpdateProgressRenderer::new(&mut buf, false);
            r.on_event(UpdateProgressEvent::CheckingForUpdates);
            r.on_event(UpdateProgressEvent::VerifyingSignatures { version: "0.2.7" });
            r.on_event(UpdateProgressEvent::Downloading {
                label: "hogman",
                version: "0.2.7",
                downloaded_bytes: 0,
                total_bytes: Some(2 * 1024 * 1024),
            });
            r.on_event(UpdateProgressEvent::Downloading {
                label: "hogman",
                version: "0.2.7",
                downloaded_bytes: 1024 * 1024,
                total_bytes: Some(2 * 1024 * 1024),
            });
            r.on_event(UpdateProgressEvent::DownloadFinished {
                label: "hogman",
                version: "0.2.7",
                total_bytes: 2 * 1024 * 1024,
            });
            r.on_event(UpdateProgressEvent::Installing {
                label: "hogman",
                version: "0.2.7",
            });
            r.on_restarting_service("hogman-daemon");
        }
        let out = String::from_utf8(buf).unwrap();
        assert!(
            !out.contains('\r'),
            "non-TTY output must not contain CR: {out:?}"
        );
        assert!(
            !out.contains('\x1b'),
            "non-TTY output must not contain ANSI escapes: {out:?}"
        );
        assert_eq!(
            out.matches("Downloading hogman 0.2.7...").count(),
            1,
            "non-TTY output must not spam intermediate download chunks: {out:?}"
        );
        assert!(out.contains("Downloaded hogman 0.2.7 (2.0 MB, SHA-256 verified).\n"));
        assert!(out.contains("Installing hogman 0.2.7...\n"));
        assert!(out.contains("Restarting hogman-daemon service...\n"));
    }

    #[test]
    fn restart_updated_services_with_progress_reports_running_services_only() {
        let tmp = TestDir::new("restart-progress");
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = Arc::new(FakeRunner::new(true, false, false));
        let mut restarted_events = Vec::new();
        let mut cb = |svc: &str| restarted_events.push(svc.to_owned());

        let results = restart_updated_services_with_env(
            &env,
            true,
            false,
            false,
            true,
            runner,
            Some(&mut cb),
        );
        assert_eq!(results.len(), 1);
        assert_eq!(
            restarted_events,
            vec![ServiceKind::Daemon.service_name().to_owned()]
        );
    }

    /// Blocks forever inside `CommandRunner::run` until the test's `Drop` guard releases it,
    /// verifying that hung service-manager calls never hang `hogman update`.
    struct HungRunner {
        gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
        block_only_daemon_kickstart: bool,
        hostd_booted_out: std::sync::atomic::AtomicBool,
    }

    struct HungRunnerRelease(Arc<(Mutex<bool>, std::sync::Condvar)>);

    impl Drop for HungRunnerRelease {
        fn drop(&mut self) {
            let mut released = self.0.0.lock().expect("lock");
            *released = true;
            self.0.1.notify_all();
        }
    }

    impl HungRunner {
        fn new(block_only_daemon_kickstart: bool) -> (Arc<Self>, HungRunnerRelease) {
            let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let release = HungRunnerRelease(Arc::clone(&gate));
            (
                Arc::new(Self {
                    gate,
                    block_only_daemon_kickstart,
                    hostd_booted_out: std::sync::atomic::AtomicBool::new(false),
                }),
                release,
            )
        }

        fn block_until_released(&self) {
            let mut released = self.gate.0.lock().expect("lock");
            while !*released {
                released = self.gate.1.wait(released).expect("condvar wait");
            }
        }
    }

    impl CommandRunner for HungRunner {
        fn run(&self, _program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
            let joined = args.join(" ");
            let daemon_label = crate::service::launchd::launchd_label(ServiceKind::Daemon);
            let hostd_label = crate::service::launchd::launchd_label(ServiceKind::Hostd);
            if self.block_only_daemon_kickstart {
                if args.first().map(String::as_str) == Some("bootout")
                    && joined.contains(hostd_label)
                {
                    self.hostd_booted_out
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    return Ok(CmdOutput {
                        success: true,
                        exit_code: Some(0),
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                if args.first().map(String::as_str) == Some("print") {
                    if joined.contains(hostd_label)
                        && self
                            .hostd_booted_out
                            .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        return Ok(CmdOutput {
                            success: false,
                            exit_code: Some(113),
                            stdout: String::new(),
                            stderr: "Could not find service".to_owned(),
                        });
                    }
                    return Ok(CmdOutput {
                        success: true,
                        exit_code: Some(0),
                        stdout: "state = running\npid = 4242\n".to_owned(),
                        stderr: String::new(),
                    });
                }
                if args.first().map(String::as_str) == Some("kickstart")
                    && joined.contains(daemon_label)
                {
                    self.block_until_released();
                }
                return Ok(CmdOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            self.block_until_released();
            Ok(CmdOutput {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "released after test".to_owned(),
            })
        }
    }

    #[test]
    fn hung_command_runner_on_status_times_out_within_deadline_and_warns_with_manual_commands() {
        let tmp = TestDir::new("hung-status");
        let env = setup_launchd_env(tmp.path(), true, true);
        let (runner, _release) = HungRunner::new(false);

        let started = std::time::Instant::now();
        let results = restart_updated_services_with_env_and_timeout(
            &env,
            true,
            false,
            false,
            true,
            None,
            runner,
            Duration::from_millis(100),
            None,
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "hung service-manager status check must finish promptly within deadline, took {elapsed:?}"
        );
        assert_eq!(results.len(), 2);

        assert_eq!(results[0].service, ServiceKind::Daemon.service_name());
        assert!(!results[0].restarted);
        let daemon_warn = results[0]
            .warning
            .as_deref()
            .expect("daemon timeout warning");
        assert!(
            daemon_warn.contains("timed out")
                && daemon_warn.contains("hogman service restart")
                && !daemon_warn.contains("restart --hostd"),
            "unexpected daemon warning: {daemon_warn}"
        );

        assert_eq!(results[1].service, ServiceKind::Hostd.service_name());
        assert!(!results[1].restarted);
        let hostd_warn = results[1]
            .warning
            .as_deref()
            .expect("hostd timeout warning");
        assert!(
            hostd_warn.contains("timed out")
                && hostd_warn.contains("hogman service install")
                && !hostd_warn.contains("restart --hostd"),
            "unexpected hostd warning: {hostd_warn}"
        );
    }

    #[test]
    fn hung_command_runner_on_restart_retires_legacy_hostd_and_times_out_daemon_promptly() {
        let tmp = TestDir::new("hung-restart");
        let env = setup_launchd_env(tmp.path(), true, true);
        let (runner, _release) = HungRunner::new(true);

        let started = std::time::Instant::now();
        let results = restart_updated_services_with_env_and_timeout(
            &env,
            true,
            false,
            false,
            true,
            None,
            runner,
            Duration::from_millis(100),
            None,
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "hung daemon restart must time out promptly, took {elapsed:?}"
        );
        assert!(
            !tmp.path().join(hostd_plist_name()).exists(),
            "legacy hostd must still be retired cleanly before daemon restart times out"
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].service, ServiceKind::Daemon.service_name());
        assert!(!results[0].restarted);
        let daemon_warn = results[0]
            .warning
            .as_deref()
            .expect("daemon restart timeout warning");
        assert!(
            daemon_warn.contains("timed out")
                && daemon_warn.contains("service may be stopped")
                && daemon_warn.contains("hogman service restart")
                && !daemon_warn.contains("--hostd"),
            "unexpected daemon warning: {daemon_warn}"
        );
    }

    #[test]
    fn progress_renderer_formats_retry_attempt_cleanly_in_tty_and_non_tty() {
        let mut tty_buf = Vec::new();
        {
            let mut r = UpdateProgressRenderer::new(&mut tty_buf, true);
            r.on_event(UpdateProgressEvent::Downloading {
                label: "hogman",
                version: "0.2.7",
                downloaded_bytes: 512 * 1024,
                total_bytes: Some(2 * 1024 * 1024),
            });
            r.on_event(UpdateProgressEvent::RetryingDownload {
                label: "hogman",
                attempt: 2,
                max_attempts: 3,
                retry_in: Duration::from_millis(500),
            });
        }
        let tty_out = String::from_utf8(tty_buf).unwrap();
        assert!(
            tty_out
                .contains("\nDownload of hogman interrupted; retrying (attempt 2/3) in 500ms...\n"),
            "retry line must end in-flight TTY line first: {tty_out:?}"
        );

        let mut pipe_buf = Vec::new();
        {
            let mut r = UpdateProgressRenderer::new(&mut pipe_buf, false);
            r.on_event(UpdateProgressEvent::RetryingDownload {
                label: "hogman",
                attempt: 3,
                max_attempts: 3,
                retry_in: Duration::from_secs(1),
            });
        }
        let pipe_out = String::from_utf8(pipe_buf).unwrap();
        assert_eq!(
            pipe_out,
            "Download of hogman interrupted; retrying (attempt 3/3) in 1s...\n"
        );
    }

    #[test]
    fn b1_update_refuses_to_start_daemon_when_legacy_hostd_still_running_after_bootout() {
        let tmp = TestDir::new("b1-hostd-stuck-running");
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let fake_bin = bin_dir.join("hogman");
        let stale_hostd = bin_dir.join(crate::service::LEGACY_HOSTD_BINARY_NAME);
        std::fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&stale_hostd, b"#!/bin/sh\necho legacy-hostd\n").unwrap();
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = Arc::new(FakeRunner::with_hostd_refusing_stop(false, true));

        let results = restart_updated_services_with_env_and_timeout(
            &env,
            true,
            false,
            false,
            true,
            Some(fake_bin),
            Arc::clone(&runner),
            DEFAULT_COMMAND_TIMEOUT,
            None,
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].service, ServiceKind::Hostd.service_name());
        assert!(!results[0].restarted);
        let warn_msg = results[0].warning.as_deref().expect("B1 failure warning");
        assert!(
            warn_msg.contains("still running") && warn_msg.contains("refusing to remove"),
            "expected B1 fail-closed warning, got: {warn_msg}"
        );
        assert!(
            stale_hostd.exists(),
            "stale sibling hogman-hostd binary MUST NOT be removed when legacy hostd refuses to stop"
        );

        let calls = runner.recorded_calls();
        let daemon_label = crate::service::launchd::launchd_label(ServiceKind::Daemon);
        assert!(
            !calls.iter().any(|(_, args)| {
                matches!(
                    args.first().map(String::as_str),
                    Some("kickstart" | "bootstrap")
                ) && args.iter().any(|a| a.contains(daemon_label))
            }),
            "daemon MUST NOT be started while legacy hostd is still running: {calls:?}"
        );
    }

    #[test]
    fn s6_cutover_removes_stale_sibling_hostd_only_after_retirement_and_before_daemon_start() {
        let tmp = TestDir::new("s6-cutover-exact-order");
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let fake_bin = bin_dir.join("hogman");
        let stale_hostd = bin_dir.join(crate::service::LEGACY_HOSTD_BINARY_NAME);
        std::fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&stale_hostd, b"#!/bin/sh\necho old-hostd\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&stale_hostd, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Case A: daemon uninstalled, legacy hostd running -> bootout (sibling present) ->
        //         remove stale sibling -> bootstrap unified daemon (sibling absent).
        let env = setup_launchd_env(tmp.path(), false, true);
        let runner = Arc::new(
            FakeRunner::new(false, true, false).with_sibling_observer(stale_hostd.clone()),
        );

        let results = restart_updated_services_with_env_and_timeout(
            &env,
            true,
            false,
            false,
            true,
            Some(fake_bin.clone()),
            Arc::clone(&runner),
            DEFAULT_COMMAND_TIMEOUT,
            None,
        );
        assert_eq!(results.len(), 1);
        assert!(results[0].restarted, "expected daemon start: {results:?}");
        assert!(results[0].warning.is_none());
        #[cfg(feature = "dev-client")]
        {
            assert!(
                stale_hostd.exists(),
                "dev-client must NEVER remove a side-by-side prod sibling hogman-hostd binary"
            );
            assert_eq!(
                runner.recorded_observations(),
                vec![
                    "bootout_hostd:sibling_exists=true".to_owned(),
                    "bootstrap_daemon:sibling_exists=true".to_owned(),
                ]
            );
        }
        #[cfg(not(feature = "dev-client"))]
        {
            assert!(
                !stale_hostd.exists(),
                "stale sibling hogman-hostd binary must be removed after legacy hostd retirement"
            );
            assert!(
                results[0]
                    .message
                    .as_deref()
                    .is_some_and(|m| m.contains("Removed stale legacy binary")),
                "expected stale binary removal note in message: {:?}",
                results[0].message
            );
            assert_eq!(
                runner.recorded_observations(),
                vec![
                    "bootout_hostd:sibling_exists=true".to_owned(),
                    "bootstrap_daemon:sibling_exists=false".to_owned(),
                ],
                "exact #5413 order violated: stale sibling must exist during bootout and be gone before daemon bootstrap"
            );
        }

        // Case B: symlink sibling hogman-hostd MUST NEVER be followed or unlinked!
        #[cfg(all(unix, not(feature = "dev-client")))]
        {
            let decoy = tmp.path().join("decoy-keep");
            std::fs::write(&decoy, b"do-not-delete").unwrap();
            std::os::unix::fs::symlink(&decoy, &stale_hostd).unwrap();
            let env2 = setup_launchd_env(tmp.path(), true, false);
            let runner2 = Arc::new(FakeRunner::new(true, false, false));

            let results2 = restart_updated_services_with_env_and_timeout(
                &env2,
                true,
                false,
                false,
                true,
                Some(fake_bin),
                runner2,
                DEFAULT_COMMAND_TIMEOUT,
                None,
            );
            assert!(
                results2
                    .iter()
                    .any(|r| r.warning.as_deref().is_some_and(|w| w.contains("symlink"))),
                "expected symlink refusal warning, got: {results2:?}"
            );
            assert!(
                std::fs::symlink_metadata(&stale_hostd).is_ok(),
                "symlink sibling hogman-hostd must not be unlinked"
            );
            assert_eq!(
                std::fs::read(&decoy).unwrap(),
                b"do-not-delete",
                "symlink target must never be touched"
            );
        }
    }

    #[test]
    fn sanitize_service_warning_scrubs_secrets_and_ansi_controls() {
        let raw =
            "restart failed \x1b[31mhoginv_secret77\x1b[0m hgd1.door.secret PIG-AB12-CD34\nnext";
        let clean = sanitize_service_warning(raw);
        assert!(clean.contains("[REDACTED_INVITE_TOKEN]"));
        assert!(clean.contains("[REDACTED_DOOR_KEY]"));
        assert!(clean.contains("[REDACTED_CLAIM_CODE]"));
        assert!(!clean.contains("hoginv_secret77"));
        assert!(!clean.contains("hgd1.door.secret"));
        assert!(!clean.contains("PIG-AB12-CD34"));
        assert!(!clean.contains('\x1b'));
    }
}
