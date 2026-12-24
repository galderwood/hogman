//! CLI handler for `hogman update [--check-only] [--version <tag>] [--releases-base-url <url>]`.

use std::io::{IsTerminal, Write};

use anyhow::Context;
use serde::Serialize;
use url::Url;

use crate::service::{
    CommandRunner, ServiceEnv, ServiceKind, SystemCommandRunner, restart_service, service_status,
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

fn restart_manual_command(kind: ServiceKind) -> &'static str {
    match kind {
        ServiceKind::Daemon => "hogman service restart",
        ServiceKind::Hostd => "hogman service restart --hostd",
    }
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

#[allow(clippy::too_many_arguments)]
fn restart_updated_services_with_env<R: CommandRunner>(
    svc_env: &ServiceEnv,
    using_default_state_dir: bool,
    no_service: bool,
    check_only: bool,
    daemon_updated: bool,
    hostd_updated: bool,
    runner: &R,
    mut on_restart: Option<&mut dyn FnMut(&str)>,
) -> Vec<ServiceRestartResult> {
    if check_only || !using_default_state_dir || no_service {
        return Vec::new();
    }

    let mut results = Vec::new();
    for (kind, updated) in [
        (ServiceKind::Daemon, daemon_updated),
        (ServiceKind::Hostd, hostd_updated),
    ] {
        if !updated {
            continue;
        }
        let service_name = kind.service_name();
        let manual_cmd = restart_manual_command(kind);
        let status = match service_status(svc_env, runner, kind) {
            Ok(st) => st,
            Err(err) => {
                results.push(ServiceRestartResult {
                    service: service_name.to_owned(),
                    restarted: false,
                    message: None,
                    warning: Some(format!(
                        "could not inspect {service_name} service status after update ({err}); run `{manual_cmd}` manually if it is running."
                    )),
                });
                continue;
            }
        };
        if !(status.installed && status.running) {
            continue;
        }
        if let Some(cb) = on_restart.as_deref_mut() {
            cb(service_name);
        }
        match restart_service(svc_env, runner, kind) {
            Ok(msg) => {
                results.push(ServiceRestartResult {
                    service: service_name.to_owned(),
                    restarted: true,
                    message: Some(msg),
                    warning: None,
                });
            }
            Err(err) => {
                results.push(ServiceRestartResult {
                    service: service_name.to_owned(),
                    restarted: false,
                    message: None,
                    warning: Some(format!(
                        "could not restart {service_name} service after update ({err}); run `{manual_cmd}` manually."
                    )),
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
    let runner = SystemCommandRunner;
    let restart_results = {
        let mut on_restart = |service_name: &str| {
            if let Some(ref mut renderer) = progress_renderer {
                renderer.on_restarting_service(service_name);
            }
        };
        let restart_cb = emit_progress.then_some(&mut on_restart as &mut dyn FnMut(&str));
        restart_updated_services_with_env(
            &svc_env,
            ctx.using_default_state_dir,
            env_var_truthy("HOGMAN_NO_SERVICE"),
            check_only,
            outcome.updated,
            outcome.hostd_updated,
            &runner,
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
        if outcome.up_to_date {
            println!(
                "hogman {} is up to date (verified release serial {}).",
                outcome.current_version, outcome.release_serial
            );
        } else {
            println!(
                "Update available: {} -> {} (serial={}, asset={}, sha256={}).",
                outcome.current_version,
                outcome.available_version,
                outcome.release_serial,
                outcome.asset_name,
                outcome.sha256
            );
            println!("Run `hogman update` to verify and install.");
        }
    } else if outcome.up_to_date {
        println!(
            "hogman {} is already up to date (verified release serial {}).",
            outcome.current_version, outcome.release_serial
        );
    } else if !outcome.updated && outcome.hostd_updated {
        let hostd_target = outcome
            .hostd_target_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "hogman-hostd".to_owned());
        println!(
            "hogman {} is already up to date; repaired sibling hogman-hostd at {} to {} (serial={}, Ed25519 + ML-DSA-87 + SHA-256 verified).",
            outcome.current_version,
            hostd_target,
            outcome.available_version,
            outcome.release_serial
        );
    } else {
        let target = outcome
            .target_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "hogman".to_owned());
        println!(
            "Updated hogman {} -> {} at {} (serial={}, Ed25519 + ML-DSA-87 + SHA-256 verified).",
            outcome.current_version, outcome.available_version, target, outcome.release_serial
        );
        if outcome.hostd_updated {
            let hostd_target = outcome
                .hostd_target_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "hogman-hostd".to_owned());
            println!("Updated sibling hogman-hostd at {hostd_target} (SHA-256 verified).");
        }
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
                eprintln!("Warning: {warn}");
            }
        }
    }
    Ok(())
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
        daemon_running: bool,
        hostd_running: bool,
        fail_restart: bool,
    }

    impl FakeRunner {
        fn new(daemon_running: bool, hostd_running: bool, fail_restart: bool) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                daemon_running,
                hostd_running,
                fail_restart,
            }
        }

        fn recorded_calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().expect("lock").clone()
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
            self.calls
                .lock()
                .expect("lock")
                .push((program.to_owned(), args.to_vec()));
            let joined = args.join(" ");
            if args.first().map(String::as_str) == Some("print") {
                let is_daemon = joined.contains("network.hogman.daemon");
                let is_hostd = joined.contains("network.hogman.hostd");
                let running =
                    (is_daemon && self.daemon_running) || (is_hostd && self.hostd_running);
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
            if args.first().map(String::as_str) == Some("kickstart") {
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

    fn setup_launchd_env(tmp: &Path, install_daemon: bool, install_hostd: bool) -> ServiceEnv {
        if install_daemon {
            std::fs::write(tmp.join("network.hogman.daemon.plist"), b"plist").expect("write plist");
        }
        if install_hostd {
            std::fs::write(tmp.join("network.hogman.hostd.plist"), b"plist").expect("write plist");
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
    fn restarts_only_running_updated_daemon_and_leaves_hostd_untouched() {
        let tmp = TestDir::new("daemon-only");
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = FakeRunner::new(true, true, false);

        let results =
            restart_updated_services_with_env(&env, true, false, false, true, false, &runner, None);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].service, "hogman-daemon");
        assert!(results[0].restarted);
        assert!(results[0].warning.is_none());

        let calls = runner.recorded_calls();
        assert!(
            calls.iter().any(
                |(_, args)| args.first().map(String::as_str) == Some("kickstart")
                    && args.last().is_some_and(|s| s.contains("daemon"))
            ),
            "expected daemon kickstart call, got: {calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|(_, args)| args.iter().any(|s| s.contains("hostd"))),
            "hostd must not be touched when hostd_updated=false: {calls:?}"
        );
    }

    #[test]
    fn does_not_start_installed_but_stopped_hostd() {
        let tmp = TestDir::new("hostd-stopped");
        let env = setup_launchd_env(tmp.path(), false, true);
        let runner = FakeRunner::new(false, false, false);

        let results =
            restart_updated_services_with_env(&env, true, false, false, false, true, &runner, None);
        assert!(results.is_empty(), "stopped hostd must not be started");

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
        let runner = FakeRunner::new(true, true, false);

        assert!(
            restart_updated_services_with_env(&env, true, true, false, true, true, &runner, None)
                .is_empty()
        );
        assert!(
            restart_updated_services_with_env(&env, false, false, false, true, true, &runner, None)
                .is_empty()
        );
        assert!(
            restart_updated_services_with_env(&env, true, false, true, true, true, &runner, None)
                .is_empty()
        );
        assert!(
            runner.recorded_calls().is_empty(),
            "runner must never be called when skipped"
        );
    }

    #[test]
    fn restart_failure_produces_non_fatal_warning_with_manual_command() {
        let tmp = TestDir::new("fail");
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = FakeRunner::new(true, true, true);

        let results =
            restart_updated_services_with_env(&env, true, false, false, true, true, &runner, None);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].service, "hogman-daemon");
        assert!(!results[0].restarted);
        assert!(results[0].warning.as_deref().is_some_and(
            |w| w.contains("hogman service restart") && w.contains("simulated kickstart error")
        ));
        assert_eq!(results[1].service, "hogman-hostd");
        assert!(!results[1].restarted);
        assert!(
            results[1]
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("hogman service restart --hostd")
                    && w.contains("simulated kickstart error"))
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
                label: "hogman-hostd",
                version: "0.2.7",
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
        assert!(out.contains("\r\x1b[2KDownloading hogman-hostd 0.2.7... 512 KB\n"));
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
                label: "hogman and hogman-hostd",
                version: "0.2.7",
            });
            r.on_event(UpdateProgressEvent::Installing {
                label: "hogman-hostd",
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
        assert!(out.contains("Installing hogman and hogman-hostd 0.2.7...\n"));
        assert!(out.contains("Installing hogman-hostd 0.2.7...\n"));
        assert!(out.contains("Restarting hogman-daemon service...\n"));
    }

    #[test]
    fn restart_updated_services_with_progress_reports_running_services_only() {
        let tmp = TestDir::new("restart-progress");
        let env = setup_launchd_env(tmp.path(), true, true);
        let runner = FakeRunner::new(true, false, false);
        let mut restarted_events = Vec::new();
        let mut cb = |svc: &str| restarted_events.push(svc.to_owned());

        let results = restart_updated_services_with_env(
            &env,
            true,
            false,
            false,
            true,
            true,
            &runner,
            Some(&mut cb),
        );
        assert_eq!(results.len(), 1);
        assert_eq!(restarted_events, vec!["hogman-daemon".to_owned()]);
    }
}
