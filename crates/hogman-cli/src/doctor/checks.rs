use crate::browser_setup::inspect_browser_setup;
use crate::cli::sanitize_cli_display;
use crate::service::{ServiceKind, service_status};
use crate::state::{ClientStore, PenLifecycleStatus};

use super::network::{check_config_and_proxy, check_relays};
use super::probes::PrivateRelayObservation;
use super::state::check_client_state;
use super::types::{CheckStatus, DoctorCheck, DoctorConfig, DoctorReport};

/// Executes all V2 client diagnostics: proxy/relay V3 preflight, local socket security,
/// macOS Safari iCloud Private Relay conflict detection, and local pen quarantine state.
pub async fn run_doctor(config: &DoctorConfig) -> DoctorReport {
    let mut checks = Vec::new();

    // 0. User `<state_dir>/config.json` validation, non-default endpoint visibility, and proxy check (`#4651`).
    let (loaded_config, effective_proxy) = check_config_and_proxy(config, &mut checks);

    // 1. Relay V3 & corporate proxy preflight checks.
    check_relays(
        config,
        loaded_config.as_ref(),
        effective_proxy.as_ref(),
        &mut checks,
    )
    .await;

    // 2. Local daemon IPC socket check (0600 + owner UID on Unix).
    if let Some(sock_path) = &config.daemon_socket_path {
        check_daemon_socket(sock_path, &mut checks);
    }

    // 3. Safari iCloud Private Relay conflict check on macOS.
    check_private_relay(config, &mut checks).await;

    // 4. Local client state, quarantine/equivocation, CertGrant expiry (<= 14d),
    //    `cert_status.json` health (5), stale staged recovery keys, and orphaned share pins.
    if let Some(state_dir) = &config.state_dir {
        check_client_state(state_dir, &mut checks);
        check_orphaned_share_pins(state_dir, &mut checks);
    }

    // 6. Per-user background service status check (`hogman service`).
    if let Some(svc_env) = &config.service_env {
        check_background_service(svc_env, config.command_runner.as_ref(), &mut checks);
    }

    // 7. Browser Native Messaging manifest registration check (`hogman browser-setup`).
    if let Some(browser_env) = &config.browser_setup_env {
        check_browser_native_messaging(browser_env, config.command_runner.as_ref(), &mut checks);
    }

    DoctorReport { checks }
}

fn check_orphaned_share_pins(state_dir: &std::path::Path, checks: &mut Vec<DoctorCheck>) {
    let Ok(store) = ClientStore::open_readonly(state_dir.to_path_buf()) else {
        // `check_client_state` already emits a `Fail` check when `client_state.json` cannot load.
        return;
    };

    let mut active_pens: Vec<_> = store
        .list_pens()
        .into_iter()
        .filter(|pen| matches!(pen.status, PenLifecycleStatus::Active))
        .collect();
    active_pens.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });

    let mut per_pen_details = Vec::new();
    let mut remediation_cmds = Vec::new();
    for pen in active_pens {
        if pen.orphaned_share_slugs.is_empty() {
            continue;
        }
        let safe_pen = sanitize_cli_display(&pen.pen_slug);
        let safe_slugs: Vec<String> = pen
            .orphaned_share_slugs
            .iter()
            .map(|s| sanitize_cli_display(s))
            .collect();
        per_pen_details.push(format!("{safe_pen}: {}", safe_slugs.join(", ")));
        for slug in safe_slugs {
            remediation_cmds.push(format!(
                "`hogman share assign {slug} --device <host> --pen {safe_pen}`"
            ));
        }
    }

    if per_pen_details.is_empty() {
        checks.push(DoctorCheck {
            name: "orphaned_share_pins".to_string(),
            status: CheckStatus::Pass,
            detail: "no orphaned share pins across active pens".to_string(),
            remediation: None,
        });
    } else {
        const MAX_SHOWN_CMDS: usize = 8;
        let cmd_summary = if remediation_cmds.len() <= MAX_SHOWN_CMDS {
            remediation_cmds.join(", ")
        } else {
            format!(
                "{}, ... ({} more)",
                remediation_cmds[..MAX_SHOWN_CMDS].join(", "),
                remediation_cmds.len() - MAX_SHOWN_CMDS
            )
        };
        checks.push(DoctorCheck {
            name: "orphaned_share_pins".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "orphaned share slug(s) whose pinned host is no longer active (blocked from takeover until Owner reassigns): {}",
                per_pen_details.join("; ")
            ),
            remediation: Some(format!(
                "Reassign from the pen Owner device: {cmd_summary}."
            )),
        });
    }
}

fn check_daemon_socket(sock_path: &std::path::Path, checks: &mut Vec<DoctorCheck>) {
    #[cfg(unix)]
    {
        match crate::native_host::verify_unix_socket_ownership(sock_path) {
            Ok(uid) => checks.push(DoctorCheck {
                name: "daemon_socket".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "0600 owner-only Unix socket verified (uid={uid}) at {}",
                    sock_path.display()
                ),
                remediation: None,
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "daemon_socket".to_string(),
                status: CheckStatus::Warn,
                detail: err.to_string(),
                remediation: Some(
                    "Start `hogman daemon` or fix socket directory permissions (0700 dir, 0600 socket)."
                        .to_string(),
                ),
            }),
        }
    }
    #[cfg(windows)]
    {
        checks.push(windows_daemon_socket_check(sock_path));
    }
    #[cfg(not(any(unix, windows)))]
    {
        checks.push(format_windows_daemon_socket_check(
            &sock_path.display().to_string(),
            Err("local daemon IPC is unsupported on this platform".to_owned()),
        ));
    }
}

#[cfg(windows)]
fn windows_daemon_socket_check(sock_path: &std::path::Path) -> DoctorCheck {
    let pipe_display = sock_path.display().to_string();
    let probe = match sock_path.to_str() {
        Some(pipe_name) => hogman_win_proc::probe_windows_pipe_security(pipe_name)
            .map_err(|err| err.to_string()),
        None => Err("Windows daemon pipe path is not valid UTF-8".to_owned()),
    };
    format_windows_daemon_socket_check(&pipe_display, probe)
}

/// Formats the `daemon_socket` doctor check result from a Windows named-pipe security probe
/// (pure helper compiled on all targets for cross-platform unit testing).
#[cfg(any(not(unix), test))]
pub(super) fn format_windows_daemon_socket_check(
    pipe_name: &str,
    probe: Result<bool, String>,
) -> DoctorCheck {
    match probe {
        Ok(true) => DoctorCheck {
            name: "daemon_socket".to_string(),
            status: CheckStatus::Pass,
            detail: format!("owner-verified Windows named pipe active at {pipe_name}"),
            remediation: None,
        },
        Ok(false) => DoctorCheck {
            name: "daemon_socket".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "Windows daemon named pipe not found at {pipe_name} (daemon not running)"
            ),
            remediation: Some("Start `hogman daemon` or `hogman service start`.".to_string()),
        },
        Err(err) => DoctorCheck {
            name: "daemon_socket".to_string(),
            status: CheckStatus::Warn,
            detail: err,
            remediation: Some(
                "Inspect the Windows named pipe owner/ACL or restart `hogman daemon`.".to_string(),
            ),
        },
    }
}

async fn check_private_relay(config: &DoctorConfig, checks: &mut Vec<DoctorCheck>) {
    match config.private_relay_probe.probe().await {
        PrivateRelayObservation::NotApplicable => checks.push(DoctorCheck {
            name: "safari_icloud_private_relay".to_string(),
            status: CheckStatus::Pass,
            detail: "not applicable on non-macOS platform".to_string(),
            remediation: None,
        }),
        PrivateRelayObservation::Inactive => checks.push(DoctorCheck {
            name: "safari_icloud_private_relay".to_string(),
            status: CheckStatus::Pass,
            detail: "macOS iCloud Private Relay conflict not detected".to_string(),
            remediation: None,
        }),
        PrivateRelayObservation::Active { detail } => checks.push(DoctorCheck {
            name: "safari_icloud_private_relay".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "{detail}; Safari may bypass local 127.0.0.1 PAC routing for private pen URLs"
            ),
            remediation: Some(
                "Disable iCloud Private Relay for this network in System Settings -> Apple Account -> iCloud -> Private Relay, or access pens with Chrome/Firefox using the Hogman extension."
                    .to_string(),
            ),
        }),
        PrivateRelayObservation::Indeterminate { detail } => checks.push(DoctorCheck {
            name: "safari_icloud_private_relay".to_string(),
            status: CheckStatus::Warn,
            detail,
            remediation: Some(
                "If Safari fails to reach pen URLs, check System Settings -> iCloud -> Private Relay."
                    .to_string(),
            ),
        }),
    }
}

fn check_background_service(
    svc_env: &crate::service::ServiceEnv,
    command_runner: &dyn crate::service::CommandRunner,
    checks: &mut Vec<DoctorCheck>,
) {
    match service_status(svc_env, command_runner, ServiceKind::Daemon) {
        Ok(d) if d.running => {
            checks.push(DoctorCheck {
                name: "background_service".to_string(),
                status: CheckStatus::Pass,
                detail: format!("per-user service active: {} ({})", d.label, d.detail),
                remediation: None,
            });
        }
        Ok(d) if d.installed => {
            checks.push(DoctorCheck {
                name: "background_service".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "service installed but not running: {} ({})",
                    d.label, d.detail
                ),
                remediation: Some(
                    "Run `hogman service start` (or `hogman service status` for details)."
                        .to_string(),
                ),
            });
        }
        Ok(d) => {
            checks.push(DoctorCheck {
                name: "background_service".to_string(),
                status: CheckStatus::Warn,
                detail: format!("no per-user background service installed ({})", d.detail),
                remediation: Some(
                    "Run `hogman service install` to install and start the unified background daemon."
                        .to_string(),
                ),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "background_service".to_string(),
                status: CheckStatus::Warn,
                detail: format!("could not inspect background service status: {err}"),
                remediation: Some("Run `hogman service status` to inspect manually.".to_string()),
            });
        }
    }

    if let Ok(h) = service_status(svc_env, command_runner, ServiceKind::Hostd)
        && (h.installed || h.running)
    {
        checks.push(DoctorCheck {
            name: "legacy_hostd_service".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "legacy per-user {} service ({}) is still {} — hosting is now unified into hogman-daemon",
                h.label,
                h.unit_path,
                if h.running { "running" } else { "installed" }
            ),
            remediation: Some(
                "Run `hogman service install` to cut over automatically, or `hogman service uninstall --hostd` to remove the legacy unit."
                    .to_string(),
            ),
        });
    }
}

fn check_browser_native_messaging(
    browser_env: &crate::browser_setup::BrowserSetupEnv,
    command_runner: &dyn crate::service::CommandRunner,
    checks: &mut Vec<DoctorCheck>,
) {
    match inspect_browser_setup(browser_env, command_runner) {
        Ok(bs) => {
            let valid_browsers: Vec<&str> = bs
                .browsers
                .iter()
                .filter(|b| b.registered && b.valid)
                .map(|b| b.display_name.as_str())
                .collect();
            let invalid_browsers: Vec<&str> = bs
                .browsers
                .iter()
                .filter(|b| b.registered && !b.valid)
                .map(|b| b.display_name.as_str())
                .collect();
            let missing_detected: Vec<&str> = bs
                .browsers
                .iter()
                .filter(|b| b.detected && !b.registered)
                .map(|b| b.display_name.as_str())
                .collect();

            if bs.launcher_valid
                && !valid_browsers.is_empty()
                && invalid_browsers.is_empty()
                && missing_detected.is_empty()
            {
                checks.push(DoctorCheck {
                    name: "browser_native_messaging".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "network.hogman.browser.json verified for {}",
                        valid_browsers.join(", ")
                    ),
                    remediation: None,
                });
            } else {
                let mut notes = Vec::new();
                if !bs.launcher_valid {
                    notes.push(format!("launcher {}", bs.launcher_detail));
                }
                if !invalid_browsers.is_empty() {
                    notes.push(format!(
                        "stale/invalid manifests: {}",
                        invalid_browsers.join(", ")
                    ));
                }
                if !missing_detected.is_empty() {
                    notes.push(format!(
                        "unregistered detected browsers: {}",
                        missing_detected.join(", ")
                    ));
                }
                if notes.is_empty() {
                    notes.push("no browser Native Messaging manifests registered".to_owned());
                }
                checks.push(DoctorCheck {
                    name: "browser_native_messaging".to_string(),
                    status: CheckStatus::Warn,
                    detail: notes.join("; "),
                    remediation: Some(
                        "Run `hogman browser-setup` to register `network.hogman.browser.json`."
                            .to_string(),
                    ),
                });
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "browser_native_messaging".to_string(),
            status: CheckStatus::Warn,
            detail: format!("could not inspect browser Native Messaging setup: {err}"),
            remediation: Some("Run `hogman browser-setup --status` to inspect.".to_string()),
        }),
    }
}
