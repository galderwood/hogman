use crate::browser_setup::inspect_browser_setup;
use crate::service::{ServiceKind, service_status};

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
    //    `cert_status.json` health (5), and stale staged recovery keys inspection.
    if let Some(state_dir) = &config.state_dir {
        check_client_state(state_dir, &mut checks);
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
    #[cfg(not(unix))]
    {
        checks.push(DoctorCheck {
            name: "daemon_socket".to_string(),
            status: CheckStatus::Pass,
            detail: format!("configured local IPC path {}", sock_path.display()),
            remediation: None,
        });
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
    let daemon_st = service_status(svc_env, command_runner, ServiceKind::Daemon);
    let hostd_st = service_status(svc_env, command_runner, ServiceKind::Hostd);
    match (daemon_st, hostd_st) {
        (Ok(d), Ok(h)) => {
            if d.running || h.running {
                let mut active = Vec::new();
                if d.running {
                    active.push(format!("{} ({})", d.label, d.detail));
                }
                if h.running {
                    active.push(format!("{} ({})", h.label, h.detail));
                }
                checks.push(DoctorCheck {
                    name: "background_service".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!("per-user service active: {}", active.join("; ")),
                    remediation: None,
                });
            } else if d.installed || h.installed {
                let mut stopped = Vec::new();
                if d.installed {
                    stopped.push(format!("{} ({})", d.label, d.detail));
                }
                if h.installed {
                    stopped.push(format!("{} ({})", h.label, h.detail));
                }
                checks.push(DoctorCheck {
                    name: "background_service".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!("service installed but not running: {}", stopped.join("; ")),
                    remediation: Some(
                        "Run `hogman service start` (or `hogman service status` for details)."
                            .to_string(),
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "background_service".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "no per-user background service installed ({})",
                        d.detail
                    ),
                    remediation: Some(
                        "Run `hogman service install` (or `hogman service install --hostd` on a server)."
                            .to_string(),
                    ),
                });
            }
        }
        (Err(err), _) | (_, Err(err)) => checks.push(DoctorCheck {
            name: "background_service".to_string(),
            status: CheckStatus::Warn,
            detail: format!("could not inspect background service status: {err}"),
            remediation: Some("Run `hogman service status` to inspect manually.".to_string()),
        }),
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
