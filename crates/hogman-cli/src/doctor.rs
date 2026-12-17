//! `hogman doctor` diagnostics: relay V3 / corporate proxy preflight, local daemon
//! socket ownership checks, Safari iCloud Private Relay conflict detection on macOS,
//! and local pen quarantine/equivocation inspection.

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use hogman_net::endpoint::{CaRootMode, preflight_relay_ping};
use hogman_net::{PreflightError, redact_url};

use crate::state::{ClientStore, PenLifecycleStatus, validate_control_plane_url};

/// Default per-relay preflight `/ping` timeout (5 s).
pub const DOCTOR_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(5);

/// Outcome severity for one diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

/// One structured diagnostic item in a [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Complete output of `hogman doctor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    /// Returns `true` iff no check reported [`CheckStatus::Fail`].
    pub fn is_healthy(&self) -> bool {
        !self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    /// Formats a plain-text terminal report.
    pub fn render_plain(&self) -> String {
        let mut out = String::new();
        for c in &self.checks {
            let tag = match c.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            out.push_str(&format!("[{tag}] {}: {}\n", c.name, c.detail));
            if let Some(fix) = &c.remediation {
                out.push_str(&format!("       fix: {fix}\n"));
            }
        }
        out
    }
}

/// Observation returned by [`PrivateRelayProbe`] for macOS Safari iCloud Private Relay detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateRelayObservation {
    NotApplicable,
    Inactive,
    Active { detail: String },
    Indeterminate { detail: String },
}

/// Pluggable probe detecting Safari / iCloud Private Relay conflicts on macOS.
pub trait PrivateRelayProbe: fmt::Debug + Send + Sync + 'static {
    fn probe(&self) -> Pin<Box<dyn Future<Output = PrivateRelayObservation> + Send + '_>>;
}

/// Default OS probe checking macOS `scutil --proxy` and `com.apple.networkserviceproxy`
/// for active iCloud Private Relay / Safari privacy proxy indicators.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPrivateRelayProbe;

impl PrivateRelayProbe for SystemPrivateRelayProbe {
    fn probe(&self) -> Pin<Box<dyn Future<Output = PrivateRelayObservation> + Send + '_>> {
        Box::pin(async move {
            #[cfg(not(target_os = "macos"))]
            {
                PrivateRelayObservation::NotApplicable
            }

            #[cfg(target_os = "macos")]
            {
                probe_macos_icloud_private_relay().await
            }
        })
    }
}

/// Parses raw macOS `defaults` / `scutil --proxy` text for iCloud Private Relay markers.
pub fn parse_macos_private_relay_output(
    nsp_defaults_out: &str,
    scutil_proxy_out: &str,
) -> PrivateRelayObservation {
    let lower_nsp = nsp_defaults_out.to_ascii_lowercase();
    let lower_scutil = scutil_proxy_out.to_ascii_lowercase();

    let nsp_enabled = lower_nsp.contains("privacyproxyenabled = 1")
        || lower_nsp.contains("icloudprivaterelay = 1")
        || lower_nsp.contains("userenabled = 1")
        || lower_nsp.contains("mask.icloud.com");
    let scutil_privacy_proxy = lower_scutil.contains("mask.icloud.com")
        || lower_scutil.contains("mask-h2.icloud.com")
        || lower_scutil.contains("privacyproxyenabled : 1");

    if nsp_enabled || scutil_privacy_proxy {
        PrivateRelayObservation::Active {
            detail: "macOS iCloud Private Relay / Safari privacy proxy is enabled".to_string(),
        }
    } else if !nsp_defaults_out.is_empty() || !scutil_proxy_out.is_empty() {
        PrivateRelayObservation::Inactive
    } else {
        PrivateRelayObservation::Indeterminate {
            detail: "could not inspect macOS networkserviceproxy or scutil --proxy".to_string(),
        }
    }
}

#[cfg(target_os = "macos")]
async fn probe_macos_icloud_private_relay() -> PrivateRelayObservation {
    let nsp_out = run_short_command("defaults", &["read", "com.apple.networkserviceproxy"]).await;
    let scutil_out = run_short_command("scutil", &["--proxy"]).await;
    parse_macos_private_relay_output(&nsp_out, &scutil_out)
}

#[cfg(target_os = "macos")]
async fn run_short_command(program: &str, args: &[&str]) -> String {
    let fut = tokio::process::Command::new(program).args(args).output();
    match tokio::time::timeout(Duration::from_secs(2), fut).await {
        Ok(Ok(out)) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    }
}

/// Inputs for running `hogman doctor`.
#[derive(Clone)]
pub struct DoctorConfig {
    pub relay_urls: Vec<Url>,
    pub proxy_url: Option<Url>,
    pub ca_mode: CaRootMode,
    pub preflight_timeout: Duration,
    pub daemon_socket_path: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub private_relay_probe: Arc<dyn PrivateRelayProbe>,
    /// Explicitly allow plaintext `http://` relay URLs (local dev/tests only; default `false`).
    pub allow_insecure_http: bool,
}

impl fmt::Debug for DoctorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proxy = self.proxy_url.as_ref().map(redact_url);
        f.debug_struct("DoctorConfig")
            .field("relay_urls", &self.relay_urls)
            .field("proxy_url", &proxy)
            .field("daemon_socket_path", &self.daemon_socket_path)
            .field("state_dir", &self.state_dir)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

impl Default for DoctorConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            proxy_url: None,
            ca_mode: CaRootMode::default(),
            preflight_timeout: DOCTOR_PREFLIGHT_TIMEOUT,
            daemon_socket_path: None,
            state_dir: None,
            private_relay_probe: Arc::new(SystemPrivateRelayProbe),
            allow_insecure_http: false,
        }
    }
}

/// Executes all V2 client diagnostics: proxy/relay V3 preflight, local socket security,
/// macOS Safari iCloud Private Relay conflict detection, and local pen quarantine state.
pub async fn run_doctor(config: &DoctorConfig) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Relay V3 & corporate proxy preflight checks.
    if config.relay_urls.is_empty() {
        checks.push(DoctorCheck {
            name: "relay_preflight".to_string(),
            status: CheckStatus::Warn,
            detail: "no relay URLs configured to probe".to_string(),
            remediation: Some("Pass --relay https://relay.example or join a pen first.".to_string()),
        });
    } else {
        for relay in &config.relay_urls {
            let check_name = format!("relay_preflight({})", redact_url(relay));
            if let Err(err) = validate_control_plane_url("relay_url", relay, config.allow_insecure_http) {
                checks.push(DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: err.to_string(),
                    remediation: Some(
                        "Use an https:// relay URL (or pass --allow-insecure-http explicitly for local loopback tests)."
                            .to_string(),
                    ),
                });
                continue;
            }
            match preflight_relay_ping(
                relay,
                config.proxy_url.as_ref(),
                &config.ca_mode,
                config.preflight_timeout,
            )
            .await
            {
                Ok(report) => {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Pass,
                        detail: format!(
                            "HTTP {} in {} ms (via_proxy={})",
                            report.status,
                            report.latency.as_millis(),
                            report.via_proxy
                        ),
                        remediation: None,
                    });
                }
                Err(PreflightError::ProxyAuthRequired {
                    proxy_host,
                    authenticate_headers,
                }) => {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!(
                            "corporate proxy {proxy_host} returned HTTP 407 ({})",
                            authenticate_headers.join(", ")
                        ),
                        remediation: Some(
                            "Configure explicit corporate proxy credentials or bypass the relay host in NO_PROXY."
                                .to_string(),
                        ),
                    });
                }
                Err(PreflightError::TlsUnknownIssuer { relay_host, detail }) => {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!(
                            "TLS certificate for {relay_host} signed by unknown CA (SSL inspection?): {detail}"
                        ),
                        remediation: Some(
                            "Trust your corporate root CA in the OS store or set SSL_CERT_FILE to its PEM bundle."
                                .to_string(),
                        ),
                    });
                }
                Err(err) => {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: err.to_string(),
                        remediation: Some(
                            "Verify outbound TCP/443 connectivity and corporate proxy settings."
                                .to_string(),
                        ),
                    });
                }
            }
        }
    }

    // 2. Local daemon IPC socket check (0600 + owner UID on Unix).
    if let Some(sock_path) = &config.daemon_socket_path {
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

    // 3. Safari iCloud Private Relay conflict check on macOS.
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

    // 4. Local client state & quarantine/equivocation inspection.
    if let Some(state_dir) = &config.state_dir {
        match ClientStore::open(state_dir.clone()) {
            Ok(store) => {
                let pens = store.list_pens();
                let mut problem_pens = Vec::new();
                for pen in &pens {
                    match &pen.status {
                        PenLifecycleStatus::Active => {}
                        PenLifecycleStatus::Quarantined { reason, .. } => {
                            problem_pens.push(format!("{} (quarantined: {reason})", pen.pen_slug));
                        }
                        PenLifecycleStatus::Frozen { equiv_seq } => {
                            problem_pens.push(format!(
                                "{} (frozen: equivocation at seq {equiv_seq})",
                                pen.pen_slug
                            ));
                        }
                    }
                }
                if problem_pens.is_empty() {
                    checks.push(DoctorCheck {
                        name: "client_state".to_string(),
                        status: CheckStatus::Pass,
                        detail: format!("{} pen(s) healthy", pens.len()),
                        remediation: None,
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "client_state".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!("attention required: {}", problem_pens.join("; ")),
                        remediation: Some(
                            "Run `hogman recover` with your 24-word phrase after Owner rotation, or remove old revoked pens explicitly."
                                .to_string(),
                        ),
                    });
                }
            }
            Err(err) => checks.push(DoctorCheck {
                name: "client_state".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed opening client state store: {err}"),
                remediation: Some("Verify permissions on the Hogman state directory.".to_string()),
            }),
        }
    }

    DoctorReport { checks }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct MockPrivateRelayProbe(PrivateRelayObservation);

    impl PrivateRelayProbe for MockPrivateRelayProbe {
        fn probe(&self) -> Pin<Box<dyn Future<Output = PrivateRelayObservation> + Send + '_>> {
            let obs = self.0.clone();
            Box::pin(async move { obs })
        }
    }

    #[test]
    fn parses_macos_icloud_private_relay_indicators() {
        let active = parse_macos_private_relay_output("{\n  PrivacyProxyEnabled = 1;\n}", "");
        assert!(matches!(active, PrivateRelayObservation::Active { .. }));

        let active_scutil = parse_macos_private_relay_output("", "HTTPProxy : mask.icloud.com\n");
        assert!(matches!(
            active_scutil,
            PrivateRelayObservation::Active { .. }
        ));

        let inactive = parse_macos_private_relay_output("{\n  PrivacyProxyEnabled = 0;\n}", "<dictionary> {}");
        assert_eq!(inactive, PrivateRelayObservation::Inactive);
    }

    #[tokio::test]
    async fn doctor_surfaces_safari_private_relay_warning() {
        let cfg = DoctorConfig {
            private_relay_probe: Arc::new(MockPrivateRelayProbe(PrivateRelayObservation::Active {
                detail: "macOS iCloud Private Relay active".to_string(),
            })),
            ..Default::default()
        };
        let report = run_doctor(&cfg).await;
        let check = report
            .checks
            .iter()
            .find(|c| c.name == "safari_icloud_private_relay")
            .expect("private relay check present");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("Private Relay"));
        assert!(check.remediation.is_some());
    }

    #[tokio::test]
    async fn doctor_rejects_plaintext_http_relay_by_default() {
        let cfg = DoctorConfig {
            relay_urls: vec![Url::parse("http://127.0.0.1:3340").unwrap()],
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        };
        assert!(!cfg.allow_insecure_http);
        let report = run_doctor(&cfg).await;
        assert!(!report.is_healthy());
        let check = report
            .checks
            .iter()
            .find(|c| c.name.starts_with("relay_preflight"))
            .expect("relay check present");
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.detail.contains("https://"));
    }
}
