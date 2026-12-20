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

use crate::browser_setup::{BrowserSetupEnv, inspect_browser_setup};
use crate::service::{CommandRunner, ServiceEnv, ServiceKind, SystemCommandRunner, service_status};
use crate::state::{
    ClientStore, PenLifecycleStatus, is_loopback_control_plane_host, validate_control_plane_url,
};

/// Default per-relay preflight `/ping` timeout (5 s).
pub const DOCTOR_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(5);

const AMBIENT_PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

fn collect_non_empty_env_proxy_vars() -> Vec<&'static str> {
    AMBIENT_PROXY_ENV_VARS
        .iter()
        .copied()
        .filter(|key| std::env::var(key).is_ok_and(|val| !val.trim().is_empty()))
        .collect()
}

/// Emits `[WARN]` (`env_proxy_ignored`) whenever ambient proxy env vars are set non-empty
/// and no explicit proxy is configured (`config.proxy` / `--proxy`), naming ONLY env var
/// keys (never raw values which may contain credentials, `N7`).
fn check_ambient_env_proxy(
    env_vars: &[&'static str],
    has_configured_proxy: bool,
) -> Option<DoctorCheck> {
    if has_configured_proxy || env_vars.is_empty() {
        return None;
    }
    Some(DoctorCheck {
        name: "env_proxy_ignored".to_string(),
        status: CheckStatus::Warn,
        detail: format!(
            "ambient proxy environment variable(s) set ({}) but ignored by hogman; set \"proxy\" in ~/.hogman/config.json if a proxy is required",
            env_vars.join(", ")
        ),
        remediation: Some(
            "Configure `\"proxy\"` in ~/.hogman/config.json (e.g. `\"proxy\": \"https://proxy.example:8443\"`) if outbound HTTPS requires a proxy, or unset these environment variables."
                .to_string(),
        ),
    })
}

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

    /// Formats a plain-text terminal report (zero ANSI escape codes).
    pub fn render_plain(&self) -> String {
        self.render_with_color(false)
    }

    /// Formats a terminal report with semantic ANSI colors when `use_color` is `true`.
    pub fn render_with_color(&self, use_color: bool) -> String {
        let mut out = String::new();
        for c in &self.checks {
            let tag = match c.status {
                CheckStatus::Pass => crate::cli::style::ok("[PASS]", use_color),
                CheckStatus::Warn => crate::cli::style::warn("[WARN]", use_color),
                CheckStatus::Fail => crate::cli::style::error("[FAIL]", use_color),
            };
            out.push_str(&format!("{tag} {}: {}\n", c.name, c.detail));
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
    pub service_env: Option<ServiceEnv>,
    pub browser_setup_env: Option<BrowserSetupEnv>,
    pub command_runner: Arc<dyn CommandRunner>,
    pub private_relay_probe: Arc<dyn PrivateRelayProbe>,
    /// Explicitly allow plaintext `http://` relay URLs (local dev/tests only; default `false`).
    pub allow_insecure_http: bool,
}

impl fmt::Debug for DoctorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proxy = self.proxy_url.as_ref().map(crate::config::redact_proxy_url);
        f.debug_struct("DoctorConfig")
            .field("relay_urls", &self.relay_urls)
            .field("proxy_url", &proxy)
            .field("daemon_socket_path", &self.daemon_socket_path)
            .field("state_dir", &self.state_dir)
            .field("service_env", &self.service_env.is_some())
            .field("browser_setup_env", &self.browser_setup_env.is_some())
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
            service_env: None,
            browser_setup_env: None,
            command_runner: Arc::new(SystemCommandRunner),
            private_relay_probe: Arc::new(SystemPrivateRelayProbe),
            allow_insecure_http: false,
        }
    }
}

/// Collects deduplicated `allowed_relay_urls` from all active pens in `store` in deterministic order.
pub fn collect_active_pen_relays(store: &ClientStore) -> Vec<Url> {
    let mut active_pens: Vec<_> = store
        .list_pens()
        .into_iter()
        .filter(|p| matches!(p.status, PenLifecycleStatus::Active))
        .collect();
    active_pens.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });

    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for pen in active_pens {
        for relay in &pen.allowed_relay_urls {
            let norm = crate::ops::canonical_relay_url_str(relay)
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if seen.insert(norm) {
                out.push(relay.clone());
            }
        }
    }
    out
}

/// Executes all V2 client diagnostics: proxy/relay V3 preflight, local socket security,
/// macOS Safari iCloud Private Relay conflict detection, and local pen quarantine state.
pub async fn run_doctor(config: &DoctorConfig) -> DoctorReport {
    let mut checks = Vec::new();

    // 0. User `<state_dir>/config.json` validation, non-default endpoint visibility, and proxy check (`#4651`).
    let mut loaded_config: Option<crate::config::HogmanConfig> = None;
    if let Some(state_dir) = &config.state_dir {
        match crate::config::load_config(state_dir, config.allow_insecure_http) {
            Ok(cfg) => {
                let overrides = cfg.non_default_endpoint_overrides();
                if !overrides.is_empty() {
                    let rendered: Vec<String> = overrides
                        .into_iter()
                        .map(|(k, v)| format!("{k}={}", crate::cli::sanitize_cli_display(&v)))
                        .collect();
                    checks.push(DoctorCheck {
                        name: "config_endpoints".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "non-default endpoint override(s) active in config.json: {}",
                            rendered.join(", ")
                        ),
                        remediation: Some(
                            "Verify these custom endpoint overrides in config.json are intentional."
                                .to_string(),
                        ),
                    });
                }
                loaded_config = Some(cfg);
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "config".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("invalid config.json: {err}"),
                    remediation: Some(
                        "Fix ~/.hogman/config.json permissions (0700 dir, 0600 file) and allowed JSON fields."
                            .to_string(),
                    ),
                });
            }
        }
    }

    let raw_effective_proxy = match &config.proxy_url {
        Some(cli_proxy) => Some(cli_proxy.clone()),
        None => loaded_config
            .as_ref()
            .and_then(|c| c.validated_proxy_url().ok().flatten()),
    };
    let effective_proxy = match raw_effective_proxy {
        Some(ref candidate) => match crate::config::validate_proxy_url(candidate.as_str()) {
            Ok(validated) => {
                checks.push(DoctorCheck {
                    name: "proxy".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "upstream proxy configured: {}",
                        crate::config::redact_proxy_url(&validated)
                    ),
                    remediation: None,
                });
                Some(validated)
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "proxy".to_string(),
                    status: CheckStatus::Fail,
                    detail: err.to_string(),
                    remediation: Some(
                        "Use http:// or https:// (https:// required when proxy has credentials for non-loopback hosts)."
                            .to_string(),
                    ),
                });
                None
            }
        },
        None => None,
    };

    if let Some(env_warn) = check_ambient_env_proxy(
        &collect_non_empty_env_proxy_vars(),
        raw_effective_proxy.is_some(),
    ) {
        checks.push(env_warn);
    }

    // 1. Relay V3 & corporate proxy preflight checks.
    // When `--relay` was not explicitly passed, auto-discover unique relay URLs from active pens,
    // falling back to local preference `config.relays` when no active pen relays exist.
    let discovered_relays = if config.relay_urls.is_empty() {
        let from_pens = config
            .state_dir
            .as_ref()
            .and_then(|dir| ClientStore::open_readonly(dir.clone()).ok())
            .map(|store| collect_active_pen_relays(&store))
            .unwrap_or_default();
        if from_pens.is_empty() {
            loaded_config
                .as_ref()
                .and_then(|c| c.validated_relays(config.allow_insecure_http).ok())
                .unwrap_or_default()
        } else {
            from_pens
        }
    } else {
        Vec::new()
    };
    let effective_relays: &[Url] = if config.relay_urls.is_empty() {
        &discovered_relays
    } else {
        &config.relay_urls
    };

    if effective_relays.is_empty() {
        checks.push(DoctorCheck {
            name: "relay_preflight".to_string(),
            status: CheckStatus::Warn,
            detail: "no relay URLs configured to probe".to_string(),
            remediation: Some(
                "Pass --relay https://relay.example or join a pen first.".to_string(),
            ),
        });
    } else {
        for relay in effective_relays {
            let check_name = format!("relay_preflight({})", redact_url(relay));
            if let Err(err) =
                validate_control_plane_url("relay_url", relay, config.allow_insecure_http)
            {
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
            // B3 (`#4651` inv. 6): Bypass proxy for loopback relays; for non-loopback relays,
            // ONLY pass `http://` proxies without remote credentials to `preflight_relay_ping`.
            // Never dial an `https://` proxy (or any credentialed remote proxy) over plain TCP!
            let relay_proxy = if is_loopback_control_plane_host(relay) {
                None
            } else if let Some(ref proxy) = effective_proxy {
                let has_credentials = !proxy.username().is_empty() || proxy.password().is_some();
                let proxy_is_loopback = is_loopback_control_plane_host(proxy);
                if proxy.scheme() == "http" && (!has_credentials || proxy_is_loopback) {
                    Some(proxy)
                } else {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Warn,
                        detail: format!(
                            "skipping relay preflight through proxy {} until TLS-to-proxy preflight is implemented",
                            crate::config::redact_proxy_url(proxy)
                        ),
                        remediation: Some(
                            "Relay preflight only dials unencrypted http:// proxies directly; HTTPS proxies are used for upstream registry/signup/update requests without leaking credentials over plain TCP."
                                .to_string(),
                        ),
                    });
                    continue;
                }
            } else {
                None
            };
            match preflight_relay_ping(
                relay,
                relay_proxy,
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
                            "Set `\"proxy\"` in ~/.hogman/config.json (use `https://user:pass@proxy:port` for authenticated remote proxies), or remove `\"proxy\"` from ~/.hogman/config.json if direct outbound HTTPS is available."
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

    // 4. Local client state, quarantine/equivocation, & CertGrant expiry (<= 14d) inspection.
    if let Some(state_dir) = &config.state_dir {
        match ClientStore::open_readonly(state_dir.clone()) {
            Ok(store) => {
                let pens: Vec<_> = store.list_pens().into_iter().cloned().collect();
                let mut problem_pens = Vec::new();
                let mut expiring_warnings = Vec::new();
                let now_unix = crate::ops::unix_now_secs();
                for pen in &pens {
                    match &pen.status {
                        PenLifecycleStatus::Active => {
                            if let Ok(Some(state)) =
                                store.load_pen_authority_log_readonly(&pen.group_id)
                            {
                                for exp in crate::daemon::collect_expiring_cert_grants(
                                    &state, pen, now_unix,
                                ) {
                                    let host_fp =
                                        crate::ops::format_device_fingerprint(&exp.host_pubkey);
                                    let status_desc = if exp.remaining_secs <= 0 {
                                        "expired".to_owned()
                                    } else {
                                        let days = (exp.remaining_secs + 86_399) / 86_400;
                                        format!("expires in <= {days}d")
                                    };
                                    expiring_warnings.push(format!(
                                        "{} host {host_fp} ({}) {status_desc}",
                                        pen.pen_slug, exp.scope_label
                                    ));
                                }
                            }
                        }
                        PenLifecycleStatus::Quarantined { reason, .. } => {
                            problem_pens.push(format!("{} (quarantined: {reason})", pen.pen_slug));
                        }
                        PenLifecycleStatus::Frozen { equiv_seq } => {
                            problem_pens.push(format!(
                                "{} (frozen: equivocation at seq {equiv_seq})",
                                pen.pen_slug
                            ));
                        }
                        PenLifecycleStatus::PendingDelete {
                            delete_seq,
                            delete_at_unix,
                            ..
                        } => {
                            let when = match delete_at_unix {
                                Some(ts) => format!(", purge at unix {ts}"),
                                None => String::new(),
                            };
                            problem_pens.push(format!(
                                "{} (pending delete at seq {delete_seq}{when} — cancel with `hogman pen cancel-delete {}`)",
                                pen.pen_slug, pen.pen_slug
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

                if expiring_warnings.is_empty() {
                    checks.push(DoctorCheck {
                        name: "cert_grants".to_string(),
                        status: CheckStatus::Pass,
                        detail: "no active host CertGrants expiring within 14 days".to_string(),
                        remediation: None,
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "cert_grants".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "CertGrant renewal needed (<= 14d): {}",
                            expiring_warnings.join("; ")
                        ),
                        remediation: Some(
                            "Ensure `hogman daemon` is running on the owner/SubPenAdmin device for auto-renewal, or run `hogman issue-grant`."
                                .to_string(),
                        ),
                    });
                }

                // 5. Local `0600` `cert_status.json` health check (#4441, #4442, #4447, #4450).
                let mut cert_ready_count = 0usize;
                let mut cert_warnings = Vec::new();
                for pen in &pens {
                    if !matches!(pen.status, PenLifecycleStatus::Active) {
                        continue;
                    }
                    let shares_path =
                        crate::ops::default_shares_file_path(state_dir, &pen.group_id);
                    let status_path = crate::ops::default_cert_status_path(&shares_path);
                    match crate::ops::load_cert_status_file_optional(&status_path) {
                        Ok(Some(file)) => {
                            for (fqdn, st) in &file.shares {
                                match st {
                                    crate::ops::ShareCertStatus::Ready { .. } => {
                                        cert_ready_count += 1;
                                    }
                                    crate::ops::ShareCertStatus::Minting { .. }
                                    | crate::ops::ShareCertStatus::RateLimited { .. }
                                    | crate::ops::ShareCertStatus::Error { .. } => {
                                        cert_warnings.push(format!(
                                            "{fqdn}: {}",
                                            st.display_summary(now_unix)
                                        ));
                                    }
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            cert_warnings.push(format!(
                                "{} cert_status.json rejected ({err})",
                                pen.pen_slug
                            ));
                        }
                    }
                }
                if !cert_warnings.is_empty() {
                    checks.push(DoctorCheck {
                        name: "share_certs".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "share certificate attention needed: {}",
                            cert_warnings.join("; ")
                        ),
                        remediation: Some(
                            "Check `hogman share list` and `hogman-hostd` logs for details."
                                .to_string(),
                        ),
                    });
                } else if cert_ready_count > 0 {
                    checks.push(DoctorCheck {
                        name: "share_certs".to_string(),
                        status: CheckStatus::Pass,
                        detail: format!("{cert_ready_count} share HTTPS certificate(s) ready"),
                        remediation: None,
                    });
                }

                // Surface stale/pending staged owner recovery keys (`#4719`, `#4737`).
                let mut staged_notes = Vec::new();
                if let Some(ref state_dir) = config.state_dir {
                    for pen in &pens {
                        let sk_slot = crate::state::KeychainSlot::pending_owner_key(pen.group_id);
                        let kem_slot =
                            crate::state::KeychainSlot::pending_owner_kem_key(pen.group_id);
                        let sk_path = state_dir
                            .join("keys")
                            .join(format!("{}.key", sk_slot.slot_id()));
                        let kem_path = state_dir
                            .join("keys")
                            .join(format!("{}.key", kem_slot.slot_id()));
                        let inspect_staged = |p: &std::path::Path, label: &str| -> Option<String> {
                            match crate::state::read_private_file_bounded_readonly(p, 8192) {
                                Ok(None) => None,
                                Ok(Some(bytes)) => {
                                    match bytes.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok())
                                    {
                                        Some(arr) => {
                                            let target_epoch = u64::from_be_bytes(arr);
                                            Some(format!(
                                                "{}: staged {label} for owner_epoch={target_epoch} (current={})",
                                                pen.pen_slug, pen.owner_epoch
                                            ))
                                        }
                                        None => Some(format!(
                                            "{}: {label} file is corrupt or truncated (expected >= 8 bytes, got {})",
                                            pen.pen_slug,
                                            bytes.len()
                                        )),
                                    }
                                }
                                Err(err) => Some(format!(
                                    "{}: {label} file could not be read safely ({})",
                                    pen.pen_slug,
                                    crate::cli::sanitize_cli_display(&err.to_string())
                                )),
                            }
                        };
                        if let Some(note) = inspect_staged(&sk_path, "pending_owner_key") {
                            staged_notes.push(note);
                        }
                        if let Some(note) = inspect_staged(&kem_path, "pending_owner_kem_key") {
                            staged_notes.push(note);
                        }
                    }
                }
                if !staged_notes.is_empty() {
                    checks.push(DoctorCheck {
                        name: "staged_recovery_keys".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "unlanded staged recovery/encryption key(s) present: {}",
                            staged_notes.join("; ")
                        ),
                        remediation: Some(
                            "Run `hogman sync` to reconcile or complete the pending owner rotation / key commitment."
                                .to_string(),
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "staged_recovery_keys".to_string(),
                        status: CheckStatus::Pass,
                        detail: "no stale staged owner recovery or encryption keys".to_string(),
                        remediation: None,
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

    // 6. Per-user background service status check (`hogman service`).
    if let Some(svc_env) = &config.service_env {
        let daemon_st =
            service_status(svc_env, config.command_runner.as_ref(), ServiceKind::Daemon);
        let hostd_st = service_status(svc_env, config.command_runner.as_ref(), ServiceKind::Hostd);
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
                        detail: format!(
                            "service installed but not running: {}",
                            stopped.join("; ")
                        ),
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

    // 7. Browser Native Messaging manifest registration check (`hogman browser-setup`).
    if let Some(browser_env) = &config.browser_setup_env {
        match inspect_browser_setup(browser_env, config.command_runner.as_ref()) {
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

        let inactive =
            parse_macos_private_relay_output("{\n  PrivacyProxyEnabled = 0;\n}", "<dictionary> {}");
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

    #[tokio::test]
    async fn doctor_warns_when_active_host_cert_grant_expires_within_14_days() {
        use crate::state::PenClientRecord;
        use hogman_dag::{
            AuthorityState, CertGrantScope, DirectorySnapshot, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp,
            LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
            encrypt_directory, sign_acme_root_grant, sign_device_pop, wrap_gmk,
        };

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-doc-grant-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_kem = HybridKemKeyPair::generate().unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_sk.public_key()).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = DirectorySnapshot {
            pen_name: "Doc Pen".to_owned(),
            pen_slug: "docpen".to_owned(),
            ..Default::default()
        };
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: host_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek,
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: host_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        // Issue a RootPen CertGrant expiring in 10 days (<= 14d threshold!).
        let now = crate::ops::unix_now_secs();
        let gid1 = GrantId::generate().unwrap();
        let exp1 = now + 10 * 86_400;
        let g1_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid1,
                host_pubkey: host_sk.public_key(),
                scope: CertGrantScope::RootPen,
                expires_at_unix: exp1,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &group_id,
                    1,
                    &gid1,
                    &host_sk.public_key(),
                    exp1,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(g1_entry, None).unwrap();

        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "docpen".to_owned(),
            "pens.example".to_owned(),
            host_sk.public_key(),
            sk_owner.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.example.net").unwrap(),
            Vec::new(),
            Some(dir),
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        let cfg = DoctorConfig {
            state_dir: Some(state_dir.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        };
        let warn_report = run_doctor(&cfg).await;
        let warn_check = warn_report
            .checks
            .iter()
            .find(|c| c.name == "cert_grants")
            .expect("cert_grants check present");
        assert_eq!(warn_check.status, CheckStatus::Warn);
        assert!(warn_check.detail.contains("docpen"));

        // Issue a fresh overlapping 90-day grant -> doctor check transitions to Pass!
        let gid2 = GrantId::generate().unwrap();
        let exp2 = now + 90 * 86_400;
        let g2_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid2,
                host_pubkey: host_sk.public_key(),
                scope: CertGrantScope::RootPen,
                expires_at_unix: exp2,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &group_id,
                    1,
                    &gid2,
                    &host_sk.public_key(),
                    exp2,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(g2_entry, None).unwrap();
        let mut rec2 = store.get_pen(&group_id).unwrap().clone();
        rec2.record_verified_authority_head(&state);
        store.upsert_pen(rec2).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        let ok_report = run_doctor(&cfg).await;
        let ok_check = ok_report
            .checks
            .iter()
            .find(|c| c.name == "cert_grants")
            .expect("cert_grants check present");
        assert_eq!(ok_check.status, CheckStatus::Pass);

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn doctor_reports_background_service_and_browser_native_messaging_status() {
        use crate::browser_setup::{
            BrowserPlatform, BrowserSetupEnv, BrowserSetupInstallRequest, install_browser_setup,
        };
        use crate::native_host::AllowedOrigins;
        use crate::service::{
            CmdOutput, CommandRunner, ServiceEnv, ServiceInstallRequest, ServiceKind,
            ServicePlatform, install_service,
        };

        struct RunningLaunchdRunner;
        impl CommandRunner for RunningLaunchdRunner {
            fn run(&self, _program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
                if args.first().map(String::as_str) == Some("print")
                    && args
                        .get(1)
                        .is_some_and(|t| t.ends_with("network.hogman.daemon"))
                {
                    return Ok(CmdOutput {
                        success: true,
                        exit_code: Some(0),
                        stdout: "state = running\npid = 9001\n".to_owned(),
                        stderr: String::new(),
                    });
                }
                Ok(CmdOutput {
                    success: args.first().map(String::as_str) != Some("print"),
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let tmp = std::env::temp_dir().join(format!("hm-doc-pr3-{}", hex::encode(rnd)));
        let home = tmp.join("home");
        let state_dir = tmp.join("state");
        let agents_dir = tmp.join("LaunchAgents");
        let bin_dir = tmp.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(
            home.join("Library")
                .join("Application Support")
                .join("Google")
                .join("Chrome"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let bin = bin_dir.join("hogman");
        std::fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let svc_env = ServiceEnv {
            platform: ServicePlatform::Launchd,
            home_dir: Some(home.clone()),
            xdg_config_home: None,
            xdg_runtime_dir: None,
            state_dir: state_dir.clone(),
            service_dir_override: Some(agents_dir),
            uid: Some(501),
        };
        let browser_env = BrowserSetupEnv {
            platform: BrowserPlatform::MacOs,
            home_dir: Some(home),
            xdg_config_home: None,
            local_app_data: None,
            app_data: None,
            state_dir,
        };

        // Before install: browser_native_messaging warns and points to `hogman browser-setup`.
        let before = run_doctor(&DoctorConfig {
            service_env: Some(svc_env.clone()),
            browser_setup_env: Some(browser_env.clone()),
            command_runner: Arc::new(RunningLaunchdRunner),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let b_warn = before
            .checks
            .iter()
            .find(|c| c.name == "browser_native_messaging")
            .expect("browser_native_messaging check present");
        assert_eq!(b_warn.status, CheckStatus::Warn);
        assert!(
            b_warn
                .remediation
                .as_deref()
                .unwrap_or("")
                .contains("hogman browser-setup")
        );

        // Install daemon service + Chrome manifest -> both checks transition to Pass!
        install_service(
            &svc_env,
            &RunningLaunchdRunner,
            &ServiceInstallRequest {
                kind: ServiceKind::Daemon,
                binary_path: bin.clone(),
                hostd_config: None,
            },
        )
        .unwrap();
        install_browser_setup(
            &browser_env,
            &RunningLaunchdRunner,
            &BrowserSetupInstallRequest {
                binary_path: bin,
                register_all: false,
                allowed_origins: AllowedOrigins::official(),
            },
        )
        .unwrap();

        let after = run_doctor(&DoctorConfig {
            service_env: Some(svc_env),
            browser_setup_env: Some(browser_env),
            command_runner: Arc::new(RunningLaunchdRunner),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let s_pass = after
            .checks
            .iter()
            .find(|c| c.name == "background_service")
            .expect("background_service check present");
        assert_eq!(s_pass.status, CheckStatus::Pass);
        assert!(s_pass.detail.contains("network.hogman.daemon"));

        let b_pass = after
            .checks
            .iter()
            .find(|c| c.name == "browser_native_messaging")
            .expect("browser_native_messaging check present");
        assert_eq!(b_pass.status, CheckStatus::Pass);
        assert!(b_pass.detail.contains("Chrome"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn doctor_auto_discovers_unique_active_pen_relays_when_cli_relays_empty() {
        use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::state::PenClientRecord;

        // Spin up a minimal loopback HTTP server responding 200 OK to `/ping`.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ping_addr = listener.local_addr().unwrap();
        let ping_task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let live_relay_url = Url::parse(&format!("http://127.0.0.1:{}", ping_addr.port())).unwrap();
        let dead_quarantined_relay = Url::parse("http://127.0.0.1:1").unwrap();

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-doc-relays-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();

        // Empty store + no --relay preserves the friendly warning.
        let empty_report = run_doctor(&DoctorConfig {
            state_dir: Some(state_dir.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let empty_check = empty_report
            .checks
            .iter()
            .find(|c| c.name == "relay_preflight")
            .expect("empty store emits relay_preflight warning");
        assert_eq!(empty_check.status, CheckStatus::Warn);

        // Populate 2 active pens sharing the same relay URL (plus 1 quarantined pen with a dead URL).
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let reg_url = Url::parse("https://registry.example.net").unwrap();
        let non_zero_hash = EntryHash([0x11; 32]);
        for slug in ["alpha", "beta"] {
            let gid = GroupId::generate().unwrap();
            let pk = Ed25519SecretKey::generate().unwrap().public_key();
            let rec = PenClientRecord::new_active(
                gid,
                non_zero_hash,
                slug.to_owned(),
                "pens.example".to_owned(),
                pk,
                pk,
                pk,
                1,
                1,
                1,
                1,
                non_zero_hash,
                reg_url.clone(),
                vec![live_relay_url.clone()],
                None,
            );
            store.upsert_pen(rec).unwrap();
        }
        let q_gid = GroupId::generate().unwrap();
        let q_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let mut q_rec = PenClientRecord::new_active(
            q_gid,
            non_zero_hash,
            "quarantined".to_owned(),
            "pens.example".to_owned(),
            q_pk,
            q_pk,
            q_pk,
            1,
            1,
            1,
            1,
            non_zero_hash,
            reg_url,
            vec![dead_quarantined_relay],
            None,
        );
        q_rec.status = PenLifecycleStatus::Quarantined {
            reason: "revoked".to_owned(),
            revoked_at_seq: Some(2),
            webview_cache_purged: true,
        };
        store.upsert_pen(q_rec).unwrap();

        let discovered = collect_active_pen_relays(&store);
        assert_eq!(
            discovered,
            vec![live_relay_url.clone()],
            "must deduplicate active pen relays and ignore quarantined pens"
        );

        let report = run_doctor(&DoctorConfig {
            relay_urls: Vec::new(),
            state_dir: Some(state_dir.clone()),
            allow_insecure_http: true,
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let relay_checks: Vec<_> = report
            .checks
            .iter()
            .filter(|c| c.name.starts_with("relay_preflight"))
            .collect();
        assert_eq!(
            relay_checks.len(),
            1,
            "expected 1 deduplicated relay probe: {relay_checks:?}"
        );
        assert_eq!(relay_checks[0].status, CheckStatus::Pass);
        assert!(
            relay_checks[0].name.contains(&ping_addr.port().to_string()),
            "expected probed relay URL in check name, got: {}",
            relay_checks[0].name
        );

        ping_task.abort();
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn b3_doctor_skips_https_proxy_without_connecting_or_leaking_credentials() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let received_bytes = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));

        let hits_bg = Arc::clone(&hits);
        let rx_bg = Arc::clone(&received_bytes);
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await {
                    rx_bg.lock().await.extend_from_slice(&buf[..n]);
                }
            }
        });

        let secret_user = "proxyuser";
        let secret_pass = "supersecret_b3_token";
        let https_proxy =
            Url::parse(&format!("https://{secret_user}:{secret_pass}@{proxy_addr}")).unwrap();
        let remote_relay = Url::parse("https://relay.hogman.example").unwrap();

        let report = run_doctor(&DoctorConfig {
            relay_urls: vec![remote_relay],
            proxy_url: Some(https_proxy),
            preflight_timeout: Duration::from_secs(2),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "doctor MUST NEVER open a TCP connection to an https:// proxy during relay preflight"
        );
        let rx = received_bytes.lock().await;
        assert!(
            rx.is_empty(),
            "no bytes (and zero Proxy-Authorization headers) may be sent to the https:// proxy"
        );

        let relay_check = report
            .checks
            .iter()
            .find(|c| c.name.starts_with("relay_preflight"))
            .expect("expected relay_preflight check");
        assert_eq!(relay_check.status, CheckStatus::Warn);
        assert!(
            relay_check.detail.contains("skipping relay preflight"),
            "unexpected detail: {}",
            relay_check.detail
        );
        assert!(
            relay_check
                .detail
                .contains(&format!("https://***@{proxy_addr}")),
            "expected redacted proxy in detail: {}",
            relay_check.detail
        );

        let plain = report.render_plain();
        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(!plain.contains(secret_user) && !plain.contains(secret_pass));
        assert!(!json.contains(secret_user) && !json.contains(secret_pass));
        assert!(
            !plain.contains("Proxy-Authorization") && !json.contains("Proxy-Authorization"),
            "no Proxy-Authorization string leaked"
        );

        srv_task.abort();
    }

    #[test]
    fn n7_ambient_env_proxy_warning_emits_only_when_config_proxy_unset() {
        assert!(
            check_ambient_env_proxy(&[], false).is_none(),
            "no warning when no proxy env vars are set"
        );
        assert!(
            check_ambient_env_proxy(&["HTTPS_PROXY", "http_proxy"], true).is_none(),
            "no warning when explicit proxy is configured"
        );
        let warn = check_ambient_env_proxy(&["HTTPS_PROXY", "HTTP_PROXY"], false)
            .expect("must warn when ambient proxy env vars are set and config.proxy is None");
        assert_eq!(warn.name, "env_proxy_ignored");
        assert_eq!(warn.status, CheckStatus::Warn);
        assert!(warn.detail.contains("HTTPS_PROXY"));
        assert!(warn.detail.contains("HTTP_PROXY"));
        assert!(warn.detail.contains("~/.hogman/config.json"));
        assert!(warn.detail.contains("\"proxy\""));
        assert!(
            warn.remediation
                .as_deref()
                .is_some_and(|r| r.contains("~/.hogman/config.json") && r.contains("\"proxy\""))
        );
    }

    #[tokio::test]
    async fn staged_recovery_keys_passes_when_clean_and_warns_when_present() {
        use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId, HybridKemKeyPair};
        use url::Url;

        use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

        let state_dir = std::env::temp_dir().join(format!(
            "hm-doctor-staged-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        let rec = PenClientRecord::new_active(
            gid,
            EntryHash([0x22; 32]),
            "stagedpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            EntryHash([0x22; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let report_clean = run_doctor(&DoctorConfig {
            state_dir: Some(state_dir.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let check_clean = report_clean
            .checks
            .iter()
            .find(|c| c.name == "staged_recovery_keys")
            .expect("expected staged_recovery_keys check");
        assert_eq!(check_clean.status, CheckStatus::Pass);

        let kc = LocalFileKeychain::open(state_dir.join("keys")).unwrap();
        let staged_sk = Ed25519SecretKey::generate().unwrap();
        let staged_kem = HybridKemKeyPair::generate().unwrap();
        crate::ops::store_pending_owner_secret_key(&kc, gid, 2, &staged_sk).unwrap();
        crate::ops::store_pending_owner_kem_keypair(&kc, gid, 3, &staged_kem).unwrap();

        let report_warn = run_doctor(&DoctorConfig {
            state_dir: Some(state_dir.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let check_warn = report_warn
            .checks
            .iter()
            .find(|c| c.name == "staged_recovery_keys")
            .expect("expected staged_recovery_keys check");
        assert_eq!(check_warn.status, CheckStatus::Warn);
        assert!(
            check_warn
                .detail
                .contains("pending_owner_key for owner_epoch=2"),
            "detail={}",
            check_warn.detail
        );
        assert!(
            check_warn
                .detail
                .contains("pending_owner_kem_key for owner_epoch=3"),
            "detail={}",
            check_warn.detail
        );
        assert!(
            !check_warn
                .detail
                .contains(&hex::encode(staged_sk.as_bytes()))
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn staged_recovery_keys_warns_on_corrupt_and_unreadable_files() {
        use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId};
        use url::Url;

        use crate::state::{ClientStore, KeychainSlot, PenClientRecord};

        let state_dir = std::env::temp_dir().join(format!(
            "hm-doctor-staged-corrupt-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let keys_dir = state_dir.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let gid = GroupId::generate().unwrap();
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        let rec = PenClientRecord::new_active(
            gid,
            EntryHash([0x22; 32]),
            "corruptpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            EntryHash([0x22; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let sk_path = keys_dir.join(format!(
            "{}.key",
            KeychainSlot::pending_owner_key(gid).slot_id()
        ));
        std::fs::write(&sk_path, [0x01, 0x02, 0x03]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[cfg(unix)]
        {
            let kem_path = keys_dir.join(format!(
                "{}.key",
                KeychainSlot::pending_owner_kem_key(gid).slot_id()
            ));
            let target = state_dir.join("nonexistent-target");
            std::os::unix::fs::symlink(&target, &kem_path).unwrap();
        }

        let report = run_doctor(&DoctorConfig {
            state_dir: Some(state_dir.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let check = report
            .checks
            .iter()
            .find(|c| c.name == "staged_recovery_keys")
            .expect("expected staged_recovery_keys check");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains("pending_owner_key")
                && check.detail.contains("corrupt or truncated"),
            "detail={}",
            check.detail
        );
        #[cfg(unix)]
        assert!(
            check.detail.contains("pending_owner_kem_key")
                && check.detail.contains("could not be read safely"),
            "detail={}",
            check.detail
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
