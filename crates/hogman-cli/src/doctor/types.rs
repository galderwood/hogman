use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use hogman_net::endpoint::CaRootMode;

use crate::browser_setup::BrowserSetupEnv;
use crate::service::{CommandRunner, ServiceEnv, SystemCommandRunner};

use super::probes::{PrivateRelayProbe, SystemPrivateRelayProbe};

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

    /// Formats a plain-text terminal report (zero ANSI escape codes).
    pub fn render_plain(&self) -> String {
        self.render_with_color(false)
    }

    /// Formats a terminal report with semantic ANSI colors when `use_color` is `true`.
    pub fn render_with_color(&self, use_color: bool) -> String {
        use crate::cli::style;

        let mut passed = 0usize;
        let mut warnings = 0usize;
        let mut failed = 0usize;
        for c in &self.checks {
            match c.status {
                CheckStatus::Pass => passed += 1,
                CheckStatus::Warn => warnings += 1,
                CheckStatus::Fail => failed += 1,
            }
        }

        let warn_word = if warnings == 1 { "warning" } else { "warnings" };
        let header =
            format!("Hogman Doctor — {passed} passed, {warnings} {warn_word}, {failed} failed");
        let mut out = format!("{}\n", style::heading(&header, use_color));
        if !self.checks.is_empty() {
            out.push('\n');
        }

        for (idx, c) in self.checks.iter().enumerate() {
            let tag = match c.status {
                CheckStatus::Pass => format!("{}  ", style::ok("[OK]", use_color)),
                CheckStatus::Warn => style::warn("[WARN]", use_color),
                CheckStatus::Fail => style::error("[FAIL]", use_color),
            };

            if c.detail.contains("; ") {
                let (opt_heading, items_raw) = split_doctor_list_detail(&c.detail);
                if let Some(head) = opt_heading {
                    let first_prefix = format!("{tag} {}: ", c.name);
                    out.push_str(&style::wrap_indented(
                        &format!("{head}:"),
                        style::WRAP_WIDTH,
                        &first_prefix,
                        "       ",
                    ));
                    out.push('\n');
                } else {
                    out.push_str(&format!("{tag} {}:\n", c.name));
                }
                for item in items_raw.split("; ") {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        out.push_str(&style::wrap_indented(
                            trimmed,
                            style::WRAP_WIDTH,
                            "       - ",
                            "         ",
                        ));
                        out.push('\n');
                    }
                }
            } else if c.detail.is_empty() {
                out.push_str(&format!("{tag} {}\n", c.name));
            } else {
                let first_prefix = format!("{tag} {}: ", c.name);
                out.push_str(&style::wrap_indented(
                    &c.detail,
                    style::WRAP_WIDTH,
                    &first_prefix,
                    "       ",
                ));
                out.push('\n');
            }

            if let Some(fix) = &c.remediation {
                let fix_prefix = format!("       {} ", style::dim("fix:", use_color));
                out.push_str(&style::wrap_indented(
                    fix,
                    style::WRAP_WIDTH,
                    &fix_prefix,
                    "            ",
                ));
                out.push('\n');
            }

            if matches!(c.status, CheckStatus::Warn | CheckStatus::Fail)
                && idx + 1 < self.checks.len()
            {
                out.push('\n');
            }
        }
        if warnings > 0 || failed > 0 {
            out.push('\n');
            out.push_str(&format!(
                "{}\n",
                style::dim(
                    "Maintenance commands: `hogman sync`, `hogman browser-setup`, `hogman service status`, `hogman grant renew` (`hogman help --all` for all commands).",
                    use_color,
                )
            ));
        }
        out
    }
}

/// Splits a `; `-separated doctor detail into an optional leading list heading (before `": "`)
/// and the `; `-separated item list.
fn split_doctor_list_detail(detail: &str) -> (Option<&str>, &str) {
    if let Some((head, tail)) = detail.split_once(": ")
        && !head.contains("; ")
        && !head.contains("://")
        && tail.contains("; ")
        && head.contains(' ')
    {
        (Some(head), tail)
    } else {
        (None, detail)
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
            command_runner: Arc::new(SystemCommandRunner::new()),
            private_relay_probe: Arc::new(SystemPrivateRelayProbe),
            allow_insecure_http: false,
        }
    }
}
