use url::Url;

use hogman_net::endpoint::preflight_relay_ping;
use hogman_net::{PreflightError, redact_url};

use crate::config::HogmanConfig;
use crate::state::{
    ClientStore, PenLifecycleStatus, is_loopback_control_plane_host, validate_control_plane_url,
};

use super::types::{CheckStatus, DoctorCheck, DoctorConfig};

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
pub(super) fn check_ambient_env_proxy(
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

/// Validates `<state_dir>/config.json`, reports non-default endpoint overrides,
/// validates the effective proxy URL, and warns about ignored ambient proxy env vars (`#4651`).
pub(super) fn check_config_and_proxy(
    config: &DoctorConfig,
    checks: &mut Vec<DoctorCheck>,
) -> (Option<HogmanConfig>, Option<Url>) {
    let mut loaded_config: Option<HogmanConfig> = None;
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
                let cfg_path = crate::config::config_path(state_dir);
                checks.push(DoctorCheck {
                    name: "config".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("failed loading '{}': {err}", cfg_path.display()),
                    remediation: Some(
                        "Fix config.json permissions (0700 dir, 0600 file) and allowed JSON fields, or run `hogman doctor --reset-state` to back up and reset local state."
                            .to_string(),
                    ),
                });
            }
        }
    }

    let mut proxy_error_reported = false;
    let raw_effective_proxy = match &config.proxy_url {
        Some(cli_proxy) => Some(cli_proxy.clone()),
        None => match loaded_config.as_ref().map(|c| c.validated_proxy_url()) {
            Some(Ok(url_opt)) => url_opt,
            Some(Err(err)) => {
                proxy_error_reported = true;
                checks.push(DoctorCheck {
                    name: "proxy".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("invalid proxy in config.json: {err}"),
                    remediation: Some(
                        "Fix or remove `\"proxy\"` in config.json (use http:// or https://; https:// required when proxy has credentials for non-loopback hosts)."
                            .to_string(),
                    ),
                });
                None
            }
            None => None,
        },
    };
    let effective_proxy = if proxy_error_reported {
        None
    } else {
        match raw_effective_proxy {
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
        }
    };

    if let Some(env_warn) = check_ambient_env_proxy(
        &collect_non_empty_env_proxy_vars(),
        raw_effective_proxy.is_some() || proxy_error_reported,
    ) {
        checks.push(env_warn);
    }

    (loaded_config, effective_proxy)
}

/// Runs relay V3 & corporate proxy preflight checks.
/// When `--relay` was not explicitly passed, auto-discovers unique relay URLs from active pens,
/// falling back to local preference `config.relays` when no active pen relays exist.
pub(super) async fn check_relays(
    config: &DoctorConfig,
    loaded_config: Option<&HogmanConfig>,
    effective_proxy: Option<&Url>,
    checks: &mut Vec<DoctorCheck>,
) {
    let mut state_store_err: Option<String> = None;
    let discovered_relays = if config.relay_urls.is_empty() {
        let from_pens = match config.state_dir.as_ref() {
            Some(dir) => match ClientStore::open_readonly(dir.clone()) {
                Ok(store) => collect_active_pen_relays(&store),
                Err(err) => {
                    state_store_err = Some(err.to_string());
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
        if from_pens.is_empty() {
            match loaded_config.map(|c| c.validated_relays(config.allow_insecure_http)) {
                Some(Ok(relays)) => relays,
                Some(Err(err)) => {
                    checks.push(DoctorCheck {
                        name: "config_relays".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!("invalid relays in config.json: {err}"),
                        remediation: Some(
                            "Fix `\"relays\"` in config.json to valid https:// URLs (or remove it to use defaults)."
                                .to_string(),
                        ),
                    });
                    Vec::new()
                }
                None => Vec::new(),
            }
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
        if let Some(err) = state_store_err {
            checks.push(DoctorCheck {
                name: "relay_preflight".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "skipped relay auto-discovery because client_state.json failed to load ({err})"
                ),
                remediation: Some(
                    "Fix or reset local state (`hogman doctor --reset-state`), or pass --relay https://relay.example explicitly."
                        .to_string(),
                ),
            });
        } else {
            checks.push(DoctorCheck {
                name: "relay_preflight".to_string(),
                status: CheckStatus::Warn,
                detail: "no relay URLs configured to probe".to_string(),
                remediation: Some(
                    "Pass --relay https://relay.example or join a pen first.".to_string(),
                ),
            });
        }
        return;
    }

    for relay in effective_relays {
        let check_name = format!("relay_preflight({})", redact_url(relay));
        if let Err(err) = validate_control_plane_url("relay_url", relay, config.allow_insecure_http)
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
        } else if let Some(proxy) = effective_proxy {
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
