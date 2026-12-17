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

    // 4. Local client state, quarantine/equivocation, & CertGrant expiry (<= 14d) inspection.
    if let Some(state_dir) = &config.state_dir {
        match ClientStore::open(state_dir.clone()) {
            Ok(mut store) => {
                let pens: Vec<_> = store.list_pens().into_iter().cloned().collect();
                let mut problem_pens = Vec::new();
                let mut expiring_warnings = Vec::new();
                let now_unix = crate::ops::unix_now_secs();
                for pen in &pens {
                    match &pen.status {
                        PenLifecycleStatus::Active => {
                            if let Ok(Some(state)) = store.load_pen_authority_log(&pen.group_id) {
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
                    let shares_path = crate::ops::default_shares_file_path(state_dir, &pen.group_id);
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
                        detail: format!(
                            "{cert_ready_count} share HTTPS certificate(s) ready"
                        ),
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

    #[tokio::test]
    async fn doctor_warns_when_active_host_cert_grant_expires_within_14_days() {
        use hogman_dag::{
            AuthorityState, CertGrantScope, DirectorySnapshot, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp,
            LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
            encrypt_directory, sign_acme_root_grant, sign_device_pop, wrap_gmk,
        };
        use crate::state::PenClientRecord;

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
        let enc_dir = encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();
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
        rec2.head_seq = state.head_seq();
        rec2.head_hash = state.head_hash();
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
}
