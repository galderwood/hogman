use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use url::Url;

use crate::state::{ClientStore, PenLifecycleStatus};

use super::network::check_ambient_env_proxy;
use super::{
    CheckStatus, DoctorConfig, PrivateRelayObservation, PrivateRelayProbe, ProbeOutput,
    collect_active_pen_relays, parse_macos_private_relay_output,
    parse_macos_private_relay_probe_outputs, run_doctor,
};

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

    // RX-14: Cached disabled `mask.icloud.com` dicts in NSP plist/JSON must NOT false-positive.
    let cached_plist = parse_macos_private_relay_output(
        "{\n  PrivacyProxyEnabled = 0;\n  CachedEndpoints = (\"mask.icloud.com\", \"mask-h2.icloud.com\");\n}",
        "<dictionary> {}",
    );
    assert_eq!(cached_plist, PrivateRelayObservation::Inactive);

    let cached_json = parse_macos_private_relay_probe_outputs(
        &ProbeOutput::Complete(
            r#"{"PrivacyProxyEnabled": false, "UserEnabled": 0, "Cached": {"Host": "mask.icloud.com"}}"#
                .to_owned(),
        ),
        &ProbeOutput::Complete("<dictionary> {}".to_owned()),
    );
    assert_eq!(cached_json, PrivateRelayObservation::Inactive);

    // RX-14: Structured JSON enabled flag reports Active.
    let active_json = parse_macos_private_relay_probe_outputs(
        &ProbeOutput::Complete(r#"{"Nested": {"PrivacyProxyEnabled": true}}"#.to_owned()),
        &ProbeOutput::Complete("<dictionary> {}".to_owned()),
    );
    assert!(matches!(
        active_json,
        PrivateRelayObservation::Active { .. }
    ));

    // TR-06: Truncated or Failed `defaults` output MUST report Indeterminate (never Inactive)
    // when `scutil` did not positively detect Active.
    let trunc_nsp = parse_macos_private_relay_probe_outputs(
        &ProbeOutput::Truncated,
        &ProbeOutput::Complete("<dictionary> {}".to_owned()),
    );
    assert!(
        matches!(trunc_nsp, PrivateRelayObservation::Indeterminate { .. }),
        "truncated defaults output must be Indeterminate, got: {trunc_nsp:?}"
    );

    let failed_nsp = parse_macos_private_relay_probe_outputs(
        &ProbeOutput::Failed,
        &ProbeOutput::Complete("<dictionary> {}".to_owned()),
    );
    assert!(
        matches!(failed_nsp, PrivateRelayObservation::Indeterminate { .. }),
        "failed defaults output must be Indeterminate, got: {failed_nsp:?}"
    );

    // Positive scutil detection still wins even if defaults was Truncated.
    let trunc_but_scutil_active = parse_macos_private_relay_probe_outputs(
        &ProbeOutput::Truncated,
        &ProbeOutput::Complete("HTTPProxy : mask.icloud.com\n".to_owned()),
    );
    assert!(matches!(
        trunc_but_scutil_active,
        PrivateRelayObservation::Active { .. }
    ));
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
        AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp, LogOp, PROTOCOL_VERSION,
        SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_acme_root_grant, sign_device_pop, wrap_gmk,
    };

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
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
    let mut rec = PenClientRecord::new_active(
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
    rec.cached_host_shares.insert(
        host_sk.public_key(),
        vec![hogman_dag::HostShareEntry {
            slug: "docapp".to_owned(),
            display_name: Some("DocApp".to_owned()),
            kind: hogman_dag::HostShareKind::Web,
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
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
        CmdOutput, CommandRunner, ServiceEnv, ServiceInstallRequest, ServiceKind, ServicePlatform,
        install_service,
    };

    struct RunningLaunchdRunner;
    impl CommandRunner for RunningLaunchdRunner {
        fn run(&self, _program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
            if args.first().map(String::as_str) == Some("print")
                && args.get(1).is_some_and(|t| {
                    t.ends_with(crate::service::launchd::launchd_label(ServiceKind::Daemon))
                })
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
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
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
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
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
            .contains("hogman doctor --fix")
    );

    // Install daemon service + Chrome manifest -> both checks transition to Pass!
    install_service(
        &svc_env,
        &RunningLaunchdRunner,
        &ServiceInstallRequest {
            kind: ServiceKind::Daemon,
            binary_path: bin.clone(),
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
    assert!(
        s_pass
            .detail
            .contains(crate::service::launchd::launchd_label(ServiceKind::Daemon))
    );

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
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    let live_relay_url = Url::parse(&format!("http://127.0.0.1:{}", ping_addr.port())).unwrap();
    let dead_quarantined_relay = Url::parse("http://127.0.0.1:1").unwrap();

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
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
    use tokio::io::AsyncReadExt;

    // A non-TLS TCP listener masquerading behind an `https://` proxy URL: TLS-to-proxy
    // must fail the outer TLS handshake before sending any HTTP CONNECT or
    // Proxy-Authorization bytes, and must never leak credentials in doctor output.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let received_bytes = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));

    let rx_bg = Arc::clone(&received_bytes);
    let srv_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            if let Ok(n) = sock.read(&mut buf).await {
                rx_bg.lock().await.extend_from_slice(&buf[..n]);
            }
            drop(sock);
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

    let rx = received_bytes.lock().await;
    let rx_lossy = String::from_utf8_lossy(&rx);
    assert!(
        !rx_lossy.contains("CONNECT ") && !rx_lossy.contains("Proxy-Authorization"),
        "outer TLS handshake must fail before sending any plaintext CONNECT or Proxy-Authorization"
    );
    assert!(
        !rx_lossy.contains(secret_user) && !rx_lossy.contains(secret_pass),
        "raw credentials must never be transmitted in plaintext"
    );

    let relay_check = report
        .checks
        .iter()
        .find(|c| c.name.starts_with("relay_preflight"))
        .expect("expected relay_preflight check");
    assert_eq!(relay_check.status, CheckStatus::Fail);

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

#[tokio::test]
async fn t50_doctor_https_tls_to_proxy_preflight_passes_and_redacts_credentials() {
    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::server::conn::http1 as server_http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use rustls_pki_types::CertificateDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    hogman_net::ensure_crypto_provider();

    // 1. Mock HTTPS relay serving `/ping` -> 200 OK.
    let relay_cert =
        rcgen::generate_simple_self_signed(vec!["relay.hogman.example".to_string()]).unwrap();
    let relay_cert_der = CertificateDer::from(relay_cert.cert.der().to_vec());
    let relay_key_der =
        rustls_pki_types::PrivateKeyDer::try_from(relay_cert.signing_key.serialize_der()).unwrap();
    let relay_tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![relay_cert_der.clone()], relay_key_der)
        .unwrap(),
    );
    let relay_acceptor = tokio_rustls::TlsAcceptor::from(relay_tls);
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_task = tokio::spawn(async move {
        while let Ok((stream, _)) = relay_listener.accept().await {
            let acceptor = relay_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let svc = service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    });
                    let _ = server_http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });

    // 2. Mock HTTPS TLS-to-proxy CONNECT server on `127.0.0.1:0`.
    let proxy_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let proxy_cert_der = CertificateDer::from(proxy_cert.cert.der().to_vec());
    let proxy_key_der =
        rustls_pki_types::PrivateKeyDer::try_from(proxy_cert.signing_key.serialize_der()).unwrap();
    let proxy_tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![proxy_cert_der.clone()], proxy_key_der)
        .unwrap(),
    );
    let proxy_acceptor = tokio_rustls::TlsAcceptor::from(proxy_tls);
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = proxy_listener.accept().await {
            let acceptor = proxy_acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let Ok(mut upstream) = tokio::net::TcpStream::connect(relay_addr).await else {
                    return;
                };
                let _ = tls
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
            });
        }
    });

    let secret_user = "docproxyuser";
    let secret_pass = "docproxypass_t50";
    let https_proxy =
        Url::parse(&format!("https://{secret_user}:{secret_pass}@{proxy_addr}")).unwrap();
    let remote_relay = Url::parse("https://relay.hogman.example:443").unwrap();

    let report = run_doctor(&DoctorConfig {
        relay_urls: vec![remote_relay],
        proxy_url: Some(https_proxy),
        ca_mode: hogman_net::endpoint::CaRootMode::CustomRootsOnly(vec![
            proxy_cert_der,
            relay_cert_der,
        ]),
        preflight_timeout: Duration::from_secs(5),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;

    let proxy_check = report
        .checks
        .iter()
        .find(|c| c.name == "proxy")
        .expect("expected proxy check");
    assert_eq!(proxy_check.status, CheckStatus::Pass);
    assert!(
        proxy_check
            .detail
            .contains(&format!("https://***@{proxy_addr}")),
        "unexpected proxy detail: {}",
        proxy_check.detail
    );

    let relay_check = report
        .checks
        .iter()
        .find(|c| c.name.starts_with("relay_preflight"))
        .expect("expected relay_preflight check");
    assert_eq!(
        relay_check.status,
        CheckStatus::Pass,
        "expected Pass via TLS-to-proxy, got: {relay_check:?}"
    );
    assert!(
        relay_check.detail.contains("via_proxy=true"),
        "expected via_proxy=true in detail: {}",
        relay_check.detail
    );

    let plain = report.render_plain();
    let json = serde_json::to_string_pretty(&report).unwrap();
    assert!(!plain.contains(secret_user) && !plain.contains(secret_pass));
    assert!(!json.contains(secret_user) && !json.contains(secret_pass));

    proxy_task.abort();
    relay_task.abort();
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

    use crate::state::{ClientStore, PenClientRecord, open_owner_vault};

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

    let kc = open_owner_vault(&state_dir).unwrap();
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

    use crate::state::{ClientStore, OwnerKeySlot, PenClientRecord};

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
        OwnerKeySlot::PendingOwnerSigningKey(gid).slot_id()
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
            OwnerKeySlot::PendingOwnerHybridKem(gid).slot_id()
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
        check.detail.contains("pending_owner_key") && check.detail.contains("corrupt or truncated"),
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

#[tokio::test]
async fn doctor_survives_broken_client_state_and_reports_exact_file_and_reset_guidance() {
    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let root = std::env::temp_dir().join(format!("hm-doctor-broken-{}", hex::encode(rnd)));
    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let state_file = state_dir.join("client_state.json");
    std::fs::write(&state_file, b"{ broken json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let report = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    assert!(!report.is_healthy());

    let client_check = report
        .checks
        .iter()
        .find(|c| c.name == "client_state")
        .expect("client_state check present");
    assert_eq!(client_check.status, CheckStatus::Fail);
    assert!(
        client_check.detail.contains("client_state.json")
            && client_check.detail.contains("corrupt client_state.json"),
        "detail={}",
        client_check.detail
    );
    assert!(
        client_check
            .remediation
            .as_deref()
            .is_some_and(|r| r.contains("hogman doctor --reset-state")),
        "remediation={:?}",
        client_check.remediation
    );

    let relay_check = report
        .checks
        .iter()
        .find(|c| c.name == "relay_preflight")
        .expect("relay_preflight check present");
    assert_eq!(relay_check.status, CheckStatus::Warn);
    assert!(
        relay_check
            .detail
            .contains("client_state.json failed to load"),
        "expected skipped-discovery reason instead of generic no-relays, got: {}",
        relay_check.detail
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn doctor_fails_when_pen_authority_log_is_corrupt() {
    use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId};

    use crate::state::PenClientRecord;

    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let state_dir =
        std::env::temp_dir().join(format!("hm-doctor-corrupt-log-{}", hex::encode(rnd)));
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let gid = GroupId::generate().unwrap();
    let pk = Ed25519SecretKey::generate().unwrap().public_key();
    let rec = PenClientRecord::new_active(
        gid,
        EntryHash([0x55; 32]),
        "badlogpen".to_owned(),
        "pens.example".to_owned(),
        pk,
        pk,
        pk,
        1,
        1,
        1,
        1,
        EntryHash([0x55; 32]),
        Url::parse("https://registry.example").unwrap(),
        vec![],
        None,
    );
    store.upsert_pen(rec).unwrap();
    let log_path = store.authority_log_path(&gid);
    std::fs::write(&log_path, b"corrupt-cbor-bytes").unwrap();

    let report = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    assert!(!report.is_healthy());
    let check = report
        .checks
        .iter()
        .find(|c| c.name == "client_state")
        .expect("client_state check present");
    assert_eq!(check.status, CheckStatus::Fail);
    assert!(
        check.detail.contains("badlogpen")
            && check.detail.contains(&log_path.display().to_string()),
        "expected exact pen + log path in failure detail, got: {}",
        check.detail
    );
    let grant_check = report
        .checks
        .iter()
        .find(|c| c.name == "cert_grants")
        .expect("cert_grants check present");
    assert_eq!(grant_check.status, CheckStatus::Warn);

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn doctor_reset_state_requires_tty_and_exact_confirmation_and_preserves_backup() {
    use crate::cli::knock::ApprovePromptIo;
    use crate::cli::runtime::run_doctor_reset_state_with_io;

    struct MockIo {
        response: Option<String>,
        prompts: String,
        outputs: String,
    }

    impl ApprovePromptIo for MockIo {
        fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }
        fn read_line(&mut self) -> std::io::Result<Option<String>> {
            Ok(self.response.take())
        }
        fn write_output(&mut self, text: &str) -> std::io::Result<()> {
            self.outputs.push_str(text);
            Ok(())
        }
    }

    let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
    let root = std::env::temp_dir().join(format!("hm-doctor-reset-{}", hex::encode(rnd)));
    let state_dir = root.join("state");
    let keys_dir = state_dir.join("keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let owned_gid_a = "aa".repeat(32);
    let owned_gid_b = "bb".repeat(32);
    // Schema-drifted JSON (valid JSON with legacy sub_pen field that fails PenClientRecord serde)
    // still resolves pen_slug for owned_gid_a, while owned_gid_b has no JSON entry at all.
    let broken_schema_json = format!(
        r#"{{"version":2,"pens":{{"{owned_gid_a}":{{"group_id":"{owned_gid_a}","pen_slug":"alpha-pen","sub_pen":true}}}}}}"#
    );
    std::fs::write(state_dir.join("client_state.json"), &broken_schema_json).unwrap();
    std::fs::write(keys_dir.join("master.seed.key"), b"preserve-me").unwrap();
    std::fs::write(
        keys_dir.join(format!("owner-sk-{owned_gid_a}.key")),
        b"fake-owner-secret-a",
    )
    .unwrap();
    std::fs::write(
        keys_dir.join(format!("owner-sk-{owned_gid_b}.key")),
        b"fake-owner-secret-b",
    )
    .unwrap();
    let sock_path = crate::config::default_daemon_socket_path(&state_dir);

    // 1. Non-interactive refuses fail-closed and leaves state untouched.
    let mut non_tty_io = MockIo {
        response: Some("RESET\n".to_owned()),
        prompts: String::new(),
        outputs: String::new(),
    };
    assert!(
        run_doctor_reset_state_with_io(&state_dir, &sock_path, false, false, &mut non_tty_io)
            .is_err()
    );
    assert!(state_dir.join("client_state.json").exists());

    // 2. Live daemon (service flag OR active Unix socket listener) refuses BEFORE prompting.
    let mut svc_live_io = MockIo {
        response: Some("RESET\n".to_owned()),
        prompts: String::new(),
        outputs: String::new(),
    };
    let svc_err =
        run_doctor_reset_state_with_io(&state_dir, &sock_path, true, true, &mut svc_live_io)
            .expect_err("running daemon service must refuse --reset-state");
    assert!(
        svc_err
            .to_string()
            .contains("while `hogman daemon` is running"),
        "err={svc_err}"
    );
    assert!(
        svc_live_io.prompts.is_empty(),
        "must refuse before prompting when daemon is running"
    );
    assert!(state_dir.join("client_state.json").exists());

    #[cfg(unix)]
    {
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let mut sock_live_io = MockIo {
            response: Some("RESET\n".to_owned()),
            prompts: String::new(),
            outputs: String::new(),
        };
        let sock_err =
            run_doctor_reset_state_with_io(&state_dir, &sock_path, false, true, &mut sock_live_io)
                .expect_err("live daemon.sock must refuse --reset-state");
        assert!(
            sock_err
                .to_string()
                .contains("while `hogman daemon` is running"),
            "err={sock_err}"
        );
        assert!(
            sock_live_io.prompts.is_empty(),
            "must refuse before prompting when daemon socket is live"
        );
        assert!(state_dir.join("client_state.json").exists());
        drop(listener);
        // Dead/stale socket left on disk after drop returns ConnectionRefused and does not block.
    }

    #[cfg(windows)]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let _enter = rt.enter();
        let pipe_name = sock_path.to_string_lossy().into_owned();
        let listener =
            hogman_win_proc::WindowsNamedPipeListener::bind_server_write_only(&pipe_name).unwrap();
        let mut sock_live_io = MockIo {
            response: Some("RESET\n".to_owned()),
            prompts: String::new(),
            outputs: String::new(),
        };
        let sock_err =
            run_doctor_reset_state_with_io(&state_dir, &sock_path, false, true, &mut sock_live_io)
                .expect_err("live Windows daemon named pipe must refuse --reset-state");
        assert!(
            sock_err
                .to_string()
                .contains("while `hogman daemon` is running"),
            "err={sock_err}"
        );
        assert!(
            sock_live_io.prompts.is_empty(),
            "must refuse before prompting when daemon named pipe is live"
        );
        assert!(state_dir.join("client_state.json").exists());
        drop(listener);
        // Closed named pipe disappears immediately on drop and does not block RESET below.
    }

    // 3. Wrong confirmation token leaves state untouched.
    let mut wrong_io = MockIo {
        response: Some("yes\n".to_owned()),
        prompts: String::new(),
        outputs: String::new(),
    };
    assert!(
        run_doctor_reset_state_with_io(&state_dir, &sock_path, false, true, &mut wrong_io).is_err()
    );
    assert!(state_dir.join("client_state.json").exists());

    // 4. Exact `RESET` atomically moves old state to timestamped backup, lists owned pens,
    //    warns that backup holds owner keys + gives restore command, and drops bare `recover`.
    let mut ok_io = MockIo {
        response: Some("RESET\n".to_owned()),
        prompts: String::new(),
        outputs: String::new(),
    };
    run_doctor_reset_state_with_io(&state_dir, &sock_path, false, true, &mut ok_io)
        .expect("exact RESET succeeds");
    assert!(state_dir.is_dir());
    assert!(
        !state_dir.join("client_state.json").exists(),
        "fresh state_dir must be clean"
    );

    for (label, text) in [
        ("pre-prompt", &ok_io.prompts),
        ("post-reset", &ok_io.outputs),
    ] {
        assert!(
            text.contains("alpha-pen") && text.contains(&owned_gid_a),
            "{label} must list owned pen with resolved slug: {text}"
        );
        assert!(
            text.contains(&owned_gid_b),
            "{label} must list owned pen discovered via keys/owner-sk-*.key: {text}"
        );
        assert!(
            text.contains("backup holds your owner keys") && text.contains("do NOT delete it"),
            "{label} must warn that backup holds owner keys: {text}"
        );
        assert!(
            text.contains("mv '") && text.contains("state.backup-"),
            "{label} must include concrete restore command: {text}"
        );
        assert!(
            !text.contains("hogman recover") && !text.contains("hogman pen recover"),
            "{label} must not suggest `hogman pen recover` on a fresh state dir: {text}"
        );
        assert!(
            !text.contains("fake-owner-secret"),
            "{label} must never read or leak owner key bytes: {text}"
        );
    }

    let backups: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("state.backup-"))
        })
        .collect();
    assert_eq!(
        backups.len(),
        1,
        "expected exactly 1 backup dir: {backups:?}"
    );
    assert_eq!(
        std::fs::read(backups[0].join("keys/master.seed.key")).unwrap(),
        b"preserve-me",
        "backup must preserve all existing keys/files without deletion"
    );
    assert_eq!(
        std::fs::read(backups[0].join("client_state.json")).unwrap(),
        broken_schema_json.as_bytes()
    );

    // 5. Symlink state_dir is refused fail-closed.
    #[cfg(unix)]
    {
        let link_path = root.join("symlink-state");
        std::os::unix::fs::symlink(&state_dir, &link_path).unwrap();
        assert!(
            super::plan_state_dir_backup(&link_path).is_err(),
            "plan_state_dir_backup must refuse symlinks"
        );
    }

    // 6. Held daemon.lock refuses --reset-state even without a live daemon.sock!
    {
        let _lock = crate::daemon::DaemonLockGuard::acquire(&state_dir).unwrap();
        let mut lock_io = MockIo {
            response: Some("RESET\n".to_owned()),
            prompts: String::new(),
            outputs: String::new(),
        };
        let lock_err =
            run_doctor_reset_state_with_io(&state_dir, &sock_path, false, true, &mut lock_io)
                .expect_err("held daemon.lock must refuse --reset-state");
        assert!(
            lock_err
                .to_string()
                .contains("while `hogman daemon` is running"),
            "err={lock_err}"
        );
        assert!(lock_io.prompts.is_empty());
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn doctor_orphaned_share_pins_passes_when_clean_and_warns_with_assign_remediation() {
    use crate::state::PenClientRecord;
    use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-doc-orphan-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let gid = GroupId::generate().unwrap();
    let pk = Ed25519SecretKey::generate().unwrap().public_key();
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let rec = PenClientRecord::new_active(
        gid,
        EntryHash([0x21; 32]),
        "homepen".to_owned(),
        "pens.example".to_owned(),
        pk,
        pk,
        pk,
        1,
        1,
        1,
        1,
        EntryHash([0x21; 32]),
        Url::parse("https://registry.example").unwrap(),
        Vec::new(),
        None,
    );
    store.upsert_pen(rec).unwrap();

    let cfg = DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    };
    let clean_report = run_doctor(&cfg).await;
    let clean_check = clean_report
        .checks
        .iter()
        .find(|c| c.name == "orphaned_share_pins")
        .expect("orphaned_share_pins check present");
    assert_eq!(clean_check.status, CheckStatus::Pass);

    // Mark two slugs orphaned on the active pen.
    store
        .mutate_pen_atomic(&gid, |r| {
            r.orphaned_share_slugs.insert("plex".to_owned());
            r.orphaned_share_slugs.insert("wiki".to_owned());
            Ok(())
        })
        .unwrap();

    let warn_report = run_doctor(&cfg).await;
    let warn_check = warn_report
        .checks
        .iter()
        .find(|c| c.name == "orphaned_share_pins")
        .expect("orphaned_share_pins check present");
    assert_eq!(warn_check.status, CheckStatus::Warn);
    assert!(
        warn_check.detail.contains("homepen"),
        "detail={}",
        warn_check.detail
    );
    assert!(
        warn_check.detail.contains("plex"),
        "detail={}",
        warn_check.detail
    );
    assert!(
        warn_check.detail.contains("wiki"),
        "detail={}",
        warn_check.detail
    );
    let rem = warn_check
        .remediation
        .as_deref()
        .expect("remediation expected");
    assert!(
        rem.contains("hogman share assign plex --device <host> --pen homepen"),
        "rem={rem}"
    );
    assert!(
        rem.contains("hogman share assign wiki --device <host> --pen homepen"),
        "rem={rem}"
    );

    // Quarantined pen should not trigger active orphaned_share_pins warning.
    store.quarantine_pen(&gid, "revoked", Some(2)).unwrap();
    let quarantined_report = run_doctor(&cfg).await;
    let quarantined_check = quarantined_report
        .checks
        .iter()
        .find(|c| c.name == "orphaned_share_pins")
        .expect("orphaned_share_pins check present");
    assert_eq!(quarantined_check.status, CheckStatus::Pass);

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn i156_doctor_daemon_socket_check_warns_on_windows_and_verifies_unix_socket() {
    let win_pipe = r"\\.\pipe\hogman-daemon-0123456789abcdef0123456789abcdef";

    // Absent Windows pipe -> Warn (not false-green Pass).
    let win_absent = super::checks::format_windows_daemon_socket_check(win_pipe, Ok(false));
    assert_eq!(win_absent.name, "daemon_socket");
    assert_eq!(win_absent.status, CheckStatus::Warn);
    assert!(win_absent.detail.contains("not found"), "detail={}", win_absent.detail);
    assert!(win_absent.remediation.is_some());

    // Insecure Windows pipe -> Warn fail-closed.
    let win_insecure = super::checks::format_windows_daemon_socket_check(
        win_pipe,
        Err("insecure Windows named pipe: untrusted SID".to_owned()),
    );
    assert_eq!(win_insecure.status, CheckStatus::Warn);
    assert!(win_insecure.detail.contains("insecure"), "detail={}", win_insecure.detail);
    assert!(win_insecure.remediation.is_some());

    // Owner-verified live Windows pipe -> Pass.
    let win_live = super::checks::format_windows_daemon_socket_check(win_pipe, Ok(true));
    assert_eq!(win_live.status, CheckStatus::Pass);
    assert!(
        win_live.detail.contains("owner-verified Windows named pipe"),
        "detail={}",
        win_live.detail
    );
    assert!(win_live.remediation.is_none());

    #[cfg(windows)]
    {
        let state_dir = std::env::temp_dir().join(format!(
            "hm-doc-win-pipe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pipe_path = crate::config::default_daemon_socket_path(&state_dir);

        // Missing live pipe -> Warn
        let missing_report = run_doctor(&DoctorConfig {
            daemon_socket_path: Some(pipe_path.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let missing_check = missing_report
            .checks
            .iter()
            .find(|c| c.name == "daemon_socket")
            .expect("daemon_socket check present");
        assert_eq!(missing_check.status, CheckStatus::Warn);

        // Live authenticated DaemonSnapshotServer pipe -> Pass
        let srv = crate::native_host::DaemonSnapshotServer::bind(
            pipe_path.clone(),
            crate::native_host::NativeHostSnapshot::v2(vec![]),
        )
        .expect("bind live Windows daemon snapshot pipe");
        let ok_report = run_doctor(&DoctorConfig {
            daemon_socket_path: Some(pipe_path.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let ok_check = ok_report
            .checks
            .iter()
            .find(|c| c.name == "daemon_socket")
            .expect("daemon_socket check present");
        assert_eq!(ok_check.status, CheckStatus::Pass, "detail={}", ok_check.detail);
        srv.shutdown().await;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "hm-doc-sock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = dir.join("daemon.sock");

        // Missing socket -> Warn
        let missing_report = run_doctor(&DoctorConfig {
            daemon_socket_path: Some(sock_path.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let missing_check = missing_report
            .checks
            .iter()
            .find(|c| c.name == "daemon_socket")
            .expect("daemon_socket check present");
        assert_eq!(missing_check.status, CheckStatus::Warn);

        // 0600 owner-only socket -> Pass
        let _listener = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ok_report = run_doctor(&DoctorConfig {
            daemon_socket_path: Some(sock_path.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let ok_check = ok_report
            .checks
            .iter()
            .find(|c| c.name == "daemon_socket")
            .expect("daemon_socket check present");
        assert_eq!(ok_check.status, CheckStatus::Pass);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn doctor_escalates_cert_grant_under_7_days_on_sealed_pen_to_fail_while_keeping_7_to_14d_and_unsealed_warn() {
        use crate::state::{
            OwnerKeySlot, OwnerKeyVaultStore, PenClientRecord, hot_key_backend_name,
            open_owner_vault, seal_active_hgo1_bundle,
        };
        use hogman_dag::{
            AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp,
            LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
            encrypt_directory, sign_acme_root_grant, sign_device_pop, wrap_gmk,
        };

        async fn run_case(sealed: bool, remaining_days: i64) -> (super::DoctorReport, GrantId) {
            let mut rnd = [0u8; 8];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .unwrap();
            let state_dir =
                std::env::temp_dir().join(format!("hm-doc-sealed-grant-{}", hex::encode(rnd)));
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
            let gmk = Gmk::generate().unwrap();
            let dir = DirectorySnapshot {
                pen_name: "Seal Pen".to_owned(),
                pen_slug: "sealpen".to_owned(),
                ..Default::default()
            };
            let now = crate::ops::unix_now_secs();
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
                    ek_recovery: rec_bundle.ek_recovery.clone(),
                    enc_dk_recovery: rec_bundle.enc_dk_recovery,
                    initial_device_pubkey: host_sk.public_key(),
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: host_ek.clone(),
                    initial_device_pop: sign_device_pop(&host_sk, &group_id, &host_ek).unwrap(),
                    initial_device_is_host: true,
                    initial_device_wrap: wrap_gmk(
                        &gmk,
                        &host_ek,
                        &group_id,
                        1,
                        1,
                        &host_sk.public_key(),
                    )
                    .unwrap(),
                    recovery_wrap: wrap_gmk(
                        &gmk,
                        &rec_bundle.ek_recovery,
                        &group_id,
                        1,
                        1,
                        &rec_bundle.pk_recovery,
                    )
                    .unwrap(),
                    key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                    directory: encrypt_directory(
                        &gmk,
                        &group_id,
                        1,
                        1,
                        1,
                        &sk_owner.public_key(),
                        &dir,
                    )
                    .unwrap(),
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                    freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                        &rec_bundle.sk_recovery,
                        group_id,
                        now - 60,
                    )
                    .unwrap(),
                    owner_ek_hash: None,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            let mut state = AuthorityState::from_genesis(genesis).unwrap();

            let grant_id = GrantId::generate().unwrap();
            let expires_at = now + remaining_days * 86_400;
            let grant_entry = UnsignedLogEntry {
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
                    grant_id,
                    host_pubkey: host_sk.public_key(),
                    expires_at_unix: expires_at,
                    ns1_grant_sig: sign_acme_root_grant(
                        &sk_owner,
                        &group_id,
                        1,
                        &grant_id,
                        &host_sk.public_key(),
                        expires_at,
                    ),
                }),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(grant_entry, None).unwrap();

            let mut store = ClientStore::open(state_dir.clone()).unwrap();
            let mut rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "sealpen".to_owned(),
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
            rec.owner_vault_sealed = sealed;
            rec.cached_host_shares.insert(
                host_sk.public_key(),
                vec![hogman_dag::HostShareEntry {
                    slug: "sealapp".to_owned(),
                    display_name: Some("SealApp".to_owned()),
                    kind: hogman_dag::HostShareKind::Web,
                    stream_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                }],
            );
            store.upsert_pen(rec).unwrap();
            store.save_pen_authority_log(&state).unwrap();

            let vault = open_owner_vault(&state_dir).unwrap();
            if sealed {
                let sealed_bytes = seal_active_hgo1_bundle(
                    group_id,
                    &sk_owner,
                    None,
                    "doctor-sealed-grant-pw-123",
                )
                .unwrap();
                vault
                    .write_sealed_active_owner_vault(group_id, &sealed_bytes)
                    .unwrap();
            } else {
                vault
                    .store_owner_secret(
                        &OwnerKeySlot::OwnerSigningKey(group_id),
                        crate::state::KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                        sk_owner.as_bytes(),
                    )
                    .unwrap();
            }

            let report = run_doctor(&DoctorConfig {
                state_dir: Some(state_dir.clone()),
                private_relay_probe: Arc::new(MockPrivateRelayProbe(
                    PrivateRelayObservation::NotApplicable,
                )),
                ..Default::default()
            })
            .await;
            let _ = std::fs::remove_dir_all(&state_dir);
            (report, grant_id)
        }

        // 1. Unsealed owner pen < 7d stays Warn and recommends manual `hogman pen renew` without
        //    advertising removed daemon auto-renewal (`I-179`).
        let (unsealed_3d, _) = run_case(false, 3).await;
        let c1 = unsealed_3d
            .checks
            .iter()
            .find(|c| c.name == "cert_grants")
            .unwrap();
        assert_eq!(c1.status, CheckStatus::Warn);
        let c1_rem = c1.remediation.as_deref().unwrap_or("");
        assert!(c1_rem.contains("hogman pen renew"), "c1_rem={c1_rem}");
        assert!(
            !c1_rem.to_ascii_lowercase().contains("auto-renew"),
            "doctor Warn must not advertise removed auto-renewal: {c1_rem}"
        );

        // 2. Sealed active-owner pen 7d..=14d stays Warn.
        let (sealed_10d, _) = run_case(true, 10).await;
        let c2 = sealed_10d
            .checks
            .iter()
            .find(|c| c.name == "cert_grants")
            .unwrap();
        assert_eq!(c2.status, CheckStatus::Warn);

        // 3. Sealed active-owner pen < 7d escalates to Fail with actionable `hogman pen renew`
        //    remediation and zero leaked grant_id.
        let (sealed_3d, grant_id_3d) = run_case(true, 3).await;
        let c3 = sealed_3d
            .checks
            .iter()
            .find(|c| c.name == "cert_grants")
            .unwrap();
        assert_eq!(c3.status, CheckStatus::Fail);
        assert!(c3.detail.contains("sealpen"));
        assert!(!c3.detail.contains(&grant_id_3d.to_hex()));
        assert!(
            !c3.detail.to_ascii_lowercase().contains("unattended"),
            "doctor Fail detail must not imply unattended renewal exists: {}",
            c3.detail
        );
        let c3_rem = c3.remediation.as_deref().unwrap_or("");
        assert!(c3_rem.contains("hogman pen renew"), "c3_rem={c3_rem}");
        assert!(
            !c3_rem.to_ascii_lowercase().contains("auto-renew")
                && !c3_rem.to_ascii_lowercase().contains("unattended"),
            "doctor Fail remediation must not advertise removed auto-renewal: {c3_rem}"
        );

        // 4. Sealed active-owner pen already expired (-1d) also fails.
        let (sealed_expired, _) = run_case(true, -1).await;
        let c4 = sealed_expired
            .checks
            .iter()
            .find(|c| c.name == "cert_grants")
            .unwrap();
        assert_eq!(c4.status, CheckStatus::Fail);
        assert!(c4.detail.contains("expired"));

        // 5. hot_key_backend check passes and reports the active platform backend.
        let backend_check = sealed_3d
            .checks
            .iter()
            .find(|c| c.name == "hot_key_backend")
            .expect("hot_key_backend check present");
        assert_eq!(backend_check.status, CheckStatus::Pass);
        assert!(backend_check.detail.contains(hot_key_backend_name()));
}

#[cfg(windows)]
#[tokio::test]
async fn live_windows_doctor_hot_key_backend_warns_legacy_migrates_to_pass_and_fails_corrupt() {
    use crate::state::{
        HGDP1_HOT_KEY_MAGIC, HotKeySlot, HotKeychainStore, StoredDoorSecret,
        encode_hybrid_kem_keypair, open_hot_keychain, open_hot_keychain_readonly,
    };
    use hogman_dag::pobox::{DoorKind, DoorOpenPayload, DoorSecret, POBOX_VERSION};
    use hogman_dag::{
        CanonicalCbor, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId, HybridKemKeyPair,
    };

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-doc-win-dpapi-{}", hex::encode(rnd)));
    let _store = ClientStore::open(state_dir.clone()).unwrap();
    let keys_dir = state_dir.join("keys");
    crate::state::ensure_private_dir(&keys_dir).unwrap();

    let gid = GroupId::generate().unwrap();
    let door_id = [0x6Bu8; 16];
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let door_kp = HybridKemKeyPair::generate().unwrap();
    let mut payload = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id,
        group_id: gid,
        genesis_hash: EntryHash::from_bytes([0x33; 32]),
        owner_epoch: 1,
        pk_owner: sk_owner.public_key(),
        genesis_pk_owner: None,
        owner_ek_hash: None,
        pen_slug: "docmigpen".to_owned(),
        pen_apex: hogman_dag::DEFAULT_PEN_APEX.to_owned(),
        relay_urls: vec!["https://relay.example.net".to_owned()],
        door_kind: DoorKind::JoinPen,
        opener_pubkey: sk_owner.public_key(),
        door_ek: door_kp.public_key().unwrap(),
        opened_at_unix: 1_750_000_000,
        expires_at_unix: 1_750_003_600,
        max_drops: 100,
        sig: Ed25519Signature([0u8; 64]),
    };
    payload.sign(&sk_owner).unwrap();
    let stored_door = StoredDoorSecret {
        door_id,
        group_id: gid,
        door_dk: encode_hybrid_kem_keypair(&door_kp).unwrap().to_vec(),
        door_secret: DoorSecret::from_bytes([0x88u8; 16]),
        expires_at_unix: 1_750_003_600,
        door_open_payload_cbor: payload.to_canonical_cbor().unwrap(),
    };

    let entries: Vec<(HotKeySlot, Vec<u8>)> = vec![
        (HotKeySlot::DeviceTransportMasterSeed, vec![0x55u8; 32]),
        (
            HotKeySlot::DeviceHybridKem(gid),
            encode_hybrid_kem_keypair(&dev_kem).unwrap().to_vec(),
        ),
        (HotKeySlot::PenGmk(gid), vec![0x66u8; 32]),
        (
            HotKeySlot::DoorHybridKem(door_id),
            stored_door.to_canonical_cbor().unwrap().to_vec(),
        ),
    ];

    for (slot, raw) in &entries {
        let p = keys_dir.join(format!("{}.key", slot.slot_id()));
        crate::state::atomic_write_private(&p, raw).unwrap();
    }
    let stray = keys_dir.join(".transport-master-seed.key.tmp-0123456789abcdef");
    let fresh_stray = keys_dir.join(".transport-master-seed.key.tmp-feedface12345678");
    crate::state::atomic_write_private(&stray, b"stray").unwrap();
    crate::state::atomic_write_private(&fresh_stray, b"fresh-stray").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stray)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
        .unwrap();

    // 1. Readonly HotKeychain works without mutating disk, and doctor emits Warn with the
    //    backups / File History / VSS / NTFS + leave/re-enroll/kick rotation guidance!
    let ro = open_hot_keychain_readonly(&state_dir);
    for (slot, expected) in &entries {
        assert_eq!(ro.load_hot_secret(slot).unwrap().unwrap().as_slice(), expected.as_slice());
    }
    let warn_report = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    let warn_check = warn_report
        .checks
        .iter()
        .find(|c| c.name == "hot_key_backend")
        .expect("hot_key_backend check present");
    assert_eq!(warn_check.status, CheckStatus::Warn);
    assert!(warn_check.detail.contains("4 legacy plaintext hot key slot(s)"));
    let rem = warn_check.remediation.as_deref().unwrap_or("");
    assert!(
        rem.contains("File History")
            && rem.contains("VSS")
            && rem.contains("NTFS")
            && rem.contains("hogman pen leave")
            && rem.contains("hogman kick"),
        "expected rotation caveat in remediation, got: {rem}"
    );

    // 2. Writable HotKeychain migrates all 4 slots to HGDP1 -> doctor transitions to Pass!
    let rw = open_hot_keychain(&state_dir).unwrap();
    for (slot, expected) in &entries {
        assert_eq!(rw.load_hot_secret(slot).unwrap().unwrap().as_slice(), expected.as_slice());
        let p = keys_dir.join(format!("{}.key", slot.slot_id()));
        assert!(std::fs::read(&p).unwrap().starts_with(HGDP1_HOT_KEY_MAGIC));
        crate::service::windows_acl::verify_windows_owner_only_dacl(&p).unwrap();
    }
    assert!(!stray.exists());
    assert!(fresh_stray.exists());

    let ok_report = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    let ok_check = ok_report
        .checks
        .iter()
        .find(|c| c.name == "hot_key_backend")
        .expect("hot_key_backend check present");
    assert_eq!(ok_check.status, CheckStatus::Pass);
    assert!(ok_check.detail.contains("windows-dpapi"));

    // 3. Corrupt / invalid payloads (31B, 32 zero bytes, truncated HGDP1, corrupt KEM, corrupt door)
    //    MUST fail closed in doctor (CheckStatus::Fail)!
    let seed_path = keys_dir.join("transport-master-seed.key");
    for bad in [
        vec![0x11u8; 31],
        vec![0u8; 32],
        HGDP1_HOT_KEY_MAGIC.to_vec(),
    ] {
        crate::state::atomic_write_private(&seed_path, &bad).unwrap();
        let fail_report = run_doctor(&DoctorConfig {
            state_dir: Some(state_dir.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let fail_check = fail_report
            .checks
            .iter()
            .find(|c| c.name == "hot_key_backend")
            .expect("hot_key_backend check present");
        assert_eq!(
            fail_check.status,
            CheckStatus::Fail,
            "bad payload len={} must fail doctor, got: {:?}",
            bad.len(),
            fail_check
        );
    }
    // Restore valid DPAPI seed, then corrupt KEM and door CBOR individually -> both Fail!
    rw.store_hot_secret(
        &HotKeySlot::DeviceTransportMasterSeed,
        crate::state::KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &[0x55u8; 32],
    )
    .unwrap();
    let kem_path = keys_dir.join(format!("{}.key", HotKeySlot::DeviceHybridKem(gid).slot_id()));
    crate::state::atomic_write_private(&kem_path, &[0xABu8; 64]).unwrap();
    let kem_fail = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    assert_eq!(
        kem_fail
            .checks
            .iter()
            .find(|c| c.name == "hot_key_backend")
            .unwrap()
            .status,
        CheckStatus::Fail
    );
    let door_path = keys_dir.join(format!("{}.key", HotKeySlot::DoorHybridKem(door_id).slot_id()));
    crate::state::atomic_write_private(&door_path, b"not-canonical-cbor").unwrap();
    let door_fail = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    assert_eq!(
        door_fail
            .checks
            .iter()
            .find(|c| c.name == "hot_key_backend")
            .unwrap()
            .status,
        CheckStatus::Fail
    );

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn v0215_doctor_surfaces_pre_phase_b_hint_exhausted_warn_share_conflict_and_idle_host_pass() {
    use crate::state::PenClientRecord;
    use hogman_dag::{
        AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp, LogOp, MemberProfile,
        PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_acme_root_grant, sign_device_pop, wrap_gmk,
    };

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-doctor-v0215-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_kem = HybridKemKeyPair::generate().unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let gmk = Gmk::generate().unwrap();
    let now = crate::ops::unix_now_secs();

    // 1. Pre-Phase-B pen with expiring (3-day) CertGrant on IDLE host (0 HTTPS shares):
    //    - `cert_grants` MUST be Pass (idle host!)
    //    - `layer1_identity` MUST be non-failing Pass with `hogman pen upgrade-format` hint!
    let mut dir_a = DirectorySnapshot {
        pen_name: "Legacy Pen".to_owned(),
        pen_slug: "legacypen".to_owned(),
        ..Default::default()
    };
    dir_a.members.insert(
        host_sk.public_key(),
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "box".to_owned(),
            member_id: None,
        },
    );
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
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: host_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: sign_device_pop(&host_sk, &group_id, &host_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_sk.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_a)
                .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                group_id,
                now - 10,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let gid1 = GrantId::generate().unwrap();
    let exp1 = now + 3 * 86_400;
    let g1 = UnsignedLogEntry {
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
    state.apply_entry(g1, None).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let mut rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "legacypen".to_owned(),
        "pens.example".to_owned(),
        host_sk.public_key(),
        sk_owner.public_key(),
        rb.pk_recovery,
        1,
        1,
        1,
        state.head_seq(),
        state.head_hash(),
        Url::parse("https://registry.example.net").unwrap(),
        Vec::new(),
        Some(dir_a.clone()),
    );
    store.upsert_pen(rec.clone()).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    let rep1 = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    assert_eq!(
        rep1.checks
            .iter()
            .find(|c| c.name == "cert_grants")
            .unwrap()
            .status,
        CheckStatus::Pass,
        "idle host with 0 HTTPS shares must NOT warn or fail in doctor"
    );
    let id_check1 = rep1
        .checks
        .iter()
        .find(|c| c.name == "member_identity")
        .expect("member_identity check present");
    assert_eq!(id_check1.status, CheckStatus::Pass);
    assert!(
        id_check1.detail.contains("member_ids_active=false"),
        "expected non-failing pre-Phase-B status: {:?}",
        id_check1.detail
    );

    // 2. Upgraded Phase-B pen with `handles_exhausted_at_unix` latched -> `Warn` including latch date!
    let mut dir_b = dir_a;
    dir_b.members.get_mut(&host_sk.public_key()).unwrap().member_id = Some([0x11u8; 16]);
    dir_b.handles_exhausted_at_unix = Some(1_780_000_000);
    rec.directory = Some(dir_b);
    store.upsert_pen(rec).unwrap();

    let rep2 = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    let id_check2 = rep2
        .checks
        .iter()
        .find(|c| c.name == "member_identity")
        .expect("member_identity check present");
    assert_eq!(id_check2.status, CheckStatus::Warn);
    assert!(
        id_check2.detail.contains("retired handles exhausted")
            && id_check2.detail.contains("latched 2026-05-28")
            && id_check2
                .remediation
                .as_deref()
                .unwrap_or("")
                .contains("--clear-retired-handles"),
        "expected exhausted warning with latch date & remediation: {:?}",
        id_check2
    );

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn doctor_config_endpoints_and_insecure_state_dir_visibility() {
    use crate::config::{HogmanConfig, save_config};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-doc-ep-{}", hex::encode(rnd)));
    let state_dir = work.join("state");
    std::fs::create_dir_all(&work).unwrap();

    #[cfg(unix)]
    let custom_sock_str = work.join("custom-hogman.sock").display().to_string();
    #[cfg(windows)]
    let custom_sock_str = r"\\.\pipe\hogman-custom-doctor-test".to_owned();
    #[cfg(not(any(unix, windows)))]
    let custom_sock_str = "/tmp/custom-hogman.sock".to_owned();

    let custom_cfg = HogmanConfig {
        registry_url: Some("https://custom-reg.hogman.example".to_owned()),
        signup_url: Some("https://custom-signup.hogman.example".to_owned()),
        apex: Some("p.custom.example".to_owned()),
        socket: Some(custom_sock_str.clone()),
        relays: Some(vec!["https://relay-custom.hogman.example".to_owned()]),
        proxy: Some("https://u:SUPERSECRET_PASS@proxy.custom.example:8443".to_owned()),
        ..Default::default()
    };
    save_config(&state_dir, &custom_cfg, false).unwrap();

    let report = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    })
    .await;
    let ep_check = report
        .checks
        .iter()
        .find(|c| c.name == "config_endpoints")
        .expect("doctor must display non-default config endpoints");
    assert_eq!(ep_check.status, CheckStatus::Warn);
    assert!(ep_check.detail.contains("custom-reg.hogman.example"));
    assert!(ep_check.detail.contains("p.custom.example"));
    assert!(ep_check.detail.contains(&format!("socket={custom_sock_str}")));
    assert!(
        ep_check
            .detail
            .contains("relays=https://relay-custom.hogman.example")
    );
    assert!(
        ep_check
            .detail
            .contains("proxy=https://***@proxy.custom.example:8443")
    );
    assert!(!ep_check.detail.contains("SUPERSECRET_PASS"));

    // Verify doctor fails closed on insecure state_dir WITHOUT silently chmodding it!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bad_report = run_doctor(&DoctorConfig {
            state_dir: Some(state_dir.clone()),
            private_relay_probe: Arc::new(MockPrivateRelayProbe(
                PrivateRelayObservation::NotApplicable,
            )),
            ..Default::default()
        })
        .await;
        let cfg_check = bad_report
            .checks
            .iter()
            .find(|c| c.name == "config")
            .expect("doctor must report config FAIL");
        assert_eq!(cfg_check.status, CheckStatus::Fail);
        let mode_after = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_after, 0o755,
            "hogman doctor MUST NOT silently chmod state_dir"
        );
    }

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn doctor_redacts_configured_proxy_credentials_in_plain_and_json() {
    use crate::config::{HogmanConfig, save_config};

    let secret_user = "corpuser";
    let secret_pass = "S3CR3T_PROXY_PW_4651";
    let auth_proxy = format!("https://{secret_user}:{secret_pass}@proxy.corp.example:8443");
    let cfg = HogmanConfig {
        proxy: Some(auth_proxy),
        ..Default::default()
    };

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-doc-proxy-{}", hex::encode(rnd)));
    let state_dir = work.join("state");
    save_config(&state_dir, &cfg, false).unwrap();

    let doc_cfg = DoctorConfig {
        state_dir: Some(state_dir),
        private_relay_probe: Arc::new(MockPrivateRelayProbe(
            PrivateRelayObservation::NotApplicable,
        )),
        ..Default::default()
    };
    let doc_dbg = format!("{doc_cfg:?}");
    assert!(!doc_dbg.contains(secret_pass), "{doc_dbg}");
    let report = run_doctor(&doc_cfg).await;
    let plain = report.render_plain();
    let json = serde_json::to_string_pretty(&report).unwrap();
    assert!(
        plain.contains("https://***@proxy.corp.example:8443"),
        "{plain}"
    );
    assert!(
        json.contains("https://***@proxy.corp.example:8443"),
        "{json}"
    );
    assert!(
        !plain.contains(secret_user) && !plain.contains(secret_pass),
        "{plain}"
    );
    assert!(
        !json.contains(secret_user) && !json.contains(secret_pass),
        "{json}"
    );

    let _ = std::fs::remove_dir_all(&work);
}
