use super::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId, MAX_DIRECTORY_RELAY_URLS};

use crate::cli::{DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, DEFAULT_SIGNUP_URL};
use crate::doctor::{
    CheckStatus, DoctorConfig, PrivateRelayObservation, PrivateRelayProbe, run_doctor,
};
use crate::mock_registry::MockRegistry;
use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let path = std::env::temp_dir().join(format!("hm-cfg-{label}-{}", hex::encode(rnd)));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct StaticRelayProbe;

impl PrivateRelayProbe for StaticRelayProbe {
    fn probe(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = PrivateRelayObservation> + Send + '_>>
    {
        Box::pin(async { PrivateRelayObservation::NotApplicable })
    }
}

fn make_pen_record(slug: &str, status: PenLifecycleStatus) -> PenClientRecord {
    let owner = Ed25519SecretKey::generate().unwrap();
    let rec_key = Ed25519SecretKey::generate().unwrap();
    let dev = Ed25519SecretKey::generate().unwrap();
    let gid = GroupId::from_bytes(*blake3::hash(slug.as_bytes()).as_bytes());
    let ghash = EntryHash::from_bytes(*blake3::hash(format!("g:{slug}").as_bytes()).as_bytes());
    let mut rec = PenClientRecord::new_active(
        gid,
        ghash,
        slug.to_owned(),
        DEFAULT_PEN_APEX.to_owned(),
        dev.public_key(),
        owner.public_key(),
        rec_key.public_key(),
        1,
        1,
        1,
        1,
        ghash,
        Url::parse("https://registry.hogman.example").unwrap(),
        Vec::new(),
        None,
    );
    rec.status = status;
    rec
}

#[test]
fn missing_config_returns_empty_defaults_without_creating_files() {
    let work = TempDirGuard::new("missing");
    let missing_dir = work.path().join("does-not-exist");
    let cfg = load_config(&missing_dir, false).expect("missing dir yields defaults");
    assert_eq!(cfg, HogmanConfig::default());
    assert!(cfg.auto_service_enabled());
    assert!(cfg.auto_browser_setup_enabled());
    assert!(
        !missing_dir.exists(),
        "load_config must not create state_dir"
    );
}

#[cfg(unix)]
#[test]
fn invariant1_unix_permissions_fail_closed_and_never_silently_chmod() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let work = TempDirGuard::new("perms");
    let state_dir = work.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let cfg_file = config_path(&state_dir);
    std::fs::write(&cfg_file, b"{}\n").unwrap();

    // 1. Insecure config.json modes MUST fail closed AND remain un-chmodded!
    for bad_mode in [0o644u32, 0o660, 0o604, 0o666, 0o700] {
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(bad_mode)).unwrap();
        let Err(err) = load_config(&state_dir, false) else {
            panic!("mode {:04o} config.json must fail closed", bad_mode);
        };
        assert!(err.to_string().contains("insecure mode"), "{err}");
        let after_mode = std::fs::metadata(&cfg_file).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            after_mode, bad_mode,
            "load_config MUST NEVER silently chmod config.json"
        );

        let Err(save_err) = save_config(&state_dir, &HogmanConfig::default(), false) else {
            panic!("save over mode {:04o} config.json must fail", bad_mode);
        };
        assert!(save_err.to_string().contains("insecure mode"), "{save_err}");
        let after_save_mode = std::fs::metadata(&cfg_file).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            after_save_mode, bad_mode,
            "save_config MUST NEVER silently chmod config.json"
        );
    }

    // Valid 0600 and 0400 succeed on load.
    std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o400)).unwrap();
    load_config(&state_dir, false).expect("0400 config.json readable");
    std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    load_config(&state_dir, false).expect("0600 config.json readable");

    // 2. Insecure state_dir modes MUST fail closed AND remain un-chmodded!
    for bad_dir_mode in [0o755u32, 0o770, 0o777] {
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(bad_dir_mode))
            .unwrap();
        let Err(err) = load_config(&state_dir, false) else {
            panic!("mode {:04o} state_dir must fail closed", bad_dir_mode);
        };
        assert!(err.to_string().contains("insecure mode"), "{err}");
        let after_mode = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            after_mode, bad_dir_mode,
            "load_config MUST NEVER silently chmod state_dir"
        );

        let Err(save_err) = save_config(&state_dir, &HogmanConfig::default(), false) else {
            panic!(
                "save in mode {:04o} state_dir must fail closed",
                bad_dir_mode
            );
        };
        assert!(save_err.to_string().contains("insecure mode"), "{save_err}");
        let after_save_mode = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            after_save_mode, bad_dir_mode,
            "save_config MUST NEVER silently chmod state_dir"
        );
    }
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 3. Symlinked config.json (both live and dangling) MUST be refused via O_NOFOLLOW.
    let real_target = work.path().join("other.json");
    std::fs::write(&real_target, b"{}\n").unwrap();
    std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&cfg_file).unwrap();
    symlink(&real_target, &cfg_file).unwrap();
    assert!(
        load_config(&state_dir, false).is_err(),
        "live symlink config.json must fail closed"
    );
    assert!(
        save_config(&state_dir, &HogmanConfig::default(), false).is_err(),
        "save_config must refuse symlink config.json"
    );

    std::fs::remove_file(&real_target).unwrap();
    assert!(
        load_config(&state_dir, false).is_err(),
        "dangling symlink config.json must fail closed (ELOOP)"
    );

    // 4. Symlinked state_dir MUST be refused.
    std::fs::remove_file(&cfg_file).unwrap();
    std::fs::write(&cfg_file, b"{}\n").unwrap();
    std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let sym_dir = work.path().join("state-link");
    symlink(&state_dir, &sym_dir).unwrap();
    assert!(
        load_config(&sym_dir, false).is_err(),
        "symlinked state_dir must fail closed on load"
    );
    assert!(
        save_config(&sym_dir, &HogmanConfig::default(), false).is_err(),
        "symlinked state_dir must fail closed on save"
    );
}

#[test]
fn invariant2_atomic_save_creates_private_files_and_cleans_temps() {
    let work = TempDirGuard::new("atomic");
    let state_dir = work.path().join("nested").join("state");
    let cfg1 = HogmanConfig {
        default_pen: Some("myfarm".to_owned()),
        device_name: Some("laptop-1".to_owned()),
        auto_service: Some(false),
        auto_browser_setup: Some(true),
        ..Default::default()
    };
    save_config(&state_dir, &cfg1, false).expect("first atomic save");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(config_path(&state_dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let loaded1 = load_config(&state_dir, false).expect("reload 1");
    assert_eq!(loaded1, cfg1);
    assert!(!loaded1.auto_service_enabled());
    assert!(loaded1.auto_browser_setup_enabled());

    let mut cfg2 = cfg1;
    cfg2.default_pen = Some("otherfarm".to_owned());
    save_config(&state_dir, &cfg2, false).expect("second atomic overwrite");
    let loaded2 = load_config(&state_dir, false).expect("reload 2");
    assert_eq!(loaded2, cfg2);

    let leftovers: Vec<_> = std::fs::read_dir(&state_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "no temp files left behind");
}

#[test]
fn invariant3_strict_64kib_size_cap_rejects_without_truncation() {
    let work = TempDirGuard::new("sizecap");
    let state_dir = work.path().join("state");
    save_config(&state_dir, &HogmanConfig::default(), false).unwrap();

    let cfg_file = config_path(&state_dir);

    // Exactly 65_536 bytes succeeds.
    let mut exact = b"{}".to_vec();
    exact.resize(MAX_CONFIG_BYTES, b' ');
    std::fs::write(&cfg_file, &exact).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(
        load_config(&state_dir, false).expect("65536-byte config passes"),
        HogmanConfig::default()
    );

    // 65_537 bytes MUST fail closed (never truncated!).
    let mut over = b"{}".to_vec();
    over.resize(MAX_CONFIG_BYTES + 1, b' ');
    std::fs::write(&cfg_file, &over).unwrap();
    let err = load_config(&state_dir, false).expect_err("65537-byte config must fail");
    assert!(err.to_string().contains("65536"), "{err}");
}

#[test]
fn invariant4_deny_unknown_fields_and_redacted_parse_errors_never_leak_secrets() {
    let work = TempDirGuard::new("unknown");
    let state_dir = work.path().join("state");
    save_config(&state_dir, &HogmanConfig::default(), false).unwrap();
    let cfg_file = config_path(&state_dir);

    let sentinel = "TOPSECRET_PROXY_PASS_9988";
    let cases = [
        // allow_insecure_http MUST NOT exist as a config key.
        format!(
            "{{\n  \"proxy\": \"https://u:{sentinel}@proxy.example:8443\",\n  \"allow_insecure_http\": true\n}}\n"
        ),
        // Trust anchors / pinned keys are NEVER configurable.
        format!(
            "{{\n  \"proxy\": \"https://u:{sentinel}@proxy.example:8443\",\n  \"pinned_keys\": [\"deadbeef\"]\n}}\n"
        ),
        // Invalid syntax containing secret sentinel.
        format!("{{\n  \"proxy\": \"https://u:{sentinel}@proxy.example:8443\", INVALID\n}}\n"),
        // Wrong field type containing secret sentinel.
        format!("{{\n  \"auto_service\": \"{sentinel}\"\n}}\n"),
    ];

    for body in cases {
        std::fs::write(&cfg_file, body.as_bytes()).unwrap();
        let err = load_config(&state_dir, true)
            .expect_err("unknown key / syntax / type error must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("line ") && msg.contains("column "),
            "parse error must report line & column: {msg}"
        );
        assert!(
            !msg.contains(sentinel),
            "parse error MUST NEVER leak file contents or secrets: {msg}"
        );
        assert!(
            !msg.contains("allow_insecure_http") && !msg.contains("pinned_keys"),
            "parse error MUST NOT echo unknown field names or raw input: {msg}"
        );
    }
}

#[test]
fn invariant5_url_overrides_enforce_https_unless_cli_allow_insecure_http_and_loopback() {
    let loopback_http = "http://127.0.0.1:8080".to_owned();
    let remote_http = "http://registry.hogman.example:8080".to_owned();
    let query_https = "https://registry.hogman.example/?foo=1".to_owned();
    let userinfo_https = "https://user:pass@registry.hogman.example".to_owned();

    let builders: Vec<fn(String) -> HogmanConfig> = vec![
        |u| HogmanConfig {
            registry_url: Some(u),
            ..Default::default()
        },
        |u| HogmanConfig {
            signup_url: Some(u),
            ..Default::default()
        },
        |u| HogmanConfig {
            relays: Some(vec![u]),
            ..Default::default()
        },
    ];

    for build in builders {
        assert!(
            build(loopback_http.clone()).validate(false).is_err(),
            "loopback http:// must fail without --allow-insecure-http"
        );
        assert!(
            build(loopback_http.clone()).validate(true).is_ok(),
            "loopback http:// allowed only with explicit --allow-insecure-http"
        );
        assert!(
            build("http://localhost:8080".to_owned())
                .validate(true)
                .is_ok(),
            "localhost http:// allowed with --allow-insecure-http"
        );
        assert!(
            build("http://[::1]:8080".to_owned()).validate(true).is_ok(),
            "[::1] http:// allowed with --allow-insecure-http"
        );
        assert!(
            build(remote_http.clone()).validate(true).is_err(),
            "remote http:// MUST fail even with --allow-insecure-http"
        );
        assert!(
            build(query_https.clone()).validate(false).is_err(),
            "query string must fail"
        );
        assert!(
            build(userinfo_https.clone()).validate(false).is_err(),
            "userinfo must fail on endpoint URLs"
        );
        assert!(
            build("https://valid.hogman.example".to_owned())
                .validate(false)
                .is_ok(),
            "valid https:// passes"
        );
    }

    // Relays cap validation + dead ACME keys rejected via deny_unknown_fields.
    let too_many_relays = HogmanConfig {
        relays: Some(
            (0..=MAX_DIRECTORY_RELAY_URLS)
                .map(|i| format!("https://relay-{i}.hogman.example"))
                .collect(),
        ),
        ..Default::default()
    };
    assert!(too_many_relays.validate(false).is_err());

    for dead_key in ["acme_ns1", "acme_dir", "acme_storage_dir", "acme_contact"] {
        let raw = format!("{{\"{dead_key}\": \"https://acme.hogman.example\"}}");
        assert!(
            serde_json::from_str::<HogmanConfig>(&raw).is_err(),
            "dead ACME config key '{dead_key}' must be rejected by deny_unknown_fields"
        );
    }
}

#[tokio::test]
async fn invariant6_non_default_endpoint_notice_and_doctor_visibility() {
    let default_cfg = HogmanConfig {
        registry_url: Some(DEFAULT_REGISTRY_URL.to_owned()),
        signup_url: Some(DEFAULT_SIGNUP_URL.to_owned()),
        apex: Some(DEFAULT_PEN_APEX.to_owned()),
        ..Default::default()
    };
    assert!(default_cfg.non_default_endpoint_overrides().is_empty());
    assert!(default_cfg.format_non_default_endpoint_notice().is_none());

    let work = TempDirGuard::new("doctor-vis");
    let state_dir = work.path().join("state");
    #[cfg(unix)]
    let custom_sock_str = "/tmp/custom-hogman.sock";
    #[cfg(windows)]
    let custom_sock_str = r"\\.\pipe\hogman-custom-doctor-test";
    #[cfg(not(any(unix, windows)))]
    let custom_sock_str = "/tmp/custom-hogman.sock";
    let custom_cfg = HogmanConfig {
        registry_url: Some("https://custom-reg.hogman.example".to_owned()),
        signup_url: Some("https://custom-signup.hogman.example".to_owned()),
        apex: Some("p.custom.example".to_owned()),
        socket: Some(custom_sock_str.to_owned()),
        relays: Some(vec!["https://relay-custom.hogman.example".to_owned()]),
        proxy: Some("https://u:SUPERSECRET_PASS@proxy.custom.example:8443".to_owned()),
        ..Default::default()
    };
    save_config(&state_dir, &custom_cfg, false).unwrap();

    let notice = custom_cfg
        .format_non_default_endpoint_notice()
        .expect("non-default notice present");
    assert!(notice.contains("registry_url=https://custom-reg.hogman.example"));
    assert!(notice.contains("signup_url=https://custom-signup.hogman.example"));
    assert!(notice.contains("apex=p.custom.example"));
    assert!(notice.contains(&format!("socket={custom_sock_str}")));
    assert!(notice.contains("relays=https://relay-custom.hogman.example"));
    assert!(notice.contains("proxy=https://***@proxy.custom.example:8443"));
    assert!(
        !notice.contains("SUPERSECRET_PASS"),
        "override notice must redact proxy credentials: {notice}"
    );
    assert!(
        !notice.contains('\n'),
        "notice must be a concise 1-line message"
    );

    let report = run_doctor(&DoctorConfig {
        state_dir: Some(state_dir.clone()),
        private_relay_probe: Arc::new(StaticRelayProbe),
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
            private_relay_probe: Arc::new(StaticRelayProbe),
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
}

#[tokio::test]
async fn invariant7_proxy_validation_redaction_and_upstream_only_scoping() {
    let secret_user = "corpuser";
    let secret_pass = "S3CR3T_PROXY_PW_4651";

    // Accepted forms (http:// and https:// only).
    for ok in [
        "http://proxy.corp.example:8080",
        "https://proxy.corp.example:8443",
        &format!("https://{secret_user}:{secret_pass}@proxy.corp.example:8443"),
        &format!("http://{secret_user}:{secret_pass}@127.0.0.1:8080"),
        &format!("http://{secret_user}:{secret_pass}@[::1]:8080"),
        &format!("http://{secret_user}:{secret_pass}@localhost:8080"),
    ] {
        validate_proxy_url(ok).unwrap_or_else(|e| panic!("proxy {ok} should be valid: {e}"));
    }

    // Rejected forms (credentials over non-HTTPS non-loopback, forbidden schemes including socks5/socks5h, query/fragment).
    for bad in [
        "ftp://proxy.corp.example:21",
        "file:///etc/passwd",
        "socks4://proxy.corp.example:1080",
        "socks5://127.0.0.1:1080",
        "socks5h://localhost:1080",
        &format!("socks5://{secret_user}:{secret_pass}@localhost:1080"),
        &format!("http://{secret_user}:{secret_pass}@proxy.corp.example:8080"),
        &format!("socks5://{secret_user}:{secret_pass}@proxy.corp.example:1080"),
        &format!("socks5h://{secret_user}:{secret_pass}@proxy.corp.example:1080"),
        &format!("https://{secret_user}:{secret_pass}@proxy.corp.example:8443/?q=1"),
    ] {
        let Err(err) = validate_proxy_url(bad) else {
            panic!("proxy must be rejected: {bad}");
        };
        let msg = err.to_string();
        assert!(
            !msg.contains(secret_user) && !msg.contains(secret_pass),
            "proxy validation error MUST redact credentials: {msg}"
        );
    }

    // Redaction across Debug, helper, and doctor (plain + JSON).
    let auth_proxy = format!("https://{secret_user}:{secret_pass}@proxy.corp.example:8443");
    let parsed = validate_proxy_url(&auth_proxy).unwrap();
    assert_eq!(
        redact_proxy_url(&parsed),
        "https://***@proxy.corp.example:8443"
    );
    assert_eq!(
        redact_proxy_str(&auth_proxy),
        "https://***@proxy.corp.example:8443"
    );

    let cfg = HogmanConfig {
        proxy: Some(auth_proxy.clone()),
        ..Default::default()
    };
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("https://***@proxy.corp.example:8443"), "{dbg}");
    assert!(
        !dbg.contains(secret_user) && !dbg.contains(secret_pass),
        "{dbg}"
    );

    let work = TempDirGuard::new("proxy-doc");
    let state_dir = work.path().join("state");
    save_config(&state_dir, &cfg, false).unwrap();
    let doc_cfg = DoctorConfig {
        state_dir: Some(state_dir),
        private_relay_probe: Arc::new(StaticRelayProbe),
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

    // Scoping: loopback target NEVER hits the configured proxy; non-loopback HTTPS DOES!
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen_connect = Arc::new(tokio::sync::Mutex::new(String::new()));
    let hits_bg = Arc::clone(&proxy_hits);
    let connect_bg = Arc::clone(&seen_connect);
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 512];
            if let Ok(n) = sock.read(&mut buf).await {
                let first_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                *connect_bg.lock().await = first_line;
            }
            let _ = sock
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let proxy_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();

    // 1. Loopback registry MUST bypass the proxy completely!
    let mock_reg = MockRegistry::start().await;
    let loopback_client =
        RegistryClient::new_with_proxy(mock_reg.public_url().clone(), true, Some(&proxy_url))
            .expect("loopback client with proxy configured");
    let sk = Ed25519SecretKey::generate().unwrap();
    let gid = GroupId::from_bytes([0x11; 32]);
    let probe_res = loopback_client.probe_pen_exists(&sk, &gid).await;
    assert!(
        probe_res.is_ok(),
        "loopback request must reach local registry directly: {probe_res:?}"
    );
    assert_eq!(
        proxy_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "loopback target MUST NEVER traverse config.proxy"
    );

    // 2. Non-loopback upstream HTTPS registry MUST route through config.proxy!
    let upstream_url = Url::parse("https://upstream-registry.hogman.example").unwrap();
    let upstream_client = RegistryClient::new_with_proxy(upstream_url, false, Some(&proxy_url))
        .expect("upstream client with proxy");
    let _ = upstream_client.probe_pen_exists(&sk, &gid).await;
    assert_eq!(
        proxy_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "non-loopback HTTPS client MUST route through config.proxy"
    );
    let connect_req = seen_connect.lock().await.clone();
    assert!(
        connect_req.starts_with("CONNECT upstream-registry.hogman.example:443"),
        "expected CONNECT to upstream host via proxy, got: {connect_req:?}"
    );

    proxy_task.abort();
    mock_reg.shutdown().await;
}

#[test]
fn resolve_effective_pen_arg_order_stale_detection_and_multi_pen_gate() {
    let work = TempDirGuard::new("resolve-pen");
    let mut store = ClientStore::open(work.path().join("state")).unwrap();

    // 0 pens -> fail closed.
    assert!(resolve_effective_pen_arg(&store, &HogmanConfig::default(), None, true).is_err());

    // Explicit --pen always wins (even with 0 local pens).
    let explicit =
        resolve_effective_pen_arg(&store, &HogmanConfig::default(), Some("manual"), true).unwrap();
    assert_eq!(explicit.pen, "manual");
    assert!(!explicit.implicit);

    // Sole active pen resolves implicitly without default_pen (even when allow_multi_default=false).
    store
        .upsert_pen(make_pen_record("alpha", PenLifecycleStatus::Active))
        .unwrap();
    let sole = resolve_effective_pen_arg(&store, &HogmanConfig::default(), None, false).unwrap();
    assert_eq!(sole.pen, "alpha");
    assert!(sole.implicit);

    // Two active pens without default_pen -> fail closed listing both slugs.
    store
        .upsert_pen(make_pen_record("beta", PenLifecycleStatus::Active))
        .unwrap();
    let multi_err = resolve_effective_pen_arg(&store, &HogmanConfig::default(), None, true)
        .expect_err("2 active pens without default_pen must fail closed");
    assert!(
        multi_err.to_string().contains("alpha") && multi_err.to_string().contains("beta"),
        "{multi_err}"
    );

    // Valid config.default_pen resolves when allow_multi_default=true.
    let cfg_beta = HogmanConfig {
        default_pen: Some("beta".to_owned()),
        ..Default::default()
    };
    let from_cfg = resolve_effective_pen_arg(&store, &cfg_beta, None, true).unwrap();
    assert_eq!(from_cfg.pen, "beta");
    assert!(from_cfg.implicit);

    // With allow_multi_default=false (`kick`), 2 active pens STILL require explicit --pen!
    let kick_err = resolve_effective_pen_arg(&store, &cfg_beta, None, false)
        .expect_err("kick on 2 active pens must require explicit --pen");
    assert!(kick_err.to_string().contains("--pen"), "{kick_err}");

    // Stale (missing) default_pen fails closed telling user to run `hogman pen use --clear`.
    let cfg_stale = HogmanConfig {
        default_pen: Some("deletedpen".to_owned()),
        ..Default::default()
    };
    let stale_err = resolve_effective_pen_arg(&store, &cfg_stale, None, true)
        .expect_err("stale default_pen must fail closed");
    assert!(
        stale_err.to_string().contains("hogman pen use --clear"),
        "{stale_err}"
    );

    // Quarantined default_pen fails closed telling user to run `hogman pen use --clear`.
    store
        .upsert_pen(make_pen_record(
            "gamma",
            PenLifecycleStatus::Quarantined {
                revoked_at_seq: Some(5),
                reason: "kicked".to_owned(),
                webview_cache_purged: true,
            },
        ))
        .unwrap();
    let cfg_q = HogmanConfig {
        default_pen: Some("gamma".to_owned()),
        ..Default::default()
    };
    let q_err = resolve_effective_pen_arg(&store, &cfg_q, None, true)
        .expect_err("quarantined default_pen must fail closed");
    assert!(
        q_err.to_string().contains("quarantined")
            && q_err.to_string().contains("hogman pen use --clear"),
        "{q_err}"
    );
}

#[test]
fn cc14_resolved_daemon_socket_path_honors_custom_config_socket_and_multicall_loader() {
    let work = TempDirGuard::new("cc14-sock");
    let state_dir = work.path().join("state");

    // 1. Default config resolves to platform default (`<state_dir>/daemon.sock` on Unix;
    //    `\\.\pipe\hogman-daemon-<32-hex>` on Windows) without creating `state_dir`.
    let expected_default = default_daemon_socket_path(&state_dir);
    assert_eq!(
        HogmanConfig::default().resolved_daemon_socket_path(&state_dir),
        expected_default
    );
    #[cfg(unix)]
    assert_eq!(expected_default, state_dir.join("daemon.sock"));
    #[cfg(windows)]
    {
        let pipe_str = expected_default.to_string_lossy();
        assert!(
            pipe_str.starts_with(r"\\.\pipe\hogman-daemon-"),
            "unexpected Windows default daemon pipe: {pipe_str}"
        );
        crate::native_host::validate_windows_pipe_name(&pipe_str)
            .expect("Windows default daemon pipe name must pass validation");
    }

    // 2. Custom `config.socket` overrides the default path (and Windows rejects non-pipe strings).
    #[cfg(unix)]
    let custom_sock = work.path().join("custom").join("hogman-custom.sock");
    #[cfg(windows)]
    let custom_sock = PathBuf::from(r"\\.\pipe\hogman-custom-test");
    #[cfg(not(any(unix, windows)))]
    let custom_sock = work.path().join("custom").join("hogman-custom.sock");

    let custom_cfg = HogmanConfig {
        socket: Some(custom_sock.to_string_lossy().into_owned()),
        ..Default::default()
    };
    assert_eq!(
        custom_cfg.resolved_daemon_socket_path(&state_dir),
        custom_sock
    );
    #[cfg(windows)]
    {
        let bad_win_cfg = HogmanConfig {
            socket: Some(r"C:\Temp\not-a-pipe.sock".to_owned()),
            ..Default::default()
        };
        assert!(
            bad_win_cfg.validate(false).is_err(),
            "Windows config.socket must reject non-named-pipe paths"
        );
    }

    // 3. `run_native_host_multicall` socket resolution defaults cleanly when config.json/state_dir
    //    is absent without creating files.
    let absent_resolved =
        crate::cli::runtime::resolve_native_host_multicall_socket_path(&state_dir)
            .expect("absent config defaults cleanly");
    assert_eq!(absent_resolved, expected_default);
    assert!(
        !state_dir.exists(),
        "multicall socket resolution must remain read-only when state_dir is absent"
    );

    // 4. Persisted custom `config.socket` is honored by `resolve_native_host_multicall_socket_path`.
    save_config(&state_dir, &custom_cfg, false).expect("save custom config.json");
    let resolved_custom =
        crate::cli::runtime::resolve_native_host_multicall_socket_path(&state_dir)
            .expect("resolve custom socket from config.json");
    assert_eq!(resolved_custom, custom_sock);

    // 5. Insecure `config.json` permissions fail closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cfg_file = config_path(&state_dir);
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = crate::cli::runtime::resolve_native_host_multicall_socket_path(&state_dir)
            .expect_err("insecure config.json must fail closed in multicall socket resolution");
        assert!(err.to_string().contains("insecure mode"), "{err:#}");
    }
}

#[test]
fn cc10_mutate_config_atomic_preserves_other_fields_and_skips_absent_noop() {
    let work = TempDirGuard::new("cc10-mutate-cfg");
    let state_dir = work.path().join("state");

    // 1. No-op mutation when config.json does not exist does not create an empty config.json.
    let cfg = mutate_config_atomic(&state_dir, false, |c| {
        c.default_pen = None;
        Ok(())
    })
    .expect("absent no-op succeeds");
    assert_eq!(cfg.default_pen, None);
    assert!(!config_path(&state_dir).exists());

    // 2. Setting default_pen creates config.json and preserves other fields across subsequent RMWs.
    mutate_config_atomic(&state_dir, false, |c| {
        c.device_name = Some("workstation".to_owned());
        c.default_pen = Some("alpha".to_owned());
        Ok(())
    })
    .expect("first atomic mutation succeeds");

    let updated = mutate_config_atomic(&state_dir, false, |c| {
        c.default_pen = Some("beta".to_owned());
        Ok(())
    })
    .expect("second atomic mutation succeeds");
    assert_eq!(updated.default_pen.as_deref(), Some("beta"));
    assert_eq!(updated.device_name.as_deref(), Some("workstation"));

    let reloaded = load_config(&state_dir, false).unwrap();
    assert_eq!(reloaded, updated);
}

#[test]
fn config_default_handle_validates_roundtrips_and_excludes_endpoint_overrides() {
    let work = TempDirGuard::new("default-handle");
    let state_dir = work.path().join("state");

    let cfg = HogmanConfig {
        default_handle: Some("  Alice_42 ".to_owned()),
        device_name: Some("studio-box".to_owned()),
        ..Default::default()
    };
    cfg.validate(false).expect("valid default_handle");
    assert_eq!(
        cfg.normalized_default_handle().unwrap().as_deref(),
        Some("alice_42")
    );
    assert!(
        cfg.non_default_endpoint_overrides().is_empty(),
        "default_handle and device_name must NOT be treated as endpoint overrides"
    );
    let debug_str = format!("{cfg:?}");
    assert!(
        debug_str.contains("default_handle"),
        "Debug impl must include default_handle: {debug_str}"
    );

    save_config(&state_dir, &cfg, false).expect("save config with default_handle");
    let reloaded = load_config(&state_dir, false).expect("reload config");
    assert_eq!(reloaded.default_handle.as_deref(), Some("  Alice_42 "));
    assert_eq!(
        reloaded.normalized_default_handle().unwrap().as_deref(),
        Some("alice_42")
    );
    assert_eq!(reloaded.device_name.as_deref(), Some("studio-box"));

    let bad_cfg = HogmanConfig {
        default_handle: Some("bad handle!".to_owned()),
        ..Default::default()
    };
    let err = bad_cfg
        .validate(false)
        .expect_err("invalid default_handle must fail validation");
    assert!(
        err.to_string().contains("config.default_handle"),
        "unexpected error: {err}"
    );
}
