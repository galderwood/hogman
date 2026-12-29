use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use hogman_dag::{EntryHash, GroupId};
use url::Url;

use super::secret_io::CONFIG_TMP_NONCE;
use super::*;
use crate::HostdError;
use crate::sidecar::{CaBundleConfig, UnixPeerCredPolicy, UnixSocketAccessMode};
use crate::ssrf::{IdentityHeaderConfig, UpstreamPolicy};

#[test]
fn validates_share_fqdn_and_scope_consistency() {
    let policy = UpstreamPolicy::default();

    let root_ok = ShareConfig {
        fqdn: "app--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    assert!(root_ok.validate("pens.example", &policy).is_ok());

    // 3-part FQDN must fail.
    let mismatch = ShareConfig {
        fqdn: "app--team--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: root_ok.target.clone(),
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    assert!(mismatch.validate("pens.example", &policy).is_err());

    // IMDS target in config is rejected immediately.
    let imds_target = ShareConfig {
        fqdn: "app--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: Url::parse("http://169.254.169.254/latest/meta-data/").unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    assert!(imds_target.validate("pens.example", &policy).is_err());

    // Production multi-label pen apex `p.hogpen.network` validates pen shares
    // and rejects multi-label prefixes before `.p.hogpen.network`.
    let prod_root = ShareConfig {
        fqdn: "share--pen.p.hogpen.network".to_owned(),
        scope: ShareScope::RootPen,
        target: root_ok.target.clone(),
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    assert!(prod_root.validate(crate::DEFAULT_PEN_APEX, &policy).is_ok());

    let prod_multilabel = ShareConfig {
        fqdn: "a.share--pen.p.hogpen.network".to_owned(),
        scope: ShareScope::RootPen,
        target: root_ok.target,
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    assert!(
        prod_multilabel
            .validate(crate::DEFAULT_PEN_APEX, &policy)
            .is_err()
    );
}

#[test]
fn unix_socket_peer_cred_policy_defaults_to_sealed_uid_and_rejects_none_none() {
    let policy = UpstreamPolicy::default();

    // B-H2: Omitting `peer_cred_policy` in JSON deserializes to UID 65532 (sealed_default).
    let omitted_json = r#"{
        "kind": "unix_socket",
        "path": "/run/hogman-in/app.sock"
    }"#;
    let target_default: UpstreamTarget = serde_json::from_str(omitted_json).unwrap();
    match &target_default {
        UpstreamTarget::UnixSocket {
            peer_cred_policy, ..
        } => {
            assert_eq!(*peer_cred_policy, UnixPeerCredPolicy::sealed_default());
            assert_eq!(
                peer_cred_policy.expected_uid,
                Some(crate::sidecar::SIDECAR_UID)
            );
            assert_eq!(peer_cred_policy.allowed_gid, None);
        }
        other => panic!("expected UnixSocket, got {other:?}"),
    }
    assert!(validate_upstream_target(&target_default, &policy).is_ok());

    // B-H2: Explicit (None, None) MUST fail closed with Forbidden!
    let open_json = r#"{
        "kind": "unix_socket",
        "path": "/run/hogman-in/app.sock",
        "peer_cred_policy": {
            "expected_uid": null,
            "allowed_gid": null
        }
    }"#;
    let target_open: UpstreamTarget = serde_json::from_str(open_json).unwrap();
    assert!(matches!(
        validate_upstream_target(&target_open, &policy),
        Err(HostdError::Forbidden(_))
    ));
}

#[test]
fn enforces_d92_game_port_restrictions_and_loopback_default() {
    let default_policy = UpstreamPolicy::default();
    assert!(!default_policy.allow_lan_upstreams);

    // Privileged ports (< 1024) must be rejected.
    for port in [0u16, 1, 22, 80, 443, 1023] {
        let target = UpstreamTarget::Game {
            protocol: GameProtocol::TcpUdp,
            target: SocketAddr::from(([127, 0, 0, 1], port)),
        };
        assert!(
            validate_upstream_target(&target, &default_policy).is_err(),
            "privileged/zero game port {port} must be rejected"
        );
    }

    // V1 D-92 sensitive service denylist ports must be rejected.
    for port in [
        22u16, 445, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211,
        27017,
    ] {
        let target = UpstreamTarget::Game {
            protocol: GameProtocol::TcpUdp,
            target: SocketAddr::from(([127, 0, 0, 1], port)),
        };
        assert!(
            validate_upstream_target(&target, &default_policy).is_err(),
            "D-92 denylisted game port {port} must be rejected"
        );
    }

    // Standard game ports on loopback must succeed under default policy.
    for port in [25565u16, 7777, 2456, 27015] {
        let target = UpstreamTarget::Game {
            protocol: GameProtocol::TcpUdp,
            target: SocketAddr::from(([127, 0, 0, 1], port)),
        };
        assert!(
            validate_upstream_target(&target, &default_policy).is_ok(),
            "game port {port} on 127.0.0.1 must succeed"
        );
    }

    // LAN game targets are rejected by default (allow_lan_upstreams = false)
    // and permitted only when explicitly opted in.
    let lan_game = UpstreamTarget::Game {
        protocol: GameProtocol::Udp,
        target: SocketAddr::from(([192, 168, 1, 20], 2456)),
    };
    assert!(validate_upstream_target(&lan_game, &default_policy).is_err());
    let lan_policy = UpstreamPolicy {
        allow_lan_upstreams: true,
        allow_public_upstreams: false,
    };
    assert!(validate_upstream_target(&lan_game, &lan_policy).is_ok());
}

fn base_test_config(key_hex: &str) -> HostdConfig {
    let owner_pk = hogman_dag::Ed25519SecretKey::from_bytes([0x55u8; 32]).public_key();
    HostdConfig {
        group_id: GroupId([0x11; 32]),
        pen_apex: "pens.example".to_owned(),
        host_secret_key_hex: key_hex.to_owned(),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(EntryHash([0xAA; 32])),
        pinned_pk_owner: Some(owner_pk),
        min_owner_epoch: 1,
        allowed_relay_urls: vec![Url::parse("https://relay.example").unwrap()],
        allow_relay_disabled: false,
        allow_insecure_http: false,
        bind_addrs: Vec::new(),
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: Some(RegistryWatchConfig {
            registry_url: Url::parse("https://registry.example").unwrap(),
            initial_backoff_ms: 1_000,
            max_backoff_ms: 30_000,
            allow_insecure_http: false,
        }),
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
        max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    }
}

#[test]
fn mandatory_genesis_pin_and_min_owner_epoch_fail_closed() {
    let key_hex = hex::encode([0x21u8; 32]);
    let base = base_test_config(&key_hex);
    assert!(base.validate().is_ok());
    assert!(base.pinned_genesis().is_ok());

    // (None, None) MUST fail closed!
    let mut missing_both = base.clone();
    missing_both.pinned_genesis_hash = None;
    missing_both.pinned_pk_owner = None;
    assert!(
        missing_both.validate().is_err(),
        "(None, None) Genesis pin MUST fail HostdConfig::validate() closed"
    );
    assert!(missing_both.pinned_genesis().is_err());

    // Missing genesis_hash alone fails closed.
    let mut missing_hash = base.clone();
    missing_hash.pinned_genesis_hash = None;
    assert!(missing_hash.validate().is_err());

    // Missing pk_owner alone fails closed.
    let mut missing_pk = base.clone();
    missing_pk.pinned_pk_owner = None;
    assert!(missing_pk.validate().is_err());

    // Zero genesis_hash fails closed.
    let mut zero_hash = base.clone();
    zero_hash.pinned_genesis_hash = Some(EntryHash::ZERO);
    assert!(zero_hash.validate().is_err());

    // min_owner_epoch == 0 fails closed.
    let mut zero_epoch = base.clone();
    zero_epoch.min_owner_epoch = 0;
    assert!(zero_epoch.validate().is_err());
}

#[test]
fn refuses_plaintext_http_control_plane_urls_by_default_and_restricts_opt_in_to_loopback() {
    let key_hex = hex::encode([0x22u8; 32]);
    let mut cfg = base_test_config(&key_hex);
    assert!(cfg.validate().is_ok());

    // http:// relay rejected by default.
    cfg.allowed_relay_urls = vec![Url::parse("http://127.0.0.1:3340").unwrap()];
    assert!(cfg.validate().is_err());

    // http:// registry rejected by default.
    let mut cfg_reg = base_test_config(&key_hex);
    cfg_reg.registry_watch.as_mut().unwrap().registry_url =
        Url::parse("http://127.0.0.1:8080").unwrap();
    assert!(cfg_reg.validate().is_err());

    // Explicit opt-in permits loopback http:// (127.0.0.1, ::1, localhost) for local tests.
    cfg.allow_insecure_http = true;
    assert!(cfg.validate().is_ok());
    cfg.allowed_relay_urls = vec![
        Url::parse("http://127.0.0.1:3340").unwrap(),
        Url::parse("http://[::1]:3340").unwrap(),
        Url::parse("http://localhost:3340").unwrap(),
    ];
    assert!(cfg.validate().is_ok());
    cfg_reg.allow_insecure_http = true;
    assert!(cfg_reg.validate().is_ok());

    // Non-loopback http:// MUST STILL be rejected even when allow_insecure_http=true (#4324)!
    for non_loopback in [
        "http://registry.example.com",
        "http://192.168.1.10:8080",
        "http://10.0.0.5:8080",
        "http://0.0.0.0:8080",
        "http://localhost.example.com:8080",
    ] {
        let mut bad_reg = base_test_config(&key_hex);
        bad_reg.allow_insecure_http = true;
        bad_reg.registry_watch.as_mut().unwrap().allow_insecure_http = true;
        bad_reg.registry_watch.as_mut().unwrap().registry_url = Url::parse(non_loopback).unwrap();
        assert!(
            bad_reg.validate().is_err(),
            "non-loopback {non_loopback} MUST be rejected even with allow_insecure_http=true"
        );

        let mut bad_relay = base_test_config(&key_hex);
        bad_relay.allow_insecure_http = true;
        bad_relay.allowed_relay_urls = vec![Url::parse(non_loopback).unwrap()];
        assert!(
            bad_relay.validate().is_err(),
            "non-loopback relay {non_loopback} MUST be rejected even with allow_insecure_http=true"
        );
    }
}

#[test]
fn sealed_sidecar_enforces_unix_socket_targets_only() {
    let key_hex = hex::encode([0x33u8; 32]);
    let mut cfg = base_test_config(&key_hex);
    cfg.sealed_sidecar = true;

    // UnixSocket target passes in sealed sidecar mode.
    cfg.shares = vec![ShareConfig {
        fqdn: "notes--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::UnixSocket {
            path: PathBuf::from("/run/hogman-in/app.sock"),
            upstream_host: Some("127.0.0.1:8080".to_owned()),
            access_mode: UnixSocketAccessMode::PrivateOwnerOnly,
            peer_cred_policy: UnixPeerCredPolicy::sealed_default(),
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    }];
    assert!(cfg.validate().is_ok());

    // TCP Http, Https, StaticFolder, and Game targets MUST all be rejected in sealed mode.
    for bad_target in [
        UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
            upstream_host: None,
        },
        UpstreamTarget::Https {
            url: Url::parse("https://127.0.0.1:8443").unwrap(),
            upstream_host: None,
            upstream_ca_pem: None,
            upstream_cert_sha256: None,
            upstream_server_name: None,
        },
        UpstreamTarget::StaticFolder {
            root_dir: PathBuf::from("/var/www"),
            allow_directory_listing: false,
            download_only: false,
            trusted_site: false,
        },
        UpstreamTarget::Game {
            protocol: GameProtocol::TcpUdp,
            target: SocketAddr::from(([127, 0, 0, 1], 25565)),
        },
    ] {
        cfg.shares = vec![ShareConfig {
            fqdn: "bad--mypen.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: bad_target,
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }];
        assert!(
            cfg.validate().is_err(),
            "non-UnixSocket share must be rejected when sealed_sidecar=true"
        );
    }
}

#[cfg(unix)]
#[test]
fn enforces_0600_0400_and_no_symlink_on_config_and_key_file() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hogman-hostd-perms-test-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let key_hex = hex::encode([0x44u8; 32]);
    let key_path = dir.join("hostd_key");
    std::fs::write(&key_path, format!("{key_hex}\n")).unwrap();

    let mut cfg = base_test_config("");
    cfg.host_secret_key_file = Some(key_path.clone());

    let cfg_path = dir.join("hostd.json");
    cfg.save_to_file(&cfg_path).unwrap();

    // 0644 key file must fail closed!
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(HostdConfig::load_from_file(&cfg_path).is_err());

    // 0640 key file must fail closed!
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(HostdConfig::load_from_file(&cfg_path).is_err());

    // 0400 key file with 0600 hostd.json succeeds!
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    let loaded = HostdConfig::load_from_file(&cfg_path).expect("0400 key + 0600 config loads");
    assert_eq!(loaded.secret_key_bytes().unwrap(), [0x44u8; 32]);

    // 0644 hostd.json must fail closed!
    std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(HostdConfig::load_from_file(&cfg_path).is_err());

    // Restore 0600 on hostd.json; symlink to hostd.json must fail closed via O_NOFOLLOW!
    std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let symlink_cfg = dir.join("hostd-link.json");
    std::os::unix::fs::symlink(&cfg_path, &symlink_cfg).unwrap();
    assert!(HostdConfig::load_from_file(&symlink_cfg).is_err());

    // Symlink to key file must also fail closed via O_NOFOLLOW!
    let symlink_key = dir.join("hostd-key-link");
    std::os::unix::fs::symlink(&key_path, &symlink_key).unwrap();
    assert!(read_private_secret_file(&symlink_key, MAX_HOSTD_KEY_FILE_BYTES).is_err());

    // Oversized key file (> MAX_HOSTD_KEY_FILE_BYTES) must fail closed without truncation!
    let oversized_key = dir.join("oversized_key");
    std::fs::write(
        &oversized_key,
        "a".repeat((MAX_HOSTD_KEY_FILE_BYTES as usize) + 1),
    )
    .unwrap();
    std::fs::set_permissions(&oversized_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_private_secret_file(&oversized_key, MAX_HOSTD_KEY_FILE_BYTES).is_err());

    // Directory path must fail closed (not a regular file).
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(read_private_secret_file(&dir, MAX_HOSTD_CONFIG_FILE_BYTES).is_err());

    // Restore writable mode on key_path before cleanup.
    let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validates_acme_hostd_config_https_storage_contact_timing_and_custom_pem() {
    let key_bytes = [0x66u8; 32];
    let key_hex = hex::encode(key_bytes);
    let mut base = base_test_config(&key_hex);
    assert_eq!(
        base.load_host_secret_key().unwrap().public_key(),
        hogman_dag::Ed25519SecretKey::from_bytes(key_bytes).public_key()
    );

    let acme_ok = AcmeHostdConfig {
        ns1_url: Url::parse("https://ns1.example.com").unwrap(),
        directory_url: None,
        fallback_directory_url: None,
        disable_gts_fallback: false,
        contact_email: Some("mailto:ops@example.com".to_owned()),
        custom_root_pem_path: None,
        renewal_check_interval_secs: DEFAULT_ACME_RENEWAL_CHECK_INTERVAL_SECS,
        propagation_delay_ms: DEFAULT_ACME_PROPAGATION_DELAY_MS,
    };

    // 1. acme_storage_dir is REQUIRED whenever acme is Some.
    base.acme = Some(acme_ok.clone());
    base.acme_storage_dir = None;
    assert!(
        base.validate().is_err(),
        "acme.is_some() without acme_storage_dir MUST fail closed"
    );

    // 2. Setting acme_storage_dir allows valid HTTPS config; GTS fallback defaults to DEFAULT_GTS_DIRECTORY_URL.
    base.acme_storage_dir = Some(PathBuf::from("/var/lib/hogman/acme"));
    assert!(base.validate().is_ok());
    assert_eq!(
        acme_ok.effective_fallback_directory_url().as_deref(),
        Some(hogman_acme::DEFAULT_GTS_DIRECTORY_URL)
    );

    let mut disabled_gts = acme_ok.clone();
    disabled_gts.disable_gts_fallback = true;
    assert_eq!(disabled_gts.effective_fallback_directory_url(), None);

    // 3. Plaintext http:// ns1_url / directory_url / fallback_directory_url rejected by default.
    for mutate in [
        (|a: &mut AcmeHostdConfig| a.ns1_url = Url::parse("http://127.0.0.1:8053").unwrap())
            as fn(&mut AcmeHostdConfig),
        |a| a.directory_url = Some(Url::parse("http://127.0.0.1:14000/dir").unwrap()),
        |a| a.fallback_directory_url = Some(Url::parse("http://127.0.0.1:14001/dir").unwrap()),
    ] {
        let mut cfg = base.clone();
        mutate(cfg.acme.as_mut().unwrap());
        assert!(
            cfg.validate().is_err(),
            "plaintext http:// ACME URL must be rejected when allow_insecure_http=false"
        );
        // Loopback http:// allowed when allow_insecure_http=true.
        cfg.allow_insecure_http = true;
        assert!(
            cfg.validate().is_ok(),
            "loopback http:// ACME URL should succeed when allow_insecure_http=true"
        );
    }

    // 4. Non-loopback http:// MUST STILL fail closed even with allow_insecure_http=true.
    for bad_url in [
        "http://ns1.example.com",
        "http://192.168.1.50:8053",
        "http://10.0.0.2:14000/dir",
    ] {
        let mut cfg = base.clone();
        cfg.allow_insecure_http = true;
        cfg.acme.as_mut().unwrap().ns1_url = Url::parse(bad_url).unwrap();
        assert!(
            cfg.validate().is_err(),
            "non-loopback {bad_url} MUST be rejected even with allow_insecure_http=true"
        );
    }

    // 5. contact_email validated strictly via validate_contact_mailto.
    for bad_contact in [
        "ops@example.com",
        "mailto:not-an-email",
        "mailto:bad <ops@example.com>",
        "mailto:@example.com",
    ] {
        let mut cfg = base.clone();
        cfg.acme.as_mut().unwrap().contact_email = Some(bad_contact.to_owned());
        assert!(
            cfg.validate().is_err(),
            "invalid contact_email {bad_contact:?} MUST fail closed"
        );
    }

    // 6. renewal_check_interval_secs and propagation_delay_ms bounds.
    for bad_interval in [0u64, 9, 86_401] {
        let mut cfg = base.clone();
        cfg.acme.as_mut().unwrap().renewal_check_interval_secs = bad_interval;
        assert!(cfg.validate().is_err());
    }
    for ok_interval in [10u64, 3_600, 86_400] {
        let mut cfg = base.clone();
        cfg.acme.as_mut().unwrap().renewal_check_interval_secs = ok_interval;
        assert!(cfg.validate().is_ok());
    }
    {
        let mut cfg = base.clone();
        cfg.acme.as_mut().unwrap().propagation_delay_ms = 60_001;
        assert!(cfg.validate().is_err());
        cfg.acme.as_mut().unwrap().propagation_delay_ms = 0;
        assert!(cfg.validate().is_ok());
        cfg.acme.as_mut().unwrap().propagation_delay_ms = 60_000;
        assert!(cfg.validate().is_ok());
    }

    // 7. custom_root_pem_path validation (valid PEM, empty, corrupt, >1 MiB, directory, symlink).
    let dir =
        std::env::temp_dir().join(format!("hogman-hostd-acme-pem-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let valid_pem_path = dir.join("root.pem");
    std::fs::write(&valid_pem_path, ca_cert.pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&valid_pem_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mut pem_cfg = base.clone();
    pem_cfg.acme.as_mut().unwrap().custom_root_pem_path = Some(valid_pem_path.clone());
    assert!(pem_cfg.validate().is_ok());

    let empty_pem = dir.join("empty.pem");
    std::fs::write(&empty_pem, b"").unwrap();
    pem_cfg.acme.as_mut().unwrap().custom_root_pem_path = Some(empty_pem);
    assert!(pem_cfg.validate().is_err());

    let garbage_pem = dir.join("garbage.pem");
    std::fs::write(&garbage_pem, b"not a certificate").unwrap();
    pem_cfg.acme.as_mut().unwrap().custom_root_pem_path = Some(garbage_pem);
    assert!(pem_cfg.validate().is_err());

    let oversized_pem = dir.join("oversized.pem");
    std::fs::write(
        &oversized_pem,
        vec![b'A'; (MAX_ACME_CUSTOM_ROOT_PEM_BYTES as usize) + 1],
    )
    .unwrap();
    pem_cfg.acme.as_mut().unwrap().custom_root_pem_path = Some(oversized_pem);
    assert!(pem_cfg.validate().is_err());

    pem_cfg.acme.as_mut().unwrap().custom_root_pem_path = Some(dir.clone());
    assert!(pem_cfg.validate().is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let link_pem = dir.join("root-link.pem");
        std::os::unix::fs::symlink(&valid_pem_path, &link_pem).unwrap();
        pem_cfg.acme.as_mut().unwrap().custom_root_pem_path = Some(link_pem);
        assert!(
            pem_cfg.validate().is_err(),
            "symlink custom_root_pem_path MUST fail closed via O_NOFOLLOW"
        );

        // Group/world-writable trust anchor PEM file MUST fail closed (A1).
        let gw_pem = dir.join("group-writable.pem");
        std::fs::write(&gw_pem, ca_cert.pem()).unwrap();
        std::fs::set_permissions(&gw_pem, std::fs::Permissions::from_mode(0o664)).unwrap();
        pem_cfg.acme.as_mut().unwrap().custom_root_pem_path = Some(gw_pem.clone());
        assert!(
            pem_cfg.validate().is_err(),
            "group-writable custom_root_pem_path MUST fail closed"
        );
        std::fs::set_permissions(&gw_pem, std::fs::Permissions::from_mode(0o646)).unwrap();
        assert!(
            pem_cfg.validate().is_err(),
            "world-writable custom_root_pem_path MUST fail closed"
        );

        // Group/world-writable parent directory of trust anchor PEM MUST fail closed (A1).
        let unsafe_parent = dir.join("unsafe-parent");
        std::fs::create_dir_all(&unsafe_parent).unwrap();
        let nested_pem = unsafe_parent.join("root.pem");
        std::fs::write(&nested_pem, ca_cert.pem()).unwrap();
        std::fs::set_permissions(&nested_pem, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o775)).unwrap();
        pem_cfg.acme.as_mut().unwrap().custom_root_pem_path = Some(nested_pem);
        assert!(
            pem_cfg.validate().is_err(),
            "custom_root_pem_path inside group-writable parent directory MUST fail closed"
        );
        std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn target_validation_game_protocol_parsing_and_hostd_error_mapping() {
    let policy = TargetValidationPolicy::with_forbidden_self_ports([25566]);

    for (proto, expected) in [
        ("tcp", GameProtocol::Tcp),
        ("udp", GameProtocol::Udp),
        ("tcp_udp", GameProtocol::TcpUdp),
    ] {
        let (got_proto, got_addr) = validate_game_target(proto, "localhost:25565", &policy)
            .unwrap_or_else(|e| panic!("expected game ({proto}) to pass: {e}"));
        assert_eq!(got_proto, expected);
        assert_eq!(got_addr, "127.0.0.1:25565".parse::<SocketAddr>().unwrap());
    }

    for bad_proto in ["", "TCP", "UDP", "tcp+udp", "sctp", "icmp", "quic"] {
        assert!(
            matches!(
                validate_game_target(bad_proto, "127.0.0.1:25565", &policy),
                Err(HostdError::Config(_))
            ),
            "bad game protocol {bad_proto:?} must be refused"
        );
    }

    assert!(matches!(
        validate_web_target("http://169.254.169.254/latest/meta-data/", &policy),
        Err(HostdError::Ssrf(_))
    ));
    assert!(matches!(
        validate_game_target("tcp", "127.0.0.1:25566", &policy),
        Err(HostdError::Ssrf(_))
    ));
}

#[test]
fn target_validation_folder_rejects_relative_files_traversal_and_symlinks() {
    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "hogman-hostd-folder-val-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let real_dir = base.join("real-share");
    let nested_dir = real_dir.join("child");
    std::fs::create_dir_all(&nested_dir).unwrap();
    let regular_file = base.join("plain.txt");
    std::fs::write(&regular_file, b"hello").unwrap();

    let policy = TargetValidationPolicy::default();

    // Valid absolute real directory succeeds on Unix (including under macOS /var -> /private/var)
    // and on Windows (with pure-safe reparse-point confinement), and fails closed elsewhere.
    #[cfg(any(unix, windows))]
    {
        assert!(validate_folder_target(&real_dir, &policy).is_ok());
        assert!(crate::folder::ConfinedFolderServer::open(&real_dir, false).is_ok());
    }
    #[cfg(not(any(unix, windows)))]
    {
        assert!(validate_folder_target(&real_dir, &policy).is_err());
        assert!(crate::folder::ConfinedFolderServer::open(&real_dir, false).is_err());
    }

    // Relative, empty, root, missing, file, and '..'/'.' traversal paths are rejected.
    assert!(validate_folder_target(std::path::Path::new(""), &policy).is_err());
    assert!(validate_folder_target(std::path::Path::new("relative/dir"), &policy).is_err());
    assert!(validate_folder_target(std::path::Path::new("/"), &policy).is_err());
    assert!(validate_folder_target(&base.join("does-not-exist"), &policy).is_err());
    assert!(validate_folder_target(&regular_file, &policy).is_err());
    assert!(validate_folder_target(&nested_dir.join(".."), &policy).is_err());
    assert!(validate_folder_target(&real_dir.join("."), &policy).is_err());

    #[cfg(unix)]
    {
        // Symlink as final share root MUST fail closed.
        let link_root = base.join("link-root");
        std::os::unix::fs::symlink(&real_dir, &link_root).unwrap();
        assert!(
            validate_folder_target(&link_root, &policy).is_err(),
            "symlinked share root must be refused"
        );
        assert!(
            crate::folder::ConfinedFolderServer::open(&link_root, false).is_err(),
            "ConfinedFolderServer::open must refuse symlinked share root"
        );

        // Symlink as an intermediate path component MUST fail closed.
        let via_mid_link = link_root.join("child");
        assert!(
            validate_folder_target(&via_mid_link, &policy).is_err(),
            "intermediate symlink component in folder target must be refused"
        );
    }

    #[cfg(windows)]
    {
        // NTFS junction as leaf share root and as intermediate ancestor MUST fail closed.
        let junction_root = base.join("junction-root");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                junction_root.to_str().unwrap(),
                real_dir.to_str().unwrap(),
            ])
            .status()
            .expect("cmd /c mklink /J should run");
        assert!(status.success(), "mklink /J failed: {status:?}");
        assert!(
            validate_folder_target(&junction_root, &policy).is_err(),
            "NTFS junction share root must be refused"
        );
        assert!(
            crate::folder::ConfinedFolderServer::open(&junction_root, false).is_err(),
            "ConfinedFolderServer::open must refuse NTFS junction share root"
        );
        assert!(
            validate_folder_target(&junction_root.join("child"), &policy).is_err(),
            "NTFS junction intermediate component must be refused"
        );
        let _ = std::fs::remove_dir(&junction_root);
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn target_validation_folder_refuses_dotfiles_home_system_sensitive_and_forbidden_roots() {
    use super::target_validation::validate_folder_target_with_home;

    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "hogman-hostd-sensitive-folder-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);

    let fake_home = base.join("fake-home");
    let home_hogman = fake_home.join(".hogman");
    let home_ssh = fake_home.join(".ssh");
    let home_media_photos = fake_home.join("Media").join("Photos");
    let dot_secret = base.join(".secret");
    let dot_secret_child = dot_secret.join("nested");
    let hostd_state = base.join("hostd-state");
    let hostd_keys = hostd_state.join("keys");
    let hostd_acme = hostd_state.join("acme");
    let hostd_logs = hostd_state.join("logs");
    let hostd_shares_dir = hostd_state.join("shares");
    let hostd_pid_dir = hostd_state.join("run");
    let hostd_cert_dir = hostd_state.join("certs");
    let hostd_acme_child = hostd_acme.join("inner");
    let safe_share = base.join("public-share");

    for dir in [
        &fake_home,
        &home_hogman,
        &home_ssh,
        &home_media_photos,
        &dot_secret_child,
        &hostd_keys,
        &hostd_acme_child,
        &hostd_logs,
        &hostd_shares_dir,
        &hostd_pid_dir,
        &hostd_cert_dir,
        &safe_share,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let mut cfg = base_test_config(&"aa".repeat(32));
    cfg.authority_log_path = Some(hostd_logs.join("authority.log"));
    cfg.host_secret_key_file = Some(hostd_keys.join("hostd.key"));
    cfg.acme_storage_dir = Some(hostd_acme.clone());
    cfg.shares_file = Some(hostd_shares_dir.join("shares.json"));
    cfg.cert_status_file = Some(hostd_cert_dir.join("cert_status.json"));
    cfg.pid_file = Some(hostd_pid_dir.join("hostd.pid"));

    let policy = cfg.target_validation_policy(std::iter::empty());

    // 1. Safe non-dot subdirectory under $HOME and under temp_dir MUST remain allowed.
    assert!(
        validate_folder_target_with_home(&home_media_photos, &policy, Some(&fake_home)).is_ok(),
        "$HOME/Media/Photos must remain allowed"
    );
    assert!(
        validate_folder_target_with_home(&safe_share, &policy, Some(&fake_home)).is_ok(),
        "sibling non-sensitive temp directory must remain allowed"
    );

    // 2. Dot-prefixed components (~/.hogman, ~/.ssh, .secret, .secret/nested) MUST fail closed.
    for dot_path in [&home_hogman, &home_ssh, &dot_secret, &dot_secret_child] {
        assert!(
            validate_folder_target_with_home(dot_path, &policy, Some(&fake_home)).is_err(),
            "dot-prefixed path {} MUST be refused",
            dot_path.display()
        );
    }

    // 3. $HOME itself (both synthetic and real env $HOME) MUST fail closed.
    assert!(
        validate_folder_target_with_home(&fake_home, &policy, Some(&fake_home)).is_err(),
        "synthetic $HOME itself MUST be refused"
    );
    if let Some(real_home) = std::env::var_os("HOME") {
        let real_home_path = PathBuf::from(real_home);
        if real_home_path.is_absolute() && real_home_path.is_dir() {
            assert!(
                validate_folder_target(&real_home_path, &policy).is_err(),
                "real $HOME {} MUST be refused",
                real_home_path.display()
            );
            assert!(
                validate_folder_target(&real_home_path.join(".hogman"), &policy).is_err(),
                "real ~/.hogman MUST be refused"
            );
        }
    }

    // 4. System sensitive directories MUST fail closed.
    for sys_dir in [
        "/etc",
        "/private/etc",
        "/etc/ssh",
        "/root",
        "/var/lib",
        "/private/var/lib",
        "/var/lib/hogman",
        "/proc",
        "/sys",
        "/dev",
    ] {
        assert!(
            validate_folder_target_with_home(
                std::path::Path::new(sys_dir),
                &policy,
                Some(&fake_home)
            )
            .is_err(),
            "system sensitive directory {sys_dir} MUST be refused"
        );
    }

    // 5. Directories equal to, inside, or containing any HostdConfig state/key/ACME/config/PID dir MUST fail closed.
    for forbidden_target in [
        &hostd_state,      // ancestor containing keys/acme/logs/shares/pid/certs
        &base,             // ancestor containing hostd_state
        &hostd_keys,       // host_secret_key_file parent
        &hostd_acme,       // acme_storage_dir itself
        &hostd_acme_child, // inside acme_storage_dir
        &hostd_logs,       // authority_log_path parent
        &hostd_shares_dir, // shares_file parent
        &hostd_cert_dir,   // cert_status_file parent
        &hostd_pid_dir,    // pid_file parent
    ] {
        assert!(
            validate_folder_target_with_home(forbidden_target, &policy, Some(&fake_home)).is_err(),
            "hostd sensitive directory {} MUST be refused",
            forbidden_target.display()
        );
    }

    // 6. OS prefix symlink normalization (/tmp vs /private/tmp on macOS):
    let tmp_alias_base = PathBuf::from(format!(
        "/tmp/hogman-hostd-alias-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_alias_base);
    let tmp_state = tmp_alias_base.join("state");
    std::fs::create_dir_all(&tmp_state).unwrap();
    if let Ok(canon_state) = std::fs::canonicalize(&tmp_state) {
        let alias_policy =
            TargetValidationPolicy::default().with_forbidden_folder_roots([tmp_state.clone()]);
        assert!(
            validate_folder_target_with_home(&canon_state, &alias_policy, Some(&fake_home))
                .is_err(),
            "canonicalized {} must match /tmp forbidden root {}",
            canon_state.display(),
            tmp_state.display()
        );
        let reverse_policy =
            TargetValidationPolicy::default().with_forbidden_folder_roots([canon_state]);
        assert!(
            validate_folder_target_with_home(&tmp_state, &reverse_policy, Some(&fake_home))
                .is_err(),
            "/tmp root {} must match canonicalized forbidden root",
            tmp_state.display()
        );
    }
    let _ = std::fs::remove_dir_all(&tmp_alias_base);
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn target_validation_folder_refuses_windows_dotfiles_home_system_and_forbidden_roots() {
    use super::target_validation::validate_folder_target_with_home;

    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "hogman-hostd-win-sensitive-folder-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);

    let fake_home = base.join("fake-home");
    let home_downloads = fake_home.join("Downloads");
    let home_ssh = fake_home.join(".ssh");
    let hostd_state = base.join("hostd-state");
    let hostd_keys = hostd_state.join("keys");
    let hostd_acme = hostd_state.join("acme");
    let hostd_logs = hostd_state.join("logs");
    let hostd_shares_dir = hostd_state.join("shares");
    let hostd_pid_dir = hostd_state.join("run");
    let hostd_cert_dir = hostd_state.join("certs");
    let safe_share = base.join("public-share");

    for dir in [
        &fake_home,
        &home_downloads,
        &home_ssh,
        &hostd_keys,
        &hostd_acme,
        &hostd_logs,
        &hostd_shares_dir,
        &hostd_pid_dir,
        &hostd_cert_dir,
        &safe_share,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let mut cfg = base_test_config(&"aa".repeat(32));
    cfg.authority_log_path = Some(hostd_logs.join("authority.log"));
    cfg.host_secret_key_file = Some(hostd_keys.join("hostd.key"));
    cfg.acme_storage_dir = Some(hostd_acme.clone());
    cfg.shares_file = Some(hostd_shares_dir.join("shares.json"));
    cfg.cert_status_file = Some(hostd_cert_dir.join("cert_status.json"));
    cfg.pid_file = Some(hostd_pid_dir.join("hostd.pid"));

    let policy = cfg.target_validation_policy(std::iter::empty());

    assert!(
        validate_folder_target_with_home(&home_downloads, &policy, Some(&fake_home)).is_ok(),
        "%USERPROFILE%\\Downloads must remain allowed"
    );
    assert!(
        validate_folder_target_with_home(&safe_share, &policy, Some(&fake_home)).is_ok(),
        "safe temp folder must remain allowed"
    );

    for bad in [
        &fake_home,
        &home_ssh,
        &hostd_state,
        &base,
        &hostd_keys,
        &hostd_acme,
        &hostd_logs,
        &hostd_shares_dir,
        &hostd_cert_dir,
        &hostd_pid_dir,
    ] {
        assert!(
            validate_folder_target_with_home(bad, &policy, Some(&fake_home)).is_err(),
            "forbidden Windows folder {} MUST be refused",
            bad.display()
        );
    }

    for sys_dir in [
        r"C:\",
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
        r"C:\Users",
    ] {
        assert!(
            validate_folder_target_with_home(
                std::path::Path::new(sys_dir),
                &policy,
                Some(&fake_home),
            )
            .is_err(),
            "Windows system root {sys_dir} MUST be refused"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn local_shares_file_and_pid_file_enforce_0600_o_nofollow_symlink_and_size_caps() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hogman-hostd-shares-file-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let folder_root = dir.join("public-files");
    std::fs::create_dir_all(&folder_root).unwrap();

    let shares_path = dir.join("shares.json");

    // 1. Missing shares_file returns Ok(None) on optional load, Err on required load.
    assert_eq!(
        LocalSharesFile::load_from_file_optional(&shares_path).unwrap(),
        None
    );
    assert!(LocalSharesFile::load_from_file(&shares_path).is_err());

    // 2. Round-trip save (0600) + load + to_share_configs for Web, Folder, and Game.
    let mut file = LocalSharesFile::empty(Some("mypen".to_owned()));
    file.upsert_share(LocalShareSpec::web("app", "http://127.0.0.1:8080"));
    file.upsert_share(LocalShareSpec::folder("docs", &folder_root, true));
    file.upsert_share(LocalShareSpec::game("mcsrv", "tcp_udp", "localhost:25565"));
    file.save_to_file(&shares_path).unwrap();

    let saved_mode = std::fs::symlink_metadata(&shares_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(saved_mode, 0o600, "saved shares.json must have mode 0600");

    let loaded = LocalSharesFile::load_from_file(&shares_path).unwrap();
    assert_eq!(loaded, file);
    let policy = TargetValidationPolicy::default();
    let configs = loaded.to_share_configs("pens.example", &policy).unwrap();
    assert_eq!(configs.len(), 3);
    assert_eq!(configs[0].fqdn, "app--mypen.pens.example");
    assert_eq!(configs[1].fqdn, "docs--mypen.pens.example");
    assert_eq!(configs[2].fqdn, "mcsrv--mypen.pens.example");

    // 3. Mode 0400 is permitted; 0644, 0640, and 0700 (owner exec bit) MUST fail closed!
    std::fs::set_permissions(&shares_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(LocalSharesFile::load_from_file(&shares_path).is_ok());

    for bad_mode in [0o644u32, 0o640, 0o604, 0o660, 0o700, 0o755] {
        std::fs::set_permissions(&shares_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
        assert!(
            LocalSharesFile::load_from_file(&shares_path).is_err(),
            "mode {:04o} must be rejected",
            bad_mode
        );
        assert!(
            LocalSharesFile::load_from_file_optional(&shares_path).is_err(),
            "mode {:04o} must fail closed on optional load too",
            bad_mode
        );
    }
    std::fs::set_permissions(&shares_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // 4. Symlink to valid 0600 file and dangling symlink MUST fail closed via O_NOFOLLOW!
    let link_shares = dir.join("shares-link.json");
    std::os::unix::fs::symlink(&shares_path, &link_shares).unwrap();
    assert!(LocalSharesFile::load_from_file(&link_shares).is_err());
    assert!(LocalSharesFile::load_from_file_optional(&link_shares).is_err());
    assert!(
        file.save_to_file(&link_shares).is_err(),
        "save_to_file must refuse overwriting a symlink"
    );

    let dangling_link = dir.join("dangling-shares.json");
    std::os::unix::fs::symlink(dir.join("nonexistent-target.json"), &dangling_link).unwrap();
    assert!(
        LocalSharesFile::load_from_file_optional(&dangling_link).is_err(),
        "dangling symlink must fail closed rather than returning Ok(None)"
    );

    // 5. Symlinked ancestor directory MUST fail closed on both load and save!
    let real_sub = dir.join("real-sub");
    std::fs::create_dir_all(&real_sub).unwrap();
    let real_sub_file = real_sub.join("shares.json");
    file.save_to_file(&real_sub_file).unwrap();
    let link_sub = dir.join("link-sub");
    std::os::unix::fs::symlink(&real_sub, &link_sub).unwrap();
    assert!(LocalSharesFile::load_from_file(&link_sub.join("shares.json")).is_err());
    assert!(LocalSharesFile::load_from_file_optional(&link_sub.join("shares.json")).is_err());
    assert!(file.save_to_file(&link_sub.join("other.json")).is_err());

    // 6. Oversized file (> 256 KiB) MUST fail closed!
    let oversized = dir.join("oversized.json");
    std::fs::write(
        &oversized,
        vec![b' '; (MAX_LOCAL_SHARES_FILE_BYTES as usize) + 1],
    )
    .unwrap();
    std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(LocalSharesFile::load_from_file(&oversized).is_err());

    // 7. Unsupported schema version & duplicate FQDN fail closed!
    let bad_ver = dir.join("bad-ver.json");
    write_strict_owner_file(
        &bad_ver,
        br#"{"version": 2, "shares": []}"#,
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    assert!(LocalSharesFile::load_from_file(&bad_ver).is_err());

    let dup_file = LocalSharesFile::new(
        Some("mypen".to_owned()),
        vec![
            LocalShareSpec::web("app", "http://127.0.0.1:8080"),
            LocalShareSpec::web("app", "http://127.0.0.1:8081"),
        ],
    );
    assert!(dup_file.to_share_configs("pens.example", &policy).is_err());

    // 8. PID file write (0600), exclusive hostd.pid.lock flock, symlink rejection, and clean removal on Drop!
    let pid_path = dir.join("hostd.pid");
    let pid_lock = pid_lock_path(&pid_path);
    {
        let guard = write_pid_file(&pid_path).unwrap();
        let pid_mode = std::fs::symlink_metadata(&pid_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(pid_mode, 0o600);
        let lock_mode = std::fs::symlink_metadata(&pid_lock)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(lock_mode, 0o600);
        assert_eq!(read_pid_file(&pid_path).unwrap(), std::process::id());
        assert_eq!(guard.pid(), std::process::id());
        assert_eq!(guard.lock_path(), pid_lock.as_path());

        // Probing `<pid_path>.lock` on a fresh FD MUST report WouldBlock while guard is held.
        let probe = std::fs::File::open(&pid_lock).unwrap();
        assert!(
            matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            "PidFileGuard MUST hold an exclusive flock on hostd.pid.lock"
        );
        // Second concurrent write_pid_file against the same path MUST fail closed instead of blocking.
        assert!(
            write_pid_file(&pid_path).is_err(),
            "second write_pid_file while lock is held MUST fail closed"
        );

        let pid_link = dir.join("hostd-link.pid");
        std::os::unix::fs::symlink(&pid_path, &pid_link).unwrap();
        assert!(read_pid_file(&pid_link).is_err());
        assert!(write_pid_file(&pid_link).is_err());
        assert!(
            !pid_lock_path(&pid_link).exists(),
            "failed write_pid_file on symlink must not leave stray lock file behind"
        );

        // Symlink at `<pid>.lock` MUST fail closed via O_NOFOLLOW!
        let bad_lock_pid = dir.join("bad-lock.pid");
        std::os::unix::fs::symlink(&pid_lock, pid_lock_path(&bad_lock_pid)).unwrap();
        assert!(
            write_pid_file(&bad_lock_pid).is_err(),
            "symlinked hostd.pid.lock MUST fail closed"
        );
    }
    assert!(
        !pid_path.exists(),
        "PidFileGuard drop must remove hostd.pid cleanly"
    );
    assert!(
        pid_lock.exists(),
        "PidFileGuard drop must preserve the 0-byte 0600 hostd.pid.lock inode to prevent POSIX flock inode-swap races"
    );
    let post_drop_meta = std::fs::symlink_metadata(&pid_lock).unwrap();
    assert_eq!(post_drop_meta.len(), 0);
    assert_eq!(post_drop_meta.permissions().mode() & 0o7777, 0o600);
    let post_drop_probe = std::fs::File::open(&pid_lock).unwrap();
    post_drop_probe
        .try_lock()
        .expect("preserved hostd.pid.lock must be unlocked after PidFileGuard drops");
    post_drop_probe.unlock().unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cert_status_file_enforces_0600_nofollow_d56_sanitization_no_secrets_and_pruning() {
    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hogman-hostd-cert-status-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Real Retry-After classification (#4450).
    assert_eq!(
        classify_acme_error_for_cert_status(&hogman_acme::AcmeError::RateLimited {
            retry_after_unix: Some(1_750_000_900),
            scope: "pen".to_owned(),
            message:
                "ns1 429 https://ns1.example/v1/txt secret_token_12345678901234567890123456789012"
                    .to_owned(),
        }),
        ShareCertStatus::RateLimited {
            retry_after_unix: 1_750_000_900,
            scope: "pen".to_owned(),
        }
    );
    // 429 WITHOUT a real Retry-After MUST NOT invent a guessed timestamp!
    assert!(matches!(
        classify_acme_error_for_cert_status(&hogman_acme::AcmeError::RateLimited {
            retry_after_unix: None,
            scope: "pen".to_owned(),
            message: "429 without header".to_owned(),
        }),
        ShareCertStatus::Error { .. }
    ));

    // 2. Atomic 0600 write + O_NOFOLLOW + mode check + pruning.
    let status_path = dir.join("cert_status.json");
    let mut file = CertStatusFile::new();
    assert!(file.set_share(
        "App--MyPen.pens.example.",
        ShareCertStatus::Ready {
            issued_at_unix: 1_750_000_123,
        }
    ));
    assert!(file.set_share(
        "old--mypen.pens.example",
        ShareCertStatus::Minting {
            started_at_unix: 1_750_000_100,
        }
    ));
    assert!(file.set_share(
        "rl--mypen.pens.example",
        ShareCertStatus::rate_limited(1_750_000_999, "pen")
    ));
    assert!(file.set_share(
        "err--mypen.pens.example",
        ShareCertStatus::error("https://acme.example/order/secret")
    ));
    save_cert_status_file(&file, &status_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&status_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600, "cert_status.json must be written 0600");
    }

    let loaded = load_cert_status_file(&status_path).unwrap();
    assert_eq!(loaded.version, CERT_STATUS_FILE_VERSION);
    assert_eq!(
        loaded.shares.get("app--mypen.pens.example"),
        Some(&ShareCertStatus::Ready {
            issued_at_unix: 1_750_000_123
        })
    );
    assert_eq!(
        loaded.shares.get("rl--mypen.pens.example"),
        Some(&ShareCertStatus::RateLimited {
            retry_after_unix: 1_750_000_999,
            scope: "pen".to_owned(),
        })
    );
    assert_eq!(
        loaded.shares.get("err--mypen.pens.example"),
        Some(&ShareCertStatus::Error {
            message: CERT_STATUS_FALLBACK_ERROR_MESSAGE.to_owned(),
        })
    );

    // Prune deleted shares cleanly.
    let active: std::collections::HashSet<String> =
        ["app--mypen.pens.example".to_owned()].into_iter().collect();
    assert!(file.prune_to_active(&active));
    save_cert_status_file(&file, &status_path).unwrap();
    let pruned = load_cert_status_file(&status_path).unwrap();
    assert_eq!(pruned.shares.len(), 1);
    assert!(pruned.shares.contains_key("app--mypen.pens.example"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Symlink MUST fail closed on both read and write (O_NOFOLLOW).
        let link = dir.join("cert_status_link.json");
        std::os::unix::fs::symlink(&status_path, &link).unwrap();
        assert!(load_cert_status_file(&link).is_err());
        assert!(save_cert_status_file(&file, &link).is_err());

        // Unsafe permissions (0644) MUST fail closed on read.
        std::fs::set_permissions(&status_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_cert_status_file(&status_path).is_err());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hostd_config_validates_pen_slug_binding_and_round_trips_json() {
    use hogman_dag::{Ed25519SecretKey, PenSlugBinding, sign_pen_slug_binding};

    let key_hex = hex::encode([0x66u8; 32]);
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let mut cfg = base_test_config(&key_hex);
    let binding = sign_pen_slug_binding(&owner_sk, cfg.group_id, 1, "myfarm").unwrap();

    cfg.pen_slug_binding = Some(binding.clone());
    cfg.validate()
        .expect("valid pen_slug_binding matching group_id must pass HostdConfig::validate");

    // JSON round-trip preserves pen_slug_binding cleanly.
    let json_str = serde_json::to_string(&cfg).unwrap();
    let parsed: HostdConfig = serde_json::from_str(&json_str).unwrap();
    assert_eq!(parsed.pen_slug_binding, Some(binding.clone()));

    // Wrong group_id fails closed.
    let mut wrong_gid = cfg.clone();
    wrong_gid.pen_slug_binding.as_mut().unwrap().group_id = GroupId([0x99; 32]);
    assert!(wrong_gid.validate().is_err());

    // Zero owner_epoch fails closed.
    let mut zero_ep = cfg.clone();
    zero_ep.pen_slug_binding.as_mut().unwrap().owner_epoch = 0;
    assert!(zero_ep.validate().is_err());

    // Invalid pen_slug (newline / uppercase / empty) fails closed.
    for bad_slug in ["", "MYFARM", "bad\nslug", "bad--slug"] {
        let mut bad = cfg.clone();
        bad.pen_slug_binding.as_mut().unwrap().pen_slug = bad_slug.to_owned();
        assert!(
            bad.validate().is_err(),
            "invalid pen_slug {bad_slug:?} MUST fail HostdConfig::validate"
        );
    }

    // Truncated signature fails closed.
    let mut bad_sig = cfg.clone();
    bad_sig
        .pen_slug_binding
        .as_mut()
        .unwrap()
        .signature
        .truncate(32);
    assert!(bad_sig.validate().is_err());
    let _: PenSlugBinding = binding;
}

#[test]
fn hostd_config_validates_admission_voucher_and_round_trips_json() {
    use hogman_dag::{Ed25519SecretKey, GroupId, SignupAdmissionVoucher, sign_pen_slug_binding};

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let mut cfg = base_test_config(&"22".repeat(32));
    let gid = cfg.group_id;
    let binding = sign_pen_slug_binding(&owner_sk, gid, 1, "myfarm-k7m2").unwrap();
    let voucher = SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: gid.to_hex(),
        pen_slug: "myfarm-k7m2".to_owned(),
        tier: "free".to_owned(),
        issued_at: 1_750_000_000,
        expires_at: 1_750_000_900,
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        signature_hex: "cd".repeat(64),
    };

    cfg.pen_slug_binding = Some(binding);
    cfg.admission_voucher = Some(voucher.clone());
    cfg.validate()
        .expect("matching admission_voucher must pass HostdConfig::validate");

    // JSON round-trip preserves admission_voucher cleanly.
    let json_str = serde_json::to_string(&cfg).unwrap();
    let parsed: HostdConfig = serde_json::from_str(&json_str).unwrap();
    assert_eq!(parsed.admission_voucher, Some(voucher.clone()));

    // Mismatched group_id fails closed.
    let mut wrong_gid = cfg.clone();
    wrong_gid.admission_voucher.as_mut().unwrap().group_id = GroupId([0x99; 32]).to_hex();
    assert!(wrong_gid.validate().is_err());

    // Mismatched pen_slug vs pen_slug_binding fails closed.
    let mut wrong_slug = cfg.clone();
    wrong_slug.admission_voucher.as_mut().unwrap().pen_slug = "other-k7m2".to_owned();
    assert!(wrong_slug.validate().is_err());

    // Mismatched pen_slug vs inline share FQDN fails closed even when pen_slug_binding is None.
    let mut wrong_share_slug = cfg.clone();
    wrong_share_slug.pen_slug_binding = None;
    wrong_share_slug.shares.push(ShareConfig {
        fqdn: "app--other-k7m2.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    });
    assert!(wrong_share_slug.validate().is_err());

    // Structurally malformed voucher fails closed.
    let mut bad_tier = cfg;
    bad_tier.admission_voucher.as_mut().unwrap().tier = "invalid".to_owned();
    assert!(bad_tier.validate().is_err());
}

#[test]
fn static_folder_serde_defaults_preserve_legacy_download_only_and_support_trusted_site() {
    // Pre-v0.2.1 JSON omitting `download_only` MUST default to `download_only: true` and
    // `trusted_site: false` so upgraded shares keep their original sandboxed-download posture.
    let legacy_target: UpstreamTarget =
        serde_json::from_str(r#"{"kind": "static_folder", "root_dir": "/tmp/legacy"}"#)
            .expect("StaticFolder JSON with omitted booleans must deserialize");
    assert_eq!(
        legacy_target,
        UpstreamTarget::StaticFolder {
            root_dir: PathBuf::from("/tmp/legacy"),
            allow_directory_listing: true,
            download_only: true,
            trusted_site: false,
        }
    );

    // Explicit `download_only: false` round-trips and explicitly serializes `"download_only":false`.
    let site_target: UpstreamTarget = serde_json::from_str(
        r#"{"kind": "static_folder", "root_dir": "/tmp/site", "download_only": false}"#,
    )
    .expect("StaticFolder JSON with explicit download_only=false must deserialize");
    assert_eq!(
        site_target,
        UpstreamTarget::StaticFolder {
            root_dir: PathBuf::from("/tmp/site"),
            allow_directory_listing: true,
            download_only: false,
            trusted_site: false,
        }
    );
    let ser_site = serde_json::to_string(&site_target).unwrap();
    assert!(
        ser_site.contains("\"download_only\":false"),
        "download_only=false must serialize explicitly, got: {ser_site}"
    );
    assert!(
        !ser_site.contains("trusted_site"),
        "trusted_site=false should be omitted from JSON, got: {ser_site}"
    );

    // Explicit `trusted_site: true` requires `download_only: false`; conflicting combination fails closed.
    let trusted_target: UpstreamTarget = serde_json::from_str(
        r#"{"kind": "static_folder", "root_dir": "/tmp/trusted", "download_only": false, "trusted_site": true}"#,
    )
    .expect("StaticFolder JSON with download_only=false and trusted_site=true must deserialize");
    assert_eq!(
        trusted_target,
        UpstreamTarget::StaticFolder {
            root_dir: PathBuf::from("/tmp/trusted"),
            allow_directory_listing: true,
            download_only: false,
            trusted_site: true,
        }
    );
    assert!(validate_upstream_target(&trusted_target, &UpstreamPolicy::default()).is_ok());

    let conflict_target = UpstreamTarget::StaticFolder {
        root_dir: PathBuf::from("/tmp/conflict"),
        allow_directory_listing: true,
        download_only: true,
        trusted_site: true,
    };
    assert!(
        validate_upstream_target(&conflict_target, &UpstreamPolicy::default()).is_err(),
        "download_only && trusted_site must fail validation"
    );

    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hogman-hostd-folder-defaults-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let dir_json = serde_json::to_string(&dir).unwrap();

    let shares_json = format!(
        r#"{{"version": 1, "pen_slug": "mypen", "shares": [
            {{"slug": "legacy", "kind": "folder", "root_dir": {dir_json}}},
            {{"slug": "site", "kind": "folder", "root_dir": {dir_json}, "download_only": false}},
            {{"slug": "trusted", "kind": "folder", "root_dir": {dir_json}, "download_only": false, "trusted_site": true}}
        ]}}"#
    );
    let parsed: LocalSharesFile = serde_json::from_str(&shares_json)
        .expect("LocalSharesFile JSON with legacy and v0.2.1 folder entries must deserialize");
    assert!(parsed.shares[0].allow_directory_listing);
    assert!(
        parsed.shares[0].download_only,
        "legacy entry without download_only must default to true"
    );
    assert!(!parsed.shares[0].trusted_site);

    assert!(parsed.shares[1].allow_directory_listing);
    assert!(!parsed.shares[1].download_only);
    assert!(!parsed.shares[1].trusted_site);

    assert!(parsed.shares[2].allow_directory_listing);
    assert!(!parsed.shares[2].download_only);
    assert!(parsed.shares[2].trusted_site);

    let serialized_site = serde_json::to_string(&parsed.shares[1]).unwrap();
    assert!(
        serialized_site.contains("\"download_only\":false"),
        "LocalShareSpec with download_only=false must serialize explicitly, got: {serialized_site}"
    );
    assert!(!serialized_site.contains("trusted_site"));

    #[cfg(any(unix, windows))]
    {
        let configs = parsed
            .to_share_configs("pens.example", &TargetValidationPolicy::default())
            .expect("to_share_configs must succeed");
        assert!(matches!(
            configs[0].target,
            UpstreamTarget::StaticFolder {
                allow_directory_listing: true,
                download_only: true,
                trusted_site: false,
                ..
            }
        ));
        assert!(matches!(
            configs[1].target,
            UpstreamTarget::StaticFolder {
                allow_directory_listing: true,
                download_only: false,
                trusted_site: false,
                ..
            }
        ));
        assert!(matches!(
            configs[2].target,
            UpstreamTarget::StaticFolder {
                allow_directory_listing: true,
                download_only: false,
                trusted_site: true,
                ..
            }
        ));
    }
    #[cfg(not(any(unix, windows)))]
    {
        let err = parsed
            .to_share_configs("pens.example", &TargetValidationPolicy::default())
            .expect_err("folder shares must fail closed on unsupported platforms");
        assert!(
            err.to_string().contains("not supported"),
            "unexpected unsupported-platform folder error: {err}"
        );
    }

    // Conflicting `download_only: true` + `trusted_site: true` in LocalShareSpec fails closed.
    let bad_spec = LocalShareSpec::folder("bad", &dir, true)
        .with_download_only(true)
        .with_trusted_site(true);
    assert!(
        bad_spec
            .to_share_config(
                Some("mypen"),
                "pens.example",
                &TargetValidationPolicy::default()
            )
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_share_spec_and_share_config_direct_only_roundtrip_and_game_rejection() {
    let dir = std::env::temp_dir().join(format!(
        "hm-direct-only-cfg-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Default direct_only is false and omitted during serialization; legacy JSON without
    //    direct_only deserializes as false.
    let legacy_json = r#"{
        "version": 1,
        "pen_slug": "mypen",
        "shares": [
            {
                "slug": "app",
                "kind": "web",
                "upstream_url": "http://127.0.0.1:8080"
            },
            {
                "slug": "movies",
                "kind": "web",
                "upstream_url": "http://127.0.0.1:8096",
                "direct_only": true
            }
        ]
    }"#;
    let parsed: LocalSharesFile = serde_json::from_str(legacy_json).unwrap();
    assert!(!parsed.shares[0].direct_only);
    assert!(parsed.shares[1].direct_only);

    let default_ser = serde_json::to_string(&parsed.shares[0]).unwrap();
    assert!(
        !default_ser.contains("direct_only"),
        "default direct_only=false should skip serialization: {default_ser}"
    );
    let direct_ser = serde_json::to_string(&parsed.shares[1]).unwrap();
    assert!(
        direct_ser.contains("\"direct_only\":true"),
        "direct_only=true must serialize explicitly: {direct_ser}"
    );

    let cfgs = parsed
        .to_share_configs("pens.example", &TargetValidationPolicy::default())
        .unwrap();
    assert!(!cfgs[0].direct_only);
    assert!(cfgs[1].direct_only);

    // 2. Folder share with direct_only=true succeeds on Unix.
    #[cfg(unix)]
    {
        let folder_spec = LocalShareSpec::folder("drops", &dir, true).with_direct_only(true);
        let folder_cfg = folder_spec
            .to_share_config(
                Some("mypen"),
                "pens.example",
                &TargetValidationPolicy::default(),
            )
            .unwrap();
        assert!(folder_cfg.direct_only);
    }

    // 3. Game share with direct_only=true fails closed in BOTH LocalShareSpec and ShareConfig!
    let bad_game_spec =
        LocalShareSpec::game("mcsrv", "tcp", "127.0.0.1:25565").with_direct_only(true);
    let err = bad_game_spec
        .to_share_config(
            Some("mypen"),
            "pens.example",
            &TargetValidationPolicy::default(),
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("game shares are already direct-only"),
        "unexpected LocalShareSpec game+direct_only error: {err}"
    );

    let bad_game_cfg = ShareConfig {
        fqdn: "mcsrv--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Game {
            protocol: GameProtocol::Tcp,
            target: "127.0.0.1:25565".parse().unwrap(),
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: true,
        forwarded_headers: true,
    };
    let err2 = bad_game_cfg
        .validate("pens.example", &UpstreamPolicy::default())
        .unwrap_err();
    assert!(
        err2.to_string().contains("game shares are already direct-only"),
        "unexpected ShareConfig game+direct_only error: {err2}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forwarded_headers_serde_roundtrip_and_fail_closed_on_folder_and_game() {
    let dir = std::env::temp_dir().join(format!(
        "hm-fwd-hdr-cfg-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let folder_root = dir.join("drops");
    std::fs::create_dir_all(&folder_root).unwrap();

    // 1. ShareConfig defaults to forwarded_headers = true and omits it when true.
    let web_cfg = ShareConfig {
        fqdn: "app--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    let web_cfg_json = serde_json::to_string(&web_cfg).unwrap();
    assert!(
        !web_cfg_json.contains("forwarded_headers"),
        "ShareConfig with default forwarded_headers=true must omit key: {web_cfg_json}"
    );
    let legacy_decoded: ShareConfig = serde_json::from_str(&web_cfg_json).unwrap();
    assert!(legacy_decoded.forwarded_headers);

    let mut opt_out_cfg = web_cfg.clone();
    opt_out_cfg.forwarded_headers = false;
    let opt_out_json = serde_json::to_string(&opt_out_cfg).unwrap();
    assert!(opt_out_json.contains("\"forwarded_headers\":false"));
    let opt_out_decoded: ShareConfig = serde_json::from_str(&opt_out_json).unwrap();
    assert!(!opt_out_decoded.forwarded_headers);

    // Existing Folder & Game ShareConfigs deserialize forwarded_headers=true and still validate!
    let folder_cfg = ShareConfig {
        fqdn: "files--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::StaticFolder {
            root_dir: folder_root.clone(),
            allow_directory_listing: true,
            download_only: false,
            trusted_site: false,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    folder_cfg
        .validate("pens.example", &UpstreamPolicy::default())
        .expect("Folder ShareConfig with default forwarded_headers=true must remain valid");

    let game_cfg = ShareConfig {
        fqdn: "mcsrv--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Game {
            protocol: GameProtocol::Tcp,
            target: "127.0.0.1:25565".parse().unwrap(),
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    game_cfg
        .validate("pens.example", &UpstreamPolicy::default())
        .expect("Game ShareConfig with default forwarded_headers=true must remain valid");

    // 2. LocalShareSpec Web: default omits forwarded_headers; with_forwarded_headers(false) stores Some(false).
    let default_web = LocalShareSpec::web("app", "http://127.0.0.1:8080");
    assert_eq!(default_web.forwarded_headers, None);
    let default_web_json = serde_json::to_string(&default_web).unwrap();
    assert!(
        !default_web_json.contains("forwarded_headers"),
        "default Web LocalShareSpec must stay byte-identical and omit forwarded_headers"
    );
    let converted_default = default_web
        .to_share_config(Some("mypen"), "pens.example", &TargetValidationPolicy::default())
        .unwrap();
    assert!(converted_default.forwarded_headers);

    let reenabled_web = LocalShareSpec::web("app", "http://127.0.0.1:8080")
        .with_forwarded_headers(false)
        .with_forwarded_headers(true);
    assert_eq!(reenabled_web.forwarded_headers, None);

    let opt_out_web = LocalShareSpec::web("app", "http://127.0.0.1:8080").with_forwarded_headers(false);
    assert_eq!(opt_out_web.forwarded_headers, Some(false));
    let opt_out_web_json = serde_json::to_string(&opt_out_web).unwrap();
    assert!(opt_out_web_json.contains("\"forwarded_headers\":false"));
    let round_tripped_web: LocalShareSpec = serde_json::from_str(&opt_out_web_json).unwrap();
    assert_eq!(round_tripped_web.forwarded_headers, Some(false));
    let converted_opt_out = round_tripped_web
        .to_share_config(Some("mypen"), "pens.example", &TargetValidationPolicy::default())
        .unwrap();
    assert!(!converted_opt_out.forwarded_headers);

    // Explicit Some(true) from hand-edited JSON on Web also succeeds cleanly.
    let mut explicit_true_web = LocalShareSpec::web("app", "http://127.0.0.1:8080");
    explicit_true_web.forwarded_headers = Some(true);
    let explicit_true_json = serde_json::to_string(&explicit_true_web).unwrap();
    let parsed_true: LocalShareSpec = serde_json::from_str(&explicit_true_json).unwrap();
    assert_eq!(parsed_true.forwarded_headers, Some(true));
    assert!(
        parsed_true
            .to_share_config(Some("mypen"), "pens.example", &TargetValidationPolicy::default())
            .unwrap()
            .forwarded_headers
    );

    // 3. Folder and Game LocalShareSpec fail closed if forwarded_headers is Some(true) OR Some(false).
    for val in [true, false] {
        let mut bad_folder = LocalShareSpec::folder("files", &folder_root, true);
        bad_folder.forwarded_headers = Some(val);
        let err = bad_folder
            .to_share_config(Some("mypen"), "pens.example", &TargetValidationPolicy::default())
            .unwrap_err();
        assert!(
            err.to_string().contains("forwarded_headers is only valid on web shares"),
            "folder with forwarded_headers={val} error: {err}"
        );

        let mut bad_game = LocalShareSpec::game("mcsrv", "tcp", "127.0.0.1:25565");
        bad_game.forwarded_headers = Some(val);
        let err = bad_game
            .to_share_config(Some("mypen"), "pens.example", &TargetValidationPolicy::default())
            .unwrap_err();
        assert!(
            err.to_string().contains("forwarded_headers is only valid on web shares"),
            "game with forwarded_headers={val} error: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
