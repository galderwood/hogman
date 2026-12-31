use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use hogman_dag::{EntryHash, GroupId};
use url::Url;

use super::secret_io::CONFIG_TMP_NONCE;
use super::*;
use crate::HostdError;
use crate::ssrf::UpstreamPolicy;
use crate::unix_sock::UnixPeerCredPolicy;

#[test]
fn validates_share_fqdn_and_scope_consistency() {
    let policy = UpstreamPolicy::default();

    let root_ok = ShareConfig {
        fqdn: "app--mypen.pens.example".to_owned(),
        target: UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
        },
        direct_only: false,
    };
    assert!(root_ok.validate("pens.example", &policy).is_ok());

    // 3-part FQDN must fail.
    let mismatch = ShareConfig {
        fqdn: "app--team--mypen.pens.example".to_owned(),
        target: root_ok.target.clone(),
        direct_only: false,
    };
    assert!(mismatch.validate("pens.example", &policy).is_err());

    // IMDS target in config is rejected immediately.
    let imds_target = ShareConfig {
        fqdn: "app--mypen.pens.example".to_owned(),
        target: UpstreamTarget::Http {
            url: Url::parse("http://169.254.169.254/latest/meta-data/").unwrap(),
        },
        direct_only: false,
    };
    assert!(imds_target.validate("pens.example", &policy).is_err());

    // Production multi-label pen apex `p.hogpen.network` validates pen shares
    // and rejects multi-label prefixes before `.p.hogpen.network`.
    let prod_root = ShareConfig {
        fqdn: "share--pen.p.hogpen.network".to_owned(),
        target: root_ok.target.clone(),
        direct_only: false,
    };
    assert!(prod_root.validate(crate::DEFAULT_PEN_APEX, &policy).is_ok());

    let prod_multilabel = ShareConfig {
        fqdn: "a.share--pen.p.hogpen.network".to_owned(),
        target: root_ok.target,
        direct_only: false,
    };
    assert!(
        prod_multilabel
            .validate(crate::DEFAULT_PEN_APEX, &policy)
            .is_err()
    );
}

#[test]
fn unix_socket_peer_cred_policy_requires_explicit_uid_and_rejects_none_none() {
    let policy = UpstreamPolicy::default();

    // Omitting `peer_cred_policy` in JSON fails deserialization (no hardcoded sidecar UID default).
    let omitted_json = r#"{
        "kind": "unix_socket",
        "path": "/run/hogman-in/app.sock"
    }"#;
    assert!(serde_json::from_str::<UpstreamTarget>(omitted_json).is_err());

    // Explicit exact_uid policy deserializes and passes validation.
    let explicit_json = r#"{
        "kind": "unix_socket",
        "path": "/run/hogman-in/app.sock",
        "peer_cred_policy": {
            "expected_uid": 1000,
            "allowed_gid": null
        }
    }"#;
    let target_ok: UpstreamTarget = serde_json::from_str(explicit_json).unwrap();
    match &target_ok {
        UpstreamTarget::UnixSocket {
            peer_cred_policy, ..
        } => {
            assert_eq!(*peer_cred_policy, UnixPeerCredPolicy::exact_uid(1000));
        }
        other => panic!("expected UnixSocket, got {other:?}"),
    }
    assert!(validate_upstream_target(&target_ok, &policy).is_ok());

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
    let default_policy = TargetValidationPolicy::default();
    assert!(default_policy.allow_lan);
    let loopback_policy = TargetValidationPolicy {
        allow_lan: false,
        ..Default::default()
    };

    // Privileged ports (< 1024) must be rejected.
    for port in [0u16, 1, 22, 80, 443, 1023] {
        assert!(
            validate_game_target("tcp_udp", &format!("127.0.0.1:{port}"), &default_policy).is_err(),
            "privileged/zero game port {port} must be rejected"
        );
    }

    // V1 D-92 sensitive service denylist ports must be rejected.
    for port in [
        22u16, 445, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211,
        27017,
    ] {
        assert!(
            validate_game_target("tcp_udp", &format!("127.0.0.1:{port}"), &default_policy).is_err(),
            "D-92 denylisted game port {port} must be rejected"
        );
    }

    // Standard game ports on loopback must succeed under default policy.
    for port in [25565u16, 7777, 2456, 27015] {
        assert!(
            validate_game_target("tcp_udp", &format!("127.0.0.1:{port}"), &default_policy).is_ok(),
            "game port {port} on 127.0.0.1 must succeed"
        );
    }

    // LAN game targets are rejected when allow_lan = false
    // and permitted under default_policy (allow_lan = true).
    assert!(validate_game_target("udp", "192.168.1.20:2456", &loopback_policy).is_err());
    assert!(validate_game_target("udp", "192.168.1.20:2456", &default_policy).is_ok());

    // parse_spki_sha256_pin accepts optional case-insensitive "sha256:" prefix.
    let hex64 = "ab".repeat(32);
    assert_eq!(parse_spki_sha256_pin(&hex64).unwrap(), [0xAB; 32]);
    assert_eq!(
        parse_spki_sha256_pin(&format!("sha256:{hex64}")).unwrap(),
        [0xAB; 32]
    );
    assert_eq!(
        parse_spki_sha256_pin(&format!("SHA256:{hex64}")).unwrap(),
        [0xAB; 32]
    );
    assert!(parse_spki_sha256_pin("sha256:short").is_err());
}

fn base_test_config() -> HostdConfig {
    let owner_pk = hogman_dag::Ed25519SecretKey::from_bytes([0x55u8; 32]).public_key();
    HostdConfig {
        group_id: GroupId([0x11; 32]),
        pen_slug: "mypen".to_owned(),
        pen_apex: "pens.example".to_owned(),
        pinned_genesis_hash: Some(EntryHash([0xAA; 32])),
        pinned_pk_owner: Some(owner_pk),
        min_owner_epoch: 1,
        allowed_relay_urls: vec![Url::parse("https://relay.example").unwrap()],
        allow_relay_disabled: false,
        allow_insecure_http: false,
        bind_addrs: Vec::new(),
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        cert_status_file: None,
        max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
        max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    }
}

#[test]
fn mandatory_genesis_pin_and_min_owner_epoch_fail_closed() {
    let base = base_test_config();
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
    let mut cfg = base_test_config();
    assert!(cfg.validate().is_ok());

    // http:// relay rejected by default.
    cfg.allowed_relay_urls = vec![Url::parse("http://127.0.0.1:3340").unwrap()];
    assert!(cfg.validate().is_err());

    // Explicit opt-in permits loopback http:// (127.0.0.1, ::1, localhost) for local tests.
    cfg.allow_insecure_http = true;
    assert!(cfg.validate().is_ok());
    cfg.allowed_relay_urls = vec![
        Url::parse("http://127.0.0.1:3340").unwrap(),
        Url::parse("http://[::1]:3340").unwrap(),
        Url::parse("http://localhost:3340").unwrap(),
    ];
    assert!(cfg.validate().is_ok());

    // Non-loopback http:// MUST STILL be rejected even when allow_insecure_http=true (#4324)!
    for non_loopback in [
        "http://registry.example.com",
        "http://192.168.1.10:8080",
        "http://10.0.0.5:8080",
        "http://0.0.0.0:8080",
        "http://localhost.example.com:8080",
    ] {
        let mut bad_relay = base_test_config();
        bad_relay.allow_insecure_http = true;
        bad_relay.allowed_relay_urls = vec![Url::parse(non_loopback).unwrap()];
        assert!(
            bad_relay.validate().is_err(),
            "non-loopback relay {non_loopback} MUST be rejected even with allow_insecure_http=true"
        );
    }
}

#[test]
fn validates_acme_hostd_config_https_storage_contact_timing_and_custom_pem() {
    let mut base = base_test_config();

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
        ("tcp", StreamProto::Tcp),
        ("udp", StreamProto::Udp),
        ("tcp_udp", StreamProto::TcpUdp),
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
        assert!(crate::folder::ConfinedFolderServer::open(&real_dir).is_ok());
    }
    #[cfg(not(any(unix, windows)))]
    {
        assert!(validate_folder_target(&real_dir, &policy).is_err());
        assert!(crate::folder::ConfinedFolderServer::open(&real_dir).is_err());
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
            crate::folder::ConfinedFolderServer::open(&link_root).is_err(),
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
            crate::folder::ConfinedFolderServer::open(&junction_root).is_err(),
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
    let hostd_acme = hostd_state.join("acme");
    let hostd_shares_dir = hostd_state.join("shares");
    let hostd_cert_dir = hostd_state.join("certs");
    let hostd_acme_child = hostd_acme.join("inner");
    let safe_share = base.join("public-share");

    for dir in [
        &fake_home,
        &home_hogman,
        &home_ssh,
        &home_media_photos,
        &dot_secret_child,
        &hostd_acme_child,
        &hostd_shares_dir,
        &hostd_cert_dir,
        &safe_share,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let mut cfg = base_test_config();
    cfg.acme_storage_dir = Some(hostd_acme.clone());
    cfg.shares_file = Some(hostd_shares_dir.join("shares.json"));
    cfg.cert_status_file = Some(hostd_cert_dir.join("cert_status.json"));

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

    // 5. Directories equal to, inside, or containing any HostdConfig ACME/shares/cert dir MUST fail closed.
    for forbidden_target in [
        &hostd_state,      // ancestor containing acme/shares/certs
        &base,             // ancestor containing hostd_state
        &hostd_acme,       // acme_storage_dir itself
        &hostd_acme_child, // inside acme_storage_dir
        &hostd_shares_dir, // shares_file parent
        &hostd_cert_dir,   // cert_status_file parent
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
    let hostd_acme = hostd_state.join("acme");
    let hostd_shares_dir = hostd_state.join("shares");
    let hostd_cert_dir = hostd_state.join("certs");
    let safe_share = base.join("public-share");

    for dir in [
        &fake_home,
        &home_downloads,
        &home_ssh,
        &hostd_acme,
        &hostd_shares_dir,
        &hostd_cert_dir,
        &safe_share,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let mut cfg = base_test_config();
    cfg.acme_storage_dir = Some(hostd_acme.clone());
    cfg.shares_file = Some(hostd_shares_dir.join("shares.json"));
    cfg.cert_status_file = Some(hostd_cert_dir.join("cert_status.json"));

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
        &hostd_acme,
        &hostd_shares_dir,
        &hostd_cert_dir,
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
fn local_shares_file_enforces_0600_o_nofollow_symlink_and_size_caps() {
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

    // 2. Round-trip save (0600) + load + to_share_configs for Web and Folder (v2).
    let mut file = LocalSharesFile::empty(Some("mypen".to_owned()));
    file.upsert_share(LocalShareSpec::web("app", "http://127.0.0.1:8080"));
    file.upsert_share(LocalShareSpec::folder("docs", &folder_root));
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
    assert_eq!(configs.len(), 2);
    assert_eq!(configs[0].fqdn, "app--mypen.pens.example");
    assert_eq!(configs[1].fqdn, "docs--mypen.pens.example");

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

    // 7. Lossless v1 upgrades cleanly, un-migratable v1 fails closed with LegacySchemaVersion,
    //    unsupported future version fails closed with Config, and duplicate FQDN fails closed!
    let lossless_v1 = dir.join("lossless-v1.json");
    write_strict_owner_file(
        &lossless_v1,
        br#"{"version": 1, "shares": []}"#,
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    let upgraded_empty = LocalSharesFile::load_from_file(&lossless_v1).unwrap();
    assert_eq!(upgraded_empty.version, LOCAL_SHARES_FILE_VERSION);
    assert!(upgraded_empty.shares.is_empty());

    let legacy_game = dir.join("legacy-game-v1.json");
    write_strict_owner_file(
        &legacy_game,
        br#"{"version": 1, "pen_slug": "mypen", "shares": [{"slug": "mcsrv", "kind": "game", "game_proto": "tcp", "backend_addr": "127.0.0.1:25565"}]}"#,
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    let v1_err = LocalSharesFile::load_from_file(&legacy_game).unwrap_err();
    assert!(
        matches!(v1_err, HostdError::LegacySchemaVersion(_)),
        "un-migratable v1 shares.json must return HostdError::LegacySchemaVersion, got: {v1_err:?}"
    );
    assert!(
        v1_err.to_string().contains("version 1")
            && v1_err.to_string().contains("hogman apply")
            && v1_err.to_string().contains("mcsrv")
            && !v1_err.to_string().contains("hogman share"),
        "v1 game share must fail closed with actionable migration hint, got: {v1_err}"
    );

    let future_ver = dir.join("future-ver.json");
    write_strict_owner_file(
        &future_ver,
        br#"{"version": 99, "shares": []}"#,
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    let future_err = LocalSharesFile::load_from_file(&future_ver).unwrap_err();
    assert!(
        matches!(future_err, HostdError::Config(_)),
        "future schema version must return HostdError::Config (not LegacySchemaVersion), got: {future_err:?}"
    );

    let dup_file = LocalSharesFile::new(
        Some("mypen".to_owned()),
        vec![
            LocalShareSpec::web("app", "http://127.0.0.1:8080"),
            LocalShareSpec::web("app", "http://127.0.0.1:8081"),
        ],
    );
    assert!(dup_file.to_share_configs("pens.example", &policy).is_err());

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
fn hostd_config_validates_pen_slug_binding() {
    use hogman_dag::{Ed25519SecretKey, PenSlugBinding, sign_pen_slug_binding};

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let mut cfg = base_test_config();
    let binding = sign_pen_slug_binding(&owner_sk, cfg.group_id, 1, "myfarm").unwrap();

    cfg.pen_slug_binding = Some(binding.clone());
    cfg.validate()
        .expect("valid pen_slug_binding matching group_id must pass HostdConfig::validate");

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
fn hostd_config_validates_admission_voucher() {
    use hogman_dag::{Ed25519SecretKey, GroupId, SignupAdmissionVoucher, sign_pen_slug_binding};

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let mut cfg = base_test_config();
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
    cfg.admission_voucher = Some(voucher);
    cfg.validate()
        .expect("matching admission_voucher must pass HostdConfig::validate");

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
        target: UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
        },
        direct_only: false,
    });
    assert!(wrong_share_slug.validate().is_err());

    // Structurally malformed voucher fails closed.
    let mut bad_tier = cfg;
    bad_tier.admission_voucher.as_mut().unwrap().tier = "invalid".to_owned();
    assert!(bad_tier.validate().is_err());
}

#[test]
fn static_folder_serde_defaults_preserve_legacy_download_only_and_support_trusted_site() {
    // v0.2.15 slim StaticFolder contains only `root_dir` (opinionated safe-browsing mode).
    let folder_target: UpstreamTarget =
        serde_json::from_str(r#"{"kind": "static_folder", "root_dir": "/tmp/site"}"#)
            .expect("slim StaticFolder JSON must deserialize");
    assert_eq!(
        folder_target,
        UpstreamTarget::StaticFolder {
            root_dir: PathBuf::from("/tmp/site"),
        }
    );
    assert!(validate_upstream_target(&folder_target, &UpstreamPolicy::default()).is_ok());

    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hogman-hostd-folder-defaults-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let dir_json = serde_json::to_string(&dir).unwrap();

    // v2 shares.json accepts slim folder entry and rejects removed v1 folder flags fail-closed.
    let shares_json = format!(
        r#"{{"version": 2, "pen_slug": "mypen", "shares": [
            {{"slug": "site", "kind": "folder", "root_dir": {dir_json}}}
        ]}}"#
    );
    let parsed: LocalSharesFile = serde_json::from_str(&shares_json)
        .expect("v2 LocalSharesFile folder entry must deserialize");
    assert_eq!(parsed.shares.len(), 1);
    assert_eq!(parsed.shares[0].kind, LocalShareKind::Folder);

    for removed_flag in [
        r#""download_only": true"#,
        r#""trusted_site": true"#,
        r#""allow_directory_listing": false"#,
    ] {
        let bad_json = format!(
            r#"{{"version": 2, "pen_slug": "mypen", "shares": [
                {{"slug": "site", "kind": "folder", "root_dir": {dir_json}, {removed_flag}}}
            ]}}"#
        );
        assert!(
            serde_json::from_str::<LocalSharesFile>(&bad_json).is_err(),
            "removed v1 folder flag {removed_flag} must be rejected in v2 shares.json"
        );
    }

    #[cfg(any(unix, windows))]
    {
        let configs = parsed
            .to_share_configs("pens.example", &TargetValidationPolicy::default())
            .expect("to_share_configs must succeed");
        assert!(matches!(
            configs[0].target,
            UpstreamTarget::StaticFolder { .. }
        ));
    }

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

    // 1. Default direct_only is false and omitted during serialization.
    let v2_json = r#"{
        "version": 2,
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
    let parsed: LocalSharesFile = serde_json::from_str(v2_json).unwrap();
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
        let folder_spec = LocalShareSpec::folder("drops", &dir).with_direct_only(true);
        let folder_cfg = folder_spec
            .to_share_config(
                Some("mypen"),
                "pens.example",
                &TargetValidationPolicy::default(),
            )
            .unwrap();
        assert!(folder_cfg.direct_only);
    }

    // 3. Game share kind is retired from shares.json v2 and rejected fail-closed.
    let retired_game_json = r#"{
        "version": 2,
        "pen_slug": "mypen",
        "shares": [
            {
                "slug": "mcsrv",
                "kind": "game",
                "game_proto": "tcp",
                "backend_addr": "127.0.0.1:25565"
            }
        ]
    }"#;
    assert!(serde_json::from_str::<LocalSharesFile>(retired_game_json).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forwarded_headers_serde_roundtrip_and_fail_closed_on_folder_and_game() {
    // v0.2.15 slim ShareConfig / LocalShareSpec always apply opinionated web defaults
    // (always-on X-Forwarded-Proto/Host, always-strip Set-Cookie, loopback/UDS-only identity)
    // and reject removed v1 web knobs in shares.json v2 fail-closed.
    let pin = format!("sha256:{}", "ab".repeat(32));
    let https_spec = LocalShareSpec::web("secure", "https://127.0.0.1:8443")
        .with_tls_pin(Some(pin.clone()));
    let https_cfg = https_spec
        .to_share_config(
            Some("mypen"),
            "pens.example",
            &TargetValidationPolicy::default(),
        )
        .unwrap();
    assert_eq!(
        https_cfg.target,
        UpstreamTarget::Https {
            url: Url::parse("https://127.0.0.1:8443").unwrap(),
            tls_pin: Some(pin.clone()),
        }
    );

    // http:// share with tls_pin fails closed.
    let bad_http = LocalShareSpec::web("plain", "http://127.0.0.1:8080").with_tls_pin(Some(pin));
    assert!(
        bad_http
            .to_share_config(
                Some("mypen"),
                "pens.example",
                &TargetValidationPolicy::default(),
            )
            .is_err()
    );

    // Removed v1 web fields in v2 shares.json fail closed (deny_unknown_fields).
    for removed in [
        r#""forwarded_headers": false"#,
        r#""set_cookie_guard": "reject""#,
        r#""identity_headers": {"enabled": true}"#,
        r#""upstream_host": "example.local""#,
        r#""upstream_ca_pem": "/tmp/ca.pem""#,
        r#""upstream_cert_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#,
        r#""upstream_server_name": "example.local""#,
    ] {
        let raw = format!(
            r#"{{"version": 2, "pen_slug": "mypen", "shares": [
                {{"slug": "app", "kind": "web", "upstream_url": "http://127.0.0.1:8080", {removed}}}
            ]}}"#
        );
        assert!(
            serde_json::from_str::<LocalSharesFile>(&raw).is_err(),
            "removed v1 web field {removed} must be rejected in v2 shares.json"
        );
    }
}

#[test]
fn v1_shares_file_lossless_upgrade_web_tls_pin_and_standard_folder_saves_as_v2() {
    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hogman-hostd-v1-shares-ok-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let folder_root = dir.join("public-docs");
    std::fs::create_dir_all(&folder_root).unwrap();

    let pin = format!("sha256:{}", "ab".repeat(32));
    let folder_root_json = serde_json::to_string(&folder_root).unwrap();
    // Exact v0.2.14 serialized shapes for web, HTTPS web with upstream_cert_sha256,
    // loopback web with identity_headers.enabled=true, and standard folder share.
    let v1_json = format!(
        r#"{{
            "version": 1,
            "pen_slug": "mypen",
            "shares": [
                {{
                    "slug": "app",
                    "fqdn": "app--mypen.pens.example",
                    "kind": "web",
                    "upstream_url": "http://127.0.0.1:8080",
                    "allow_directory_listing": false,
                    "download_only": false,
                    "identity_headers": {{"enabled": false}},
                    "set_cookie_guard": "strip"
                }},
                {{
                    "slug": "secure",
                    "kind": "web",
                    "upstream_url": "https://127.0.0.1:8443",
                    "upstream_cert_sha256": "{pin}",
                    "allow_directory_listing": false,
                    "download_only": false,
                    "identity_headers": {{"enabled": true}},
                    "set_cookie_guard": "strip",
                    "direct_only": true,
                    "forwarded_headers": true
                }},
                {{
                    "slug": "lanweb",
                    "kind": "web",
                    "upstream_url": "http://192.168.1.40:8080",
                    "allow_directory_listing": false,
                    "download_only": false,
                    "identity_headers": {{"enabled": false}},
                    "set_cookie_guard": "strip"
                }},
                {{
                    "slug": "docs",
                    "fqdn": "docs--mypen.pens.example",
                    "kind": "folder",
                    "root_dir": {folder_root_json},
                    "allow_directory_listing": true,
                    "download_only": false,
                    "trusted_site": false,
                    "identity_headers": {{"enabled": false}},
                    "set_cookie_guard": "strip",
                    "direct_only": true
                }}
            ]
        }}"#
    );

    let shares_path = dir.join("shares.json");
    write_strict_owner_file(
        &shares_path,
        v1_json.as_bytes(),
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();

    let (loaded, source_ver) =
        LocalSharesFile::load_from_file_optional_with_source_version(&shares_path)
            .unwrap()
            .expect("shares.json must exist");
    assert_eq!(source_ver, 1);
    assert_eq!(loaded.version, LOCAL_SHARES_FILE_VERSION);
    assert_eq!(loaded.pen_slug.as_deref(), Some("mypen"));
    assert_eq!(loaded.shares.len(), 4);

    assert_eq!(loaded.shares[0].slug, "app");
    assert_eq!(loaded.shares[0].kind, LocalShareKind::Web);
    assert_eq!(loaded.shares[0].fqdn.as_deref(), Some("app--mypen.pens.example"));
    assert_eq!(loaded.shares[0].upstream_url.as_deref(), Some("http://127.0.0.1:8080"));
    assert_eq!(loaded.shares[0].tls_pin, None);
    assert!(!loaded.shares[0].direct_only);

    assert_eq!(loaded.shares[1].slug, "secure");
    assert_eq!(loaded.shares[1].kind, LocalShareKind::Web);
    assert_eq!(loaded.shares[1].tls_pin.as_deref(), Some(pin.as_str()));
    assert!(loaded.shares[1].direct_only);

    assert_eq!(loaded.shares[2].slug, "lanweb");
    assert_eq!(loaded.shares[2].kind, LocalShareKind::Web);
    assert_eq!(loaded.shares[2].upstream_url.as_deref(), Some("http://192.168.1.40:8080"));

    assert_eq!(loaded.shares[3].slug, "docs");
    assert_eq!(loaded.shares[3].kind, LocalShareKind::Folder);
    assert_eq!(loaded.shares[3].root_dir.as_deref(), Some(folder_root.as_path()));
    assert!(loaded.shares[3].direct_only);

    let policy = TargetValidationPolicy::default();
    let configs = loaded.to_share_configs("pens.example", &policy).unwrap();
    assert_eq!(configs.len(), 4);

    // Saving always persists v2 with zero v1 fields left on disk, AND preserves a 0600
    // `<path>.v1.bak` backup of the exact original v1 bytes (`I-181`).
    let backup_path = legacy_v1_backup_path(&shares_path).unwrap();
    assert!(!backup_path.exists());
    loaded.save_to_file(&shares_path).unwrap();

    assert!(backup_path.exists(), "expected shares.json.v1.bak to be created");
    assert_eq!(
        std::fs::read_to_string(&backup_path).unwrap(),
        v1_json,
        "shares.json.v1.bak must preserve exact original v1 bytes"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bak_mode = std::fs::symlink_metadata(&backup_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(bak_mode, 0o600, "shares.json.v1.bak must have mode 0600");
    }

    let saved_raw = std::fs::read_to_string(&shares_path).unwrap();
    assert!(saved_raw.contains("\"version\": 2"));
    assert!(!saved_raw.contains("upstream_cert_sha256"));
    assert!(!saved_raw.contains("allow_directory_listing"));
    assert!(!saved_raw.contains("download_only"));
    assert!(saved_raw.contains("\"tls_pin\""));

    let (reloaded, reloaded_ver) =
        LocalSharesFile::load_from_file_optional_with_source_version(&shares_path)
            .unwrap()
            .expect("saved v2 shares.json must exist");
    assert_eq!(reloaded_ver, LOCAL_SHARES_FILE_VERSION);
    assert_eq!(reloaded, loaded);

    // Pre-existing valid .v1.bak is NEVER overwritten even if another v1 file is later upgraded.
    let second_v1 = r#"{"version": 1, "pen_slug": "mypen", "shares": []}"#;
    write_strict_owner_file(&shares_path, second_v1.as_bytes(), MAX_LOCAL_SHARES_FILE_BYTES)
        .unwrap();
    loaded.save_to_file(&shares_path).unwrap();
    assert_eq!(
        std::fs::read_to_string(&backup_path).unwrap(),
        v1_json,
        "existing shares.json.v1.bak must never be overwritten"
    );

    // Pre-existing symlink (regular OR dangling) at `<path>.v1.bak` MUST fail closed WITHOUT
    // modifying `shares.json` or following the symlink target (`I-181`).
    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "DO_NOT_OVERWRITE").unwrap();
        for (label, target) in [
            ("regular symlink", victim.clone()),
            ("dangling symlink", dir.join("does-not-exist.txt")),
        ] {
            std::fs::remove_file(&backup_path).unwrap();
            write_strict_owner_file(&shares_path, second_v1.as_bytes(), MAX_LOCAL_SHARES_FILE_BYTES)
                .unwrap();
            std::os::unix::fs::symlink(&target, &backup_path).unwrap();
            let err = loaded
                .save_to_file(&shares_path)
                .expect_err("symlink at .v1.bak must fail closed");
            assert!(
                matches!(err, HostdError::Config(_)) && err.to_string().contains("symlink"),
                "{label}: expected symlink rejection, got {err:?}"
            );
            assert_eq!(
                std::fs::read_to_string(&shares_path).unwrap(),
                second_v1,
                "{label}: shares.json must remain untouched when .v1.bak is a symlink"
            );
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "DO_NOT_OVERWRITE");
        }
        std::fs::remove_file(&backup_path).unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v1_shares_file_fails_closed_with_legacy_schema_version_for_unmigratable_options() {
    let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hogman-hostd-v1-shares-fail-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let folder_root_json = serde_json::to_string(&dir).unwrap();

    let legacy_cases: Vec<(&str, &str, String)> = vec![
        (
            "game share",
            "mcsrv",
            r#"{"version":1,"pen_slug":"mypen","shares":[{"slug":"mcsrv","kind":"game","game_proto":"tcp","backend_addr":"127.0.0.1:25565"}]}"#.to_owned(),
        ),
        (
            "web upstream_ca_pem",
            "app-ca",
            r#"{"version":1,"pen_slug":"mypen","shares":[{"slug":"app-ca","kind":"web","upstream_url":"https://127.0.0.1:8443","upstream_ca_pem":"/etc/ssl/ca.pem"}]}"#.to_owned(),
        ),
        (
            "web upstream_host",
            "app-host",
            r#"{"version":1,"pen_slug":"mypen","shares":[{"slug":"app-host","kind":"web","upstream_url":"http://127.0.0.1:8080","upstream_host":"internal.local"}]}"#.to_owned(),
        ),
        (
            "web upstream_server_name",
            "app-sni",
            r#"{"version":1,"pen_slug":"mypen","shares":[{"slug":"app-sni","kind":"web","upstream_url":"https://127.0.0.1:8443","upstream_server_name":"backend.local"}]}"#.to_owned(),
        ),
        (
            "web set_cookie_guard reject",
            "app-cookie",
            r#"{"version":1,"pen_slug":"mypen","shares":[{"slug":"app-cookie","kind":"web","upstream_url":"http://127.0.0.1:8080","set_cookie_guard":"reject"}]}"#.to_owned(),
        ),
        (
            "web forwarded_headers false",
            "app-fwd",
            r#"{"version":1,"pen_slug":"mypen","shares":[{"slug":"app-fwd","kind":"web","upstream_url":"http://127.0.0.1:8080","forwarded_headers":false}]}"#.to_owned(),
        ),
        (
            "web non-loopback identity_headers true",
            "app-lan-id",
            r#"{"version":1,"pen_slug":"mypen","shares":[{"slug":"app-lan-id","kind":"web","upstream_url":"http://192.168.1.50:8080","identity_headers":{"enabled":true}}]}"#.to_owned(),
        ),
        (
            "folder explicit download_only true",
            "drop-explicit",
            format!(
                r#"{{"version":1,"pen_slug":"mypen","shares":[{{"slug":"drop-explicit","kind":"folder","root_dir":{folder_root_json},"allow_directory_listing":true,"download_only":true}}]}}"#
            ),
        ),
        (
            "folder omitted download_only defaults true in v1",
            "drop-default",
            format!(
                r#"{{"version":1,"pen_slug":"mypen","shares":[{{"slug":"drop-default","kind":"folder","root_dir":{folder_root_json},"allow_directory_listing":true}}]}}"#
            ),
        ),
        (
            "folder trusted_site true",
            "site-trusted",
            format!(
                r#"{{"version":1,"pen_slug":"mypen","shares":[{{"slug":"site-trusted","kind":"folder","root_dir":{folder_root_json},"allow_directory_listing":true,"download_only":false,"trusted_site":true}}]}}"#
            ),
        ),
        (
            "folder allow_directory_listing false",
            "no-listing",
            format!(
                r#"{{"version":1,"pen_slug":"mypen","shares":[{{"slug":"no-listing","kind":"folder","root_dir":{folder_root_json},"allow_directory_listing":false,"download_only":false}}]}}"#
            ),
        ),
    ];

    for (idx, (label, slug, raw)) in legacy_cases.iter().enumerate() {
        let p = dir.join(format!("legacy-{idx}.json"));
        write_strict_owner_file(&p, raw.as_bytes(), MAX_LOCAL_SHARES_FILE_BYTES).unwrap();
        let err = LocalSharesFile::load_from_file(&p).unwrap_err();
        assert!(
            matches!(err, HostdError::LegacySchemaVersion(_)),
            "{label}: expected HostdError::LegacySchemaVersion, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("version 1")
                && msg.contains(slug)
                && msg.contains("hogman apply")
                && !msg.contains("hogman share"),
            "{label}: error must mention version 1, slug {slug:?}, and 'hogman apply' (never 'hogman share'), got: {msg}"
        );
        if *label == "game share" {
            assert!(
                msg.contains("hogman listen") && msg.contains("[pens.<slug>.listeners]"),
                "game share error must instruct moving to hogman listen / [pens.<slug>.listeners], got: {msg}"
            );
        }
    }

    // Corrupt JSON, unknown v1 field, invalid enum value, cross-kind corruption, and future
    // version MUST return HostdError::Config (NEVER LegacySchemaVersion).
    for (idx, raw) in [
        "{not json",
        r#"{"version":1,"shares":[],"unexpected":true}"#,
        r#"{"version":1,"shares":[{"slug":"app","kind":"web","upstream_url":"http://127.0.0.1:8080","bogus":1}]}"#,
        r#"{"version":1,"shares":[{"slug":"app","kind":"web","upstream_url":"http://127.0.0.1:8080","set_cookie_guard":"bogus"}]}"#,
        r#"{"version":1,"shares":[{"slug":"app","kind":"web","upstream_url":"http://127.0.0.1:8080","root_dir":"/tmp"}]}"#,
        r#"{"version":99,"shares":[]}"#,
    ]
    .iter()
    .enumerate()
    {
        let p = dir.join(format!("corrupt-{idx}.json"));
        write_strict_owner_file(&p, raw.as_bytes(), MAX_LOCAL_SHARES_FILE_BYTES).unwrap();
        let err = LocalSharesFile::load_from_file(&p).unwrap_err();
        assert!(
            matches!(err, HostdError::Config(_)),
            "corrupt/unknown case {idx} ({raw}) must return HostdError::Config, got {err:?}"
        );
    }

    // Bad mode (0644) and symlink on a legacy v1 game file MUST return HostdError::Config (NEVER LegacySchemaVersion).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let game_path = dir.join("legacy-0.json");
        std::fs::set_permissions(&game_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mode_err = LocalSharesFile::load_from_file(&game_path).unwrap_err();
        assert!(
            matches!(mode_err, HostdError::Config(_)),
            "0644 v1 file must return HostdError::Config, got {mode_err:?}"
        );
        std::fs::set_permissions(&game_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let link_path = dir.join("legacy-0-link.json");
        std::os::unix::fs::symlink(&game_path, &link_path).unwrap();
        let link_err = LocalSharesFile::load_from_file(&link_path).unwrap_err();
        assert!(
            matches!(link_err, HostdError::Config(_)),
            "symlinked v1 file must return HostdError::Config, got {link_err:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
