use std::net::SocketAddr;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::Ordering;

use hogman_dag::{EntryHash, GroupId, SubPenId};
use url::Url;

#[cfg(unix)]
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
    };
    assert!(root_ok.validate("pens.example", &policy).is_ok());

    // Mismatch: RootPen scope on a 3-part Sub-Pen FQDN must fail.
    let mismatch = ShareConfig {
        fqdn: "app--team--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: root_ok.target.clone(),
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    };
    assert!(mismatch.validate("pens.example", &policy).is_err());

    // Matching SubPen scope passes.
    let subpen_ok = ShareConfig {
        fqdn: "app--team--mypen.pens.example".to_owned(),
        scope: ShareScope::SubPen {
            subpen_id: SubPenId([7u8; 16]),
            subpen_slug: "team".to_owned(),
        },
        target: root_ok.target.clone(),
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    };
    assert!(subpen_ok.validate("pens.example", &policy).is_ok());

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
    };
    assert!(imds_target.validate("pens.example", &policy).is_err());

    // Production multi-label pen apex `p.hogpen.network` validates root & sub-pen shares
    // and rejects multi-label prefixes before `.p.hogpen.network`.
    let prod_root = ShareConfig {
        fqdn: "share--pen.p.hogpen.network".to_owned(),
        scope: ShareScope::RootPen,
        target: root_ok.target.clone(),
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    };
    assert!(prod_root.validate(crate::DEFAULT_PEN_APEX, &policy).is_ok());

    let prod_sub = ShareConfig {
        fqdn: "share--subpen--pen.p.hogpen.network".to_owned(),
        scope: ShareScope::SubPen {
            subpen_id: SubPenId([9u8; 16]),
            subpen_slug: "subpen".to_owned(),
        },
        target: root_ok.target.clone(),
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    };
    assert!(prod_sub.validate(crate::DEFAULT_PEN_APEX, &policy).is_ok());

    let prod_multilabel = ShareConfig {
        fqdn: "a.share--pen.p.hogpen.network".to_owned(),
        scope: ShareScope::RootPen,
        target: root_ok.target,
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    };
    assert!(prod_multilabel.validate(crate::DEFAULT_PEN_APEX, &policy).is_err());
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
            assert_eq!(peer_cred_policy.expected_uid, Some(crate::sidecar::SIDECAR_UID));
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
        22u16, 445, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200,
        11211, 27017,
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
        max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
        max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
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
        bad_reg.registry_watch.as_mut().unwrap().registry_url =
            Url::parse(non_loopback).unwrap();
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
    std::fs::write(&oversized_key, "a".repeat((MAX_HOSTD_KEY_FILE_BYTES as usize) + 1)).unwrap();
    std::fs::set_permissions(&oversized_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_private_secret_file(&oversized_key, MAX_HOSTD_KEY_FILE_BYTES).is_err());

    // Directory path must fail closed (not a regular file).
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(read_private_secret_file(&dir, MAX_HOSTD_CONFIG_FILE_BYTES).is_err());

    // Restore writable mode on key_path before cleanup.
    let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    let _ = std::fs::remove_dir_all(&dir);
}
