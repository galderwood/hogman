use std::net::{IpAddr, Ipv4Addr};

use clap::Parser;
use hogman_registry::api::{
    DEFAULT_MAX_PUBLIC_CONNECTIONS, DEFAULT_MAX_SSE_GLOBAL, DEFAULT_MAX_SSE_PER_CALLER,
    DEFAULT_MAX_SSE_PER_PEN,
};
use hogman_registry::ensure_crypto_provider;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};

use crate::config::{
    Cli, MAX_TOKEN_FILE_BYTES, build_ns1_target, load_genesis_admission_token,
    parse_relay_targets, read_secret_file, validate_public_authority, validate_public_limits,
};
#[cfg(unix)]
use crate::config::{current_uid, validate_secret_file_metadata};

#[test]
fn relay_mtls_cli_flags_build_pinned_tls13_client_config_and_fail_closed() {
    ensure_crypto_provider();
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-reg-main-mtls-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![1, 2, 3, 4]);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "relay-test-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut issuer_params = CertificateParams::default();
    issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    issuer_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![1, 2, 3, 4]);
    let mut issuer_dn = DistinguishedName::new();
    issuer_dn.push(DnType::CommonName, "relay-test-ca");
    issuer_params.distinguished_name = issuer_dn;
    let issuer = Issuer::new(issuer_params, ca_key);

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut srv_params = CertificateParams::default();
    srv_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let srv_pin_hex = hogman_registry::sha256_hex(srv_cert.der().as_ref());

    let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut cli_params = CertificateParams::default();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    let ca_path = tmp_dir.join("ca.pem");
    let cert_path = tmp_dir.join("client.pem");
    let key_path = tmp_dir.join("client.key");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&cert_path, cli_cert.pem()).unwrap();
    std::fs::write(&key_path, cli_key.serialize_pem()).unwrap();

    // 1. Valid https relay target + all 4 --relay-mtls-* flags builds real TLS 1.3 ClientConfig.
    let cli = Cli::try_parse_from([
        "hogman-registry",
        "--public-authority",
        "registry.example",
        "--fleet-relay-url",
        "https://relay-1.example",
        "--relay-target",
        "https://relay-1.example|https://127.0.0.1:9443|secret-tok",
        "--relay-mtls-cert",
        cert_path.to_str().unwrap(),
        "--relay-mtls-key",
        key_path.to_str().unwrap(),
        "--relay-ca",
        ca_path.to_str().unwrap(),
        "--relay-pin",
        &srv_pin_hex,
    ])
    .unwrap();
    let targets = parse_relay_targets(&cli).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].relay_url, "https://relay-1.example");
    assert_eq!(targets[0].admin_base_url, "https://127.0.0.1:9443");
    assert_eq!(targets[0].bearer_token.as_deref(), Some("secret-tok"));
    assert!(
        targets[0].tls_config.is_some(),
        "https relay target must carry real pinned TLS 1.3 ClientConfig"
    );

    // 2. https relay target WITHOUT --relay-mtls-* flags MUST fail closed.
    let cli_missing = Cli::try_parse_from([
        "hogman-registry",
        "--public-authority",
        "registry.example",
        "--fleet-relay-url",
        "https://relay-1.example",
        "--relay-target",
        "https://relay-1.example|https://127.0.0.1:9443|secret-tok",
    ])
    .unwrap();
    assert!(parse_relay_targets(&cli_missing).is_err());

    // 3. Partial --relay-mtls-* flags (missing --relay-pin) MUST fail closed.
    let cli_partial = Cli::try_parse_from([
        "hogman-registry",
        "--public-authority",
        "registry.example",
        "--fleet-relay-url",
        "https://relay-1.example",
        "--relay-target",
        "https://relay-1.example|https://127.0.0.1:9443",
        "--relay-mtls-cert",
        cert_path.to_str().unwrap(),
        "--relay-mtls-key",
        key_path.to_str().unwrap(),
        "--relay-ca",
        ca_path.to_str().unwrap(),
    ])
    .unwrap();
    assert!(parse_relay_targets(&cli_partial).is_err());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn swinherd_4322_12_and_4324_cli_hardening_loopback_http_and_token_files() {
    use std::fs::File;
    use std::io::Write;

    // 0. --public-authority is REQUIRED on CLI startup (#4324).
    assert!(
        Cli::try_parse_from([
            "hogman-registry",
            "--fleet-relay-url",
            "https://relay-1.example",
        ])
        .is_err(),
        "missing --public-authority must fail closed"
    );
    assert!(validate_public_authority("").is_err());
    assert!(validate_public_authority("   ").is_err());
    assert_eq!(
        validate_public_authority("Registry.Example:443").unwrap(),
        "registry.example"
    );

    // 0b. max_sse_global MUST be strictly less than max_public_connections (#4324).
    assert!(
        validate_public_limits(
            DEFAULT_MAX_PUBLIC_CONNECTIONS,
            DEFAULT_MAX_SSE_GLOBAL,
            DEFAULT_MAX_SSE_PER_PEN,
            DEFAULT_MAX_SSE_PER_CALLER,
        )
        .is_ok()
    );
    assert_eq!(DEFAULT_MAX_SSE_GLOBAL, 512);
    assert_eq!(DEFAULT_MAX_SSE_PER_CALLER, 8);
    assert!(validate_public_limits(512, 512, 64, 8).is_err());
    assert!(validate_public_limits(512, 600, 64, 8).is_err());
    assert!(validate_public_limits(2048, 512, 0, 8).is_err());
    assert!(validate_public_limits(2048, 512, 64, 0).is_err());

    // 1. Plaintext http:// relay target & ns1 revoke URL refused by default.
    let cli_http_relay = Cli::try_parse_from([
        "hogman-registry",
        "--public-authority",
        "registry.example",
        "--fleet-relay-url",
        "https://relay-1.example",
        "--relay-target",
        "https://relay-1.example|http://127.0.0.1:9090",
    ])
    .unwrap();
    assert!(!cli_http_relay.allow_insecure_http);
    assert!(parse_relay_targets(&cli_http_relay).is_err());

    let cli_http_ns1 = Cli::try_parse_from([
        "hogman-registry",
        "--public-authority",
        "registry.example",
        "--fleet-relay-url",
        "https://relay-1.example",
        "--ns1-revoke-url",
        "http://127.0.0.1:9091",
    ])
    .unwrap();
    assert!(build_ns1_target(&cli_http_ns1).is_err());

    // 2. Explicit --allow-insecure-http permits loopback plaintext http:// targets (127.0.0.1, ::1, localhost)...
    for (relay_http, ns1_http) in [
        ("http://127.0.0.1:9090", "http://127.0.0.1:9091"),
        ("http://[::1]:9090", "http://[::1]:9091"),
        ("http://localhost:9090", "http://localhost:9091"),
    ] {
        let cli_http_opt_in = Cli::try_parse_from([
            "hogman-registry",
            "--public-authority",
            "registry.example",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--relay-target",
            &format!("https://relay-1.example|{relay_http}"),
            "--ns1-revoke-url",
            ns1_http,
            "--allow-insecure-http",
        ])
        .unwrap();
        let targets = parse_relay_targets(&cli_http_opt_in).unwrap();
        assert_eq!(targets.len(), 1);
        assert!(targets[0].allow_insecure_http);
        let ns1 = build_ns1_target(&cli_http_opt_in).unwrap().unwrap();
        assert!(ns1.allow_insecure_http);
    }

    // 2b. ...and REJECTS non-loopback plaintext http:// targets even with --allow-insecure-http (#4324)!
    for bad_http in [
        "http://10.0.0.5:9090",
        "http://relay.example:9090",
        "http://0.0.0.0:9090",
        "http://127.0.0.2:9090",
    ] {
        let cli_non_loopback_relay = Cli::try_parse_from([
            "hogman-registry",
            "--public-authority",
            "registry.example",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--relay-target",
            &format!("https://relay-1.example|{bad_http}"),
            "--allow-insecure-http",
        ])
        .unwrap();
        assert!(
            parse_relay_targets(&cli_non_loopback_relay).is_err(),
            "non-loopback relay target {bad_http} must fail closed"
        );

        let cli_non_loopback_ns1 = Cli::try_parse_from([
            "hogman-registry",
            "--public-authority",
            "registry.example",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--ns1-revoke-url",
            bad_http,
            "--allow-insecure-http",
        ])
        .unwrap();
        assert!(
            build_ns1_target(&cli_non_loopback_ns1).is_err(),
            "non-loopback ns1 URL {bad_http} must fail closed"
        );
    }

    // 3. Token file validation (0600/0400 + exact <=4096 accepted; >4096/0644/0700/symlink/wrong-uid/empty/both rejected).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-reg-token-files-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let acl_path = tmp_dir.join("acl.token");
    let gen_path = tmp_dir.join("genesis.token");
    let empty_path = tmp_dir.join("empty.token");
    let exact_path = tmp_dir.join("exact-4096.token");
    let oversize_path = tmp_dir.join("oversize-4097.token");
    {
        let mut f = File::create(&acl_path).unwrap();
        writeln!(f, "acl-secret-from-file").unwrap();
        let mut g = File::create(&gen_path).unwrap();
        writeln!(g, "genesis-secret-from-file").unwrap();
        let mut e = File::create(&empty_path).unwrap();
        writeln!(e, "   ").unwrap();
        let mut ex = File::create(&exact_path).unwrap();
        ex.write_all("a".repeat(MAX_TOKEN_FILE_BYTES).as_bytes())
            .unwrap();
        let mut ov = File::create(&oversize_path).unwrap();
        ov.write_all("b".repeat(MAX_TOKEN_FILE_BYTES + 1).as_bytes())
            .unwrap();
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // Insecure 0644 / 0700 must be rejected.
        std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_secret_file(&acl_path, "ACL bearer token").is_err());
        std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_secret_file(&acl_path, "ACL bearer token").is_err());

        // Exact 4096 bytes succeeds; 4097 bytes MUST fail closed (never silently truncate; #4324)!
        std::fs::set_permissions(&exact_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&oversize_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let exact_loaded = read_secret_file(&exact_path, "ACL bearer token").unwrap();
        assert_eq!(exact_loaded.len(), MAX_TOKEN_FILE_BYTES);
        let over_err = read_secret_file(&oversize_path, "ACL bearer token")
            .expect_err("4097-byte token file must fail closed instead of truncating");
        assert!(
            over_err.to_string().contains("exceeds maximum size"),
            "unexpected oversize error: {over_err}"
        );

        // Symlink pointing to 0600 file must be rejected atomically via O_NOFOLLOW.
        std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&gen_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        std::fs::set_permissions(&empty_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link_path = tmp_dir.join("acl-link.token");
        std::os::unix::fs::symlink(&acl_path, &link_path).unwrap();
        let link_err = read_secret_file(&link_path, "ACL bearer token")
            .expect_err("symlink must be rejected via O_NOFOLLOW");
        assert!(
            link_err.to_string().contains("O_NOFOLLOW"),
            "unexpected symlink error: {link_err}"
        );
        assert!(read_secret_file(&empty_path, "ACL bearer token").is_err());

        // UID ownership mismatch must fail closed.
        let my_uid = current_uid().expect("current_uid should succeed");
        assert!(
            validate_secret_file_metadata(&acl_path, "ACL bearer token", true, 0o600, my_uid, my_uid)
                .is_ok()
        );
        assert!(
            validate_secret_file_metadata(
                &acl_path,
                "ACL bearer token",
                true,
                0o600,
                my_uid.wrapping_add(1),
                my_uid,
            )
            .is_err()
        );

        // 0600 ACL token file applied to --relay-target cleanly.
        let cli_file = Cli::try_parse_from([
            "hogman-registry",
            "--public-authority",
            "registry.example",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--relay-target",
            "https://relay-1.example|http://127.0.0.1:9090",
            "--acl-bearer-token-file",
            acl_path.to_str().unwrap(),
            "--genesis-admission-token-file",
            gen_path.to_str().unwrap(),
            "--allow-insecure-http",
        ])
        .unwrap();
        let t = parse_relay_targets(&cli_file).unwrap();
        assert_eq!(t[0].bearer_token.as_deref(), Some("acl-secret-from-file"));
        assert_eq!(
            load_genesis_admission_token(
                cli_file.genesis_admission_token.as_deref(),
                cli_file.genesis_admission_token_file.as_deref(),
            )
            .unwrap()
            .as_deref(),
            Some("genesis-secret-from-file")
        );

        // Mutually exclusive: inline bearer + --acl-bearer-token-file rejected!
        let cli_both_acl = Cli::try_parse_from([
            "hogman-registry",
            "--public-authority",
            "registry.example",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--relay-target",
            "https://relay-1.example|http://127.0.0.1:9090|inline-tok",
            "--acl-bearer-token-file",
            acl_path.to_str().unwrap(),
            "--allow-insecure-http",
        ])
        .unwrap();
        assert!(parse_relay_targets(&cli_both_acl).is_err());

        // Mutually exclusive: --genesis-admission-token + --genesis-admission-token-file rejected!
        assert!(load_genesis_admission_token(Some("inline-gen"), Some(&gen_path)).is_err());
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
