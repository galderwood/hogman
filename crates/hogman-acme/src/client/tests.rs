use std::sync::Arc;

use instant_acme::Problem;

use super::*;
use crate::Result;

fn mk_problem(status: Option<u16>, ty: Option<&str>, detail: Option<&str>) -> Problem {
    Problem {
        r#type: ty.map(str::to_owned),
        detail: detail.map(str::to_owned),
        status,
        subproblems: vec![],
    }
}

#[test]
fn failover_policy_only_allows_429_5xx_and_outages() {
    // 429 rate limit -> YES failover
    let rl = classify_acme_problem(mk_problem(
        Some(429),
        Some("urn:ietf:params:acme:error:rateLimited"),
        Some("too many certificates for registered domain"),
    ));
    assert!(should_failover_to_fallback(&rl));

    // 503 server error -> YES failover
    let s503 = classify_acme_problem(mk_problem(
        Some(503),
        Some("urn:ietf:params:acme:error:serverInternal"),
        Some("service temporarily overloaded"),
    ));
    assert!(should_failover_to_fallback(&s503));

    // Transport outage -> YES failover
    assert!(should_failover_to_fallback(&AcmeError::CaUnavailable {
        status: None,
        retry_after_unix: None,
        message: "connection refused".into(),
    }));

    // ns1 budget rate limit (429) -> NO failover
    assert!(!should_failover_to_fallback(&AcmeError::RateLimited {
        retry_after_unix: Some(1_750_000_900),
        scope: "pen".into(),
        message: "ns1 returned HTTP 429".into(),
    }));

    // Duplicate-cert 429 -> NO failover
    let dup = classify_acme_problem(mk_problem(
        Some(429),
        Some("urn:ietf:params:acme:error:rateLimited"),
        Some("too many certificates already issued for exact set of identifiers"),
    ));
    assert!(!should_failover_to_fallback(&dup));

    // Too many failed authorizations 429 -> NO failover
    let failed_auth = classify_acme_problem(mk_problem(
        Some(429),
        Some("urn:ietf:params:acme:error:rateLimited"),
        Some("too many failed authorizations recently"),
    ));
    assert!(!should_failover_to_fallback(&failed_auth));

    // Malformed / R-LDH / rejectedIdentifier / DNS / unauthorized -> NEVER failover
    for (status, ty, detail) in [
        (
            Some(400),
            "urn:ietf:params:acme:error:malformed",
            "malformed order",
        ),
        (
            Some(400),
            "urn:ietf:params:acme:error:rejectedIdentifier",
            "policy forbids issuing for name",
        ),
        (
            Some(400),
            "urn:ietf:params:acme:error:dns",
            "DNS problem: NXDOMAIN looking up TXT",
        ),
        (
            Some(403),
            "urn:ietf:params:acme:error:unauthorized",
            "incorrect TXT record",
        ),
    ] {
        let err = classify_acme_problem(mk_problem(status, Some(ty), Some(detail)));
        assert!(
            !should_failover_to_fallback(&err),
            "must NOT fail over on {ty}"
        );
    }

    // DNS client error -> NEVER failover
    assert!(!should_failover_to_fallback(&AcmeError::DnsChallenge(
        "ns1 returned HTTP 429".into()
    )));
}

struct DummyDnsClient;

impl crate::ns1::Dns01Client for DummyDnsClient {
    fn present_txt<'a>(
        &'a self,
        _challenge_fqdn: &'a str,
        _value: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn delete_txt<'a>(
        &'a self,
        _challenge_fqdn: &'a str,
        _value: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn request_gts_eab<'a>(
        &'a self,
        _challenge_fqdn: Option<&'a str>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<crate::ns1::GtsEabCredentials>> + Send + 'a>,
    > {
        Box::pin(async { Err(AcmeError::Protocol("unused".into())) })
    }
}

#[tokio::test]
async fn check_ari_renewal_acquires_fqdn_lock_before_reading_or_updating_meta() {
    let nonce = hex::encode(crate::ns1::random_bytes(6).unwrap());
    let dir = std::env::temp_dir().join(format!("hogman-acme-ari-lock-{nonce}"));
    let mut cfg = AcmeConfig::new("hogmanpens.example", &dir);
    cfg.primary_ca_url = "https://acme.example/directory".into();
    cfg.fallback_ca_url = None;

    let mgr = CertManager::new(cfg, Arc::new(DummyDnsClient)).unwrap();
    let fqdn = "app--pen.hogmanpens.example";

    // Hold the per-FQDN lock externally; check_ari_renewal must fail closed with
    // Storage error instead of locklessly reading/overwriting meta.json.
    let held_lock = mgr.storage().try_lock(fqdn).unwrap();
    let err = mgr.check_ari_renewal(fqdn).await.unwrap_err();
    assert!(
        matches!(err, AcmeError::Storage(_)),
        "expected Storage lock contention error, got {err:?}"
    );
    drop(held_lock);

    // Once the lock is released, check_ari_renewal succeeds cleanly.
    let decision = mgr.check_ari_renewal(fqdn).await.unwrap();
    assert!(matches!(decision, RenewalDecision::RenewNow { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cert_manager_rejects_plaintext_http_urls_by_default_and_allows_explicit_opt_in() {
    let nonce = hex::encode(crate::ns1::random_bytes(6).unwrap());
    let dir = std::env::temp_dir().join(format!("hogman-acme-http-gate-{nonce}"));

    // 1. Default AcmeConfig has allow_insecure_http == false and refuses http:// primary CA.
    let mut primary_http = AcmeConfig::new("hogmanpens.example", &dir);
    assert!(!primary_http.allow_insecure_http);
    primary_http.primary_ca_url = "http://127.0.0.1:14000/dir".into();
    primary_http.fallback_ca_url = None;
    assert!(matches!(
        CertManager::new(primary_http, Arc::new(DummyDnsClient)),
        Err(AcmeError::Protocol(_))
    ));

    // 2. Default also refuses http:// fallback CA even when primary is https://.
    let mut fallback_http = AcmeConfig::new("hogmanpens.example", &dir);
    fallback_http.primary_ca_url = "https://acme.example/directory".into();
    fallback_http.fallback_ca_url = Some("http://127.0.0.1:14001/dir".into());
    assert!(matches!(
        CertManager::new(fallback_http, Arc::new(DummyDnsClient)),
        Err(AcmeError::Protocol(_))
    ));

    // 3. Explicit allow_insecure_http = true permits http:// for test/dev harnesses...
    let mut opt_in = AcmeConfig::new("hogmanpens.example", &dir);
    opt_in.primary_ca_url = "http://127.0.0.1:14000/dir".into();
    opt_in.fallback_ca_url = Some("http://127.0.0.1:14001/dir".into());
    opt_in.allow_insecure_http = true;
    assert!(CertManager::new(opt_in, Arc::new(DummyDnsClient)).is_ok());

    // 4. ...while still rejecting embedded credentials and non-HTTP(S) schemes.
    let mut creds_url = AcmeConfig::new("hogmanpens.example", &dir);
    creds_url.primary_ca_url = "http://user:pass@127.0.0.1:14000/dir".into();
    creds_url.fallback_ca_url = None;
    creds_url.allow_insecure_http = true;
    assert!(matches!(
        CertManager::new(creds_url, Arc::new(DummyDnsClient)),
        Err(AcmeError::Protocol(_))
    ));

    let mut ftp_url = AcmeConfig::new("hogmanpens.example", &dir);
    ftp_url.primary_ca_url = "ftp://127.0.0.1:14000/dir".into();
    ftp_url.fallback_ca_url = None;
    ftp_url.allow_insecure_http = true;
    assert!(matches!(
        CertManager::new(ftp_url, Arc::new(DummyDnsClient)),
        Err(AcmeError::Protocol(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn custom_root_pem_in_memory_and_safe_path_loading_fail_closed() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};

    let nonce = hex::encode(crate::ns1::random_bytes(6).unwrap());
    let dir = std::env::temp_dir().join(format!("hogman-acme-root-pem-{nonce}"));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Generate a valid self-signed test root CA certificate PEM.
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let valid_pem_bytes = ca_cert.pem().into_bytes();

    // 1. Valid in-memory custom_root_pem succeeds with custom_root_pem_path = None (no disk read!).
    let mut ok_mem = AcmeConfig::new("hogmanpens.example", dir.join("s1"));
    ok_mem.custom_root_pem = Some(valid_pem_bytes.clone());
    ok_mem.custom_root_pem_path = None;
    let mgr = CertManager::new(ok_mem, Arc::new(DummyDnsClient))
        .expect("valid in-memory custom_root_pem must succeed");
    // Even if custom_root_pem_path is None, account_builder() succeeds using the in-memory PEM
    // via a private 0600 ephemeral file in storage_dir and cleans up the ephemeral file on drop!
    let _builder = mgr
        .account_builder()
        .expect("account_builder must succeed from in-memory custom_root_pem");
    let leftover_ephemeral: Vec<_> = std::fs::read_dir(mgr.storage().root_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".custom-root-")
        })
        .collect();
    assert!(
        leftover_ephemeral.is_empty(),
        "ephemeral custom-root PEM file must be unlinked immediately on drop"
    );

    // 2. In-memory empty, garbage, and > 1 MiB PEMs MUST fail closed.
    for bad in [
        Vec::new(),
        b"not a pem certificate".to_vec(),
        vec![b'A'; (crate::storage::MAX_CUSTOM_ROOT_PEM_BYTES as usize) + 1],
    ] {
        let mut bad_cfg = AcmeConfig::new("hogmanpens.example", dir.join("s-bad"));
        bad_cfg.custom_root_pem = Some(bad);
        assert!(
            matches!(
                CertManager::new(bad_cfg, Arc::new(DummyDnsClient)),
                Err(AcmeError::Protocol(_))
            ),
            "invalid in-memory custom_root_pem must fail closed"
        );
    }

    // 3. Fallback custom_root_pem_path (when custom_root_pem is None) reads safely once and
    //    rejects directories, empty files, oversized (> 1 MiB) files, and Unix symlinks!
    let valid_path = dir.join("ca.pem");
    std::fs::write(&valid_path, &valid_pem_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut ok_path = AcmeConfig::new("hogmanpens.example", dir.join("s2"));
    ok_path.custom_root_pem_path = Some(valid_path.clone());
    let mgr_from_path = CertManager::new(ok_path, Arc::new(DummyDnsClient))
        .expect("valid regular custom_root_pem_path must succeed");
    // Delete the original file on disk; account_builder() MUST STILL succeed without re-opening!
    std::fs::remove_file(&valid_path).unwrap();
    let _builder2 = mgr_from_path
        .account_builder()
        .expect("account_builder must NOT re-open custom_root_pem_path after CertManager::new");

    let mut dir_cfg = AcmeConfig::new("hogmanpens.example", dir.join("s3"));
    dir_cfg.custom_root_pem_path = Some(dir.clone());
    assert!(CertManager::new(dir_cfg, Arc::new(DummyDnsClient)).is_err());

    let empty_path = dir.join("empty.pem");
    std::fs::write(&empty_path, b"").unwrap();
    let mut empty_cfg = AcmeConfig::new("hogmanpens.example", dir.join("s4"));
    empty_cfg.custom_root_pem_path = Some(empty_path);
    assert!(CertManager::new(empty_cfg, Arc::new(DummyDnsClient)).is_err());

    let big_path = dir.join("oversized.pem");
    std::fs::write(
        &big_path,
        vec![b'X'; (crate::storage::MAX_CUSTOM_ROOT_PEM_BYTES as usize) + 1],
    )
    .unwrap();
    let mut big_cfg = AcmeConfig::new("hogmanpens.example", dir.join("s5"));
    big_cfg.custom_root_pem_path = Some(big_path);
    assert!(CertManager::new(big_cfg, Arc::new(DummyDnsClient)).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let target_path = dir.join("target-ca.pem");
        std::fs::write(&target_path, &valid_pem_bytes).unwrap();
        std::fs::set_permissions(&target_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link_path = dir.join("symlink-ca.pem");
        std::os::unix::fs::symlink(&target_path, &link_path).unwrap();
        let mut link_cfg = AcmeConfig::new("hogmanpens.example", dir.join("s6"));
        link_cfg.custom_root_pem_path = Some(link_path);
        assert!(
            CertManager::new(link_cfg, Arc::new(DummyDnsClient)).is_err(),
            "symlink custom_root_pem_path MUST fail closed via O_NOFOLLOW"
        );

        // Group/world-writable custom_root_pem_path or parent MUST fail closed (A1).
        let gw_path = dir.join("gw-ca.pem");
        std::fs::write(&gw_path, &valid_pem_bytes).unwrap();
        std::fs::set_permissions(&gw_path, std::fs::Permissions::from_mode(0o664)).unwrap();
        let mut gw_cfg = AcmeConfig::new("hogmanpens.example", dir.join("s7"));
        gw_cfg.custom_root_pem_path = Some(gw_path);
        assert!(
            CertManager::new(gw_cfg, Arc::new(DummyDnsClient)).is_err(),
            "group-writable custom_root_pem_path MUST fail closed"
        );

        let unsafe_dir = dir.join("unsafe-parent");
        std::fs::create_dir_all(&unsafe_dir).unwrap();
        let nested_pem = unsafe_dir.join("ca.pem");
        std::fs::write(&nested_pem, &valid_pem_bytes).unwrap();
        std::fs::set_permissions(&nested_pem, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let mut parent_cfg = AcmeConfig::new("hogmanpens.example", dir.join("s8"));
        parent_cfg.custom_root_pem_path = Some(nested_pem);
        assert!(
            CertManager::new(parent_cfg, Arc::new(DummyDnsClient)).is_err(),
            "custom_root_pem_path under world-writable parent MUST fail closed"
        );
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}
