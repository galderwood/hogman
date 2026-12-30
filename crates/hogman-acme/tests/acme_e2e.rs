//! End-to-end HTTPS integration tests for `hogman-acme` against real local TLS
//! mock ACME v2 (LE + GTS) and mock `ns1` servers.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use hogman_acme::ari::{fetch_directory_info, fetch_renewal_info};
use hogman_acme::test_support::{
    AcmeOrderBehavior, MockAcmeStack, MockHttpResp, MockNs1Server, TestPki, read_http_request,
    spawn_https_server, write_http_response,
};
use hogman_acme::{
    AcmeConfig, AcmeError, AcmeProvider, CertManager, Dns01Client, Ed25519HostSigner,
    HostKeySigner, LockMode, MAX_JSON_RESPONSE_BYTES, Ns1ClientConfig, Ns1HttpClient,
    RenewalDecision,
};
use instant_acme::RetryPolicy;
use rustls::ServerConfig;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const TEST_APEX: &str = "hogmanpens.example";
const TEST_GROUP_ID: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const TEST_SIGNER_PUBKEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TEST_GRANT_ID: &str = "0123456789abcdef0123456789abcdef";

#[allow(clippy::too_many_arguments)]
fn build_test_manager(
    pki: &TestPki,
    storage_dir: PathBuf,
    le_url: &str,
    gts_url: Option<&str>,
    ns1_url: &str,
    signer: Arc<Ed25519HostSigner>,
    clock_val: Arc<AtomicI64>,
    lock_mode: LockMode,
) -> CertManager {
    let c1 = Arc::clone(&clock_val);
    let c2 = Arc::clone(&clock_val);
    let dns_client = Arc::new(
        Ns1HttpClient::new(Ns1ClientConfig {
            base_url: ns1_url.to_owned(),
            pen_apex: TEST_APEX.to_owned(),
            group_id: TEST_GROUP_ID.to_owned(),
            signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
            grant_id: TEST_GRANT_ID.to_owned(),
            pen_slug_binding: None,
            admission_voucher: None,
            host_signer: signer,
            custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
            request_timeout: Duration::from_secs(5),
            clock: Some(Arc::new(move || c1.load(Ordering::SeqCst))),
        })
        .unwrap(),
    );

    let mut cfg = AcmeConfig::new(TEST_APEX, storage_dir);
    cfg.primary_ca_url = le_url.to_owned();
    cfg.fallback_ca_url = gts_url.map(str::to_owned);
    cfg.custom_root_pem_path = Some(pki.ca_pem_path.clone());
    cfg.propagation_delay = Duration::ZERO;
    cfg.order_retry_policy = RetryPolicy::new()
        .initial_delay(Duration::from_millis(5))
        .backoff(1.2)
        .timeout(Duration::from_secs(5));
    cfg.lock_mode = lock_mode;
    cfg.clock = Some(Arc::new(move || c2.load(Ordering::SeqCst)));

    CertManager::new(cfg, dns_client).unwrap()
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_le_happy_path_pop_signing_immediate_delete_and_certified_key() {
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let stack = MockAcmeStack::start_with_expected_grant(
        "happy",
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
        true,
        Some(false),
    )
    .await;
    let gts = stack.gts.as_ref().unwrap();

    let storage_dir = stack.pki.temp_dir.join("storage");
    let mgr = build_test_manager(
        &stack.pki,
        storage_dir.clone(),
        stack.le_directory_url(),
        stack.gts_directory_url(),
        stack.ns1_base_url(),
        signer,
        now,
        LockMode::Auto,
    );

    // Issue 2-part share cert
    let fqdn1 = "photos--my-pen.hogmanpens.example";
    let issued1 = mgr.ensure_certificate(fqdn1).await.unwrap();
    assert_eq!(issued1.fqdn, fqdn1);
    assert_eq!(issued1.metadata.provider, AcmeProvider::LetsEncrypt);
    assert!(issued1.metadata.ari_cert_id.is_some());

    // Ready CertifiedKey for hogman-hostd
    let ck = issued1.to_certified_key().unwrap();
    assert!(ck.keys_match().is_ok());
    assert!(mgr.load_certified_key(fqdn1).unwrap().is_some());

    // Verify TXT was live during CA validation AND immediately deleted after!
    assert!(stack.le.state.lock().unwrap().txt_present_at_validation);
    assert!(!stack.ns1.has_txt(&format!("_acme-challenge.{fqdn1}")));
    {
        let ns1_st = stack.ns1.state.lock().unwrap();
        assert_eq!(ns1_st.present_count, 1);
        assert_eq!(ns1_st.delete_count, 1);
        assert_eq!(
            ns1_st.eab_mint_count, 0,
            "GTS EAB must NOT be minted when LE succeeds"
        );
    }
    assert!(storage_dir.join("account-le.json").exists());
    assert!(!storage_dir.join("account-gts.json").exists());

    // Issue second share: MUST reuse the single LE account (never 1 account per share)
    let fqdn2 = "blog--my-pen.hogmanpens.example";
    let issued2 = mgr.ensure_certificate(fqdn2).await.unwrap();
    assert_eq!(issued2.metadata.provider, AcmeProvider::LetsEncrypt);
    assert_eq!(stack.le.state.lock().unwrap().account_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 0);
}

#[tokio::test]
async fn e2e_immediate_delete_on_validation_failure_and_no_failover_on_dns_or_400_errors() {
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let stack = MockAcmeStack::start_with_expected_grant(
        "nofailover",
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
        true,
        Some(false),
    )
    .await;
    let gts = stack.gts.as_ref().unwrap();

    let storage_dir = stack.pki.temp_dir.join("storage");
    let mgr = build_test_manager(
        &stack.pki,
        storage_dir,
        stack.le_directory_url(),
        stack.gts_directory_url(),
        stack.ns1_base_url(),
        signer,
        now,
        LockMode::Auto,
    );

    // 1. DNS validation failure -> immediate DELETE runs AND ZERO failover to GTS!
    stack.le.set_behavior(AcmeOrderBehavior::FailChallengeDns);
    let fqdn_dns = "dnsfail--pen.hogmanpens.example";
    let err = mgr.ensure_certificate(fqdn_dns).await.unwrap_err();
    assert!(matches!(err, AcmeError::AcmeProblem { .. }));
    assert!(!stack.ns1.has_txt(&format!("_acme-challenge.{fqdn_dns}")));
    {
        let ns1_st = stack.ns1.state.lock().unwrap();
        assert_eq!(ns1_st.present_count, 1);
        assert_eq!(
            ns1_st.delete_count, 1,
            "DELETE must fire even on validation failure"
        );
        assert_eq!(ns1_st.eab_mint_count, 0);
    }
    assert_eq!(gts.state.lock().unwrap().account_count, 0);
    assert!(gts.state.lock().unwrap().new_order_replaces_seen.is_empty());

    // Immediate retry hits persisted retry.json backoff
    let err_backoff = mgr.ensure_certificate(fqdn_dns).await.unwrap_err();
    assert!(matches!(err_backoff, AcmeError::BackoffActive { .. }));

    // 2. HTTP 400 malformed -> ZERO failover to GTS!
    stack.le.set_behavior(AcmeOrderBehavior::FailNewOrder {
        status: 400,
        ty: "urn:ietf:params:acme:error:malformed",
        detail: "malformed identifier",
    });
    let err_400 = mgr
        .ensure_certificate("badreq--pen.hogmanpens.example")
        .await
        .unwrap_err();
    assert!(matches!(
        err_400,
        AcmeError::AcmeProblem {
            status: Some(400),
            ..
        }
    ));
    assert_eq!(stack.ns1.state.lock().unwrap().eab_mint_count, 0);
    assert_eq!(gts.state.lock().unwrap().account_count, 0);
}

#[tokio::test]
async fn e2e_failover_le_to_lazy_gts_on_429_and_503_reuses_single_gts_account() {
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let stack = MockAcmeStack::start_with_expected_grant(
        "failover",
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
        true,
        Some(false),
    )
    .await;
    let gts = stack.gts.as_ref().unwrap();

    let storage_dir = stack.pki.temp_dir.join("storage");
    let mgr = build_test_manager(
        &stack.pki,
        storage_dir.clone(),
        stack.le_directory_url(),
        stack.gts_directory_url(),
        stack.ns1_base_url(),
        Arc::clone(&signer),
        Arc::clone(&now),
        LockMode::Auto,
    );

    // Share #1: LE returns 429 rateLimited -> lazy GTS account created with 1 EAB mint + mailto:
    stack.le.set_behavior(AcmeOrderBehavior::FailNewOrder {
        status: 429,
        ty: "urn:ietf:params:acme:error:rateLimited",
        detail: "too many certificates for registered domain",
    });
    let cert1 = mgr
        .ensure_certificate("app1--pen.hogmanpens.example")
        .await
        .unwrap();
    assert_eq!(cert1.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_eq!(stack.ns1.state.lock().unwrap().eab_mint_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 1);
    assert_eq!(
        gts.state.lock().unwrap().account_contacts,
        vec![vec!["mailto:acme-ops@example.com".to_owned()]]
    );
    assert!(storage_dir.join("account-gts.json").exists());

    // Share #2: LE returns 503 serverInternal -> reuses cached GTS account, ZERO extra EAB mints!
    stack.le.set_behavior(AcmeOrderBehavior::FailNewOrder {
        status: 503,
        ty: "urn:ietf:params:acme:error:serverInternal",
        detail: "LE maintenance outage",
    });
    let cert2 = mgr
        .ensure_certificate("app2--pen.hogmanpens.example")
        .await
        .unwrap();
    assert_eq!(cert2.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_eq!(stack.ns1.state.lock().unwrap().eab_mint_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 1);

    // Share #3 across a simulated hostd restart (fresh CertManager loaded from disk):
    // MUST restore account-gts.json and STILL never mint a second EAB!
    let mgr_restarted = build_test_manager(
        &stack.pki,
        storage_dir,
        stack.le_directory_url(),
        stack.gts_directory_url(),
        stack.ns1_base_url(),
        signer,
        now,
        LockMode::Auto,
    );
    let cert3 = mgr_restarted
        .ensure_certificate("app3--pen.hogmanpens.example")
        .await
        .unwrap();
    assert_eq!(cert3.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_eq!(stack.ns1.state.lock().unwrap().eab_mint_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 1);
}

#[tokio::test]
async fn e2e_ari_replaces_matching_account_and_one_shot_retry_on_409_and_403() {
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let stack = MockAcmeStack::start_with_expected_grant(
        "ari",
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
        true,
        Some(true),
    )
    .await;
    let gts = stack.gts.as_ref().unwrap();

    let storage_dir = stack.pki.temp_dir.join("storage");
    let mgr = build_test_manager(
        &stack.pki,
        storage_dir,
        stack.le_directory_url(),
        stack.gts_directory_url(),
        stack.ns1_base_url(),
        signer,
        now,
        LockMode::Auto,
    );

    let fqdn = "ariapp--pen.hogmanpens.example";

    // 1. Initial issuance: no prior cert -> replaces = None
    let cert1 = mgr.ensure_certificate(fqdn).await.unwrap();
    let cert1_ari = cert1.metadata.ari_cert_id.clone().unwrap();
    assert_eq!(
        stack.le.state.lock().unwrap().new_order_replaces_seen,
        vec![None]
    );

    // 2. ARI renewal check: window starts in 2020 (< now) -> RenewNow!
    let decision = mgr.check_ari_renewal(fqdn).await.unwrap();
    assert!(matches!(decision, RenewalDecision::RenewNow { .. }));
    assert_eq!(
        stack.le.state.lock().unwrap().ari_queries,
        vec![cert1_ari.clone()]
    );

    // 3. Normal renewal on same (LE, account): passes exact `replaces = Some(cert1_ari)`!
    let cert2 = mgr.renew_now(fqdn).await.unwrap();
    let cert2_ari = cert2.metadata.ari_cert_id.clone().unwrap();
    assert_ne!(cert1_ari, cert2_ari);
    assert_eq!(
        stack.le.state.lock().unwrap().new_order_replaces_seen,
        vec![None, Some(cert1_ari)]
    );

    // 4. CA rejects `replaces` with HTTP 409 alreadyReplaced -> 1-shot retry WITHOUT `replaces`!
    stack.le.set_behavior(AcmeOrderBehavior::RejectReplacesOnce {
        status: 409,
        ty: "urn:ietf:params:acme:error:alreadyReplaced",
    });
    let cert3 = mgr.renew_now(fqdn).await.unwrap();
    let cert3_ari = cert3.metadata.ari_cert_id.clone().unwrap();
    assert_eq!(
        stack
            .le
            .state
            .lock()
            .unwrap()
            .new_order_replaces_seen
            .as_slice()[2..],
        [Some(cert2_ari), None]
    );

    // 5. CA rejects `replaces` with HTTP 403 unauthorized -> 1-shot retry WITHOUT `replaces`!
    stack.le.set_behavior(AcmeOrderBehavior::RejectReplacesOnce {
        status: 403,
        ty: "urn:ietf:params:acme:error:unauthorized",
    });
    let cert4 = mgr.renew_now(fqdn).await.unwrap();
    let cert4_ari = cert4.metadata.ari_cert_id.clone().unwrap();
    assert_eq!(
        stack
            .le
            .state
            .lock()
            .unwrap()
            .new_order_replaces_seen
            .as_slice()[4..],
        [Some(cert3_ari), None]
    );

    // 6. CA rejects `replaces` with HTTP 400 malformed -> 1-shot retry WITHOUT `replaces`!
    stack.le.set_behavior(AcmeOrderBehavior::RejectReplacesOnce {
        status: 400,
        ty: "urn:ietf:params:acme:error:malformed",
    });
    let cert5 = mgr.renew_now(fqdn).await.unwrap();
    let cert5_ari = cert5.metadata.ari_cert_id.clone().unwrap();
    assert_eq!(
        stack
            .le
            .state
            .lock()
            .unwrap()
            .new_order_replaces_seen
            .as_slice()[6..],
        [Some(cert4_ari), None]
    );

    // 7. Failover to GTS when prior cert was issued by LE -> MUST NOT send LE's `replaces` to GTS!
    stack.le.set_behavior(AcmeOrderBehavior::FailNewOrder {
        status: 503,
        ty: "urn:ietf:params:acme:error:serverInternal",
        detail: "LE outage",
    });
    let cert6 = mgr.renew_now(fqdn).await.unwrap();
    assert_eq!(cert6.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_ne!(
        cert6.metadata.ari_cert_id.as_deref(),
        Some(cert5_ari.as_str())
    );
    assert_eq!(
        gts.state.lock().unwrap().new_order_replaces_seen,
        vec![None],
        "GTS must NOT receive a replaces cert ID belonging to LE"
    );
}

#[tokio::test]
async fn e2e_failover_on_le_transport_outage_and_no_failover_on_duplicate_cert_429() {
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let stack = MockAcmeStack::start_with_expected_grant(
        "outage_and_dup429",
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
        true,
        Some(false),
    )
    .await;
    let gts = stack.gts.as_ref().unwrap();

    // 1. Duplicate-cert 429 ("exact set of identifiers") -> MUST NOT fail over to GTS!
    stack.le.set_behavior(AcmeOrderBehavior::FailNewOrder {
        status: 429,
        ty: "urn:ietf:params:acme:error:rateLimited",
        detail: "too many certificates (5) already issued for this exact set of identifiers",
    });
    let mgr_dup = build_test_manager(
        &stack.pki,
        stack.pki.temp_dir.join("storage-dup"),
        stack.le_directory_url(),
        stack.gts_directory_url(),
        stack.ns1_base_url(),
        Arc::clone(&signer),
        Arc::clone(&now),
        LockMode::Auto,
    );
    let err = mgr_dup
        .ensure_certificate("dup--pen.hogmanpens.example")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        AcmeError::AcmeProblem {
            status: Some(429),
            ..
        }
    ));
    assert_eq!(stack.ns1.state.lock().unwrap().eab_mint_count, 0);
    assert_eq!(gts.state.lock().unwrap().account_count, 0);

    // 2. Unreachable/dead primary CA port (transport outage) -> MUST fail over to lazy GTS!
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let dead_le_url = format!("https://{dead_addr}/directory");

    let mgr_outage = build_test_manager(
        &stack.pki,
        stack.pki.temp_dir.join("storage-outage"),
        &dead_le_url,
        stack.gts_directory_url(),
        stack.ns1_base_url(),
        signer,
        now,
        LockMode::Auto,
    );
    let cert = mgr_outage
        .ensure_certificate("outage--pen.hogmanpens.example")
        .await
        .unwrap();
    assert_eq!(cert.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_eq!(stack.ns1.state.lock().unwrap().eab_mint_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 1);
}

#[tokio::test]
async fn e2e_no_ari_queries_or_replaces_when_ca_directory_lacks_renewal_info() {
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    // supports_ari = false, no GTS!
    let stack = MockAcmeStack::start_with_expected_grant(
        "noari",
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
        false,
        None,
    )
    .await;

    let mgr = build_test_manager(
        &stack.pki,
        stack.pki.temp_dir.join("storage"),
        stack.le_directory_url(),
        None,
        stack.ns1_base_url(),
        signer,
        now,
        LockMode::Auto,
    );

    let fqdn = "noari--pen.hogmanpens.example";
    let _c1 = mgr.ensure_certificate(fqdn).await.unwrap();
    let _decision = mgr.check_ari_renewal(fqdn).await.unwrap();
    let _c2 = mgr.renew_now(fqdn).await.unwrap();

    let st = stack.le.state.lock().unwrap();
    assert!(
        st.ari_queries.is_empty(),
        "must never hit /ari when directory omits renewalInfo"
    );
    assert_eq!(st.new_order_replaces_seen, vec![None, None]);
}

#[tokio::test]
async fn e2e_rejects_wildcard_leaf_cert_and_runs_nfs_fallback_plus_gc() {
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let stack = MockAcmeStack::start_with_expected_grant(
        "single_san_and_gc",
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
        true,
        Some(false),
    )
    .await;
    let gts = stack.gts.as_ref().unwrap();

    let mgr = build_test_manager(
        &stack.pki,
        stack.pki.temp_dir.join("storage"),
        stack.le_directory_url(),
        stack.gts_directory_url(),
        stack.ns1_base_url(),
        signer,
        now,
        LockMode::ForceExclusiveFallback,
    );

    // 1. CA returns a wildcard cert -> SingleSanViolation, NOT stored, NO failover
    stack
        .le
        .set_behavior(AcmeOrderBehavior::IssueMaliciousWildcardCert {
            apex: TEST_APEX.to_owned(),
        });
    let err = mgr
        .ensure_certificate("wildcheck--pen.hogmanpens.example")
        .await
        .unwrap_err();
    assert!(matches!(err, AcmeError::SingleSanViolation(_)));
    assert!(
        mgr.load_certified_key("wildcheck--pen.hogmanpens.example")
            .unwrap()
            .is_none()
    );
    assert_eq!(gts.state.lock().unwrap().account_count, 0);

    // 2. Normal issuance using ForceExclusiveFallback (NFS O_CREAT|O_EXCL lock path) + GC
    stack.le.set_behavior(AcmeOrderBehavior::Normal);
    let keep = "keep--pen.hogmanpens.example";
    let drop_me = "deleted--pen.hogmanpens.example";
    mgr.ensure_certificate(keep).await.unwrap();
    mgr.ensure_certificate(drop_me).await.unwrap();

    let active: HashSet<String> = [keep.to_owned()].into();
    let gc_removed = mgr.gc_deleted_shares(&active).unwrap();
    assert_eq!(gc_removed, vec![drop_me.to_owned()]);
    assert!(mgr.load_certified_key(keep).unwrap().is_some());
    assert!(mgr.load_certified_key(drop_me).unwrap().is_none());
    assert!(
        mgr.storage()
            .account_path(AcmeProvider::LetsEncrypt)
            .exists()
    );
}

#[tokio::test]
async fn e2e_ns1_check_txt_and_record_issued_routes() {
    let pki = Arc::new(TestPki::new("check_and_issued"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start_with_expected_grant(
        &pki,
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
    )
    .await;

    let clock = Arc::clone(&now);
    let client = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: ns1.base_url.clone(),
        pen_apex: TEST_APEX.to_owned(),
        group_id: TEST_GROUP_ID.to_owned(),
        signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
        grant_id: TEST_GRANT_ID.to_owned(),
        pen_slug_binding: None,
        admission_voucher: None,
        host_signer: signer,
        custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(move || clock.load(Ordering::SeqCst))),
    })
    .unwrap();

    // POST /v1/check and POST /v1/issued
    client
        .check_txt("_acme-challenge.app--pen.hogmanpens.example")
        .await
        .unwrap();
    client
        .record_issued(
            "app--pen.hogmanpens.example",
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
        )
        .await
        .unwrap();

    client
        .check_txt("_acme-challenge.blog--pen.hogmanpens.example")
        .await
        .unwrap();

    let st = ns1.state.lock().unwrap();
    assert_eq!(st.check_count, 2);
    assert_eq!(st.issued_count, 1);
}

// ---------------------------------------------------------------------------
// Security Hardening Regression Tests (Redirects, Bounded Reads, ARI Clamp, HTTP Opt-in)
// ---------------------------------------------------------------------------

async fn spawn_chunked_https_server(
    tls_cfg: Arc<ServerConfig>,
    status_line: &'static str,
    content_type: &'static str,
    chunk_size: usize,
    total_chunks: usize,
    chunks_sent: Arc<AtomicUsize>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let chunks_sent = Arc::clone(&chunks_sent);
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                if read_http_request(&mut stream).await.is_none() {
                    return;
                }
                let headers = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                );
                if stream.write_all(headers.as_bytes()).await.is_err() {
                    return;
                }
                let payload = vec![b'A'; chunk_size];
                let chunk_header = format!("{chunk_size:x}\r\n");
                for _ in 0..total_chunks {
                    if stream.write_all(chunk_header.as_bytes()).await.is_err()
                        || stream.write_all(&payload).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                        || stream.flush().await.is_err()
                    {
                        return;
                    }
                    chunks_sent.fetch_add(1, Ordering::SeqCst);
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.flush().await;
            });
        }
    });

    (addr, handle)
}

#[tokio::test]
async fn e2e_ns1_307_redirect_fails_closed_without_replaying_pop() {
    let pki = Arc::new(TestPki::new("ns1_redirect"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    // Redirect sink server: MUST receive zero requests (no replayed HostPoP!).
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let sink_hits_clone = Arc::clone(&sink_hits);
    let sink = spawn_https_server(Arc::clone(&pki.server_tls_config), move |_req| {
        sink_hits_clone.fetch_add(1, Ordering::SeqCst);
        MockHttpResp::json(200, "OK", &json!({"ok": true}))
    })
    .await;
    let sink_addr = sink.addr;

    // Malicious/misconfigured ns1 returning 307 Temporary Redirect to sink.
    let redir = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
        MockHttpResp::json(307, "Temporary Redirect", &json!({"redirect": true}))
            .with_header("Location", format!("https://{sink_addr}{}", req.path))
    })
    .await;

    let clock = Arc::clone(&now);
    let client = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: format!("https://{}", redir.addr),
        pen_apex: TEST_APEX.to_owned(),
        group_id: TEST_GROUP_ID.to_owned(),
        signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
        grant_id: TEST_GRANT_ID.to_owned(),
        pen_slug_binding: None,
        admission_voucher: None,
        host_signer: signer,
        custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(move || clock.load(Ordering::SeqCst))),
    })
    .unwrap();

    let challenge = "_acme-challenge.app--pen.hogmanpens.example";
    let txt_val = "RedirectTestToken0123456789abcdefghijklmno";

    for res in [
        client.present_txt(challenge, txt_val).await,
        client.delete_txt(challenge, txt_val).await,
        client.check_txt(challenge).await,
        client
            .record_issued(
                "app--pen.hogmanpens.example",
                "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
            )
            .await,
        client
            .request_gts_eab_for(Some(challenge))
            .await
            .map(|_| ()),
    ] {
        let err = res.expect_err("307 redirect from ns1 must fail closed");
        match err {
            AcmeError::DnsChallenge(msg) => {
                assert!(
                    msg.contains("HTTP 307"),
                    "expected HTTP 307 failure, got: {msg}"
                );
            }
            other => panic!("expected AcmeError::DnsChallenge for 307 redirect, got {other:?}"),
        }
    }

    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "Ns1HttpClient must NEVER follow HTTP 307 redirects or replay signed HostPoP to another host"
    );
}

#[tokio::test]
async fn e2e_acme_directory_and_ari_redirects_fail_closed_without_following() {
    let pki = Arc::new(TestPki::new("ca_redirect"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let sink_hits = Arc::new(AtomicUsize::new(0));
    let sink_hits_clone = Arc::clone(&sink_hits);
    let sink = spawn_https_server(Arc::clone(&pki.server_tls_config), move |_req| {
        sink_hits_clone.fetch_add(1, Ordering::SeqCst);
        MockHttpResp::json(200, "OK", &json!({"ok": true}))
    })
    .await;
    let sink_addr = sink.addr;

    let redir = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
        let (status, reason) = if req.path.starts_with("/ari/") {
            (302, "Found")
        } else {
            (307, "Temporary Redirect")
        };
        MockHttpResp::json(status, reason, &json!({"redirect": true}))
            .with_header("Location", format!("https://{sink_addr}{}", req.path))
    })
    .await;

    let ns1 = MockNs1Server::start_with_expected_grant(
        &pki,
        TEST_GROUP_ID,
        signer.public_key_bytes(),
        TEST_SIGNER_PUBKEY,
        TEST_GRANT_ID,
        TEST_APEX,
        Arc::clone(&now),
    )
    .await;

    let mgr = build_test_manager(
        &pki,
        pki.temp_dir.join("storage"),
        &format!("https://{}/directory", redir.addr),
        None,
        &ns1.base_url,
        signer,
        now,
        LockMode::Auto,
    );

    let err = mgr
        .ensure_certificate("redir--pen.hogmanpens.example")
        .await
        .expect_err("307 redirect on CA directory must fail closed");
    match err {
        AcmeError::Protocol(msg) => {
            assert!(msg.contains("HTTP 307"), "expected HTTP 307, got {msg}");
        }
        other => panic!("expected AcmeError::Protocol on CA directory redirect, got {other:?}"),
    }

    let http = pki.reqwest_client();
    let ari_err = fetch_renewal_info(
        &http,
        &format!("https://{}/ari", redir.addr),
        "wP_u.AMr-",
        1_750_000_000,
    )
    .await
    .expect_err("302 redirect on ARI must fail closed");
    match ari_err {
        AcmeError::Protocol(msg) => {
            assert!(msg.contains("HTTP 302"), "expected HTTP 302, got {msg}");
        }
        other => panic!("expected AcmeError::Protocol on ARI redirect, got {other:?}"),
    }

    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "ACME directory and ARI clients must NEVER follow redirects"
    );
}

#[tokio::test]
async fn e2e_oversized_http_response_bodies_fail_closed_without_oom() {
    let pki = Arc::new(TestPki::new("oversized_body"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    // 1. Server sending Content-Length = 256 KiB + 1 byte (and exact 256 KiB control on /exact).
    let cl_srv = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
        match req.path.as_str() {
            "/v1/eab" | "/directory" | "/ari/oversized" => MockHttpResp {
                status: 200,
                reason: "OK",
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: vec![b'x'; MAX_JSON_RESPONSE_BYTES + 1],
            },
            "/v1/check" => MockHttpResp {
                status: 500,
                reason: "Internal Server Error",
                headers: vec![("Content-Type".into(), "text/plain".into())],
                body: vec![b'E'; MAX_JSON_RESPONSE_BYTES + 1024],
            },
            "/exact-directory" => {
                let prefix = br#"{"newNonce":"https://127.0.0.1/n","newAccount":"https://127.0.0.1/a","newOrder":"https://127.0.0.1/o"}"#;
                let mut body = Vec::with_capacity(MAX_JSON_RESPONSE_BYTES);
                body.extend_from_slice(prefix);
                body.resize(MAX_JSON_RESPONSE_BYTES, b' ');
                MockHttpResp {
                    status: 200,
                    reason: "OK",
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body,
                }
            }
            _ => MockHttpResp::json(404, "Not Found", &json!({"error": "not found"})),
        }
    })
    .await;

    // 2. Chunked server (NO Content-Length header) attempting to stream 1 MiB (32 x 32 KiB chunks).
    let chunks_sent = Arc::new(AtomicUsize::new(0));
    let (chunked_addr, chunked_task) = spawn_chunked_https_server(
        Arc::clone(&pki.server_tls_config),
        "200 OK",
        "application/json",
        32 * 1024,
        32,
        Arc::clone(&chunks_sent),
    )
    .await;

    let clock_cl = Arc::clone(&now);
    let ns1_cl = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: format!("https://{}", cl_srv.addr),
        pen_apex: TEST_APEX.to_owned(),
        group_id: TEST_GROUP_ID.to_owned(),
        signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
        grant_id: TEST_GRANT_ID.to_owned(),
        pen_slug_binding: None,
        admission_voucher: None,
        host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
        custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(move || clock_cl.load(Ordering::SeqCst))),
    })
    .unwrap();

    // Content-Length > 256 KiB fails closed on ns1 POST /v1/eab.
    let eab_err = ns1_cl
        .request_gts_eab_for(None)
        .await
        .expect_err("oversized Content-Length on /v1/eab must fail closed");
    assert!(
        matches!(&eab_err, AcmeError::DnsChallenge(msg) if msg.contains("exceeds maximum allowed")),
        "unexpected error for oversized /v1/eab: {eab_err:?}"
    );

    // Oversized HTTP 500 error body on /v1/check is safely bounded without OOM.
    let check_err = ns1_cl
        .check_txt("_acme-challenge.app--pen.hogmanpens.example")
        .await
        .expect_err("HTTP 500 with oversized body must fail closed cleanly");
    assert!(
        matches!(&check_err, AcmeError::DnsChallenge(msg) if msg.contains("HTTP 500") && msg.contains("exceeds maximum allowed")),
        "unexpected error for oversized 500 body: {check_err:?}"
    );

    // Streaming Transfer-Encoding: chunked (> 256 KiB, no Content-Length) fails closed on ns1 POST /v1/eab.
    let clock_chunked = Arc::clone(&now);
    let ns1_chunked = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: format!("https://{chunked_addr}"),
        pen_apex: TEST_APEX.to_owned(),
        group_id: TEST_GROUP_ID.to_owned(),
        signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
        grant_id: TEST_GRANT_ID.to_owned(),
        pen_slug_binding: None,
        admission_voucher: None,
        host_signer: signer,
        custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(move || clock_chunked.load(Ordering::SeqCst))),
    })
    .unwrap();

    let chunked_eab_err = ns1_chunked
        .request_gts_eab_for(None)
        .await
        .expect_err("chunked body > 256 KiB on /v1/eab must fail closed");
    assert!(
        matches!(&chunked_eab_err, AcmeError::DnsChallenge(msg) if msg.contains("exceeds maximum allowed")),
        "unexpected error for chunked /v1/eab: {chunked_eab_err:?}"
    );

    // Oversized CA directory JSON (both Content-Length and chunked) & ARI JSON fail closed.
    let http = pki.reqwest_client();
    let dir_cl_err = fetch_directory_info(&http, &format!("https://{}/directory", cl_srv.addr))
        .await
        .expect_err("oversized CA directory Content-Length must fail closed");
    assert!(matches!(dir_cl_err, AcmeError::Protocol(_)));

    let dir_chunked_err = fetch_directory_info(&http, &format!("https://{chunked_addr}/directory"))
        .await
        .expect_err("oversized chunked CA directory must fail closed");
    assert!(matches!(dir_chunked_err, AcmeError::Protocol(_)));

    let ari_cl_err = fetch_renewal_info(
        &http,
        &format!("https://{}/ari", cl_srv.addr),
        "oversized",
        1_750_000_000,
    )
    .await
    .expect_err("oversized ARI Content-Length must fail closed");
    assert!(matches!(ari_cl_err, AcmeError::Protocol(_)));

    let ari_chunked_err = fetch_renewal_info(
        &http,
        &format!("https://{chunked_addr}/ari"),
        "chunked",
        1_750_000_000,
    )
    .await
    .expect_err("oversized chunked ARI body must fail closed");
    assert!(matches!(ari_chunked_err, AcmeError::Protocol(_)));

    // Control: response at exact 256 KiB limit succeeds.
    let exact_dir =
        fetch_directory_info(&http, &format!("https://{}/exact-directory", cl_srv.addr))
            .await
            .expect("exact 256 KiB directory JSON must succeed");
    assert_eq!(exact_dir.new_order, "https://127.0.0.1/o");

    chunked_task.abort();
}

#[tokio::test]
async fn e2e_ari_retry_after_header_clamped_over_https() {
    let pki = Arc::new(TestPki::new("ari_clamp"));
    let srv = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
        let retry_header = match req.path.as_str() {
            "/ari/zero" => "0",
            "/ari/short" => "5",
            "/ari/normal" => "3600",
            "/ari/huge" => "999999999",
            _ => "3600",
        };
        MockHttpResp::json(
            200,
            "OK",
            &json!({
                "suggestedWindow": {
                    "start": "2026-01-01T00:00:00Z",
                    "end": "2026-01-02T00:00:00Z",
                }
            }),
        )
        .with_header("Retry-After", retry_header)
    })
    .await;

    let http = pki.reqwest_client();
    let base = format!("https://{}/ari", srv.addr);
    let now = 1_750_000_000;

    let r0 = fetch_renewal_info(&http, &base, "zero", now).await.unwrap();
    assert_eq!(r0.retry_after, Duration::from_secs(60));

    let r5 = fetch_renewal_info(&http, &base, "short", now)
        .await
        .unwrap();
    assert_eq!(r5.retry_after, Duration::from_secs(60));

    let r3600 = fetch_renewal_info(&http, &base, "normal", now)
        .await
        .unwrap();
    assert_eq!(r3600.retry_after, Duration::from_secs(3600));

    let rhuge = fetch_renewal_info(&http, &base, "huge", now).await.unwrap();
    assert_eq!(rhuge.retry_after, Duration::from_secs(86_400));
}

#[tokio::test]
async fn e2e_ns1_plaintext_http_refused_by_default_and_allowed_with_explicit_opt_in() {
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let now = Arc::new(AtomicI64::new(1_750_000_000));

    // Plaintext loopback HTTP server (no TLS): /v1/check -> 200 OK, /v1/txt -> 307 redirect.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut tcp).await else {
                    return;
                };
                let resp = if req.path == "/v1/check" {
                    MockHttpResp::json(200, "OK", &json!({"ok": true}))
                } else {
                    MockHttpResp::json(307, "Temporary Redirect", &json!({}))
                        .with_header("Location", format!("http://{http_addr}/v1/check"))
                };
                let _ = write_http_response(&mut tcp, &resp).await;
            });
        }
    });

    let mk_cfg = || {
        let clock = Arc::clone(&now);
        Ns1ClientConfig {
            base_url: format!("http://{http_addr}"),
            pen_apex: TEST_APEX.to_owned(),
            group_id: TEST_GROUP_ID.to_owned(),
            signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
            grant_id: TEST_GRANT_ID.to_owned(),
            pen_slug_binding: None,
            admission_voucher: None,
            host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
            custom_root_pem: None,
            request_timeout: Duration::from_secs(5),
            clock: Some(Arc::new(move || clock.load(Ordering::SeqCst))),
        }
    };

    // Default Ns1HttpClient::new refuses plaintext http://.
    assert!(matches!(
        Ns1HttpClient::new(mk_cfg()),
        Err(AcmeError::DnsChallenge(_))
    ));

    // Explicit opt-in succeeds against loopback plaintext HTTP...
    let client = Ns1HttpClient::new_with_insecure_http(mk_cfg(), true).unwrap();
    client
        .check_txt("_acme-challenge.app--pen.hogmanpens.example")
        .await
        .unwrap();

    // ...and still disables HTTP redirects!
    let redir_err = client
        .present_txt(
            "_acme-challenge.app--pen.hogmanpens.example",
            "PlaintextRedirectToken0123456789abcdefghijk",
        )
        .await
        .expect_err("307 redirect must fail closed even with allow_insecure_http=true");
    assert!(matches!(redir_err, AcmeError::DnsChallenge(msg) if msg.contains("HTTP 307")));

    srv.abort();
}
