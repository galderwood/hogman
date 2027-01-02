//! End-to-end integration tests for `hogman-hostd` background ACME worker,
//! `AclBackedNs1Client`, live `state_rev_rx` wakeup, zero-backoff missing-grant preflight,
//! and live `ShareCertResolver` hot-reload without restarting `hostd`.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hogman_acme::AcmeStorage;
use hogman_acme::test_support::{AcmeOrderBehavior, MockAcmeStack};
use hogman_dag::test_support::{DagFixture, TempStateDir};
use hogman_dag::{
    CancelDeleteOp, CommitOwnerEkOp, DagError, DeletePenOp, Ed25519SecretKey, GrantId, LogOp,
    sign_pen_slug_binding,
};
use hogman_hostd::HostdError;
use hogman_hostd::acl::AclController;
use hogman_hostd::acme_worker::{AcmeWorkerParams, new_pen_admission_slot, spawn_acme_worker};
use hogman_hostd::config::{
    AcmeHostdConfig, LocalShareSpec, LocalSharesFile, ShareCertStatus, ShareConfig,
    load_cert_status_file, load_cert_status_file_optional,
};
use hogman_hostd::http_proxy::ShareCertResolver;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::common::{
    base_hostd_config, make_stored_cert, start_embedded_for_test, test_pinned_acl, web_share,
};

const TEST_APEX: &str = "pens.example";

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn start_acme_stack(
    name: &str,
    fx: &DagFixture,
    now_unix: Arc<AtomicI64>,
) -> MockAcmeStack {
    let stack = MockAcmeStack::start(
        name,
        &fx.group_id.to_hex(),
        *fx.initial_device_pk.as_bytes(),
        Some(now_unix),
        false,
    )
    .await;
    // Disable ARI by default so cached-cert reuse tests do not hit the mock past ARI window.
    stack.le.state.lock().unwrap().supports_ari = false;
    stack
}

fn acme_cfg_for_stack(stack: &MockAcmeStack, renewal_secs: u64) -> AcmeHostdConfig {
    AcmeHostdConfig {
        ns1_url: Url::parse(stack.ns1_base_url()).unwrap(),
        directory_url: Some(stack.le.url()),
        fallback_directory_url: None,
        disable_gts_fallback: true,
        contact_email: Some("mailto:ops@example.com".to_owned()),
        custom_root_pem_path: Some(stack.ca_pem_path().to_path_buf()),
        renewal_check_interval_secs: renewal_secs,
        propagation_delay_ms: 0,
    }
}

fn worker_params(
    acl: Arc<AclController>,
    cert_resolver: Arc<ShareCertResolver>,
    storage_dir: PathBuf,
    acme_config: AcmeHostdConfig,
    shares: Vec<ShareConfig>,
    host_sk: &Ed25519SecretKey,
    clock: Arc<AtomicI64>,
) -> AcmeWorkerParams {
    AcmeWorkerParams {
        acl,
        cert_resolver,
        pen_apex: TEST_APEX.to_owned(),
        storage_dir,
        cert_status_file: None,
        acme_config,
        pen_admission: new_pen_admission_slot(None, None),
        shares,
        shares_watch: None,
        host_secret_key_bytes: *host_sk.as_bytes(),
        allow_insecure_http: false,
        clock: Some(Arc::new(move || clock.load(Ordering::SeqCst))),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn acme_worker_waits_for_grant_without_backoff_then_wakes_and_hot_reloads_live() {
    let now_unix = Arc::new(AtomicI64::new(unix_now_secs()));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    let stack = start_acme_stack("live-wake", &fx, Arc::clone(&now_unix)).await;
    let storage_dir = stack.pki.temp_dir.join("acme-storage");

    let acl = test_pinned_acl(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    );
    let cert_resolver = ShareCertResolver::new();

    // Pre-populate a stale certificate directory for a deleted share to verify startup GC.
    let stale_dir = storage_dir.join("certs").join("stale--mypen.pens.example");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("meta.json"), b"{}").unwrap();

    let root_fqdn = "app--mypen.pens.example";
    let game_fqdn = "mc--mypen.pens.example";

    let cancel = CancellationToken::new();
    // Long 1-hour interval proves wakeup is driven by `state_rev_rx`, NOT polling!
    let worker_handle = spawn_acme_worker(
        worker_params(
            Arc::clone(&acl),
            Arc::clone(&cert_resolver),
            storage_dir.clone(),
            acme_cfg_for_stack(&stack, 3_600),
            vec![web_share(root_fqdn, "http://127.0.0.1:8080")],
            &fx.initial_device_sk,
            Arc::clone(&now_unix),
        ),
        cancel.clone(),
    )
    .expect("ACME worker must start cleanly");

    // Startup GC must have removed the stale deleted-share directory.
    assert!(
        !stale_dir.exists(),
        "startup gc_deleted_shares must remove stale deleted share cert dir"
    );

    // Phase 1: Wait briefly while NO CertGrant exists -> ZERO ACME requests & ZERO retry.json!
    tokio::time::sleep(Duration::from_millis(250)).await;
    {
        let acme_st = stack.le.state.lock().unwrap();
        assert_eq!(
            acme_st.directory_requests, 0,
            "missing grant MUST NOT contact ACME CA"
        );
        assert_eq!(acme_st.order_count, 0);
    }
    assert_eq!(stack.ns1.state.lock().unwrap().present_count, 0);
    assert!(
        !storage_dir.join("retry.json").exists(),
        "missing grant MUST NOT write retry.json backoff"
    );
    assert!(!cert_resolver.has_cert(root_fqdn));

    // Phase 2: Dynamically apply Root-Pen IssueCertGrant -> immediate wakeup & live hot-reload!
    let now_val = now_unix.load(Ordering::SeqCst);
    let root_grant_id = GrantId([0xA1; 16]);
    let issue_root = fx.issue_grant_with_id(fx.initial_device_pk, root_grant_id, now_val + 86_400);
    acl.apply_log_entry(issue_root, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(root_fqdn)
            || stack.ns1.state.lock().unwrap().issued_fqdns.is_empty()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("state_rev_rx wakeup must issue and hot-reload Root-Pen cert without restart");

    assert!(cert_resolver.has_cert(root_fqdn));
    assert!(
        !cert_resolver.has_cert(game_fqdn),
        "UpstreamTarget::Game shares MUST NEVER receive ACME TLS certs"
    );

    // Verify 1 LE account per hostd, immediate TXT cleanup, and exact ns1 grant.
    {
        let acme_st = stack.le.state.lock().unwrap();
        assert_eq!(
            acme_st.account_count, 1,
            "ONE CertManager must reuse a single LE account across all shares"
        );
        assert_eq!(acme_st.order_count, 1);
        assert_eq!(acme_st.txt_seen_at_validation.len(), 1);
    }
    {
        let ns1_st = stack.ns1.state.lock().unwrap();
        assert_eq!(ns1_st.present_count, 1);
        assert_eq!(ns1_st.delete_count, 1);
        assert!(
            ns1_st.active_txt.is_empty(),
            "all DNS-01 TXT records must be immediately deleted after validation"
        );
        assert!(ns1_st.issued_fqdns.contains(&root_fqdn.to_owned()));
        assert!(
            ns1_st
                .seen_grants
                .iter()
                .any(|(gid, _)| gid == &root_grant_id.to_hex()),
            "Root-Pen ns1 auth must carry Root-Pen grant_id"
        );
    }
    assert!(!cert_resolver.has_cert(game_fqdn));

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), worker_handle).await;
}

#[tokio::test]
async fn acme_worker_ca_failure_records_retry_backoff_without_crashing() {
    let now_unix = Arc::new(AtomicI64::new(unix_now_secs()));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    let now_val = now_unix.load(Ordering::SeqCst);
    fx.issue_grant_with_id(fx.initial_device_pk, GrantId([0xCC; 16]), now_val + 86_400);

    let stack = start_acme_stack("backoff", &fx, Arc::clone(&now_unix)).await;
    stack.le.set_behavior(AcmeOrderBehavior::FailNewOrder {
        status: 400,
        ty: "urn:ietf:params:acme:error:malformed",
        detail: "simulated CA order rejection",
    });
    let storage_dir = stack.pki.temp_dir.join("acme-storage");

    let acl = test_pinned_acl(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    );
    let cert_resolver = ShareCertResolver::new();
    let fqdn = "fail--mypen.pens.example";
    let mut acme_cfg = acme_cfg_for_stack(&stack, 60);
    acme_cfg.contact_email = None;

    let cancel = CancellationToken::new();
    let worker_handle = spawn_acme_worker(
        worker_params(
            Arc::clone(&acl),
            Arc::clone(&cert_resolver),
            storage_dir.clone(),
            acme_cfg,
            vec![web_share(fqdn, "http://127.0.0.1:8080")],
            &fx.initial_device_sk,
            Arc::clone(&now_unix),
        ),
        cancel.clone(),
    )
    .unwrap();

    let storage = AcmeStorage::open(&storage_dir).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(rs) = storage.load_retry_state()
                && rs.entries.get(fqdn).is_some_and(|e| e.failures >= 1)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("CA order failure must persist retry.json backoff");

    let rs = storage.load_retry_state().unwrap();
    let entry = rs.entries.get(fqdn).unwrap();
    assert!(entry.next_attempt_unix > now_val);
    assert!(
        !worker_handle.is_finished(),
        "ACME CA error must not crash the background worker"
    );
    assert!(!cert_resolver.has_cert(fqdn));

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), worker_handle)
        .await
        .expect("worker must exit cleanly on cancel")
        .expect("worker task must not panic");
}

#[tokio::test]
async fn hostd_server_run_wires_acme_worker_and_reuses_cached_cert_across_restarts() {
    let now_unix = Arc::new(AtomicI64::new(unix_now_secs()));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    let stack = start_acme_stack("hostd-server-run", &fx, Arc::clone(&now_unix)).await;
    let storage_dir = stack.pki.temp_dir.join("acme-storage");

    let fqdn = "web--mypen.pens.example";
    let mut cfg = base_hostd_config(&fx.state, TEST_APEX);
    cfg.acme_storage_dir = Some(storage_dir);
    cfg.acme = Some(acme_cfg_for_stack(&stack, 3_600));
    cfg.shares = vec![web_share(fqdn, "http://127.0.0.1:8080")];

    // Start HostdServer with empty ShareCertResolver and no CertGrant yet.
    let (server1, ep1) = start_embedded_for_test(
        cfg.clone(),
        &fx.initial_device_sk,
        fx.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .unwrap();
    let cancel1 = CancellationToken::new();
    let run1 = {
        let srv = Arc::clone(&server1);
        let c = cancel1.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Issue Root-Pen CertGrant dynamically while HostdServer is running.
    let now_val = now_unix.load(Ordering::SeqCst);
    let issue_root = fx.issue_grant_with_id(fx.initial_device_pk, GrantId([0xDD; 16]), now_val + 86_400);
    server1
        .acl()
        .apply_log_entry(issue_root, None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !server1.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("HostdServer::run ACME worker must issue and hot-swap cert into ShareCertResolver");

    assert_eq!(stack.le.state.lock().unwrap().order_count, 1);
    cancel1.cancel();
    tokio::time::timeout(Duration::from_secs(5), run1)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    ep1.shutdown().await;

    // Restart a fresh HostdServer with an EMPTY ShareCertResolver against the same storage_dir:
    // the worker must load the cached valid cert into ShareCertResolver with ZERO new ACME orders!
    let (server2, ep2) = start_embedded_for_test(
        cfg,
        &fx.initial_device_sk,
        fx.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .unwrap();
    let cancel2 = CancellationToken::new();
    let run2 = {
        let srv = Arc::clone(&server2);
        let c = cancel2.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        while !server2.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect(
        "restarted HostdServer ACME worker must load cached UpToDate cert into ShareCertResolver",
    );

    assert_eq!(
        stack.le.state.lock().unwrap().order_count,
        1,
        "cached UpToDate cert must be loaded without creating a second ACME order"
    );
    cancel2.cancel();
    tokio::time::timeout(Duration::from_secs(5), run2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    ep2.shutdown().await;
}

#[tokio::test]
async fn acme_worker_never_reopens_custom_root_pem_path_after_startup_validation() {
    let now_unix = Arc::new(AtomicI64::new(1_750_000_000));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    let stack = start_acme_stack("no-toctou-pem", &fx, Arc::clone(&now_unix)).await;

    let acl = test_pinned_acl(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    );
    let cert_resolver = ShareCertResolver::new();
    let fqdn = "toctou--mypen.pens.example";
    let storage_dir = stack.pki.temp_dir.join("acme-storage");
    // Copy CA PEM to a dedicated file that we will DELETE right after spawn_acme_worker!
    let ephemeral_ca_path = stack.pki.temp_dir.join("ephemeral-ca-copy.pem");
    fs::copy(stack.ca_pem_path(), &ephemeral_ca_path).unwrap();

    let mut acme_cfg = acme_cfg_for_stack(&stack, 3_600);
    acme_cfg.custom_root_pem_path = Some(ephemeral_ca_path.clone());

    let cancel = CancellationToken::new();
    let worker_handle = spawn_acme_worker(
        worker_params(
            Arc::clone(&acl),
            Arc::clone(&cert_resolver),
            storage_dir,
            acme_cfg,
            vec![web_share(fqdn, "http://127.0.0.1:8080")],
            &fx.initial_device_sk,
            Arc::clone(&now_unix),
        ),
        cancel.clone(),
    )
    .expect("ACME worker must start cleanly");

    // Delete the original PEM file BEFORE any CertGrant exists or any ACME HTTP/TLS call runs!
    // Because acme_worker passes validated in-memory `custom_root_pem` bytes and sets
    // `custom_root_pem_path = None`, hogman-acme must NEVER re-open `ephemeral_ca_path`.
    fs::remove_file(&ephemeral_ca_path).unwrap();
    assert!(!ephemeral_ca_path.exists());

    let now_val = now_unix.load(Ordering::SeqCst);
    let issue_root = fx.issue_grant_with_id(fx.initial_device_pk, GrantId([0xEE; 16]), now_val + 86_400);
    acl.apply_log_entry(issue_root, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect(
        "ACME issuance MUST succeed using in-memory custom_root_pem after original file is deleted",
    );

    assert_eq!(stack.le.state.lock().unwrap().order_count, 1);
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_handle).await;
}

#[tokio::test]
async fn acme_worker_unloads_cached_cert_on_revoke_grant_and_grant_expiry_without_retry_backoff() {
    let now_unix = Arc::new(AtomicI64::new(unix_now_secs()));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    let root_fqdn = "app--mypen.pens.example";
    let short_fqdn = "dash--mypen.pens.example";

    // Issue a legacy finite-timestamp grant (`now_val + 2 > 0`) to verify BOTH D-135 guarantees:
    // (1) advancing wall-clock past `root_exp` keeps active certs loaded and serving, AND
    // (2) explicit `RevokeGrant` immediately unloads certs from ShareCertResolver + disk without
    //     touching CA account keys or writing `retry.json` backoff.
    let now_val = now_unix.load(Ordering::SeqCst);
    let root_exp = now_val + 2;
    let grant_id = GrantId([0xD1; 16]);
    fx.issue_grant_with_id(fx.initial_device_pk, grant_id, root_exp);

    let stack = start_acme_stack("a2-unload-cert", &fx, Arc::clone(&now_unix)).await;
    let storage_dir = stack.pki.temp_dir.join("acme-storage");
    let acl = test_pinned_acl(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    );
    let cert_resolver = ShareCertResolver::new();

    let cancel = CancellationToken::new();
    let worker_handle = spawn_acme_worker(
        worker_params(
            Arc::clone(&acl),
            Arc::clone(&cert_resolver),
            storage_dir.clone(),
            acme_cfg_for_stack(&stack, 3_600),
            vec![
                web_share(root_fqdn, "http://127.0.0.1:8080"),
                web_share(short_fqdn, "http://127.0.0.1:8081"),
            ],
            &fx.initial_device_sk,
            Arc::clone(&now_unix),
        ),
        cancel.clone(),
    )
    .expect("ACME worker must start cleanly");

    // Wait for BOTH certs to be issued and hot-loaded into ShareCertResolver + disk storage.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(root_fqdn) || !cert_resolver.has_cert(short_fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("both certs must be issued initially");

    let storage = AcmeStorage::open(&storage_dir).unwrap();
    assert!(storage.load_cert(root_fqdn).unwrap().is_some());
    assert!(storage.load_cert(short_fqdn).unwrap().is_some());
    assert!(
        storage_dir.join("account-le.json").exists(),
        "CA account key file must exist after issuance"
    );

    // Phase 1 (D-135 Design A): Advance mock clock past legacy `root_exp` and trigger a
    // non-revoking state revision (AddDevice) so the ACME worker sweeps immediately.
    // BOTH certs MUST stay loaded in ShareCertResolver and on disk because the grant is NOT revoked!
    now_unix.store(root_exp + 10, Ordering::SeqCst);
    let peer = fx.add_device(false);
    acl.apply_log_entry(peer.entry, None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        cert_resolver.has_cert(root_fqdn) && cert_resolver.has_cert(short_fqdn),
        "D-135: legacy past-expiry (> 0) grant MUST keep live TLS certs loaded while active & non-revoked"
    );
    assert!(storage.load_cert(root_fqdn).unwrap().is_some());
    assert!(storage.load_cert(short_fqdn).unwrap().is_some());

    // Phase 2: Explicit RevokeGrant immediately wakes the ACME worker and unloads BOTH certs
    // from ShareCertResolver AND disk storage without touching CA account keys or writing retry.json!
    let revoke = fx.revoke_grant(grant_id);
    acl.apply_log_entry(revoke, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(6), async {
        while !cert_resolver.is_empty()
            || storage.load_cert(root_fqdn).unwrap().is_some()
            || storage.load_cert(short_fqdn).unwrap().is_some()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("RevokeGrant MUST immediately unload certs from ShareCertResolver and disk on sweep");

    assert!(cert_resolver.is_empty());
    assert!(storage.load_cert(root_fqdn).unwrap().is_none());
    assert!(storage.load_cert(short_fqdn).unwrap().is_none());
    assert!(
        storage_dir.join("account-le.json").exists(),
        "grant revocation cleanup MUST preserve CA account keys"
    );
    assert!(
        !storage_dir.join("retry.json").exists(),
        "grant revocation unload MUST NOT write spurious retry.json backoff"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_handle).await;
}

#[tokio::test]
async fn hostd_run_with_active_acme_worker_clears_disk_certs_on_live_revocation() {
    let now_unix = Arc::new(AtomicI64::new(unix_now_secs()));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    // Enroll a second active device so revoking `host_pk` leaves a remaining active pen device.
    let _peer = fx.add_device(false);
    // Issue an active RootPen CertGrant so HostdServer's ACME worker immediately issues a disk cert.
    let now_val = now_unix.load(Ordering::SeqCst);
    fx.issue_grant_with_id(fx.initial_device_pk, GrantId([0xF1; 16]), now_val + 86_400);

    let stack = start_acme_stack("h2-live-hostd-revoke", &fx, Arc::clone(&now_unix)).await;
    let storage_dir = stack.pki.temp_dir.join("acme-storage");
    let fqdn = "app--mypen.pens.example";

    let mut cfg = base_hostd_config(&fx.state, TEST_APEX);
    cfg.acme_storage_dir = Some(storage_dir.clone());
    cfg.acme = Some(acme_cfg_for_stack(&stack, 3_600));
    cfg.shares = vec![web_share(fqdn, "http://127.0.0.1:8080")];

    let cert_resolver = ShareCertResolver::new();
    let (hostd, host_ep) = start_embedded_for_test(
        cfg,
        &fx.initial_device_sk,
        fx.state.clone(),
        Arc::clone(&cert_resolver),
    )
    .await
    .expect("start hostd with ACME worker");
    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Wait for HostdServer's background ACME worker to issue and persist the share cert.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("HostdServer ACME worker must issue and install cert");

    let storage = AcmeStorage::open(&storage_dir).unwrap();
    assert!(storage.load_cert(fqdn).unwrap().is_some());
    assert!(storage_dir.join("account-le.json").exists());

    // Revoke this host live (simulating host demotion/revocation while ACME worker is active).
    let revoke_host = fx.revoke_device(fx.initial_device_pk);
    let outcome = hostd
        .acl()
        .apply_log_entry(revoke_host, None)
        .await
        .expect("apply RevokeDevice");
    assert!(outcome.self_revoked);

    // HostdServer::run must exit cleanly AND synchronously leave certs/ empty while keeping CA accounts.
    tokio::time::timeout(Duration::from_secs(5), run_task)
        .await
        .expect("HostdServer::run must exit cleanly after self-revocation")
        .unwrap()
        .unwrap();

    assert!(cert_resolver.is_empty());
    assert!(
        storage.load_cert(fqdn).unwrap().is_none()
            && !storage_dir.join("certs").join(fqdn).exists(),
        "H2: disk cert under certs/ MUST be cleared synchronously when HostdServer::run exits"
    );
    assert!(
        storage_dir.join("account-le.json").exists(),
        "H2: CA account key must remain intact"
    );
    host_ep.shutdown().await;
}

#[tokio::test]
async fn hostd_live_reload_shares_reconciles_acme_issues_new_cert_and_gcs_removed_share() {
    let now_unix = hogman_acme::ns1::system_unix_secs();
    let now_clock = Arc::new(AtomicI64::new(now_unix));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    fx.issue_grant_with_id(fx.initial_device_pk, GrantId([0x99; 16]), now_unix + 86_400);

    let stack = start_acme_stack("hostd-reload-acme", &fx, Arc::clone(&now_clock)).await;
    let storage_dir = stack.pki.temp_dir.join("acme-store");
    let shares_path = stack.pki.temp_dir.join("shares.json");

    let fqdn1 = "alpha--mypen.pens.example";
    let fqdn2 = "beta--mypen.pens.example";

    // Write initial 0600 shares.json with 1 share (`alpha`).
    let mut shares_file = LocalSharesFile::empty(Some("mypen".to_owned()));
    shares_file.upsert_share(LocalShareSpec::web("alpha", "http://127.0.0.1:18081"));
    shares_file.save_to_file(&shares_path).unwrap();

    let mut cfg = base_hostd_config(&fx.state, TEST_APEX);
    cfg.acme_storage_dir = Some(storage_dir.clone());
    cfg.acme = Some(acme_cfg_for_stack(&stack, 3_600));
    cfg.shares_file = Some(shares_path.clone());

    let cert_resolver = ShareCertResolver::new();
    let (hostd, host_ep) = start_embedded_for_test(
        cfg,
        &fx.initial_device_sk,
        fx.state.clone(),
        Arc::clone(&cert_resolver),
    )
    .await
    .expect("start hostd with shares_file + ACME worker");
    assert!(hostd.http_proxy().has_route(fqdn1));
    assert!(!hostd.http_proxy().has_route(fqdn2));

    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // 1. Wait for ACME worker to issue cert for `alpha`.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(fqdn1) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must issue initial share cert for alpha");
    let storage = AcmeStorage::open(&storage_dir).unwrap();
    let cert_status_path = shares_path.parent().unwrap().join("cert_status.json");
    assert_eq!(
        hostd.cert_status_file_path().as_deref(),
        Some(cert_status_path.as_path())
    );
    let cert_status_after_init = load_cert_status_file(&cert_status_path)
        .expect("cert_status.json must be written 0600 alongside shares.json");
    assert!(matches!(
        cert_status_after_init.shares.get(fqdn1),
        Some(ShareCertStatus::Ready { .. })
    ));
    assert!(storage.load_cert(fqdn1).unwrap().is_some());
    assert!(storage_dir.join("account-le.json").exists());
    assert_eq!(stack.le.state.lock().unwrap().account_count, 1);

    // 2. Add a 2nd share (`beta`) into shares.json and reload live!
    shares_file.upsert_share(LocalShareSpec::web("beta", "http://127.0.0.1:18082"));
    shares_file.save_to_file(&shares_path).unwrap();
    assert_eq!(hostd.reload_shares().await.unwrap(), 2);

    // Verify route + ACME cert for `beta` reconcile live while reusing the single CA account!
    tokio::time::timeout(Duration::from_secs(10), async {
        while !hostd.http_proxy().has_route(fqdn2) || !cert_resolver.has_cert(fqdn2) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("reload_shares must add route and trigger ACME issuance for beta");
    assert!(hostd.http_proxy().has_route(fqdn1));
    assert!(cert_resolver.has_cert(fqdn1));
    assert!(storage.load_cert(fqdn2).unwrap().is_some());
    assert_eq!(
        stack.le.state.lock().unwrap().account_count,
        1,
        "ACME worker must reuse the single CA account across share additions"
    );

    // 3. Write an INVALID target (cloud metadata IMDS) into shares.json and reload:
    //    hostd MUST reject the reload and keep BOTH alpha & beta routes and certs alive!
    let mut bad_file = LocalSharesFile::empty(Some("mypen".to_owned()));
    bad_file.upsert_share(LocalShareSpec::web(
        "evil",
        "http://169.254.169.254/latest/meta-data/",
    ));
    bad_file.save_to_file(&shares_path).unwrap();
    assert!(hostd.reload_shares().await.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(hostd.http_proxy().has_route(fqdn1));
    assert!(hostd.http_proxy().has_route(fqdn2));
    assert!(!hostd.http_proxy().has_route("evil--mypen.pens.example"));
    assert!(cert_resolver.has_cert(fqdn1));
    assert!(cert_resolver.has_cert(fqdn2));

    // 4. Remove `alpha` (keeping only `beta`) and reload:
    //    `alpha` route + in-memory cert + disk cert MUST be removed/GC'd while keeping `beta`
    //    AND preserving the ACME CA account key on disk!
    assert!(shares_file.remove_share("alpha"));
    shares_file.save_to_file(&shares_path).unwrap();
    assert_eq!(hostd.reload_shares().await.unwrap(), 1);

    tokio::time::timeout(Duration::from_secs(10), async {
        while hostd.http_proxy().has_route(fqdn1)
            || cert_resolver.has_cert(fqdn1)
            || storage.load_cert(fqdn1).unwrap().is_some()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("share removal reload must unload alpha cert and GC disk cert");

    assert!(hostd.http_proxy().has_route(fqdn2));
    assert!(cert_resolver.has_cert(fqdn2));
    assert!(storage.load_cert(fqdn2).unwrap().is_some());
    let cert_status_after_prune = load_cert_status_file(&cert_status_path)
        .expect("cert_status.json must remain valid after share removal");
    assert!(
        !cert_status_after_prune.shares.contains_key(fqdn1),
        "removed share alpha must be pruned from cert_status.json"
    );
    assert!(matches!(
        cert_status_after_prune.shares.get(fqdn2),
        Some(ShareCertStatus::Ready { .. })
    ));
    assert!(
        storage_dir.join("account-le.json").exists(),
        "ACME CA account key MUST be preserved when GC'ing removed shares"
    );

    // 5. Shutdown cleanly.
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), run_task)
        .await
        .expect("HostdServer::run must exit cleanly on cancel")
        .unwrap()
        .unwrap();
    host_ep.shutdown().await;
}

#[tokio::test]
async fn acme_worker_writes_rate_limited_with_real_retry_after_and_sanitized_error_to_cert_status()
{
    let now_unix = 1_750_000_000_i64;
    let clock_val = Arc::new(AtomicI64::new(now_unix));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    fx.issue_grant_with_id(fx.initial_device_pk, GrantId([0x77; 16]), now_unix + 3_600);

    let fqdn_rl = "rate--mypen.pens.example";
    let fqdn_no_ra = "nora--mypen.pens.example";

    let stack = start_acme_stack("cert-status-rl", &fx, Arc::clone(&clock_val)).await;
    stack.ns1.state.lock().unwrap().rate_limit_txt = Some((Some(840), "pen".to_owned()));

    let storage_dir = stack.pki.temp_dir.join("acme-storage");
    let cert_status_path = stack.pki.temp_dir.join("cert_status.json");
    let acl = test_pinned_acl(fx.state.clone(), fx.initial_device_pk, None);
    let cert_resolver = ShareCertResolver::new();
    let cancel = CancellationToken::new();

    // 1. Real 429 with Retry-After: 840 -> RateLimited { retry_after_unix: now + 840, scope: "pen" }
    let mut params1 = worker_params(
        Arc::clone(&acl),
        Arc::clone(&cert_resolver),
        storage_dir,
        acme_cfg_for_stack(&stack, 3_600),
        vec![web_share(fqdn_rl, "http://127.0.0.1:8080")],
        &fx.initial_device_sk,
        Arc::clone(&clock_val),
    );
    params1.cert_status_file = Some(cert_status_path.clone());
    let worker = spawn_acme_worker(params1, cancel.clone()).unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(Some(st)) = load_cert_status_file_optional(&cert_status_path)
                && matches!(
                    st.shares.get(fqdn_rl),
                    Some(ShareCertStatus::RateLimited { .. })
                )
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must write RateLimited with real Retry-After");

    let st_rl = load_cert_status_file(&cert_status_path).unwrap();
    assert_eq!(
        st_rl.shares.get(fqdn_rl),
        Some(&ShareCertStatus::RateLimited {
            retry_after_unix: now_unix + 840,
            scope: "pen".to_owned(),
        })
    );
    let raw_rl = fs::read_to_string(&cert_status_path).unwrap();
    assert!(
        !raw_rl.contains("https://"),
        "cert_status.json must never leak ACME/ns1 URLs"
    );
    assert!(
        !raw_rl.contains("nonce-"),
        "cert_status.json must never leak ACME nonces"
    );
    cancel.cancel();
    let _ = worker.await;

    // 2. 429 WITHOUT Retry-After header -> MUST write Error (never fabricate retry_after_unix!)
    stack.ns1.state.lock().unwrap().rate_limit_txt = Some((None, "pen".to_owned()));
    let storage_dir2 = stack.pki.temp_dir.join("acme-storage-2");
    let cert_status_path2 = stack.pki.temp_dir.join("cert_status_2.json");
    let cancel2 = CancellationToken::new();
    let mut params2 = worker_params(
        Arc::clone(&acl),
        Arc::clone(&cert_resolver),
        storage_dir2,
        acme_cfg_for_stack(&stack, 3_600),
        vec![web_share(fqdn_no_ra, "http://127.0.0.1:8080")],
        &fx.initial_device_sk,
        Arc::clone(&clock_val),
    );
    params2.cert_status_file = Some(cert_status_path2.clone());
    let worker2 = spawn_acme_worker(params2, cancel2.clone()).unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(Some(st)) = load_cert_status_file_optional(&cert_status_path2)
                && matches!(
                    st.shares.get(fqdn_no_ra),
                    Some(ShareCertStatus::Error { .. })
                )
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("429 without Retry-After must write Error without inventing a guessed wait time");
    let raw_no_ra = fs::read_to_string(&cert_status_path2).unwrap();
    assert!(!raw_no_ra.contains("https://"));
    assert!(!raw_no_ra.contains("retry_after_unix"));
    cancel2.cancel();
    let _ = worker2.await;
}

#[tokio::test]
async fn acme_worker_forwards_owner_signed_pen_slug_binding_to_ns1_and_hostd_rejects_forged_binding()
 {
    let now_unix = 1_750_000_000_i64;
    let clock_val = Arc::new(AtomicI64::new(now_unix));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    fx.issue_grant_with_id(fx.initial_device_pk, GrantId([0x88; 16]), now_unix + 3_600);

    let binding =
        sign_pen_slug_binding(&fx.owner_sk, fx.group_id, fx.state.owner_epoch(), "mypen").unwrap();
    fx.state
        .verify_pen_slug_binding(&binding)
        .expect("valid owner-signed PenSlugBinding verifies against AuthorityState");

    let fqdn = "bound--mypen.pens.example";
    let stack = start_acme_stack("pen-slug-binding", &fx, Arc::clone(&clock_val)).await;
    let storage_dir = stack.pki.temp_dir.join("acme-binding-storage");
    let acl = test_pinned_acl(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    );
    let cert_resolver = ShareCertResolver::new();
    let cancel = CancellationToken::new();
    let voucher = hogman_dag::SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: fx.group_id.to_hex(),
        pen_slug: "mypen".to_owned(),
        tier: "paid".to_owned(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_900,
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        signature_hex: "dd".repeat(64),
    };

    let mut params = worker_params(
        Arc::clone(&acl),
        Arc::clone(&cert_resolver),
        storage_dir,
        acme_cfg_for_stack(&stack, 3_600),
        vec![web_share(fqdn, "http://127.0.0.1:8080")],
        &fx.initial_device_sk,
        Arc::clone(&clock_val),
    );
    params.pen_admission = new_pen_admission_slot(Some(binding.clone()), Some(voucher.clone()));
    let worker = spawn_acme_worker(params, cancel.clone()).unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must issue cert while forwarding pen_slug_binding");

    cancel.cancel();
    let _ = worker.await;

    let seen = stack.ns1.state.lock().unwrap().seen_pen_slug_bindings.clone();
    let seen_vouchers = stack.ns1.state.lock().unwrap().seen_admission_vouchers.clone();
    assert!(
        !seen.is_empty(),
        "mock ns1 must receive at least one POST /v1/txt"
    );
    assert!(
        seen.iter().all(|b| b.as_ref() == Some(&binding)),
        "every POST /v1/txt must carry the configured owner-signed pen_slug_binding: {seen:?}"
    );
    assert!(
        seen_vouchers.iter().all(|v| v.as_ref() == Some(&voucher)),
        "every POST /v1/txt must carry the configured admission_voucher: {seen_vouchers:?}"
    );

    // Forged pen_slug_binding (signed by a non-owner key) MUST fail HostdServer::start_embedded!
    let attacker_sk = Ed25519SecretKey::generate().unwrap();
    let forged =
        sign_pen_slug_binding(&attacker_sk, fx.group_id, fx.state.owner_epoch(), "mypen").unwrap();
    let mut bad_cfg = base_hostd_config(&fx.state, TEST_APEX);
    bad_cfg.bind_addrs = Vec::new();
    bad_cfg.pen_slug_binding = Some(forged);
    let err = start_embedded_for_test(
        bad_cfg,
        &fx.initial_device_sk,
        fx.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .expect_err("HostdServer::start_embedded MUST reject forged pen_slug_binding");
    assert!(
        err.to_string().contains("PenSlugBinding"),
        "unexpected error for forged pen_slug_binding: {err}"
    );
}

#[tokio::test]
async fn c5_stale_pen_slug_binding_allows_startup_while_forged_stale_and_future_fail_closed() {
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    let binding_ep1 = sign_pen_slug_binding(&fx.owner_sk, fx.group_id, 1, "mypen").unwrap();

    // RotateOwner -> epoch 2.
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    fx.rotate_owner(owner2_sk.clone());

    let make_cfg = |binding: Option<hogman_dag::PenSlugBinding>| {
        let mut cfg = base_hostd_config(&fx.state, TEST_APEX);
        cfg.bind_addrs = Vec::new();
        cfg.pen_slug_binding = binding;
        cfg
    };

    // 1. Genuinely signed stale epoch-1 binding MUST NOT prevent HostdServer::start_embedded; drops to None!
    let (srv, ep1) = start_embedded_for_test(
        make_cfg(Some(binding_ep1.clone())),
        &fx.initial_device_sk,
        fx.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .expect("HostdServer::start_embedded MUST succeed with stale epoch-1 pen_slug_binding");
    assert_eq!(srv.active_pen_slug_binding(), None);
    ep1.shutdown().await;

    // 2. Forged stale epoch-1 binding MUST still fail closed!
    let mut forged_stale = binding_ep1;
    forged_stale.signature[0] ^= 0xFF;
    assert!(
        start_embedded_for_test(
            make_cfg(Some(forged_stale)),
            &fx.initial_device_sk,
            fx.state.clone(),
            ShareCertResolver::new(),
        )
        .await
        .is_err(),
        "forged stale-epoch pen_slug_binding MUST fail HostdServer::start_embedded"
    );

    // 3. Future-epoch (epoch 3 > active 2) binding MUST fail closed!
    let future_binding = sign_pen_slug_binding(&owner2_sk, fx.group_id, 3, "mypen").unwrap();
    assert!(
        start_embedded_for_test(
            make_cfg(Some(future_binding)),
            &fx.initial_device_sk,
            fx.state.clone(),
            ShareCertResolver::new(),
        )
        .await
        .is_err(),
        "future-epoch pen_slug_binding MUST fail HostdServer::start_embedded"
    );

    // 4. Current epoch-2 binding starts cleanly and remains active!
    let binding_ep2 = sign_pen_slug_binding(&owner2_sk, fx.group_id, 2, "mypen").unwrap();
    let (srv2, ep2) = start_embedded_for_test(
        make_cfg(Some(binding_ep2.clone())),
        &fx.initial_device_sk,
        fx.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .expect("HostdServer::start_embedded with current epoch-2 binding succeeds");
    assert_eq!(srv2.active_pen_slug_binding(), Some(binding_ep2));
    ep2.shutdown().await;
}

#[tokio::test]
async fn acme_worker_preserves_disk_certs_during_delete_pen_and_reloads_on_cancel_delete() {
    let now_unix = Arc::new(AtomicI64::new(unix_now_secs()));
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    let fqdn = "web--mypen.pens.example";
    fx.issue_grant_with_id(
        fx.initial_device_pk,
        GrantId([0xE1; 16]),
        now_unix.load(Ordering::SeqCst) + 86_400,
    );

    let stack = start_acme_stack("delete-pen-preserve", &fx, Arc::clone(&now_unix)).await;
    let storage_dir = stack.pki.temp_dir.join("acme-storage");

    let mut cfg = base_hostd_config(&fx.state, TEST_APEX);
    cfg.acme_storage_dir = Some(storage_dir.clone());
    cfg.acme = Some(acme_cfg_for_stack(&stack, 3_600));
    cfg.shares = vec![web_share(fqdn, "http://127.0.0.1:8080")];

    let (server, ep) = start_embedded_for_test(
        cfg,
        &fx.initial_device_sk,
        fx.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&server);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        while !server.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must issue initial cert");

    let storage = AcmeStorage::open(&storage_dir).unwrap();
    assert!(storage.load_cert(fqdn).unwrap().is_some());
    let orders_before = stack.le.state.lock().unwrap().order_count;

    // Apply DeletePen: in-memory resolver MUST clear, disk cert MUST be preserved.
    let delete_entry = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    );
    let delete_seq = delete_entry.body.seq;
    fx.state.apply_entry(delete_entry.clone(), None).unwrap();
    server
        .acl()
        .apply_log_entry(delete_entry, None)
        .await
        .unwrap();

    // Give the worker time to wake and sweep during pending_delete.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !server.http_proxy().cert_resolver().has_cert(fqdn),
        "in-memory cert resolver must be cleared during DeletePen"
    );
    assert!(
        storage.load_cert(fqdn).unwrap().is_some(),
        "disk cert cache MUST be preserved during reversible DeletePen grace window"
    );

    // Apply CancelDelete: cert MUST reload from disk without issuing a new ACME order.
    let cancel_entry = fx.sign_owner_op(None, LogOp::CancelDelete(CancelDeleteOp { delete_seq }));
    fx.state.apply_entry(cancel_entry.clone(), None).unwrap();
    server
        .acl()
        .apply_log_entry(cancel_entry, None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !server.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must reload preserved cert on CancelDelete");
    assert_eq!(
        stack.le.state.lock().unwrap().order_count,
        orders_before,
        "CancelDelete must reload preserved disk cert without issuing a new ACME order"
    );

    cancel.cancel();
    let _ = run_task.await;
    ep.shutdown().await;
}

#[tokio::test]
async fn cached_cert_watcher_reloads_on_cancel_delete_live_and_after_restart() {
    let temp_dir = TempStateDir::new("cached-w");
    let acme_dir = temp_dir.child("acme-storage");
    fs::create_dir_all(&acme_dir).unwrap();

    let fqdn = "web--mypen.pens.example";
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![fqdn.to_owned()]).unwrap();
    let cert_pem = cert.pem();
    let key_pem = signing_key.serialize_pem();
    let storage = AcmeStorage::open(&acme_dir).unwrap();
    storage
        .save_cert(&make_stored_cert(
            fqdn,
            cert_pem.clone(),
            key_pem.clone(),
            unix_now_secs(),
        ))
        .unwrap();

    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    let make_cfg = |state: &hogman_dag::AuthorityState| {
        let mut cfg = base_hostd_config(state, TEST_APEX);
        cfg.acme_storage_dir = Some(acme_dir.clone());
        cfg.shares = vec![web_share(fqdn, "http://127.0.0.1:8080")];
        cfg
    };

    // Case 1: Live DeletePen -> CancelDelete with acme: None and acme_storage_dir: Some(...).
    let resolver1 = ShareCertResolver::new();
    resolver1.insert_cert(
        fqdn,
        hogman_acme::build_certified_key(&cert_pem, &key_pem).unwrap(),
    );
    let (server1, ep1) = start_embedded_for_test(
        make_cfg(&fx.state),
        &fx.initial_device_sk,
        fx.state.clone(),
        resolver1,
    )
    .await
    .unwrap();
    let cancel1 = CancellationToken::new();
    let run1 = {
        let srv = Arc::clone(&server1);
        let c = cancel1.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(server1.http_proxy().cert_resolver().has_cert(fqdn));

    let delete1 = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    );
    let delete1_seq = delete1.body.seq;
    fx.state.apply_entry(delete1.clone(), None).unwrap();
    server1.acl().apply_log_entry(delete1, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while server1.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("live DeletePen must clear pre-cached cert resolver");
    assert!(storage.load_cert(fqdn).unwrap().is_some());

    let cancel1_entry = fx.sign_owner_op(
        None,
        LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: delete1_seq,
        }),
    );
    fx.state.apply_entry(cancel1_entry.clone(), None).unwrap();
    server1
        .acl()
        .apply_log_entry(cancel1_entry, None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while !server1.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("live CancelDelete must reload pre-cached cert from AcmeStorage");
    cancel1.cancel();
    let _ = run1.await;
    ep1.shutdown().await;

    // Case 2: Simulated restart DURING pending_delete, followed by CancelDelete.
    let delete2 = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_100,
        }),
    );
    let delete2_seq = delete2.body.seq;
    fx.state.apply_entry(delete2, None).unwrap();

    let (server2, ep2) = start_embedded_for_test(
        make_cfg(&fx.state),
        &fx.initial_device_sk,
        fx.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .unwrap();
    let cancel2 = CancellationToken::new();
    let run2 = {
        let srv = Arc::clone(&server2);
        let c = cancel2.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!server2.http_proxy().cert_resolver().has_cert(fqdn));

    let cancel2_entry = fx.sign_owner_op(
        None,
        LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: delete2_seq,
        }),
    );
    fx.state.apply_entry(cancel2_entry.clone(), None).unwrap();
    server2
        .acl()
        .apply_log_entry(cancel2_entry, None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while !server2.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("restart during pending_delete followed by CancelDelete must reload pre-cached cert");
    cancel2.cancel();
    let _ = run2.await;
    ep2.shutdown().await;
}

#[tokio::test]
async fn live_equivocation_freeze_clears_cert_resolver_wakes_watcher_and_preserves_disk_certs() {
    hogman_net::ensure_crypto_provider();
    let temp_dir = TempStateDir::new("live-frz");
    let acme_dir = temp_dir.child("acme");
    fs::create_dir_all(&acme_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&acme_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let fqdn = "app--alpha.pens.example";
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert_params = CertificateParams::new(vec![fqdn.to_owned()]).unwrap();
    let cert = cert_params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let storage = AcmeStorage::open(&acme_dir).unwrap();
    storage
        .save_cert(&make_stored_cert(
            fqdn,
            cert_pem.clone(),
            key_pem.clone(),
            unix_now_secs(),
        ))
        .unwrap();

    let fx = DagFixture::new_pen_with_options("alpha", true, false);
    let mut cfg = base_hostd_config(&fx.state, TEST_APEX);
    cfg.acme_storage_dir = Some(acme_dir);
    cfg.shares = vec![web_share(fqdn, "http://127.0.0.1:8080")];

    let (server, _ep) = start_embedded_for_test(
        cfg,
        &fx.initial_device_sk,
        fx.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&server);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Cached cert watcher startup must reload pre-cached cert when active.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !server.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("cached cert watcher must load pre-cached cert on startup when active");

    let entry_a = fx.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: [0x11; 32],
        }),
    );
    let entry_b = fx.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: [0x22; 32],
        }),
    );

    server.acl().apply_log_entry(entry_a, None).await.unwrap();
    assert!(server.http_proxy().cert_resolver().has_cert(fqdn));

    let mut rev_rx = server.acl().subscribe_state_rev();
    let _ = rev_rx.borrow_and_update();

    let err = server
        .acl()
        .apply_log_entry(entry_b, None)
        .await
        .expect_err("conflicting active-epoch owner entry must freeze pen");
    assert!(matches!(
        err,
        HostdError::Dag(DagError::Equivocation { .. })
    ));
    assert!(server.acl().is_frozen().await);
    assert!(
        !server.http_proxy().cert_resolver().has_cert(fqdn),
        "live equivocation freeze must clear attached ShareCertResolver"
    );
    tokio::time::timeout(Duration::from_secs(2), rev_rx.changed())
        .await
        .expect("live equivocation freeze must wake state_rev_rx")
        .expect("state_rev channel open");
    assert!(
        storage.load_cert(fqdn).unwrap().is_some(),
        "live equivocation freeze must preserve disk certs while frozen"
    );

    // Re-attaching a resolver while frozen must also clear it immediately via atomic flag.
    let late_resolver = ShareCertResolver::new();
    late_resolver.insert_cert(
        fqdn,
        hogman_acme::build_certified_key(&cert_pem, &key_pem).unwrap(),
    );
    server
        .acl()
        .attach_cert_resolver(Arc::clone(&late_resolver));
    assert!(
        late_resolver.is_empty(),
        "attach_cert_resolver must clear certs while pen is frozen"
    );

    cancel.cancel();
    let _ = run_task.await;
}
