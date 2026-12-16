//! Regression tests for Red Team A findings in `hogman-relay`:
//! - A-C3 + A-H7: TOCTOU revocation, per-peer lock serialization, spawn-before-register gate,
//!   and full-snapshot reconciliation against all connected peers
//! - A-H8: Concurrent Free reconnects cannot bypass 30% Paid reserve or double-count
//!   `connections_active`; `RelayHttpServer` disables HTTP keep-alive
//! - A-M4: `AdminHttpServer` mTLS + `PinnedClientCertAuthorizer` + 32-conn cap
//! - A-M5: `Paid -> Free` live downgrade kick (Delta + Snapshot) & `sent_to` cleanup

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hogman_relay::acl::{
    AclEntry, AclPushAuth, AclStore, AclUpdate, PinnedClientCertAuthorizer,
};
use hogman_relay::metrics::RelayMetrics;
use hogman_relay::router::{
    AdminHttpServer, MAX_ADMIN_CONCURRENT_CONNECTIONS, RelayHttpConfig, RelayHttpServer,
    RelayRouter, RouterConfig, build_admin_tls_config,
};
use hogman_relay::{GroupId, PeerId, PlanTier, ensure_crypto_provider};
use iroh::{RelayUrl, SecretKey};
use iroh_relay::client::ClientBuilder;
use iroh_relay::http::ProtocolVersion;
use iroh_relay::protos::relay::{ClientToRelayMsg, Datagrams};
use iroh_relay::tls::CaTlsConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn secret_and_peer_id(seed: u8) -> (SecretKey, PeerId) {
    let sk = SecretKey::from_bytes(&[seed; 32]);
    let peer_id = *sk.public().as_bytes();
    (sk, peer_id)
}

async fn spawn_relay(
    mut customize_router: impl FnMut(&mut RouterConfig),
    mut customize_http: impl FnMut(&mut RelayHttpConfig),
) -> (
    RelayUrl,
    SocketAddr,
    Arc<AclStore>,
    Arc<RelayRouter>,
    Arc<RelayMetrics>,
    RelayHttpServer,
) {
    ensure_crypto_provider();
    let metrics = Arc::new(RelayMetrics::new());
    let acl_store = Arc::new(AclStore::new(metrics.clone()));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url_str = format!("http://{addr}");
    let relay_url: RelayUrl = url_str.parse().unwrap();

    let mut router_cfg = RouterConfig::new([url_str]).unwrap();
    customize_router(&mut router_cfg);
    let router = RelayRouter::new(router_cfg, acl_store.clone(), metrics.clone());

    let mut http_cfg = RelayHttpConfig::new(addr);
    customize_http(&mut http_cfg);
    let server =
        RelayHttpServer::spawn_with_listener(listener, http_cfg, router.clone(), metrics.clone())
            .unwrap();
    (relay_url, addr, acl_store, router, metrics, server)
}

async fn connect_v3_client(
    relay_url: RelayUrl,
    sk: SecretKey,
) -> std::result::Result<iroh_relay::client::Client, iroh_relay::client::ConnectError> {
    let tls = CaTlsConfig::embedded()
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();
    let dns = iroh::dns::DnsResolver::new();
    ClientBuilder::new(relay_url, sk, dns)
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
}

/// A-H8: Concurrent Free reconnect storm on a full Free pool never bypasses the 30% Paid
/// reserve, never double-counts `connections_active`, and leaves Paid slots strictly available.
#[tokio::test]
async fn redteam_a_h8_concurrent_free_reconnects_never_double_count_or_bypass_paid_reserve() {
    let (relay_url, _addr, acl_store, router, metrics, server) = spawn_relay(
        |cfg| {
            // max_total = 3, paid_reserve = 30% => reserved_for_paid = ceil(0.9) = 1 => max_free = 2!
            cfg.max_total_connections = 3;
            cfg.paid_reserve_percent = 30;
        },
        |_| {},
    )
    .await;

    let g_free: GroupId = [0x11; 32];
    let g_paid: GroupId = [0x22; 32];
    let (sk_f1, id_f1) = secret_and_peer_id(101);
    let (sk_f2, id_f2) = secret_and_peer_id(102);
    let (sk_f3, id_f3) = secret_and_peer_id(103);
    let (sk_p1, id_p1) = secret_and_peer_id(104);

    acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![
                AclEntry::from_raw(id_f1, g_free, PlanTier::Free, true),
                AclEntry::from_raw(id_f2, g_free, PlanTier::Free, true),
                AclEntry::from_raw(id_f3, g_free, PlanTier::Free, true),
                AclEntry::from_raw(id_p1, g_paid, PlanTier::Paid, true),
            ],
        })
        .unwrap();

    // Fill Free pool to cap (2/2).
    let _ws_f1 = connect_v3_client(relay_url.clone(), sk_f1.clone())
        .await
        .expect("f1 connects");
    let _ws_f2 = connect_v3_client(relay_url.clone(), sk_f2.clone())
        .await
        .expect("f2 connects");
    assert_eq!(metrics.connections_active.load(Ordering::Relaxed), 2);
    assert_eq!(metrics.connections_free_active.load(Ordering::Relaxed), 2);

    // 3rd Free peer must be rejected (Paid reserve enforced!).
    assert!(
        connect_v3_client(relay_url.clone(), sk_f3.clone())
            .await
            .is_err()
    );

    // Launch 10 concurrent reconnect attempts for f1 while Free pool is at cap!
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let u = relay_url.clone();
        let sk = sk_f1.clone();
        tasks.push(tokio::spawn(async move { connect_v3_client(u, sk).await }));
    }

    let mut live_f1 = Vec::new();
    for t in tasks {
        // Throughout the storm, counters must NEVER exceed max_free (2) or double-count!
        assert!(
            metrics.connections_free_active.load(Ordering::Relaxed) <= 2,
            "free connections exceeded cap 2!"
        );
        assert!(
            metrics.connections_active.load(Ordering::Relaxed) <= 2,
            "connections_active double-counted above 2!"
        );
        if let Ok(Ok(c)) = t.await {
            live_f1.push(c);
        }
    }
    assert!(!live_f1.is_empty(), "at least one f1 reconnect should succeed");

    // Wait briefly for any evicted socket tasks to settle.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(router.active_peer_count(), 2);
    assert_eq!(metrics.connections_active.load(Ordering::Relaxed), 2);
    assert_eq!(metrics.connections_free_active.load(Ordering::Relaxed), 2);

    // Paid peer MUST still connect immediately into the reserved 3rd slot!
    let ws_p1 = connect_v3_client(relay_url.clone(), sk_p1)
        .await
        .expect("paid peer uses reserved slot");
    assert_eq!(metrics.connections_active.load(Ordering::Relaxed), 3);
    assert_eq!(metrics.connections_paid_active.load(Ordering::Relaxed), 1);

    drop(ws_p1);
    drop(live_f1);
    drop(_ws_f1);
    drop(_ws_f2);
    server.shutdown().await;
}

/// A-H8: `RelayHttpServer` disables HTTP/1.1 keep-alive so idle `/ping` sockets cannot
/// hoard per-IP TCP permits.
#[tokio::test]
async fn redteam_a_h8_relay_http_disables_keepalive_on_ping_sockets() {
    let (_relay_url, addr, _acl_store, _router, _metrics, server) = spawn_relay(
        |_| {},
        |http| {
            http.max_conns_per_ip = 2;
        },
    )
    .await;

    let mut held = Vec::new();
    for _ in 0..8 {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut buf))
            .await
            .expect("server must close /ping socket promptly (keep_alive=false)")
            .unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        held.push(sock);
    }

    drop(held);
    server.shutdown().await;
}

/// A-M5 + A-C3: Live `Paid -> Free` downgrade kicks the active Paid socket immediately
/// (for both `AclUpdate::Delta` and `AclUpdate::Snapshot`), freeing Paid counters/limits,
/// and `sent_to` entries are cleaned up on cross-group eviction and `shutdown_all`.
#[tokio::test]
async fn redteam_a_m5_paid_to_free_downgrade_kick_and_sent_to_cleanup() {
    let (relay_url, _addr, acl_store, router, metrics, server) = spawn_relay(
        |cfg| {
            cfg.max_total_connections = 10;
            cfg.paid_reserve_percent = 30;
        },
        |_| {},
    )
    .await;

    let g1: GroupId = [0x31; 32];
    let g2: GroupId = [0x32; 32];
    let (sk_a, id_a) = secret_and_peer_id(110);
    let (sk_b, id_b) = secret_and_peer_id(111);

    // 1. Both peers connect as Paid in g1 and exchange a datagram so `sent_to[(g1, id_a)]` is populated.
    acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![
                AclEntry::from_raw(id_a, g1, PlanTier::Paid, true),
                AclEntry::from_raw(id_b, g1, PlanTier::Paid, true),
            ],
        })
        .unwrap();

    let mut ws_a = connect_v3_client(relay_url.clone(), sk_a.clone())
        .await
        .unwrap();
    let mut ws_b = connect_v3_client(relay_url.clone(), sk_b.clone())
        .await
        .unwrap();
    assert_eq!(metrics.connections_paid_active.load(Ordering::Relaxed), 2);

    ws_a.send(ClientToRelayMsg::Datagrams {
        dst_endpoint_id: sk_b.public(),
        datagrams: Datagrams::from(b"hello-g1".as_slice()),
    })
    .await
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_b.next())
        .await
        .expect("b receives datagram from a");
    assert!(router.sent_to_entry_count() >= 1);

    // 2. Downgrade peer A from Paid -> Free via Delta -> MUST kick A immediately!
    acl_store
        .apply_update(AclUpdate::Delta {
            seq: 2,
            upserts: vec![AclEntry::from_raw(id_a, g1, PlanTier::Free, true)],
            revocations_hex: vec![],
        })
        .unwrap();

    // A's socket must close promptly and Paid count drops to 1!
    let closed_a = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(_)) = ws_a.next().await {}
    })
    .await;
    assert!(closed_a.is_ok(), "downgraded Paid socket must be kicked immediately");
    assert_eq!(metrics.connections_paid_active.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.revocation_kicks_total.load(Ordering::Relaxed), 1);

    // Reconnecting A now admits under Free tier!
    let mut ws_a_free = connect_v3_client(relay_url.clone(), sk_a.clone())
        .await
        .unwrap();
    assert_eq!(metrics.connections_free_active.load(Ordering::Relaxed), 1);

    // 3. Downgrade peer B from Paid -> Free via Snapshot -> MUST kick B immediately too!
    acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 3,
            entries: vec![
                AclEntry::from_raw(id_a, g1, PlanTier::Free, true),
                AclEntry::from_raw(id_b, g1, PlanTier::Free, true),
            ],
        })
        .unwrap();
    let closed_b = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(_)) = ws_b.next().await {}
    })
    .await;
    assert!(closed_b.is_ok(), "snapshot Paid->Free downgrade must kick B");
    assert_eq!(metrics.connections_paid_active.load(Ordering::Relaxed), 0);

    // 4. Reconnect B in g1, populate sent_to, then move A to g2 (cross-group) and verify
    //    `sent_to` for `(g1, id_a)` is cleaned up AND `shutdown_all` clears `sent_to`!
    let mut ws_b_free = connect_v3_client(relay_url.clone(), sk_b.clone())
        .await
        .unwrap();
    ws_a_free
        .send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: sk_b.public(),
            datagrams: Datagrams::from(b"still-g1".as_slice()),
        })
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_b_free.next()).await;
    assert!(router.sent_to_entry_count() >= 1);

    // Snapshot moves A to g2 -> kicks A from g1 & cleans up `(g1, id_a)` in sent_to!
    acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 4,
            entries: vec![
                AclEntry::from_raw(id_a, g2, PlanTier::Free, true),
                AclEntry::from_raw(id_b, g1, PlanTier::Free, true),
            ],
        })
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(router.sent_to_entry_count(), 0);

    // Populate sent_to again between B and a new peer in g1, then verify shutdown_all clears sent_to!
    let (sk_c, id_c) = secret_and_peer_id(112);
    acl_store
        .apply_update(AclUpdate::Delta {
            seq: 5,
            upserts: vec![AclEntry::from_raw(id_c, g1, PlanTier::Free, true)],
            revocations_hex: vec![],
        })
        .unwrap();
    let mut ws_c = connect_v3_client(relay_url.clone(), sk_c.clone())
        .await
        .unwrap();
    ws_b_free
        .send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: sk_c.public(),
            datagrams: Datagrams::from(b"to-c".as_slice()),
        })
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_c.next()).await;
    assert!(router.sent_to_entry_count() >= 1);

    router.shutdown_all();
    assert_eq!(router.sent_to_entry_count(), 0);
    assert_eq!(router.active_peer_count(), 0);
    assert_eq!(router.active_group_count(), 0);

    drop(ws_a_free);
    drop(ws_b_free);
    drop(ws_c);
    server.shutdown().await;
}

/// A-C3 + A-H7: Rapid connect + immediate drop / concurrent revocation never leaves dead
/// `PeerHandle` entries in `groups`/`peer_index` or leaks capacity slots.
#[tokio::test]
async fn redteam_a_c3_a_h7_rapid_churn_and_concurrent_revocation_no_ghost_sockets() {
    let (relay_url, _addr, acl_store, router, metrics, server) =
        spawn_relay(|_| {}, |_| {}).await;

    let g1: GroupId = [0x44; 32];
    let (sk, peer_id) = secret_and_peer_id(120);

    acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![AclEntry::from_raw(peer_id, g1, PlanTier::Paid, true)],
        })
        .unwrap();

    // 1. Rapid connect + immediate drop loop (exercises spawn-before-register gate!).
    for _ in 0..8 {
        let ws = connect_v3_client(relay_url.clone(), sk.clone())
            .await
            .unwrap();
        drop(ws);
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        while router.active_peer_count() != 0
            || metrics.connections_active.load(Ordering::Relaxed) != 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("all rapidly dropped peers must unregister cleanly with zero ghost handles");

    // 2. Race connect attempts against a live ACL revocation snapshot -> once revoked,
    //    ZERO sockets may remain registered!
    let u = relay_url.clone();
    let sk_clone = sk.clone();
    let connect_task = tokio::spawn(async move {
        let mut clients = Vec::new();
        for _ in 0..5 {
            if let Ok(c) = connect_v3_client(u.clone(), sk_clone.clone()).await {
                clients.push(c);
            }
        }
        clients
    });

    tokio::time::sleep(Duration::from_millis(10)).await;
    acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 2,
            entries: vec![], // Peer revoked by empty snapshot!
        })
        .unwrap();

    let _clients = connect_task.await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while router.active_peer_count() != 0
            || metrics.connections_active.load(Ordering::Relaxed) != 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("zero ghost sockets may survive concurrent revocation");
    assert_eq!(router.active_group_count(), 0);

    server.shutdown().await;
}

/// A-M4: `AdminHttpServer` supports mTLS + `PinnedClientCertAuthorizer` AND enforces the
/// 32-connection concurrency cap.
#[tokio::test]
async fn redteam_a_m4_admin_server_mtls_pinning_and_concurrency_cap() {
    ensure_crypto_provider();

    // Generate a test CA, server cert, allowed client cert, and unpinned client cert.
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let mut srv_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        )));
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let cli_ok_params = rcgen::CertificateParams::new(vec!["registry-ok".to_owned()]).unwrap();
    let cli_ok_key = rcgen::KeyPair::generate().unwrap();
    let cli_ok_cert = cli_ok_params.signed_by(&cli_ok_key, &ca_issuer).unwrap();

    let cli_bad_params = rcgen::CertificateParams::new(vec!["registry-other".to_owned()]).unwrap();
    let cli_bad_key = rcgen::KeyPair::generate().unwrap();
    let cli_bad_cert = cli_bad_params.signed_by(&cli_bad_key, &ca_issuer).unwrap();

    let pin_ok_hex = hex::encode(PinnedClientCertAuthorizer::cert_sha256(
        cli_ok_cert.der().as_ref(),
    ));
    let pin_authorizer =
        Arc::new(PinnedClientCertAuthorizer::from_hex_pins(&[pin_ok_hex]).unwrap());

    let tls_cfg = build_admin_tls_config(
        vec![CertificateDer::from(srv_cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
        Some(vec![CertificateDer::from(ca_cert.der().to_vec())]),
    )
    .expect("build admin mTLS config");

    let metrics = Arc::new(RelayMetrics::new());
    let acl_store = Arc::new(AclStore::new(metrics.clone()));
    let push_auth = Arc::new(AclPushAuth::bearer("mtls-bearer-secret").with_mtls(pin_authorizer));

    let admin = AdminHttpServer::spawn(
        (Ipv4Addr::LOCALHOST, 0).into(),
        Some(tls_cfg),
        acl_store,
        push_auth,
        metrics,
    )
    .await
    .unwrap();
    let admin_addr = admin.local_addr();

    // Build two reqwest mTLS clients: one with pinned cert, one with unpinned (CA-signed) cert.
    let ca_req_cert = reqwest::Certificate::from_der(ca_cert.der().as_ref()).unwrap();

    let ok_pem = format!("{}\n{}", cli_ok_cert.pem(), cli_ok_key.serialize_pem());
    let ok_id = reqwest::Identity::from_pem(ok_pem.as_bytes()).unwrap();
    let client_ok = reqwest::Client::builder()
        .add_root_certificate(ca_req_cert.clone())
        .identity(ok_id)
        .build()
        .unwrap();

    let bad_pem = format!("{}\n{}", cli_bad_cert.pem(), cli_bad_key.serialize_pem());
    let bad_id = reqwest::Identity::from_pem(bad_pem.as_bytes()).unwrap();
    let client_bad = reqwest::Client::builder()
        .add_root_certificate(ca_req_cert)
        .identity(bad_id)
        .build()
        .unwrap();

    // Pinned client + bearer succeeds (200 OK).
    let res_ok = client_ok
        .get(format!("https://{admin_addr}/internal/acl/status"))
        .bearer_auth("mtls-bearer-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(res_ok.status(), 200);

    // Unpinned client (even with valid CA cert AND valid bearer token!) MUST be rejected (401).
    let res_bad = client_bad
        .get(format!("https://{admin_addr}/internal/acl/status"))
        .bearer_auth("mtls-bearer-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(res_bad.status(), 401);

    // Concurrency cap: open MAX_ADMIN_CONCURRENT_CONNECTIONS (32) stalled raw TCP sockets
    // (no TLS ClientHello sent); the 33rd socket MUST be dropped immediately!
    let mut stalled = Vec::with_capacity(MAX_ADMIN_CONCURRENT_CONNECTIONS);
    for _ in 0..MAX_ADMIN_CONCURRENT_CONNECTIONS {
        stalled.push(TcpStream::connect(admin_addr).await.unwrap());
    }
    // Give the accept loop a moment to acquire all 32 permits.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut overflow = TcpStream::connect(admin_addr).await.unwrap();
    let _ = overflow.write_all(b"\x16\x03\x01").await;
    let mut buf = [0u8; 16];
    let overflow_res = tokio::time::timeout(Duration::from_secs(2), overflow.read(&mut buf))
        .await
        .expect("33rd admin socket should be dropped immediately by semaphore cap");
    assert!(
        matches!(overflow_res, Ok(0) | Err(_)),
        "expected dropped 33rd admin socket, got {overflow_res:?}"
    );

    drop(stalled);
    admin.shutdown().await;
}
