//! Real loopback end-to-end integration tests for `hogman-relay` and standalone `noq` QAD.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hogman_relay::acl::{AclEntry, AclPushAuth, AclStore, AclUpdate};
use hogman_relay::metrics::RelayMetrics;
use hogman_relay::qad::{QadServer, QadServerConfig};
use hogman_relay::router::{
    AdminHttpServer, RelayHttpConfig, RelayHttpServer, RelayRouter, RouterConfig, TierRateLimits,
};
use hogman_relay::{GroupId, PeerId, PlanTier, ensure_crypto_provider};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion, RelayUrl, SecretKey, Watcher};
use iroh_relay::client::ClientBuilder;
use iroh_relay::http::ProtocolVersion;
use iroh_relay::protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg, Status};
use iroh_relay::quic::{
    ALPN_QUIC_ADDR_DISC, QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON, QuicClient,
};
use iroh_relay::tls::CaTlsConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;

const TEST_ALPN: &[u8] = b"hogman-test/2";

struct TestRelayHarness {
    relay_url: RelayUrl,
    admin_addr: SocketAddr,
    acl_store: Arc<AclStore>,
    router: Arc<RelayRouter>,
    metrics: Arc<RelayMetrics>,
    relay_server: RelayHttpServer,
    admin_server: AdminHttpServer,
    bearer_token: String,
}

impl TestRelayHarness {
    async fn spawn(mut customize: impl FnMut(&mut RouterConfig)) -> Self {
        ensure_crypto_provider();
        let metrics = Arc::new(RelayMetrics::new());
        let acl_store = Arc::new(AclStore::new(metrics.clone()));

        // Pre-bind TCP listener so the exact ephemeral port is included in V3 RelayUrls.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url_str = format!("http://{addr}");
        let relay_url: RelayUrl = url_str.parse().unwrap();

        let mut router_cfg = RouterConfig::new([url_str]).unwrap();
        customize(&mut router_cfg);
        let router = RelayRouter::new(router_cfg, acl_store.clone(), metrics.clone());

        let mut http_cfg = RelayHttpConfig::new(addr);
        http_cfg.expose_metrics = true;
        let relay_server =
            RelayHttpServer::spawn_with_listener(listener, http_cfg, router.clone(), metrics.clone())
                .unwrap();

        let bearer_token = "test-registry-push-token".to_string();
        let admin_server = AdminHttpServer::spawn(
            (Ipv4Addr::LOCALHOST, 0).into(),
            None,
            acl_store.clone(),
            Arc::new(AclPushAuth::bearer(bearer_token.clone())),
            metrics.clone(),
        )
        .await
        .unwrap();
        let admin_addr = admin_server.local_addr();

        Self {
            relay_url,
            admin_addr,
            acl_store,
            router,
            metrics,
            relay_server,
            admin_server,
            bearer_token,
        }
    }

    async fn push_acl(&self, update: &AclUpdate) -> reqwest::Response {
        let client = reqwest::Client::new();
        client
            .post(format!("http://{}/internal/acl", self.admin_addr))
            .bearer_auth(&self.bearer_token)
            .json(update)
            .send()
            .await
            .unwrap()
    }

    async fn shutdown(self) {
        self.relay_server.shutdown().await;
        self.admin_server.shutdown().await;
    }
}

fn secret_and_peer_id(seed: u8) -> (SecretKey, PeerId) {
    let sk = SecretKey::from_bytes(&[seed; 32]);
    let peer_id = *sk.public().as_bytes();
    (sk, peer_id)
}

async fn bind_relay_only_endpoint(sk: SecretKey, relay_url: RelayUrl) -> Endpoint {
    let relay_cfg = RelayConfig::new(relay_url, None);
    let relay_map = RelayMap::from(relay_cfg);
    let mut net_report = iroh::NetReportConfig::default();
    net_report.https_probes = true;
    net_report.captive_portal_check = false;

    Endpoint::builder(presets::Minimal)
        .secret_key(sk)
        .clear_ip_transports()
        .clear_address_lookup()
        .relay_mode(RelayMode::Custom(relay_map))
        .min_relay_protocol_version(RelayProtocolVersion::V3)
        .net_report_config(net_report)
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind()
        .await
        .expect("bind relay-only endpoint")
}

#[tokio::test]
async fn two_real_iroh_endpoints_relay_end_to_end_v3_and_ping_metrics() {
    let harness = TestRelayHarness::spawn(|_| {}).await;
    let group_a: GroupId = [0x11; 32];
    let (sk_server, id_server) = secret_and_peer_id(1);
    let (sk_client, id_client) = secret_and_peer_id(2);

    // Push ACL snapshot authorizing both endpoints in the same GroupID.
    let res = harness
        .push_acl(&AclUpdate::Snapshot {
            seq: 1,
            entries: vec![
                AclEntry::from_raw(id_server, group_a, PlanTier::Paid, true),
                AclEntry::from_raw(id_client, group_a, PlanTier::Paid, true),
            ],
        })
        .await;
    assert_eq!(res.status(), 200);
    assert!(harness.acl_store.is_ready());

    // Verify /ping returns 200 OK.
    let ping_res = reqwest::get(format!("{}/ping", harness.relay_url.as_str().trim_end_matches('/')))
        .await
        .unwrap();
    assert_eq!(ping_res.status(), 200);

    // Bind two real relay-only iroh 1.7.0 Endpoints (IP transports cleared -> 100% relayed).
    let server_ep = bind_relay_only_endpoint(sk_server, harness.relay_url.clone()).await;
    let client_ep = bind_relay_only_endpoint(sk_client, harness.relay_url.clone()).await;

    tokio::time::timeout(Duration::from_secs(5), server_ep.online())
        .await
        .expect("server online via V3 relay");
    tokio::time::timeout(Duration::from_secs(5), client_ep.online())
        .await
        .expect("client online via V3 relay");

    assert_eq!(harness.router.active_group_count(), 1);
    assert_eq!(harness.router.active_peer_count(), 2);

    let server_id = server_ep.id();
    let server_ep_clone = server_ep.clone();
    let server_task = tokio::spawn(async move {
        let incoming = server_ep_clone.accept().await.expect("incoming conn");
        let conn = incoming.await.expect("server handshake");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        let data = recv.read_to_end(1024).await.expect("read_to_end");
        assert_eq!(data, b"hello-over-hogman-relay-v3");
        send.write_all(b"ack-from-server").await.expect("write ack");
        send.finish().expect("finish");
        conn.closed().await;
    });

    let target = EndpointAddr::new(server_id).with_relay_url(harness.relay_url.clone());
    let conn = tokio::time::timeout(Duration::from_secs(5), client_ep.connect(target, TEST_ALPN))
        .await
        .expect("connect timeout")
        .expect("connect over hogman-relay");
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"hello-over-hogman-relay-v3").await.unwrap();
    send.finish().unwrap();
    let reply = recv.read_to_end(1024).await.unwrap();
    assert_eq!(reply, b"ack-from-server");
    conn.close(0u32.into(), b"done");

    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timeout")
        .expect("server task join");

    // Verify packets actually traversed hogman-relay and Prometheus /metrics reflects it.
    assert!(harness.metrics.packets_forwarded_total.load(Ordering::Relaxed) > 0);
    assert!(harness.metrics.bytes_forwarded_total.load(Ordering::Relaxed) > 0);

    let metrics_text = reqwest::get(format!("http://{}/metrics", harness.admin_addr))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("hogman_relay_packets_forwarded_total"));
    assert!(metrics_text.contains("hogman_relay_acl_applied_seq 1"));

    // Cleanly disconnect both endpoints and verify exact empty-GroupID reaping!
    client_ep.close().await;
    server_ep.close().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while harness.router.active_group_count() != 0 || harness.router.active_peer_count() != 0 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("empty GroupID should be reaped cleanly");

    harness.shutdown().await;
}

#[tokio::test]
async fn cross_group_forwarding_blocked_with_zero_packet_or_presence_leak() {
    let harness = TestRelayHarness::spawn(|_| {}).await;
    let group_1: GroupId = [0x21; 32];
    let group_2: GroupId = [0x22; 32];
    let (sk_a, id_a) = secret_and_peer_id(10);
    let (sk_b, id_b) = secret_and_peer_id(11);

    harness
        .acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![
                AclEntry::from_raw(id_a, group_1, PlanTier::Paid, true),
                AclEntry::from_raw(id_b, group_2, PlanTier::Paid, true),
            ],
        })
        .unwrap();

    let tls = CaTlsConfig::embedded()
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();
    let dns = iroh::dns::DnsResolver::new();

    let mut client_a = ClientBuilder::new(harness.relay_url.clone(), sk_a.clone(), dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .expect("client A connect");
    let mut client_b = ClientBuilder::new(harness.relay_url.clone(), sk_b.clone(), dns)
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .expect("client B connect");

    assert_eq!(harness.router.active_group_count(), 2);

    // Peer A in group_1 tries to send datagram directly to Peer B in group_2.
    client_a
        .send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: sk_b.public(),
            datagrams: Datagrams::from(b"cross-group-secret-probe"),
        })
        .await
        .unwrap();

    // Peer B must receive NOTHING.
    let recv_b = tokio::time::timeout(Duration::from_millis(300), client_b.next()).await;
    assert!(
        recv_b.is_err(),
        "Peer B in group_2 must not receive packets from group_1, got {recv_b:?}"
    );
    assert!(
        harness
            .metrics
            .packets_dropped_cross_group_total
            .load(Ordering::Relaxed)
            >= 1
    );

    // Disconnect Peer A: Peer B must NOT receive EndpointGone (zero cross-group presence leak).
    drop(client_a);
    let presence_b = tokio::time::timeout(Duration::from_millis(300), client_b.next()).await;
    assert!(
        presence_b.is_err(),
        "Peer B must not receive cross-group EndpointGone, got {presence_b:?}"
    );

    drop(client_b);
    harness.shutdown().await;
}

#[tokio::test]
async fn unknown_peer_rejected_and_live_peer_kicked_on_acl_revocation_delta() {
    let harness = TestRelayHarness::spawn(|_| {}).await;
    let group_1: GroupId = [0x33; 32];
    let (sk_allowed, id_allowed) = secret_and_peer_id(20);
    let (sk_unknown, _id_unknown) = secret_and_peer_id(21);

    // Push initial snapshot seq=1 with ONLY sk_allowed.
    let res = harness
        .push_acl(&AclUpdate::Snapshot {
            seq: 1,
            entries: vec![AclEntry::from_raw(id_allowed, group_1, PlanTier::Paid, true)],
        })
        .await;
    assert_eq!(res.status(), 200);

    // Verify wrong bearer token -> 401 Unauthorized.
    let unauth = reqwest::Client::new()
        .post(format!("http://{}/internal/acl", harness.admin_addr))
        .bearer_auth("wrong-token")
        .json(&AclUpdate::Delta {
            seq: 2,
            upserts: vec![],
            revocations_hex: vec![],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // Verify seq gap -> 409 Conflict (resync_required).
    let gap = harness
        .push_acl(&AclUpdate::Delta {
            seq: 5,
            upserts: vec![],
            revocations_hex: vec![],
        })
        .await;
    assert_eq!(gap.status(), 409);

    let tls = CaTlsConfig::embedded()
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();
    let dns = iroh::dns::DnsResolver::new();

    // Unknown peer is rejected during V3 handshake!
    let unknown_res = ClientBuilder::new(harness.relay_url.clone(), sk_unknown.clone(), dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await;
    assert!(unknown_res.is_err(), "unknown peer must be denied");
    assert!(harness.metrics.auth_denied_total.load(Ordering::Relaxed) >= 1);

    // Also verify real iroh::Endpoint surfaces auth_denied_reason() via home_relay_status().
    let denied_ep = bind_relay_only_endpoint(sk_unknown, harness.relay_url.clone()).await;
    let mut status_stream = denied_ep.home_relay_status().stream();
    let denied_reason = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(statuses) = status_stream.next().await {
            for s in statuses {
                if let Some(reason) = s.auth_denied_reason() {
                    return reason.to_owned();
                }
            }
        }
        panic!("home_relay_status stream ended without auth_denied_reason");
    })
    .await
    .expect("expected auth_denied_reason from hogman-relay");
    assert!(!denied_reason.is_empty());
    denied_ep.close().await;

    // Authorized peer connects cleanly.
    let mut allowed_ws = ClientBuilder::new(harness.relay_url.clone(), sk_allowed.clone(), dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .expect("authorized peer connects");
    assert_eq!(harness.router.active_peer_count(), 1);

    // Push seq=2 Delta revoking id_allowed -> active socket MUST disconnect immediately!
    let revoke_res = harness
        .push_acl(&AclUpdate::Delta {
            seq: 2,
            upserts: vec![],
            revocations_hex: vec![hex::encode(id_allowed)],
        })
        .await;
    assert_eq!(revoke_res.status(), 200);

    let kicked_frame = tokio::time::timeout(Duration::from_secs(3), allowed_ws.next())
        .await
        .expect("revoked socket must close promptly");
    assert!(
        matches!(kicked_frame, None | Some(Err(_))),
        "expected closed/errored stream after revocation kick, got {kicked_frame:?}"
    );
    assert!(harness.metrics.revocation_kicks_total.load(Ordering::Relaxed) >= 1);
    assert_eq!(harness.router.active_peer_count(), 0);
    assert_eq!(harness.router.active_group_count(), 0);

    // Reconnect attempt by now-revoked peer must be denied!
    let retry_res = ClientBuilder::new(harness.relay_url.clone(), sk_allowed, dns)
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await;
    assert!(retry_res.is_err(), "revoked peer reconnect must be denied");

    harness.shutdown().await;
}

#[tokio::test]
async fn atomic_single_ws_eviction_and_v2_protocol_rejection() {
    let harness = TestRelayHarness::spawn(|_| {}).await;
    let group_1: GroupId = [0x44; 32];
    let (sk_a, id_a) = secret_and_peer_id(30);
    let (sk_b, id_b) = secret_and_peer_id(31);

    harness
        .acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![
                AclEntry::from_raw(id_a, group_1, PlanTier::Paid, true),
                AclEntry::from_raw(id_b, group_1, PlanTier::Paid, true),
            ],
        })
        .unwrap();

    // Verify protocol < V3 (offering only iroh-relay-v2) is rejected with 426 Upgrade Required!
    let raw_v2_res = reqwest::Client::new()
        .get(format!(
            "{}/relay",
            harness.relay_url.as_str().trim_end_matches('/')
        ))
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Protocol", "iroh-relay-v2")
        .send()
        .await
        .unwrap();
    assert_eq!(raw_v2_res.status(), 426);
    assert!(harness.metrics.protocol_rejected_total.load(Ordering::Relaxed) >= 1);

    let tls = CaTlsConfig::embedded()
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();
    let dns = iroh::dns::DnsResolver::new();

    // Connect WS #1 for Peer A.
    let mut ws1 = ClientBuilder::new(harness.relay_url.clone(), sk_a.clone(), dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .unwrap();
    assert_eq!(harness.router.active_peer_count(), 1);

    // Connect WS #2 with the EXACT SAME EndpointId -> WS #1 must be evicted immediately!
    let mut ws2 = ClientBuilder::new(harness.relay_url.clone(), sk_a.clone(), dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .unwrap();

    let ws1_end = tokio::time::timeout(Duration::from_secs(3), ws1.next())
        .await
        .expect("evicted WS #1 must close immediately");
    assert!(
        matches!(ws1_end, None | Some(Err(_))),
        "expected WS #1 closed on eviction, got {ws1_end:?}"
    );
    assert_eq!(harness.metrics.evictions_total.load(Ordering::Relaxed), 1);
    assert_eq!(harness.router.active_peer_count(), 1);

    // Connect Peer B and confirm packets route cleanly to WS #2!
    let mut ws_b = ClientBuilder::new(harness.relay_url.clone(), sk_b, dns)
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .unwrap();
    ws_b.send(ClientToRelayMsg::Datagrams {
        dst_endpoint_id: sk_a.public(),
        datagrams: Datagrams::from(b"routed-to-ws2"),
    })
    .await
    .unwrap();

    let got = tokio::time::timeout(Duration::from_secs(3), ws2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match got {
        RelayToClientMsg::Datagrams { datagrams, .. } => {
            assert_eq!(datagrams.contents.as_ref(), b"routed-to-ws2");
        }
        other => panic!("expected Datagrams on ws2, got {other:?}"),
    }

    drop(ws2);
    drop(ws_b);
    harness.shutdown().await;
}

#[tokio::test]
async fn per_pen_rolling_byte_cap_emits_rate_limited_and_keeps_pong_alive() {
    let harness = TestRelayHarness::spawn(|cfg| {
        cfg.free_limits = TierRateLimits {
            device_bytes_per_sec: 10 * 1024 * 1024,
            device_burst_bytes: 10 * 1024 * 1024,
            pen_rolling_byte_cap: 1500, // Very tight per-pen rolling byte cap for test
            pen_rolling_window: Duration::from_secs(10),
        };
        cfg.ping_interval = Duration::from_millis(250);
        cfg.ping_timeout = Duration::from_secs(2);
    })
    .await;

    let group_free: GroupId = [0x55; 32];
    let (sk_a, id_a) = secret_and_peer_id(40);
    let (sk_b, id_b) = secret_and_peer_id(41);

    harness
        .acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![
                AclEntry::from_raw(id_a, group_free, PlanTier::Free, true),
                AclEntry::from_raw(id_b, group_free, PlanTier::Free, true),
            ],
        })
        .unwrap();

    let tls = CaTlsConfig::embedded()
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();
    let dns = iroh::dns::DnsResolver::new();

    let mut ws_a = ClientBuilder::new(harness.relay_url.clone(), sk_a, dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .unwrap();
    let mut ws_b = ClientBuilder::new(harness.relay_url.clone(), sk_b.clone(), dns)
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .unwrap();

    // Send 1st 1000B datagram (within 1500B pen cap) -> forwarded to B.
    ws_a.send(ClientToRelayMsg::Datagrams {
        dst_endpoint_id: sk_b.public(),
        datagrams: Datagrams::from(vec![0xAA; 1000]),
    })
    .await
    .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(3), ws_b.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(first, RelayToClientMsg::Datagrams { .. }));

    // Send 2nd 1000B datagram -> exceeds 1500B pen rolling cap -> dropped + Status::RateLimited!
    ws_a.send(ClientToRelayMsg::Datagrams {
        dst_endpoint_id: sk_b.public(),
        datagrams: Datagrams::from(vec![0xBB; 1000]),
    })
    .await
    .unwrap();

    // Expect Status(RateLimited) AND still respond to server Ping/Pong while throttled!
    let mut saw_rate_limited = false;
    let mut saw_server_ping = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && (!saw_rate_limited || !saw_server_ping) {
        if let Ok(Some(Ok(msg))) = tokio::time::timeout(Duration::from_secs(1), ws_a.next()).await {
            match msg {
                RelayToClientMsg::Status(Status::RateLimited) => saw_rate_limited = true,
                RelayToClientMsg::Ping(data) => {
                    saw_server_ping = true;
                    ws_a.send(ClientToRelayMsg::Pong(data)).await.unwrap();
                }
                _ => {}
            }
        }
    }
    assert!(saw_rate_limited, "expected RelayToClientMsg::Status(RateLimited)");
    assert!(saw_server_ping, "expected uninterrupted Ping/Pong keepalive while throttled");
    assert!(
        harness
            .metrics
            .packets_rate_limited_total
            .load(Ordering::Relaxed)
            >= 1
    );

    // Send a client Ping after throttling and verify Pong still comes back (connection alive!).
    ws_a.send(ClientToRelayMsg::Ping(*b"alive123")).await.unwrap();
    let mut got_pong = false;
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline2 {
        if let Ok(Some(Ok(msg))) =
            tokio::time::timeout(Duration::from_millis(500), ws_a.next()).await
            && msg == RelayToClientMsg::Pong(*b"alive123")
        {
            got_pong = true;
            break;
        }
    }
    assert!(got_pong, "connection must remain healthy and answer pings while throttled");

    drop(ws_a);
    drop(ws_b);
    harness.shutdown().await;
}

#[tokio::test]
async fn client_ping_rate_cap_drops_excess_pings_and_outer_ip_cap_enforced() {
    let harness = TestRelayHarness::spawn(|cfg| {
        cfg.client_ping_burst = 2;
        cfg.client_ping_per_sec = 0.2;
    })
    .await;

    let g: GroupId = [0x77; 32];
    let (sk, id) = secret_and_peer_id(60);
    harness
        .acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![AclEntry::from_raw(id, g, PlanTier::Paid, true)],
        })
        .unwrap();

    let tls = CaTlsConfig::embedded()
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();
    let dns = iroh::dns::DnsResolver::new();
    let mut ws = ClientBuilder::new(harness.relay_url.clone(), sk, dns)
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .unwrap();

    // Send 6 rapid client Pings (burst = 2) -> at least 3 must be dropped by ping rate cap.
    for i in 0u8..6 {
        ws.send(ClientToRelayMsg::Ping([i; 8])).await.unwrap();
    }
    let mut pongs = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(RelayToClientMsg::Pong(_)))) =
            tokio::time::timeout(Duration::from_millis(100), ws.next()).await
        {
            pongs += 1;
        }
    }
    assert!(pongs <= 3, "expected ping rate cap to limit pongs, got {pongs}");
    assert!(
        harness.metrics.pings_dropped_total.load(Ordering::Relaxed) >= 3,
        "expected dropped pings metric >= 3"
    );

    drop(ws);
    harness.shutdown().await;
}

#[tokio::test]
async fn outer_hyper_per_ip_cap_holds_across_upgraded_websockets() {
    ensure_crypto_provider();
    let metrics = Arc::new(RelayMetrics::new());
    let acl_store = Arc::new(AclStore::new(metrics.clone()));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url_str = format!("http://{addr}");
    let relay_url: RelayUrl = url_str.parse().unwrap();

    let router_cfg = RouterConfig::new([url_str]).unwrap();
    let router = RelayRouter::new(router_cfg, acl_store.clone(), metrics.clone());

    let mut http_cfg = RelayHttpConfig::new(addr);
    http_cfg.max_conns_per_ip = 2;
    let relay_server =
        RelayHttpServer::spawn_with_listener(listener, http_cfg, router, metrics.clone()).unwrap();

    let g: GroupId = [0x88; 32];
    let (sk1, id1) = secret_and_peer_id(70);
    let (sk2, id2) = secret_and_peer_id(71);
    let (sk3, id3) = secret_and_peer_id(72);
    acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![
                AclEntry::from_raw(id1, g, PlanTier::Paid, true),
                AclEntry::from_raw(id2, g, PlanTier::Paid, true),
                AclEntry::from_raw(id3, g, PlanTier::Paid, true),
            ],
        })
        .unwrap();

    let tls = CaTlsConfig::embedded()
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();
    let dns = iroh::dns::DnsResolver::new();

    let _ws1 = ClientBuilder::new(relay_url.clone(), sk1, dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .expect("ws1 within per-IP cap");
    let _ws2 = ClientBuilder::new(relay_url.clone(), sk2, dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .expect("ws2 within per-IP cap");

    // 3rd WebSocket from 127.0.0.1 must be dropped at outer TCP accept layer!
    let ws3 = ClientBuilder::new(relay_url, sk3, dns)
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await;
    assert!(ws3.is_err(), "3rd concurrent WS from same IP must fail outer per-IP cap");
    assert!(
        metrics.tcp_rejected_ip_cap_total.load(Ordering::Relaxed) >= 1,
        "expected tcp_rejected_ip_cap_total >= 1"
    );

    relay_server.shutdown().await;
}

#[tokio::test]
async fn free_pool_connection_cap_reserves_30_percent_for_paid_pens() {
    let harness = TestRelayHarness::spawn(|cfg| {
        cfg.max_total_connections = 3;
        cfg.paid_reserve_percent = 30; // ceil(3 * 0.30) = 1 reserved for Paid -> max Free = 2
    })
    .await;

    let g_free: GroupId = [0x61; 32];
    let g_paid: GroupId = [0x62; 32];
    let (sk_f1, id_f1) = secret_and_peer_id(50);
    let (sk_f2, id_f2) = secret_and_peer_id(51);
    let (sk_f3, id_f3) = secret_and_peer_id(52);
    let (sk_p1, id_p1) = secret_and_peer_id(53);

    harness
        .acl_store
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

    let tls = CaTlsConfig::embedded()
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();
    let dns = iroh::dns::DnsResolver::new();

    let _f1 = ClientBuilder::new(harness.relay_url.clone(), sk_f1, dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .expect("free 1 allowed");
    let _f2 = ClientBuilder::new(harness.relay_url.clone(), sk_f2, dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .expect("free 2 allowed");

    // 3rd Free connection MUST be denied because 1 slot is strictly reserved for Paid!
    let f3 = ClientBuilder::new(harness.relay_url.clone(), sk_f3, dns.clone())
        .tls_client_config(tls.clone())
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await;
    assert!(f3.is_err(), "3rd Free peer must be denied to preserve >=30% Paid reserve");

    // Paid peer MUST succeed into the reserved slot!
    let _p1 = ClientBuilder::new(harness.relay_url.clone(), sk_p1, dns)
        .tls_client_config(tls)
        .min_protocol_version(ProtocolVersion::V3)
        .connect()
        .await
        .expect("Paid peer must be admitted into reserved slot");

    harness.shutdown().await;
}

#[tokio::test]
async fn standalone_noq_qad_returns_observed_addr_with_retry_and_per_ip_cap() {
    ensure_crypto_provider();
    let metrics = Arc::new(RelayMetrics::new());

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();

    let mut qad_cfg = QadServerConfig::new(
        (Ipv4Addr::LOCALHOST, 0).into(),
        vec![cert_der.clone()],
        key_der,
    );
    qad_cfg.max_per_ip = 2;
    qad_cfg.retry_unvalidated = true;

    let qad = QadServer::spawn(qad_cfg, metrics.clone()).expect("spawn standalone QAD");
    let qad_addr = qad.local_addr();

    let client_tls = CaTlsConfig::custom_roots(vec![cert_der])
        .client_config(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .unwrap();

    // Open 2 concurrent QAD probes from 127.0.0.1 -> both PASS (with stateless Retry + X25519).
    let ep1 = noq::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let ep1_addr = ep1.local_addr().unwrap();
    let qc1 = QuicClient::new(ep1.clone(), client_tls.clone());
    let conn1 = tokio::time::timeout(Duration::from_secs(5), qc1.create_conn(qad_addr, "localhost"))
        .await
        .expect("QAD probe 1 timeout")
        .expect("QAD probe 1 connect");

    let mut obs_stream = conn1.observed_external_addr();
    let observed = tokio::time::timeout(Duration::from_secs(3), obs_stream.next())
        .await
        .expect("observed addr timeout")
        .expect("observed addr stream");
    let canonical = SocketAddr::new(observed.ip().to_canonical(), observed.port());
    assert_eq!(canonical, ep1_addr);
    assert_eq!(ALPN_QUIC_ADDR_DISC, b"/iroh-qad/0");
    assert!(
        metrics.qad_retried_total.load(Ordering::Relaxed) >= 1,
        "expected stateless incoming.retry() on unvalidated QAD Initial"
    );

    let ep2 = noq::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let qc2 = QuicClient::new(ep2.clone(), client_tls.clone());
    let conn2 = tokio::time::timeout(Duration::from_secs(5), qc2.create_conn(qad_addr, "localhost"))
        .await
        .expect("QAD probe 2 timeout")
        .expect("QAD probe 2 connect");

    // 3rd simultaneous QAD connection from same IP must be refused (per-IP cap = 2)!
    let ep3 = noq::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let qc3 = QuicClient::new(ep3.clone(), client_tls);
    let conn3_res = tokio::time::timeout(Duration::from_secs(3), qc3.create_conn(qad_addr, "localhost")).await;
    assert!(
        matches!(conn3_res, Err(_) | Ok(Err(_))),
        "3rd QAD connection from same IP should be refused, got {conn3_res:?}"
    );
    assert!(metrics.qad_rejected_cap_total.load(Ordering::Relaxed) >= 1);

    conn1.close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
    conn2.close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
    ep1.wait_idle().await;
    ep2.wait_idle().await;
    qad.shutdown().await;
}
