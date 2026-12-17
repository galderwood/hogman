//! Regression tests for Swinherd #4322 fixes in `hogman-relay`:
//! - `#4322 #2`: Total capacity exhaustion returns HTTP `503 Service Unavailable` with
//!   `Retry-After` BEFORE running the V3 relay auth handshake; Free-pool Paid-reserve
//!   exhaustion closes cleanly with RFC 6455 `1013` and NEVER emits `Access::Deny`.
//! - `#4322` Low: Per-pen rolling byte cap (`pen_windows`) persists across empty-group
//!   reaps (disconnect + reconnect within the rolling window retains accumulated bytes)
//!   and prunes cleanly once the rolling window naturally expires.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hogman_relay::acl::{AclEntry, AclStore, AclUpdate};
use hogman_relay::metrics::RelayMetrics;
use hogman_relay::router::{RelayHttpConfig, RelayHttpServer, RelayRouter, RouterConfig};
use hogman_relay::{GroupId, PeerId, PlanTier, ensure_crypto_provider};
use iroh::{RelayUrl, SecretKey};
use iroh_relay::client::ClientBuilder;
use iroh_relay::http::ProtocolVersion;
use iroh_relay::protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg};
use iroh_relay::tls::CaTlsConfig;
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

#[tokio::test]
async fn swinherd_4322_2_capacity_full_returns_http_503_and_never_sends_access_deny() {
    let (relay_url, addr, acl_store, _router, metrics, server) = spawn_relay(
        |cfg| {
            // max_total = 3, paid_reserve = 30% => 1 Paid reserve, max_free = 2.
            cfg.max_total_connections = 3;
            cfg.paid_reserve_percent = 30;
        },
        |_| {},
    )
    .await;

    let g_free: GroupId = [0x31; 32];
    let g_paid: GroupId = [0x32; 32];
    let (sk_f1, id_f1) = secret_and_peer_id(201);
    let (sk_f2, id_f2) = secret_and_peer_id(202);
    let (sk_f3, id_f3) = secret_and_peer_id(203);
    let (sk_p1, id_p1) = secret_and_peer_id(204);
    let (sk_unknown, _id_unknown) = secret_and_peer_id(205);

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

    // Fill Free pool (2/2).
    let f1 = connect_v3_client(relay_url.clone(), sk_f1)
        .await
        .expect("f1 connects");
    let f2 = connect_v3_client(relay_url.clone(), sk_f2)
        .await
        .expect("f2 connects");
    assert_eq!(metrics.connections_active.load(Ordering::Relaxed), 2);
    assert_eq!(metrics.connections_free_active.load(Ordering::Relaxed), 2);

    // 3rd Free peer rejected WITHOUT Access::Deny (Paid slot still reserved!).
    let f3_err = connect_v3_client(relay_url.clone(), sk_f3)
        .await
        .expect_err("3rd Free peer must be rejected while Paid reserve is held");
    let f3_err_text = format!("{f3_err:?}");
    assert!(
        !f3_err_text.contains("AccessDenied") && !f3_err_text.contains("denied"),
        "Free-pool capacity rejection MUST NOT send Access::Deny, got: {f3_err_text}"
    );
    assert_eq!(
        metrics.auth_denied_total.load(Ordering::Relaxed),
        0,
        "auth_denied_total must stay 0 on capacity exhaustion"
    );

    // Paid peer succeeds into reserved 3rd slot -> total capacity now 3/3 (FULL).
    let p1 = connect_v3_client(relay_url.clone(), sk_p1)
        .await
        .expect("Paid peer connects into reserved slot");
    assert_eq!(metrics.connections_active.load(Ordering::Relaxed), 3);

    // Raw V3 WebSocket upgrade request while total capacity is full MUST get HTTP 503 + Retry-After
    // BEFORE running any WebSocket upgrade or relay auth handshake!
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /relay HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: iroh-relay-v3\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut resp_buf = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut resp_buf))
        .await
        .expect("503 response must arrive immediately")
        .unwrap();
    let resp = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp.starts_with("HTTP/1.1 503"),
        "expected HTTP/1.1 503 Service Unavailable, got: {resp:?}"
    );
    assert!(
        resp.to_ascii_lowercase().contains("retry-after:"),
        "503 response must include Retry-After header, got: {resp:?}"
    );
    assert_eq!(
        metrics.auth_denied_total.load(Ordering::Relaxed),
        0,
        "HTTP 503 must not emit Access::Deny or bump auth_denied_total"
    );

    // Free one slot and verify an unknown/revoked peer STILL receives genuine Access::Deny.
    drop(p1);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let unk_err = connect_v3_client(relay_url.clone(), sk_unknown)
        .await
        .expect_err("unknown peer must be denied");
    assert!(
        metrics.auth_denied_total.load(Ordering::Relaxed) >= 1,
        "genuine unauthorized peer must increment auth_denied_total (got err: {unk_err:?})"
    );

    drop(f1);
    drop(f2);
    server.shutdown().await;
}

#[tokio::test]
async fn swinherd_4322_low_per_pen_rolling_byte_cap_persists_across_empty_group_reaps() {
    let window = Duration::from_millis(500);
    let (relay_url, _addr, acl_store, router, metrics, server) = spawn_relay(
        |cfg| {
            cfg.free_limits.device_burst_bytes = 64 * 1024;
            cfg.free_limits.device_bytes_per_sec = 1024 * 1024;
            cfg.free_limits.pen_rolling_byte_cap = 2000;
            cfg.free_limits.pen_rolling_window = window;
        },
        |_| {},
    )
    .await;

    let group_id: GroupId = [0x91; 32];
    let (sk_a, id_a) = secret_and_peer_id(211);
    let (sk_b, id_b) = secret_and_peer_id(212);
    let ep_b = sk_b.public();

    acl_store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![
                AclEntry::from_raw(id_a, group_id, PlanTier::Free, true),
                AclEntry::from_raw(id_b, group_id, PlanTier::Free, true),
            ],
        })
        .unwrap();

    // 1. Connect A and B and send 1,500 bytes (below 2,000-byte cap).
    let mut ws_a = connect_v3_client(relay_url.clone(), sk_a.clone())
        .await
        .expect("A connects");
    let mut ws_b = connect_v3_client(relay_url.clone(), sk_b.clone())
        .await
        .expect("B connects");

    ws_a.send(ClientToRelayMsg::Datagrams {
        dst_endpoint_id: ep_b,
        datagrams: Datagrams::from(vec![0xAB; 1500]),
    })
    .await
    .unwrap();

    let got = tokio::time::timeout(Duration::from_secs(2), ws_b.next())
        .await
        .expect("B must receive initial 1500B packet")
        .unwrap()
        .unwrap();
    assert!(matches!(got, RelayToClientMsg::Datagrams { .. }));
    assert!(router.pen_window_bytes(&group_id) >= 1500);
    assert_eq!(metrics.packets_rate_limited_total.load(Ordering::Relaxed), 0);

    // 2. Disconnect BOTH peers so the group bucket is completely reaped!
    drop(ws_a);
    drop(ws_b);
    for _ in 0..40 {
        if router.active_group_count() == 0 && router.active_peer_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(router.active_group_count(), 0, "empty group must be reaped");
    assert_eq!(router.active_peer_count(), 0);
    assert!(
        router.pen_window_bytes(&group_id) >= 1500,
        "rolling byte counter MUST persist across empty-group reap"
    );

    // 3. Immediately reconnect A and B and send 1,000 bytes (1500 + 1000 > 2000 cap).
    let mut ws_a2 = connect_v3_client(relay_url.clone(), sk_a)
        .await
        .expect("A reconnects");
    let ws_b2 = connect_v3_client(relay_url.clone(), sk_b)
        .await
        .expect("B reconnects");

    ws_a2
        .send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: ep_b,
            datagrams: Datagrams::from(vec![0xCD; 1000]),
        })
        .await
        .unwrap();

    // Wait briefly for relay to process and drop the over-cap frame.
    let mut saw_rate_drop = false;
    for _ in 0..40 {
        if metrics.packets_rate_limited_total.load(Ordering::Relaxed) >= 1 {
            saw_rate_drop = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_rate_drop,
        "disconnect + reconnect MUST NOT reset per-pen rolling byte cap (1500 + 1000 > 2000)"
    );

    // 4. Disconnect again, let the rolling window naturally expire, and confirm lazy pruning reclaims memory.
    drop(ws_a2);
    drop(ws_b2);
    for _ in 0..40 {
        if router.active_group_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(window + Duration::from_millis(150)).await;
    router.prune_expired_pen_windows();
    assert_eq!(
        router.pen_window_count(),
        0,
        "expired inactive pen_windows must be pruned cleanly"
    );
    assert_eq!(router.pen_window_bytes(&group_id), 0);

    server.shutdown().await;
}
