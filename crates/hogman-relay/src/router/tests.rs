use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use futures_util::StreamExt;

use super::framing::derive_ws_accept_key;
use super::quota::RollingByteWindow;
use super::{HogmanWsStream, RouterConfig};
use crate::metrics::RelayMetrics;

#[test]
fn rfc6455_websocket_accept_vector() {
    assert_eq!(
        derive_ws_accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn free_pool_cap_always_reserves_at_least_30_percent_for_paid() {
    let mut cfg = RouterConfig::new(["https://relay.example.com".to_string()]).unwrap();
    cfg.max_total_connections = 100;
    cfg.paid_reserve_percent = 30;
    assert_eq!(cfg.max_free_connections(), 70);

    // Even if caller sets paid_reserve_percent < 30, clamp enforces >= 30%.
    cfg.paid_reserve_percent = 5;
    assert_eq!(cfg.max_free_connections(), 70);

    cfg.max_total_connections = 10;
    cfg.paid_reserve_percent = 30;
    assert_eq!(cfg.max_free_connections(), 7);
}

#[test]
fn rolling_byte_window_enforces_cap_and_expires() {
    let win = RollingByteWindow::new(Duration::from_millis(200));
    let t0 = Instant::now();
    assert!(win.try_consume(600, 1000, t0));
    assert!(win.try_consume(400, 1000, t0));
    assert!(!win.try_consume(1, 1000, t0));

    // After full rolling window elapses, capacity recovers.
    let t1 = t0 + Duration::from_millis(250);
    assert!(win.try_consume(900, 1000, t1));
}

#[tokio::test]
async fn hogman_ws_stream_flushes_ping_burst_and_accounts_bytes() {
    use tokio::io::AsyncWriteExt;

    let (server_io, mut client_io) = tokio::io::duplex(2048);
    let ws = tokio_websockets::ServerBuilder::new().serve(server_io);
    let (mut framed, last_bytes) = HogmanWsStream::new(ws);
    let ctrl_bytes = framed.control_rx_bytes();

    // Send 8 masked WebSocket Ping frames (within burst=10) followed by binary frame "ok".
    // Client-to-server frames must be masked per RFC 6455 (mask key = [0,0,0,0]).
    let mut raw = Vec::new();
    for _ in 0..8 {
        raw.extend_from_slice(&[0x89, 0x80, 0x00, 0x00, 0x00, 0x00]);
    }
    raw.extend_from_slice(&[0x82, 0x82, 0x00, 0x00, 0x00, 0x00, b'o', b'k']);

    let drain_task = tokio::spawn(async move {
        client_io.write_all(&raw).await.unwrap();
        let _ = tokio::io::copy(&mut client_io, &mut tokio::io::sink()).await;
    });

    let payload = tokio::time::timeout(Duration::from_secs(2), framed.next())
        .await
        .expect("pong-flood workaround should not stall")
        .expect("binary frame")
        .expect("ok payload");
    assert_eq!(payload.as_ref(), b"ok");
    assert_eq!(last_bytes.load(Ordering::Relaxed), 2);
    assert_eq!(ctrl_bytes.load(Ordering::Relaxed), 8 * 2);
    drain_task.abort();
}

#[tokio::test]
async fn redteam_a_m5_ws_rfc6455_ping_flood_rate_limited_and_byte_accounted() {
    use tokio::io::AsyncWriteExt;

    // 1. Ping flood (> burst) terminates stream, accounts bytes in pen_window, and increments pings_dropped_total.
    let (server_io, mut client_io) = tokio::io::duplex(8192);
    let ws = tokio_websockets::ServerBuilder::new().serve(server_io);
    let (mut framed, _last_bytes) = HogmanWsStream::new(ws);
    let metrics = Arc::new(RelayMetrics::new());
    let pen_window = Arc::new(RollingByteWindow::new(Duration::from_secs(60)));
    framed.configure_control_accounting(pen_window.clone(), metrics.clone(), 4, 0.1);
    let ctrl_bytes = framed.control_rx_bytes();

    let mut raw = Vec::new();
    // 6 masked Ping frames each with 100-byte payload (within 125B limit, exceeds burst=4).
    for _ in 0..6 {
        raw.extend_from_slice(&[0x89, 0x80 | 100, 0x00, 0x00, 0x00, 0x00]);
        raw.extend_from_slice(&[0x55u8; 100]);
    }

    let drain_task = tokio::spawn(async move {
        let _ = client_io.write_all(&raw).await;
        let _ = tokio::io::copy(&mut client_io, &mut tokio::io::sink()).await;
    });

    let res = tokio::time::timeout(Duration::from_secs(2), framed.next())
        .await
        .expect("ping flood should terminate promptly");
    assert!(
        matches!(res, Some(Err(_))),
        "expected ping flood error, got {res:?}"
    );
    assert_eq!(metrics.pings_dropped_total.load(Ordering::Relaxed), 1);
    // 5 pings processed before 5th tripped burst=4 -> 5 * (100 + 2) = 510 bytes accounted!
    assert_eq!(ctrl_bytes.load(Ordering::Relaxed), 5 * 102);
    // Confirm pen_window recorded those bytes too (cap=500 must now fail).
    assert!(!pen_window.try_consume(1, 500, Instant::now()));
    drain_task.abort();

    // 2. Oversized RFC 6455 Ping (> 125 bytes, using 16-bit extended len=126) rejected!
    let (server_io2, mut client_io2) = tokio::io::duplex(2048);
    let ws2 = tokio_websockets::ServerBuilder::new().serve(server_io2);
    let (mut framed2, _) = HogmanWsStream::new(ws2);
    let mut oversized = vec![0x89, 0x80 | 126, 0x00, 126, 0x00, 0x00, 0x00, 0x00];
    oversized.extend_from_slice(&[0xAAu8; 126]);
    let drain_task2 = tokio::spawn(async move {
        let _ = client_io2.write_all(&oversized).await;
        let _ = tokio::io::copy(&mut client_io2, &mut tokio::io::sink()).await;
    });
    let res2 = tokio::time::timeout(Duration::from_secs(2), framed2.next())
        .await
        .expect("oversized ping should error promptly");
    assert!(matches!(res2, Some(Err(_))), "expected error, got {res2:?}");
    drain_task2.abort();
}
