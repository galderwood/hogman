//! Unit tests for `#4423` Admin UI session lifecycle hardening:
//! - 2h sliding idle TTL (extended ONLY by authenticated non-SSE, non-WS HTTP API calls;
//!   WS auth/pings/frames NEVER extend the idle timer)
//! - 12h hard absolute lifetime cap (NEVER extendable by activity)
//! - Max 4 concurrent sessions (5th pairing evicts oldest)
//! - Cross-process `admin_logout_epoch` (`hogman admin --logout-all`) immediate invalidation.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_websockets::{ClientBuilder, Message};

use crate::state::bump_admin_logout_epoch;

use super::{
    AdminUiConfig, AdminUiServer, DEFAULT_SESSION_ABSOLUTE_TTL, DEFAULT_SESSION_IDLE_TTL,
    MAX_CONCURRENT_SESSIONS,
};

async fn raw_http(addr: SocketAddr, req_bytes: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req_bytes).await.expect("write");
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

async fn login(addr: SocketAddr, code: &str) -> String {
    let port = addr.port();
    let body = serde_json::json!({ "code": code }).to_string();
    let req = format!(
        "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp = raw_http(addr, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "login failed: {resp}");
    let (_, json_str) = resp.split_once("\r\n\r\n").expect("http body");
    let v: serde_json::Value = serde_json::from_str(json_str).expect("login json");
    v["token"].as_str().expect("token").to_owned()
}

async fn status_code(addr: SocketAddr, token: &str) -> u16 {
    let port = addr.port();
    let req = format!(
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let resp = raw_http(addr, req.as_bytes()).await;
    if resp.starts_with("HTTP/1.1 200") {
        200
    } else if resp.starts_with("HTTP/1.1 401") {
        401
    } else {
        panic!("unexpected status response: {resp}");
    }
}

async fn connect_ws(
    addr: SocketAddr,
    token: &str,
) -> tokio_websockets::WebSocketStream<tokio_websockets::MaybeTlsStream<TcpStream>> {
    let port = addr.port();
    let uri = format!("ws://127.0.0.1:{port}/api/ws");
    let (mut ws, _) = ClientBuilder::new()
        .uri(&uri)
        .unwrap()
        .add_header(
            http::header::ORIGIN,
            http::HeaderValue::from_str(&format!("http://127.0.0.1:{port}")).unwrap(),
        )
        .unwrap()
        .add_header(
            http::HeaderName::from_static("sec-fetch-site"),
            http::HeaderValue::from_static("same-origin"),
        )
        .unwrap()
        .connect()
        .await
        .expect("ws connect");
    ws.send(Message::text(
        serde_json::json!({ "type": "auth", "token": token }).to_string(),
    ))
    .await
    .unwrap();
    let first = ws.next().await.unwrap().unwrap();
    assert!(first.as_text().unwrap_or("").contains("\"auth_ok\""));
    ws
}

#[test]
fn default_session_constants_match_spec_4423() {
    assert_eq!(DEFAULT_SESSION_IDLE_TTL, Duration::from_secs(2 * 60 * 60));
    assert_eq!(
        DEFAULT_SESSION_ABSOLUTE_TTL,
        Duration::from_secs(12 * 60 * 60)
    );
    assert_eq!(MAX_CONCURRENT_SESSIONS, 4);
}

#[tokio::test]
async fn idle_ttl_slides_on_http_api_not_ws_and_hard_caps_at_absolute_ttl() {
    let server = AdminUiServer::start(AdminUiConfig {
        session_idle_ttl: Duration::from_millis(500),
        session_absolute_ttl: Duration::from_millis(1_300),
        ..AdminUiConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();

    // A. Unused session expires after idle TTL (500ms).
    let tok_idle = login(addr, server.initial_pairing_code()).await;
    assert_eq!(status_code(addr, &tok_idle).await, 200);
    tokio::time::sleep(Duration::from_millis(620)).await;
    assert_eq!(
        status_code(addr, &tok_idle).await,
        401,
        "unused session MUST expire after idle TTL"
    );

    // B. Authenticated HTTP API calls extend sliding idle past 500ms, but NEVER past 1300ms absolute cap!
    let code_b = server.regenerate_pairing_code().unwrap();
    let tok_abs = login(addr, &code_b).await;
    tokio::time::sleep(Duration::from_millis(280)).await;
    assert_eq!(
        status_code(addr, &tok_abs).await,
        200,
        "HTTP API at 280ms must succeed and reset sliding idle timer"
    );
    tokio::time::sleep(Duration::from_millis(280)).await;
    // Now at ~560ms (> 500ms idle TTL!) -> MUST still succeed because HTTP at 280ms slid idle!
    assert_eq!(
        status_code(addr, &tok_abs).await,
        200,
        "HTTP API at ~560ms must still succeed thanks to sliding idle reset"
    );
    tokio::time::sleep(Duration::from_millis(280)).await;
    assert_eq!(status_code(addr, &tok_abs).await, 200);
    // Cross the 1300ms hard absolute cap: MUST expire even while continuously active!
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert_eq!(
        status_code(addr, &tok_abs).await,
        401,
        "12h hard absolute cap MUST expire session even under continuous HTTP API activity"
    );

    // C. WebSocket Ping/GetStatus frames MUST NOT extend the sliding idle timer!
    let code_c = server.regenerate_pairing_code().unwrap();
    let tok_ws = login(addr, &code_c).await;
    let mut ws = connect_ws(addr, &tok_ws).await;
    let start = std::time::Instant::now();
    let mut closed = false;
    for _ in 0..12 {
        tokio::time::sleep(Duration::from_millis(90)).await;
        if ws
            .send(Message::text(r#"{"type":"ping"}"#.to_owned()))
            .await
            .is_err()
        {
            closed = true;
            break;
        }
        match tokio::time::timeout(Duration::from_millis(120), ws.next()).await {
            Ok(Some(Ok(msg))) if msg.is_close() => {
                closed = true;
                break;
            }
            Ok(None) | Ok(Some(Err(_))) => {
                closed = true;
                break;
            }
            _ => {}
        }
    }
    assert!(
        closed && start.elapsed() < Duration::from_millis(1_150),
        "WS pings MUST NOT extend idle TTL (closed={closed}, elapsed={:?})",
        start.elapsed()
    );
    assert_eq!(
        status_code(addr, &tok_ws).await,
        401,
        "WS-only session MUST be expired after idle TTL"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn fifth_pairing_evicts_oldest_session_enforcing_max_4_cap() {
    let server = AdminUiServer::start(AdminUiConfig::default())
        .await
        .unwrap();
    let addr = server.local_addr();

    let mut tokens = Vec::new();
    tokens.push(login(addr, server.initial_pairing_code()).await);
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let code = server.regenerate_pairing_code().unwrap();
        tokens.push(login(addr, &code).await);
    }
    assert_eq!(tokens.len(), MAX_CONCURRENT_SESSIONS);
    for (idx, tok) in tokens.iter().enumerate() {
        assert_eq!(
            status_code(addr, tok).await,
            200,
            "session #{idx} must be active before 5th pairing"
        );
    }

    // 5th pairing MUST evict session #0 (oldest by created_at) while keeping #1, #2, #3, #4!
    tokio::time::sleep(Duration::from_millis(5)).await;
    let code5 = server.regenerate_pairing_code().unwrap();
    let tok5 = login(addr, &code5).await;

    assert_eq!(
        status_code(addr, &tokens[0]).await,
        401,
        "5th pairing MUST evict the oldest session"
    );
    for tok in &tokens[1..] {
        assert_eq!(status_code(addr, tok).await, 200);
    }
    assert_eq!(status_code(addr, &tok5).await, 200);

    server.shutdown().await;
}

#[tokio::test]
async fn bump_admin_logout_epoch_immediately_invalidates_all_active_sessions() {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-admin-epoch-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let server = AdminUiServer::start(AdminUiConfig {
        state_dir: Some(state_dir.clone()),
        ..AdminUiConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();

    let tok1 = login(addr, server.initial_pairing_code()).await;
    let code2 = server.regenerate_pairing_code().unwrap();
    let tok2 = login(addr, &code2).await;
    let mut ws1 = connect_ws(addr, &tok1).await;

    assert_eq!(status_code(addr, &tok1).await, 200);
    assert_eq!(status_code(addr, &tok2).await, 200);

    // Cross-process `hogman admin --logout-all` bumps `<state_dir>/admin_logout_epoch`!
    let new_epoch = bump_admin_logout_epoch(&state_dir).unwrap();
    assert_eq!(new_epoch, 1);

    // Both existing HTTP tokens MUST immediately return 401!
    assert_eq!(status_code(addr, &tok1).await, 401);
    assert_eq!(status_code(addr, &tok2).await, 401);

    // Active WebSocket MUST also terminate promptly on epoch bump.
    let ws_closed = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(item) = ws1.next().await {
            match item {
                Ok(msg) if msg.is_close() => return true,
                Err(_) => return true,
                _ => {}
            }
        }
        true
    })
    .await
    .expect("WS must close promptly after admin_logout_epoch bump");
    assert!(ws_closed);

    // Pairing a brand-new session AFTER the epoch bump works cleanly!
    let code3 = server.regenerate_pairing_code().unwrap();
    let tok3 = login(addr, &code3).await;
    assert_eq!(status_code(addr, &tok3).await, 200);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}
