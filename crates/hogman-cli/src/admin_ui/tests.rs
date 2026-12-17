use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, StatusCode, header};
use tokio_websockets::Message;

use super::auth::{
    HEADER_SEC_FETCH_SITE, PairingCodeManager, PairingVerifyResult, compute_ws_accept_key,
    normalize_pairing_code,
};
use super::*;

#[test]
fn pairing_code_has_at_least_64_bits_entropy_and_5_failure_lockout() {
    let (mgr, code) = PairingCodeManager::new(DEFAULT_PAIRING_TTL).expect("create manager");
    let normalized = normalize_pairing_code(&code);
    assert_eq!(normalized.len(), 16); // 16 * 5 = 80 bits >= 64 bits

    // 4 failed attempts leave 1 remaining.
    for i in 1..=4 {
        assert_eq!(
            mgr.verify_and_consume("AAAA-AAAA-AAAA-AAAA"),
            PairingVerifyResult::Invalid {
                remaining_attempts: 5 - i
            }
        );
        assert!(!mgr.is_locked_out());
    }

    // 5th failed attempt immediately invalidates the active code and locks out.
    assert_eq!(
        mgr.verify_and_consume("BBBB-BBBB-BBBB-BBBB"),
        PairingVerifyResult::LockedOutInvalidated
    );
    assert!(mgr.is_locked_out());
    assert!(!mgr.has_active_code());

    // Submitting the previously valid code MUST now fail!
    assert_eq!(
        mgr.verify_and_consume(&code),
        PairingVerifyResult::LockedOutInvalidated
    );

    // Forced regeneration restores a fresh code and clears lockout.
    let new_code = mgr.regenerate().expect("regenerate");
    assert_ne!(&*new_code, &*code);
    assert!(!mgr.is_locked_out());
    assert_eq!(mgr.verify_and_consume(&new_code), PairingVerifyResult::Valid);
    // Single-use: replaying the same code fails.
    assert_eq!(
        mgr.verify_and_consume(&new_code),
        PairingVerifyResult::ExpiredOrConsumed
    );
}

#[test]
fn ws_accept_key_matches_rfc_6455_vector() {
    assert_eq!(
        compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

async fn http_exchange(addr: SocketAddr, req: &[u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    stream.flush().await.expect("flush");
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                resp.extend_from_slice(&buf[..n]);
                if let Some(body_start) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head_str = String::from_utf8_lossy(&resp[..body_start]);
                    if let Some(cl_line) = head_str
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                        && let Some(val) = cl_line.split_once(':').map(|(_, v)| v.trim())
                        && let Ok(cl) = val.parse::<usize>()
                        && resp.len() >= body_start + 4 + cl
                    {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

async fn login_with_code(addr: SocketAddr, code: &str) -> String {
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let body = format!("{{\"code\":\"{code}\"}}");
    let req = format!(
        "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp = http_exchange(addr, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "login failed: {resp}");
    let (_, json_str) = resp.split_once("\r\n\r\n").unwrap();
    serde_json::from_str::<serde_json::Value>(json_str).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn connect_authed_ws(
    addr: SocketAddr,
    token: &str,
) -> tokio_websockets::WebSocketStream<tokio_websockets::MaybeTlsStream<tokio::net::TcpStream>> {
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let uri: http::Uri = format!("ws://127.0.0.1:{port}/api/ws").parse().unwrap();
    let (mut ws, resp) = tokio_websockets::ClientBuilder::from_uri(uri)
        .add_header(header::ORIGIN, HeaderValue::from_str(&origin).unwrap())
        .unwrap()
        .add_header(HEADER_SEC_FETCH_SITE, HeaderValue::from_static("same-origin"))
        .unwrap()
        .connect()
        .await
        .expect("ws connect");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws.send(Message::text(format!(
        "{{\"type\":\"auth\",\"token\":\"{token}\"}}"
    )))
    .await
    .expect("send auth");
    let first = ws.next().await.expect("auth reply").expect("ws frame");
    assert!(
        first.as_text().unwrap_or("").contains("\"auth_ok\""),
        "expected auth_ok, got: {first:?}"
    );
    ws
}

#[tokio::test]
async fn session_ttl_expiry_rejects_http_and_terminates_active_websocket() {
    let server = AdminUiServer::start(AdminUiConfig {
        session_ttl: Duration::from_millis(80),
        ..AdminUiConfig::default()
    })
    .await
    .expect("start admin ui");
    let addr = server.local_addr();
    let port = addr.port();

    let token = login_with_code(addr, server.initial_pairing_code()).await;
    let mut ws = connect_authed_ws(addr, &token).await;

    // Before expiry, `/api/status` succeeds.
    let status_req = format!(
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let ok_resp = http_exchange(addr, status_req.as_bytes()).await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");

    // Active WebSocket must receive a close frame (or terminate) once session TTL expires.
    let closed_frame = tokio::time::timeout(Duration::from_secs(1), ws.next())
        .await
        .expect("WS did not terminate after session TTL expiry");
    match closed_frame {
        None => {}
        Some(Ok(msg)) => assert!(msg.is_close(), "expected Close frame, got: {msg:?}"),
        Some(Err(_)) => {}
    }

    // After expiry, HTTP `/api/status` returns 401 and expired token is pruned.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let expired_resp = http_exchange(addr, status_req.as_bytes()).await;
    assert!(
        expired_resp.starts_with("HTTP/1.1 401"),
        "expected 401 after TTL expiry, got: {expired_resp}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn post_logout_immediately_terminates_active_ws_for_revoked_session_only() {
    let server = AdminUiServer::start(AdminUiConfig::default())
        .await
        .expect("start admin ui");
    let addr = server.local_addr();
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");

    // Session 1
    let tok1 = login_with_code(addr, server.initial_pairing_code()).await;
    let mut ws1 = connect_authed_ws(addr, &tok1).await;

    // Session 2 (independent token)
    let code2 = server.regenerate_pairing_code().expect("regen");
    let tok2 = login_with_code(addr, &code2).await;
    let mut ws2 = connect_authed_ws(addr, &tok2).await;

    // Logout Session 1
    let logout_req = format!(
        "POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {tok1}\r\nConnection: close\r\n\r\n"
    );
    let logout_resp = http_exchange(addr, logout_req.as_bytes()).await;
    assert!(logout_resp.starts_with("HTTP/1.1 200 OK"), "got: {logout_resp}");

    // WS 1 MUST immediately close!
    let ws1_next = tokio::time::timeout(Duration::from_secs(1), ws1.next())
        .await
        .expect("WS 1 did not close immediately on logout");
    match ws1_next {
        None => {}
        Some(Ok(msg)) => assert!(msg.is_close(), "expected Close frame on logout, got: {msg:?}"),
        Some(Err(_)) => {}
    }

    // WS 2 MUST remain open and responsive to Ping!
    ws2.send(Message::text(r#"{"type":"ping"}"#))
        .await
        .expect("ping ws2");
    let pong = tokio::time::timeout(Duration::from_secs(1), ws2.next())
        .await
        .expect("ws2 pong timeout")
        .expect("ws2 frame")
        .expect("ws2 ok");
    assert!(pong.as_text().unwrap_or("").contains("\"pong\""));

    server.shutdown().await;
}

#[derive(Debug)]
struct BlockingApproveGate {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl OwnerConfirmGate for BlockingApproveGate {
    fn confirm(&self, _request: &OwnerMutationRequest) -> ConfirmFuture<'_> {
        let entered = self.entered.clone();
        let release = self.release.clone();
        Box::pin(async move {
            entered.notify_one();
            release.notified().await;
            OwnerConfirmDecision::Approved
        })
    }
}

#[tokio::test]
async fn owner_mutate_rejects_with_401_if_logged_out_during_confirmation_prompt() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(BlockingApproveGate {
        entered: entered.clone(),
        release: release.clone(),
    });

    let server = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: gate,
        ..AdminUiConfig::default()
    })
    .await
    .expect("start admin ui");
    let addr = server.local_addr();
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");

    let token = login_with_code(addr, server.initial_pairing_code()).await;
    let payload = serde_json::to_string(&OwnerMutationRequest {
        kind: OwnerMutationKind::RevokeDevice,
        pen_slug: "myfarm".to_string(),
        target: "deadbeef".to_string(),
        summary: "revoke device".to_string(),
        reactivated_devices: Vec::new(),
    })
    .unwrap();
    let mutate_req = format!(
        "POST /api/owner/mutate HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );

    let mutate_task = tokio::spawn(async move { http_exchange(addr, mutate_req.as_bytes()).await });

    // Wait until the handler is blocked inside `owner_confirm_gate.confirm()`.
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("confirm gate not entered");

    // Log out the session while the confirmation prompt is pending.
    let logout_req = format!(
        "POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let logout_resp = http_exchange(addr, logout_req.as_bytes()).await;
    assert!(logout_resp.starts_with("HTTP/1.1 200 OK"));

    // Release confirmation prompt as Approved -> handler MUST re-check session and return 401!
    release.notify_one();
    let mutate_resp = mutate_task.await.expect("join mutate");
    assert!(
        mutate_resp.starts_with("HTTP/1.1 401"),
        "expected 401 after mid-prompt logout, got: {mutate_resp}"
    );

    // Verify zero mutations were applied to the snapshot.
    let fresh_code = server.regenerate_pairing_code().expect("regen");
    let fresh_tok = login_with_code(addr, &fresh_code).await;
    let status_req = format!(
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {fresh_tok}\r\nConnection: close\r\n\r\n"
    );
    let status_resp = http_exchange(addr, status_req.as_bytes()).await;
    assert!(status_resp.starts_with("HTTP/1.1 200 OK"));
    let (_, status_body) = status_resp.split_once("\r\n\r\n").unwrap();
    let snap: AdminDashboardSnapshot = serde_json::from_str(status_body).unwrap();
    assert!(
        snap.applied_mutations.is_empty(),
        "mutation must not be applied after mid-prompt logout: {:?}",
        snap.applied_mutations
    );

    server.shutdown().await;
}
