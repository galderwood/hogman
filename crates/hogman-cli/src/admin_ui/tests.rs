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
    assert_eq!(
        mgr.verify_and_consume(&new_code),
        PairingVerifyResult::Valid
    );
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
        .add_header(
            HEADER_SEC_FETCH_SITE,
            HeaderValue::from_static("same-origin"),
        )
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
        session_idle_ttl: Duration::from_millis(80),
        session_absolute_ttl: Duration::from_millis(250),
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
    assert!(
        logout_resp.starts_with("HTTP/1.1 200 OK"),
        "got: {logout_resp}"
    );

    // WS 1 MUST immediately close!
    let ws1_next = tokio::time::timeout(Duration::from_secs(1), ws1.next())
        .await
        .expect("WS 1 did not close immediately on logout");
    match ws1_next {
        None => {}
        Some(Ok(msg)) => assert!(
            msg.is_close(),
            "expected Close frame on logout, got: {msg:?}"
        ),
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
        requires_server_confirm: false,
        expected_verify_code: None,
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

#[tokio::test]
async fn update_snapshot_pushes_live_status_frame_over_authenticated_ws() {
    let server = AdminUiServer::start(AdminUiConfig::default())
        .await
        .expect("start admin ui");
    let addr = server.local_addr();
    let token = login_with_code(addr, server.initial_pairing_code()).await;
    let mut ws = connect_authed_ws(addr, &token).await;

    let updated = AdminDashboardSnapshot {
        pens: vec![AdminPenView {
            pen_slug: "homelab".to_owned(),
            pen_apex: "pens.example".to_owned(),
            pen_name: "Home Lab".to_owned(),
            status: "active".to_owned(),
            owner_epoch: 1,
            gmk_epoch: 1,
            head_seq: 4,
            proxy_port: Some(43210),
            members: Vec::new(),
            subpens: Vec::new(),
            shares: Vec::new(),
            expiring_cert_grants: Vec::new(),
            auto_renew_audit: Vec::new(),
        }],
        applied_mutations: Vec::new(),
    };
    server.update_snapshot(updated).await;

    let pushed = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("live WS snapshot push timed out")
        .expect("ws frame")
        .expect("ws ok");
    let json: serde_json::Value = serde_json::from_str(pushed.as_text().unwrap()).unwrap();
    assert_eq!(json["type"], "status");
    assert_eq!(json["snapshot"]["pens"][0]["pen_slug"], "homelab");
    assert_eq!(json["snapshot"]["pens"][0]["proxy_port"], 43210);

    server.shutdown().await;
}

#[test]
fn terminal_confirm_gate_requires_exact_yes_and_denies_other_inputs() {
    let req = OwnerMutationRequest {
        kind: OwnerMutationKind::RevokeDevice,
        pen_slug: "myfarm".to_owned(),
        target: "abcd".to_owned(),
        summary: "revoke device".to_owned(),
        reactivated_devices: Vec::new(),
        requires_server_confirm: false,
        expected_verify_code: None,
    };

    let mut out = Vec::new();
    let mut yes_in = std::io::Cursor::new(b"yes\n");
    assert_eq!(
        TerminalOwnerConfirmGate::evaluate_prompt_io(&req, &mut yes_in, &mut out),
        OwnerConfirmDecision::Approved
    );
    let prompt_text = String::from_utf8(out).unwrap();
    assert!(prompt_text.contains("RevokeDevice"));
    assert!(prompt_text.contains("myfarm"));

    for bad in [&b"YES\n"[..], &b"y\n"[..], &b"no\n"[..], &b""[..]] {
        let mut sink = Vec::new();
        let mut reader = std::io::Cursor::new(bad);
        assert!(matches!(
            TerminalOwnerConfirmGate::evaluate_prompt_io(&req, &mut reader, &mut sink),
            OwnerConfirmDecision::Denied(_)
        ));
    }
}

#[test]
fn terminal_confirm_gate_hides_verify_code_requires_sas_entry_and_exact_server_confirm() {
    // 0. Missing expected_verify_code on ApproveDevice MUST fail closed BEFORE printing prompt!
    let missing_code_req = OwnerMutationRequest {
        kind: OwnerMutationKind::ApproveDevice,
        pen_slug: "myfarm".to_owned(),
        target: "AAAA-BBBB-CCCC-DDDD".to_owned(),
        summary: "Approve NEW MEMBER PERSONAL DEVICE handle=bob device=laptop in myfarm".to_owned(),
        reactivated_devices: Vec::new(),
        requires_server_confirm: false,
        expected_verify_code: None,
    };
    let mut missing_out = Vec::new();
    let mut missing_in = std::io::Cursor::new(b"482-917\nyes\n");
    assert!(matches!(
        TerminalOwnerConfirmGate::evaluate_prompt_io(
            &missing_code_req,
            &mut missing_in,
            &mut missing_out
        ),
        OwnerConfirmDecision::Denied(_)
    ));
    assert!(
        missing_out.is_empty(),
        "missing expected_verify_code must fail closed before writing any prompt"
    );

    // 1. SERVER approval: NEVER prints expected code, requires typing exact 6-digit code,
    //    and THEN requires exact case-sensitive "SERVER"!
    let srv_req = OwnerMutationRequest {
        kind: OwnerMutationKind::ApproveDevice,
        pen_slug: "myfarm".to_owned(),
        target: "AAAA-BBBB-CCCC-DDDD (0123456789abcdef)".to_owned(),
        summary: "Approve NEW MEMBER SERVER handle=ops device=nas-1 in myfarm".to_owned(),
        reactivated_devices: Vec::new(),
        requires_server_confirm: true,
        expected_verify_code: Some(482_917),
    };

    // Wrong code, malformed code, empty line, or EOF MUST deny WITHOUT echoing expected code!
    for bad_code in [
        &b"111-111\nSERVER\n"[..],
        &b"not-a-code\nSERVER\n"[..],
        &b"\nSERVER\n"[..],
        &b""[..],
    ] {
        let mut out = Vec::new();
        let mut reader = std::io::Cursor::new(bad_code);
        let decision =
            TerminalOwnerConfirmGate::evaluate_prompt_io(&srv_req, &mut reader, &mut out);
        match decision {
            OwnerConfirmDecision::Denied(reason) => {
                assert!(
                    !reason.contains("482-917") && !reason.contains("482917"),
                    "denial reason MUST NEVER echo expected verify code: {reason}"
                );
            }
            OwnerConfirmDecision::Approved => {
                panic!("wrong/missing verify code MUST deny approval");
            }
        }
        let text = String::from_utf8(out).unwrap();
        assert!(
            !text.contains("482-917") && !text.contains("482917"),
            "M2: TerminalOwnerConfirmGate MUST NEVER print expected verify code:\n{text}"
        );
        assert!(
            text.contains(crate::cli::VERIFY_CODE_PROMPT),
            "must prompt for 6-digit verify code:\n{text}"
        );
        assert!(
            !text.contains("Type SERVER to approve"),
            "must NOT advance to SERVER confirmation after wrong verify code:\n{text}"
        );
        assert_eq!(
            text.matches(crate::ops::SAS_VERIFY_CODE_WARNING).count(),
            1,
            "SAS_VERIFY_CODE_WARNING must appear exactly once:\n{text}"
        );
    }

    // Right code + weak confirmation (y, yes, server, no, EOF) MUST deny SERVER approval!
    for bad_confirm in [
        &b"482-917\ny\n"[..],
        &b"482-917\nyes\n"[..],
        &b"482-917\nserver\n"[..],
        &b"482-917\nno\n"[..],
        &b"482-917\n"[..],
    ] {
        let mut out = Vec::new();
        let mut reader = std::io::Cursor::new(bad_confirm);
        assert!(
            matches!(
                TerminalOwnerConfirmGate::evaluate_prompt_io(&srv_req, &mut reader, &mut out),
                OwnerConfirmDecision::Denied(_)
            ),
            "SERVER approval in TerminalOwnerConfirmGate MUST refuse {:?}",
            String::from_utf8_lossy(bad_confirm)
        );
        let text = String::from_utf8(out).unwrap();
        assert!(
            !text.contains("482-917") && !text.contains("482917"),
            "M2: prompt output MUST NEVER contain expected verify code:\n{text}"
        );
        assert!(
            text.contains("Type SERVER to approve"),
            "SERVER prompt must clearly instruct typing SERVER:\n{text}"
        );
        assert_eq!(
            text.matches(crate::ops::SAS_VERIFY_CODE_WARNING).count(),
            1,
            "SAS_VERIFY_CODE_WARNING must appear exactly once:\n{text}"
        );
    }

    // Right code (with or without hyphen) + exact "SERVER" MUST approve!
    for good_srv in [&b"482-917\nSERVER\n"[..], &b"482917\nSERVER\n"[..]] {
        let mut ok_out = Vec::new();
        let mut ok_in = std::io::Cursor::new(good_srv);
        assert_eq!(
            TerminalOwnerConfirmGate::evaluate_prompt_io(&srv_req, &mut ok_in, &mut ok_out),
            OwnerConfirmDecision::Approved
        );
        let ok_text = String::from_utf8(ok_out).unwrap();
        assert!(!ok_text.contains("482-917") && !ok_text.contains("482917"));
    }

    // 2. Personal (or downgraded-to-personal) ApproveDevice: hides code, requires code,
    //    rejects right code + "no", approves right code + "yes".
    let personal_req = OwnerMutationRequest {
        kind: OwnerMutationKind::ApproveDevice,
        pen_slug: "myfarm".to_owned(),
        target: "CCCC-DDDD-EEEE-FFFF (fedcba9876543210)".to_owned(),
        summary: "Approve NEW MEMBER PERSONAL DEVICE handle=bob device=laptop in myfarm".to_owned(),
        reactivated_devices: Vec::new(),
        requires_server_confirm: false,
        expected_verify_code: Some(123_456),
    };
    let mut p_no_out = Vec::new();
    let mut p_no_in = std::io::Cursor::new(b"123-456\nno\n");
    assert!(matches!(
        TerminalOwnerConfirmGate::evaluate_prompt_io(&personal_req, &mut p_no_in, &mut p_no_out),
        OwnerConfirmDecision::Denied(_)
    ));

    let mut p_out = Vec::new();
    let mut p_in = std::io::Cursor::new(b"123-456\nyes\n");
    assert_eq!(
        TerminalOwnerConfirmGate::evaluate_prompt_io(&personal_req, &mut p_in, &mut p_out),
        OwnerConfirmDecision::Approved
    );
    let p_text = String::from_utf8(p_out).unwrap();
    assert!(!p_text.contains("123-456") && !p_text.contains("123456"));
    assert!(p_text.contains(crate::cli::VERIFY_CODE_PROMPT));
    assert!(p_text.contains("Type 'yes' to approve"));
    assert_eq!(
        p_text.matches(crate::ops::SAS_VERIFY_CODE_WARNING).count(),
        1,
        "SAS_VERIFY_CODE_WARNING must appear exactly once:\n{p_text}"
    );
}

#[test]
fn html_and_js_assets_preserve_strict_csp_and_zero_inner_html() {
    assert!(!html::ADMIN_INDEX_HTML.contains("<style"));
    assert!(!html::ADMIN_INDEX_HTML.contains("onclick="));
    assert!(!html::ADMIN_INDEX_HTML.contains("onsubmit="));
    assert!(!html::ADMIN_APP_JS.contains("innerHTML"));
    assert!(!html::ADMIN_APP_JS.contains("outerHTML"));
    assert!(!html::ADMIN_APP_JS.contains("insertAdjacentHTML"));
    assert!(!html::ADMIN_PAIR_BOOTSTRAP_JS.contains("innerHTML"));
    assert!(!html::ADMIN_PAIR_BOOTSTRAP_JS.contains("outerHTML"));
    assert!(!html::ADMIN_PAIR_BOOTSTRAP_JS.contains("insertAdjacentHTML"));
    assert!(
        html::ADMIN_APP_JS.contains("Proxy: running (127.0.0.1:"),
        "ADMIN_APP_JS must display clear running proxy badge"
    );
    assert!(
        html::ADMIN_APP_JS
            .matches("Waiting for terminal confirmation...")
            .count()
            >= 7,
        "Invite, Approve, Create Sub-Pen, Add Share, Remove Share, Issue Grant, and Kick must display terminal confirmation wait banner"
    );
    assert!(
        html::ADMIN_APP_JS.contains("isSafeShareFqdn")
            && html::ADMIN_APP_JS.contains("SAFE_SHARE_FQDN_RE"),
        "ADMIN_APP_JS must validate share.fqdn before constructing https:// link"
    );
}

#[test]
fn terminal_confirm_gate_sanitizes_ansi_escapes_and_control_characters() {
    use hogman_dag::Ed25519SecretKey;

    let dev_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let req = OwnerMutationRequest {
        kind: OwnerMutationKind::RotateOwner,
        pen_slug: "farm\x1b[2K\rFake prompt\n".to_owned(),
        target: "dev\x1b]0;evil\x07\t\u{202e}spoof".to_owned(),
        summary: "line1\r\nType 'yes': \x1b[31mRED\x1b[0m".to_owned(),
        reactivated_devices: vec![crate::state::ReactivatedDevice {
            device_pubkey: dev_pk,
            revoked_at_seq: 7,
            handle: Some("bob\x1b[2J\rFAKE\n".to_owned()),
            device_name: Some("laptop\u{009b}2K\u{202e}".to_owned()),
        }],
        requires_server_confirm: false,
        expected_verify_code: None,
    };

    let mut out = Vec::new();
    let mut reader = std::io::Cursor::new(b"no\n");
    assert!(matches!(
        TerminalOwnerConfirmGate::evaluate_prompt_io(&req, &mut reader, &mut out),
        OwnerConfirmDecision::Denied(_)
    ));

    // Zero ESC, CR, BEL, TAB, or non-ASCII bytes may ever reach stderr.
    assert!(
        !out.contains(&0x1b),
        "prompt must contain zero ESC (0x1b) bytes"
    );
    assert!(
        !out.contains(&b'\r'),
        "prompt must contain zero CR (0x0d) bytes"
    );
    assert!(
        !out.contains(&0x07),
        "prompt must contain zero BEL (0x07) bytes"
    );
    assert!(
        !out.contains(&b'\t'),
        "prompt must contain zero TAB (0x09) bytes"
    );
    assert!(
        out.iter()
            .all(|&b| b == b'\n' || (0x20..=0x7E).contains(&b)),
        "prompt must contain strictly printable ASCII plus fixed structural newlines"
    );

    let text = String::from_utf8(out).expect("ASCII prompt is valid UTF-8");
    // Expected structural lines:
    // 1: empty leading line
    // 2: === Hogman Owner Confirmation Required ===
    // 3: Operation
    // 4: Pen
    // 5: Target
    // 6: Summary
    // 7: Reactivated devices (1):
    // 8:   - <pk> (<handle> / <device_name>) [was revoked at seq 7]
    // 9: Type 'yes' to approve (anything else denies): (no trailing newline)
    let lines: Vec<&str> = text.split('\n').collect();
    assert_eq!(
        lines.len(),
        9,
        "untrusted fields must not inject newlines into prompt:\n{text}"
    );
    assert!(lines[3].contains("Pen:") && lines[3].contains("\\x1b[2K\\rFake prompt\\n"));
    assert!(lines[4].contains("Target:") && lines[4].contains("\\u{202e}"));
    assert!(lines[5].contains("Summary:") && lines[5].contains("\\r\\nType 'yes': "));
    assert!(lines[7].contains(&dev_pk.to_hex()) && lines[7].contains("\\x1b[2J\\rFAKE\\n"));

    // Verify over-length fields fail closed without truncating with "..." (C3 / D-56).
    let long_input = "a".repeat(257);
    let err = confirm::sanitize_terminal_field(&long_input, 256)
        .expect_err("over-length field must fail closed");
    assert_eq!(err, confirm::OVER_LENGTH_FIELD_DENIAL_MSG);
    assert!(!err.contains("..."));
    assert_eq!(
        confirm::sanitize_terminal_field("short", 32).expect("short field ok"),
        "short"
    );

    // Escaped expansion beyond max_len also fails closed (100 ESC bytes -> 400 escaped bytes > 256).
    let expanded_esc = "\x1b".repeat(100);
    assert!(confirm::sanitize_terminal_field(&expanded_esc, 256).is_err());

    // End-to-end prompt evaluation with >256-char field returns Denied without writing prompt.
    let overlong_req = OwnerMutationRequest {
        kind: OwnerMutationKind::RevokeDevice,
        pen_slug: "myfarm".to_owned(),
        target: "abcd".to_owned(),
        summary: "x".repeat(257),
        reactivated_devices: Vec::new(),
        requires_server_confirm: false,
        expected_verify_code: None,
    };
    let mut overlong_out = Vec::new();
    let mut yes_reader = std::io::Cursor::new(b"yes\n");
    assert_eq!(
        TerminalOwnerConfirmGate::evaluate_prompt_io(
            &overlong_req,
            &mut yes_reader,
            &mut overlong_out
        ),
        OwnerConfirmDecision::Denied(confirm::OVER_LENGTH_FIELD_DENIAL_MSG.to_owned())
    );
    assert!(
        overlong_out.is_empty(),
        "over-length prompt must fail closed before writing partial prompt"
    );
}

#[derive(Debug, Default)]
struct StubExecutor {
    invite_calls: Arc<std::sync::atomic::AtomicUsize>,
    approve_calls: Arc<std::sync::atomic::AtomicUsize>,
    subpen_create_calls: Arc<std::sync::atomic::AtomicUsize>,
    share_add_calls: Arc<std::sync::atomic::AtomicUsize>,
    share_remove_calls: Arc<std::sync::atomic::AtomicUsize>,
    grant_issue_calls: Arc<std::sync::atomic::AtomicUsize>,
    owner_mutate_calls: Arc<std::sync::atomic::AtomicUsize>,
    sync_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl AdminActionExecutor for StubExecutor {
    fn prepare_action_prompt<'a>(
        &'a self,
        input: AdminActionPromptInput<'a>,
    ) -> ActionFuture<'a, PreparedAdminPrompt> {
        let prepared = build_fallback_action_prompt(input);
        Box::pin(async move { Ok(prepared) })
    }

    fn create_invite(
        &self,
        _req: CreateInviteActionRequest,
    ) -> ActionFuture<'_, CreateInviteActionResponse> {
        self.invite_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {
            Ok(CreateInviteActionResponse {
                group_id: "aa".repeat(32),
                genesis_hash: "bb".repeat(32),
                pk_owner: "cc".repeat(32),
                invite_id: "dd".repeat(16),
                expires_at_unix: 1_900_000_000,
                pinned_handle: None,
                invite_token_oob: "hoginv_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                registry_synced: true,
            })
        })
    }

    fn approve_invite(
        &self,
        _req: ApproveInviteActionRequest,
    ) -> ActionFuture<'_, serde_json::Value> {
        self.approve_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn create_subpen(
        &self,
        _req: CreateSubpenActionRequest,
    ) -> ActionFuture<'_, serde_json::Value> {
        self.subpen_create_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn add_share(&self, _req: AddShareActionRequest) -> ActionFuture<'_, serde_json::Value> {
        self.share_add_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn remove_share(&self, _req: RemoveShareActionRequest) -> ActionFuture<'_, serde_json::Value> {
        self.share_remove_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn issue_cert_grant(
        &self,
        _req: IssueCertGrantActionRequest,
    ) -> ActionFuture<'_, serde_json::Value> {
        self.grant_issue_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn sync_pen(&self, _req: SyncPenActionRequest) -> ActionFuture<'_, serde_json::Value> {
        self.sync_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn execute_owner_mutation<'a>(
        &'a self,
        _mutation: &'a OwnerMutationRequest,
    ) -> ActionFuture<'a, serde_json::Value> {
        self.owner_mutate_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }
}

#[derive(Debug)]
struct AlwaysApproveGate;

impl OwnerConfirmGate for AlwaysApproveGate {
    fn confirm(&self, _request: &OwnerMutationRequest) -> ConfirmFuture<'_> {
        Box::pin(async { OwnerConfirmDecision::Approved })
    }
}

#[tokio::test]
async fn action_routes_enforce_same_origin_bearer_and_reject_browser_recovery_mutations() {
    let server = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: Arc::new(AlwaysApproveGate),
        action_executor: Some(Arc::new(StubExecutor::default())),
        ..AdminUiConfig::default()
    })
    .await
    .expect("start admin ui");
    let addr = server.local_addr();
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let token = login_with_code(addr, server.initial_pairing_code()).await;

    // Cross-site POST /api/actions/invite MUST return 403.
    let body = r#"{"pen":"myfarm"}"#;
    let cross_req = format!(
        "POST /api/actions/invite HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: cross-site\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    assert!(
        http_exchange(addr, cross_req.as_bytes())
            .await
            .starts_with("HTTP/1.1 403")
    );

    // Valid same-origin Bearer POST /api/actions/invite succeeds and NEVER returns submit_token/bind_key.
    let ok_req = format!(
        "POST /api/actions/invite HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let ok_resp = http_exchange(addr, ok_req.as_bytes()).await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
    assert!(ok_resp.contains("invite_token_oob"));
    assert!(!ok_resp.contains("submit_token"));
    assert!(!ok_resp.contains("bind_key"));
    assert!(!ok_resp.contains("fetch_token"));
    assert!(!ok_resp.contains("invite_meta_key"));

    // #4388: Browser MUST NOT be allowed to supply `is_host` to upgrade a device on /api/actions/approve!
    let spoof_is_host =
        r#"{"pen":"myfarm","invite_id":"00112233445566778899aabbccddeeff","is_host":true}"#;
    let spoof_req = format!(
        "POST /api/actions/approve HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{spoof_is_host}",
        spoof_is_host.len()
    );
    let spoof_resp = http_exchange(addr, spoof_req.as_bytes()).await;
    assert!(
        spoof_resp.starts_with("HTTP/1.1 400"),
        "expected 400 rejecting browser-supplied is_host on /api/actions/approve, got: {spoof_resp}"
    );

    // RotateOwner and RotateRecoveryKey MUST return 400 Bad Request when action_executor is active.
    for kind in [
        OwnerMutationKind::RotateOwner,
        OwnerMutationKind::RotateRecoveryKey,
    ] {
        let mut_body = serde_json::to_string(&OwnerMutationRequest {
            kind,
            pen_slug: "myfarm".to_owned(),
            target: "1".to_owned(),
            summary: "recover".to_owned(),
            reactivated_devices: Vec::new(),
            requires_server_confirm: false,
            expected_verify_code: None,
        })
        .unwrap();
        let mut_req = format!(
            "POST /api/owner/mutate HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mut_body}",
            mut_body.len()
        );
        let resp = http_exchange(addr, mut_req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "expected 400 for {kind:?}, got: {resp}"
        );
        assert!(resp.contains("hogman recover"));
    }

    server.shutdown().await;
}

#[derive(Debug)]
struct CapturingApproveGate {
    seen: Arc<Mutex<Vec<OwnerMutationRequest>>>,
}

impl OwnerConfirmGate for CapturingApproveGate {
    fn confirm(&self, request: &OwnerMutationRequest) -> ConfirmFuture<'_> {
        self.seen.lock().unwrap().push(request.clone());
        Box::pin(async { OwnerConfirmDecision::Approved })
    }
}

#[tokio::test]
async fn subpen_create_action_requires_owner_confirm_gate_and_valid_session() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let body = r#"{"pen":"myfarm","subpen":"eng","admin_device":"deadbeef"}"#;

    // 1. Default DenyAllOwnerConfirmGate MUST return 403 and NEVER call exec.create_subpen.
    let deny_calls = Arc::new(AtomicUsize::new(0));
    let deny_server = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: Arc::new(DenyAllOwnerConfirmGate),
        action_executor: Some(Arc::new(StubExecutor {
            subpen_create_calls: deny_calls.clone(),
            ..StubExecutor::default()
        })),
        ..AdminUiConfig::default()
    })
    .await
    .expect("start deny admin ui");
    let deny_addr = deny_server.local_addr();
    let deny_tok = login_with_code(deny_addr, deny_server.initial_pairing_code()).await;
    let deny_req = format!(
        "POST /api/actions/subpen/create HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {deny_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        deny_addr.port(),
        deny_addr.port(),
        body.len()
    );
    let deny_resp = http_exchange(deny_addr, deny_req.as_bytes()).await;
    assert!(
        deny_resp.starts_with("HTTP/1.1 403"),
        "expected 403 when OwnerConfirmGate denies subpen/create, got: {deny_resp}"
    );
    assert_eq!(deny_calls.load(Ordering::SeqCst), 0);
    deny_server.shutdown().await;

    // 2. Mid-prompt session logout MUST return 401 and NEVER call exec.create_subpen.
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let logout_calls = Arc::new(AtomicUsize::new(0));
    let blocking_server = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: Arc::new(BlockingApproveGate {
            entered: entered.clone(),
            release: release.clone(),
        }),
        action_executor: Some(Arc::new(StubExecutor {
            subpen_create_calls: logout_calls.clone(),
            ..StubExecutor::default()
        })),
        ..AdminUiConfig::default()
    })
    .await
    .expect("start blocking admin ui");
    let b_addr = blocking_server.local_addr();
    let b_port = b_addr.port();
    let b_origin = format!("http://127.0.0.1:{b_port}");
    let b_tok = login_with_code(b_addr, blocking_server.initial_pairing_code()).await;
    let b_req = format!(
        "POST /api/actions/subpen/create HTTP/1.1\r\nHost: 127.0.0.1:{b_port}\r\nOrigin: {b_origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {b_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let req_task = tokio::spawn(async move { http_exchange(b_addr, b_req.as_bytes()).await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("confirm gate not entered for subpen/create");
    let logout_req = format!(
        "POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1:{b_port}\r\nOrigin: {b_origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {b_tok}\r\nConnection: close\r\n\r\n"
    );
    assert!(
        http_exchange(b_addr, logout_req.as_bytes())
            .await
            .starts_with("HTTP/1.1 200 OK")
    );
    release.notify_one();
    let b_resp = req_task.await.expect("join subpen/create");
    assert!(
        b_resp.starts_with("HTTP/1.1 401"),
        "expected 401 when session revoked during subpen/create confirm, got: {b_resp}"
    );
    assert_eq!(logout_calls.load(Ordering::SeqCst), 0);
    blocking_server.shutdown().await;

    // 3. Approved gate + valid session succeeds with 200 OK and emits GrantSubPenAdmin request.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let ok_calls = Arc::new(AtomicUsize::new(0));
    let ok_server = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: Arc::new(CapturingApproveGate { seen: seen.clone() }),
        action_executor: Some(Arc::new(StubExecutor {
            subpen_create_calls: ok_calls.clone(),
            ..StubExecutor::default()
        })),
        ..AdminUiConfig::default()
    })
    .await
    .expect("start ok admin ui");
    let ok_addr = ok_server.local_addr();
    let ok_tok = login_with_code(ok_addr, ok_server.initial_pairing_code()).await;
    let ok_req = format!(
        "POST /api/actions/subpen/create HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {ok_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        ok_addr.port(),
        ok_addr.port(),
        body.len()
    );
    let ok_resp = http_exchange(ok_addr, ok_req.as_bytes()).await;
    assert!(
        ok_resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK when OwnerConfirmGate approves subpen/create, got: {ok_resp}"
    );
    assert_eq!(ok_calls.load(Ordering::SeqCst), 1);
    {
        let captured = seen.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].kind, OwnerMutationKind::GrantSubPenAdmin);
        assert_eq!(captured[0].pen_slug, "myfarm");
        assert_eq!(captured[0].target, "eng:deadbeef");
        assert!(captured[0].summary.contains("eng"));
    }
    ok_server.shutdown().await;
}

#[tokio::test]
async fn c1_all_mutating_and_signing_routes_return_403_under_deny_all_gate_while_sync_returns_200()
{
    use std::sync::atomic::Ordering;

    let stub = Arc::new(StubExecutor::default());
    let server = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: Arc::new(DenyAllOwnerConfirmGate),
        action_executor: Some(Arc::clone(&stub) as _),
        ..AdminUiConfig::default()
    })
    .await
    .expect("start admin ui");
    let addr = server.local_addr();
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let token = login_with_code(addr, server.initial_pairing_code()).await;

    let gated_cases = [
        ("/api/actions/invite", r#"{"pen":"myfarm"}"#),
        (
            "/api/actions/approve",
            r#"{"pen":"myfarm","invite_id":"00112233445566778899aabbccddeeff","downgrade_to_personal":false}"#,
        ),
        (
            "/api/actions/subpen/create",
            r#"{"pen":"myfarm","subpen":"eng"}"#,
        ),
        (
            "/api/actions/share/add",
            r#"{"pen":"myfarm","share":"app","host_pubkey":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        ),
        (
            "/api/actions/share/remove",
            r#"{"pen":"myfarm","share":"app"}"#,
        ),
        (
            "/api/actions/grant/issue",
            r#"{"pen":"myfarm","host_pubkey":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ttl_days":30}"#,
        ),
        (
            "/api/owner/mutate",
            r#"{"kind":"revoke_device","pen_slug":"myfarm","target":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","summary":"ignored"}"#,
        ),
    ];

    for (path, body) in gated_cases {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let resp = http_exchange(addr, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "expected 403 for {path} under DenyAllOwnerConfirmGate, got: {resp}"
        );
    }

    assert_eq!(stub.invite_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stub.approve_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stub.subpen_create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stub.share_add_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stub.share_remove_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stub.grant_issue_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stub.owner_mutate_calls.load(Ordering::SeqCst), 0);

    // Read-only catch-up sync MUST remain ungated (200 OK).
    let sync_body = r#"{"pen":"myfarm"}"#;
    let sync_req = format!(
        "POST /api/actions/sync HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sync_body}",
        sync_body.len()
    );
    let sync_resp = http_exchange(addr, sync_req.as_bytes()).await;
    assert!(
        sync_resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK for read-only /api/actions/sync, got: {sync_resp}"
    );
    assert_eq!(stub.sync_calls.load(Ordering::SeqCst), 1);

    server.shutdown().await;
}

#[tokio::test]
async fn c2_owner_mutate_ignores_browser_summary_and_reactivated_devices_even_without_executor() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let server = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: Arc::new(CapturingApproveGate { seen: seen.clone() }),
        action_executor: None,
        ..AdminUiConfig::default()
    })
    .await
    .expect("start admin ui");
    let addr = server.local_addr();
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let token = login_with_code(addr, server.initial_pairing_code()).await;

    let forged_pk = hogman_dag::Ed25519SecretKey::generate()
        .unwrap()
        .public_key();
    let payload = serde_json::to_string(&OwnerMutationRequest {
        kind: OwnerMutationKind::RevokeDevice,
        pen_slug: "myfarm".to_owned(),
        target: forged_pk.to_hex(),
        summary: "totally harmless test".to_owned(),
        reactivated_devices: vec![crate::state::ReactivatedDevice {
            device_pubkey: forged_pk,
            revoked_at_seq: 99,
            handle: Some("fake".to_owned()),
            device_name: Some("forged".to_owned()),
        }],
        requires_server_confirm: false,
        expected_verify_code: None,
    })
    .unwrap();
    let req = format!(
        "POST /api/owner/mutate HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let resp = http_exchange(addr, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");

    {
        let captured = seen.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(
            !captured[0].summary.contains("totally harmless test"),
            "server must NEVER forward browser-supplied summary: {:?}",
            captured[0].summary
        );
        assert!(
            captured[0].reactivated_devices.is_empty(),
            "server must NEVER forward browser-supplied reactivated_devices: {:?}",
            captured[0].reactivated_devices
        );
        assert!(captured[0].summary.contains("RevokeDevice"));
        assert!(captured[0].summary.contains("myfarm"));
    }

    server.shutdown().await;
}

#[tokio::test]
async fn post_pair_form_auto_launch_lifecycle_and_origin_enforcement() {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-admin-pair-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let server = AdminUiServer::start(AdminUiConfig {
        state_dir: Some(state_dir.clone()),
        ..AdminUiConfig::default()
    })
    .await
    .expect("start admin ui");
    let addr = server.local_addr();
    let port = addr.port();
    let code = server.initial_pairing_code().to_owned();

    // 1. Create ephemeral 0600 launcher file and verify permissions + escaped form content.
    let launch_path = server
        .create_auto_launch_file(&state_dir, Duration::from_secs(10))
        .expect("create auto-launch file");
    assert!(launch_path.exists());
    let file_name = launch_path.file_name().unwrap().to_str().unwrap();
    assert!(file_name.starts_with("admin-launch-") && file_name.ends_with(".html"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&launch_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "auto-launch HTML file MUST be strictly 0600");
    }
    let launch_html = std::fs::read_to_string(&launch_path).unwrap();
    assert!(launch_html.contains(&format!("action=\"http://127.0.0.1:{port}/pair\"")));
    assert!(launch_html.contains(&format!("value=\"{code}\"")));
    assert!(launch_html.contains("document.forms[0].submit()"));

    // 2. `/api/*` endpoints MUST STILL reject `Origin: null` with 403!
    let api_login_body = format!("{{\"code\":\"{code}\"}}");
    let api_null_origin = format!(
        "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{api_login_body}",
        api_login_body.len()
    );
    assert!(
        http_exchange(addr, api_null_origin.as_bytes())
            .await
            .starts_with("HTTP/1.1 403"),
        "/api/login MUST reject Origin: null"
    );
    let api_sync_body = r#"{"pen":"myfarm"}"#;
    let api_sync_null = format!(
        "POST /api/actions/sync HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{api_sync_body}",
        api_sync_body.len()
    );
    assert!(
        http_exchange(addr, api_sync_null.as_bytes())
            .await
            .starts_with("HTTP/1.1 403"),
        "/api/actions/sync MUST reject Origin: null"
    );

    // 3. `POST /pair` rejects third-party Origin, embedded iframe dest, and >1 KiB payloads.
    let valid_form = format!("code={code}");
    let evil_origin_req = format!(
        "POST /pair HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{valid_form}",
        valid_form.len()
    );
    assert!(
        http_exchange(addr, evil_origin_req.as_bytes())
            .await
            .starts_with("HTTP/1.1 403")
    );
    let iframe_req = format!(
        "POST /pair HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nSec-Fetch-Dest: iframe\r\nSec-Fetch-Mode: navigate\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{valid_form}",
        valid_form.len()
    );
    assert!(
        http_exchange(addr, iframe_req.as_bytes())
            .await
            .starts_with("HTTP/1.1 403")
    );
    let huge_form = format!("code={}", "A".repeat(1200));
    let huge_req = format!(
        "POST /pair HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge_form}",
        huge_form.len()
    );
    assert!(
        http_exchange(addr, huge_req.as_bytes())
            .await
            .starts_with("HTTP/1.1 413")
    );

    // 4. Invalid pairing code on `POST /pair` returns 401 and preserves the launch file & valid code.
    let bad_form = "code=AAAA-AAAA-AAAA-AAAA";
    let bad_req = format!(
        "POST /pair HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_form}",
        bad_form.len()
    );
    assert!(
        http_exchange(addr, bad_req.as_bytes())
            .await
            .starts_with("HTTP/1.1 401")
    );
    assert!(launch_path.exists());

    // 5. Valid single-use pairing code on `POST /pair` with `Origin: null` succeeds ONCE,
    //    deletes the temp 0600 launcher file immediately, preserves strict CSP + zero Set-Cookie,
    //    and mints a valid Bearer token accepted by `/api/status`!
    let ok_req = format!(
        "POST /pair HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{valid_form}",
        valid_form.len()
    );
    let ok_resp = http_exchange(addr, ok_req.as_bytes()).await;
    assert!(
        ok_resp.starts_with("HTTP/1.1 200 OK"),
        "POST /pair with valid code must succeed: {ok_resp}"
    );
    let ok_lower = ok_resp.to_ascii_lowercase();
    assert!(ok_lower.contains("cache-control: no-store"));
    assert!(ok_lower.contains("referrer-policy: no-referrer"));
    assert!(ok_lower.contains("script-src 'self'"));
    assert!(!ok_lower.contains("unsafe-inline"));
    assert!(!ok_lower.contains("set-cookie:"));
    assert!(
        ok_resp.contains("src=\"/pair-bootstrap.js\""),
        "POST /pair HTML must load external /pair-bootstrap.js under strict CSP"
    );
    assert!(
        !launch_path.exists(),
        "temp 0600 launch file MUST be deleted immediately once paired"
    );

    // Extract minted 64-hex token from bootstrap meta tag and verify `/api/status` accepts it.
    let marker = "name=\"hogman-session-token\" content=\"";
    let start = ok_resp.find(marker).expect("bootstrap meta token present") + marker.len();
    let minted_token = &ok_resp[start..start + 64];
    assert!(minted_token.bytes().all(|b| b.is_ascii_hexdigit()));
    let status_req = format!(
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {minted_token}\r\nConnection: close\r\n\r\n"
    );
    assert!(
        http_exchange(addr, status_req.as_bytes())
            .await
            .starts_with("HTTP/1.1 200 OK"),
        "token minted by POST /pair must authenticate /api/status"
    );

    // Confirm `/pair-bootstrap.js` serves cleanly.
    let js_req = format!(
        "GET /pair-bootstrap.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    let js_resp = http_exchange(addr, js_req.as_bytes()).await;
    assert!(js_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(js_resp.contains("hogman_admin_bearer_token"));

    // 6. Replaying the same single-use pairing code to `POST /pair` MUST fail with 401!
    let replay_resp = http_exchange(addr, ok_req.as_bytes()).await;
    assert!(
        replay_resp.starts_with("HTTP/1.1 401"),
        "replaying single-use code on POST /pair MUST return 401, got: {replay_resp}"
    );

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn auto_launch_file_is_deleted_on_timer_and_on_server_drop() {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-admin-drop-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    // 1. Background timer deletes unconsumed file promptly.
    let server = AdminUiServer::start(AdminUiConfig {
        state_dir: Some(state_dir.clone()),
        ..AdminUiConfig::default()
    })
    .await
    .expect("start admin ui");
    let timed_path = server
        .create_auto_launch_file(&state_dir, Duration::from_millis(60))
        .expect("create timed launch file");
    assert!(timed_path.exists());
    tokio::time::timeout(Duration::from_secs(2), async {
        while timed_path.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("background timer must delete unconsumed auto-launch file");

    // 2. Dropping AdminUiServer synchronously deletes any active launch file immediately.
    let drop_path = server
        .create_auto_launch_file(&state_dir, Duration::from_secs(60))
        .expect("create drop launch file");
    assert!(drop_path.exists());
    drop(server);
    assert!(
        !drop_path.exists(),
        "AdminUiServer::drop MUST delete active auto-launch file immediately"
    );

    let _ = std::fs::remove_dir_all(&state_dir);
}
