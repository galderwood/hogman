//! Authenticated WebSocket `/api/ws` upgrade and session-bound live status stream.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;
use tokio_websockets::{CloseCode, Limits, Message, ServerBuilder};
use tracing::debug;

use super::auth::{compute_ws_accept_key, verify_same_origin_browser_headers};
use super::handlers::{ErrorBody, json_response, with_security_headers};
use super::{AdminDashboardSnapshot, AdminState};

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsClientFrame {
    Auth { token: String },
    GetStatus,
    Ping,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsServerFrame<'a> {
    AuthOk { snapshot: &'a AdminDashboardSnapshot },
    Status { snapshot: &'a AdminDashboardSnapshot },
    Pong,
    Error { message: &'a str },
}

pub(super) fn handle_ws_upgrade(
    req: Request<Incoming>,
    state: Arc<AdminState>,
    conn_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    cancel: CancellationToken,
) -> Response<Full<Bytes>> {
    // Never accept auth tokens in the WebSocket URL query string.
    if req.uri().query().is_some() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &state,
            &ErrorBody {
                error: "WebSocket URL query parameters are forbidden; authenticate via first frame"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return json_response(
            StatusCode::FORBIDDEN,
            &state,
            &ErrorBody {
                error: "WebSocket /api/ws requires Sec-Fetch-Site: same-origin and exact Origin"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let upgrade_ws = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conn_upgrade = req
        .headers()
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    let version_ok = req
        .headers()
        .get(header::SEC_WEBSOCKET_VERSION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "13");
    let Some(ws_key) = req
        .headers()
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &state,
            &ErrorBody {
                error: "missing Sec-WebSocket-Key".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };

    if !upgrade_ws || !conn_upgrade || !version_ok {
        return json_response(
            StatusCode::BAD_REQUEST,
            &state,
            &ErrorBody {
                error: "invalid WebSocket upgrade headers".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let accept_val = compute_ws_accept_key(&ws_key);
    let Ok(accept_header) = HeaderValue::from_str(&accept_val) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &state,
            &ErrorBody {
                error: "invalid Sec-WebSocket-Key".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };

    // Transfer concurrency permit into the upgraded WebSocket task so the <= 32 cap holds
    // across the full lifetime of the WebSocket connection.
    let ws_permit = conn_permit.lock().expect("permit mutex poisoned").take();
    let ws_state = state.clone();
    tokio::spawn(async move {
        let _ws_permit = ws_permit;
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(up) => up,
            Err(err) => {
                debug!(%err, "admin UI WebSocket upgrade failed");
                return;
            }
        };

        let mut ws = ServerBuilder::new()
            .limits(Limits::default().max_payload_len(Some(64 * 1024)))
            .serve(TokioIo::new(upgraded));

        // Enforce mandatory first-frame Bearer authentication before sending any data.
        let first_msg = tokio::select! {
            _ = cancel.cancelled() => return,
            res = tokio::time::timeout(ws_state.ws_auth_timeout, ws.next()) => {
                match res {
                    Ok(Some(Ok(msg))) => msg,
                    _ => {
                        let _ = ws.send(Message::close(Some(CloseCode::POLICY_VIOLATION), "auth timeout")).await;
                        return;
                    }
                }
            }
        };

        // Subscribe to revocations BEFORE verifying the first-frame token so a concurrent
        // `POST /api/logout` racing with authentication can never be missed.
        let mut revocation_rx = ws_state.sessions.subscribe_revocations();

        let authed_session = first_msg
            .as_text()
            .and_then(|txt| serde_json::from_str::<WsClientFrame>(txt).ok())
            .and_then(|frame| match frame {
                WsClientFrame::Auth { token } => ws_state.sessions.verify_with_expiry(&token),
                _ => None,
            });

        let Some((token_hash, expires_at)) = authed_session else {
            let err_json = serde_json::to_string(&WsServerFrame::Error {
                message: "first-frame Bearer auth required",
            })
            .unwrap_or_default();
            let _ = ws.send(Message::text(err_json)).await;
            let _ = ws
                .send(Message::close(
                    Some(CloseCode::POLICY_VIOLATION),
                    "unauthorized",
                ))
                .await;
            return;
        };

        let mut snapshot_rx = ws_state.snapshot_tx.subscribe();
        let initial_snap = snapshot_rx.borrow_and_update().clone();
        if let Ok(ok_json) = serde_json::to_string(&WsServerFrame::AuthOk {
            snapshot: &initial_snap,
        }) && ws.send(Message::text(ok_json)).await.is_err()
        {
            return;
        }

        let expiry_sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(expires_at));
        tokio::pin!(expiry_sleep);

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let _ = ws.send(Message::close(Some(CloseCode::GOING_AWAY), "shutdown")).await;
                    break;
                }
                _ = &mut expiry_sleep => {
                    ws_state.sessions.prune_expired();
                    let _ = ws
                        .send(Message::close(
                            Some(CloseCode::POLICY_VIOLATION),
                            "session expired",
                        ))
                        .await;
                    break;
                }
                changed = revocation_rx.changed() => {
                    if changed.is_err() || !ws_state.sessions.verify_hash(&token_hash) {
                        let _ = ws
                            .send(Message::close(
                                Some(CloseCode::POLICY_VIOLATION),
                                "session revoked",
                            ))
                            .await;
                        break;
                    }
                }
                snap_changed = snapshot_rx.changed() => {
                    if snap_changed.is_err() {
                        break;
                    }
                    if !ws_state.sessions.verify_hash(&token_hash) {
                        let _ = ws
                            .send(Message::close(
                                Some(CloseCode::POLICY_VIOLATION),
                                "session expired",
                            ))
                            .await;
                        break;
                    }
                    let snap = snapshot_rx.borrow_and_update().clone();
                    if let Ok(payload) = serde_json::to_string(&WsServerFrame::Status { snapshot: &snap })
                        && ws.send(Message::text(payload)).await.is_err()
                    {
                        break;
                    }
                }
                next_item = ws.next() => {
                    let Some(Ok(msg)) = next_item else {
                        break;
                    };
                    if msg.is_close() {
                        break;
                    }
                    if !ws_state.sessions.verify_hash(&token_hash) {
                        let _ = ws
                            .send(Message::close(
                                Some(CloseCode::POLICY_VIOLATION),
                                "session expired",
                            ))
                            .await;
                        break;
                    }
                    if let Some(txt) = msg.as_text() {
                        match serde_json::from_str::<WsClientFrame>(txt) {
                            Ok(WsClientFrame::GetStatus) => {
                                let snap = snapshot_rx.borrow_and_update().clone();
                                if let Ok(payload) = serde_json::to_string(&WsServerFrame::Status { snapshot: &snap })
                                    && ws.send(Message::text(payload)).await.is_err()
                                {
                                    break;
                                }
                            }
                            Ok(WsClientFrame::Ping) => {
                                if let Ok(payload) = serde_json::to_string(&WsServerFrame::Pong)
                                    && ws.send(Message::text(payload)).await.is_err()
                                {
                                    break;
                                }
                            }
                            _ => {
                                if let Ok(payload) = serde_json::to_string(&WsServerFrame::Error { message: "unknown command" }) {
                                    let _ = ws.send(Message::text(payload)).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    with_security_headers(
        Response::builder().status(StatusCode::SWITCHING_PROTOCOLS),
        &state,
    )
    .header(header::UPGRADE, HeaderValue::from_static("websocket"))
    .header(header::CONNECTION, HeaderValue::from_static("Upgrade"))
    .header(header::SEC_WEBSOCKET_ACCEPT, accept_header)
    .body(Full::new(Bytes::new()))
    .expect("valid 101 Switching Protocols response")
}
