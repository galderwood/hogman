//! HTTP routing, security headers, and JSON API handlers for the Local Admin UI.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::actions::{
    AddShareActionRequest, AdminActionExecutor, ApproveInviteActionRequest,
    CreateInviteActionRequest, CreateSubpenActionRequest, IssueCertGrantActionRequest,
    RemoveShareActionRequest, SyncPenActionRequest,
};
use super::auth::{
    PairingVerifyResult, extract_bearer_token, verify_exact_host,
    verify_same_origin_browser_headers,
};
use super::html::{ADMIN_APP_JS, ADMIN_INDEX_HTML, ADMIN_STYLE_CSS};
use super::ws::handle_ws_upgrade;
use super::{AdminState, OwnerConfirmDecision, OwnerMutationKind, OwnerMutationRequest};

/// Maximum JSON request body size accepted by Admin API endpoints (16 KiB).
const MAX_JSON_BODY_BYTES: usize = 16 * 1024;

/// Non-standard `X-Frame-Options` header name.
const HEADER_X_FRAME_OPTIONS: HeaderName = HeaderName::from_static("x-frame-options");

/// Non-standard `Content-Security-Policy` header name.
const HEADER_CSP: HeaderName = HeaderName::from_static("content-security-policy");

#[derive(Debug, Deserialize)]
struct LoginRequest {
    code: String,
}

#[derive(Debug, Serialize)]
struct LoginResponse {
    token: String,
    token_type: &'static str,
}

#[derive(Debug, Serialize)]
pub(super) struct ErrorBody {
    pub(super) error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) remaining_attempts: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) regeneration_required: Option<bool>,
}

pub(super) fn with_security_headers(
    mut builder: http::response::Builder,
    state: &AdminState,
) -> http::response::Builder {
    builder = builder
        .header(HEADER_X_FRAME_OPTIONS, HeaderValue::from_static("DENY"))
        .header(HEADER_CSP, state.csp_header.clone())
        .header(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        )
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    builder
}

pub(super) fn json_response<T: Serialize>(
    status: StatusCode,
    state: &AdminState,
    body: &T,
) -> Response<Full<Bytes>> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    with_security_headers(Response::builder().status(status), state)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        )
        .body(Full::new(Bytes::from(payload)))
        .expect("valid JSON response")
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    state: &AdminState,
    body: &'static str,
) -> Response<Full<Bytes>> {
    with_security_headers(Response::builder().status(status), state)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(content_type))
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("valid static response")
}

pub(super) async fn handle_admin_request(
    req: Request<Incoming>,
    state: Arc<AdminState>,
    conn_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    cancel: CancellationToken,
) -> Response<Full<Bytes>> {
    // If the request targeted `/api/ws` or carried `Upgrade`, force `Connection: close`
    // on any non-101 response so the underlying TCP connection can never be reused after
    // a declined upgrade attempt.
    let force_close_on_non_upgrade =
        req.uri().path() == "/api/ws" || req.headers().contains_key(header::UPGRADE);
    let mut resp = handle_admin_request_inner(req, state, conn_permit, cancel).await;
    if force_close_on_non_upgrade && resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

async fn handle_admin_request_inner(
    req: Request<Incoming>,
    state: Arc<AdminState>,
    conn_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    cancel: CancellationToken,
) -> Response<Full<Bytes>> {
    // 1. Pin exact `Host == 127.0.0.1:<exact-ephemeral-port>` on EVERY request.
    if !verify_exact_host(&req, &state.expected_host) {
        return json_response(
            StatusCode::FORBIDDEN,
            &state,
            &ErrorBody {
                error: "Host header must exactly match bound loopback address".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();

    match (method, path.as_str()) {
        (Method::GET, "/") => text_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            &state,
            ADMIN_INDEX_HTML,
        ),
        (Method::GET, "/app.js") => text_response(
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            &state,
            ADMIN_APP_JS,
        ),
        (Method::GET, "/style.css") => text_response(
            StatusCode::OK,
            "text/css; charset=utf-8",
            &state,
            ADMIN_STYLE_CSS,
        ),
        (Method::POST, "/api/login") => handle_login(req, &state).await,
        (Method::POST, "/api/logout") => handle_logout(req, &state),
        (Method::GET, "/api/status") => handle_status(&req, &state),
        (Method::POST, "/api/owner/mutate") => handle_owner_mutate(req, &state).await,
        (Method::POST, "/api/actions/invite") => {
            handle_action(req, &state, "CreateInviteActionRequest", |exec, p: CreateInviteActionRequest| {
                exec.create_invite(p)
            })
            .await
        }
        (Method::POST, "/api/actions/approve") => {
            handle_action(req, &state, "ApproveInviteActionRequest", |exec, p: ApproveInviteActionRequest| {
                exec.approve_invite(p)
            })
            .await
        }
        (Method::POST, "/api/actions/subpen/create") => {
            handle_action_subpen_create(req, &state).await
        }
        (Method::POST, "/api/actions/share/add") => {
            handle_action(req, &state, "AddShareActionRequest", |exec, p: AddShareActionRequest| {
                exec.add_share(p)
            })
            .await
        }
        (Method::POST, "/api/actions/share/remove") => {
            handle_action(req, &state, "RemoveShareActionRequest", |exec, p: RemoveShareActionRequest| {
                exec.remove_share(p)
            })
            .await
        }
        (Method::POST, "/api/actions/grant/issue") => {
            handle_action(req, &state, "IssueCertGrantActionRequest", |exec, p: IssueCertGrantActionRequest| {
                exec.issue_cert_grant(p)
            })
            .await
        }
        (Method::POST, "/api/actions/sync") => {
            handle_action(req, &state, "SyncPenActionRequest", |exec, p: SyncPenActionRequest| {
                exec.sync_pen(p)
            })
            .await
        }
        (Method::GET, "/api/ws") => handle_ws_upgrade(req, state, conn_permit, cancel),
        _ => json_response(
            StatusCode::NOT_FOUND,
            &state,
            &ErrorBody {
                error: "not found".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        ),
    }
}

async fn handle_login(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return json_response(
            StatusCode::FORBIDDEN,
            state,
            &ErrorBody {
                error: "POST /api/login requires Sec-Fetch-Site: same-origin and exact Origin"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let body_bytes = match Limited::new(req.into_body(), MAX_JSON_BODY_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                state,
                &ErrorBody {
                    error: "login payload too large".to_string(),
                    remaining_attempts: None,
                    regeneration_required: None,
                },
            );
        }
    };

    let parsed: LoginRequest = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                state,
                &ErrorBody {
                    error: "expected JSON body {\"code\": \"...\"}".to_string(),
                    remaining_attempts: None,
                    regeneration_required: None,
                },
            );
        }
    };

    match state.pairing.verify_and_consume(&parsed.code) {
        PairingVerifyResult::Valid => match state.sessions.issue() {
            Ok(token) => json_response(
                StatusCode::OK,
                state,
                &LoginResponse {
                    token: token.to_string(),
                    token_type: "Bearer",
                },
            ),
            Err(_) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                state,
                &ErrorBody {
                    error: "failed generating session token".to_string(),
                    remaining_attempts: None,
                    regeneration_required: None,
                },
            ),
        },
        PairingVerifyResult::Invalid { remaining_attempts } => json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "invalid pairing code".to_string(),
                remaining_attempts: Some(remaining_attempts),
                regeneration_required: Some(false),
            },
        ),
        PairingVerifyResult::LockedOutInvalidated => json_response(
            StatusCode::TOO_MANY_REQUESTS,
            state,
            &ErrorBody {
                error: "pairing code invalidated after 5 failed attempts; regenerate via CLI or tray"
                    .to_string(),
                remaining_attempts: Some(0),
                regeneration_required: Some(true),
            },
        ),
        PairingVerifyResult::ExpiredOrConsumed => json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "pairing code expired or already used; regenerate via CLI or tray"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: Some(true),
            },
        ),
    }
}

fn handle_logout(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return json_response(
            StatusCode::FORBIDDEN,
            state,
            &ErrorBody {
                error: "same-origin headers required".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }
    let Some(token) = extract_bearer_token(&req) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "missing Bearer token".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };
    if !state.sessions.verify(token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "invalid Bearer token".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }
    state.sessions.revoke(token);
    json_response(
        StatusCode::OK,
        state,
        &serde_json::json!({ "ok": true }),
    )
}

fn handle_status(req: &Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    let Some(token) = extract_bearer_token(req) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "Authorization: Bearer token required".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };
    if !state.sessions.verify(token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "invalid or expired Bearer token".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let snapshot = state.snapshot_tx.borrow().clone();
    json_response(StatusCode::OK, state, &snapshot)
}

fn error_json(state: &AdminState, status: StatusCode, msg: impl Into<String>) -> Response<Full<Bytes>> {
    json_response(
        status,
        state,
        &ErrorBody {
            error: msg.into(),
            remaining_attempts: None,
            regeneration_required: None,
        },
    )
}

async fn parse_authenticated_json_post<T: DeserializeOwned>(
    req: Request<Incoming>,
    state: &AdminState,
    label: &str,
) -> Result<(Zeroizing<String>, T), Response<Full<Bytes>>> {
    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return Err(error_json(
            state,
            StatusCode::FORBIDDEN,
            "mutating Admin API routes require Sec-Fetch-Site: same-origin and exact Origin",
        ));
    }
    let Some(token_ref) = extract_bearer_token(&req) else {
        return Err(error_json(
            state,
            StatusCode::UNAUTHORIZED,
            "Authorization: Bearer token required",
        ));
    };
    let token = Zeroizing::new(token_ref.to_owned());
    if !state.sessions.verify(&token) {
        return Err(error_json(
            state,
            StatusCode::UNAUTHORIZED,
            "invalid Bearer token",
        ));
    }

    let body_bytes = match Limited::new(req.into_body(), MAX_JSON_BODY_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return Err(error_json(
                state,
                StatusCode::PAYLOAD_TOO_LARGE,
                "request payload too large",
            ));
        }
    };

    let parsed: T = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return Err(error_json(
                state,
                StatusCode::BAD_REQUEST,
                format!("invalid {label} JSON"),
            ));
        }
    };
    Ok((token, parsed))
}

async fn handle_action<Req, Resp, F>(
    req: Request<Incoming>,
    state: &AdminState,
    label: &str,
    call: F,
) -> Response<Full<Bytes>>
where
    Req: DeserializeOwned,
    Resp: Serialize,
    F: for<'a> FnOnce(&'a dyn AdminActionExecutor, Req) -> super::actions::ActionFuture<'a, Resp>,
{
    let (_token, payload) = match parse_authenticated_json_post::<Req>(req, state, label).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let Some(ref exec) = state.action_executor else {
        return error_json(
            state,
            StatusCode::SERVICE_UNAVAILABLE,
            "Admin UI action executor is not configured",
        );
    };
    match call(exec.as_ref(), payload).await {
        Ok(result) => json_response(StatusCode::OK, state, &result),
        Err(err) => error_json(state, err.status_code(), err.message()),
    }
}

async fn handle_action_subpen_create(
    req: Request<Incoming>,
    state: &AdminState,
) -> Response<Full<Bytes>> {
    let (token, payload) = match parse_authenticated_json_post::<CreateSubpenActionRequest>(
        req,
        state,
        "CreateSubpenActionRequest",
    )
    .await
    {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    // `create_subpen` always signs and submits a Layer-0 `GrantSubPenAdmin` entry
    // including an owner-signed ACME DNS-01 delegation (`ns1_delegation_sig`), so it
    // MUST pass through the exact same fail-closed `OwnerConfirmGate` + post-prompt
    // session re-verification sequence as `POST /api/owner/mutate`.
    let admin_target = payload
        .admin_device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("owner-device");
    let mutation = OwnerMutationRequest {
        kind: OwnerMutationKind::GrantSubPenAdmin,
        pen_slug: payload.pen.clone(),
        target: format!("{}:{admin_target}", payload.subpen),
        summary: format!(
            "Create Sub-Pen '{}' and grant SubPenAdmin + ACME DNS-01 delegation to {admin_target}",
            payload.subpen
        ),
        reactivated_devices: Vec::new(),
    };

    let decision = state.owner_confirm_gate.confirm(&mutation).await;

    // Re-verify session AFTER the confirmation prompt in case the user logged out or
    // the session TTL expired while awaiting CLI/tray confirmation.
    if !state.sessions.verify(&token) {
        return error_json(
            state,
            StatusCode::UNAUTHORIZED,
            "session expired or revoked during owner confirmation",
        );
    }

    match decision {
        OwnerConfirmDecision::Approved => {
            let Some(ref exec) = state.action_executor else {
                return error_json(
                    state,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Admin UI action executor is not configured",
                );
            };
            match exec.create_subpen(payload).await {
                Ok(result) => json_response(StatusCode::OK, state, &result),
                Err(err) => error_json(state, err.status_code(), err.message()),
            }
        }
        OwnerConfirmDecision::Denied(reason) => error_json(
            state,
            StatusCode::FORBIDDEN,
            format!("owner confirmation denied: {reason}"),
        ),
    }
}

async fn handle_owner_mutate(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    let (token, mutation) =
        match parse_authenticated_json_post::<OwnerMutationRequest>(req, state, "OwnerMutationRequest")
            .await
        {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };

    // High-privilege Owner mutations ALWAYS require explicit CLI/tray confirmation.
    let decision = state.owner_confirm_gate.confirm(&mutation).await;

    // Re-verify session AFTER the confirmation prompt in case the user logged out or
    // the session TTL expired while awaiting CLI/tray confirmation.
    if !state.sessions.verify(&token) {
        return error_json(
            state,
            StatusCode::UNAUTHORIZED,
            "session expired or revoked during owner confirmation",
        );
    }

    match decision {
        OwnerConfirmDecision::Approved => {
            let record = format!(
                "{:?}:{}:{}",
                mutation.kind, mutation.pen_slug, mutation.target
            );
            if let Some(ref exec) = state.action_executor {
                if matches!(
                    mutation.kind,
                    OwnerMutationKind::RotateOwner | OwnerMutationKind::RotateRecoveryKey
                ) {
                    return error_json(
                        state,
                        StatusCode::BAD_REQUEST,
                        "recovery operations require the CLI (`hogman recover`) so 24-word phrases never enter the browser",
                    );
                }
                match exec.execute_owner_mutation(&mutation).await {
                    Ok(result) => {
                        state
                            .snapshot_tx
                            .send_modify(|s| s.applied_mutations.push(record.clone()));
                        let body = serde_json::json!({
                            "ok": true,
                            "approved": true,
                            "mutation": record,
                            "result": result,
                        });
                        json_response(StatusCode::OK, state, &body)
                    }
                    Err(err) => error_json(state, err.status_code(), err.message()),
                }
            } else {
                state
                    .snapshot_tx
                    .send_modify(|s| s.applied_mutations.push(record.clone()));
                let mut body = serde_json::json!({
                    "ok": true,
                    "approved": true,
                    "mutation": record,
                });
                if mutation.kind == OwnerMutationKind::RotateOwner
                    && !mutation.reactivated_devices.is_empty()
                {
                    let rollback_seq = mutation.target.parse::<u64>().unwrap_or(0);
                    let warning = crate::state::format_reactivated_devices_warning(
                        &mutation.reactivated_devices,
                        rollback_seq,
                    );
                    body["reactivated_devices"] =
                        serde_json::to_value(&mutation.reactivated_devices).unwrap_or_default();
                    body["warning"] = serde_json::to_value(warning).unwrap_or_default();
                }
                json_response(StatusCode::OK, state, &body)
            }
        }
        OwnerConfirmDecision::Denied(reason) => error_json(
            state,
            StatusCode::FORBIDDEN,
            format!("owner confirmation denied: {reason}"),
        ),
    }
}
