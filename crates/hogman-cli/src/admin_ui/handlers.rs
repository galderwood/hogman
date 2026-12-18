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
    AddShareActionRequest, AdminActionExecutor, AdminActionPromptInput, ApproveInviteActionRequest,
    CreateInviteActionRequest, CreateSubpenActionRequest, IssueCertGrantActionRequest,
    RemoveShareActionRequest, SyncPenActionRequest, build_fallback_action_prompt,
};
use super::auth::{
    PairingVerifyResult, extract_bearer_token, verify_exact_host, verify_pair_form_headers,
    verify_same_origin_browser_headers,
};
use super::html::{
    ADMIN_APP_JS, ADMIN_INDEX_HTML, ADMIN_PAIR_BOOTSTRAP_JS, ADMIN_STYLE_CSS,
    render_pair_bootstrap_html, render_pair_error_html,
};
use super::ws::handle_ws_upgrade;
use super::{AdminState, OwnerConfirmDecision, OwnerMutationKind, OwnerMutationRequest};

/// Maximum JSON request body size accepted by Admin API endpoints (16 KiB).
const MAX_JSON_BODY_BYTES: usize = 16 * 1024;

/// Maximum form-urlencoded request body size accepted by `POST /pair` (1 KiB).
const MAX_PAIR_BODY_BYTES: usize = 1024;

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
        return error_json(
            &state,
            StatusCode::FORBIDDEN,
            "Host header must exactly match bound loopback address",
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
        (Method::GET, "/pair-bootstrap.js") => text_response(
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            &state,
            ADMIN_PAIR_BOOTSTRAP_JS,
        ),
        (Method::POST, "/pair") => handle_pair_form(req, &state).await,
        (Method::POST, "/api/login") => handle_login(req, &state).await,
        (Method::POST, "/api/logout") => handle_logout(req, &state),
        (Method::GET, "/api/status") => handle_status(&req, &state),
        (Method::POST, "/api/owner/mutate") => handle_owner_mutate(req, &state).await,
        (Method::POST, "/api/actions/invite") => {
            handle_gated_action(
                req,
                &state,
                "CreateInviteActionRequest",
                |p| AdminActionPromptInput::CreateInvite(p),
                |exec, p: CreateInviteActionRequest, _pinned| exec.create_invite(p),
            )
            .await
        }
        (Method::POST, "/api/actions/approve") => {
            handle_gated_action(
                req,
                &state,
                "ApproveInviteActionRequest",
                |p| AdminActionPromptInput::ApproveInvite(p),
                |exec, mut p: ApproveInviteActionRequest, pinned| {
                    p.pinned_device_pubkey_hex = pinned;
                    exec.approve_invite(p)
                },
            )
            .await
        }
        (Method::POST, "/api/actions/subpen/create") => {
            handle_gated_action(
                req,
                &state,
                "CreateSubpenActionRequest",
                |p| AdminActionPromptInput::CreateSubpen(p),
                |exec, p: CreateSubpenActionRequest, _pinned| exec.create_subpen(p),
            )
            .await
        }
        (Method::POST, "/api/actions/share/add") => {
            handle_gated_action(
                req,
                &state,
                "AddShareActionRequest",
                |p| AdminActionPromptInput::AddShare(p),
                |exec, p: AddShareActionRequest, _pinned| exec.add_share(p),
            )
            .await
        }
        (Method::POST, "/api/actions/share/remove") => {
            handle_gated_action(
                req,
                &state,
                "RemoveShareActionRequest",
                |p| AdminActionPromptInput::RemoveShare(p),
                |exec, p: RemoveShareActionRequest, _pinned| exec.remove_share(p),
            )
            .await
        }
        (Method::POST, "/api/actions/grant/issue") => {
            handle_gated_action(
                req,
                &state,
                "IssueCertGrantActionRequest",
                |p| AdminActionPromptInput::IssueCertGrant(p),
                |exec, p: IssueCertGrantActionRequest, _pinned| exec.issue_cert_grant(p),
            )
            .await
        }
        (Method::POST, "/api/actions/sync") => {
            handle_action(
                req,
                &state,
                "SyncPenActionRequest",
                |exec, p: SyncPenActionRequest| exec.sync_pen(p),
            )
            .await
        }
        (Method::GET, "/api/ws") => handle_ws_upgrade(req, state, conn_permit, cancel),
        _ => error_json(&state, StatusCode::NOT_FOUND, "not found"),
    }
}

async fn handle_login(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return error_json(
            state,
            StatusCode::FORBIDDEN,
            "POST /api/login requires Sec-Fetch-Site: same-origin and exact Origin",
        );
    }

    let body_bytes = match Limited::new(req.into_body(), MAX_JSON_BODY_BYTES)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return error_json(
                state,
                StatusCode::PAYLOAD_TOO_LARGE,
                "login payload too large",
            );
        }
    };

    let parsed: LoginRequest = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return error_json(
                state,
                StatusCode::BAD_REQUEST,
                "expected JSON body {\"code\": \"...\"}",
            );
        }
    };

    match state.pairing.verify_and_consume(&parsed.code) {
        PairingVerifyResult::Valid => {
            state.cleanup_launch_file();
            let logout_epoch = state.current_logout_epoch();
            if logout_epoch == u64::MAX {
                return error_json(
                    state,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "admin_logout_epoch state file failed security validation",
                );
            }
            match state.sessions.issue_session(logout_epoch) {
                Ok(token) => json_response(
                    StatusCode::OK,
                    state,
                    &LoginResponse {
                        token: token.to_string(),
                        token_type: "Bearer",
                    },
                ),
                Err(_) => error_json(
                    state,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed generating session token",
                ),
            }
        }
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
                error:
                    "pairing code invalidated after 5 failed attempts; regenerate via CLI or tray"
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

fn owned_html_response(
    status: StatusCode,
    state: &AdminState,
    body: String,
) -> Response<Full<Bytes>> {
    with_security_headers(Response::builder().status(status), state)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )
        .body(Full::new(Bytes::from(body)))
        .expect("valid HTML response")
}

/// Hardened one-shot form pairing endpoint (`POST /pair`) used by the ephemeral `0600`
/// desktop auto-launch HTML file.
///
/// Allows `Origin: null` (required for `file://` form POST) ONLY here, enforces bounded
/// `<= 1 KiB` `application/x-www-form-urlencoded` body, atomically consumes the single-use
/// pairing code in constant time, deletes the temp launcher file immediately, and returns
/// a strict-CSP HTML bootstrap page loading `/pair-bootstrap.js` (zero cookies, zero inline JS).
async fn handle_pair_form(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    if !verify_pair_form_headers(&req, &state.expected_origin) {
        return owned_html_response(
            StatusCode::FORBIDDEN,
            state,
            render_pair_error_html(
                "POST /pair requires Origin: null (local launch file) or exact same-origin navigation",
            ),
        );
    }

    let content_type_ok = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| {
            mime.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !content_type_ok {
        return owned_html_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            state,
            render_pair_error_html("Content-Type must be application/x-www-form-urlencoded"),
        );
    }

    let body_bytes = match Limited::new(req.into_body(), MAX_PAIR_BODY_BYTES)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return owned_html_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                state,
                render_pair_error_html("pairing form payload exceeds 1 KiB limit"),
            );
        }
    };

    let mut code: Option<Zeroizing<String>> = None;
    for (k, v) in url::form_urlencoded::parse(&body_bytes) {
        if k == "code" {
            if code.is_some() {
                return owned_html_response(
                    StatusCode::BAD_REQUEST,
                    state,
                    render_pair_error_html("duplicate pairing code field"),
                );
            }
            code = Some(Zeroizing::new(v.into_owned()));
        }
    }
    let Some(code) = code.filter(|c| !c.trim().is_empty()) else {
        return owned_html_response(
            StatusCode::BAD_REQUEST,
            state,
            render_pair_error_html("missing pairing code"),
        );
    };

    match state.pairing.verify_and_consume(&code) {
        PairingVerifyResult::Valid => {
            state.cleanup_launch_file();
            let logout_epoch = state.current_logout_epoch();
            if logout_epoch == u64::MAX {
                return owned_html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    state,
                    render_pair_error_html(
                        "admin_logout_epoch state file failed security validation",
                    ),
                );
            }
            match state.sessions.issue_session(logout_epoch) {
                Ok(token) => {
                    let html = render_pair_bootstrap_html(&token);
                    owned_html_response(StatusCode::OK, state, (*html).clone())
                }
                Err(_) => owned_html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    state,
                    render_pair_error_html("failed generating session token"),
                ),
            }
        }
        PairingVerifyResult::Invalid { .. } => owned_html_response(
            StatusCode::UNAUTHORIZED,
            state,
            render_pair_error_html("Invalid pairing code."),
        ),
        PairingVerifyResult::LockedOutInvalidated => owned_html_response(
            StatusCode::TOO_MANY_REQUESTS,
            state,
            render_pair_error_html(
                "Pairing code invalidated after 5 failed attempts; regenerate via CLI or tray.",
            ),
        ),
        PairingVerifyResult::ExpiredOrConsumed => owned_html_response(
            StatusCode::UNAUTHORIZED,
            state,
            render_pair_error_html(
                "Pairing code expired or already used; regenerate via CLI or tray.",
            ),
        ),
    }
}

fn handle_logout(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return error_json(state, StatusCode::FORBIDDEN, "same-origin headers required");
    }
    let Some(token) = extract_bearer_token(&req) else {
        return error_json(state, StatusCode::UNAUTHORIZED, "missing Bearer token");
    };
    if !state.validate_token(token, false) {
        return error_json(state, StatusCode::UNAUTHORIZED, "invalid Bearer token");
    }
    state.sessions.revoke(token);
    json_response(StatusCode::OK, state, &serde_json::json!({ "ok": true }))
}

fn handle_status(req: &Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    let Some(token) = extract_bearer_token(req) else {
        return error_json(
            state,
            StatusCode::UNAUTHORIZED,
            "Authorization: Bearer token required",
        );
    };
    // Authenticated non-SSE, non-WS HTTP API call extends the 2h sliding idle window (#4423).
    if !state.validate_token(token, true) {
        return error_json(
            state,
            StatusCode::UNAUTHORIZED,
            "invalid or expired Bearer token",
        );
    }

    let snapshot = state.snapshot_tx.borrow().clone();
    json_response(StatusCode::OK, state, &snapshot)
}

fn error_json(
    state: &AdminState,
    status: StatusCode,
    msg: impl Into<String>,
) -> Response<Full<Bytes>> {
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
    // Authenticated non-SSE, non-WS HTTP API call extends the 2h sliding idle window (#4423).
    if !state.validate_token(&token, true) {
        return Err(error_json(
            state,
            StatusCode::UNAUTHORIZED,
            "invalid Bearer token",
        ));
    }

    let body_bytes = match Limited::new(req.into_body(), MAX_JSON_BODY_BYTES)
        .collect()
        .await
    {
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

async fn handle_gated_action<Req, Resp, Call>(
    req: Request<Incoming>,
    state: &AdminState,
    label: &str,
    make_prompt_input: fn(&Req) -> AdminActionPromptInput<'_>,
    call: Call,
) -> Response<Full<Bytes>>
where
    Req: DeserializeOwned,
    Resp: Serialize,
    Call: for<'a> FnOnce(
        &'a dyn AdminActionExecutor,
        Req,
        Option<String>,
    ) -> super::actions::ActionFuture<'a, Resp>,
{
    let (token, payload) = match parse_authenticated_json_post::<Req>(req, state, label).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    let prepared = if let Some(ref exec) = state.action_executor {
        match exec
            .prepare_action_prompt(make_prompt_input(&payload))
            .await
        {
            Ok(p) => p,
            Err(err) => return error_json(state, err.status_code(), err.message()),
        }
    } else {
        build_fallback_action_prompt(make_prompt_input(&payload))
    };

    let decision = state.owner_confirm_gate.confirm(&prepared.prompt).await;

    // Re-verify session AFTER the confirmation prompt in case the user logged out or
    // the session TTL expired while awaiting CLI/tray confirmation.
    if !state.validate_token(&token, false) {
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
            match call(exec.as_ref(), payload, prepared.pinned_target).await {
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
    let (token, raw_mutation) = match parse_authenticated_json_post::<OwnerMutationRequest>(
        req,
        state,
        "OwnerMutationRequest",
    )
    .await
    {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    // Always construct the confirmation prompt server-side, ignoring any browser-supplied
    // `summary` or `reactivated_devices`.
    let prepared = if let Some(ref exec) = state.action_executor {
        if matches!(
            raw_mutation.kind,
            OwnerMutationKind::RotateOwner | OwnerMutationKind::RotateRecoveryKey
        ) {
            return error_json(
                state,
                StatusCode::BAD_REQUEST,
                "recovery operations require the CLI (`hogman recover`) so 24-word phrases never enter the browser",
            );
        }
        match exec
            .prepare_action_prompt(AdminActionPromptInput::OwnerMutation(&raw_mutation))
            .await
        {
            Ok(p) => p,
            Err(err) => return error_json(state, err.status_code(), err.message()),
        }
    } else {
        build_fallback_action_prompt(AdminActionPromptInput::OwnerMutation(&raw_mutation))
    };

    // High-privilege Owner mutations ALWAYS require explicit CLI/tray confirmation.
    let decision = state.owner_confirm_gate.confirm(&prepared.prompt).await;

    // Re-verify session AFTER the confirmation prompt in case the user logged out or
    // the session TTL expired while awaiting CLI/tray confirmation.
    if !state.validate_token(&token, false) {
        return error_json(
            state,
            StatusCode::UNAUTHORIZED,
            "session expired or revoked during owner confirmation",
        );
    }

    match decision {
        OwnerConfirmDecision::Approved => {
            let exec_target = prepared
                .pinned_target
                .unwrap_or_else(|| prepared.prompt.target.clone());
            let exec_mutation = OwnerMutationRequest {
                kind: prepared.prompt.kind,
                pen_slug: prepared.prompt.pen_slug.clone(),
                target: exec_target,
                summary: prepared.prompt.summary.clone(),
                reactivated_devices: Vec::new(),
                requires_server_confirm: prepared.prompt.requires_server_confirm,
                expected_verify_code: None,
            };
            let record = format!(
                "{:?}:{}:{}",
                exec_mutation.kind, exec_mutation.pen_slug, exec_mutation.target
            );
            if let Some(ref exec) = state.action_executor {
                match exec.execute_owner_mutation(&exec_mutation).await {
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
                let body = serde_json::json!({
                    "ok": true,
                    "approved": true,
                    "mutation": record,
                });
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
