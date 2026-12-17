//! Public HTTP handlers for healthz, pen creation, linear log entries, equivocation reports,
//! and shared JSON/CBOR/error response helpers.

use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hogman_dag::{
    CanonicalCbor, CheckpointBlob, EquivocationOutcome, GroupId, LogOp, SignedLogEntry,
};
use serde::{Deserialize, Serialize};
use tracing::error;

use super::auth::{
    record_request_nonce, validate_since_seq, verify_genesis_admission_token,
    verify_request_signature,
};
use super::rate_limit::PeerIp;
use super::{
    AppendEntryRequest, CommitResponse, CreatePenRequest, EntriesQuery, PublicApiState,
    SubmitEquivocationRequest,
};
use crate::store::WritePriority;
use crate::{CRATE_VERSION, RegistryError, Result, decode_lower_hex_fixed};

pub(super) async fn handle_healthz() -> Response {
    json_no_store(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "version": CRATE_VERSION }),
    )
}

pub(super) async fn handle_create_pen(
    State(state): State<PublicApiState>,
    PeerIp(peer_ip): PeerIp,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = verify_genesis_admission_token(&state, &headers) {
        return error_response(err);
    }

    let auth = match verify_request_signature(&state, &headers, &Method::POST, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };

    let req: CreatePenRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => return error_response(RegistryError::BadRequest(format!("invalid JSON: {err}"))),
    };
    let entry_bytes = match hex::decode(&req.entry_cbor_hex) {
        Ok(b) => b,
        Err(err) => {
            return error_response(RegistryError::BadRequest(format!(
                "invalid entry_cbor_hex: {err}"
            )));
        }
    };
    let entry = match SignedLogEntry::from_canonical_cbor(&entry_bytes) {
        Ok(e) => e,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };
    match &entry.body.op {
        LogOp::Genesis(g) if g.pk_owner == auth.caller && entry.body.author == auth.caller => {}
        LogOp::Genesis(_) => {
            return error_response(RegistryError::Forbidden(
                "Genesis must be submitted by authenticated pk_owner".to_owned(),
            ));
        }
        _ => {
            return error_response(RegistryError::BadRequest(
                "POST /v2/pens requires a Genesis entry".to_owned(),
            ));
        }
    }

    // Validate Genesis & wraps with StrictV2Verifier BEFORE rate-limit accounting, write_gates,
    // or NonceCache so unauthenticated junk or invalid Genesis requests can NEVER consume the
    // global/per-IP Genesis rate-limit cap, leak write_gates entries, or pollute nonces (#4322 #10).
    if let Err(err) = state.store.validate_genesis_submission(&entry, &req.wraps) {
        return error_response(err);
    }
    if let Err(err) = state
        .genesis_rate_limiter
        .check_and_record(peer_ip, state.now_unix())
    {
        return error_response(err);
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let group_id = entry.body.group_id;
    let _lane = match state
        .store
        .acquire_write_lane(group_id, WritePriority::OwnerOrRecovery)
        .await
    {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    let outcome = match state.store.create_pen(entry, &req.wraps, state.now_unix()) {
        Ok(o) => o,
        Err(err) => return error_response(err),
    };

    if let Some(ref delta) = outcome.relay_delta {
        state.relay_sync.push_delta(delta).await;
    }

    json_no_store(
        StatusCode::CREATED,
        CommitResponse {
            group_id: outcome.group_id.to_hex(),
            seq: outcome.seq,
            owner_epoch: outcome.owner_epoch,
            recovery_epoch: outcome.recovery_epoch,
            gmk_epoch: outcome.gmk_epoch,
            entry_hash: outcome.entry_hash.to_hex(),
            plan_tier: outcome.plan_tier,
            pinned_relay_url: outcome.pinned_relay_url,
            allowed_relay_urls: outcome.allowed_relay_urls,
        },
    )
}

pub(super) async fn handle_append_entry(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::POST, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };

    // Authorize pen existence & caller membership BEFORE recording a nonce or parsing CBOR.
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.is_recovery && !role.can_submit_standard_entry() {
        return error_response(RegistryError::Forbidden(
            "caller is not an active device, pk_owner, or pk_recovery of this pen".to_owned(),
        ));
    }

    let req: AppendEntryRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => return error_response(RegistryError::BadRequest(format!("invalid JSON: {err}"))),
    };
    let entry_bytes = match hex::decode(&req.entry_cbor_hex) {
        Ok(b) => b,
        Err(err) => {
            return error_response(RegistryError::BadRequest(format!(
                "invalid entry_cbor_hex: {err}"
            )));
        }
    };
    let entry = match SignedLogEntry::from_canonical_cbor(&entry_bytes) {
        Ok(e) => e,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };
    if entry.body.author != auth.caller {
        return error_response(RegistryError::Forbidden(
            "entry author must match authenticated caller".to_owned(),
        ));
    }

    let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));
    let priority = if is_rotate_owner {
        if !role.is_recovery {
            return error_response(RegistryError::Forbidden(
                "RotateOwner requires authenticated pk_recovery".to_owned(),
            ));
        }
        WritePriority::OwnerOrRecovery
    } else {
        if !role.can_submit_standard_entry() {
            return error_response(RegistryError::Forbidden(
                "caller is not an active device or pk_owner of this pen".to_owned(),
            ));
        }
        if role.is_owner {
            WritePriority::OwnerOrRecovery
        } else {
            WritePriority::Standard
        }
    };

    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let cp_blob = match req.checkpoint_blob_cbor_hex {
        Some(ref hex_str) => {
            let raw = match hex::decode(hex_str) {
                Ok(b) => b,
                Err(err) => {
                    return error_response(RegistryError::BadRequest(format!(
                        "invalid checkpoint_blob_cbor_hex: {err}"
                    )));
                }
            };
            match CheckpointBlob::from_canonical_cbor(&raw) {
                Ok(b) => Some(b),
                Err(err) => return error_response(RegistryError::Dag(err)),
            }
        }
        None => None,
    };

    let _lane = match state.store.acquire_write_lane(group_id, priority).await {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    let outcome = match state
        .store
        .append_entry(group_id, entry, cp_blob, &req.wraps, state.now_unix())
    {
        Ok(o) => o,
        Err(RegistryError::EquivocationFrozen {
            owner_epoch,
            equiv_seq,
            relay_delta,
            ns1_notice,
        }) => {
            state.relay_sync.push_delta(&relay_delta).await;
            state.relay_sync.fire_ns1_revokes(vec![*ns1_notice]).await;
            return json_no_store(
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": "equivocation detected; pen frozen pending RotateOwner",
                    "frozen": true,
                    "owner_epoch": owner_epoch,
                    "equiv_seq": equiv_seq,
                }),
            );
        }
        Err(err) => return error_response(err),
    };

    if let Some(ref delta) = outcome.relay_delta {
        state.relay_sync.push_delta(delta).await;
    }
    if !outcome.ns1_notices.is_empty() {
        state.relay_sync.fire_ns1_revokes(outcome.ns1_notices).await;
    }

    json_no_store(
        StatusCode::CREATED,
        CommitResponse {
            group_id: outcome.group_id.to_hex(),
            seq: outcome.seq,
            owner_epoch: outcome.owner_epoch,
            recovery_epoch: outcome.recovery_epoch,
            gmk_epoch: outcome.gmk_epoch,
            entry_hash: outcome.entry_hash.to_hex(),
            plan_tier: outcome.plan_tier,
            pinned_relay_url: outcome.pinned_relay_url,
            allowed_relay_urls: outcome.allowed_relay_urls,
        },
    )
}

pub(super) async fn handle_submit_equivocation(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::POST, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.can_report_equivocation() {
        return error_response(RegistryError::Forbidden(
            "only active pen members, pk_owner, or pk_recovery may submit equivocation evidence"
                .to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let cbor_bytes = match extract_cbor_or_json_hex::<SubmitEquivocationRequest, _>(
        &headers,
        &body,
        |j| j.entry_cbor_hex,
    ) {
        Ok(b) => b,
        Err(err) => return error_response(err),
    };
    let candidate = match SignedLogEntry::from_canonical_cbor(&cbor_bytes) {
        Ok(e) => e,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };

    let priority = if role.is_owner || role.is_recovery {
        WritePriority::OwnerOrRecovery
    } else {
        WritePriority::Standard
    };
    let _lane = match state.store.acquire_write_lane(group_id, priority).await {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    match state.store.observe_equivocation(group_id, candidate) {
        Ok((EquivocationOutcome::Frozen { owner_epoch, seq }, relay_delta, ns1_notice)) => {
            if let Some(ref delta) = relay_delta {
                state.relay_sync.push_delta(delta).await;
            }
            if let Some(notice) = ns1_notice {
                state.relay_sync.fire_ns1_revokes(vec![notice]).await;
            }
            json_no_store(
                StatusCode::OK,
                serde_json::json!({
                    "outcome": "frozen",
                    "frozen": true,
                    "owner_epoch": owner_epoch,
                    "equiv_seq": seq,
                }),
            )
        }
        Ok((EquivocationOutcome::Identical, _, _)) => json_no_store(
            StatusCode::OK,
            serde_json::json!({
                "outcome": "identical",
                "frozen": false,
            }),
        ),
        Ok((
            EquivocationOutcome::IgnoredRetiredEpoch {
                retired_owner_epoch,
                seq,
            },
            _,
            _,
        )) => json_no_store(
            StatusCode::OK,
            serde_json::json!({
                "outcome": "ignored_retired_epoch",
                "frozen": false,
                "retired_owner_epoch": retired_owner_epoch,
                "seq": seq,
            }),
        ),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_get_entries(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    Query(query): Query<EntriesQuery>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let since_seq = match validate_since_seq(query.since_seq) {
        Ok(s) => s.unwrap_or(0),
        Err(err) => return error_response(err),
    };
    if let Some(0) = query.limit {
        return error_response(RegistryError::BadRequest(
            "limit must be at least 1".to_owned(),
        ));
    }
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.can_read_pen() {
        return error_response(RegistryError::Forbidden(
            "caller is not an active member, owner, or recovery key of this pen".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state
        .store
        .get_active_entries_paginated(group_id, since_seq, query.limit)
    {
        Ok(snap) => json_no_store(StatusCode::OK, snap),
        Err(err) => error_response(err),
    }
}

// ---- Encoding & Error Helpers ----

pub(super) fn extract_cbor_or_json_hex<T, F>(
    headers: &HeaderMap,
    body: &[u8],
    extract: F,
) -> Result<Vec<u8>>
where
    T: for<'de> Deserialize<'de>,
    F: FnOnce(T) -> String,
{
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
    if is_json {
        let parsed: T = serde_json::from_slice(body)
            .map_err(|err| RegistryError::BadRequest(format!("invalid JSON body: {err}")))?;
        let hex_str = extract(parsed);
        hex::decode(&hex_str)
            .map_err(|err| RegistryError::BadRequest(format!("invalid CBOR hex: {err}")))
    } else {
        Ok(body.to_vec())
    }
}

pub(super) fn json_no_store<T: Serialize>(status: StatusCode, value: T) -> Response {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    (
        status,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

pub(super) fn cbor_no_store(status: StatusCode, bytes: Vec<u8>) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/cbor")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        bytes,
    )
        .into_response()
}

pub(super) fn error_response(err: RegistryError) -> Response {
    match err {
        RegistryError::SequenceConflict {
            expected,
            got,
            head_seq,
            head_hash,
            owner_epoch,
        } => json_no_store(
            StatusCode::CONFLICT,
            serde_json::json!({
                "error": "sequence conflict",
                "expected_seq": expected,
                "got_seq": got,
                "head_seq": head_seq,
                "head_hash": head_hash.to_hex(),
                "owner_epoch": owner_epoch,
            }),
        ),
        RegistryError::PenAlreadyExists => json_no_store(
            StatusCode::CONFLICT,
            serde_json::json!({ "error": "pen already exists" }),
        ),
        RegistryError::PenNotFound => json_no_store(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "pen not found" }),
        ),
        RegistryError::PenFrozen { equiv_seq } => json_no_store(
            StatusCode::LOCKED,
            serde_json::json!({
                "error": "pen is frozen pending RotateOwner",
                "equiv_seq": equiv_seq,
            }),
        ),
        RegistryError::EquivocationFrozen {
            owner_epoch,
            equiv_seq,
            ..
        } => json_no_store(
            StatusCode::CONFLICT,
            serde_json::json!({
                "error": "equivocation detected; pen frozen pending RotateOwner",
                "frozen": true,
                "owner_epoch": owner_epoch,
                "equiv_seq": equiv_seq,
            }),
        ),
        RegistryError::PlanLimitExceeded { cap, active } => json_no_store(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": "free plan active device cap reached",
                "cap": cap,
                "active": active,
            }),
        ),
        RegistryError::Unauthorized(msg) => json_no_store(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({ "error": msg }),
        ),
        RegistryError::Forbidden(msg) => {
            json_no_store(StatusCode::FORBIDDEN, serde_json::json!({ "error": msg }))
        }
        RegistryError::NotFound(msg) => {
            json_no_store(StatusCode::NOT_FOUND, serde_json::json!({ "error": msg }))
        }
        RegistryError::Conflict(msg) => {
            json_no_store(StatusCode::CONFLICT, serde_json::json!({ "error": msg }))
        }
        RegistryError::TooManyRequests(msg) => json_no_store(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({ "error": msg }),
        ),
        RegistryError::ServiceUnavailable(msg) => json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({ "error": msg }),
        ),
        RegistryError::BadRequest(msg) | RegistryError::Billing(msg) => json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": msg }),
        ),
        RegistryError::Dag(dag_err) => match dag_err {
            hogman_dag::DagError::SequenceConflict { owner_epoch, seq } => json_no_store(
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": dag_err.to_string(),
                    "frozen": false,
                    "owner_epoch": owner_epoch,
                    "seq": seq,
                }),
            ),
            hogman_dag::DagError::Unauthorized(_) => json_no_store(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "error": dag_err.to_string() }),
            ),
            hogman_dag::DagError::Equivocation { .. }
            | hogman_dag::DagError::RollbackRejected(_) => json_no_store(
                StatusCode::CONFLICT,
                serde_json::json!({ "error": dag_err.to_string() }),
            ),
            other_dag => json_no_store(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": other_dag.to_string() }),
            ),
        },
        other => {
            error!(error = %other, "public API internal server error");
            json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": "internal server error" }),
            )
        }
    }
}
