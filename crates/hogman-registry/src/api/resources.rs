//! Public HTTP handlers for wrap blobs, checkpoint blobs, revocation acks, and 2-step invites.

use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, EntryHash, FetchToken, FetchTokenHash, GroupId,
    INVITE_BUNDLE_MAX_BYTES, InviteId, InviteSubmission, RevocationAck, SubmitToken,
    SubmitTokenHash, WrapBlobKey,
};

use super::auth::{extract_submit_token_hex, record_request_nonce, verify_request_signature};
use super::handlers::{cbor_no_store, error_response, extract_cbor_or_json_hex, json_no_store};
use super::rate_limit::PeerIp;
use super::{
    FetchInviteBundleRequest, FetchInviteBundleResponse, JsonInviteSubmitBody,
    JsonRevocationAckBody, PublicApiState, RegisterInviteRequest,
};
use crate::{RegistryError, decode_lower_hex_fixed};

pub(super) async fn handle_get_wrap(
    State(state): State<PublicApiState>,
    Path((group_id_hex, owner_epoch, gmk_epoch, device_pubkey_hex)): Path<(
        String,
        u64,
        u64,
        String,
    )>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let target_device = match decode_lower_hex_fixed::<32>(&device_pubkey_hex, "device_pubkey") {
        Ok(b) => Ed25519PublicKey(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    // Strictly allow a device to fetch ONLY its own 1.15 KB WrappedGmk blob while active & unfrozen!
    if !role.is_active_device || role.is_frozen || auth.caller != target_device {
        return error_response(RegistryError::Forbidden(
            "devices may fetch ONLY their own WrappedGmk blob while active".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let key = WrapBlobKey::new(group_id, owner_epoch, gmk_epoch, target_device);
    match state.store.get_wrap_blob(key) {
        Ok(bytes) => cbor_no_store(StatusCode::OK, bytes),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_get_checkpoint(
    State(state): State<PublicApiState>,
    Path((group_id_hex, blob_hash_hex)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let blob_hash = match decode_lower_hex_fixed::<32>(&blob_hash_hex, "blob_hash") {
        Ok(b) => EntryHash(b),
        Err(err) => return error_response(err),
    };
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
            "caller is not authorized to read checkpoints for this pen".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state.store.get_checkpoint_blob(group_id, blob_hash) {
        Ok(bytes) => cbor_no_store(StatusCode::OK, bytes),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_put_revocation_ack(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &method, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.is_active_host || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "RevocationAck signer is not an active host of this pen".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let cbor_bytes = match extract_cbor_or_json_hex::<JsonRevocationAckBody, _>(&headers, &body, |j| {
        j.ack_cbor_hex
    }) {
        Ok(b) => b,
        Err(err) => return error_response(err),
    };
    let ack = match RevocationAck::from_canonical_cbor(&cbor_bytes) {
        Ok(a) => a,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };
    if ack.body.host_pubkey != auth.caller {
        return error_response(RegistryError::Forbidden(
            "RevocationAck host_pubkey must match authenticated caller".to_owned(),
        ));
    }

    match state
        .store
        .put_revocation_ack(group_id, &ack, state.now_unix())
    {
        Ok(()) => json_no_store(
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "host_pubkey": ack.body.host_pubkey.to_hex(),
                "owner_epoch": ack.body.owner_epoch,
                "acked_seq": ack.body.acked_seq,
            }),
        ),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_list_revocation_acks(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if (!role.is_owner && !role.is_active_host) || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "only pk_owner or active hosts may list revocation acks".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state.store.list_revocation_acks(group_id) {
        Ok(acks) => json_no_store(StatusCode::OK, serde_json::json!({ "acks": acks })),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_register_invite(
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
    if !role.is_owner || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "only active pk_owner may register invites".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let req: RegisterInviteRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => return error_response(RegistryError::BadRequest(format!("invalid JSON: {err}"))),
    };
    let invite_id = match decode_lower_hex_fixed::<16>(&req.invite_id, "invite_id") {
        Ok(b) => InviteId(b),
        Err(err) => return error_response(err),
    };
    let token_hash = match decode_lower_hex_fixed::<32>(&req.submit_token_hash, "submit_token_hash")
    {
        Ok(b) => SubmitTokenHash(b),
        Err(err) => return error_response(err),
    };

    let (fetch_token_hash, enc_bundle_cbor) =
        match (&req.fetch_token_hash_hex, &req.enc_bundle_cbor_hex) {
            (None, None) => (None, None),
            (Some(_), None) | (None, Some(_)) => {
                return error_response(RegistryError::BadRequest(
                    "fetch_token_hash_hex and enc_bundle_cbor_hex must be provided together"
                        .to_owned(),
                ));
            }
            (Some(fth_hex), Some(bundle_hex)) => {
                let fth = match decode_lower_hex_fixed::<32>(fth_hex, "fetch_token_hash_hex") {
                    Ok(b) => FetchTokenHash::from_bytes(b),
                    Err(err) => return error_response(err),
                };
                if bundle_hex.len() > INVITE_BUNDLE_MAX_BYTES * 2
                    || bundle_hex.len() % 2 != 0
                    || !bundle_hex
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return error_response(RegistryError::BadRequest(format!(
                        "enc_bundle_cbor_hex must be valid lowercase hex decoding to <= {INVITE_BUNDLE_MAX_BYTES} bytes"
                    )));
                }
                let bundle_bytes = match hex::decode(bundle_hex) {
                    Ok(b) => b,
                    Err(err) => {
                        return error_response(RegistryError::BadRequest(format!(
                            "invalid enc_bundle_cbor_hex: {err}"
                        )));
                    }
                };
                (Some(fth), Some(bundle_bytes))
            }
        };

    match state.store.register_invite(
        group_id,
        invite_id,
        token_hash,
        req.ttl_secs,
        fetch_token_hash,
        enc_bundle_cbor.as_deref(),
        state.now_unix(),
    ) {
        Ok(expires_at) => json_no_store(
            StatusCode::CREATED,
            serde_json::json!({
                "ok": true,
                "invite_id": req.invite_id,
                "expires_at": expires_at,
            }),
        ),
        Err(err) => error_response(err),
    }
}

/// Uniform `404 Not Found` body returned by `POST /v2/invites/{invite_id}/bundle`
/// for unknown, expired, consumed, missing-bundle, or wrong-token requests (zero oracle).
fn uniform_bundle_not_found() -> Response {
    json_no_store(
        StatusCode::NOT_FOUND,
        serde_json::json!({ "error": "invite bundle not found" }),
    )
}

pub(super) async fn handle_fetch_invite_bundle(
    State(state): State<PublicApiState>,
    PeerIp(peer_ip): PeerIp,
    Path(invite_id_hex): Path<String>,
    body: Bytes,
) -> Response {
    let now_unix = state.now_unix();
    let parsed_invite_id = decode_lower_hex_fixed::<16>(&invite_id_hex, "invite_id")
        .ok()
        .map(InviteId);

    if let Err(err) = state
        .invite_bundle_rate_limiter
        .check_and_record(peer_ip, parsed_invite_id, now_unix)
    {
        return error_response(err);
    }

    let req: FetchInviteBundleRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            return error_response(RegistryError::BadRequest(format!("invalid JSON: {err}")));
        }
    };
    let token_bytes = match decode_lower_hex_fixed::<32>(&req.fetch_token_hex, "fetch_token_hex") {
        Ok(b) => b,
        Err(err) => return error_response(err),
    };
    let Some(invite_id) = parsed_invite_id else {
        return uniform_bundle_not_found();
    };
    let fetch_token = FetchToken::from_bytes(token_bytes);

    match state
        .store
        .fetch_invite_bundle(&invite_id, &fetch_token, now_unix)
    {
        Ok(Some(enc_bundle_cbor)) => json_no_store(
            StatusCode::OK,
            FetchInviteBundleResponse {
                enc_bundle_cbor_hex: hex::encode(enc_bundle_cbor),
            },
        ),
        Ok(None) => uniform_bundle_not_found(),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_get_invite(
    State(state): State<PublicApiState>,
    Path((group_id_hex, invite_id_hex)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let invite_id = match decode_lower_hex_fixed::<16>(&invite_id_hex, "invite_id") {
        Ok(b) => InviteId(b),
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.is_owner || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "only active pk_owner may inspect pending invites".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state.store.get_invite(group_id, invite_id) {
        Ok(view) => json_no_store(StatusCode::OK, view),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_submit_invite(
    State(state): State<PublicApiState>,
    Path((group_id_hex, invite_id_hex)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let invite_id = match decode_lower_hex_fixed::<16>(&invite_id_hex, "invite_id") {
        Ok(b) => InviteId(b),
        Err(err) => return error_response(err),
    };

    // Extract Step-2 submit_token from Authorization: Bearer <hex64> or X-Hogman-Submit-Token.
    let token_hex = match extract_submit_token_hex(&headers) {
        Ok(h) => h,
        Err(err) => return error_response(err),
    };
    let token_bytes = match decode_lower_hex_fixed::<32>(token_hex, "submit_token") {
        Ok(b) => b,
        Err(err) => return error_response(RegistryError::Unauthorized(err.to_string())),
    };
    let submit_token = SubmitToken::from_bytes(token_bytes);

    let cbor_bytes =
        match extract_cbor_or_json_hex::<JsonInviteSubmitBody, _>(&headers, &body, |j| {
            j.submission_cbor_hex
        }) {
            Ok(b) => b,
            Err(err) => return error_response(err),
        };
    let submission = match InviteSubmission::from_canonical_cbor(&cbor_bytes) {
        Ok(s) => s,
        Err(err) => return error_response(RegistryError::Dag(err)),
    };

    match state
        .store
        .submit_invite(group_id, invite_id, &submit_token, &submission, state.now_unix())
    {
        Ok(()) => json_no_store(StatusCode::OK, serde_json::json!({ "ok": true })),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_put_directory(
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
    let auth = match verify_request_signature(&state, &headers, &Method::PUT, &uri, &body) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.is_owner || role.is_frozen {
        return error_response(RegistryError::Forbidden(
            "only active pk_owner may update pen directory".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state
        .store
        .put_directory_snapshot_at(&group_id, &body, state.now_unix())
    {
        Ok(meta) => json_no_store(
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "owner_epoch": meta.owner_epoch,
                "gmk_epoch": meta.gmk_epoch,
                "dir_seq": meta.dir_seq,
            }),
        ),
        Err(err) => error_response(err),
    }
}

pub(super) async fn handle_get_directory(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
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
            "caller is not authorized to read pen directory".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    match state.store.get_directory_snapshot(&group_id) {
        Ok(Some(bytes)) => cbor_no_store(StatusCode::OK, bytes),
        Ok(None) => error_response(RegistryError::NotFound(
            "directory snapshot not found".to_owned(),
        )),
        Err(err) => error_response(err),
    }
}
