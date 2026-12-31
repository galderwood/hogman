//! Unified PO Box canonical `application/cbor` HTTP client (14 endpoints) and
//! SSE wake-event parser (`RegistrySseEvent`).
//!
//! Security contracts:
//! - Every `POST` request sends `Content-Type: application/cbor`.
//! - Public door routes (`GET /v2/pobox/doors/{door_id}` and
//!   `POST /v2/pobox/doors/{door_id}/drops`) are strictly unauthenticated and return
//!   `Ok(None)` / `Ok(false)` on uniform `404 Not Found`.
//! - Authenticated routes use Ed25519 request-proof signing via `send_signed_bounded`.
//! - Never logs `hgd1.` door keys, `door_secret`, or raw envelope payloads.

use ciborium::Value;
use hogman_dag::cbor::{
    CborMapBuilder, CborMapReader, cbor_bytes, decode_canonical_value_int_keys,
    encode_canonical_value_int_keys, expect_array, expect_bool, expect_bytes, expect_fixed_bytes,
    expect_i64, expect_text, expect_u16, expect_u64,
};
use hogman_dag::pobox::{
    DoorOpenPayload, MAX_DOOR_DROP_BYTES, MAX_POBOX_ENVELOPE_BYTES, OwnerEnvelope, POBOX_ID_LEN,
    ShoutEnvelope,
};
use hogman_dag::{CanonicalCbor, ED25519_PK_LEN, Ed25519PublicKey, Ed25519SecretKey, GroupId};
use http::{Method, StatusCode, header};
use serde::Deserialize;

use super::client::RegistryClient;
use super::wire::{ensure_success_status, format_http_transport_error, read_bounded_response};
use super::{MAX_RESPONSE_BYTES, MAX_SMALL_BODY_BYTES, RegistryClientError, Result};

const CONTENT_TYPE_CBOR: &str = "application/cbor";

/// Response returned by `POST /v2/pens/{group_id}/pobox/doors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoboxOpenDoorResponse {
    pub door_id: [u8; POBOX_ID_LEN],
    pub opened_at_unix: i64,
    pub expires_at_unix: i64,
    pub max_drops: u8,
}

/// Per-envelope rejection returned by `POST /v2/pens/{group_id}/pobox/direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoboxDirectRejection {
    pub recipient_device_pubkey: Ed25519PublicKey,
    pub msg_id: [u8; POBOX_ID_LEN],
    pub reason: String,
}

/// Response returned by `POST /v2/pens/{group_id}/pobox/direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoboxDirectBatchResponse {
    pub accepted: Vec<[u8; POBOX_ID_LEN]>,
    pub rejected: Vec<PoboxDirectRejection>,
}

/// Parsed PO Box wake event pushed by `GET /v2/pens/{group_id}/watch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrySseEvent {
    PoboxDirect { group_id: GroupId },
    PoboxDoorDrop { group_id: GroupId },
    PoboxOwner { group_id: GroupId },
    PoboxShout { group_id: GroupId },
    PoboxResync { group_id: GroupId },
}

#[derive(Debug, Deserialize)]
struct WirePoboxSsePayload {
    group_id: String,
}

impl RegistrySseEvent {
    /// Parses a PO Box SSE frame `(event, data)` into a typed [`RegistrySseEvent`].
    ///
    /// Returns `Ok(None)` for non-PO-Box events (such as `log_entry`, `directory_updated`,
    /// `host_shares`, `resync`, or unnamed frames) and `Err(_)` if a recognized PO Box event
    /// carries malformed JSON or an invalid 64-hex `group_id`.
    pub fn parse(event: Option<&str>, data: &str) -> Result<Option<Self>> {
        let Some(name) = event else {
            return Ok(None);
        };
        let kind = match name {
            "pobox_direct" | "pobox_door_drop" | "pobox_owner" | "pobox_shout" | "pobox_resync" => {
                name
            }
            _ => return Ok(None),
        };
        let payload: WirePoboxSsePayload = serde_json::from_str(data).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid {kind} SSE JSON payload: {err}"))
        })?;
        let group_id = GroupId::from_hex(&payload.group_id).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid {kind} SSE group_id: {err}"))
        })?;
        let parsed = match kind {
            "pobox_direct" => Self::PoboxDirect { group_id },
            "pobox_door_drop" => Self::PoboxDoorDrop { group_id },
            "pobox_owner" => Self::PoboxOwner { group_id },
            "pobox_shout" => Self::PoboxShout { group_id },
            "pobox_resync" => Self::PoboxResync { group_id },
            _ => unreachable!("matched exact event names above"),
        };
        Ok(Some(parsed))
    }

    /// Returns the `group_id` associated with this PO Box wake event.
    #[inline]
    pub const fn group_id(&self) -> GroupId {
        match self {
            Self::PoboxDirect { group_id }
            | Self::PoboxDoorDrop { group_id }
            | Self::PoboxOwner { group_id }
            | Self::PoboxShout { group_id }
            | Self::PoboxResync { group_id } => *group_id,
        }
    }
}

fn encode_key1_cbor(val: Value) -> Result<Vec<u8>> {
    let mut map = CborMapBuilder::new();
    map.insert(1, val);
    Ok(encode_canonical_value_int_keys(&map.build())?)
}

fn decode_key1_value(body: &[u8]) -> Result<Value> {
    let val = decode_canonical_value_int_keys(body)?;
    let mut reader = CborMapReader::new(&val)?;
    let field = reader.take_required(1)?.clone();
    reader.finish()?;
    Ok(field)
}

fn decode_open_door_response(body: &[u8]) -> Result<PoboxOpenDoorResponse> {
    let val = decode_canonical_value_int_keys(body)?;
    let mut reader = CborMapReader::new(&val)?;
    let door_id = expect_fixed_bytes::<POBOX_ID_LEN>(reader.take_required(1)?)?;
    let opened_at_unix = expect_i64(reader.take_required(2)?)?;
    let expires_at_unix = expect_i64(reader.take_required(3)?)?;
    let max_drops_u16 = expect_u16(reader.take_required(4)?)?;
    reader.finish()?;
    let max_drops = u8::try_from(max_drops_u16).map_err(|_| {
        RegistryClientError::Protocol(format!("pobox max_drops {max_drops_u16} out of u8 range"))
    })?;
    Ok(PoboxOpenDoorResponse {
        door_id,
        opened_at_unix,
        expires_at_unix,
        max_drops,
    })
}

fn decode_byte_list_response(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let field = decode_key1_value(body)?;
    let items = expect_array(&field)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(expect_bytes(item)?.to_vec());
    }
    Ok(out)
}

fn encode_direct_batch_request(envelopes: &[Vec<u8>]) -> Result<Vec<u8>> {
    if envelopes.is_empty() {
        return Err(RegistryClientError::Protocol(
            "direct envelope batch must not be empty".to_owned(),
        ));
    }
    let mut items = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        if env.len() > MAX_POBOX_ENVELOPE_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "direct envelope ({} bytes) exceeds maximum {MAX_POBOX_ENVELOPE_BYTES}",
                env.len()
            )));
        }
        items.push(Value::Bytes(env.clone()));
    }
    encode_key1_cbor(Value::Array(items))
}

fn decode_direct_batch_response(body: &[u8]) -> Result<PoboxDirectBatchResponse> {
    let val = decode_canonical_value_int_keys(body)?;
    let mut reader = CborMapReader::new(&val)?;
    let accepted_vals = expect_array(reader.take_required(1)?)?;
    let rejected_vals = expect_array(reader.take_required(2)?)?;
    reader.finish()?;

    let mut accepted = Vec::with_capacity(accepted_vals.len());
    for item in accepted_vals {
        accepted.push(expect_fixed_bytes::<POBOX_ID_LEN>(item)?);
    }

    let mut rejected = Vec::with_capacity(rejected_vals.len());
    for item in rejected_vals {
        let mut r = CborMapReader::new(item)?;
        let pk_bytes = expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(1)?)?;
        let msg_id = expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(2)?)?;
        let reason = expect_text(r.take_required(3)?)?.to_owned();
        r.finish()?;
        rejected.push(PoboxDirectRejection {
            recipient_device_pubkey: Ed25519PublicKey(pk_bytes),
            msg_id,
            reason,
        });
    }

    Ok(PoboxDirectBatchResponse { accepted, rejected })
}

fn encode_ack_request(msg_ids: &[[u8; POBOX_ID_LEN]]) -> Result<Vec<u8>> {
    let items = msg_ids
        .iter()
        .map(|id| cbor_bytes(id.as_slice()))
        .collect::<Vec<_>>();
    encode_key1_cbor(Value::Array(items))
}

fn encode_door_drop_ack_request(drop_ids: &[[u8; 32]]) -> Result<Vec<u8>> {
    let items = drop_ids
        .iter()
        .map(|id| cbor_bytes(id.as_slice()))
        .collect::<Vec<_>>();
    encode_key1_cbor(Value::Array(items))
}

fn decode_ack_response(body: &[u8]) -> Result<u64> {
    let field = decode_key1_value(body)?;
    Ok(expect_u64(&field)?)
}

fn decode_send_owner_response(body: &[u8]) -> Result<bool> {
    let field = decode_key1_value(body)?;
    Ok(expect_bool(&field)?)
}

fn decode_send_shout_response(body: &[u8]) -> Result<u64> {
    let field = decode_key1_value(body)?;
    Ok(expect_u64(&field)?)
}

fn decode_shout_list_response(body: &[u8]) -> Result<Vec<(u64, Vec<u8>)>> {
    let field = decode_key1_value(body)?;
    let rows = expect_array(&field)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let pair = expect_array(row)?;
        if pair.len() != 2 {
            return Err(RegistryClientError::Protocol(format!(
                "shout list entry must have 2 elements, got {}",
                pair.len()
            )));
        }
        let seq = expect_u64(&pair[0])?;
        let env = expect_bytes(&pair[1])?.to_vec();
        out.push((seq, env));
    }
    Ok(out)
}

impl RegistryClient {
    /// 1. `POST /v2/pens/{group_id}/pobox/doors` — opens a PO Box public drop-slot door.
    pub async fn pobox_open_door(
        &self,
        sk_opener: &Ed25519SecretKey,
        group_id: &GroupId,
        payload: &DoorOpenPayload,
    ) -> Result<PoboxOpenDoorResponse> {
        crate::dev_guard::reject_prod_domain_in_dev_client("door.pen_apex", &payload.pen_apex)
            .map_err(|err| RegistryClientError::Config(err.to_string()))?;
        for relay in &payload.relay_urls {
            crate::dev_guard::reject_prod_url_str_in_dev_client("door.relay_url", relay)
                .map_err(|err| RegistryClientError::Config(err.to_string()))?;
        }
        let body = payload.to_canonical_cbor()?;
        let rel = format!("/v2/pens/{}/pobox/doors", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_opener,
                Method::POST,
                &rel,
                body,
                Some(CONTENT_TYPE_CBOR),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_open_door_response(&resp_bytes)
    }

    /// 2. `GET /v2/pobox/doors/{door_id}` — unauthenticated fetch of raw `DoorOpenPayload` CBOR.
    ///
    /// Returns `Ok(None)` on uniform `404 Not Found`. Callers MUST pin-verify the returned bytes
    /// with `hogman_dag::pobox::verify_door_payload_bytes` before trusting them.
    pub async fn pobox_get_door_payload(
        &self,
        door_id: &[u8; POBOX_ID_LEN],
    ) -> Result<Option<Vec<u8>>> {
        let rel = format!("/v2/pobox/doors/{}", hex::encode(door_id));
        let url = self.build_path_and_url(&rel).1;
        let resp = self.http.get(&url).send().await.map_err(|err| {
            RegistryClientError::Transport(format_http_transport_error(&err, Some(&self.authority)))
        })?;
        let status = resp.status();
        let body = read_bounded_response(resp, MAX_SMALL_BODY_BYTES, &self.authority).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_success_status(status, &body)?;
        if body.len() > MAX_DOOR_DROP_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "door payload ({} bytes) exceeds maximum {MAX_DOOR_DROP_BYTES}",
                body.len()
            )));
        }
        Ok(Some(body))
    }

    /// 3. `POST /v2/pobox/doors/{door_id}/drops` — unauthenticated bare `HybridSealedBox` CBOR drop.
    ///
    /// Returns `Ok(true)` on `204 No Content` and `Ok(false)` on uniform `404 Not Found`.
    pub async fn pobox_submit_door_drop(
        &self,
        door_id: &[u8; POBOX_ID_LEN],
        sealed_box_cbor: &[u8],
    ) -> Result<bool> {
        if sealed_box_cbor.len() > MAX_DOOR_DROP_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "door drop ({} bytes) exceeds maximum {MAX_DOOR_DROP_BYTES}",
                sealed_box_cbor.len()
            )));
        }
        let rel = format!("/v2/pobox/doors/{}/drops", hex::encode(door_id));
        let url = self.build_path_and_url(&rel).1;
        let resp = self
            .http
            .post(&url)
            .header(header::CONTENT_TYPE, CONTENT_TYPE_CBOR)
            .body(sealed_box_cbor.to_vec())
            .send()
            .await
            .map_err(|err| {
                RegistryClientError::Transport(format_http_transport_error(
                    &err,
                    Some(&self.authority),
                ))
            })?;
        let status = resp.status();
        let resp_bytes = read_bounded_response(resp, MAX_SMALL_BODY_BYTES, &self.authority).await?;
        match status {
            StatusCode::NO_CONTENT => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            _ => {
                ensure_success_status(status, &resp_bytes)?;
                Err(RegistryClientError::Protocol(format!(
                    "unexpected success status {status} from pobox_submit_door_drop (expected 204)"
                )))
            }
        }
    }

    /// 4. `GET /v2/pens/{group_id}/pobox/doors/{door_id}/drops` — lists raw sealed door drops.
    pub async fn pobox_list_door_drops(
        &self,
        sk_opener: &Ed25519SecretKey,
        group_id: &GroupId,
        door_id: &[u8; POBOX_ID_LEN],
    ) -> Result<Vec<Vec<u8>>> {
        let rel = format!(
            "/v2/pens/{}/pobox/doors/{}/drops",
            group_id.to_hex(),
            hex::encode(door_id)
        );
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_opener,
                Method::GET,
                &rel,
                Vec::new(),
                None,
                MAX_RESPONSE_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_byte_list_response(&resp_bytes)
    }

    /// 4b. `POST /v2/pens/{group_id}/pobox/doors/{door_id}/drops/ack` — deletes processed/declined
    /// door drops by `compute_door_drop_id` digest, freeing pending buffer slots on an open door.
    pub async fn pobox_ack_door_drops(
        &self,
        sk_opener: &Ed25519SecretKey,
        group_id: &GroupId,
        door_id: &[u8; POBOX_ID_LEN],
        drop_ids: &[[u8; 32]],
    ) -> Result<u64> {
        let body = encode_door_drop_ack_request(drop_ids)?;
        let rel = format!(
            "/v2/pens/{}/pobox/doors/{}/drops/ack",
            group_id.to_hex(),
            hex::encode(door_id)
        );
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_opener,
                Method::POST,
                &rel,
                body,
                Some(CONTENT_TYPE_CBOR),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_ack_response(&resp_bytes)
    }

    /// 5. `DELETE /v2/pens/{group_id}/pobox/doors/{door_id}` — closes a door.
    ///
    /// Returns `Ok(true)` on `204 No Content` and `Ok(false)` on `404 Not Found`.
    pub async fn pobox_close_door(
        &self,
        sk_opener: &Ed25519SecretKey,
        group_id: &GroupId,
        door_id: &[u8; POBOX_ID_LEN],
    ) -> Result<bool> {
        let rel = format!(
            "/v2/pens/{}/pobox/doors/{}",
            group_id.to_hex(),
            hex::encode(door_id)
        );
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_opener,
                Method::DELETE,
                &rel,
                Vec::new(),
                None,
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        match status {
            StatusCode::NO_CONTENT => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            _ => {
                ensure_success_status(status, &resp_bytes)?;
                Err(RegistryClientError::Protocol(format!(
                    "unexpected success status {status} from pobox_close_door (expected 204)"
                )))
            }
        }
    }

    /// 6. `POST /v2/pens/{group_id}/pobox/direct` — sends a batch of sealed `DirectEnvelope` CBORs.
    pub async fn pobox_send_direct_batch(
        &self,
        sk_sender: &Ed25519SecretKey,
        group_id: &GroupId,
        envelopes: &[Vec<u8>],
    ) -> Result<PoboxDirectBatchResponse> {
        let body = encode_direct_batch_request(envelopes)?;
        let rel = format!("/v2/pens/{}/pobox/direct", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_sender,
                Method::POST,
                &rel,
                body,
                Some(CONTENT_TYPE_CBOR),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_direct_batch_response(&resp_bytes)
    }

    /// 7. `GET /v2/pens/{group_id}/pobox/direct` — lists pending raw `DirectEnvelope` CBORs.
    pub async fn pobox_list_direct(
        &self,
        sk_device: &Ed25519SecretKey,
        group_id: &GroupId,
    ) -> Result<Vec<Vec<u8>>> {
        let rel = format!("/v2/pens/{}/pobox/direct", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_device,
                Method::GET,
                &rel,
                Vec::new(),
                None,
                MAX_RESPONSE_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_byte_list_response(&resp_bytes)
    }

    /// 8. `POST /v2/pens/{group_id}/pobox/direct/ack` — acknowledges processed direct message IDs.
    pub async fn pobox_ack_direct(
        &self,
        sk_device: &Ed25519SecretKey,
        group_id: &GroupId,
        msg_ids: &[[u8; POBOX_ID_LEN]],
    ) -> Result<u64> {
        let body = encode_ack_request(msg_ids)?;
        let rel = format!("/v2/pens/{}/pobox/direct/ack", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_device,
                Method::POST,
                &rel,
                body,
                Some(CONTENT_TYPE_CBOR),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_ack_response(&resp_bytes)
    }

    /// 9. `POST /v2/pens/{group_id}/pobox/owner` — posts a sealed `OwnerEnvelope`.
    ///
    /// Returns `Ok(true)` if newly inserted (`201 Created`) and `Ok(false)` if deduplicated (`200 OK`).
    pub async fn pobox_send_owner(
        &self,
        sk_sender: &Ed25519SecretKey,
        group_id: &GroupId,
        envelope: &OwnerEnvelope,
    ) -> Result<bool> {
        let body = envelope.to_canonical_cbor()?;
        let rel = format!("/v2/pens/{}/pobox/owner", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_sender,
                Method::POST,
                &rel,
                body,
                Some(CONTENT_TYPE_CBOR),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_send_owner_response(&resp_bytes)
    }

    /// 10. `GET /v2/pens/{group_id}/pobox/owner` — lists pending raw `OwnerEnvelope` CBORs (owner only).
    pub async fn pobox_list_owner(
        &self,
        sk_owner: &Ed25519SecretKey,
        group_id: &GroupId,
    ) -> Result<Vec<Vec<u8>>> {
        let rel = format!("/v2/pens/{}/pobox/owner", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_owner,
                Method::GET,
                &rel,
                Vec::new(),
                None,
                MAX_RESPONSE_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_byte_list_response(&resp_bytes)
    }

    /// 11. `POST /v2/pens/{group_id}/pobox/owner/ack` — acknowledges processed owner-lane message IDs.
    pub async fn pobox_ack_owner(
        &self,
        sk_owner: &Ed25519SecretKey,
        group_id: &GroupId,
        msg_ids: &[[u8; POBOX_ID_LEN]],
    ) -> Result<u64> {
        let body = encode_ack_request(msg_ids)?;
        let rel = format!("/v2/pens/{}/pobox/owner/ack", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_owner,
                Method::POST,
                &rel,
                body,
                Some(CONTENT_TYPE_CBOR),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_ack_response(&resp_bytes)
    }

    /// 12. `POST /v2/pens/{group_id}/pobox/shouts` — posts a `GMK`-encrypted `ShoutEnvelope`.
    ///
    /// Returns the assigned monotonic `seq`.
    pub async fn pobox_send_shout(
        &self,
        sk_sender: &Ed25519SecretKey,
        group_id: &GroupId,
        envelope: &ShoutEnvelope,
    ) -> Result<u64> {
        let body = envelope.to_canonical_cbor()?;
        let rel = format!("/v2/pens/{}/pobox/shouts", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_sender,
                Method::POST,
                &rel,
                body,
                Some(CONTENT_TYPE_CBOR),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_send_shout_response(&resp_bytes)
    }

    /// 13. `GET /v2/pens/{group_id}/pobox/shouts?after_seq=N` — lists `(seq, envelope_cbor)` shouts.
    pub async fn pobox_list_shouts(
        &self,
        sk_device: &Ed25519SecretKey,
        group_id: &GroupId,
        after_seq: u64,
    ) -> Result<Vec<(u64, Vec<u8>)>> {
        if after_seq > i64::MAX as u64 {
            return Err(RegistryClientError::Protocol(
                "after_seq exceeds i64::MAX".to_owned(),
            ));
        }
        let rel = format!(
            "/v2/pens/{}/pobox/shouts?after_seq={after_seq}",
            group_id.to_hex()
        );
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_device,
                Method::GET,
                &rel,
                Vec::new(),
                None,
                MAX_RESPONSE_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        decode_shout_list_response(&resp_bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use hogman_dag::cbor::{cbor_i64, cbor_u16, cbor_u64};
    use hogman_dag::pobox::{DoorKind, POBOX_DEFAULT_MAX_DROPS, POBOX_VERSION};
    use hogman_dag::{EntryHash, HybridKemKeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use url::Url;

    use super::*;
    use crate::registry_client::{HEADER_PUBKEY, HEADER_SIGNATURE};

    struct TestHttpReq {
        method: String,
        path: String,
        query: HashMap<String, String>,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    struct TestHttpResp {
        status: StatusCode,
        headers: Vec<(&'static str, &'static str)>,
        body: Vec<u8>,
    }

    fn cbor_response(status: StatusCode, bytes: Vec<u8>) -> TestHttpResp {
        TestHttpResp {
            status,
            headers: vec![
                ("content-type", CONTENT_TYPE_CBOR),
                ("cache-control", "no-store"),
            ],
            body: bytes,
        }
    }

    fn no_content_response() -> TestHttpResp {
        TestHttpResp {
            status: StatusCode::NO_CONTENT,
            headers: vec![("cache-control", "no-store")],
            body: Vec::new(),
        }
    }

    fn status_response(status: StatusCode, body: &[u8]) -> TestHttpResp {
        TestHttpResp {
            status,
            headers: Vec::new(),
            body: body.to_vec(),
        }
    }

    fn spawn_http1_test_server<F>(
        listener: TcpListener,
        handler: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: Fn(TestHttpReq) -> TestHttpResp + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.len() > 64 * 1024 {
                            return;
                        }
                    };
                    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = head_str.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_owned();
                    let target = parts.next().unwrap_or("");
                    let (path, query_str) = match target.split_once('?') {
                        Some((p, q)) => (p.to_owned(), q),
                        None => (target.to_owned(), ""),
                    };
                    let mut query = HashMap::new();
                    for pair in query_str.split('&').filter(|s| !s.is_empty()) {
                        if let Some((k, v)) = pair.split_once('=') {
                            query.insert(k.to_owned(), v.to_owned());
                        }
                    }
                    let mut headers = HashMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let content_len: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = buf[header_end..].to_vec();
                    while body.len() < content_len {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_len);

                    let resp = handler(TestHttpReq {
                        method,
                        path,
                        query,
                        headers,
                        body,
                    });
                    let reason = resp.status.canonical_reason().unwrap_or("OK");
                    let mut raw_head = format!(
                        "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp.status.as_u16(),
                        resp.body.len()
                    );
                    for (k, v) in resp.headers {
                        raw_head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw_head.push_str("\r\n");
                    let _ = stream.write_all(raw_head.as_bytes()).await;
                    let _ = stream.write_all(&resp.body).await;
                    let _ = stream.shutdown().await;
                });
            }
        })
    }

    fn encode_shout_list_response_check(rows: Vec<(u64, Vec<u8>)>) -> Result<Vec<u8>> {
        let entries = Value::Array(
            rows.into_iter()
                .map(|(seq, env)| Value::Array(vec![cbor_u64(seq), Value::Bytes(env)]))
                .collect(),
        );
        encode_key1_cbor(entries)
    }

    fn sample_door_payload(sk_owner: &Ed25519SecretKey, group_id: GroupId) -> DoorOpenPayload {
        let door_kp = HybridKemKeyPair::generate().unwrap();
        let mut p = DoorOpenPayload {
            version: POBOX_VERSION,
            door_id: [0x11; POBOX_ID_LEN],
            group_id,
            genesis_hash: EntryHash([0x22; 32]),
            owner_epoch: 1,
            pk_owner: sk_owner.public_key(),
            genesis_pk_owner: None,
            owner_ek_hash: None,
            pen_slug: "myfarm".to_owned(),
            pen_apex: crate::dev_guard::DEFAULT_PEN_APEX.to_owned(),
            relay_urls: vec!["https://relay.example".to_owned()],
            door_kind: DoorKind::JoinPen,
            opener_pubkey: sk_owner.public_key(),
            door_ek: door_kp.public_key().unwrap(),
            opened_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            max_drops: POBOX_DEFAULT_MAX_DROPS,
            sig: hogman_dag::Ed25519Signature([0u8; 64]),
        };
        p.sign(sk_owner).unwrap();
        p
    }

    fn sample_sealed_box(group_id: &GroupId) -> hogman_dag::HybridSealedBox {
        let sk_sender = Ed25519SecretKey::generate().unwrap();
        let sk_recip = Ed25519SecretKey::generate().unwrap();
        let kp = HybridKemKeyPair::generate().unwrap();
        let ek = kp.public_key().unwrap();
        let mut mail = hogman_dag::pobox::SignedMailPayload {
            version: hogman_dag::pobox::POBOX_VERSION,
            group_id: *group_id,
            msg_id: [0x33; POBOX_ID_LEN],
            sent_at_unix: 1_700_000_000,
            sender_pubkey: sk_sender.public_key(),
            scope: hogman_dag::pobox::MailScope::Direct {
                recipient_device_pubkey: sk_recip.public_key(),
            },
            body: hogman_dag::pobox::MailBody::Envelope(
                hogman_dag::pobox::AppEnvelope::new("dm", b"test".to_vec()).unwrap(),
            ),
            sig: hogman_dag::Ed25519Signature([0u8; 64]),
        };
        mail.sign(&sk_sender).unwrap();
        hogman_dag::pobox::seal_direct_mail(&ek, &mail)
            .unwrap()
            .sealed
    }

    #[test]
    fn wire_cbor_round_trips_match_registry_schema() {
        // OpenDoorResponse: {1: door_id, 2: opened_at, 3: expires_at, 4: max_drops}
        let mut open_map = CborMapBuilder::new();
        open_map
            .insert(1, cbor_bytes([0xab; 16]))
            .insert(2, cbor_i64(100))
            .insert(3, cbor_i64(200))
            .insert(4, cbor_u16(10));
        let open_cbor = encode_canonical_value_int_keys(&open_map.build()).unwrap();
        let decoded_open = decode_open_door_response(&open_cbor).unwrap();
        assert_eq!(decoded_open.door_id, [0xab; 16]);
        assert_eq!(decoded_open.opened_at_unix, 100);
        assert_eq!(decoded_open.expires_at_unix, 200);
        assert_eq!(decoded_open.max_drops, 10);

        // DirectBatchResponse: {1: [msg_id], 2: [{1: pk, 2: msg_id, 3: reason}]}
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        let mut rej = CborMapBuilder::new();
        rej.insert(1, cbor_bytes(pk.as_bytes().as_slice()))
            .insert(2, cbor_bytes([0x02; 16]))
            .insert(3, Value::Text("quota_exceeded".to_owned()));
        let mut batch_map = CborMapBuilder::new();
        batch_map
            .insert(1, Value::Array(vec![cbor_bytes([0x01; 16])]))
            .insert(2, Value::Array(vec![rej.build()]));
        let batch_cbor = encode_canonical_value_int_keys(&batch_map.build()).unwrap();
        let decoded_batch = decode_direct_batch_response(&batch_cbor).unwrap();
        assert_eq!(decoded_batch.accepted, vec![[0x01; 16]]);
        assert_eq!(decoded_batch.rejected.len(), 1);
        assert_eq!(decoded_batch.rejected[0].recipient_device_pubkey, pk);
        assert_eq!(decoded_batch.rejected[0].msg_id, [0x02; 16]);
        assert_eq!(decoded_batch.rejected[0].reason, "quota_exceeded");

        // Ack request & response
        let ack_req = encode_ack_request(&[[0xaa; 16], [0xbb; 16]]).unwrap();
        let ack_val = decode_key1_value(&ack_req).unwrap();
        let ack_items = expect_array(&ack_val).unwrap();
        assert_eq!(ack_items.len(), 2);
        let ack_resp = encode_key1_cbor(cbor_u64(2)).unwrap();
        assert_eq!(decode_ack_response(&ack_resp).unwrap(), 2);

        // Door drop ack request ({ 1: [bstr(32), ...] })
        let drop_ack_req = encode_door_drop_ack_request(&[[0xaa; 32], [0xbb; 32]]).unwrap();
        let drop_ack_val = decode_key1_value(&drop_ack_req).unwrap();
        let drop_ack_items = expect_array(&drop_ack_val).unwrap();
        assert_eq!(drop_ack_items.len(), 2);
        assert_eq!(
            expect_fixed_bytes::<32>(&drop_ack_items[0]).unwrap(),
            [0xaa; 32]
        );
        assert_eq!(
            expect_fixed_bytes::<32>(&drop_ack_items[1]).unwrap(),
            [0xbb; 32]
        );

        // SendOwner / SendShout / ShoutList
        let owner_resp = encode_key1_cbor(Value::Bool(true)).unwrap();
        assert!(decode_send_owner_response(&owner_resp).unwrap());
        let shout_resp = encode_key1_cbor(cbor_u64(42)).unwrap();
        assert_eq!(decode_send_shout_response(&shout_resp).unwrap(), 42);
        let shout_list = encode_shout_list_response_check(vec![(7, vec![1, 2, 3])]).unwrap();
        assert_eq!(
            decode_shout_list_response(&shout_list).unwrap(),
            vec![(7, vec![1, 2, 3])]
        );

        // Direct batch request rejects empty
        assert!(encode_direct_batch_request(&[]).is_err());
    }

    #[test]
    fn registry_sse_event_parses_all_pobox_variants_and_rejects_bad_payloads() {
        let gid = GroupId::generate().unwrap();
        let data = serde_json::json!({ "group_id": gid.to_hex() }).to_string();

        assert_eq!(
            RegistrySseEvent::parse(Some("pobox_direct"), &data).unwrap(),
            Some(RegistrySseEvent::PoboxDirect { group_id: gid })
        );
        assert_eq!(
            RegistrySseEvent::parse(Some("pobox_door_drop"), &data).unwrap(),
            Some(RegistrySseEvent::PoboxDoorDrop { group_id: gid })
        );
        assert_eq!(
            RegistrySseEvent::parse(Some("pobox_owner"), &data).unwrap(),
            Some(RegistrySseEvent::PoboxOwner { group_id: gid })
        );
        assert_eq!(
            RegistrySseEvent::parse(Some("pobox_shout"), &data).unwrap(),
            Some(RegistrySseEvent::PoboxShout { group_id: gid })
        );
        assert_eq!(
            RegistrySseEvent::parse(Some("pobox_resync"), &data).unwrap(),
            Some(RegistrySseEvent::PoboxResync { group_id: gid })
        );
        assert_eq!(
            RegistrySseEvent::parse(Some("pobox_resync"), &data)
                .unwrap()
                .unwrap()
                .group_id(),
            gid
        );

        // Unrelated / unnamed events return Ok(None)
        assert_eq!(
            RegistrySseEvent::parse(Some("log_entry"), "{\"seq\":1}").unwrap(),
            None
        );
        assert_eq!(RegistrySseEvent::parse(None, &data).unwrap(), None);

        // Invalid JSON / group_id fail closed
        assert!(RegistrySseEvent::parse(Some("pobox_direct"), "not-json").is_err());
        assert!(RegistrySseEvent::parse(Some("pobox_shout"), r#"{"group_id":"abcd"}"#).is_err());
    }

    #[tokio::test]
    async fn all_13_pobox_endpoints_match_wire_contract() {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let gid = GroupId::generate().unwrap();
        let gid_hex = gid.to_hex();
        let door_payload = sample_door_payload(&sk_owner, gid);
        let door_payload_cbor = door_payload.to_canonical_cbor().unwrap();
        let door_id = door_payload.door_id;
        let missing_door_id = [0xff; POBOX_ID_LEN];
        let sealed_box = sample_sealed_box(&gid);
        let sealed_box_cbor = sealed_box.to_canonical_cbor().unwrap();

        let owner_env = OwnerEnvelope {
            group_id: gid,
            owner_epoch: 1,
            msg_id: [0x33; POBOX_ID_LEN],
            sender_device_pubkey: sk_dev.public_key(),
            sealed: sample_sealed_box(&gid),
        };
        let shout_env = ShoutEnvelope {
            group_id: gid,
            gmk_epoch: 1,
            pinned: false,
            msg_id: [0x44; POBOX_ID_LEN],
            sender_pubkey: sk_dev.public_key(),
            nonce: [0x55; 24],
            ciphertext: vec![0x66; 4096 + 16],
        };

        let last_after_seq: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
        let last_after_seq_srv = Arc::clone(&last_after_seq);
        let door_cbor_srv = door_payload_cbor.clone();
        let drop_cbor_srv = sealed_box_cbor.clone();
        let owner_env_cbor_srv = owner_env.to_canonical_cbor().unwrap();
        let shout_env_cbor_srv = shout_env.to_canonical_cbor().unwrap();
        let dev_pk_srv = sk_dev.public_key();
        let missing_door_hex = hex::encode(missing_door_id);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = spawn_http1_test_server(listener, move |req| {
            let ct = req.headers.get("content-type").map(String::as_str);
            let segs: Vec<&str> = req.path.trim_start_matches('/').split('/').collect();
            match (req.method.as_str(), segs.as_slice()) {
                ("POST", ["v2", "pens", g, "pobox", "doors"]) if *g == gid_hex => {
                    assert_eq!(ct, Some(CONTENT_TYPE_CBOR));
                    assert!(req.headers.contains_key(HEADER_PUBKEY));
                    assert!(req.headers.contains_key(HEADER_SIGNATURE));
                    let p = DoorOpenPayload::from_canonical_cbor(&req.body).unwrap();
                    let mut m = CborMapBuilder::new();
                    m.insert(1, cbor_bytes(p.door_id.as_slice()))
                        .insert(2, cbor_i64(p.opened_at_unix))
                        .insert(3, cbor_i64(p.expires_at_unix))
                        .insert(4, cbor_u16(u16::from(p.max_drops)));
                    cbor_response(
                        StatusCode::CREATED,
                        encode_canonical_value_int_keys(&m.build()).unwrap(),
                    )
                }
                ("GET", ["v2", "pobox", "doors", did]) => {
                    assert!(!req.headers.contains_key(HEADER_PUBKEY));
                    assert!(!req.headers.contains_key(HEADER_SIGNATURE));
                    if *did == missing_door_hex {
                        status_response(StatusCode::NOT_FOUND, b"")
                    } else {
                        cbor_response(StatusCode::OK, door_cbor_srv.clone())
                    }
                }
                ("POST", ["v2", "pobox", "doors", did, "drops"]) => {
                    assert!(!req.headers.contains_key(HEADER_PUBKEY));
                    assert_eq!(ct, Some(CONTENT_TYPE_CBOR));
                    let _ = hogman_dag::HybridSealedBox::from_canonical_cbor(&req.body).unwrap();
                    if *did == missing_door_hex {
                        status_response(StatusCode::NOT_FOUND, b"")
                    } else {
                        no_content_response()
                    }
                }
                ("GET", ["v2", "pens", g, "pobox", "doors", _did, "drops"]) if *g == gid_hex => {
                    assert!(req.headers.contains_key(HEADER_SIGNATURE));
                    let resp = encode_key1_cbor(Value::Array(vec![Value::Bytes(
                        drop_cbor_srv.clone(),
                    )]))
                    .unwrap();
                    cbor_response(StatusCode::OK, resp)
                }
                ("DELETE", ["v2", "pens", g, "pobox", "doors", did]) if *g == gid_hex => {
                    if *did == missing_door_hex {
                        status_response(StatusCode::NOT_FOUND, b"")
                    } else {
                        no_content_response()
                    }
                }
                ("POST", ["v2", "pens", g, "pobox", "direct"]) if *g == gid_hex => {
                    assert_eq!(ct, Some(CONTENT_TYPE_CBOR));
                    let arr = decode_key1_value(&req.body).unwrap();
                    assert_eq!(expect_array(&arr).unwrap().len(), 1);
                    let mut rej = CborMapBuilder::new();
                    rej.insert(1, cbor_bytes(dev_pk_srv.as_bytes().as_slice()))
                        .insert(2, cbor_bytes([0x09; 16]))
                        .insert(3, Value::Text("bad_recipient".to_owned()));
                    let mut m = CborMapBuilder::new();
                    m.insert(1, Value::Array(vec![cbor_bytes([0x08; 16])]))
                        .insert(2, Value::Array(vec![rej.build()]));
                    cbor_response(
                        StatusCode::OK,
                        encode_canonical_value_int_keys(&m.build()).unwrap(),
                    )
                }
                ("GET", ["v2", "pens", g, "pobox", "direct"]) if *g == gid_hex => {
                    let resp =
                        encode_key1_cbor(Value::Array(vec![Value::Bytes(vec![1, 2, 3])])).unwrap();
                    cbor_response(StatusCode::OK, resp)
                }
                ("POST", ["v2", "pens", g, "pobox", "direct", "ack"]) if *g == gid_hex => {
                    assert_eq!(ct, Some(CONTENT_TYPE_CBOR));
                    let arr = decode_key1_value(&req.body).unwrap();
                    let n = expect_array(&arr).unwrap().len() as u64;
                    cbor_response(StatusCode::OK, encode_key1_cbor(cbor_u64(n)).unwrap())
                }
                ("POST", ["v2", "pens", g, "pobox", "owner"]) if *g == gid_hex => {
                    assert_eq!(ct, Some(CONTENT_TYPE_CBOR));
                    let _ = OwnerEnvelope::from_canonical_cbor(&req.body).unwrap();
                    cbor_response(
                        StatusCode::CREATED,
                        encode_key1_cbor(Value::Bool(true)).unwrap(),
                    )
                }
                ("GET", ["v2", "pens", g, "pobox", "owner"]) if *g == gid_hex => {
                    let resp = encode_key1_cbor(Value::Array(vec![Value::Bytes(
                        owner_env_cbor_srv.clone(),
                    )]))
                    .unwrap();
                    cbor_response(StatusCode::OK, resp)
                }
                ("POST", ["v2", "pens", g, "pobox", "owner", "ack"]) if *g == gid_hex => {
                    assert_eq!(ct, Some(CONTENT_TYPE_CBOR));
                    let arr = decode_key1_value(&req.body).unwrap();
                    let n = expect_array(&arr).unwrap().len() as u64;
                    cbor_response(StatusCode::OK, encode_key1_cbor(cbor_u64(n)).unwrap())
                }
                ("POST", ["v2", "pens", g, "pobox", "shouts"]) if *g == gid_hex => {
                    assert_eq!(ct, Some(CONTENT_TYPE_CBOR));
                    let _ = ShoutEnvelope::from_canonical_cbor(&req.body).unwrap();
                    cbor_response(StatusCode::CREATED, encode_key1_cbor(cbor_u64(11)).unwrap())
                }
                ("GET", ["v2", "pens", g, "pobox", "shouts"]) if *g == gid_hex => {
                    *last_after_seq_srv.lock().unwrap() = req
                        .query
                        .get("after_seq")
                        .and_then(|v| v.parse::<u64>().ok());
                    let resp =
                        encode_shout_list_response_check(vec![(11, shout_env_cbor_srv.clone())])
                            .unwrap();
                    cbor_response(StatusCode::OK, resp)
                }
                _ => status_response(StatusCode::NOT_FOUND, b"unhandled test route"),
            }
        });

        let client =
            RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();

        // 1
        let opened = client
            .pobox_open_door(&sk_owner, &gid, &door_payload)
            .await
            .unwrap();
        assert_eq!(opened.door_id, door_id);

        // 2
        assert_eq!(
            client.pobox_get_door_payload(&door_id).await.unwrap(),
            Some(door_payload_cbor)
        );
        assert_eq!(
            client
                .pobox_get_door_payload(&missing_door_id)
                .await
                .unwrap(),
            None
        );

        // 3
        assert!(
            client
                .pobox_submit_door_drop(&door_id, &sealed_box_cbor)
                .await
                .unwrap()
        );
        assert!(
            !client
                .pobox_submit_door_drop(&missing_door_id, &sealed_box_cbor)
                .await
                .unwrap()
        );

        // 4
        let drops = client
            .pobox_list_door_drops(&sk_owner, &gid, &door_id)
            .await
            .unwrap();
        assert_eq!(drops, vec![sealed_box_cbor]);

        // 5
        assert!(
            client
                .pobox_close_door(&sk_owner, &gid, &door_id)
                .await
                .unwrap()
        );
        assert!(
            !client
                .pobox_close_door(&sk_owner, &gid, &missing_door_id)
                .await
                .unwrap()
        );

        // 6-8
        let batch = client
            .pobox_send_direct_batch(&sk_dev, &gid, &[vec![0xaa; 10]])
            .await
            .unwrap();
        assert_eq!(batch.accepted, vec![[0x08; 16]]);
        assert_eq!(batch.rejected.len(), 1);
        assert_eq!(
            client.pobox_list_direct(&sk_dev, &gid).await.unwrap(),
            vec![vec![1, 2, 3]]
        );
        assert_eq!(
            client
                .pobox_ack_direct(&sk_dev, &gid, &[[0x08; 16]])
                .await
                .unwrap(),
            1
        );

        // 9-11
        assert!(
            client
                .pobox_send_owner(&sk_dev, &gid, &owner_env)
                .await
                .unwrap()
        );
        assert_eq!(
            client
                .pobox_list_owner(&sk_owner, &gid)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            client
                .pobox_ack_owner(&sk_owner, &gid, &[[0x33; 16], [0x34; 16]])
                .await
                .unwrap(),
            2
        );

        // 12-13
        assert_eq!(
            client
                .pobox_send_shout(&sk_dev, &gid, &shout_env)
                .await
                .unwrap(),
            11
        );
        let shouts = client.pobox_list_shouts(&sk_dev, &gid, 5).await.unwrap();
        assert_eq!(shouts.len(), 1);
        assert_eq!(shouts[0].0, 11);
        assert_eq!(*last_after_seq.lock().unwrap(), Some(5));

        assert!(
            client
                .pobox_list_shouts(&sk_dev, &gid, u64::MAX)
                .await
                .is_err()
        );

        srv.abort();
    }

    #[tokio::test]
    async fn pobox_ack_door_drops_handles_ok_404_and_403() {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_other = Ed25519SecretKey::generate().unwrap();
        let gid = GroupId::generate().unwrap();
        let gid_hex = gid.to_hex();
        let open_door_id = [0x11; POBOX_ID_LEN];
        let closed_door_id = [0x22; POBOX_ID_LEN];
        let open_hex = hex::encode(open_door_id);
        let owner_pk_hex = sk_owner.public_key().to_hex();
        let received_ids: Arc<Mutex<Vec<[u8; 32]>>> = Arc::new(Mutex::new(Vec::new()));
        let received_ids_srv = Arc::clone(&received_ids);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = spawn_http1_test_server(listener, move |req| {
            let segs: Vec<&str> = req.path.trim_start_matches('/').split('/').collect();
            match (req.method.as_str(), segs.as_slice()) {
                ("POST", ["v2", "pens", g, "pobox", "doors", did, "drops", "ack"])
                    if *g == gid_hex =>
                {
                    assert_eq!(
                        req.headers.get("content-type").map(String::as_str),
                        Some(CONTENT_TYPE_CBOR)
                    );
                    assert!(req.headers.contains_key(HEADER_SIGNATURE));
                    let caller_hex = req
                        .headers
                        .get(HEADER_PUBKEY)
                        .map(String::as_str)
                        .unwrap_or("");
                    if caller_hex != owner_pk_hex {
                        return status_response(StatusCode::FORBIDDEN, b"forbidden");
                    }
                    if *did != open_hex {
                        return status_response(StatusCode::NOT_FOUND, b"door not found");
                    }
                    let arr_val = decode_key1_value(&req.body).unwrap();
                    let arr = expect_array(&arr_val).unwrap();
                    let mut parsed = Vec::with_capacity(arr.len());
                    for item in arr {
                        parsed.push(expect_fixed_bytes::<32>(item).unwrap());
                    }
                    let n = parsed.len() as u64;
                    *received_ids_srv.lock().unwrap() = parsed;
                    cbor_response(StatusCode::OK, encode_key1_cbor(cbor_u64(n)).unwrap())
                }
                _ => status_response(StatusCode::NOT_FOUND, b"unhandled test route"),
            }
        });

        let client =
            RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();

        let ids = [[0xaa; 32], [0xbb; 32]];
        // 200 OK deleted count
        let deleted = client
            .pobox_ack_door_drops(&sk_owner, &gid, &open_door_id, &ids)
            .await
            .unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(*received_ids.lock().unwrap(), ids.to_vec());

        // 404 closed door
        let err_404 = client
            .pobox_ack_door_drops(&sk_owner, &gid, &closed_door_id, &ids)
            .await
            .unwrap_err();
        assert_eq!(err_404.http_status(), Some(404));

        // 403 unauthorized
        let err_403 = client
            .pobox_ack_door_drops(&sk_other, &gid, &open_door_id, &ids)
            .await
            .unwrap_err();
        assert_eq!(err_403.http_status(), Some(403));

        srv.abort();
    }
}
