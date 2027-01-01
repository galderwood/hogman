//! Lightweight in-memory mock HTTP registry for PO Box door (`knock` / `approve`) tests.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use ciborium::Value;
use hogman_dag::cbor::{
    CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_u16, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys,
};
use hogman_dag::pobox::{DoorOpenPayload, OwnerEnvelope, POBOX_ID_LEN, compute_door_drop_id};
use hogman_dag::{CanonicalCbor, EntryHash, LogOp, SignedDirectorySnapshot, SignedLogEntry};
use tokio::net::TcpListener;
use url::Url;

fn cbor_resp(status: StatusCode, bytes: Vec<u8>) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/cbor"),
        )],
        bytes,
    )
        .into_response()
}

/// Mutable in-memory state for the lightweight PO Box door mock registry.
#[derive(Debug, Default)]
pub struct MockState {
    pub entries: Vec<(u64, SignedLogEntry)>,
    pub directory_cbor: Option<Vec<u8>>,
    pub doors: HashMap<String, (Vec<u8>, Vec<Vec<u8>>)>,
    pub owner_envelopes: Vec<OwnerEnvelope>,
    pub acked_owner_ids: Vec<[u8; POBOX_ID_LEN]>,
    pub acked_owner_batches: Vec<usize>,
    pub acked_door_drops: Vec<[u8; 32]>,
    pub fail_send_owner: bool,
    pub fail_close_door: bool,
    pub close_calls: Vec<String>,
    pub door_get_calls: usize,
    pub probe_calls: usize,
    pub approve_after_probes: Option<usize>,
    /// Deterministic close-race hook: on the next `GET /v2/pobox/doors/{door_id}`, removes the
    /// door (returning 404) AND clears `approve_after_probes` so the immediately following
    /// `probe_pen_exists` returns `200 OK` (simulating owner committing `AddDevice` + closing
    /// the door between `probe_pen_exists` and `pobox_get_door_payload`).
    pub approve_and_close_on_door_get: bool,
    pub put_dir_before_ack: bool,
    pub event_log: Vec<&'static str>,
}

/// Spawns a loopback HTTP mock registry serving entries, directory, doors, drops, and owner
/// PO Box endpoints backed by `state`.
pub async fn spawn_mock_registry(
    state: Arc<Mutex<MockState>>,
) -> (Url, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/v2/pens/{gid}/entries",
            get({
                let st = Arc::clone(&state);
                move |Path(gid): Path<String>| {
                    let st = Arc::clone(&st);
                    async move {
                        let mut guard = st.lock().unwrap();
                        guard.probe_calls += 1;
                        if let Some(threshold) = guard.approve_after_probes
                            && guard.probe_calls < threshold
                        {
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        let mut head_seq = 0u64;
                        let mut head_hash = EntryHash::ZERO;
                        let mut owner_epoch = 1u64;
                        let mut recovery_epoch = 1u64;
                        let mut gmk_epoch = 1u64;
                        let mut entries_json = Vec::new();
                        for (seq, entry) in &guard.entries {
                            let hash = entry.verify_signatures_strict().unwrap();
                            head_seq = *seq;
                            head_hash = hash;
                            owner_epoch = entry.body.owner_epoch;
                            recovery_epoch = entry.body.recovery_epoch;
                            match &entry.body.op {
                                LogOp::Genesis(_) => gmk_epoch = 1,
                                LogOp::RotateOwner(op) => gmk_epoch = op.gmk_epoch,
                                _ => {}
                            }
                            entries_json.push(serde_json::json!({
                                "seq": seq,
                                "owner_epoch": entry.body.owner_epoch,
                                "entry_hash": hash.to_hex(),
                                "is_spine": entry.body.op.is_spine_op(),
                                "entry_cbor_hex": hex::encode(entry.to_canonical_cbor().unwrap()),
                            }));
                        }
                        let body = serde_json::json!({
                            "group_id": gid,
                            "head_seq": head_seq,
                            "head_hash": head_hash.to_hex(),
                            "owner_epoch": owner_epoch,
                            "recovery_epoch": recovery_epoch,
                            "gmk_epoch": gmk_epoch,
                            "frozen": false,
                            "pinned_relay_url": "https://relay.example",
                            "allowed_relay_urls": ["https://relay.example"],
                            "has_more": false,
                            "entries": entries_json,
                        });
                        axum::Json(body).into_response()
                    }
                }
            })
            .post({
                let st = Arc::clone(&state);
                move |body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let cbor_hex = v["entry_cbor_hex"].as_str().unwrap();
                        let raw = hex::decode(cbor_hex).unwrap();
                        let entry = SignedLogEntry::from_canonical_cbor(&raw).unwrap();
                        let seq = entry.body.seq;
                        let owner_epoch = entry.body.owner_epoch;
                        let recovery_epoch = entry.body.recovery_epoch;
                        let group_id_hex = entry.body.group_id.to_hex();
                        let hash = entry.verify_signatures_strict().unwrap();
                        let mut guard = st.lock().unwrap();
                        guard.entries.push((seq, entry));
                        guard.event_log.push("append_entry");
                        axum::Json(serde_json::json!({
                            "group_id": group_id_hex,
                            "seq": seq,
                            "owner_epoch": owner_epoch,
                            "recovery_epoch": recovery_epoch,
                            "gmk_epoch": 1,
                            "entry_hash": hash.to_hex(),
                            "plan_tier": "free",
                            "pinned_relay_url": "https://relay.example",
                            "allowed_relay_urls": ["https://relay.example"],
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/directory",
            get({
                let st = Arc::clone(&state);
                move || {
                    let st = Arc::clone(&st);
                    async move {
                        let guard = st.lock().unwrap();
                        match guard.directory_cbor.clone() {
                            Some(cbor) => cbor_resp(StatusCode::OK, cbor),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                }
            })
            .put({
                let st = Arc::clone(&state);
                move |body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let mut guard = st.lock().unwrap();
                        guard.directory_cbor = Some(body.to_vec());
                        guard.event_log.push("put_directory");
                        let (owner_epoch, gmk_epoch, dir_seq) =
                            SignedDirectorySnapshot::from_canonical_cbor(&body)
                                .map(|d| (d.body.owner_epoch, d.body.gmk_epoch, d.body.dir_seq))
                                .unwrap_or((1, 1, 1));
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "owner_epoch": owner_epoch,
                            "gmk_epoch": gmk_epoch,
                            "dir_seq": dir_seq,
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/doors",
            post({
                let st = Arc::clone(&state);
                move |body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let p = DoorOpenPayload::from_canonical_cbor(&body).unwrap();
                        let key = hex::encode(p.door_id);
                        st.lock()
                            .unwrap()
                            .doors
                            .insert(key, (body.to_vec(), Vec::new()));
                        let mut map = CborMapBuilder::new();
                        map.insert(1, cbor_bytes(p.door_id.as_slice()))
                            .insert(2, cbor_i64(p.opened_at_unix))
                            .insert(3, cbor_i64(p.expires_at_unix))
                            .insert(4, cbor_u16(u16::from(p.max_drops)));
                        let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
                        cbor_resp(StatusCode::CREATED, resp)
                    }
                }
            }),
        )
        .route(
            "/v2/pobox/doors/{door_id}",
            get({
                let st = Arc::clone(&state);
                move |Path(door_id): Path<String>| {
                    let st = Arc::clone(&st);
                    async move {
                        let mut guard = st.lock().unwrap();
                        guard.door_get_calls += 1;
                        if guard.approve_and_close_on_door_get {
                            guard.approve_and_close_on_door_get = false;
                            guard.approve_after_probes = None;
                            guard.doors.remove(&door_id);
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        match guard.doors.get(&door_id) {
                            Some((cbor, drops)) => {
                                if DoorOpenPayload::from_canonical_cbor(cbor)
                                    .ok()
                                    .is_some_and(|p| drops.len() >= usize::from(p.max_drops))
                                {
                                    StatusCode::NOT_FOUND.into_response()
                                } else {
                                    cbor_resp(StatusCode::OK, cbor.clone())
                                }
                            }
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                }
            }),
        )
        .route(
            "/v2/pobox/doors/{door_id}/drops",
            post({
                let st = Arc::clone(&state);
                move |Path(door_id): Path<String>, body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let mut guard = st.lock().unwrap();
                        if let Some((cbor, drops)) = guard.doors.get_mut(&door_id) {
                            if DoorOpenPayload::from_canonical_cbor(cbor)
                                .ok()
                                .is_some_and(|p| drops.len() >= usize::from(p.max_drops))
                            {
                                StatusCode::NOT_FOUND.into_response()
                            } else {
                                drops.push(body.to_vec());
                                StatusCode::NO_CONTENT.into_response()
                            }
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/doors/{door_id}/drops",
            get({
                let st = Arc::clone(&state);
                move |Path((_gid, door_id)): Path<(String, String)>| {
                    let st = Arc::clone(&st);
                    async move {
                        let guard = st.lock().unwrap();
                        let items = guard
                            .doors
                            .get(&door_id)
                            .map(|(_, drops)| {
                                drops.iter().cloned().map(Value::Bytes).collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        let mut map = CborMapBuilder::new();
                        map.insert(1, Value::Array(items));
                        let resp = encode_canonical_value_int_keys(&map.build()).unwrap();
                        cbor_resp(StatusCode::OK, resp)
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/doors/{door_id}/drops/ack",
            post({
                let st = Arc::clone(&state);
                move |Path((_gid, door_id)): Path<(String, String)>, body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let val = decode_canonical_value_int_keys(&body).unwrap();
                        let mut r = CborMapReader::new(&val).unwrap();
                        let ids = r.take_required(1).unwrap().as_array().unwrap().clone();
                        let mut ack_set = HashSet::with_capacity(ids.len());
                        for id_val in ids {
                            let raw = id_val.as_bytes().unwrap();
                            let id: [u8; 32] = raw.as_slice().try_into().unwrap();
                            ack_set.insert(id);
                        }
                        let mut guard = st.lock().unwrap();
                        guard.event_log.push("ack_door_drops");
                        let Some((_, drops)) = guard.doors.get_mut(&door_id) else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        let before = drops.len();
                        drops.retain(|raw| !ack_set.contains(&compute_door_drop_id(raw)));
                        let deleted = (before - drops.len()) as u64;
                        guard.acked_door_drops.extend(ack_set);
                        let mut map = CborMapBuilder::new();
                        map.insert(1, cbor_u64(deleted));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/doors/{door_id}",
            delete({
                let st = Arc::clone(&state);
                move |Path((_gid, door_id)): Path<(String, String)>| {
                    let st = Arc::clone(&st);
                    async move {
                        let mut guard = st.lock().unwrap();
                        guard.close_calls.push(door_id.clone());
                        guard.event_log.push("close_door");
                        if guard.fail_close_door {
                            return (StatusCode::INTERNAL_SERVER_ERROR, "close failed")
                                .into_response();
                        }
                        if guard.doors.remove(&door_id).is_some() {
                            StatusCode::NO_CONTENT.into_response()
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/owner",
            post({
                let st = Arc::clone(&state);
                move |body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let mut guard = st.lock().unwrap();
                        if guard.fail_send_owner {
                            return (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response();
                        }
                        let env = OwnerEnvelope::from_canonical_cbor(&body).unwrap();
                        guard.owner_envelopes.push(env);
                        let mut map = CborMapBuilder::new();
                        map.insert(1, Value::Bool(true));
                        cbor_resp(
                            StatusCode::CREATED,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                }
            })
            .get({
                let st = Arc::clone(&state);
                move || {
                    let st = Arc::clone(&st);
                    async move {
                        let guard = st.lock().unwrap();
                        let items: Vec<Value> = guard
                            .owner_envelopes
                            .iter()
                            .map(|e| Value::Bytes(e.to_canonical_cbor().unwrap()))
                            .collect();
                        let mut map = CborMapBuilder::new();
                        map.insert(1, Value::Array(items));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{gid}/pobox/owner/ack",
            post({
                let st = Arc::clone(&state);
                move |body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let val = decode_canonical_value_int_keys(&body).unwrap();
                        let mut r = CborMapReader::new(&val).unwrap();
                        let ids = r.take_required(1).unwrap().as_array().unwrap().clone();
                        let mut guard = st.lock().unwrap();
                        guard.acked_owner_batches.push(ids.len());
                        if guard.event_log.contains(&"put_directory") {
                            guard.put_dir_before_ack = true;
                        }
                        guard.event_log.push("ack_owner");
                        let mut count = 0u64;
                        for id_val in ids {
                            let raw = id_val.as_bytes().unwrap();
                            let id: [u8; POBOX_ID_LEN] = raw.as_slice().try_into().unwrap();
                            guard.acked_owner_ids.push(id);
                            let before = guard.owner_envelopes.len();
                            guard.owner_envelopes.retain(|e| e.msg_id != id);
                            if guard.owner_envelopes.len() != before {
                                count += 1;
                            }
                        }
                        let mut map = CborMapBuilder::new();
                        map.insert(1, cbor_u64(count));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (Url::parse(&format!("http://{addr}")).unwrap(), handle)
}
