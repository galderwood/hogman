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
use hogman_dag::{
    AuthorityState, EntryHash, GeneratedRecoveryBundle, Gmk, LogOp, SignedDirectorySnapshot,
    SignedLogEntry, WrapAlg, compute_owner_ek_hash, encrypt_directory,
    sign_genesis_freshness_attestation, sign_pen_slug_binding,
};
use tempfile_like::TestDir;
use tokio::net::TcpListener;

use std::time::Duration;

use hogman_dag::pobox::{
    DeviceAddBody, KnockPayload, MailBody, MailScope, OwnerEnvelope, SignedMailPayload,
    compute_door_drop_id, compute_door_sas, open_door_drop, parse_door_key, seal_door_drop,
    seal_owner_mail, verify_door_payload_bytes,
};
use hogman_dag::{
    AddDeviceOp, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, sign_device_pop,
    wrap_gmk,
};
use url::Url;

use crate::ops::membership::format_device_fingerprint;
use crate::ops::store_device_hybrid_kem;
use crate::state::load_door_secret;

use super::*;
use crate::ops::{store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk};
use crate::state::InMemoryKeychain;

mod tempfile_like {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    pub struct TestDir(PathBuf);

    impl TestDir {
        pub fn new(prefix: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hogman-pobox-door-{prefix}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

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

#[derive(Default)]
pub(crate) struct MockState {
    pub(crate) entries: Vec<(u64, SignedLogEntry)>,
    pub(crate) directory_cbor: Option<Vec<u8>>,
    pub(crate) doors: std::collections::HashMap<String, (Vec<u8>, Vec<Vec<u8>>)>,
    pub(crate) owner_envelopes: Vec<OwnerEnvelope>,
    pub(crate) acked_owner_ids: Vec<[u8; POBOX_ID_LEN]>,
    pub(crate) acked_owner_batches: Vec<usize>,
    pub(crate) acked_door_drops: Vec<[u8; 32]>,
    pub(crate) fail_send_owner: bool,
    pub(crate) fail_close_door: bool,
    pub(crate) close_calls: Vec<String>,
    pub(crate) door_get_calls: usize,
    pub(crate) probe_calls: usize,
    pub(crate) approve_after_probes: Option<usize>,
    pub(crate) put_dir_before_ack: bool,
    pub(crate) event_log: Vec<&'static str>,
}

pub(crate) async fn spawn_mock_registry(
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
                        let mut ack_set = std::collections::HashSet::with_capacity(ids.len());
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

struct PenFixture {
    _owner_dir: TestDir,
    owner_store: ClientStore,
    owner_kc: InMemoryKeychain,
    sk_owner: Ed25519SecretKey,
    owner_kp: HybridKemKeyPair,
    sk_member: Ed25519SecretKey,
    sk_recovery: Ed25519SecretKey,
    pk_recovery: hogman_dag::Ed25519PublicKey,
    ek_recovery: HybridKemPublicKey,
    group_id: GroupId,
    gmk: Gmk,
    registry_url: Url,
    mock: Arc<Mutex<MockState>>,
    _server: tokio::task::JoinHandle<()>,
}

async fn setup_pen_fixture() -> PenFixture {
    let owner_dir = TestDir::new("owner");
    let mut owner_store = ClientStore::open(owner_dir.path().to_path_buf()).unwrap();
    let owner_kc = InMemoryKeychain::new();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let owner_kp = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let gmk = Gmk::generate().unwrap();

    let owner_master_seed = load_or_init_master_seed(&owner_kc).unwrap();
    let sk_owner_dev = derive_pen_transport_key(&owner_master_seed, &group_id);
    let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
    let owner_dev_ek = owner_dev_kem.public_key().unwrap();
    let owner_dev_pop = sign_device_pop(&sk_owner_dev, &group_id, &owner_dev_ek).unwrap();
    let owner_wrap = wrap_gmk(
        &gmk,
        &owner_dev_ek,
        &group_id,
        1,
        1,
        &sk_owner_dev.public_key(),
    )
    .unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();

    let mut dir_snap = DirectorySnapshot {
        pen_name: "farm".to_owned(),
        pen_slug: "farm".to_owned(),
        owner_ek: Some(owner_ek),
        allowed_relay_urls: vec!["https://relay.example".to_owned()],
        pen_slug_binding: Some(sign_pen_slug_binding(&sk_owner, group_id, 1, "farm").unwrap()),
        ..Default::default()
    };
    dir_snap.members.insert(
        sk_owner_dev.public_key(),
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "owner-box".to_owned(),
            member_id: None,
        },
    );
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap).unwrap();

    let genesis_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(owner_wrap.wrap_alg),
        op: LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
            pk_owner: sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: sk_owner_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: owner_dev_ek,
            initial_device_pop: owner_dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: owner_wrap,
            recovery_wrap: rec_wrap,
            key_commit: hogman_dag::compute_key_commit(&group_id, 1, 1, &gmk),
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: Some(owner_ek_hash),
        })),
    }
    .sign(&sk_owner)
    .unwrap();

    let mut state = AuthorityState::from_genesis(genesis_entry.clone()).unwrap();

    // Add an active member device (`alice` / `alice-laptop`).
    let sk_member = Ed25519SecretKey::generate().unwrap();
    let member_kem = HybridKemKeyPair::generate().unwrap();
    let member_ek = member_kem.public_key().unwrap();
    let member_pop = sign_device_pop(&sk_member, &group_id, &member_ek).unwrap();
    let member_wrap = wrap_gmk(&gmk, &member_ek, &group_id, 1, 1, &sk_member.public_key()).unwrap();
    let add_member = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(member_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: sk_member.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: member_ek,
            device_pop: member_pop,
            is_host: false,
            device_wrap: member_wrap,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add_member.clone(), None).unwrap();
    dir_snap.members.insert(
        sk_member.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: None,
        },
    );

    let signed_dir =
        SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &dir_snap).unwrap();
    let mock = Arc::new(Mutex::new(MockState {
        entries: vec![(1, genesis_entry), (2, add_member)],
        directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
        ..Default::default()
    }));
    let (registry_url, server) = spawn_mock_registry(Arc::clone(&mock)).await;

    let mut rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "farm".to_owned(),
        crate::cli::DEFAULT_PEN_APEX.to_owned(),
        sk_owner_dev.public_key(),
        sk_owner.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        state.head_seq(),
        state.head_hash(),
        registry_url.clone(),
        vec![Url::parse("https://relay.example").unwrap()],
        Some(dir_snap),
    );
    rec.owner_signed_relay_urls = vec![Url::parse("https://relay.example").unwrap()];
    rec.directory_seq = 1;
    rec.record_verified_authority_head(&state);
    owner_store.upsert_pen(rec).unwrap();
    owner_store.save_pen_authority_log(&state).unwrap();
    store_owner_secret_key(&owner_kc, group_id, &sk_owner).unwrap();
    store_owner_kem_keypair(&owner_kc, group_id, &owner_kp).unwrap();
    store_pen_gmk(&owner_kc, group_id, &gmk).unwrap();
    store_device_hybrid_kem(&owner_kc, group_id, &owner_dev_kem).unwrap();

    PenFixture {
        _owner_dir: owner_dir,
        owner_store,
        owner_kc,
        sk_owner,
        owner_kp,
        sk_member,
        sk_recovery: rec_bundle.sk_recovery,
        pk_recovery: rec_bundle.pk_recovery,
        ek_recovery: rec_bundle.ek_recovery,
        group_id,
        gmk,
        registry_url,
        mock,
        _server: server,
    }
}

#[test]
fn verify_typed_sas_accepts_canonical_and_rejects_malformed() {
    assert!(verify_typed_sas("123-456", "123-456"));
    assert!(verify_typed_sas("123-456", "123456"));
    assert!(verify_typed_sas("123-456", "  123-456\n"));
    assert!(!verify_typed_sas("123-456", "123-457"));
    assert!(!verify_typed_sas("123-456", ""));
    assert!(!verify_typed_sas("123-456", "12345"));
    assert!(!verify_typed_sas("123-456", "1234567"));
    assert!(!verify_typed_sas("123-456", "123 456"));
    assert!(!verify_typed_sas("123-456", "12-3456"));
    assert!(!verify_typed_sas("123-456", "123-456x"));
    assert!(!verify_typed_sas("invalid", "123456"));
}

#[test]
fn open_parse_seal_open_round_trip_binds_door_secret() {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let sk_dev = Ed25519SecretKey::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let door_kp = HybridKemKeyPair::generate().unwrap();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let door_secret = DoorSecret::generate().unwrap();
    let wrong_secret = DoorSecret::from_bytes([0xfe; POBOX_ID_LEN]);
    let now = unix_now_secs();

    let mut door = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id: random_bytes().unwrap(),
        group_id,
        genesis_hash: EntryHash([0x42; 32]),
        owner_epoch: 1,
        pk_owner: sk_owner.public_key(),
        genesis_pk_owner: None,
        owner_ek_hash: None,
        pen_slug: "myfarm".to_owned(),
        pen_apex: crate::cli::DEFAULT_PEN_APEX.to_owned(),
        relay_urls: vec!["https://relay.example".to_owned()],
        door_kind: DoorKind::JoinPen,
        opener_pubkey: sk_owner.public_key(),
        door_ek: door_kp.public_key().unwrap(),
        opened_at_unix: now,
        expires_at_unix: now + 600,
        max_drops: 10,
        sig: Ed25519Signature([0u8; 64]),
    };
    door.sign(&sk_owner).unwrap();
    let door_cbor = door.to_canonical_cbor().unwrap();
    let key_str = door.format_door_key(&door_secret).unwrap();

    let (parsed_id, parsed_pin, parsed_secret) = parse_door_key(&key_str).unwrap();
    assert_eq!(parsed_id, door.door_id);
    assert_eq!(parsed_secret, door_secret);
    let verified_door = verify_door_payload_bytes(&door_cbor, &parsed_id, &parsed_pin).unwrap();

    let dev_ek = dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: parsed_id,
        group_id,
        opener_pubkey: verified_door.opener_pubkey,
        pk_device: sk_dev.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev_ek.clone(),
        device_pop: sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap(),
        handle: "bob".to_owned(),
        device_name: "bob-phone".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&sk_dev).unwrap();

    let sealed = seal_door_drop(&verified_door, &parsed_secret, &knock).unwrap();
    let opened = open_door_drop(&verified_door, &door_secret, &door_kp, &sealed).unwrap();
    assert_eq!(opened.pk_device, sk_dev.public_key());
    assert_eq!(opened.handle, "bob");
    assert!(open_door_drop(&verified_door, &wrong_secret, &door_kp, &sealed).is_err());
}

#[tokio::test]
async fn approve_pobox_join_drop_enforces_sas_and_server_confirmation() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let opened = open_pobox_door(
        &mut fx.owner_store,
        &fx.owner_kc,
        "farm",
        600,
        Some(10),
        false,
        true,
    )
    .await
    .unwrap();

    let joiner_dir = TestDir::new("joiner-server");
    let mut joiner_store = ClientStore::open(joiner_dir.path().to_path_buf()).unwrap();
    let joiner_kc = InMemoryKeychain::new();
    let knocked = submit_pobox_knock(
        &mut joiner_store,
        &joiner_kc,
        &client,
        &opened.door_key,
        "bob",
        "bob-srv",
        true,
        true,
    )
    .await
    .unwrap();
    assert!(knocked.wants_host);

    let batch = fetch_and_verify_door_drops(&fx.owner_kc, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch.drops.len(), 1);
    let drop = &batch.drops[0];

    // Unconfirmed SAS rejected
    assert!(
        approve_pobox_join_drop(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            drop,
            false,
            false,
            None,
            false,
            None,
            false,
            false,
        )
        .await
        .is_err()
    );

    // Confirmed SAS with default-on hosting (client_only=false) succeeds without SERVER ceremony
    // and issues auto 90-day CertGrant!
    let approved = approve_pobox_join_drop(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        drop,
        true,
        false,
        None,
        false,
        None,
        true,
        false,
    )
    .await
    .unwrap();
    assert!(approved.is_host);
    assert!(approved.auto_cert_grant_id.is_some());
    assert!(approved.auto_renew_enabled);
}

#[tokio::test]
async fn forward_device_add_rejects_wants_host_and_keeps_door_open_on_send_failure() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    let door_kp = HybridKemKeyPair::generate().unwrap();
    let door_id: [u8; POBOX_ID_LEN] = random_bytes().unwrap();
    let door_secret = DoorSecret::generate().unwrap();
    let now = unix_now_secs();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();

    let mut door = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id,
        group_id: fx.group_id,
        genesis_hash: fx.owner_store.get_pen(&fx.group_id).unwrap().genesis_hash,
        owner_epoch: 1,
        pk_owner: fx.sk_owner.public_key(),
        genesis_pk_owner: None,
        owner_ek_hash: Some(owner_ek_hash),
        pen_slug: "farm".to_owned(),
        pen_apex: crate::cli::DEFAULT_PEN_APEX.to_owned(),
        relay_urls: vec!["https://relay.example".to_owned()],
        door_kind: DoorKind::AddOwnDevice,
        opener_pubkey: fx.sk_member.public_key(),
        door_ek: door_kp.public_key().unwrap(),
        opened_at_unix: now,
        expires_at_unix: now + 600,
        max_drops: 10,
        sig: Ed25519Signature([0u8; 64]),
    };
    door.sign(&fx.sk_member).unwrap();
    let door_cbor = door.to_canonical_cbor().unwrap();

    let member_dir = TestDir::new("member");
    let mut member_store = ClientStore::open(member_dir.path().to_path_buf()).unwrap();
    let member_kc = InMemoryKeychain::new();
    let mut member_rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();
    member_rec.device_pubkey = fx.sk_member.public_key();
    member_store.upsert_pen(member_rec).unwrap();
    member_store
        .save_pen_authority_log(
            &fx.owner_store
                .load_pen_authority_log(&fx.group_id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
    store_pen_gmk(&member_kc, fx.group_id, &fx.gmk).unwrap();
    save_door_secret(
        &member_store,
        &member_kc,
        &StoredDoorSecret {
            door_id,
            group_id: fx.group_id,
            door_dk: encode_hybrid_kem_keypair(&door_kp).unwrap().to_vec(),
            door_secret,
            expires_at_unix: now + 600,
            door_open_payload_cbor: door_cbor.clone(),
        },
    )
    .unwrap();

    let new_dev_sk = Ed25519SecretKey::generate().unwrap();
    let new_dev_kp = HybridKemKeyPair::generate().unwrap();
    let new_dev_ek = new_dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id,
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: new_dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: new_dev_ek.clone(),
        device_pop: sign_device_pop(&new_dev_sk, &fx.group_id, &new_dev_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "alice-tablet".to_owned(),
        wants_host: true,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&new_dev_sk).unwrap();
    let sas = compute_door_sas(&door, &door_cbor, &knock).unwrap();

    let bad_drop = VerifiedPoboxDrop {
        drop_id: [0u8; 32],
        door_id,
        door_kind: DoorKind::AddOwnDevice,
        group_id: fx.group_id,
        pen_slug: "farm".to_owned(),
        pen_apex: crate::cli::DEFAULT_PEN_APEX.to_owned(),
        door_open_payload_cbor: door_cbor.clone(),
        door: door.clone(),
        knock: knock.clone(),
        sas: sas.clone(),
        fingerprint: format_device_fingerprint(&knock.pk_device),
    };
    assert!(
        forward_device_add_to_owner(
            &mut member_store,
            &member_kc,
            &client,
            &fx.sk_member,
            &bad_drop,
            true,
        )
        .await
        .is_err()
    );

    // Valid AddOwnDevice knock, but pobox_send_owner fails -> door MUST NOT close.
    knock.wants_host = false;
    knock.sign(&new_dev_sk).unwrap();
    let good_sas = compute_door_sas(&door, &door_cbor, &knock).unwrap();
    let good_drop = VerifiedPoboxDrop {
        knock,
        sas: good_sas,
        ..bad_drop
    };
    fx.mock.lock().unwrap().fail_send_owner = true;
    assert!(
        forward_device_add_to_owner(
            &mut member_store,
            &member_kc,
            &client,
            &fx.sk_member,
            &good_drop,
            true,
        )
        .await
        .is_err()
    );
    assert!(fx.mock.lock().unwrap().close_calls.is_empty());
    assert!(load_door_secret(&member_kc, &door_id).unwrap().is_some());
}

#[tokio::test]
async fn approve_pobox_owner_requests_uses_directory_handle_and_backfills_before_ack() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    // Case 1: New device with spoofed knock.handle = "eviladmin" -> must become "alice"!
    let dev1_sk = Ed25519SecretKey::generate().unwrap();
    let dev1_kp = HybridKemKeyPair::generate().unwrap();
    let dev1_ek = dev1_kp.public_key().unwrap();
    let mut knock1 = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x11; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev1_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev1_ek.clone(),
        device_pop: sign_device_pop(&dev1_sk, &fx.group_id, &dev1_ek).unwrap(),
        handle: "eviladmin".to_owned(),
        device_name: "alice-phone".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock1.sign(&dev1_sk).unwrap();
    let mut mail1 = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: [0xa1; POBOX_ID_LEN],
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock1,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail1.sign(&fx.sk_member).unwrap();
    let env1 = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail1).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env1);

    let (actions, invalid) = approve_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &fx.group_id,
        true,
    )
    .await
    .unwrap();
    assert_eq!(invalid, 0);
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        OwnerRequestAction::ApprovedAndAcked(approved) => {
            assert_eq!(approved.handle, "alice");
            assert!(
                approved.is_host,
                "default-on desktop hosting enables is_host=true when pen members_can_host=true"
            );
            assert_eq!(approved.device_name, "alice-phone");
        }
        other => panic!("expected ApprovedAndAcked, got {other:?}"),
    }

    // Case 2: Crash-recovery backfill — already in Layer-0, missing from directory.
    let dev2_sk = Ed25519SecretKey::generate().unwrap();
    let dev2_kp = HybridKemKeyPair::generate().unwrap();
    let dev2_ek = dev2_kp.public_key().unwrap();
    let dev2_pop = sign_device_pop(&dev2_sk, &fx.group_id, &dev2_ek).unwrap();
    let dev2_wrap = wrap_gmk(&fx.gmk, &dev2_ek, &fx.group_id, 1, 1, &dev2_sk.public_key()).unwrap();
    let mut st_now = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let add2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st_now.head_seq() + 1,
        prev_hash: st_now.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(dev2_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: dev2_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: dev2_ek.clone(),
            device_pop: dev2_pop,
            is_host: false,
            device_wrap: dev2_wrap,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    st_now.apply_entry(add2.clone(), None).unwrap();
    fx.mock.lock().unwrap().entries.push((add2.body.seq, add2));
    fx.mock.lock().unwrap().event_log.clear();
    fx.mock.lock().unwrap().put_dir_before_ack = false;

    let mut knock2 = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x22; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev2_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev2_ek,
        device_pop: dev2_pop,
        handle: "spoofed".to_owned(),
        device_name: "alice-mini".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock2.sign(&dev2_sk).unwrap();
    let mut mail2 = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: [0xb2; POBOX_ID_LEN],
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock2,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail2.sign(&fx.sk_member).unwrap();
    let env2 = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail2).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env2);

    let (actions2, _) = approve_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &fx.group_id,
        false,
    )
    .await
    .unwrap();
    assert_eq!(actions2.len(), 1);
    assert!(matches!(
        &actions2[0],
        OwnerRequestAction::BackfilledDirectoryAndAcked { handle, device_name, .. }
            if handle == "alice" && device_name == "alice-mini"
    ));
    assert!(fx.mock.lock().unwrap().put_dir_before_ack);
}

#[tokio::test]
async fn poll_knock_pickup_throttles_door_get_and_returns_approved() {
    let fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let sk_dev = Ed25519SecretKey::generate().unwrap();
    let door_id = [0x55; POBOX_ID_LEN];
    {
        let mut st = fx.mock.lock().unwrap();
        st.doors
            .insert(hex::encode(door_id), (vec![0u8; 4], Vec::new()));
        st.probe_calls = 0;
        st.door_get_calls = 0;
        st.approve_after_probes = Some(20);
    }

    let outcome = poll_knock_pickup_with_door_recheck(
        &client,
        &sk_dev,
        &fx.group_id,
        &door_id,
        Duration::from_millis(800),
        Duration::from_millis(10),
        Duration::from_millis(150),
    )
    .await
    .unwrap();
    assert_eq!(outcome, KnockWaitOutcome::Approved);

    let st = fx.mock.lock().unwrap();
    assert_eq!(st.probe_calls, 20);
    assert!(
        st.door_get_calls <= 2,
        "expected <= 2 door GET requests during 20-tick wait, got {}",
        st.door_get_calls
    );
}

#[tokio::test]
async fn list_pobox_owner_requests_acks_invalid_envelope() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    // Construct an owner-lane DeviceAddRequest from an unknown/non-member sender.
    let rogue_sk = Ed25519SecretKey::generate().unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kp.public_key().unwrap();
    let mut bad_knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x33; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: rogue_sk.public_key(),
        pk_device: dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev_ek.clone(),
        device_pop: sign_device_pop(&dev_sk, &fx.group_id, &dev_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "alice-bad-srv".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    bad_knock.sign(&dev_sk).unwrap();
    let bad_msg_id = [0xc9; POBOX_ID_LEN];
    let mut bad_mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: bad_msg_id,
        sent_at_unix: now,
        sender_pubkey: rogue_sk.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: bad_knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    bad_mail.sign(&rogue_sk).unwrap();
    let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &bad_mail).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env);

    let batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(batch.invalid_count, 1);
    assert!(batch.requests.is_empty());

    let st = fx.mock.lock().unwrap();
    assert!(st.acked_owner_ids.contains(&bad_msg_id));
    assert!(st.owner_envelopes.is_empty());
}

#[tokio::test]
async fn list_pobox_owner_requests_skips_ack_on_freshness_error_but_acks_rogue() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    // Envelope 1: valid member sender, but sent_at_unix = now + 300 (fails freshness).
    let dev1_sk = Ed25519SecretKey::generate().unwrap();
    let dev1_kp = HybridKemKeyPair::generate().unwrap();
    let dev1_ek = dev1_kp.public_key().unwrap();
    let mut future_knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x44; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev1_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev1_ek.clone(),
        device_pop: sign_device_pop(&dev1_sk, &fx.group_id, &dev1_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "alice-future".to_owned(),
        wants_host: false,
        sent_at_unix: now + 300,
        sig: Ed25519Signature([0u8; 64]),
    };
    future_knock.sign(&dev1_sk).unwrap();
    let future_msg_id = [0xd1; POBOX_ID_LEN];
    let mut future_mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: future_msg_id,
        sent_at_unix: now + 300,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: future_knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    future_mail.sign(&fx.sk_member).unwrap();
    let future_env = seal_owner_mail(&owner_ek, &owner_ek_hash, &future_mail).unwrap();

    // Envelope 2: unauthorized/rogue sender (must still be acked).
    let rogue_sk = Ed25519SecretKey::generate().unwrap();
    let dev2_sk = Ed25519SecretKey::generate().unwrap();
    let dev2_kp = HybridKemKeyPair::generate().unwrap();
    let dev2_ek = dev2_kp.public_key().unwrap();
    let mut rogue_knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x45; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: rogue_sk.public_key(),
        pk_device: dev2_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev2_ek.clone(),
        device_pop: sign_device_pop(&dev2_sk, &fx.group_id, &dev2_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "alice-rogue".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    rogue_knock.sign(&dev2_sk).unwrap();
    let rogue_msg_id = [0xd2; POBOX_ID_LEN];
    let mut rogue_mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: rogue_msg_id,
        sent_at_unix: now,
        sender_pubkey: rogue_sk.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: rogue_knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    rogue_mail.sign(&rogue_sk).unwrap();
    let rogue_env = seal_owner_mail(&owner_ek, &owner_ek_hash, &rogue_mail).unwrap();

    {
        let mut st = fx.mock.lock().unwrap();
        st.owner_envelopes.push(future_env);
        st.owner_envelopes.push(rogue_env);
    }

    let batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(batch.invalid_count, 2);
    assert!(batch.requests.is_empty());

    let st = fx.mock.lock().unwrap();
    assert!(!st.acked_owner_ids.contains(&future_msg_id));
    assert!(st.acked_owner_ids.contains(&rogue_msg_id));
    assert_eq!(st.owner_envelopes.len(), 1);
    assert_eq!(st.owner_envelopes[0].msg_id, future_msg_id);
}

#[tokio::test]
async fn backfill_join_drop_directory_refuses_collisions_and_allows_distinct_handle() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_device_pubkey = fx.owner_store.get_pen(&fx.group_id).unwrap().device_pubkey;

    // Add a new device to Layer-0 without adding it to the directory snapshot.
    let missing_sk = Ed25519SecretKey::generate().unwrap();
    let missing_kp = HybridKemKeyPair::generate().unwrap();
    let missing_ek = missing_kp.public_key().unwrap();
    let missing_pop = sign_device_pop(&missing_sk, &fx.group_id, &missing_ek).unwrap();
    let missing_wrap = wrap_gmk(
        &fx.gmk,
        &missing_ek,
        &fx.group_id,
        1,
        1,
        &missing_sk.public_key(),
    )
    .unwrap();
    let mut state = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let add_missing = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(missing_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: missing_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: missing_ek,
            device_pop: missing_pop,
            is_host: false,
            device_wrap: missing_wrap,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    state.apply_entry(add_missing.clone(), None).unwrap();
    fx.owner_store.save_pen_authority_log(&state).unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((add_missing.body.seq, add_missing));

    let mut hydrated = load_or_hydrate_directory(
        &fx.owner_store,
        &fx.owner_kc,
        &state,
        Some(&client),
        &fx.sk_owner,
    )
    .await
    .unwrap();

    // Owner handle collision refused.
    let owner_err = backfill_join_drop_directory_if_missing(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &state,
        &mut hydrated,
        &owner_device_pubkey,
        &missing_sk.public_key(),
        "owner".to_owned(),
        "spoof-owner".to_owned(),
        false,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        owner_err.to_string().contains("collides with the owner"),
        "unexpected error: {owner_err}"
    );

    // Active member handle collision refused.
    let member_err = backfill_join_drop_directory_if_missing(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &state,
        &mut hydrated,
        &owner_device_pubkey,
        &missing_sk.public_key(),
        "alice".to_owned(),
        "spoof-alice".to_owned(),
        false,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        member_err.to_string().contains("already taken"),
        "unexpected error: {member_err}"
    );
    assert!(
        !hydrated
            .snapshot
            .members
            .contains_key(&missing_sk.public_key())
    );

    // Distinct non-colliding handle succeeds.
    let dir_seq = backfill_join_drop_directory_if_missing(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &state,
        &mut hydrated,
        &owner_device_pubkey,
        &missing_sk.public_key(),
        "charlie".to_owned(),
        "charlie-phone".to_owned(),
        false,
        None,
    )
    .await
    .unwrap();
    assert!(dir_seq.is_some());
    let inserted = hydrated
        .snapshot
        .members
        .get(&missing_sk.public_key())
        .unwrap();
    assert_eq!(inserted.handle, "charlie");
    assert_eq!(inserted.device_name, "charlie-phone");
}

#[tokio::test]
async fn streaming_door_enrolls_more_than_max_drops_and_acks_invalid_drops() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    // Open a JoinPen door with pending buffer cap = 2.
    let opened = open_pobox_door(
        &mut fx.owner_store,
        &fx.owner_kc,
        "farm",
        600,
        Some(2),
        false,
        true,
    )
    .await
    .unwrap();
    let door_hex = hex::encode(opened.door_id);

    // Empty ack slice is a clean no-op.
    assert_eq!(
        ack_pobox_door_drops(&client, &fx.sk_owner, &fx.group_id, &opened.door_id, &[])
            .await
            .unwrap(),
        0
    );

    // 1. Fill buffer with 2 knocks (`bob`, `carol`).
    let j1_dir = TestDir::new("stream-j1");
    let mut j1_store = ClientStore::open(j1_dir.path().to_path_buf()).unwrap();
    let j1_kc = InMemoryKeychain::new();
    let k1 = submit_pobox_knock(
        &mut j1_store,
        &j1_kc,
        &client,
        &opened.door_key,
        "bob",
        "bob-box",
        false,
        true,
    )
    .await
    .unwrap();

    let j2_dir = TestDir::new("stream-j2");
    let mut j2_store = ClientStore::open(j2_dir.path().to_path_buf()).unwrap();
    let j2_kc = InMemoryKeychain::new();
    let k2 = submit_pobox_knock(
        &mut j2_store,
        &j2_kc,
        &client,
        &opened.door_key,
        "carol",
        "carol-box",
        false,
        true,
    )
    .await
    .unwrap();

    // 2. While pending buffer is full (2/2), a 3rd knock (`dave`) MUST fail with uniform 404.
    let j3_dir = TestDir::new("stream-j3");
    let mut j3_store = ClientStore::open(j3_dir.path().to_path_buf()).unwrap();
    let j3_kc = InMemoryKeychain::new();
    assert!(
        submit_pobox_knock(
            &mut j3_store,
            &j3_kc,
            &client,
            &opened.door_key,
            "dave",
            "dave-box",
            false,
            true,
        )
        .await
        .is_err(),
        "3rd knock while 2/2 pending buffer is full must be rejected"
    );

    // 3. Approve `bob` (`close_door_after = false`) -> commits Layer-0 + directory, then acks
    //    `bob`'s drop_id to free 1 buffer slot!
    fx.mock.lock().unwrap().event_log.clear();
    let batch1 = fetch_and_verify_door_drops(&fx.owner_kc, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch1.door_kind, DoorKind::JoinPen);
    assert_eq!(batch1.drops.len(), 2);
    assert!(batch1.invalid_drop_ids.is_empty());
    let bob_drop = batch1
        .drops
        .iter()
        .find(|d| d.knock.pk_device == k1.device_pubkey)
        .unwrap()
        .clone();
    approve_pobox_join_drop(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &bob_drop,
        true,
        false,
        None,
        false,
        None,
        false,
        false,
    )
    .await
    .unwrap();
    {
        let st = fx.mock.lock().unwrap();
        let append_idx = st
            .event_log
            .iter()
            .position(|e| *e == "append_entry")
            .unwrap();
        let dir_idx = st
            .event_log
            .iter()
            .position(|e| *e == "put_directory")
            .unwrap();
        let ack_idx = st
            .event_log
            .iter()
            .position(|e| *e == "ack_door_drops")
            .unwrap();
        assert!(
            append_idx < dir_idx && dir_idx < ack_idx,
            "door drop ack must run strictly AFTER AddDevice + PUT /directory: {:?}",
            st.event_log
        );
        assert_eq!(st.doors.get(&door_hex).unwrap().1.len(), 1);
    }

    // 4. Now `dave` can knock through the SAME open door (streaming past max_drops = 2)!
    let k3 = submit_pobox_knock(
        &mut j3_store,
        &j3_kc,
        &client,
        &opened.door_key,
        "dave",
        "dave-box",
        false,
        true,
    )
    .await
    .unwrap();

    // Approve `carol` and `dave`, and verify corrupt raw drops are captured in `invalid_drop_ids`
    // and deleted via `ack_pobox_door_drops`.
    let batch2 = fetch_and_verify_door_drops(&fx.owner_kc, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch2.drops.len(), 2);
    for pk in [k2.device_pubkey, k3.device_pubkey] {
        let drop = batch2
            .drops
            .iter()
            .find(|d| d.knock.pk_device == pk)
            .unwrap();
        approve_pobox_join_drop(
            &mut fx.owner_store,
            &fx.owner_kc,
            &client,
            &fx.sk_owner,
            drop,
            true,
            false,
            None,
            false,
            None,
            false,
            false,
        )
        .await
        .unwrap();
    }
    // All 3 devices enrolled through a `max_drops = 2` door, and door is still open & empty!
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        0
    );
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 5);

    // Inject corrupt bytes -> captured in `invalid_drop_ids` -> acked cleanly.
    let junk = b"not-valid-cbor-sealed-box".to_vec();
    let junk_id = compute_door_drop_id(&junk);
    fx.mock
        .lock()
        .unwrap()
        .doors
        .get_mut(&door_hex)
        .unwrap()
        .1
        .push(junk);
    let batch3 = fetch_and_verify_door_drops(&fx.owner_kc, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch3.invalid_drop_count, 1);
    assert_eq!(batch3.invalid_drop_ids, vec![junk_id]);
    let deleted = ack_pobox_door_drops(
        &client,
        &fx.sk_owner,
        &fx.group_id,
        &opened.door_id,
        &batch3.invalid_drop_ids,
    )
    .await
    .unwrap();
    assert_eq!(deleted, 1);
    assert!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .is_empty()
    );

    // Closing the door and acking afterwards returns Ok(0) cleanly on 404.
    close_pobox_door(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &fx.group_id,
        &opened.door_id,
    )
    .await
    .unwrap();
    assert_eq!(
        ack_pobox_door_drops(
            &client,
            &fx.sk_owner,
            &fx.group_id,
            &opened.door_id,
            &[junk_id],
        )
        .await
        .unwrap(),
        0
    );
}

#[tokio::test]
async fn open_pobox_door_enforces_add_own_single_use_and_fails_closed_after_rotate_owner() {
    use hogman_dag::{
        RotateOwnerOp, compute_key_commit, sign_acme_owner_rotate, sign_epoch_freshness_attestation,
    };
    use std::collections::BTreeSet;

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    // Enroll a separate non-owner member directory/store with its own derived transport key.
    let member_dir = TestDir::new("member-p1-3");
    let mut member_store = ClientStore::open(member_dir.path().to_path_buf()).unwrap();
    let member_kc = InMemoryKeychain::new();
    let member_seed = load_or_init_master_seed(&member_kc).unwrap();
    let sk_bob = derive_pen_transport_key(&member_seed, &fx.group_id);
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    let bob_ek = bob_kem.public_key().unwrap();
    let bob_pop = sign_device_pop(&sk_bob, &fx.group_id, &bob_ek).unwrap();
    let bob_wrap = wrap_gmk(&fx.gmk, &bob_ek, &fx.group_id, 1, 1, &sk_bob.public_key()).unwrap();

    let mut state = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(bob_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: sk_bob.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek,
            device_pop: bob_pop,
            is_host: false,
            device_wrap: bob_wrap,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    state.apply_entry(add_bob.clone(), None).unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((add_bob.body.seq, add_bob));

    let owner_rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut member_rec = owner_rec.clone();
    member_rec.device_pubkey = sk_bob.public_key();
    member_rec.record_verified_authority_head(&state);
    member_store.upsert_pen(member_rec.clone()).unwrap();
    member_store.save_pen_authority_log(&state).unwrap();
    store_pen_gmk(&member_kc, fx.group_id, &fx.gmk).unwrap();
    store_device_hybrid_kem(&member_kc, fx.group_id, &bob_kem).unwrap();

    // 1. Non-owner calling bare `open` (`own_device = false`) MUST fail closed BEFORE any network
    //    call (proved with a dead unreachable registry client `http://127.0.0.1:1`)!
    let dead_client =
        RegistryClient::new(Url::parse("http://127.0.0.1:1").unwrap(), true).unwrap();
    let bare_err = open_pobox_door_with_client(
        &mut member_store,
        &member_kc,
        &dead_client,
        &member_rec,
        600,
        None,
        false,
    )
    .await
    .expect_err("non-owner bare open must fail closed before any network call");
    assert_eq!(
        bare_err.to_string(),
        "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
    );

    // 2. Non-owner passing explicit max_drops > 1 with `own_device = true` MUST fail closed (never silently clamped!).
    for bad in [2u8, 10, 100] {
        let err = open_pobox_door_with_client(
            &mut member_store,
            &member_kc,
            &client,
            &member_rec,
            600,
            Some(bad),
            true,
        )
        .await
        .expect_err("non-owner max_drops > 1 on own_device must fail closed");
        assert!(
            err.to_string()
                .contains("AddOwnDevice doors only support max_drops = 1"),
            "unexpected error for {bad}: {err}"
        );
    }
    assert!(fx.mock.lock().unwrap().doors.is_empty());

    // 3. Non-owner passing `own_device = true` and `None` resolves `AddOwnDevice` with `max_drops == 1` after sync.
    let opened = open_pobox_door_with_client(
        &mut member_store,
        &member_kc,
        &client,
        &member_rec,
        600,
        None,
        true,
    )
    .await
    .unwrap();
    assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
    assert_eq!(opened.max_drops, 1);
    close_pobox_door(
        &mut member_store,
        &member_kc,
        &client,
        &sk_bob,
        &fx.group_id,
        &opened.door_id,
    )
    .await
    .unwrap();

    // 4. Remote `RotateOwner` rotates ownership away from `fx.sk_owner` while keeping the old
    //    owner's device active as a regular member. The stale local owner calling bare
    //    `open_pobox_door(..., Some(100), false)` MUST fail closed instead of opening `AddOwnDevice`!
    let sk_owner_new = Ed25519SecretKey::generate().unwrap();
    let owner_kp_new = HybridKemKeyPair::generate().unwrap();
    let owner_ek_new = owner_kp_new.public_key().unwrap();
    let owner_ek_hash_new = compute_owner_ek_hash(&owner_ek_new).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let mut dir2 = owner_rec.directory.clone().unwrap();
    dir2.owner_ek = Some(owner_ek_new);
    dir2.pen_slug_binding =
        Some(sign_pen_slug_binding(&sk_owner_new, fx.group_id, 2, "farm").unwrap());
    let enc_dir2 = encrypt_directory(&gmk2, &fx.group_id, 2, 2, 2, &fx.pk_recovery, &dir2).unwrap();
    let rec_wrap2 = wrap_gmk(&gmk2, &fx.ek_recovery, &fx.group_id, 2, 2, &fx.pk_recovery).unwrap();
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(rec_wrap2.wrap_alg),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: sk_owner_new.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&fx.group_id, 2, 2, &gmk2),
            recovery_wrap: rec_wrap2,
            directory: enc_dir2,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.sk_recovery,
                &fx.group_id,
                2,
                &sk_owner_new.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.sk_recovery,
                fx.group_id,
                2,
                1,
                state.head_seq(),
                state.head_hash().0,
                unix_now_secs() - 10,
            )
            .unwrap(),
            owner_ek_hash: Some(owner_ek_hash_new),
        })),
    }
    .sign(&fx.sk_recovery)
    .unwrap();
    state.apply_entry(rotate_entry.clone(), None).unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((rotate_entry.body.seq, rotate_entry));

    let err = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &owner_rec,
        600,
        Some(100),
        false,
    )
    .await
    .expect_err("stale local owner after RotateOwner must fail closed on bare open");
    assert_eq!(
        err.to_string(),
        "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
    );
    assert!(fx.mock.lock().unwrap().doors.is_empty());
}

#[tokio::test]
async fn reconstruct_persisted_door_reproduces_exact_key_and_fails_closed() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();

    let opened = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &owner_rec,
        600,
        Some(10),
        false,
    )
    .await
    .unwrap();

    // `pobox_doors.json` must remain strictly secret-free.
    let index_raw =
        std::fs::read_to_string(fx.owner_store.root_dir().join("pobox_doors.json")).unwrap();
    assert!(!index_raw.contains("hgd1."));
    assert!(!index_raw.contains(opened.door_key.as_str()));

    // On-demand reconstruction reproduces the exact `hgd1.` key and metadata.
    let reconstructed =
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_kc, fx.group_id, &opened.door_id)
            .unwrap()
            .expect("expected reconstructed door");
    assert_eq!(reconstructed.door_id, opened.door_id);
    assert_eq!(reconstructed.group_id, opened.group_id);
    assert_eq!(reconstructed.pen_slug, opened.pen_slug);
    assert_eq!(reconstructed.pen_apex, opened.pen_apex);
    assert_eq!(reconstructed.door_kind, opened.door_kind);
    assert_eq!(*reconstructed.door_key, *opened.door_key);
    assert_eq!(*reconstructed.qr_text, *opened.qr_text);
    assert_eq!(reconstructed.expires_at_unix, opened.expires_at_unix);
    assert_eq!(reconstructed.max_drops, opened.max_drops);

    // Absent door returns `Ok(None)`.
    assert!(
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_kc, fx.group_id, &[0xEE; 16])
            .unwrap()
            .is_none()
    );

    // Group ID mismatch fails closed.
    let wrong_gid = GroupId([0x99; 32]);
    assert!(
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_kc, wrong_gid, &opened.door_id)
            .is_err()
    );

    // Tampered payload CBOR fails closed.
    let mut tampered = load_door_secret(&fx.owner_kc, &opened.door_id)
        .unwrap()
        .unwrap();
    tampered.door_open_payload_cbor.push(0xFF);
    save_door_secret(&fx.owner_store, &fx.owner_kc, &tampered).unwrap();
    assert!(
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_kc, fx.group_id, &opened.door_id)
            .is_err()
    );

    // After deletion, reconstruction returns `Ok(None)`.
    delete_door_secret(&fx.owner_store, &fx.owner_kc, &opened.door_id).unwrap();
    assert!(
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_kc, fx.group_id, &opened.door_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn cc09b_close_door_error_preserves_local_secret_and_owner_ack_chunks_by_256() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    // 1. Open single-use JoinPen door, submit knock, and inject HTTP 500 on close_door.
    let opened = open_pobox_door(
        &mut fx.owner_store,
        &fx.owner_kc,
        "farm",
        600,
        Some(1),
        false,
        true,
    )
    .await
    .unwrap();
    let bob_dir = TestDir::new("cc09b-bob");
    let mut bob_store = ClientStore::open(bob_dir.path().to_path_buf()).unwrap();
    let bob_kc = InMemoryKeychain::new();
    submit_pobox_knock(
        &mut bob_store,
        &bob_kc,
        &client,
        &opened.door_key,
        "bob",
        "bob-mac",
        false,
        true,
    )
    .await
    .unwrap();

    let batch = fetch_and_verify_door_drops(&fx.owner_kc, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch.drops.len(), 1);

    fx.mock.lock().unwrap().fail_close_door = true;
    let approved = approve_pobox_join_drop(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &batch.drops[0],
        true,
        false,
        None,
        false,
        None,
        true,
        false,
    )
    .await
    .unwrap();
    assert!(
        !approved.door_closed,
        "HTTP 500 on pobox_close_door must report door_closed=false"
    );
    assert!(
        load_door_secret(&fx.owner_kc, &opened.door_id)
            .unwrap()
            .is_some(),
        "local door secret MUST be preserved when remote close failed with non-404 error"
    );

    // 2. Push 300 invalid owner-lane envelopes (> POBOX_MAX_ACK_BATCH = 256) and verify
    //    list_pobox_owner_requests chunks pobox_ack_owner calls into [256, 44].
    let wrong_kp = HybridKemKeyPair::generate().unwrap();
    let wrong_ek = wrong_kp.public_key().unwrap();
    let wrong_ek_hash = compute_owner_ek_hash(&wrong_ek).unwrap();
    let now = unix_now_secs();
    {
        let mut guard = fx.mock.lock().unwrap();
        for i in 0u16..300 {
            let mut msg_id = [0u8; POBOX_ID_LEN];
            msg_id[..2].copy_from_slice(&i.to_be_bytes());
            let mut knock = KnockPayload {
                version: POBOX_VERSION,
                door_id: [0x22; POBOX_ID_LEN],
                group_id: fx.group_id,
                opener_pubkey: fx.sk_member.public_key(),
                pk_device: fx.sk_member.public_key(),
                device_key_alg: SigAlg::Ed25519,
                ek_device: wrong_ek.clone(),
                device_pop: sign_device_pop(&fx.sk_member, &fx.group_id, &wrong_ek).unwrap(),
                handle: "alice".to_owned(),
                device_name: "invalid-dev".to_owned(),
                wants_host: false,
                sent_at_unix: now,
                sig: Ed25519Signature([0u8; 64]),
            };
            knock.sign(&fx.sk_member).unwrap();
            let mut mail = SignedMailPayload {
                version: POBOX_VERSION,
                group_id: fx.group_id,
                msg_id,
                sent_at_unix: now,
                sender_pubkey: fx.sk_member.public_key(),
                scope: MailScope::Owner { owner_epoch: 1 },
                body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                    knock_payload: knock,
                })),
                sig: Ed25519Signature([0u8; 64]),
            };
            mail.sign(&fx.sk_member).unwrap();
            // Sealed to wrong KEM so decryption fails and all 300 are classified invalid!
            let env = seal_owner_mail(&wrong_ek, &wrong_ek_hash, &mail).unwrap();
            guard.owner_envelopes.push(env);
        }
    }

    let owner_batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(owner_batch.invalid_count, 300);
    let batches = fx.mock.lock().unwrap().acked_owner_batches.clone();
    assert_eq!(
        batches,
        vec![POBOX_MAX_ACK_BATCH, 300 - POBOX_MAX_ACK_BATCH],
        "pobox_ack_owner must be chunked by POBOX_MAX_ACK_BATCH (256)"
    );
}

#[tokio::test]
async fn process_pobox_owner_request_rejects_revoked_requester_and_changed_owner_epoch() {
    use hogman_dag::{RevokeDeviceOp, compute_key_commit, encrypt_directory, wrap_gmk};

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x44; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev_ek.clone(),
        device_pop: sign_device_pop(&dev_sk, &fx.group_id, &dev_ek).unwrap(),
        handle: "spoofed".to_owned(),
        device_name: "alice-tablet".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&dev_sk).unwrap();
    let mut mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: [0xbb; POBOX_ID_LEN],
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail.sign(&fx.sk_member).unwrap();
    let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env);

    // List the pending request at owner_epoch == 1.
    let batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(batch.requests.len(), 1);
    let listed = batch.requests[0].clone();
    assert_eq!(listed.owner_epoch, 1);

    // 1. Stale/mismatched `owner_epoch` MUST fail closed!
    let mut stale_epoch_req = listed.clone();
    stale_epoch_req.owner_epoch = 99;
    let epoch_err = process_pobox_owner_request(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &stale_epoch_req,
        false,
        false,
    )
    .await
    .expect_err("changed owner_epoch must fail closed");
    assert!(
        epoch_err.to_string().contains("owner_epoch changed"),
        "unexpected owner_epoch error: {epoch_err}"
    );

    // 2. Revoking the requesting device between list and process MUST fail closed!
    let state = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let mut dir2 = fx
        .owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    dir2.members.remove(&fx.sk_member.public_key());
    let enc_dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        2,
        2,
        &fx.sk_owner.public_key(),
        &dir2,
    )
    .unwrap();
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        &fx.ek_recovery,
        &fx.group_id,
        1,
        2,
        &fx.sk_owner.public_key(),
    )
    .unwrap();
    let revoke = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(rec_wrap2.wrap_alg),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: fx.sk_member.public_key(),
            additional_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&fx.group_id, 1, 2, &gmk2),
            recovery_wrap: rec_wrap2,
            directory: enc_dir2,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((revoke.body.seq, revoke));

    let rev_err = process_pobox_owner_request(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &listed,
        false,
        false,
    )
    .await
    .expect_err("revoked requesting device must fail closed");
    assert!(
        rev_err.to_string().contains("has been revoked"),
        "unexpected revoked requester error: {rev_err}"
    );
}

#[tokio::test]
async fn v0215_process_pobox_owner_request_respects_members_can_host_off_and_client_only() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    // Flip `members_can_host = false` on pen directory (published out-of-log).
    let mut dir_off = fx
        .owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    dir_off.members_can_host = false;
    let signed_off = SignedDirectorySnapshot::sign(
        &fx.sk_owner,
        fx.group_id,
        1,
        1,
        2,
        &fx.gmk,
        &dir_off,
    )
    .unwrap();
    client
        .put_directory(
            &fx.group_id,
            &fx.sk_owner,
            &signed_off.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    fx.owner_store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.directory = Some(dir_off);
            r.directory_seq = 2;
            Ok(())
        })
        .unwrap();

    // Member `alice` forwards a second desktop device (`wants_host=false` on AddOwnDevice wire).
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x55; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev_ek.clone(),
        device_pop: sign_device_pop(&dev_sk, &fx.group_id, &dev_ek).unwrap(),
        handle: hogman_dag::RESERVED_OWN_DEVICE_HANDLE.to_owned(),
        device_name: "alice-desktop".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&dev_sk).unwrap();
    let mut mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: [0xcc; POBOX_ID_LEN],
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail.sign(&fx.sk_member).unwrap();
    let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env);

    let batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(batch.requests.len(), 1);

    // Because `members_can_host == false`, approving even with `client_only = false` yields `is_host = false`!
    let action = process_pobox_owner_request(
        &mut fx.owner_store,
        &fx.owner_kc,
        &client,
        &fx.sk_owner,
        &batch.requests[0],
        false,
        false,
    )
    .await
    .unwrap();
    match action {
        OwnerRequestAction::ApprovedAndAcked(appr) => {
            assert_eq!(appr.handle, "alice");
            assert!(
                !appr.is_host,
                "members_can_host=false must force forwarded non-owner DeviceAddRequest to client-only"
            );
            assert!(appr.auto_cert_grant_id.is_none());
        }
        other => panic!("expected ApprovedAndAcked, got {other:?}"),
    }
}
