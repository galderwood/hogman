//! End-to-end integration tests for Timed Doors (`D-98`, `#4782`, `#4795`, `#4805`).
//!
//! Exercises the real compiled `hogman` binary, `RegistryClient`, `hogman-cli::cli::execute_approve_with_io`,
//! and `hogman-dag` door crypto against loopback in-memory `axum` registries covering:
//! - Owner-door open/join/approve happy path (`AddDevice`, `is_host == false`, matching SAS with `meta_hash`)
//! - Member-door open/join/approve happy path (`SealedDeviceAddEnvelope` v2 -> `hogman approve`)
//! - **S1** commitment binds `sealed_meta_cbor` and SAS binds `meta_hash`
//! - **S3** door relays stored ONLY in unsigned `allowed_relay_urls` (`owner_signed_relay_urls` empty)
//!   and invalid `pen_slug` / `pen_apex` rejected fail-closed with zero persisted pen/KEM state
//! - **Low #1** malformed `knock_id` / `door_code` rejected before constructing requests
//! - **Low #2** `list_door_knocks` accepts payloads > 64 KiB (up to 256 KiB)

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use hogman_cli::cli::{ApprovePromptIo, execute_approve_with_io};
use hogman_cli::registry_client::RegistryClient;
use hogman_cli::state::{ClientStore, KeychainSlot, KeychainStore, LocalFileKeychain};
use hogman_dag::crypto::random_bytes;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DeviceKeyPop, DoorDeviceAddPayload, DoorKnockMeta,
    DoorOpenerKind, DoorSasInput, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, GroupId,
    HybridKemKeyPair, HybridKemPublicKey, InviteId, InviteSecret, LogOp, MemberProfile,
    OpenDoorPayload, PROTOCOL_VERSION, SealedDeviceAddEnvelope, SealedDoorKnockMeta, SigAlg,
    SignedDirectorySnapshot, SignedLogEntry, UnsignedLogEntry, compute_door_knock_commitment,
    compute_door_knock_meta_hash, compute_door_sas, format_verify_code, open_door_knock_meta,
    seal_door_device_add_envelope, seal_door_knock_meta, sign_device_pop, sign_open_door,
    verify_device_pop, verify_door_knock_pop, wrap_gmk,
};
use serde_json::Value;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::process::Command;
use url::Url;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn hogman_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hogman"))
}

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("hogman-v023-doors-{label}-{pid}-{n}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn run_hogman(state_dir: &Path, args: &[&str]) -> (bool, String, String) {
    let output = Command::new(hogman_bin())
        .arg("--state-dir")
        .arg(state_dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("run hogman CLI");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

async fn run_hogman_json(state_dir: &Path, args: &[&str]) -> Value {
    let (ok, stdout, stderr) = run_hogman(state_dir, args).await;
    assert!(
        ok,
        "hogman {args:?} failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("invalid JSON from {args:?} ({err}):\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}

struct NoopIo;

impl ApprovePromptIo for NoopIo {
    fn write_prompt(&mut self, _text: &str) -> std::io::Result<()> {
        Ok(())
    }
    fn read_line(&mut self) -> std::io::Result<Option<String>> {
        Ok(Some("y\n".to_owned()))
    }
    fn write_output(&mut self, _text: &str) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct DoorRecord {
    group_id: GroupId,
    window_id: [u8; 16],
    open_payload_cbor_hex: String,
    opener_sig_hex: String,
    hard_expires_at_unix: Option<i64>,
}

#[derive(Clone)]
struct KnockRecord {
    knock_id_hex: String,
    commitment_hex: String,
    sealed_meta_cbor_hex: String,
    state: String,
    n_opener_hex: Option<String>,
    pk_joiner_hex: Option<String>,
    joiner_kem_pub_cbor_hex: Option<String>,
    n_j_hex: Option<String>,
    pop_sig_hex: Option<String>,
    device_pop_sig_hex: Option<String>,
    message: Option<String>,
    pen_slug: Option<String>,
    pen_apex: Option<String>,
    relay_urls: Vec<String>,
    invite_id_hex: Option<String>,
}

#[derive(Clone)]
struct StoredInvite {
    invite_id: InviteId,
    requester_pubkey: Ed25519PublicKey,
    envelope_cbor: Vec<u8>,
}

#[derive(Default)]
struct DoorTestRegistryState {
    entries: HashMap<String, Vec<SignedLogEntry>>,
    directories: HashMap<String, Vec<u8>>,
    doors_by_code: HashMap<String, DoorRecord>,
    knocks: HashMap<String, KnockRecord>,
    invites: HashMap<String, StoredInvite>,
    auto_challenge_nonce: Option<[u8; 32]>,
    auto_resolve_status: Option<String>,
    auto_resolve_slug: Option<String>,
    auto_resolve_apex: Option<String>,
    auto_resolve_relays: Vec<String>,
}

async fn start_door_registry(
    st: Arc<Mutex<DoorTestRegistryState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app =
        Router::new()
            .route(
                "/v2/pens",
                post(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     Json(body): Json<Value>| async move {
                        let cbor_hex = body["entry_cbor_hex"].as_str().unwrap_or_default();
                        let cbor = hex::decode(cbor_hex).unwrap();
                        let entry = SignedLogEntry::from_canonical_cbor(&cbor).unwrap();
                        let gid_hex = entry.body.group_id.to_hex();
                        let hash_hex = entry.entry_hash().unwrap().to_hex();
                        let owner_epoch = entry.body.owner_epoch;
                        let recovery_epoch = entry.body.recovery_epoch;
                        st.lock()
                            .unwrap()
                            .entries
                            .entry(gid_hex.clone())
                            .or_default()
                            .push(entry);
                        Json(serde_json::json!({
                            "group_id": gid_hex,
                            "seq": 1,
                            "owner_epoch": owner_epoch,
                            "recovery_epoch": recovery_epoch,
                            "gmk_epoch": 1,
                            "entry_hash": hash_hex,
                            "plan_tier": "free",
                            "pinned_relay_url": "https://relay.example.test",
                            "allowed_relay_urls": ["https://relay.example.test"],
                        }))
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/entries",
                get(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath(gid): AxumPath<String>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let since_seq: u64 = q
                            .get("since_seq")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let guard = st.lock().unwrap();
                        let list = guard.entries.get(&gid).cloned().unwrap_or_default();
                        let entries: Vec<Value> = list
                            .iter()
                            .filter(|e| e.body.seq > since_seq)
                            .map(|e| {
                                serde_json::json!({
                                    "seq": e.body.seq,
                                    "owner_epoch": e.body.owner_epoch,
                                    "entry_hash": e.entry_hash().unwrap().to_hex(),
                                    "is_spine": true,
                                    "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
                                })
                            })
                            .collect();
                        let head = list.last();
                        Json(serde_json::json!({
                            "group_id": gid,
                            "head_seq": head.map(|e| e.body.seq).unwrap_or(0),
                            "head_hash": head.map(|e| e.entry_hash().unwrap().to_hex()).unwrap_or_else(|| "00".repeat(32)),
                            "owner_epoch": head.map(|e| e.body.owner_epoch).unwrap_or(1),
                            "recovery_epoch": head.map(|e| e.body.recovery_epoch).unwrap_or(1),
                            "gmk_epoch": 1,
                            "frozen": false,
                            "plan_tier": "free",
                            "pinned_relay_url": "https://relay.example.test",
                            "allowed_relay_urls": ["https://relay.example.test"],
                            "entries": entries,
                            "has_more": false,
                            "next_since_seq": head.map(|e| e.body.seq).unwrap_or(0),
                        }))
                    },
                )
                .post(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath(gid): AxumPath<String>,
                     Json(body): Json<Value>| async move {
                        let cbor_hex = body["entry_cbor_hex"].as_str().unwrap_or_default();
                        let cbor = hex::decode(cbor_hex).unwrap();
                        let entry = SignedLogEntry::from_canonical_cbor(&cbor).unwrap();
                        let seq = entry.body.seq;
                        let owner_epoch = entry.body.owner_epoch;
                        let recovery_epoch = entry.body.recovery_epoch;
                        let hash = entry.entry_hash().unwrap().to_hex();
                        st.lock()
                            .unwrap()
                            .entries
                            .entry(gid.clone())
                            .or_default()
                            .push(entry);
                        Json(serde_json::json!({
                            "group_id": gid,
                            "seq": seq,
                            "owner_epoch": owner_epoch,
                            "recovery_epoch": recovery_epoch,
                            "gmk_epoch": 1,
                            "entry_hash": hash,
                            "plan_tier": "free",
                            "pinned_relay_url": "https://relay.example.test",
                            "allowed_relay_urls": ["https://relay.example.test"],
                        }))
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/directory",
                get(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath(gid): AxumPath<String>| async move {
                        match st.lock().unwrap().directories.get(&gid).cloned() {
                            Some(b) => (StatusCode::OK, b).into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    },
                )
                .put(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath(gid): AxumPath<String>,
                     body: Bytes| async move {
                        let signed = SignedDirectorySnapshot::from_canonical_cbor(&body).unwrap();
                        st.lock().unwrap().directories.insert(gid, body.to_vec());
                        Json(serde_json::json!({
                            "ok": true,
                            "owner_epoch": signed.body.owner_epoch,
                            "gmk_epoch": signed.body.gmk_epoch,
                            "dir_seq": signed.body.dir_seq,
                        }))
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/invites",
                get(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath(gid): AxumPath<String>| async move {
                        let items: Vec<Value> = st
                            .lock()
                            .unwrap()
                            .invites
                            .values()
                            .map(|inv| {
                                serde_json::json!({
                                    "invite_id": inv.invite_id.to_hex(),
                                    "requester_device_pubkey": inv.requester_pubkey.to_hex(),
                                    "sealed_device_add_envelope_cbor_hex": hex::encode(&inv.envelope_cbor),
                                    "expires_at": unix_now_secs() + 86_400,
                                })
                            })
                            .collect();
                        Json(serde_json::json!({
                            "group_id": gid,
                            "invites": items,
                        }))
                    },
                )
                .post(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath(_gid): AxumPath<String>,
                     headers: axum::http::HeaderMap,
                     Json(body): Json<Value>| async move {
                        let inv_hex = body["invite_id"].as_str().unwrap().to_owned();
                        let inv_id = InviteId::from_bytes(
                            hex::decode(&inv_hex).unwrap().try_into().unwrap(),
                        );
                        let req_pk_hex = headers
                            .get("x-hogman-pubkey")
                            .and_then(|v| v.to_str().ok())
                            .unwrap();
                        let req_pk = Ed25519PublicKey::from_hex(req_pk_hex).unwrap();
                        let env_cbor = hex::decode(
                            body["sealed_device_add_envelope_cbor_hex"]
                                .as_str()
                                .unwrap_or_default(),
                        )
                        .unwrap();
                        st.lock().unwrap().invites.insert(
                            inv_hex.clone(),
                            StoredInvite {
                                invite_id: inv_id,
                                requester_pubkey: req_pk,
                                envelope_cbor: env_cbor,
                            },
                        );
                        Json(serde_json::json!({
                            "ok": true,
                            "invite_id": inv_hex,
                            "expires_at": unix_now_secs() + 86_400,
                        }))
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/invites/{inv}/commit",
                post(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath((gid, inv)): AxumPath<(String, String)>,
                     Json(body): Json<Value>| async move {
                        let cbor_hex = body["entry_cbor_hex"].as_str().unwrap_or_default();
                        let cbor = hex::decode(cbor_hex).unwrap();
                        let entry = SignedLogEntry::from_canonical_cbor(&cbor).unwrap();
                        let seq = entry.body.seq;
                        let owner_epoch = entry.body.owner_epoch;
                        let recovery_epoch = entry.body.recovery_epoch;
                        let hash = entry.entry_hash().unwrap().to_hex();
                        let mut guard = st.lock().unwrap();
                        guard.entries.entry(gid.clone()).or_default().push(entry);
                        guard.invites.remove(&inv);
                        Json(serde_json::json!({
                            "group_id": gid,
                            "seq": seq,
                            "owner_epoch": owner_epoch,
                            "recovery_epoch": recovery_epoch,
                            "gmk_epoch": 1,
                            "entry_hash": hash,
                            "plan_tier": "free",
                            "pinned_relay_url": "https://relay.example.test",
                            "allowed_relay_urls": ["https://relay.example.test"],
                        }))
                    },
                ),
            )
            .route(
                "/v2/doors/{code}",
                get(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath(code): AxumPath<String>| async move {
                        let guard = st.lock().unwrap();
                        match guard.doors_by_code.get(&code) {
                            Some(d) => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "group_id_hex": d.group_id.to_hex(),
                                    "window_id_hex": hex::encode(d.window_id),
                                    "open_payload_cbor_hex": d.open_payload_cbor_hex,
                                    "opener_sig_hex": d.opener_sig_hex,
                                    "hard_expires_at_unix": d.hard_expires_at_unix,
                                })),
                            )
                                .into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    },
                ),
            )
            .route(
                "/v2/doors/{code}/knocks",
                post(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath(_code): AxumPath<String>,
                     Json(body): Json<Value>| async move {
                        let kid = body["knock_id_hex"].as_str().unwrap().to_owned();
                        let mut guard = st.lock().unwrap();
                        let (state, n_o) = match guard.auto_challenge_nonce {
                            Some(n) => ("challenge_ready".to_owned(), Some(hex::encode(n))),
                            None => ("committed".to_owned(), None),
                        };
                        guard.knocks.insert(
                            kid.clone(),
                            KnockRecord {
                                knock_id_hex: kid.clone(),
                                commitment_hex: body["commitment_hex"].as_str().unwrap().to_owned(),
                                sealed_meta_cbor_hex: body["sealed_meta_cbor_hex"]
                                    .as_str()
                                    .unwrap()
                                    .to_owned(),
                                state,
                                n_opener_hex: n_o,
                                pk_joiner_hex: None,
                                joiner_kem_pub_cbor_hex: None,
                                n_j_hex: None,
                                pop_sig_hex: None,
                                device_pop_sig_hex: None,
                                message: None,
                                pen_slug: None,
                                pen_apex: None,
                                relay_urls: Vec::new(),
                                invite_id_hex: None,
                            },
                        );
                        Json(serde_json::json!({
                            "knock_id_hex": kid,
                            "knock_token_hex": "aa".repeat(32),
                            "expires_at_unix": unix_now_secs() + 120,
                        }))
                    },
                ),
            )
            .route(
                "/v2/doors/{code}/knocks/{kid}",
                get(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath((_code, kid)): AxumPath<(String, String)>| async move {
                        let guard = st.lock().unwrap();
                        match guard.knocks.get(&kid) {
                            Some(k) => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "state": k.state,
                                    "n_opener_hex": k.n_opener_hex,
                                    "message": k.message,
                                    "pen_slug": k.pen_slug,
                                    "pen_apex": k.pen_apex,
                                    "relay_urls": k.relay_urls,
                                    "invite_id_hex": k.invite_id_hex,
                                })),
                            )
                                .into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    },
                ),
            )
            .route(
                "/v2/doors/{code}/knocks/{kid}/reveal",
                post(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>,
                     AxumPath((_code, kid)): AxumPath<(String, String)>,
                     Json(body): Json<Value>| async move {
                        let mut guard = st.lock().unwrap();
                        let auto_status = guard.auto_resolve_status.clone();
                        let auto_slug = guard.auto_resolve_slug.clone();
                        let auto_apex = guard.auto_resolve_apex.clone();
                        let auto_relays = guard.auto_resolve_relays.clone();
                        if let Some(k) = guard.knocks.get_mut(&kid) {
                            k.pk_joiner_hex = body["pk_joiner_hex"].as_str().map(str::to_owned);
                            k.joiner_kem_pub_cbor_hex =
                                body["joiner_kem_pub_cbor_hex"].as_str().map(str::to_owned);
                            k.n_j_hex = body["n_j_hex"].as_str().map(str::to_owned);
                            k.pop_sig_hex = body["pop_sig_hex"].as_str().map(str::to_owned);
                            k.device_pop_sig_hex =
                                body["device_pop_sig_hex"].as_str().map(str::to_owned);
                            k.state = "waiting_approval".to_owned();
                            if let Some(status) = auto_status {
                                k.state = status;
                                k.pen_slug = auto_slug;
                                k.pen_apex = auto_apex;
                                k.relay_urls = auto_relays;
                                k.message = Some("auto-resolved".to_owned());
                            }
                        }
                        Json(serde_json::json!({ "ok": true }))
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/doors/{wid}/knocks",
                get(
                    |State(st): State<Arc<Mutex<DoorTestRegistryState>>>| async move {
                        let guard = st.lock().unwrap();
                        let list: Vec<Value> = guard
                            .knocks
                            .values()
                            .map(|k| {
                                serde_json::json!({
                                    "knock_id_hex": k.knock_id_hex,
                                    "commitment_hex": k.commitment_hex,
                                    "sealed_meta_cbor_hex": k.sealed_meta_cbor_hex,
                                    "state": k.state,
                                    "n_opener_hex": k.n_opener_hex,
                                    "pk_joiner_hex": k.pk_joiner_hex,
                                    "joiner_kem_pub_cbor_hex": k.joiner_kem_pub_cbor_hex,
                                    "n_j_hex": k.n_j_hex,
                                    "pop_sig_hex": k.pop_sig_hex,
                                    "device_pop_sig_hex": k.device_pop_sig_hex,
                                    "expires_at_unix": unix_now_secs() + 120,
                                })
                            })
                            .collect();
                        Json(serde_json::json!({ "knocks": list }))
                    },
                ),
            )
            .with_state(st);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn owner_door_join_e2e_verifies_sas_enrolls_non_host_and_keeps_relays_unsigned() {
    let tmp = make_temp_dir("owner-e2e");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let reg_state = Arc::new(Mutex::new(DoorTestRegistryState::default()));
    let (reg_url, srv) = start_door_registry(Arc::clone(&reg_state)).await;

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "doorpen",
            "--handle",
            "alice",
            "--device-name",
            "Laptop",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let owner_rec = owner_store.get_pen(&gid).unwrap().clone();
    let sk_owner_bytes = owner_kc
        .load_secret(&KeychainSlot::owner_key(gid))
        .unwrap()
        .unwrap();
    let sk_owner = Ed25519SecretKey::from_bytes(sk_owner_bytes.as_slice().try_into().unwrap());
    let gmk_bytes = owner_kc
        .load_secret(&KeychainSlot::pen_gmk(gid))
        .unwrap()
        .unwrap();
    let gmk = hogman_dag::Gmk::from_bytes(gmk_bytes.as_slice().try_into().unwrap());
    let state = owner_store.load_pen_authority_log(&gid).unwrap().unwrap();

    let door_kem = HybridKemKeyPair::generate().unwrap();
    let window_id: [u8; 16] = random_bytes().unwrap();
    let open_payload = OpenDoorPayload {
        group_id: gid,
        owner_epoch: state.owner_epoch(),
        window_id,
        opener_kind: DoorOpenerKind::Owner,
        opener_pubkey: sk_owner.public_key(),
        opener_device_pubkey: sk_owner.public_key(),
        door_kem_pk: door_kem.public_key().unwrap(),
        opened_at_unix: unix_now_secs(),
        max_duration_secs: Some(300),
        nonce: random_bytes().unwrap(),
        genesis_hash: state.genesis_hash(),
        pk_owner: state.pk_owner(),
        owner_ek_hash: state.owner_ek_hash().copied().unwrap_or([0u8; 32]),
        genesis_pk_owner: None,
    };
    let sig = sign_open_door(&open_payload, &sk_owner).unwrap();
    let door_code = "abcd2345";
    let n_opener: [u8; 32] = random_bytes().unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard.doors_by_code.insert(
            door_code.to_owned(),
            DoorRecord {
                group_id: gid,
                window_id,
                open_payload_cbor_hex: hex::encode(open_payload.to_canonical_cbor().unwrap()),
                opener_sig_hex: hex::encode(sig.as_bytes()),
                hard_expires_at_unix: Some(unix_now_secs() + 300),
            },
        );
        guard.auto_challenge_nonce = Some(n_opener);
    }

    // Spawn real `hogman join ABCD2345` binary.
    let reg_url_join = reg_url.clone();
    let bob_dir_join = bob_dir.clone();
    let join_task = tokio::spawn(async move {
        run_hogman_json(
            &bob_dir_join,
            &[
                "--allow-insecure-http",
                "--json",
                "join",
                door_code,
                "--handle",
                "bob",
                "--device-name",
                "Phone",
                "--registry",
                &reg_url_join,
                "--no-service",
                "--no-browser-setup",
            ],
        )
        .await
    });

    // Wait for joiner reveal, verify commitment/PoP/meta_hash/SAS, append AddDevice, approve!
    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    let revealed = loop {
        let opt = reg_state
            .lock()
            .unwrap()
            .knocks
            .values()
            .find(|k| k.state == "waiting_approval")
            .cloned();
        if let Some(k) = opt {
            break k;
        }
        if join_task.is_finished() {
            let res = join_task.await.unwrap();
            panic!("join_task finished before waiting_approval: {res:?}");
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for knock reveal"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    let kid_arr: [u8; 16] = hex::decode(&revealed.knock_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let commitment: [u8; 32] = hex::decode(&revealed.commitment_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let sealed_meta_cbor = hex::decode(&revealed.sealed_meta_cbor_hex).unwrap();
    let pk_joiner = Ed25519PublicKey::from_hex(revealed.pk_joiner_hex.as_deref().unwrap()).unwrap();
    let joiner_kem_pub = HybridKemPublicKey::from_canonical_cbor(
        &hex::decode(revealed.joiner_kem_pub_cbor_hex.as_deref().unwrap()).unwrap(),
    )
    .unwrap();
    let n_j: [u8; 32] = hex::decode(revealed.n_j_hex.as_deref().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let pop_sig = Ed25519Signature(
        hex::decode(revealed.pop_sig_hex.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let device_pop = DeviceKeyPop {
        signature: Ed25519Signature(
            hex::decode(revealed.device_pop_sig_hex.as_deref().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    };

    let expected_c =
        compute_door_knock_commitment(&pk_joiner, &joiner_kem_pub, &n_j, &sealed_meta_cbor)
            .unwrap();
    assert!(bool::from(expected_c.ct_eq(&commitment)));
    verify_door_knock_pop(&pk_joiner, &window_id, &kid_arr, &commitment, &pop_sig).unwrap();
    verify_device_pop(&pk_joiner, &gid, &joiner_kem_pub, &device_pop).unwrap();
    let meta = open_door_knock_meta(
        &SealedDoorKnockMeta::from_canonical_cbor(&sealed_meta_cbor).unwrap(),
        &door_kem,
        &gid,
        &window_id,
        &kid_arr,
    )
    .unwrap();
    assert_eq!(meta.handle, "bob");
    let meta_hash = compute_door_knock_meta_hash(&meta).unwrap();
    let (_th, owner_sas) = compute_door_sas(&DoorSasInput {
        genesis_hash: state.genesis_hash(),
        pk_owner: state.pk_owner(),
        owner_epoch: state.owner_epoch(),
        owner_ek_hash: state.owner_ek_hash().copied().unwrap_or([0u8; 32]),
        window_id,
        pk_opener_device: sk_owner.public_key(),
        pk_joiner,
        joiner_kem_pub: joiner_kem_pub.clone(),
        n_opener,
        n_j,
        meta_hash,
    })
    .unwrap();

    // Append AddDevice(is_host=false) and approve knock with unsigned door relay.
    let device_wrap = wrap_gmk(&gmk, &joiner_kem_pub, &gid, 1, 1, &pk_joiner).unwrap();
    let add_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(device_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: pk_joiner,
            device_key_alg: SigAlg::Ed25519,
            device_ek: joiner_kem_pub,
            device_pop,
            is_host: false,
            device_wrap,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let mut updated_dir = owner_rec.directory.clone().unwrap();
    updated_dir.members.insert(
        pk_joiner,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "Phone".to_owned(),
        },
    );
    let signed_dir = SignedDirectorySnapshot::sign(
        &sk_owner,
        gid,
        state.owner_epoch(),
        state.gmk_epoch(),
        owner_rec.directory_seq + 1,
        &gmk,
        &updated_dir,
    )
    .unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard
            .entries
            .get_mut(&gid.to_hex())
            .unwrap()
            .push(add_entry);
        guard
            .directories
            .insert(gid.to_hex(), signed_dir.to_canonical_cbor().unwrap());
        let k = guard.knocks.get_mut(&revealed.knock_id_hex).unwrap();
        k.state = "approved".to_owned();
        k.pen_slug = Some("doorpen".to_owned());
        k.pen_apex = Some(owner_rec.pen_apex.clone());
        k.relay_urls = vec!["https://relay-door.example.test".to_owned()];
    }

    let join_json = join_task.await.unwrap();
    assert_eq!(join_json["status"], "approved");
    assert_eq!(join_json["verify_code"], format_verify_code(owner_sas));
    assert_eq!(join_json["synced"], true);

    // S3: door relays stay strictly in unsigned allowed_relay_urls (NEVER owner_signed_relay_urls).
    let bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_rec = bob_store.get_pen(&gid).unwrap();
    assert!(bob_rec.owner_signed_relay_urls.is_empty());
    assert!(
        bob_rec
            .allowed_relay_urls
            .iter()
            .any(|u| u.as_str().starts_with("https://relay-door.example.test"))
    );
    let entries = reg_state.lock().unwrap().entries[&gid.to_hex()].clone();
    let mut reg_reconstructed = AuthorityState::from_genesis(entries[0].clone()).unwrap();
    for e in entries.iter().skip(1) {
        reg_reconstructed.apply_entry(e.clone(), None).unwrap();
    }
    assert!(reg_reconstructed.active_devices().contains_key(&pk_joiner));
    assert!(!reg_reconstructed.is_host_active(&pk_joiner));
    assert_eq!(bob_rec.head_seq, reg_reconstructed.head_seq());
    drop(bob_store);

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn member_door_v2_envelope_approved_by_owner_via_execute_approve() {
    let tmp = make_temp_dir("member-e2e");
    let owner_dir = tmp.join("owner");
    let phone_dir = tmp.join("phone");
    let reg_state = Arc::new(Mutex::new(DoorTestRegistryState::default()));
    let (reg_url, srv) = start_door_registry(Arc::clone(&reg_state)).await;

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "mempen",
            "--handle",
            "alice",
            "--device-name",
            "Laptop",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_rec = owner_store.get_pen(&gid).unwrap().clone();
    let owner_state = owner_store.load_pen_authority_log(&gid).unwrap().unwrap();
    let owner_ek = owner_rec
        .directory
        .as_ref()
        .unwrap()
        .owner_ek
        .clone()
        .unwrap();
    let owner_ek_hash = owner_state.owner_ek_hash().copied().unwrap();

    // Create a member device (bob) already enrolled in the pen.
    let sk_bob = Ed25519SecretKey::generate().unwrap();
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    let bob_ek = bob_kem.public_key().unwrap();
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let sk_owner = Ed25519SecretKey::from_bytes(
        owner_kc
            .load_secret(&KeychainSlot::owner_key(gid))
            .unwrap()
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap(),
    );
    let gmk = hogman_dag::Gmk::from_bytes(
        owner_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap(),
    );
    let bob_wrap = wrap_gmk(&gmk, &bob_ek, &gid, 1, 1, &sk_bob.public_key()).unwrap();
    let bob_add = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: owner_state.head_seq() + 1,
        prev_hash: owner_state.head_hash(),
        owner_epoch: owner_state.owner_epoch(),
        recovery_epoch: owner_state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(bob_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: sk_bob.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek.clone(),
            device_pop: sign_device_pop(&sk_bob, &gid, &bob_ek).unwrap(),
            is_host: false,
            device_wrap: bob_wrap,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let mut dir = owner_rec.directory.clone().unwrap();
    dir.members.insert(
        sk_bob.public_key(),
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "Desktop".to_owned(),
        },
    );
    let signed_dir = SignedDirectorySnapshot::sign(
        &sk_owner,
        gid,
        owner_state.owner_epoch(),
        owner_state.gmk_epoch(),
        owner_rec.directory_seq + 1,
        &gmk,
        &dir,
    )
    .unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard.entries.get_mut(&gid.to_hex()).unwrap().push(bob_add);
        guard
            .directories
            .insert(gid.to_hex(), signed_dir.to_canonical_cbor().unwrap());
    }

    // Bob opens a member door.
    let door_kem = HybridKemKeyPair::generate().unwrap();
    let window_id: [u8; 16] = random_bytes().unwrap();
    let open_payload = OpenDoorPayload {
        group_id: gid,
        owner_epoch: 1,
        window_id,
        opener_kind: DoorOpenerKind::Member,
        opener_pubkey: sk_bob.public_key(),
        opener_device_pubkey: sk_bob.public_key(),
        door_kem_pk: door_kem.public_key().unwrap(),
        opened_at_unix: unix_now_secs(),
        max_duration_secs: Some(300),
        nonce: random_bytes().unwrap(),
        genesis_hash: owner_state.genesis_hash(),
        pk_owner: owner_state.pk_owner(),
        owner_ek_hash,
        genesis_pk_owner: None,
    };
    let sig = sign_open_door(&open_payload, &sk_bob).unwrap();
    let door_code = "efgh6789";
    let n_opener: [u8; 32] = random_bytes().unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard.doors_by_code.insert(
            door_code.to_owned(),
            DoorRecord {
                group_id: gid,
                window_id,
                open_payload_cbor_hex: hex::encode(open_payload.to_canonical_cbor().unwrap()),
                opener_sig_hex: hex::encode(sig.as_bytes()),
                hard_expires_at_unix: Some(unix_now_secs() + 300),
            },
        );
        guard.auto_challenge_nonce = Some(n_opener);
    }

    let reg_url_join = reg_url.clone();
    let phone_dir_join = phone_dir.clone();
    let join_task = tokio::spawn(async move {
        run_hogman_json(
            &phone_dir_join,
            &[
                "--allow-insecure-http",
                "--json",
                "join",
                door_code,
                "--device-name",
                "Phone",
                "--registry",
                &reg_url_join,
                "--no-service",
                "--no-browser-setup",
            ],
        )
        .await
    });

    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    let revealed = loop {
        let opt = reg_state
            .lock()
            .unwrap()
            .knocks
            .values()
            .find(|k| k.state == "waiting_approval")
            .cloned();
        if let Some(k) = opt {
            break k;
        }
        if join_task.is_finished() {
            let res = join_task.await.unwrap();
            panic!("join_task finished before waiting_approval: {res:?}");
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for knock reveal"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    let pk_phone = Ed25519PublicKey::from_hex(revealed.pk_joiner_hex.as_deref().unwrap()).unwrap();
    let phone_kem_pub = HybridKemPublicKey::from_canonical_cbor(
        &hex::decode(revealed.joiner_kem_pub_cbor_hex.as_deref().unwrap()).unwrap(),
    )
    .unwrap();
    let device_pop = DeviceKeyPop {
        signature: Ed25519Signature(
            hex::decode(revealed.device_pop_sig_hex.as_deref().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    };
    let kid_arr: [u8; 16] = hex::decode(&revealed.knock_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let meta = open_door_knock_meta(
        &SealedDoorKnockMeta::from_canonical_cbor(
            &hex::decode(&revealed.sealed_meta_cbor_hex).unwrap(),
        )
        .unwrap(),
        &door_kem,
        &gid,
        &window_id,
        &kid_arr,
    )
    .unwrap();
    let n_j: [u8; 32] = hex::decode(revealed.n_j_hex.as_deref().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let (transcript_hash, _) = compute_door_sas(&DoorSasInput {
        genesis_hash: owner_state.genesis_hash(),
        pk_owner: owner_state.pk_owner(),
        owner_epoch: 1,
        owner_ek_hash,
        window_id,
        pk_opener_device: sk_bob.public_key(),
        pk_joiner: pk_phone,
        joiner_kem_pub: phone_kem_pub.clone(),
        n_opener,
        n_j,
        meta_hash: compute_door_knock_meta_hash(&meta).unwrap(),
    })
    .unwrap();

    // Seal v2 DoorDeviceAddPayload envelope & store invite on registry.
    let inv_secret = InviteSecret::generate().unwrap();
    let invite_id = InviteId::from_bytes(*inv_secret.invite_id().as_bytes());
    let env: SealedDeviceAddEnvelope = seal_door_device_add_envelope(
        &DoorDeviceAddPayload {
            pk_new_device: pk_phone,
            new_kem_pub: phone_kem_pub,
            device_name: meta.device_name.clone(),
            door_transcript_hash: transcript_hash,
            device_pop,
        },
        &owner_ek,
        &owner_ek_hash,
        gid,
        1,
        invite_id,
        &sk_bob,
        unix_now_secs() + 86_400,
    )
    .unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard.invites.insert(
            invite_id.to_hex(),
            StoredInvite {
                invite_id,
                requester_pubkey: sk_bob.public_key(),
                envelope_cbor: env.to_canonical_cbor().unwrap(),
            },
        );
        let k = guard.knocks.get_mut(&revealed.knock_id_hex).unwrap();
        k.state = "pending_owner_approval".to_owned();
        k.pen_slug = Some("mempen".to_owned());
        k.pen_apex = Some(owner_rec.pen_apex.clone());
        k.relay_urls = vec!["https://relay-mem.example.test".to_owned()];
        k.invite_id_hex = Some(invite_id.to_hex());
    }

    let join_json = join_task.await.unwrap();
    assert_eq!(join_json["status"], "pending_owner_approval");
    assert_eq!(join_json["invite_id_hex"], invite_id.to_hex());

    // Owner approves the door-vouched v2 envelope via execute_approve_with_io.
    let mut io = NoopIo;
    execute_approve_with_io(
        &owner_dir,
        true,
        false,
        "mempen".to_owned(),
        None,
        Some(invite_id.to_hex()),
        None,
        None,
        false,
        false,
        true,
        &mut io,
    )
    .await
    .unwrap();

    let updated_entries = reg_state.lock().unwrap().entries[&gid.to_hex()].clone();
    let mut reconstructed = AuthorityState::from_genesis(updated_entries[0].clone()).unwrap();
    for e in updated_entries.iter().skip(1) {
        reconstructed.apply_entry(e.clone(), None).unwrap();
    }
    assert!(reconstructed.active_devices().contains_key(&pk_phone));
    assert!(!reconstructed.is_host_active(&pk_phone));

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn s3_join_rejects_invalid_pen_slug_and_apex_without_persisting_state() {
    for (label, bad_slug, bad_apex) in [
        ("bad-slug", "BAD--SLUG", "p.hogpen.network"),
        ("bad-apex", "validpen", "localhost"),
    ] {
        let tmp = make_temp_dir(label);
        let join_dir = tmp.join("joiner");
        let reg_state = Arc::new(Mutex::new(DoorTestRegistryState::default()));
        let (reg_url, srv) = start_door_registry(Arc::clone(&reg_state)).await;

        let gid = GroupId::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let door_kem = HybridKemKeyPair::generate().unwrap();
        let window_id: [u8; 16] = random_bytes().unwrap();
        let open_payload = OpenDoorPayload {
            group_id: gid,
            owner_epoch: 1,
            window_id,
            opener_kind: DoorOpenerKind::Owner,
            opener_pubkey: sk_owner.public_key(),
            opener_device_pubkey: sk_owner.public_key(),
            door_kem_pk: door_kem.public_key().unwrap(),
            opened_at_unix: unix_now_secs(),
            max_duration_secs: Some(300),
            nonce: random_bytes().unwrap(),
            genesis_hash: hogman_dag::EntryHash::from_bytes([0x22; 32]),
            pk_owner: sk_owner.public_key(),
            owner_ek_hash: [0u8; 32],
            genesis_pk_owner: None,
        };
        let sig = sign_open_door(&open_payload, &sk_owner).unwrap();
        {
            let mut guard = reg_state.lock().unwrap();
            guard.doors_by_code.insert(
                "jkmnpq23".to_owned(),
                DoorRecord {
                    group_id: gid,
                    window_id,
                    open_payload_cbor_hex: hex::encode(open_payload.to_canonical_cbor().unwrap()),
                    opener_sig_hex: hex::encode(sig.as_bytes()),
                    hard_expires_at_unix: Some(unix_now_secs() + 300),
                },
            );
            guard.auto_challenge_nonce = Some([0x77; 32]);
            guard.auto_resolve_status = Some("pending_owner_approval".to_owned());
            guard.auto_resolve_slug = Some(bad_slug.to_owned());
            guard.auto_resolve_apex = Some(bad_apex.to_owned());
            guard.auto_resolve_relays = vec!["https://relay.example.test".to_owned()];
        }

        let (ok, _stdout, stderr) = run_hogman(
            &join_dir,
            &[
                "--allow-insecure-http",
                "join",
                "jkmnpq23",
                "--handle",
                "alice",
                "--device-name",
                "Phone",
                "--registry",
                &reg_url,
                "--no-service",
                "--no-browser-setup",
            ],
        )
        .await;
        assert!(!ok, "expected failure for {label}");
        let expected_err = if label == "bad-slug" {
            "invalid pen_slug"
        } else {
            "invalid pen_apex"
        };
        assert!(
            stderr.contains(expected_err),
            "expected stderr to contain {expected_err:?}, got:\n{stderr}"
        );
        let store = ClientStore::open(join_dir.clone()).unwrap();
        assert!(store.get_pen(&gid).is_none());
        let kc = LocalFileKeychain::open(join_dir.join("keys")).unwrap();
        assert!(
            kc.load_secret(&KeychainSlot::device_hybrid_kem(gid))
                .unwrap()
                .is_none()
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[tokio::test]
async fn s1_commitment_binds_sealed_meta_and_sas_binds_meta_hash() {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let sk_joiner = Ed25519SecretKey::generate().unwrap();
    let joiner_kem = HybridKemKeyPair::generate().unwrap();
    let joiner_kem_pub = joiner_kem.public_key().unwrap();
    let door_kem = HybridKemKeyPair::generate().unwrap();
    let gid = GroupId::generate().unwrap();
    let window_id = [0x12; 16];
    let knock_id = [0x34; 16];
    let n_j = [0x56; 32];
    let n_o = [0x78; 32];

    let meta_a = DoorKnockMeta::validated("alice", "Laptop").unwrap();
    let meta_b = DoorKnockMeta::validated("mallory", "Laptop").unwrap();
    let sealed_a = seal_door_knock_meta(
        &meta_a,
        &door_kem.public_key().unwrap(),
        &gid,
        &window_id,
        &knock_id,
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();
    let sealed_b = seal_door_knock_meta(
        &meta_b,
        &door_kem.public_key().unwrap(),
        &gid,
        &window_id,
        &knock_id,
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();

    let c_a =
        compute_door_knock_commitment(&sk_joiner.public_key(), &joiner_kem_pub, &n_j, &sealed_a)
            .unwrap();
    let c_b =
        compute_door_knock_commitment(&sk_joiner.public_key(), &joiner_kem_pub, &n_j, &sealed_b)
            .unwrap();
    assert_ne!(c_a, c_b);

    let (th_a, sas_a) = compute_door_sas(&DoorSasInput {
        genesis_hash: hogman_dag::EntryHash::from_bytes([0x11; 32]),
        pk_owner: sk_owner.public_key(),
        owner_epoch: 1,
        owner_ek_hash: [0u8; 32],
        window_id,
        pk_opener_device: sk_owner.public_key(),
        pk_joiner: sk_joiner.public_key(),
        joiner_kem_pub: joiner_kem_pub.clone(),
        n_opener: n_o,
        n_j,
        meta_hash: compute_door_knock_meta_hash(&meta_a).unwrap(),
    })
    .unwrap();
    let (th_b, sas_b) = compute_door_sas(&DoorSasInput {
        genesis_hash: hogman_dag::EntryHash::from_bytes([0x11; 32]),
        pk_owner: sk_owner.public_key(),
        owner_epoch: 1,
        owner_ek_hash: [0u8; 32],
        window_id,
        pk_opener_device: sk_owner.public_key(),
        pk_joiner: sk_joiner.public_key(),
        joiner_kem_pub,
        n_opener: n_o,
        n_j,
        meta_hash: compute_door_knock_meta_hash(&meta_b).unwrap(),
    })
    .unwrap();
    assert_ne!(th_a, th_b);
    let _ = (sas_a, sas_b);
}

#[tokio::test]
async fn low1_and_low2_registry_client_rejects_bad_ids_and_reads_large_knocks_list() {
    let client = RegistryClient::new(Url::parse("http://127.0.0.1:9").unwrap(), true).unwrap();
    let sk = Ed25519SecretKey::generate().unwrap();
    let gid = GroupId::generate().unwrap();
    let wid = [0xaa; 16];

    assert!(client.fetch_door_info("bad/code").await.is_err());
    assert!(
        client
            .challenge_door_knock(
                &sk,
                &gid,
                &wid,
                "UPPER000000000000000000000000000",
                &[0; 32]
            )
            .await
            .is_err()
    );
    assert!(
        client
            .resolve_door_knock(
                &sk,
                &gid,
                &wid,
                "short",
                "rejected",
                None,
                None,
                None,
                &[],
                None
            )
            .await
            .is_err()
    );
    assert!(
        client
            .poll_door_knock("abcd2345", "../evil", &"00".repeat(32))
            .await
            .is_err()
    );

    // Low #2: verify list_door_knocks reads a > 64 KiB response body cleanly.
    let big_hex = "cd".repeat(6000);
    let knocks: Vec<Value> = (0..10)
        .map(|i| {
            serde_json::json!({
                "knock_id_hex": format!("{i:032x}"),
                "commitment_hex": "00".repeat(32),
                "sealed_meta_cbor_hex": big_hex,
                "state": "committed",
                "expires_at_unix": unix_now_secs() + 120,
            })
        })
        .collect();
    let body = serde_json::to_vec(&serde_json::json!({ "knocks": knocks })).unwrap();
    assert!(body.len() > 64 * 1024);
    assert!(body.len() < 256 * 1024);
    let app = Router::new().route(
        "/v2/pens/{gid}/doors/{wid}/knocks",
        get(move || {
            let bytes = body.clone();
            async move {
                (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    bytes,
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let live_client =
        RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();
    let listed = live_client.list_door_knocks(&sk, &gid, &wid).await.unwrap();
    assert_eq!(listed.len(), 10);
    srv.abort();
}

#[tokio::test]
async fn owner_door_join_after_rotate_owner_pins_true_genesis_pk_owner() {
    let tmp = make_temp_dir("owner-rotated-e2e");
    let bob_dir = tmp.join("bob");
    let reg_state = Arc::new(Mutex::new(DoorTestRegistryState::default()));
    let (reg_url, srv) = start_door_registry(Arc::clone(&reg_state)).await;

    let orig_owner = Ed25519SecretKey::generate().unwrap();
    let new_owner = Ed25519SecretKey::generate().unwrap();
    let (gid, rec_bundle) = hogman_dag::GeneratedRecoveryBundle::generate_for_genesis(
        &orig_owner.public_key(),
        hogman_dag::WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let orig_owner_kem = HybridKemKeyPair::generate().unwrap();
    let orig_owner_ek = orig_owner_kem.public_key().unwrap();
    let new_owner_kem = HybridKemKeyPair::generate().unwrap();
    let new_owner_ek = new_owner_kem.public_key().unwrap();
    let new_owner_ek_hash = hogman_dag::compute_owner_ek_hash(&new_owner_ek).unwrap();
    let gmk1 = hogman_dag::Gmk::generate().unwrap();
    let gmk2 = hogman_dag::Gmk::generate().unwrap();

    let dir1 = hogman_dag::DirectorySnapshot {
        pen_name: "Rotated Pen".to_owned(),
        pen_slug: "rotpen".to_owned(),
        owner_ek: Some(orig_owner_ek.clone()),
        ..Default::default()
    };
    let owner_wrap1 =
        wrap_gmk(&gmk1, &orig_owner_ek, &gid, 1, 1, &orig_owner.public_key()).unwrap();
    let rec_wrap1 = wrap_gmk(
        &gmk1,
        &rec_bundle.ek_recovery,
        &gid,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 1,
        prev_hash: hogman_dag::EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: orig_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(owner_wrap1.wrap_alg),
        op: LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
            pk_owner: orig_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: orig_owner.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: orig_owner_ek.clone(),
            initial_device_pop: sign_device_pop(&orig_owner, &gid, &orig_owner_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: owner_wrap1,
            recovery_wrap: rec_wrap1,
            key_commit: hogman_dag::compute_key_commit(&gid, 1, 1, &gmk1),
            directory: hogman_dag::encrypt_directory(
                &gmk1,
                &gid,
                1,
                1,
                1,
                &orig_owner.public_key(),
                &dir1,
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: hogman_dag::WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                gid,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: Some(hogman_dag::compute_owner_ek_hash(&orig_owner_ek).unwrap()),
        })),
    }
    .sign(&orig_owner)
    .unwrap();
    let genesis_hash = genesis.entry_hash().unwrap();

    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let dir2 = hogman_dag::DirectorySnapshot {
        pen_name: "Rotated Pen".to_owned(),
        pen_slug: "rotpen".to_owned(),
        owner_ek: Some(new_owner_ek.clone()),
        ..Default::default()
    };
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: genesis_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(hogman_dag::WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(hogman_dag::RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: new_owner.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 1,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: hogman_dag::compute_key_commit(&gid, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec_bundle.ek_recovery,
                &gid,
                2,
                2,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: hogman_dag::encrypt_directory(
                &gmk2,
                &gid,
                2,
                2,
                2,
                &new_owner.public_key(),
                &dir2,
            )
            .unwrap(),
            ns1_rotate_sig: hogman_dag::sign_acme_owner_rotate(
                &rec_bundle.sk_recovery,
                &gid,
                2,
                &new_owner.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec_bundle.sk_recovery,
                gid,
                2,
                1,
                state.head_seq(),
                *state.head_hash().as_bytes(),
                unix_now_secs() - 30,
            )
            .unwrap(),
            owner_ek_hash: Some(new_owner_ek_hash),
        })),
    }
    .sign(&rec_bundle.sk_recovery)
    .unwrap();
    state.apply_entry(rotate_entry.clone(), None).unwrap();
    assert_eq!(state.owner_epoch(), 2);
    assert_eq!(state.pk_owner(), new_owner.public_key());
    assert_ne!(orig_owner.public_key(), new_owner.public_key());

    let door_kem = HybridKemKeyPair::generate().unwrap();
    let window_id: [u8; 16] = random_bytes().unwrap();
    let open_payload = OpenDoorPayload {
        group_id: gid,
        owner_epoch: 2,
        window_id,
        opener_kind: DoorOpenerKind::Owner,
        opener_pubkey: new_owner.public_key(),
        opener_device_pubkey: new_owner.public_key(),
        door_kem_pk: door_kem.public_key().unwrap(),
        opened_at_unix: unix_now_secs(),
        max_duration_secs: Some(300),
        nonce: random_bytes().unwrap(),
        genesis_hash,
        pk_owner: new_owner.public_key(),
        owner_ek_hash: new_owner_ek_hash,
        genesis_pk_owner: None,
    };
    let sig = sign_open_door(&open_payload, &new_owner).unwrap();
    let door_code = "mnpq4567";
    let n_opener: [u8; 32] = random_bytes().unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard
            .entries
            .insert(gid.to_hex(), vec![genesis.clone(), rotate_entry.clone()]);
        guard.doors_by_code.insert(
            door_code.to_owned(),
            DoorRecord {
                group_id: gid,
                window_id,
                open_payload_cbor_hex: hex::encode(open_payload.to_canonical_cbor().unwrap()),
                opener_sig_hex: hex::encode(sig.as_bytes()),
                hard_expires_at_unix: Some(unix_now_secs() + 300),
            },
        );
        guard.auto_challenge_nonce = Some(n_opener);
    }

    let reg_url_join = reg_url.clone();
    let bob_dir_join = bob_dir.clone();
    let join_task = tokio::spawn(async move {
        run_hogman_json(
            &bob_dir_join,
            &[
                "--allow-insecure-http",
                "--json",
                "join",
                door_code,
                "--handle",
                "bob",
                "--device-name",
                "Phone",
                "--registry",
                &reg_url_join,
                "--no-service",
                "--no-browser-setup",
            ],
        )
        .await
    });

    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    let revealed = loop {
        let opt = reg_state
            .lock()
            .unwrap()
            .knocks
            .values()
            .find(|k| k.state == "waiting_approval")
            .cloned();
        if let Some(k) = opt {
            break k;
        }
        if join_task.is_finished() {
            let res = join_task.await.unwrap();
            panic!("join_task finished before waiting_approval: {res:?}");
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for knock reveal"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    let pk_joiner = Ed25519PublicKey::from_hex(revealed.pk_joiner_hex.as_deref().unwrap()).unwrap();
    let joiner_kem_pub = HybridKemPublicKey::from_canonical_cbor(
        &hex::decode(revealed.joiner_kem_pub_cbor_hex.as_deref().unwrap()).unwrap(),
    )
    .unwrap();
    let device_pop = DeviceKeyPop {
        signature: Ed25519Signature(
            hex::decode(revealed.device_pop_sig_hex.as_deref().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    };
    let device_wrap = wrap_gmk(&gmk2, &joiner_kem_pub, &gid, 2, 2, &pk_joiner).unwrap();
    let add_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(device_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: pk_joiner,
            device_key_alg: SigAlg::Ed25519,
            device_ek: joiner_kem_pub,
            device_pop,
            is_host: false,
            device_wrap,
        })),
    }
    .sign(&new_owner)
    .unwrap();
    state.apply_entry(add_entry.clone(), None).unwrap();

    let mut updated_dir = dir2.clone();
    updated_dir.members.insert(
        pk_joiner,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "Phone".to_owned(),
        },
    );
    let signed_dir =
        SignedDirectorySnapshot::sign(&new_owner, gid, 2, 2, 1, &gmk2, &updated_dir).unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard
            .entries
            .get_mut(&gid.to_hex())
            .unwrap()
            .push(add_entry);
        guard
            .directories
            .insert(gid.to_hex(), signed_dir.to_canonical_cbor().unwrap());
        let k = guard.knocks.get_mut(&revealed.knock_id_hex).unwrap();
        k.state = "approved".to_owned();
        k.pen_slug = Some("rotpen".to_owned());
        k.pen_apex = Some("p.hogpen.network".to_owned());
        k.relay_urls = vec!["https://relay-door.example.test".to_owned()];
    }

    let join_json = join_task.await.unwrap();
    assert_eq!(join_json["status"], "approved");
    assert_eq!(join_json["synced"], true);

    let bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_rec = bob_store.get_pen(&gid).unwrap();
    assert_eq!(bob_rec.genesis_pk_owner, orig_owner.public_key());
    assert_eq!(bob_rec.pk_owner, new_owner.public_key());
    assert_eq!(bob_rec.owner_epoch, 2);
    assert_eq!(bob_rec.head_seq, 3);
    drop(bob_store);

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn member_door_after_rotate_owner_pins_genesis_and_syncs_after_owner_approval() {
    let tmp = make_temp_dir("member-rotated-e2e");
    let phone_dir = tmp.join("bob-phone");
    let legacy_phone_dir = tmp.join("bob-legacy");
    let reg_state = Arc::new(Mutex::new(DoorTestRegistryState::default()));
    let (reg_url, srv) = start_door_registry(Arc::clone(&reg_state)).await;

    let orig_owner = Ed25519SecretKey::generate().unwrap();
    let new_owner = Ed25519SecretKey::generate().unwrap();
    let sk_bob = Ed25519SecretKey::generate().unwrap();
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    let bob_ek = bob_kem.public_key().unwrap();

    let (gid, rec_bundle) = hogman_dag::GeneratedRecoveryBundle::generate_for_genesis(
        &orig_owner.public_key(),
        hogman_dag::WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let orig_owner_kem = HybridKemKeyPair::generate().unwrap();
    let orig_owner_ek = orig_owner_kem.public_key().unwrap();
    let new_owner_kem = HybridKemKeyPair::generate().unwrap();
    let new_owner_ek = new_owner_kem.public_key().unwrap();
    let new_owner_ek_hash = hogman_dag::compute_owner_ek_hash(&new_owner_ek).unwrap();
    let gmk1 = hogman_dag::Gmk::generate().unwrap();
    let gmk2 = hogman_dag::Gmk::generate().unwrap();

    let dir1 = hogman_dag::DirectorySnapshot {
        pen_name: "Rotated Member Pen".to_owned(),
        pen_slug: "rotmem".to_owned(),
        owner_ek: Some(orig_owner_ek.clone()),
        ..Default::default()
    };
    let owner_wrap1 =
        wrap_gmk(&gmk1, &orig_owner_ek, &gid, 1, 1, &orig_owner.public_key()).unwrap();
    let rec_wrap1 = wrap_gmk(
        &gmk1,
        &rec_bundle.ek_recovery,
        &gid,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 1,
        prev_hash: hogman_dag::EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: orig_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(owner_wrap1.wrap_alg),
        op: LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
            pk_owner: orig_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: orig_owner.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: orig_owner_ek.clone(),
            initial_device_pop: sign_device_pop(&orig_owner, &gid, &orig_owner_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: owner_wrap1,
            recovery_wrap: rec_wrap1,
            key_commit: hogman_dag::compute_key_commit(&gid, 1, 1, &gmk1),
            directory: hogman_dag::encrypt_directory(
                &gmk1,
                &gid,
                1,
                1,
                1,
                &orig_owner.public_key(),
                &dir1,
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: hogman_dag::WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                gid,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: Some(hogman_dag::compute_owner_ek_hash(&orig_owner_ek).unwrap()),
        })),
    }
    .sign(&orig_owner)
    .unwrap();
    let genesis_hash = genesis.entry_hash().unwrap();

    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let bob_wrap = wrap_gmk(&gmk1, &bob_ek, &gid, 1, 1, &sk_bob.public_key()).unwrap();
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: orig_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(bob_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: sk_bob.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek.clone(),
            device_pop: sign_device_pop(&sk_bob, &gid, &bob_ek).unwrap(),
            is_host: false,
            device_wrap: bob_wrap,
        })),
    }
    .sign(&orig_owner)
    .unwrap();
    state.apply_entry(add_bob.clone(), None).unwrap();

    let mut dir2 = hogman_dag::DirectorySnapshot {
        pen_name: "Rotated Member Pen".to_owned(),
        pen_slug: "rotmem".to_owned(),
        owner_ek: Some(new_owner_ek.clone()),
        ..Default::default()
    };
    dir2.members.insert(
        sk_bob.public_key(),
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "Laptop".to_owned(),
        },
    );
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 3,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(hogman_dag::WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(hogman_dag::RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: new_owner.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 2,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: hogman_dag::compute_key_commit(&gid, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec_bundle.ek_recovery,
                &gid,
                2,
                2,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: hogman_dag::encrypt_directory(
                &gmk2,
                &gid,
                2,
                2,
                2,
                &new_owner.public_key(),
                &dir2,
            )
            .unwrap(),
            ns1_rotate_sig: hogman_dag::sign_acme_owner_rotate(
                &rec_bundle.sk_recovery,
                &gid,
                2,
                &new_owner.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec_bundle.sk_recovery,
                gid,
                2,
                1,
                state.head_seq(),
                *state.head_hash().as_bytes(),
                unix_now_secs() - 30,
            )
            .unwrap(),
            owner_ek_hash: Some(new_owner_ek_hash),
        })),
    }
    .sign(&rec_bundle.sk_recovery)
    .unwrap();
    state.apply_entry(rotate_entry.clone(), None).unwrap();
    assert_eq!(state.owner_epoch(), 2);
    assert_eq!(state.pk_owner(), new_owner.public_key());
    assert_eq!(state.genesis_pk_owner(), orig_owner.public_key());

    // Member opens a v0.2.4 door carrying key 13 (genesis_pk_owner: Some(epoch-1 pk)).
    let door_kem = HybridKemKeyPair::generate().unwrap();
    let window_id: [u8; 16] = random_bytes().unwrap();
    let open_payload = OpenDoorPayload {
        group_id: gid,
        owner_epoch: 2,
        window_id,
        opener_kind: DoorOpenerKind::Member,
        opener_pubkey: sk_bob.public_key(),
        opener_device_pubkey: sk_bob.public_key(),
        door_kem_pk: door_kem.public_key().unwrap(),
        opened_at_unix: unix_now_secs(),
        max_duration_secs: Some(300),
        nonce: random_bytes().unwrap(),
        genesis_hash,
        pk_owner: new_owner.public_key(),
        owner_ek_hash: new_owner_ek_hash,
        genesis_pk_owner: Some(orig_owner.public_key()),
    };
    let sig = sign_open_door(&open_payload, &sk_bob).unwrap();
    let door_code = "qrst2345";
    let n_opener: [u8; 32] = random_bytes().unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard.entries.insert(
            gid.to_hex(),
            vec![genesis.clone(), add_bob.clone(), rotate_entry.clone()],
        );
        guard.doors_by_code.insert(
            door_code.to_owned(),
            DoorRecord {
                group_id: gid,
                window_id,
                open_payload_cbor_hex: hex::encode(open_payload.to_canonical_cbor().unwrap()),
                opener_sig_hex: hex::encode(sig.as_bytes()),
                hard_expires_at_unix: Some(unix_now_secs() + 300),
            },
        );
        guard.auto_challenge_nonce = Some(n_opener);
    }

    let reg_url_join = reg_url.clone();
    let phone_dir_join = phone_dir.clone();
    let join_task = tokio::spawn(async move {
        run_hogman_json(
            &phone_dir_join,
            &[
                "--allow-insecure-http",
                "--json",
                "join",
                door_code,
                "--device-name",
                "Phone",
                "--registry",
                &reg_url_join,
                "--no-service",
                "--no-browser-setup",
            ],
        )
        .await
    });

    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    let revealed = loop {
        let opt = reg_state
            .lock()
            .unwrap()
            .knocks
            .values()
            .find(|k| k.state == "waiting_approval")
            .cloned();
        if let Some(k) = opt {
            break k;
        }
        if join_task.is_finished() {
            let res = join_task.await.unwrap();
            panic!("join_task finished before waiting_approval: {res:?}");
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for knock reveal"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };

    let pk_phone = Ed25519PublicKey::from_hex(revealed.pk_joiner_hex.as_deref().unwrap()).unwrap();
    let phone_kem_pub = HybridKemPublicKey::from_canonical_cbor(
        &hex::decode(revealed.joiner_kem_pub_cbor_hex.as_deref().unwrap()).unwrap(),
    )
    .unwrap();
    let device_pop = DeviceKeyPop {
        signature: Ed25519Signature(
            hex::decode(revealed.device_pop_sig_hex.as_deref().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    };
    let inv_id_hex = "11".repeat(16);
    {
        let mut guard = reg_state.lock().unwrap();
        let k = guard.knocks.get_mut(&revealed.knock_id_hex).unwrap();
        k.state = "pending_owner_approval".to_owned();
        k.pen_slug = Some("rotmem".to_owned());
        k.pen_apex = Some("p.hogpen.network".to_owned());
        k.relay_urls = vec!["https://relay-rotmem.example.test".to_owned()];
        k.invite_id_hex = Some(inv_id_hex.clone());
    }

    let join_json = join_task.await.unwrap();
    assert_eq!(join_json["status"], "pending_owner_approval");
    assert_eq!(join_json["synced"], false);

    // Joiner pinned true epoch-1 genesis_pk_owner even BEFORE owner approval, while keeping
    // unverified active owner state anchored at epoch 1 until `hogman sync` verifies Layer-0.
    {
        let phone_store = ClientStore::open(phone_dir.clone()).unwrap();
        let phone_rec = phone_store.get_pen(&gid).unwrap();
        assert_eq!(phone_rec.genesis_pk_owner, orig_owner.public_key());
        assert_eq!(phone_rec.pk_owner, orig_owner.public_key());
        assert_eq!(phone_rec.owner_epoch, 1);
    }

    // Owner approves bob's new phone on epoch 2 and publishes updated directory.
    let device_wrap = wrap_gmk(&gmk2, &phone_kem_pub, &gid, 2, 2, &pk_phone).unwrap();
    let add_phone = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(device_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: pk_phone,
            device_key_alg: SigAlg::Ed25519,
            device_ek: phone_kem_pub,
            device_pop,
            is_host: false,
            device_wrap,
        })),
    }
    .sign(&new_owner)
    .unwrap();
    state.apply_entry(add_phone.clone(), None).unwrap();
    let mut updated_dir = dir2.clone();
    updated_dir.members.insert(
        pk_phone,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "Phone".to_owned(),
        },
    );
    let signed_dir =
        SignedDirectorySnapshot::sign(&new_owner, gid, 2, 2, 1, &gmk2, &updated_dir).unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard
            .entries
            .get_mut(&gid.to_hex())
            .unwrap()
            .push(add_phone);
        guard
            .directories
            .insert(gid.to_hex(), signed_dir.to_canonical_cbor().unwrap());
    }

    // Joiner syncs cleanly after owner approval!
    let (ok, stdout, stderr) = run_hogman(
        &phone_dir,
        &["--allow-insecure-http", "sync", "--pen", "rotmem"],
    )
    .await;
    assert!(ok, "sync failed: stdout={stdout} stderr={stderr}");
    {
        let phone_store = ClientStore::open(phone_dir.clone()).unwrap();
        let phone_rec = phone_store.get_pen(&gid).unwrap();
        assert_eq!(phone_rec.genesis_pk_owner, orig_owner.public_key());
        assert_eq!(phone_rec.pk_owner, new_owner.public_key());
        assert_eq!(phone_rec.owner_epoch, 2);
        assert_eq!(phone_rec.head_seq, 4);
    }

    // Negative test: legacy v0.2.3 epoch-2 member-opened door without key 13 MUST fail closed.
    let legacy_door_code = "uvwx6789";
    let legacy_window_id: [u8; 16] = random_bytes().unwrap();
    let legacy_payload = OpenDoorPayload {
        window_id: legacy_window_id,
        genesis_pk_owner: None,
        ..open_payload
    };
    let legacy_sig = sign_open_door(&legacy_payload, &sk_bob).unwrap();
    {
        let mut guard = reg_state.lock().unwrap();
        guard.doors_by_code.insert(
            legacy_door_code.to_owned(),
            DoorRecord {
                group_id: gid,
                window_id: legacy_window_id,
                open_payload_cbor_hex: hex::encode(legacy_payload.to_canonical_cbor().unwrap()),
                opener_sig_hex: hex::encode(legacy_sig.as_bytes()),
                hard_expires_at_unix: Some(unix_now_secs() + 300),
            },
        );
    }
    let reg_url_legacy = reg_url.clone();
    let legacy_dir_join = legacy_phone_dir.clone();
    let legacy_task = tokio::spawn(async move {
        run_hogman(
            &legacy_dir_join,
            &[
                "--allow-insecure-http",
                "join",
                legacy_door_code,
                "--device-name",
                "LegacyPhone",
                "--registry",
                &reg_url_legacy,
                "--no-service",
                "--no-browser-setup",
            ],
        )
        .await
    });
    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    let legacy_revealed = loop {
        let opt = reg_state
            .lock()
            .unwrap()
            .knocks
            .values()
            .find(|k| k.knock_id_hex != revealed.knock_id_hex && k.state == "waiting_approval")
            .cloned();
        if let Some(k) = opt {
            break k;
        }
        if legacy_task.is_finished() {
            let res = legacy_task.await.unwrap();
            panic!("legacy_task finished early: {res:?}");
        }
        assert!(tokio::time::Instant::now() < wait_deadline);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    {
        let mut guard = reg_state.lock().unwrap();
        let k = guard.knocks.get_mut(&legacy_revealed.knock_id_hex).unwrap();
        k.state = "pending_owner_approval".to_owned();
        k.pen_slug = Some("rotmem".to_owned());
        k.pen_apex = Some("p.hogpen.network".to_owned());
    }
    let (legacy_ok, _, legacy_stderr) = legacy_task.await.unwrap();
    assert!(
        !legacy_ok,
        "legacy epoch-2 member door without key 13 must fail closed"
    );
    assert!(
        legacy_stderr.contains("genesis_pk_owner") && legacy_stderr.contains("v0.2.4"),
        "expected clear v0.2.4 genesis_pk_owner error, got: {legacy_stderr}"
    );
    let legacy_store = ClientStore::open(legacy_phone_dir.clone()).unwrap();
    assert!(legacy_store.get_pen(&gid).is_none());

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}
