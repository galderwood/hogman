#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, CheckpointBlob, DirectorySnapshot, Ed25519SecretKey,
    EmitCheckpointOp, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair,
    InviteId, InviteSecret, InviteSubmission, LogOp, RevocationAck, RevocationAckBody,
    RevokeDeviceOp, RotateOwnerOp, RotateRecoveryKeyOp, SigAlg, SignedLogEntry, UnsignedLogEntry,
    WrapAlg, WrapBlobKey, WrappedGmk, compute_key_commit, encrypt_directory, sign_device_pop,
    unwrap_gmk, wrap_gmk,
};
use hogman_registry::api::{
    AppendEntryRequest, CommitResponse, CreatePenRequest, HEADER_NONCE, HEADER_PUBKEY,
    HEADER_SIGNATURE, HEADER_SUBMIT_TOKEN, HEADER_TIMESTAMP, PublicApiState, RegisterInviteRequest,
    build_public_router, sign_request_auth,
};
use hogman_registry::relay_sync::RelaySyncService;
use hogman_registry::store::{
    PenEntriesSnapshot, PendingInviteView, RegistryStore, StoreConfig, WrapUpload, WritePriority,
};
use hogman_registry::{PlanTier, ROLLBACK_RETENTION_SECS};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

struct TestDevice {
    sk: Ed25519SecretKey,
    kem: HybridKemKeyPair,
    is_host: bool,
}

impl TestDevice {
    fn generate(is_host: bool) -> Self {
        Self {
            sk: Ed25519SecretKey::generate().unwrap(),
            kem: HybridKemKeyPair::generate().unwrap(),
            is_host,
        }
    }

    fn pk(&self) -> hogman_dag::Ed25519PublicKey {
        self.sk.public_key()
    }
}

struct PenFixture {
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    recovery: GeneratedRecoveryBundle,
    dev1: TestDevice,
    gmk: Gmk,
    state: AuthorityState,
    genesis: SignedLogEntry,
}

impl PenFixture {
    fn new(group_id: GroupId) -> Self {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let recovery = GeneratedRecoveryBundle::generate(&group_id, 1, WrapAlg::X25519MlKem768)
            .unwrap();
        let dev1 = TestDevice::generate(true);
        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);

        let dev1_ek = dev1.kem.public_key().unwrap();
        let dev1_pop = sign_device_pop(&dev1.sk, &group_id, &dev1_ek).unwrap();
        let dev1_wrap = wrap_gmk(&gmk, &dev1_ek, &group_id, 1, 1, &dev1.pk()).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &recovery.ek_recovery,
            &group_id,
            1,
            1,
            &recovery.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &gmk,
            &group_id,
            1,
            1,
            1,
            &sk_owner.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();

        let genesis = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: recovery.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: recovery.ek_recovery.clone(),
                enc_dk_recovery: recovery.enc_dk_recovery.clone(),
                initial_device_pubkey: dev1.pk(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev1_ek,
                initial_device_pop: dev1_pop,
                initial_device_is_host: dev1.is_host,
                initial_device_wrap: dev1_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        Self {
            group_id,
            sk_owner,
            recovery,
            dev1,
            gmk,
            state,
            genesis,
        }
    }

    fn sign_add_device(&self, dev: &TestDevice, seq: u64, prev_hash: EntryHash) -> SignedLogEntry {
        let ek = dev.kem.public_key().unwrap();
        let pop = sign_device_pop(&dev.sk, &self.group_id, &ek).unwrap();
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &dev.pk(),
        )
        .unwrap();

        UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: self.group_id,
            seq,
            prev_hash,
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev.pk(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: dev.is_host,
                device_wrap: wrap,
            })),
        }
        .sign(&self.sk_owner)
        .unwrap()
    }

    fn sign_revoke_device(
        &self,
        target: &TestDevice,
        seq: u64,
        prev_hash: EntryHash,
        new_gmk: &Gmk,
        new_gmk_epoch: u64,
    ) -> SignedLogEntry {
        let key_commit = compute_key_commit(
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            new_gmk,
        );
        let rec_wrap = wrap_gmk(
            new_gmk,
            &self.recovery.ek_recovery,
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            &self.recovery.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            new_gmk,
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            seq,
            &self.sk_owner.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();

        UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: self.group_id,
            seq,
            prev_hash,
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: target.pk(),
                gmk_epoch: new_gmk_epoch,
                key_commit,
                recovery_wrap: rec_wrap,
                directory: dir,
            })),
        }
        .sign(&self.sk_owner)
        .unwrap()
    }

    fn sign_checkpoint(&self) -> (SignedLogEntry, CheckpointBlob) {
        let blob = self.state.build_checkpoint_blob().unwrap();
        let blob_hash = blob.blob_hash().unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob_hash,
            }),
        }
        .sign(&self.sk_owner)
        .unwrap();
        (entry, blob)
    }
}

struct LoopbackClient {
    addr: std::net::SocketAddr,
    nonce_seq: AtomicI64,
}

impl LoopbackClient {
    fn new(addr: std::net::SocketAddr) -> Self {
        Self {
            addr,
            nonce_seq: AtomicI64::new(1),
        }
    }

    fn next_nonce(&self) -> String {
        let n = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        format!("{n:032x}")
    }

    async fn request_authed(
        &self,
        sk: &Ed25519SecretKey,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        now_unix: i64,
    ) -> (StatusCode, Bytes) {
        let path_only = path_and_query
            .split('?')
            .next()
            .unwrap_or(path_and_query);
        let auth = sign_request_auth(
            sk,
            method.as_str(),
            path_only,
            &body,
            now_unix,
            self.next_nonce(),
        );
        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, self.addr.to_string())
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex);
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        let req = builder.body(Full::new(Bytes::from(body))).unwrap();
        self.send_raw(req).await
    }

    async fn send_raw(&self, req: Request<Full<Bytes>>) -> (StatusCode, Bytes) {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, bytes)
    }
}

async fn spawn_public_server(
    store: Arc<RegistryStore>,
    clock_now: Arc<AtomicI64>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let clock_clone = clock_now.clone();
    let state = PublicApiState::with_clock(
        store,
        relay_sync,
        Arc::new(move || clock_clone.load(Ordering::Relaxed)),
    );
    let router = build_public_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn linear_log_409_conflict_no_conflicting_store_and_owner_priority_lane() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let clock = Arc::new(AtomicI64::new(1_700_000_000));
    let (addr, server) = spawn_public_server(store.clone(), clock.clone()).await;
    let client = LoopbackClient::new(addr);
    let now = clock.load(Ordering::Relaxed);

    let mut fx = PenFixture::new(GroupId([0x11; 32]));
    let create_body = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(fx.genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (status, body) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            "/v2/pens",
            Some("application/json"),
            create_body,
            now,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let created: CommitResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(created.seq, 1);
    assert_eq!(created.plan_tier, PlanTier::Free);

    // Append honest seq = 2 (AddDevice dev2).
    let dev2 = TestDevice::generate(false);
    let dev3 = TestDevice::generate(false);
    let e2_a = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    let e2_conflict = fx.sign_add_device(&dev3, 2, fx.state.head_hash());
    let e4_gap = fx.sign_add_device(&dev3, 4, fx.state.head_hash());

    let path = format!("/v2/pens/{}/entries", fx.group_id.to_hex());
    let (st, resp_bytes) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e2_a.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{}", String::from_utf8_lossy(&resp_bytes));
    fx.state.apply_entry(e2_a, None).unwrap();
    assert_eq!(store.count_log_rows(fx.group_id).unwrap(), 2);

    // Submitting duplicate seq = 2 MUST return 409 Conflict with current head and NEVER store it!
    let (st_dup, body_dup) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e2_conflict.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);
    let conflict_json: serde_json::Value = serde_json::from_slice(&body_dup).unwrap();
    assert_eq!(conflict_json["expected_seq"], 3);
    assert_eq!(conflict_json["got_seq"], 2);
    assert_eq!(conflict_json["head_seq"], 2);
    assert_eq!(conflict_json["head_hash"], fx.state.head_hash().to_hex());
    assert_eq!(store.count_log_rows(fx.group_id).unwrap(), 2);

    // Gap seq = 4 also returns 409 Conflict without storing anything.
    let (st_gap, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e4_gap.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_gap, StatusCode::CONFLICT);
    assert_eq!(store.count_log_rows(fx.group_id).unwrap(), 2);

    // Pen must remain unfrozen and accept seq = 3 cleanly!
    let e3 = fx.sign_add_device(&dev3, 3, fx.state.head_hash());
    let (st3, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e3.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st3, StatusCode::CREATED);
    assert_eq!(store.count_log_rows(fx.group_id).unwrap(), 3);

    // Replay nonce rejection: sending exact same signed headers twice fails 401.
    let auth = sign_request_auth(
        &fx.sk_owner,
        "GET",
        &path,
        &[],
        now,
        "deadbeefdeadbeefdeadbeefdeadbeef",
    );
    let make_req = || {
        Request::builder()
            .method(Method::GET)
            .uri(&path)
            .header(header::HOST, addr.to_string())
            .header(HEADER_PUBKEY, auth.pubkey_hex.clone())
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex.clone())
            .header(HEADER_SIGNATURE, auth.signature_hex.clone())
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let (r1, _) = client.send_raw(make_req()).await;
    assert_eq!(r1, StatusCode::OK);
    let (r2, _) = client.send_raw(make_req()).await;
    assert_eq!(r2, StatusCode::UNAUTHORIZED);

    // Verify Owner Priority Write Lane jumps ahead of Standard writers!
    let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let initial_guard = store
        .acquire_write_lane(fx.group_id, WritePriority::OwnerOrRecovery)
        .await
        .unwrap();

    let s1 = store.clone();
    let o1 = order.clone();
    let gid = fx.group_id;
    let std_task = tokio::spawn(async move {
        let _g = s1.acquire_write_lane(gid, WritePriority::Standard).await.unwrap();
        o1.lock().unwrap().push("standard");
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    let s2 = store.clone();
    let o2 = order.clone();
    let owner_task = tokio::spawn(async move {
        let _g = s2
            .acquire_write_lane(gid, WritePriority::OwnerOrRecovery)
            .await
            .unwrap();
        o2.lock().unwrap().push("owner");
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    drop(initial_guard);
    owner_task.await.unwrap();
    std_task.await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["owner", "standard"]);

    server.abort();
}

#[tokio::test]
async fn retention_30d_rotate_owner_rollback_wrap_non_collision_and_sqlite_reload() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-reg-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db_path = tmp_dir.join("registry.sqlite");
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open(&db_path, cfg.clone()).unwrap());
    let base_t = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(base_t));
    let (addr, server) = spawn_public_server(store.clone(), clock.clone()).await;
    let client = LoopbackClient::new(addr);

    let mut fx = PenFixture::new(GroupId([0x22; 32]));
    let path_entries = format!("/v2/pens/{}/entries", fx.group_id.to_hex());

    // 1. Create pen (seq=1, owner_epoch=1, gmk_epoch=1)
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            "/v2/pens",
            Some("application/json"),
            serde_json::to_vec(&CreatePenRequest {
                entry_cbor_hex: hex::encode(fx.genesis.to_canonical_cbor().unwrap()),
                wraps: vec![],
            })
            .unwrap(),
            base_t,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Add honest device dev2 (seq=2)
    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e2.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            base_t + 10,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    fx.state.apply_entry(e2, None).unwrap();
    let hash_at_seq2 = fx.state.head_hash();

    // 3. Stolen owner laptop adds thief device (seq=3), emits Checkpoint compacting seq=2 (seq=4),
    //    and revokes honest dev2 (seq=5, gmk_epoch=2)!
    let thief_dev = TestDevice::generate(false);
    let e3 = fx.sign_add_device(&thief_dev, 3, fx.state.head_hash());
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e3.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            base_t + 20,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    fx.state.apply_entry(e3, None).unwrap();

    let (e4_cp, cp_blob) = fx.sign_checkpoint();
    let cp_hash = cp_blob.blob_hash().unwrap();
    let compact_ts = base_t + 100;
    clock.store(compact_ts, Ordering::Relaxed);
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e4_cp.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: Some(hex::encode(cp_blob.to_canonical_cbor().unwrap())),
                wraps: vec![],
            })
            .unwrap(),
            compact_ts,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    fx.state.apply_entry(e4_cp, Some(cp_blob.clone())).unwrap();

    // Verify out-of-line CheckpointBlob fetch works!
    let cp_url = format!(
        "/v2/pens/{}/checkpoints/{}",
        fx.group_id.to_hex(),
        cp_hash.to_hex()
    );
    let (st_cp, cp_bytes) = client
        .request_authed(&dev2.sk, Method::GET, &cp_url, None, vec![], compact_ts)
        .await;
    assert_eq!(st_cp, StatusCode::OK);
    let fetched_cp = CheckpointBlob::from_canonical_cbor(&cp_bytes).unwrap();
    assert_eq!(fetched_cp, cp_blob);

    // Thief revokes honest dev2 at seq=5, gmk_epoch=2.
    let thief_gmk = Gmk::generate().unwrap();
    let e5 = fx.sign_revoke_device(&dev2, 5, fx.state.head_hash(), &thief_gmk, 2);
    let thief_wrap = wrap_gmk(
        &thief_gmk,
        &thief_dev.kem.public_key().unwrap(),
        &fx.group_id,
        1,
        2,
        &thief_dev.pk(),
    )
    .unwrap();
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e5.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![WrapUpload {
                    owner_epoch: 1,
                    gmk_epoch: 2,
                    device_pubkey_hex: thief_dev.pk().to_hex(),
                    wrapped_gmk_cbor_hex: hex::encode(thief_wrap.to_canonical_cbor().unwrap()),
                }],
            })
            .unwrap(),
            compact_ts + 10,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    fx.state.apply_entry(e5, None).unwrap();

    // At EXACTLY 30 days after compaction, gc_expired MUST delete NOTHING (still within 30d)!
    let at_30d = compact_ts + ROLLBACK_RETENTION_SECS;
    let gc_30d = store.gc_expired(at_30d).unwrap();
    assert_eq!(gc_30d.log_entries_deleted, 0);
    assert_eq!(gc_30d.wrap_blobs_deleted, 0);
    assert_eq!(gc_30d.checkpoint_blobs_deleted, 0);

    // 4. Execute RotateOwner signed by pk_recovery rolling back to seq=2, revoking dev1 (stolen),
    //    rotating GMK to gmk_epoch = max_seen(2) + 1 = 3 under owner_epoch = 2!
    let rollback_ts = compact_ts + 200;
    clock.store(rollback_ts, Ordering::Relaxed);
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let restored_gmk = Gmk::generate().unwrap();
    let new_key_commit = compute_key_commit(&fx.group_id, 2, 3, &restored_gmk);
    let new_rec_wrap = wrap_gmk(
        &restored_gmk,
        &fx.recovery.ek_recovery,
        &fx.group_id,
        2,
        3,
        &fx.recovery.pk_recovery,
    )
    .unwrap();
    let new_dir = encrypt_directory(
        &restored_gmk,
        &fx.group_id,
        2,
        3,
        3,
        &fx.recovery.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let dev2_new_wrap = wrap_gmk(
        &restored_gmk,
        &dev2.kem.public_key().unwrap(),
        &fx.group_id,
        2,
        3,
        &dev2.pk(),
    )
    .unwrap();
    let dev2_wrap_cbor = dev2_new_wrap.to_canonical_cbor().unwrap();
    // Verify realistic ~1.15 KB post-quantum hybrid X25519 + ML-KEM-768 wrap size!
    assert!(
        (1100..=1300).contains(&dev2_wrap_cbor.len()),
        "unexpected wrap size {} bytes",
        dev2_wrap_cbor.len()
    );

    let mut revoked_set = BTreeSet::new();
    revoked_set.insert(fx.dev1.pk());
    let rotate_entry = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: hash_at_seq2,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.recovery.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: new_owner_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 2,
            revoked_device_pubkeys: revoked_set,
            gmk_epoch: 3,
            key_commit: new_key_commit,
            recovery_wrap: new_rec_wrap,
            directory: new_dir,
        })),
    }
    .sign(&fx.recovery.sk_recovery)
    .unwrap();

    // Non-recovery caller cannot submit RotateOwner -> 403 Forbidden.
    let (st_forbid, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(rotate_entry.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            rollback_ts,
        )
        .await;
    assert_eq!(st_forbid, StatusCode::FORBIDDEN);

    // Authenticated pk_recovery submits RotateOwner -> 201 Created!
    let (st_rot, rot_body) = client
        .request_authed(
            &fx.recovery.sk_recovery,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(rotate_entry.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![WrapUpload {
                    owner_epoch: 2,
                    gmk_epoch: 3,
                    device_pubkey_hex: dev2.pk().to_hex(),
                    wrapped_gmk_cbor_hex: hex::encode(&dev2_wrap_cbor),
                }],
            })
            .unwrap(),
            rollback_ts,
        )
        .await;
    assert_eq!(st_rot, StatusCode::CREATED, "{}", String::from_utf8_lossy(&rot_body));

    // 5. Restored honest dev2 fetches ONLY its own 1.15 KB wrap at (owner_epoch=2, gmk_epoch=3)
    //    and unwraps GMK verifying key_commit! Post-rollback WrapBlobKey never collided with epoch 1!
    let wrap_url = format!(
        "/v2/pens/{}/wraps/2/3/{}",
        fx.group_id.to_hex(),
        dev2.pk().to_hex()
    );
    let (st_wrap, fetched_wrap_cbor) = client
        .request_authed(&dev2.sk, Method::GET, &wrap_url, None, vec![], rollback_ts)
        .await;
    assert_eq!(st_wrap, StatusCode::OK);
    let parsed_wrap = WrappedGmk::from_canonical_cbor(&fetched_wrap_cbor).unwrap();
    let unwrapped = unwrap_gmk(
        &parsed_wrap,
        &dev2.kem,
        &fx.group_id,
        2,
        3,
        &dev2.pk(),
        &new_key_commit,
    )
    .unwrap();
    assert_eq!(unwrapped.as_bytes(), restored_gmk.as_bytes());

    // Revoked stolen dev1 and discarded thief_dev MUST get 403 Forbidden on /entries and /wraps!
    let (st_stolen, _) = client
        .request_authed(&fx.dev1.sk, Method::GET, &wrap_url, None, vec![], rollback_ts)
        .await;
    assert_eq!(st_stolen, StatusCode::FORBIDDEN);
    let (st_thief, _) = client
        .request_authed(&thief_dev.sk, Method::GET, &path_entries, None, vec![], rollback_ts)
        .await;
    assert_eq!(st_thief, StatusCode::FORBIDDEN);

    // Another active device (dev4) MUST NOT be able to fetch dev2's wrap -> 403 Forbidden!
    let dev4 = TestDevice::generate(false);
    let dev4_ek = dev4.kem.public_key().unwrap();
    let dev4_pop = sign_device_pop(&dev4.sk, &fx.group_id, &dev4_ek).unwrap();
    let dev4_wrap = wrap_gmk(&restored_gmk, &dev4_ek, &fx.group_id, 2, 3, &dev4.pk()).unwrap();
    let rot_hash = rotate_entry.entry_hash().unwrap();
    let add_dev4 = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: rot_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: dev4.pk(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: dev4_ek,
            device_pop: dev4_pop,
            is_host: false,
            device_wrap: dev4_wrap,
        })),
    }
    .sign(&new_owner_sk)
    .unwrap();
    let (st_d4, _) = client
        .request_authed(
            &new_owner_sk,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(add_dev4.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            rollback_ts,
        )
        .await;
    assert_eq!(st_d4, StatusCode::CREATED);

    let (st_other_wrap, _) = client
        .request_authed(&dev4.sk, Method::GET, &wrap_url, None, vec![], rollback_ts)
        .await;
    assert_eq!(st_other_wrap, StatusCode::FORBIDDEN);

    // 6. Test cold-start SQLite WAL reload BEFORE GC (replaying both epoch 1 and RotateOwner epoch 2!).
    server.abort();
    drop(store);
    let reloaded = Arc::new(RegistryStore::open(&db_path, cfg).unwrap());
    let snap = reloaded.get_active_entries(fx.group_id, 0).unwrap();
    assert_eq!(snap.head_seq, 4);
    assert_eq!(snap.owner_epoch, 2);
    assert_eq!(snap.gmk_epoch, 3);
    assert_eq!(snap.entries.len(), 4);
    assert!(
        reloaded
            .get_wrap_blob(WrapBlobKey::new(fx.group_id, 2, 3, dev2.pk()))
            .is_ok()
    );

    // 7. Advance past 30 days + 1 second from rollback_ts -> gc_expired deletes ONLY superseded
    //    rows (thief's seq 3..5, superseded epoch-1 wraps, thief's checkpoint) and NEVER spine ops!
    let after_30d = rollback_ts + ROLLBACK_RETENTION_SECS + 1;
    let gc_after = reloaded.gc_expired(after_30d).unwrap();
    assert_eq!(gc_after.log_entries_deleted, 3, "thief seq 3,4,5 deleted");
    assert!(gc_after.wrap_blobs_deleted >= 3, "superseded epoch-1 wraps deleted");
    assert_eq!(gc_after.checkpoint_blobs_deleted, 1, "superseded thief checkpoint deleted");

    // Active chain (Genesis spine + seq 2 + RotateOwner spine + seq 4) MUST remain intact!
    let snap_after_gc = reloaded.get_active_entries(fx.group_id, 0).unwrap();
    assert_eq!(snap_after_gc.entries.len(), 4);
    assert!(snap_after_gc.entries[0].is_spine);
    assert!(snap_after_gc.entries[2].is_spine);
    assert_eq!(reloaded.count_log_rows(fx.group_id).unwrap(), 4);

    // 8. Reconstructibility guard test on a fresh pen: compact seq=2 via Checkpoint, advance >30d,
    //    run gc_expired -> RotateOwner(rollback_to_seq = 2) MUST be rejected!
    let mut fx2 = PenFixture::new(GroupId([0x33; 32]));
    reloaded.create_pen(fx2.genesis.clone(), &[], base_t).unwrap();
    let d_extra = TestDevice::generate(false);
    let e2_x = fx2.sign_add_device(&d_extra, 2, fx2.state.head_hash());
    reloaded
        .append_entry(fx2.group_id, e2_x.clone(), None, &[], base_t + 10)
        .unwrap();
    fx2.state.apply_entry(e2_x, None).unwrap();
    let hash2_x = fx2.state.head_hash();

    let (cp_e3, cp_b3) = fx2.sign_checkpoint();
    reloaded
        .append_entry(fx2.group_id, cp_e3.clone(), Some(cp_b3.clone()), &[], base_t + 20)
        .unwrap();
    fx2.state.apply_entry(cp_e3, Some(cp_b3)).unwrap();

    // Advance > 30 days and GC compacted seq=2!
    let expired_t = base_t + 20 + ROLLBACK_RETENTION_SECS + 86_400;
    let gc2 = reloaded.gc_expired(expired_t).unwrap();
    assert_eq!(gc2.log_entries_deleted, 1, "compacted non-spine seq=2 GC'd");

    // Attempt RotateOwner rolling back to GC'd seq=2 -> MUST fail closed!
    let gmk_fail = Gmk::generate().unwrap();
    let kc_fail = compute_key_commit(&fx2.group_id, 2, 2, &gmk_fail);
    let rw_fail = wrap_gmk(
        &gmk_fail,
        &fx2.recovery.ek_recovery,
        &fx2.group_id,
        2,
        2,
        &fx2.recovery.pk_recovery,
    )
    .unwrap();
    let dir_fail = encrypt_directory(
        &gmk_fail,
        &fx2.group_id,
        2,
        2,
        3,
        &fx2.recovery.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let bad_rot = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx2.group_id,
        seq: 3,
        prev_hash: hash2_x,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx2.recovery.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: Ed25519SecretKey::generate().unwrap().public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 2,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc_fail,
            recovery_wrap: rw_fail,
            directory: dir_fail,
        })),
    }
    .sign(&fx2.recovery.sk_recovery)
    .unwrap();
    assert!(
        reloaded
            .append_entry(fx2.group_id, bad_rot, None, &[], expired_t)
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn revocation_ack_overwrite_two_step_invite_and_live_sse_watch() {
    let cfg = StoreConfig::new(vec![
        "https://relay-a.example".to_owned(),
        "https://relay-b.example".to_owned(),
    ])
    .unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(now));
    let (addr, server) = spawn_public_server(store.clone(), clock.clone()).await;
    let client = LoopbackClient::new(addr);

    let mut fx = PenFixture::new(GroupId([0x44; 32]));
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            "/v2/pens",
            Some("application/json"),
            serde_json::to_vec(&CreatePenRequest {
                entry_cbor_hex: hex::encode(fx.genesis.to_canonical_cbor().unwrap()),
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 1. Overwritten RevocationAck per (group_id, host_pubkey) outside the log.
    let ack_url = format!("/v2/pens/{}/revocation-ack", fx.group_id.to_hex());
    let ack1 = RevocationAckBody {
        group_id: fx.group_id,
        host_pubkey: fx.dev1.pk(),
        owner_epoch: 1,
        acked_seq: 1,
        acked_entry_hash: fx.state.head_hash(),
        timestamp_unix: now as u64,
    }
    .sign(&fx.dev1.sk)
    .unwrap();
    let (st, _) = client
        .request_authed(
            &fx.dev1.sk,
            Method::PUT,
            &ack_url,
            Some("application/cbor"),
            ack1.to_canonical_cbor().unwrap(),
            now,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Add device seq=2 so host can overwrite ack at seq=2.
    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    let path_entries = format!("/v2/pens/{}/entries", fx.group_id.to_hex());
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e2.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    fx.state.apply_entry(e2, None).unwrap();

    let ack2 = RevocationAckBody {
        group_id: fx.group_id,
        host_pubkey: fx.dev1.pk(),
        owner_epoch: 1,
        acked_seq: 2,
        acked_entry_hash: fx.state.head_hash(),
        timestamp_unix: (now + 5) as u64,
    }
    .sign(&fx.dev1.sk)
    .unwrap();
    let (st, _) = client
        .request_authed(
            &fx.dev1.sk,
            Method::PUT,
            &ack_url,
            Some("application/cbor"),
            ack2.to_canonical_cbor().unwrap(),
            now,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Verify only 1 overwritten row exists, log_entries wasn't polluted, and stale ack1 is rejected!
    let acks = store.list_revocation_acks(fx.group_id).unwrap();
    assert_eq!(acks.len(), 1);
    let decoded_ack =
        RevocationAck::from_canonical_cbor(&hex::decode(&acks[0].ack_cbor_hex).unwrap()).unwrap();
    assert_eq!(decoded_ack.body.acked_seq, 2);
    assert_eq!(store.count_log_rows(fx.group_id).unwrap(), 2);

    let (st_stale, _) = client
        .request_authed(
            &fx.dev1.sk,
            Method::PUT,
            &ack_url,
            Some("application/cbor"),
            ack1.to_canonical_cbor().unwrap(),
            now,
        )
        .await;
    assert_eq!(st_stale, StatusCode::CONFLICT);

    // 2. Domain-separated 2-step invite (submit_token auth; registry never sees bind_key!).
    let invite_secret = InviteSecret::generate().unwrap();
    let invite_id = InviteId::generate().unwrap();
    let submit_token = invite_secret.submit_token();
    let submit_token_hash = submit_token.hash();
    let bind_key = invite_secret.bind_key();

    let invites_url = format!("/v2/pens/{}/invites", fx.group_id.to_hex());
    let (st_reg, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &invites_url,
            Some("application/json"),
            serde_json::to_vec(&RegisterInviteRequest {
                invite_id: hex::encode(invite_id.as_bytes()),
                submit_token_hash: hex::encode(submit_token_hash.as_bytes()),
                ttl_secs: 600,
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_reg, StatusCode::CREATED);

    let invitee = TestDevice::generate(false);
    let submission = InviteSubmission::create(
        &invite_secret,
        fx.group_id,
        invite_id,
        &invitee.sk,
        SigAlg::Ed25519,
        invitee.kem.public_key().unwrap(),
    )
    .unwrap();
    let sub_cbor = submission.to_canonical_cbor().unwrap();
    let submit_url = format!(
        "/v2/pens/{}/invites/{}/submit",
        fx.group_id.to_hex(),
        hex::encode(invite_id.as_bytes())
    );

    // Wrong submit_token MUST fail 401!
    let wrong_tok_req = Request::builder()
        .method(Method::POST)
        .uri(&submit_url)
        .header(header::HOST, addr.to_string())
        .header(header::CONTENT_TYPE, "application/cbor")
        .header(HEADER_SUBMIT_TOKEN, hex::encode([0xFFu8; 32]))
        .body(Full::new(Bytes::from(sub_cbor.clone())))
        .unwrap();
    let (st_bad_tok, _) = client.send_raw(wrong_tok_req).await;
    assert_eq!(st_bad_tok, StatusCode::UNAUTHORIZED);

    // Correct submit_token succeeds 200; duplicate submission rejected 409!
    let good_tok_req = || {
        Request::builder()
            .method(Method::POST)
            .uri(&submit_url)
            .header(header::HOST, addr.to_string())
            .header(header::CONTENT_TYPE, "application/cbor")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", hex::encode(submit_token.as_bytes())),
            )
            .body(Full::new(Bytes::from(sub_cbor.clone())))
            .unwrap()
    };
    let (st_sub, _) = client.send_raw(good_tok_req()).await;
    assert_eq!(st_sub, StatusCode::OK);
    let (st_dup_sub, _) = client.send_raw(good_tok_req()).await;
    assert_eq!(st_dup_sub, StatusCode::CONFLICT);

    // Owner retrieves Step-2 submission and locally verifies bind_mac with bind_key!
    let get_inv_url = format!(
        "/v2/pens/{}/invites/{}",
        fx.group_id.to_hex(),
        hex::encode(invite_id.as_bytes())
    );
    let (st_get_inv, inv_body) = client
        .request_authed(&fx.sk_owner, Method::GET, &get_inv_url, None, vec![], now)
        .await;
    assert_eq!(st_get_inv, StatusCode::OK);
    let inv_view: PendingInviteView = serde_json::from_slice(&inv_body).unwrap();
    assert!(inv_view.submitted);
    let fetched_sub = InviteSubmission::from_canonical_cbor(
        &hex::decode(inv_view.submission_cbor_hex.unwrap()).unwrap(),
    )
    .unwrap();
    fetched_sub
        .verify(&bind_key, &fx.group_id, &invite_id)
        .unwrap();

    // 3. Live SSE watch stream pushes committed seq=3 in <1s!
    let watch_path = format!("/v2/pens/{}/watch", fx.group_id.to_hex());
    let watch_uri = format!("{watch_path}?since_seq=2");
    let auth = sign_request_auth(
        &fx.dev1.sk,
        "GET",
        &watch_path,
        &[],
        now,
        client.next_nonce(),
    );
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let watch_req = Request::builder()
        .method(Method::GET)
        .uri(&watch_uri)
        .header(header::HOST, addr.to_string())
        .header(HEADER_PUBKEY, auth.pubkey_hex)
        .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
        .header(HEADER_NONCE, auth.nonce_hex)
        .header(HEADER_SIGNATURE, auth.signature_hex)
        .body(Body::empty())
        .unwrap();
    let mut watch_resp = sender.send_request(watch_req).await.unwrap();
    assert_eq!(watch_resp.status(), StatusCode::OK);
    assert_eq!(
        watch_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );

    // Commit seq=3 while watch stream is open!
    let e3 = fx.sign_add_device(&invitee, 3, fx.state.head_hash());
    let t0 = std::time::Instant::now();
    let (st3, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &path_entries,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e3.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st3, StatusCode::CREATED);

    let frame = tokio::time::timeout(Duration::from_secs(1), watch_resp.body_mut().frame())
        .await
        .expect("SSE event must arrive in <1s")
        .unwrap()
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(1));
    let text = String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap();
    assert!(text.contains("event: log_entry"), "got SSE chunk: {text}");
    assert!(text.contains("\"seq\":3"), "got SSE chunk: {text}");

    // Verify Free pen GET /entries returns strictly 1 pinned relay URL!
    let (st_get, get_bytes) = client
        .request_authed(&dev2.sk, Method::GET, &path_entries, None, vec![], now)
        .await;
    assert_eq!(st_get, StatusCode::OK);
    let snap: PenEntriesSnapshot = serde_json::from_slice(&get_bytes).unwrap();
    assert_eq!(snap.plan_tier, PlanTier::Free);
    assert_eq!(snap.allowed_relay_urls, vec![snap.pinned_relay_url]);

    server.abort();
}

#[tokio::test]
async fn rotate_recovery_key_spine_survives_checkpoint_compaction_and_30d_gc() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let base_t = 1_700_000_000_i64;

    let mut fx = PenFixture::new(GroupId([0x77; 32]));
    store.create_pen(fx.genesis.clone(), &[], base_t).unwrap();

    // seq=2: AddDevice (non-spine)
    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    store
        .append_entry(fx.group_id, e2.clone(), None, &[], base_t + 10)
        .unwrap();
    fx.state.apply_entry(e2, None).unwrap();

    // seq=3: RotateRecoveryKey (co-signed by pk_owner + pk_recovery; spine op!)
    let rec2 =
        GeneratedRecoveryBundle::generate(&fx.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 1, 2, &gmk2);
    let rw2 = wrap_gmk(
        &gmk2,
        &rec2.ek_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        2,
        3,
        &fx.sk_owner.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let e3_rot_rec = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.sk_owner.public_key(),
        co_signer: Some(fx.recovery.pk_recovery),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
            new_recovery_epoch: 2,
            pk_recovery_new: rec2.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: rec2.ek_recovery.clone(),
            enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rw2,
            directory: dir2,
        })),
    }
    .co_sign(&fx.sk_owner, &fx.recovery.sk_recovery)
    .unwrap();

    let w_dev1 = wrap_gmk(
        &gmk2,
        &fx.dev1.kem.public_key().unwrap(),
        &fx.group_id,
        1,
        2,
        &fx.dev1.pk(),
    )
    .unwrap();
    let w_dev2 = wrap_gmk(
        &gmk2,
        &dev2.kem.public_key().unwrap(),
        &fx.group_id,
        1,
        2,
        &dev2.pk(),
    )
    .unwrap();
    store
        .append_entry(
            fx.group_id,
            e3_rot_rec.clone(),
            None,
            &[
                WrapUpload {
                    owner_epoch: 1,
                    gmk_epoch: 2,
                    device_pubkey_hex: fx.dev1.pk().to_hex(),
                    wrapped_gmk_cbor_hex: hex::encode(w_dev1.to_canonical_cbor().unwrap()),
                },
                WrapUpload {
                    owner_epoch: 1,
                    gmk_epoch: 2,
                    device_pubkey_hex: dev2.pk().to_hex(),
                    wrapped_gmk_cbor_hex: hex::encode(w_dev2.to_canonical_cbor().unwrap()),
                },
            ],
            base_t + 20,
        )
        .unwrap();
    fx.state.apply_entry(e3_rot_rec, None).unwrap();

    // seq=4: EmitCheckpoint compacts non-spine seq=2 ONLY; Genesis (seq=1) + RotateRecoveryKey (seq=3) remain spine!
    let (e4_cp, cp_blob) = fx.sign_checkpoint();
    store
        .append_entry(
            fx.group_id,
            e4_cp.clone(),
            Some(cp_blob.clone()),
            &[],
            base_t + 30,
        )
        .unwrap();
    fx.state.apply_entry(e4_cp, Some(cp_blob)).unwrap();

    // Advance 31 days and GC: seq=2 (non-spine compacted) deleted, Genesis (seq=1) & RotateRecoveryKey (seq=3) preserved forever!
    let gc = store
        .gc_expired(base_t + 30 + ROLLBACK_RETENTION_SECS + 86_400)
        .unwrap();
    assert_eq!(gc.log_entries_deleted, 1);
    assert_eq!(gc.wrap_blobs_deleted, 2); // old gmk_epoch=1 wraps deleted

    let active = store.get_active_entries(fx.group_id, 0).unwrap();
    let seqs: Vec<u64> = active.entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![1, 3, 4]);
    assert!(active.entries[0].is_spine);
    assert!(active.entries[1].is_spine);
    assert!(!active.entries[2].is_spine);
}
