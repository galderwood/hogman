#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, CertGrantScope, CheckpointBlob, DirectorySnapshot,
    DnsScopeCommit, Ed25519SecretKey, EmitCheckpointOp, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, GrantId, GrantSubPenAdminOp, GroupId, HybridKemKeyPair, InviteId, InviteSecret,
    InviteSubmission, InviteSubmissionMeta, IssueCertGrantOp, LogOp, RevocationAck,
    RevocationAckBody, RevokeDeviceOp,
    RotateOwnerOp, RotateRecoveryKeyOp, ShareDefinition, SigAlg, SignedDirectorySnapshot,
    SignedLogEntry, SubPenAddMemberOp, SubPenId, UnsignedLogEntry, WrapAlg, WrapBlobKey,
    WrappedGmk, compute_key_commit, encrypt_directory, sign_acme_owner_rotate,
    sign_acme_recovery_rotate, sign_acme_subpen_delegation, sign_acme_subpen_grant,
    sign_device_pop, unwrap_gmk, wrap_gmk,
};
use hogman_registry::api::{
    AppendEntryRequest, CommitResponse, CreatePenRequest, HEADER_NONCE, HEADER_PUBKEY,
    HEADER_SIGNATURE, HEADER_SUBMIT_TOKEN, HEADER_TIMESTAMP, MAX_DIRECTORY_BODY_BYTES,
    PublicApiConfig, PublicApiState, RegisterInviteRequest, build_public_router, sign_request_auth,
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
    fn new() -> Self {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, recovery) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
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
        let authority = self.addr.to_string();
        let auth = sign_request_auth(
            sk,
            &authority,
            method.as_str(),
            path_and_query,
            &body,
            now_unix,
            self.next_nonce(),
        );
        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, authority)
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

    let mut fx = PenFixture::new();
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
    fx.state.apply_entry(e2_a.clone(), None).unwrap();
    assert_eq!(store.count_log_rows(fx.group_id).unwrap(), 2);

    // Re-submitting identical seq = 2 MUST return 409 Conflict with current head and NEVER store it or freeze!
    let (st_dup, body_dup) = client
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
        &addr.to_string(),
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

    let mut fx = PenFixture::new();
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
    let ns1_rotate_sig = sign_acme_owner_rotate(
        &fx.recovery.sk_recovery,
        &fx.group_id,
        2,
        &new_owner_sk.public_key(),
    );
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
            ns1_rotate_sig,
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
    let mut fx2 = PenFixture::new();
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
    let pk_owner_new_fail = Ed25519SecretKey::generate().unwrap().public_key();
    let ns1_rotate_sig_fail =
        sign_acme_owner_rotate(&fx2.recovery.sk_recovery, &fx2.group_id, 2, &pk_owner_new_fail);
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
            pk_owner_new: pk_owner_new_fail,
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 2,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc_fail,
            recovery_wrap: rw_fail,
            directory: dir_fail,
            ns1_rotate_sig: ns1_rotate_sig_fail,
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

    let mut fx = PenFixture::new();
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
                fetch_token_hash_hex: None,
                enc_bundle_cbor_hex: None,
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_reg, StatusCode::CREATED);

    let invitee = TestDevice::generate(false);
    let genesis_hash = fx.state.genesis_hash();
    let pk_owner = fx.sk_owner.public_key();
    let meta = InviteSubmissionMeta::new("invitee1", "Laptop", false).unwrap();
    let submission = InviteSubmission::create(
        &invite_secret,
        fx.group_id,
        genesis_hash,
        pk_owner,
        invite_id,
        &invitee.sk,
        SigAlg::Ed25519,
        invitee.kem.public_key().unwrap(),
        &meta,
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
        .verify(&bind_key, &fx.group_id, &genesis_hash, &pk_owner, &invite_id)
        .unwrap();

    // 3. Live SSE watch stream pushes committed seq=3 in <1s!
    let watch_path = format!("/v2/pens/{}/watch", fx.group_id.to_hex());
    let watch_uri = format!("{watch_path}?since_seq=2");
    let auth = sign_request_auth(
        &fx.dev1.sk,
        &addr.to_string(),
        "GET",
        &watch_uri,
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

    let mut fx = PenFixture::new();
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
    let (ns1_rec_owner_sig, ns1_rec_old_sig) = sign_acme_recovery_rotate(
        &fx.sk_owner,
        &fx.recovery.sk_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    );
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
            ns1_recovery_rotate_owner_sig: ns1_rec_owner_sig,
            ns1_recovery_rotate_old_sig: ns1_rec_old_sig,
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

#[tokio::test]
async fn cold_start_after_30d_gc_reconstructs_from_spine_and_checkpoint() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-reg-coldstart-gc-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db_path = tmp_dir.join("registry.sqlite");
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let base_t = 1_700_000_000_i64;

    let store = RegistryStore::open(&db_path, cfg.clone()).unwrap();

    // Pen 1: Genesis -> AddDevice(dev2) -> AddDevice(dev3) -> EmitCheckpoint
    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], base_t).unwrap();

    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    store
        .append_entry(fx.group_id, e2.clone(), None, &[], base_t + 10)
        .unwrap();
    fx.state.apply_entry(e2, None).unwrap();

    let dev3 = TestDevice::generate(true);
    let e3 = fx.sign_add_device(&dev3, 3, fx.state.head_hash());
    store
        .append_entry(fx.group_id, e3.clone(), None, &[], base_t + 20)
        .unwrap();
    fx.state.apply_entry(e3, None).unwrap();

    let (e4_cp, cp_blob) = fx.sign_checkpoint();
    let cp_hash = cp_blob.blob_hash().unwrap();
    let cp_ts = base_t + 30;
    store
        .append_entry(fx.group_id, e4_cp.clone(), Some(cp_blob.clone()), &[], cp_ts)
        .unwrap();
    fx.state.apply_entry(e4_cp, Some(cp_blob.clone())).unwrap();

    // Pen 2: Genesis -> AddDevice -> RotateRecoveryKey (spine!) -> EmitCheckpoint -> AddDevice (tail!)
    let mut fx2 = PenFixture::new();
    store.create_pen(fx2.genesis.clone(), &[], base_t).unwrap();
    let p2_dev2 = TestDevice::generate(false);
    let p2_e2 = fx2.sign_add_device(&p2_dev2, 2, fx2.state.head_hash());
    store
        .append_entry(fx2.group_id, p2_e2.clone(), None, &[], base_t + 10)
        .unwrap();
    fx2.state.apply_entry(p2_e2, None).unwrap();

    let rec2 =
        GeneratedRecoveryBundle::generate(&fx2.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx2.group_id, 1, 2, &gmk2);
    let rw2 = wrap_gmk(
        &gmk2,
        &rec2.ek_recovery,
        &fx2.group_id,
        1,
        2,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx2.group_id,
        1,
        2,
        3,
        &fx2.sk_owner.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let (p2_rec_owner_sig, p2_rec_old_sig) = sign_acme_recovery_rotate(
        &fx2.sk_owner,
        &fx2.recovery.sk_recovery,
        &fx2.group_id,
        1,
        2,
        &rec2.pk_recovery,
    );
    let p2_e3_rot = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx2.group_id,
        seq: 3,
        prev_hash: fx2.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx2.sk_owner.public_key(),
        co_signer: Some(fx2.recovery.pk_recovery),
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
            ns1_recovery_rotate_owner_sig: p2_rec_owner_sig,
            ns1_recovery_rotate_old_sig: p2_rec_old_sig,
        })),
    }
    .co_sign(&fx2.sk_owner, &fx2.recovery.sk_recovery)
    .unwrap();
    store
        .append_entry(fx2.group_id, p2_e3_rot.clone(), None, &[], base_t + 20)
        .unwrap();
    fx2.state.apply_entry(p2_e3_rot, None).unwrap();
    fx2.gmk = gmk2;

    let (p2_e4_cp, p2_cp_blob) = fx2.sign_checkpoint();
    store
        .append_entry(
            fx2.group_id,
            p2_e4_cp.clone(),
            Some(p2_cp_blob.clone()),
            &[],
            cp_ts,
        )
        .unwrap();
    fx2.state.apply_entry(p2_e4_cp, Some(p2_cp_blob)).unwrap();

    let p2_dev3_tail = TestDevice::generate(false);
    let p2_e5_tail = fx2.sign_add_device(&p2_dev3_tail, 5, fx2.state.head_hash());
    store
        .append_entry(fx2.group_id, p2_e5_tail.clone(), None, &[], cp_ts + 10)
        .unwrap();
    fx2.state.apply_entry(p2_e5_tail, None).unwrap();

    // Advance 35 days and run gc_expired()!
    let after_35d = cp_ts + 35 * 86_400;
    let gc = store.gc_expired(after_35d).unwrap();
    assert_eq!(
        gc.log_entries_deleted, 3,
        "pre-checkpoint non-spine entries (pen1 seq 2,3 + pen2 seq 2) must be deleted"
    );
    assert_eq!(
        gc.checkpoint_blobs_deleted, 0,
        "latest active checkpoint_blobs must NEVER be deleted by GC"
    );
    assert_eq!(store.count_log_rows(fx.group_id).unwrap(), 2); // seq 1 + seq 4
    assert_eq!(store.count_checkpoint_rows(fx.group_id).unwrap(), 1);
    assert_eq!(store.count_log_rows(fx2.group_id).unwrap(), 4); // seq 1, 3, 4, 5

    // Close and reopen RegistryStore from disk (cold-start boot after 30-day GC)!
    drop(store);
    let reopened = RegistryStore::open(&db_path, cfg).unwrap();

    // Confirm Pen 1 state matches identically after cold start!
    let snap1 = reopened.get_active_entries(fx.group_id, 0).unwrap();
    assert_eq!(snap1.head_seq, 4);
    assert_eq!(snap1.head_hash, fx.state.head_hash().to_hex());
    assert_eq!(snap1.owner_epoch, 1);
    assert_eq!(snap1.gmk_epoch, 1);
    assert_eq!(
        snap1.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![1, 4]
    );
    assert!(reopened.inspect_caller_role(fx.group_id, &fx.dev1.pk()).unwrap().is_active_device);
    assert!(reopened.inspect_caller_role(fx.group_id, &dev2.pk()).unwrap().is_active_device);
    assert!(reopened.inspect_caller_role(fx.group_id, &dev3.pk()).unwrap().is_active_host);
    let loaded_cp_bytes = reopened.get_checkpoint_blob(fx.group_id, cp_hash).unwrap();
    assert_eq!(CheckpointBlob::from_canonical_cbor(&loaded_cp_bytes).unwrap(), cp_blob);

    // Confirm Pen 2 state (with RotateRecoveryKey spine + post-checkpoint tail) matches!
    let snap2 = reopened.get_active_entries(fx2.group_id, 0).unwrap();
    assert_eq!(snap2.head_seq, 5);
    assert_eq!(snap2.head_hash, fx2.state.head_hash().to_hex());
    assert_eq!(snap2.recovery_epoch, 2);
    assert_eq!(snap2.gmk_epoch, 2);
    assert!(reopened.inspect_caller_role(fx2.group_id, &p2_dev2.pk()).unwrap().is_active_device);
    assert!(
        reopened
            .inspect_caller_role(fx2.group_id, &p2_dev3_tail.pk())
            .unwrap()
            .is_active_device
    );

    // Confirm subsequent ops succeed cleanly on the cold-started Pen 1!
    let dev4 = TestDevice::generate(false);
    let e5 = fx.sign_add_device(&dev4, 5, fx.state.head_hash());
    let out5 = reopened
        .append_entry(fx.group_id, e5.clone(), None, &[], after_35d + 10)
        .unwrap();
    assert_eq!(out5.seq, 5);
    fx.state.apply_entry(e5, None).unwrap();

    let new_gmk = Gmk::generate().unwrap();
    let e6 = fx.sign_revoke_device(&dev2, 6, fx.state.head_hash(), &new_gmk, 2);
    let out6 = reopened
        .append_entry(fx.group_id, e6, None, &[], after_35d + 20)
        .unwrap();
    assert_eq!(out6.seq, 6);
    assert_eq!(out6.gmk_epoch, 2);
    assert!(!reopened.inspect_caller_role(fx.group_id, &dev2.pk()).unwrap().is_active_device);
    assert!(reopened.inspect_caller_role(fx.group_id, &dev4.pk()).unwrap().is_active_device);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn wrap_upload_hardening_caller_author_binding_and_no_overwrite() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(now));
    let (addr, server) = spawn_public_server(store.clone(), clock.clone()).await;
    let client = LoopbackClient::new(addr);

    let mut fx = PenFixture::new();
    let bogus_gmk = Gmk::generate().unwrap();
    let bogus_dev1_wrap = wrap_gmk(
        &bogus_gmk,
        &fx.dev1.kem.public_key().unwrap(),
        &fx.group_id,
        1,
        1,
        &fx.dev1.pk(),
    )
    .unwrap();
    let bogus_dev1_upload = WrapUpload {
        owner_epoch: 1,
        gmk_epoch: 1,
        device_pubkey_hex: fx.dev1.pk().to_hex(),
        wrapped_gmk_cbor_hex: hex::encode(bogus_dev1_wrap.to_canonical_cbor().unwrap()),
    };

    // Attack path 3: create_pen with extra_wraps targeting GenesisOp.initial_device_pubkey MUST fail!
    let (st_clobber_gen, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            "/v2/pens",
            Some("application/json"),
            serde_json::to_vec(&CreatePenRequest {
                entry_cbor_hex: hex::encode(fx.genesis.to_canonical_cbor().unwrap()),
                wraps: vec![bogus_dev1_upload.clone()],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_clobber_gen, StatusCode::BAD_REQUEST);
    assert!(!store.pen_exists(fx.group_id));
    assert!(
        store
            .create_pen(fx.genesis.clone(), std::slice::from_ref(&bogus_dev1_upload), now)
            .is_err()
    );

    // Create pen cleanly without clobbering wraps.
    let (st_ok, _) = client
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
    assert_eq!(st_ok, StatusCode::CREATED);

    let dev1_wrap_key = WrapBlobKey::new(fx.group_id, 1, 1, fx.dev1.pk());
    let orig_dev1_wrap_bytes = store.get_wrap_blob(dev1_wrap_key).unwrap();

    // Add admin1 + dev3 and grant SubPenAdmin to admin1.
    let entries_path = format!("/v2/pens/{}/entries", fx.group_id.to_hex());
    let admin1 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&admin1, 2, fx.state.head_hash());
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &entries_path,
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

    let subpen_id = SubPenId([0x42; 16]);
    let dns_commit = DnsScopeCommit([0x43; 32]);
    let ns1_delegation_sig = sign_acme_subpen_delegation(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &subpen_id,
        &admin1.pk(),
        &dns_commit,
    );
    let e3_grant_admin = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin1.pk(),
            dns_scope_commit: dns_commit,
            ns1_delegation_sig,
        }),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    let (st, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e3_grant_admin.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    fx.state.apply_entry(e3_grant_admin, None).unwrap();

    // Attack path 1: Authenticated admin1 submits an entry authored by pk_owner (caller != author) -> 403!
    let dev3 = TestDevice::generate(false);
    let owner_authored_e4 = fx.sign_add_device(&dev3, 4, fx.state.head_hash());
    let (st_mismatch, _) = client
        .request_authed(
            &admin1.sk,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(owner_authored_e4.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_mismatch, StatusCode::FORBIDDEN);

    // Attack path 2a: SubPenAdmin submits SubPenAddMember WITH wraps trying to overwrite dev1's GMK wrap -> 403!
    let e4_subpen_add = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: admin1.pk(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id,
            device_pubkey: fx.dev1.pk(),
        }),
    }
    .sign(&admin1.sk)
    .unwrap();
    let (st_subpen_wraps, _) = client
        .request_authed(
            &admin1.sk,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e4_subpen_add.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![bogus_dev1_upload.clone()],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_subpen_wraps, StatusCode::FORBIDDEN);
    assert_eq!(store.get_wrap_blob(dev1_wrap_key).unwrap(), orig_dev1_wrap_bytes);

    // Attack path 2b: SubPenAdmin submits IssueCertGrant WITH wraps -> 403!
    let grant_id_2b = GrantId([0xEE; 16]);
    let grant_exp_2b = now + 86_400;
    let ns1_grant_sig_2b = sign_acme_subpen_grant(
        &admin1.sk,
        &fx.group_id,
        1,
        &grant_id_2b,
        &fx.dev1.pk(),
        &dns_commit,
        grant_exp_2b,
    );
    let e4_issue_grant = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: admin1.pk(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: grant_id_2b,
            host_pubkey: fx.dev1.pk(),
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: dns_commit,
            },
            expires_at_unix: grant_exp_2b,
            ns1_grant_sig: ns1_grant_sig_2b,
        }),
    }
    .sign(&admin1.sk)
    .unwrap();
    let (st_grant_wraps, _) = client
        .request_authed(
            &admin1.sk,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e4_issue_grant.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![bogus_dev1_upload.clone()],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_grant_wraps, StatusCode::FORBIDDEN);
    assert_eq!(store.get_wrap_blob(dev1_wrap_key).unwrap(), orig_dev1_wrap_bytes);

    // Attack path 2c: Even pk_owner on AddDevice CANNOT overwrite an existing wrap_blobs row (strict INSERT -> 409)!
    let (st_overwrite_existing, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(owner_authored_e4.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![bogus_dev1_upload],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_overwrite_existing, StatusCode::CONFLICT);
    assert_eq!(store.get_wrap_blob(dev1_wrap_key).unwrap(), orig_dev1_wrap_bytes);

    // Same AddDevice without clobbering wraps succeeds cleanly!
    let (st_clean, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(owner_authored_e4.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now,
        )
        .await;
    assert_eq!(st_clean, StatusCode::CREATED);
    assert_eq!(store.get_wrap_blob(dev1_wrap_key).unwrap(), orig_dev1_wrap_bytes);

    server.abort();
}

#[tokio::test]
async fn timestamp_i64_min_no_panic_and_unauth_nonce_flood_cannot_evict() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(now));
    let clock_clone = clock.clone();

    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let api_cfg = PublicApiConfig {
        max_nonce_cache_entries: 6,
        max_nonces_per_caller: 3,
        ..PublicApiConfig::default()
    };
    let state = PublicApiState::with_config_and_clock(
        store.clone(),
        relay_sync,
        api_cfg,
        Arc::new(move || clock_clone.load(Ordering::Relaxed)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_public_router(state)).await;
    });
    let client = LoopbackClient::new(addr);

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();
    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    store.append_entry(fx.group_id, e2.clone(), None, &[], now).unwrap();
    fx.state.apply_entry(e2, None).unwrap();

    let path = format!("/v2/pens/{}/entries", fx.group_id.to_hex());

    // 1. Overflow/underflow timestamps (ts = now.wrapping_sub(i64::MIN), i64::MIN, i64::MAX)
    //    MUST return clean 401 Unauthorized with zero panic!
    for extreme_ts in [now.wrapping_sub(i64::MIN), i64::MIN, i64::MAX] {
        let (st, _) = client
            .request_authed(&fx.dev1.sk, Method::GET, &path, None, vec![], extreme_ts)
            .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "extreme timestamp {extreme_ts} must return 401 cleanly"
        );
    }

    // 2. Active member dev1 consumes nonce N1 -> 200 OK.
    let n1_auth = sign_request_auth(
        &fx.dev1.sk,
        &addr.to_string(),
        "GET",
        &path,
        &[],
        now,
        "11111111111111111111111111111111",
    );
    let make_n1_req = || {
        Request::builder()
            .method(Method::GET)
            .uri(&path)
            .header(header::HOST, addr.to_string())
            .header(HEADER_PUBKEY, n1_auth.pubkey_hex.clone())
            .header(HEADER_TIMESTAMP, n1_auth.timestamp.to_string())
            .header(HEADER_NONCE, n1_auth.nonce_hex.clone())
            .header(HEADER_SIGNATURE, n1_auth.signature_hex.clone())
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let (st_n1, _) = client.send_raw(make_n1_req()).await;
    assert_eq!(st_n1, StatusCode::OK);

    // 3. Unauthenticated outsiders flood 20 validly-signed requests against existing & nonexistent
    //    pens -> all rejected 403/404 BEFORE NonceCache insertion -> cannot evict dev1's N1!
    let missing_path = format!("/v2/pens/{}/entries", GroupId([0xFF; 32]).to_hex());
    for i in 0..20 {
        let outsider = Ed25519SecretKey::generate().unwrap();
        let target_path = if i % 2 == 0 { &path } else { &missing_path };
        let (st_out, _) = client
            .request_authed(&outsider, Method::GET, target_path, None, vec![], now)
            .await;
        assert!(
            st_out == StatusCode::FORBIDDEN || st_out == StatusCode::NOT_FOUND,
            "unexpected status {st_out}"
        );
    }

    // dev1's unexpired nonce N1 MUST STILL reject replay with 401!
    let (st_replay_after_flood, _) = client.send_raw(make_n1_req()).await;
    assert_eq!(st_replay_after_flood, StatusCode::UNAUTHORIZED);

    // 4. Per-caller quota (3): dev1 can use 2 more nonces (total 3), 4th fails closed with 503!
    let (st2, _) = client
        .request_authed(&fx.dev1.sk, Method::GET, &path, None, vec![], now)
        .await;
    let (st3, _) = client
        .request_authed(&fx.dev1.sk, Method::GET, &path, None, vec![], now)
        .await;
    let (st4_quota, _) = client
        .request_authed(&fx.dev1.sk, Method::GET, &path, None, vec![], now)
        .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(st4_quota, StatusCode::SERVICE_UNAVAILABLE);

    // Meanwhile dev2 STILL gets 3 slots (global reaches 6), then pk_owner hits global cap -> 503!
    for _ in 0..3 {
        let (st_d2, _) = client
            .request_authed(&dev2.sk, Method::GET, &path, None, vec![], now)
            .await;
        assert_eq!(st_d2, StatusCode::OK);
    }
    let (st_global_full, _) = client
        .request_authed(&fx.sk_owner, Method::GET, &path, None, vec![], now)
        .await;
    assert_eq!(st_global_full, StatusCode::SERVICE_UNAVAILABLE);

    // Unexpired N1 was STILL never evicted even under global saturation!
    let (st_still_replayed, _) = client.send_raw(make_n1_req()).await;
    assert_eq!(st_still_replayed, StatusCode::UNAUTHORIZED);

    // Advance clock past expiry window -> cache prunes expired entries and accepts fresh requests!
    let later = now + 300;
    clock.store(later, Ordering::Relaxed);
    let (st_recovered, _) = client
        .request_authed(&fx.sk_owner, Method::GET, &path, None, vec![], later)
        .await;
    assert_eq!(st_recovered, StatusCode::OK);

    server.abort();
}

#[tokio::test]
async fn genesis_spam_rate_limit_admission_token_and_no_write_gates_leak() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(now));
    let clock_clone = clock.clone();

    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let api_cfg = PublicApiConfig {
        genesis_rate_window_secs: 600,
        genesis_max_per_ip_per_window: 2,
        genesis_max_global_per_window: 3,
        genesis_admission_token: Some("admission-secret-v2-token".to_owned()),
        ..PublicApiConfig::default()
    };
    let state = PublicApiState::with_config_and_clock(
        store.clone(),
        relay_sync,
        api_cfg,
        Arc::new(move || clock_clone.load(Ordering::Relaxed)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_public_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let client = LoopbackClient::new(addr);
    let client_ref = &client;

    let send_create = |fx: &PenFixture, bearer: Option<&str>, body_bytes: Vec<u8>, ts: i64| {
        let nonce = client_ref.next_nonce();
        let authority = addr.to_string();
        let auth = sign_request_auth(
            &fx.sk_owner,
            &authority,
            "POST",
            "/v2/pens",
            &body_bytes,
            ts,
            nonce,
        );
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/v2/pens")
            .header(header::HOST, authority)
            .header(header::CONTENT_TYPE, "application/json")
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex);
        if let Some(tok) = bearer {
            b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        let req = b.body(Full::new(Bytes::from(body_bytes))).unwrap();
        async move { client_ref.send_raw(req).await }
    };

    // 1. Missing or wrong admission Bearer token MUST fail 401 without leaking write_gates
    //    or consuming rate-limit quota!
    let fx0 = PenFixture::new();
    let body0 = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(fx0.genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st_no_tok, _) = send_create(&fx0, None, body0.clone(), now).await;
    assert_eq!(st_no_tok, StatusCode::UNAUTHORIZED);
    let (st_bad_tok, _) = send_create(&fx0, Some("wrong-token"), body0.clone(), now).await;
    assert_eq!(st_bad_tok, StatusCode::UNAUTHORIZED);
    assert_eq!(store.write_gate_count(), 0);

    // 2. Invalid Genesis (corrupted signature) with valid admission token MUST fail 400 and NEVER
    //    leak into store.write_gates OR consume Genesis rate-limit quota (#4322 #10)!
    let mut bad_genesis = fx0.genesis.clone();
    bad_genesis.signature.0[0] ^= 0xFF;
    let bad_body = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(bad_genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st_bad_sig, _) =
        send_create(&fx0, Some("admission-secret-v2-token"), bad_body, now).await;
    assert_eq!(st_bad_sig, StatusCode::BAD_REQUEST);
    assert_eq!(
        store.write_gate_count(),
        0,
        "invalid Genesis must not insert into write_gates"
    );

    // 3. Per-IP rate limit (2 per 600s window; 0 consumed by invalid attempts above):
    //    two valid pens succeed (1/2, 2/2), 3rd valid pen from same IP hits 429 Too Many Requests!
    let fx1 = PenFixture::new();
    let body1 = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(fx1.genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st_ok1, _) = send_create(&fx1, Some("admission-secret-v2-token"), body1, now).await;
    assert_eq!(st_ok1, StatusCode::CREATED);
    assert_eq!(store.write_gate_count(), 1);

    let fx1b = PenFixture::new();
    let body1b = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(fx1b.genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st_ok1b, _) = send_create(&fx1b, Some("admission-secret-v2-token"), body1b, now).await;
    assert_eq!(st_ok1b, StatusCode::CREATED);
    assert_eq!(store.write_gate_count(), 2);

    let fx2 = PenFixture::new();
    let body2 = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(fx2.genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st_429, _) = send_create(&fx2, Some("admission-secret-v2-token"), body2.clone(), now).await;
    assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS);
    assert!(!store.pen_exists(fx2.group_id));
    assert_eq!(store.write_gate_count(), 2);

    // Advance clock past window (now + 601s) -> fx2 now succeeds 201 Created!
    let later = now + 601;
    clock.store(later, Ordering::Relaxed);
    let (st_ok2, _) = send_create(&fx2, Some("admission-secret-v2-token"), body2, later).await;
    assert_eq!(st_ok2, StatusCode::CREATED);
    assert_eq!(store.write_gate_count(), 3);

    server.abort();
}

#[tokio::test]
async fn revoked_and_frozen_sse_watch_streams_terminate_immediately() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(now));
    let (addr, server) = spawn_public_server(store.clone(), clock.clone()).await;
    let client = LoopbackClient::new(addr);

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    store.append_entry(fx.group_id, e2.clone(), None, &[], now).unwrap();
    fx.state.apply_entry(e2, None).unwrap();

    let watch_path = format!("/v2/pens/{}/watch", fx.group_id.to_hex());
    let watch_uri = format!("{watch_path}?since_seq=2");

    let open_sse = |sk: &Ed25519SecretKey| {
        let authority = addr.to_string();
        let auth = sign_request_auth(
            sk,
            &authority,
            "GET",
            &watch_uri,
            &[],
            now,
            client.next_nonce(),
        );
        let uri = watch_uri.clone();
        async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::GET)
                .uri(&uri)
                .header(header::HOST, authority)
                .header(HEADER_PUBKEY, auth.pubkey_hex)
                .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
                .header(HEADER_NONCE, auth.nonce_hex)
                .header(HEADER_SIGNATURE, auth.signature_hex)
                .body(Body::empty())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp
        }
    };

    let mut dev1_sse = open_sse(&fx.dev1.sk).await;
    let mut dev2_sse = open_sse(&dev2.sk).await;

    // 1. Append seq=3 (AddDevice dev3): BOTH active dev1 and dev2 receive it!
    let dev3 = TestDevice::generate(false);
    let e3 = fx.sign_add_device(&dev3, 3, fx.state.head_hash());
    let seq3_prev_hash = fx.state.head_hash();
    store.append_entry(fx.group_id, e3.clone(), None, &[], now + 5).unwrap();
    fx.state.apply_entry(e3, None).unwrap();

    let f1 = tokio::time::timeout(Duration::from_secs(1), dev1_sse.body_mut().frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let f2 = tokio::time::timeout(Duration::from_secs(1), dev2_sse.body_mut().frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8(f1.into_data().unwrap().to_vec()).unwrap().contains("\"seq\":3"));
    assert!(String::from_utf8(f2.into_data().unwrap().to_vec()).unwrap().contains("\"seq\":3"));

    // 2. Revoke dev2 at seq=4: dev1 receives seq=4, while dev2's SSE stream MUST terminate (EOF)
    //    WITHOUT receiving seq=4 or subsequent seq=5!
    let gmk2 = Gmk::generate().unwrap();
    let e4_revoke = fx.sign_revoke_device(&dev2, 4, fx.state.head_hash(), &gmk2, 2);
    store
        .append_entry(fx.group_id, e4_revoke.clone(), None, &[], now + 10)
        .unwrap();
    fx.state.apply_entry(e4_revoke, None).unwrap();
    fx.gmk = gmk2;

    let f1_rev = tokio::time::timeout(Duration::from_secs(1), dev1_sse.body_mut().frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8(f1_rev.into_data().unwrap().to_vec())
            .unwrap()
            .contains("\"seq\":4")
    );

    let f2_after_kick = tokio::time::timeout(Duration::from_secs(1), dev2_sse.body_mut().frame())
        .await
        .expect("revoked SSE stream must close promptly");
    assert!(
        f2_after_kick.is_none(),
        "revoked device SSE stream must terminate at EOF without receiving post-revocation events"
    );

    // Append seq=5: dev1 continues receiving events normally!
    let dev4 = TestDevice::generate(false);
    let e5 = fx.sign_add_device(&dev4, 5, fx.state.head_hash());
    store.append_entry(fx.group_id, e5.clone(), None, &[], now + 15).unwrap();
    fx.state.apply_entry(e5, None).unwrap();
    let f1_seq5 = tokio::time::timeout(Duration::from_secs(1), dev1_sse.body_mut().frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8(f1_seq5.into_data().unwrap().to_vec())
            .unwrap()
            .contains("\"seq\":5")
    );

    // 3. Equivocation freeze MUST ALSO immediately terminate dev1's open SSE stream!
    let dev_equiv = TestDevice::generate(false);
    let equiv_entry = fx.sign_add_device(&dev_equiv, 3, seq3_prev_hash);
    store
        .observe_equivocation(fx.group_id, equiv_entry)
        .unwrap();

    let f1_after_freeze = tokio::time::timeout(Duration::from_secs(1), dev1_sse.body_mut().frame())
        .await
        .expect("frozen pen SSE stream must terminate promptly");
    assert!(
        f1_after_freeze.is_none(),
        "non-recovery SSE stream must close immediately upon equivocation freeze"
    );

    server.abort();
}

#[tokio::test]
async fn since_seq_overflow_and_forged_revocation_ack_rejected() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(now));
    let (addr, server) = spawn_public_server(store.clone(), clock.clone()).await;
    let client = LoopbackClient::new(addr);

    let fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    // 1. since_seq > i64::MAX must be cleanly rejected with 400 (never wrapped negative!).
    let entries_u64_max = format!("/v2/pens/{}/entries?since_seq={}", fx.group_id.to_hex(), u64::MAX);
    let (st_entries, _) = client
        .request_authed(&fx.dev1.sk, Method::GET, &entries_u64_max, None, vec![], now)
        .await;
    assert_eq!(st_entries, StatusCode::BAD_REQUEST);

    let watch_overflow = format!(
        "/v2/pens/{}/watch?since_seq={}",
        fx.group_id.to_hex(),
        (i64::MAX as u64) + 1
    );
    let (st_watch, _) = client
        .request_authed(&fx.dev1.sk, Method::GET, &watch_overflow, None, vec![], now)
        .await;
    assert_eq!(st_watch, StatusCode::BAD_REQUEST);

    assert!(store.get_active_entries(fx.group_id, u64::MAX).is_err());

    // 2. Forged RevocationAcks (acked_seq = u64::MAX, acked_seq = head + 1, owner_epoch > current,
    //    or wrong acked_entry_hash) MUST all be rejected 400 Bad Request!
    let ack_url = format!("/v2/pens/{}/revocation-ack", fx.group_id.to_hex());
    let real_hash = fx.state.head_hash();

    let forged_cases = [
        ("acked_seq = u64::MAX", 1u64, u64::MAX, real_hash),
        ("acked_seq > head_seq", 1u64, 2u64, real_hash),
        ("acked_seq = 0", 1u64, 0u64, real_hash),
        ("owner_epoch > current", 2u64, 1u64, real_hash),
        ("wrong acked_entry_hash", 1u64, 1u64, EntryHash([0xAB; 32])),
    ];
    for (label, epoch, seq, hash) in forged_cases {
        let forged = RevocationAckBody {
            group_id: fx.group_id,
            host_pubkey: fx.dev1.pk(),
            owner_epoch: epoch,
            acked_seq: seq,
            acked_entry_hash: hash,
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
                forged.to_canonical_cbor().unwrap(),
                now,
            )
            .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "forged RevocationAck ({label}) must be rejected 400"
        );
    }

    // Confirm no forged acks were stored and a real ack for (epoch=1, seq=1, real_hash) still succeeds!
    assert!(store.list_revocation_acks(fx.group_id).unwrap().is_empty());
    let valid_ack = RevocationAckBody {
        group_id: fx.group_id,
        host_pubkey: fx.dev1.pk(),
        owner_epoch: 1,
        acked_seq: 1,
        acked_entry_hash: real_hash,
        timestamp_unix: now as u64,
    }
    .sign(&fx.dev1.sk)
    .unwrap();
    let (st_ok, _) = client
        .request_authed(
            &fx.dev1.sk,
            Method::PUT,
            &ack_url,
            Some("application/cbor"),
            valid_ack.to_canonical_cbor().unwrap(),
            now,
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(store.list_revocation_acks(fx.group_id).unwrap().len(), 1);

    server.abort();
}

#[tokio::test]
async fn directory_snapshot_put_get_auth_monotonic_seq_limit_invalidation_and_sse() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(now));
    let (addr, server) = spawn_public_server(store.clone(), clock.clone()).await;
    let client = LoopbackClient::new(addr);

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    // Add a second active member dev2 (non-owner) so we can verify member GET, owner-only PUT, and revocation.
    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    store.append_entry(fx.group_id, e2.clone(), None, &[], now + 1).unwrap();
    fx.state.apply_entry(e2, None).unwrap();

    let dir_path = format!("/v2/pens/{}/directory", fx.group_id.to_hex());

    // Initially GET /directory returns 404 Not Found.
    let (st_empty, _) = client
        .request_authed(&dev2.sk, Method::GET, &dir_path, None, vec![], now + 2)
        .await;
    assert_eq!(st_empty, StatusCode::NOT_FOUND);

    // Subscribe dev1 to live SSE watch stream before publishing directory.
    let watch_path = format!("/v2/pens/{}/watch?since_seq=2", fx.group_id.to_hex());
    let mut sse_resp = {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let auth = sign_request_auth(
            &fx.dev1.sk,
            &addr.to_string(),
            "GET",
            &watch_path,
            &[],
            now + 2,
            "00112233445566778899aabbccddeef1",
        );
        let req = Request::builder()
            .method(Method::GET)
            .uri(&watch_path)
            .header(header::HOST, addr.to_string())
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex)
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(req).await.unwrap()
    };
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Build dir_seq = 1 signed by owner.
    let mut snap1 = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    snap1.shares.insert(
        "photos--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "photos".to_owned(),
            display_name: "Photos".to_owned(),
            subpen_id: None,
            host_pubkey: fx.dev1.pk(),
            grant_id: None,
        },
    );
    let signed1 =
        SignedDirectorySnapshot::sign(&fx.sk_owner, fx.group_id, 1, 1, 1, &fx.gmk, &snap1).unwrap();
    let cbor1 = signed1.to_canonical_cbor().unwrap();

    // Non-owner active member attempting PUT /directory MUST be rejected 403 Forbidden.
    let (st_member_put, _) = client
        .request_authed(
            &dev2.sk,
            Method::PUT,
            &dir_path,
            Some("application/cbor"),
            cbor1.clone(),
            now + 3,
        )
        .await;
    assert_eq!(st_member_put, StatusCode::FORBIDDEN);

    // Oversized body (> 256 KiB) MUST be rejected (413 Payload Too Large).
    let oversized = vec![0xAAu8; MAX_DIRECTORY_BODY_BYTES + 1];
    let (st_oversized, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::PUT,
            &dir_path,
            Some("application/cbor"),
            oversized,
            now + 4,
        )
        .await;
    assert_eq!(st_oversized, StatusCode::PAYLOAD_TOO_LARGE);

    // Owner PUT dir_seq = 1 succeeds 200 OK and emits SSE `event: directory_updated`.
    let (st_put1, body_put1) = client
        .request_authed(
            &fx.sk_owner,
            Method::PUT,
            &dir_path,
            Some("application/cbor"),
            cbor1.clone(),
            now + 5,
        )
        .await;
    assert_eq!(st_put1, StatusCode::OK);
    let put1_json: serde_json::Value = serde_json::from_slice(&body_put1).unwrap();
    assert_eq!(put1_json["ok"], true);
    assert_eq!(put1_json["owner_epoch"], 1);
    assert_eq!(put1_json["gmk_epoch"], 1);
    assert_eq!(put1_json["dir_seq"], 1);

    let sse_frame = tokio::time::timeout(Duration::from_secs(2), sse_resp.body_mut().frame())
        .await
        .expect("SSE directory_updated event must arrive promptly")
        .unwrap()
        .unwrap();
    let sse_text = String::from_utf8(sse_frame.into_data().unwrap().to_vec()).unwrap();
    assert!(
        sse_text.contains("event: directory_updated"),
        "expected event: directory_updated, got: {sse_text}"
    );
    assert!(
        sse_text.contains(&format!("\"group_id\":\"{}\"", fx.group_id.to_hex()))
            && sse_text.contains("\"owner_epoch\":1")
            && sse_text.contains("\"gmk_epoch\":1")
            && sse_text.contains("\"dir_seq\":1"),
        "unexpected directory_updated payload: {sse_text}"
    );

    // Active member GET /directory returns exact canonical CBOR bytes.
    let (st_get1, got1) = client
        .request_authed(&dev2.sk, Method::GET, &dir_path, None, vec![], now + 6)
        .await;
    assert_eq!(st_get1, StatusCode::OK);
    assert_eq!(got1, cbor1);
    let verified1 = SignedDirectorySnapshot::from_canonical_cbor(&got1)
        .unwrap()
        .verify_and_decrypt(&fx.group_id, &fx.sk_owner.public_key(), 1, 1, &fx.gmk)
        .unwrap();
    assert_eq!(verified1, snap1);

    // Replay of dir_seq = 1 MUST be rejected with 409 Conflict.
    let (st_replay, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::PUT,
            &dir_path,
            Some("application/cbor"),
            cbor1.clone(),
            now + 7,
        )
        .await;
    assert_eq!(st_replay, StatusCode::CONFLICT);

    // Advancing to dir_seq = 2 succeeds 200 OK; rolling back to dir_seq = 1 fails 409 Conflict.
    let signed2 =
        SignedDirectorySnapshot::sign(&fx.sk_owner, fx.group_id, 1, 1, 2, &fx.gmk, &snap1).unwrap();
    let cbor2 = signed2.to_canonical_cbor().unwrap();
    let (st_put2, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::PUT,
            &dir_path,
            Some("application/cbor"),
            cbor2,
            now + 8,
        )
        .await;
    assert_eq!(st_put2, StatusCode::OK);

    let (st_rollback, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::PUT,
            &dir_path,
            Some("application/cbor"),
            cbor1,
            now + 9,
        )
        .await;
    assert_eq!(st_rollback, StatusCode::CONFLICT);

    // GMK-rotating RevokeDevice(dev2) atomically invalidates old directory_snapshots row:
    // - revoked dev2 GET /directory -> 403 Forbidden
    // - active dev1 GET /directory -> 404 Not Found (old gmk_epoch=1 snapshot deleted!)
    let gmk2 = Gmk::generate().unwrap();
    let e3 = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: dev2.pk(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&fx.group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &fx.recovery.ek_recovery,
                &fx.group_id,
                1,
                2,
                &fx.recovery.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &fx.group_id,
                1,
                2,
                3,
                &fx.sk_owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    let dev1_wrap2 = wrap_gmk(
        &gmk2,
        &fx.dev1.kem.public_key().unwrap(),
        &fx.group_id,
        1,
        2,
        &fx.dev1.pk(),
    )
    .unwrap();
    let wrap_up = WrapUpload {
        owner_epoch: 1,
        gmk_epoch: 2,
        device_pubkey_hex: fx.dev1.pk().to_hex(),
        wrapped_gmk_cbor_hex: hex::encode(dev1_wrap2.to_canonical_cbor().unwrap()),
    };
    store
        .append_entry(fx.group_id, e3.clone(), None, &[wrap_up], now + 10)
        .unwrap();
    fx.state.apply_entry(e3, None).unwrap();

    let (st_revoked_get, _) = client
        .request_authed(&dev2.sk, Method::GET, &dir_path, None, vec![], now + 11)
        .await;
    assert_eq!(st_revoked_get, StatusCode::FORBIDDEN);

    let (st_after_rotate, _) = client
        .request_authed(&fx.dev1.sk, Method::GET, &dir_path, None, vec![], now + 12)
        .await;
    assert_eq!(
        st_after_rotate,
        StatusCode::NOT_FOUND,
        "GMK-rotating RevokeDevice MUST invalidate previous epoch directory snapshot"
    );

    // Owner can now publish dir_seq = 1 under new gmk_epoch = 2!
    let signed_ep2 =
        SignedDirectorySnapshot::sign(&fx.sk_owner, fx.group_id, 1, 2, 1, &gmk2, &snap1).unwrap();
    let (st_ep2, _) = client
        .request_authed(
            &fx.sk_owner,
            Method::PUT,
            &dir_path,
            Some("application/cbor"),
            signed_ep2.to_canonical_cbor().unwrap(),
            now + 13,
        )
        .await;
    assert_eq!(st_ep2, StatusCode::OK);

    server.abort();
}

#[tokio::test]
async fn directory_update_burst_coalesces_without_sse_resync_or_disconnect_and_delivers_revocations()
{
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let clock = Arc::new(AtomicI64::new(now));
    let (addr, server) = spawn_public_server(store.clone(), clock.clone()).await;
    let client = LoopbackClient::new(addr);

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    // Add dev2 so we can emit a Layer-0 RevokeDevice(dev2) after the >300 PUT /directory burst.
    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    store
        .append_entry(fx.group_id, e2.clone(), None, &[], now + 1)
        .unwrap();
    fx.state.apply_entry(e2, None).unwrap();

    // Connect SSE watcher for dev1 and deliberately do NOT drain frames during the burst!
    let watch_path = format!("/v2/pens/{}/watch?since_seq=2", fx.group_id.to_hex());
    let mut sse_resp = {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let auth = sign_request_auth(
            &fx.dev1.sk,
            &addr.to_string(),
            "GET",
            &watch_path,
            &[],
            now + 2,
            "11223344556677889900aabbccddeef2",
        );
        let req = Request::builder()
            .method(Method::GET)
            .uri(&watch_path)
            .header(header::HOST, addr.to_string())
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex)
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(req).await.unwrap()
    };
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Fire 320 rapid PUT /directory updates (> 256 broadcast capacity) while SSE reader is idle!
    let dir_path = format!("/v2/pens/{}/directory", fx.group_id.to_hex());
    let snap = DirectorySnapshot {
        pen_name: "Burst Pen".to_owned(),
        pen_slug: "burstpen".to_owned(),
        ..Default::default()
    };
    const BURST_UPDATES: u64 = 320;
    for dir_seq in 1..=BURST_UPDATES {
        let signed =
            SignedDirectorySnapshot::sign(&fx.sk_owner, fx.group_id, 1, 1, dir_seq, &fx.gmk, &snap)
                .unwrap();
        let (st, _) = client
            .request_authed(
                &fx.sk_owner,
                Method::PUT,
                &dir_path,
                Some("application/cbor"),
                signed.to_canonical_cbor().unwrap(),
                now + 3,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "PUT /directory seq {dir_seq} must succeed");
    }

    // Now commit a Layer-0 RevokeDevice(dev2) at seq = 3 — the SSE stream MUST still be alive,
    // MUST NOT have emitted `event: resync`, and MUST deliver `event: log_entry` cleanly!
    let gmk2 = Gmk::generate().unwrap();
    let e3 = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: dev2.pk(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&fx.group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &fx.recovery.ek_recovery,
                &fx.group_id,
                1,
                2,
                &fx.recovery.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &fx.group_id,
                1,
                2,
                3,
                &fx.sk_owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    let dev1_wrap2 = wrap_gmk(
        &gmk2,
        &fx.dev1.kem.public_key().unwrap(),
        &fx.group_id,
        1,
        2,
        &fx.dev1.pk(),
    )
    .unwrap();
    let wrap_up = WrapUpload {
        owner_epoch: 1,
        gmk_epoch: 2,
        device_pubkey_hex: fx.dev1.pk().to_hex(),
        wrapped_gmk_cbor_hex: hex::encode(dev1_wrap2.to_canonical_cbor().unwrap()),
    };
    store
        .append_entry(fx.group_id, e3.clone(), None, &[wrap_up], now + 4)
        .unwrap();
    fx.state.apply_entry(e3, None).unwrap();

    // Drain SSE frames until we have seen the seq = 3 revocation `event: log_entry`.
    let mut saw_log_entry_seq3 = false;
    let mut saw_dir_update = false;
    let mut last_dir_seq = 0u64;
    let mut buffer = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    while !saw_log_entry_seq3 || !saw_dir_update {
        let frame_opt = tokio::time::timeout_at(deadline, sse_resp.body_mut().frame())
            .await
            .expect("timed out waiting for SSE events after directory burst");
        let frame = frame_opt
            .expect("SSE stream MUST NOT disconnect during or after >300 PUT /directory burst")
            .unwrap();
        let chunk = String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap();
        buffer.push_str(&chunk);

        while let Some(idx) = buffer.find("\n\n") {
            let raw_event = buffer[..idx].to_owned();
            buffer.drain(..idx + 2);

            assert!(
                !raw_event.contains("event: resync"),
                "directory burst MUST NOT trigger event: resync on SSE stream: {raw_event}"
            );
            if raw_event.contains("event: log_entry") && raw_event.contains("\"seq\":3") {
                saw_log_entry_seq3 = true;
            }
            if raw_event.contains("event: directory_updated") {
                saw_dir_update = true;
                let data_line = raw_event
                    .lines()
                    .find_map(|l| l.strip_prefix("data:"))
                    .unwrap()
                    .trim();
                let val: serde_json::Value = serde_json::from_str(data_line).unwrap();
                let seq = val["dir_seq"].as_u64().unwrap();
                assert!(
                    seq >= last_dir_seq && seq <= BURST_UPDATES,
                    "directory_updated dir_seq must be monotonic and <= {BURST_UPDATES}, got {seq} after {last_dir_seq}"
                );
                last_dir_seq = seq;
            }
        }
    }

    assert!(saw_log_entry_seq3, "must deliver seq=3 revocation log_entry");
    assert!(saw_dir_update, "must deliver coalesced directory_updated event");
    server.abort();
}

#[test]
fn get_directory_snapshot_returns_none_when_pen_is_frozen() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = RegistryStore::open_in_memory(cfg).unwrap();
    let now = 1_700_000_000_i64;

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    // Add one entry at seq = 2 and publish a valid directory snapshot.
    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&dev2, 2, fx.state.head_hash());
    store
        .append_entry(fx.group_id, e2.clone(), None, &[], now + 1)
        .unwrap();
    let prev_hash_for_equiv = fx.state.head_hash();
    fx.state.apply_entry(e2, None).unwrap();

    let snap = DirectorySnapshot {
        pen_name: "Frozen Check".to_owned(),
        pen_slug: "frozencheck".to_owned(),
        ..Default::default()
    };
    let signed =
        SignedDirectorySnapshot::sign(&fx.sk_owner, fx.group_id, 1, 1, 1, &fx.gmk, &snap).unwrap();
    store
        .put_directory_snapshot_at(&fx.group_id, &signed.to_canonical_cbor().unwrap(), now + 2)
        .unwrap();
    assert!(
        store.get_directory_snapshot(&fx.group_id).unwrap().is_some(),
        "active unfrozen pen must return stored directory snapshot"
    );

    // Freeze the pen via active-epoch owner equivocation at seq = 2.
    let dev_conflict = TestDevice::generate(false);
    let e2_conflict = fx.sign_add_device(&dev_conflict, 2, prev_hash_for_equiv);
    let (outcome, _, _) = store.observe_equivocation(fx.group_id, e2_conflict).unwrap();
    assert!(matches!(outcome, hogman_dag::EquivocationOutcome::Frozen { .. }));

    assert!(
        store.get_directory_snapshot(&fx.group_id).unwrap().is_none(),
        "frozen pen MUST return Ok(None) from get_directory_snapshot"
    );
}
