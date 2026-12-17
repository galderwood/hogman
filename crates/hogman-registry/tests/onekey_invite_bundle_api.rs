//! Integration tests for 1-key `hoginv_` encrypted invite bundle storage,
//! `POST /v2/invites/{invite_id}/bundle` zero-oracle `404` & rate limiting,
//! single-use Step-2 `409 Conflict` enforcement, bundle deletion on `AddDevice`,
//! cross-pen `invite_id` collision rejection, GC cleanup, and idempotent SQLite migration
//! (`#4369`, `#4380`, `#4385`, `#4388`, `#4391`).

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use axum::body::Bytes;
use axum::http::{Method, Request, StatusCode, header};
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DEFAULT_PEN_APEX, DirectorySnapshot,
    Ed25519SecretKey, EncryptedInviteBundle, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GroupId, HybridKemKeyPair, INVITE_BUNDLE_MAX_BYTES, InviteBundle, InviteId, InviteSecret,
    InviteSubmission, InviteSubmissionMeta, LogOp, PROTOCOL_VERSION, SigAlg, SignedLogEntry,
    UnsignedLogEntry, WrapAlg, compute_key_commit, decrypt_invite_bundle, encrypt_directory,
    encrypt_invite_bundle, sign_device_pop, wrap_gmk,
};
use hogman_registry::api::{
    AppendEntryRequest, FetchInviteBundleRequest, FetchInviteBundleResponse, HEADER_NONCE,
    HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, PublicApiConfig, PublicApiState,
    RegisterInviteRequest, build_public_router, sign_request_auth,
};
use hogman_registry::relay_sync::RelaySyncService;
use hogman_registry::store::{RegistryStore, StoreConfig};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

struct TestDevice {
    sk: Ed25519SecretKey,
    kem: HybridKemKeyPair,
}

impl TestDevice {
    fn generate() -> Self {
        Self {
            sk: Ed25519SecretKey::generate().unwrap(),
            kem: HybridKemKeyPair::generate().unwrap(),
        }
    }
}

struct PenFixture {
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    gmk: Gmk,
    state: AuthorityState,
    genesis_entry: SignedLogEntry,
}

impl PenFixture {
    fn create() -> Self {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let pk_owner = sk_owner.public_key();
        let (group_id, rec) =
            GeneratedRecoveryBundle::generate_for_genesis(&pk_owner, WrapAlg::X25519MlKem768)
                .unwrap();
        let dev1 = TestDevice::generate();
        let dev1_pk = dev1.sk.public_key();
        let dev1_ek = dev1.kem.public_key().unwrap();
        let dev1_pop = sign_device_pop(&dev1.sk, &group_id, &dev1_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev1_wrap = wrap_gmk(&gmk, &dev1_ek, &group_id, 1, 1, &dev1_pk).unwrap();
        let rec_wrap = wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery).unwrap();
        let directory = encrypt_directory(
            &gmk,
            &group_id,
            1,
            1,
            1,
            &pk_owner,
            &DirectorySnapshot::default(),
        )
        .unwrap();

        let genesis_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: pk_owner,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec.ek_recovery,
                enc_dk_recovery: rec.enc_dk_recovery,
                initial_device_pubkey: dev1_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev1_ek,
                initial_device_pop: dev1_pop,
                initial_device_is_host: false,
                initial_device_wrap: dev1_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let state = AuthorityState::from_genesis(genesis_entry.clone()).unwrap();
        Self {
            group_id,
            sk_owner,
            gmk,
            state,
            genesis_entry,
        }
    }

    fn sign_add_device(&self, dev: &TestDevice, is_host: bool) -> SignedLogEntry {
        let dev_pk = dev.sk.public_key();
        let dev_ek = dev.kem.public_key().unwrap();
        let dev_pop = sign_device_pop(&dev.sk, &self.group_id, &dev_ek).unwrap();
        let device_wrap = wrap_gmk(
            &self.gmk,
            &dev_ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &dev_pk,
        )
        .unwrap();
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: dev_ek,
                device_pop: dev_pop,
                is_host,
                device_wrap,
            })),
        }
        .sign(&self.sk_owner)
        .unwrap()
    }
}

struct TestClient {
    addr: std::net::SocketAddr,
    nonce_seq: AtomicU64,
}

impl TestClient {
    fn new(addr: std::net::SocketAddr) -> Self {
        Self {
            addr,
            nonce_seq: AtomicU64::new(1),
        }
    }

    fn next_nonce(&self) -> String {
        let n = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        format!("{n:016x}")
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

    async fn send_authed(
        &self,
        signer: &Ed25519SecretKey,
        method: Method,
        path: &str,
        body: Vec<u8>,
        now_unix: i64,
    ) -> (StatusCode, Bytes) {
        let auth = sign_request_auth(
            signer,
            &self.addr.to_string(),
            method.as_str(),
            path,
            &body,
            now_unix,
            self.next_nonce(),
        );
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, self.addr.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex)
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        self.send_raw(req).await
    }

    async fn post_bundle(
        &self,
        invite_id_hex: &str,
        fetch_token_hex: &str,
    ) -> (StatusCode, Bytes) {
        let body = serde_json::to_vec(&FetchInviteBundleRequest {
            fetch_token_hex: fetch_token_hex.to_owned(),
        })
        .unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/v2/invites/{invite_id_hex}/bundle"))
            .header(header::HOST, self.addr.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        self.send_raw(req).await
    }
}

#[tokio::test]
async fn onekey_invite_bundle_uniform_404_single_use_submit_and_delete_on_approve() {
    let base_now = 1_750_000_000i64;
    let clock_val = Arc::new(AtomicI64::new(base_now));
    let clock_clone = Arc::clone(&clock_val);

    let store = Arc::new(
        RegistryStore::open_in_memory(
            StoreConfig::new(vec!["https://relay1.example.net".to_owned()]).unwrap(),
        )
        .unwrap(),
    );
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));

    let fx1 = PenFixture::create();
    let fx2 = PenFixture::create();
    store
        .create_pen(fx1.genesis_entry.clone(), &[], base_now)
        .unwrap();
    store
        .create_pen(fx2.genesis_entry.clone(), &[], base_now)
        .unwrap();

    let state = PublicApiState::with_config_and_clock(
        store.clone(),
        relay_sync,
        PublicApiConfig {
            invite_bundle_max_per_ip_per_window: 100,
            invite_bundle_max_per_invite_per_window: 16,
            ..PublicApiConfig::default()
        },
        Arc::new(move || clock_clone.load(Ordering::SeqCst)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_public_router(state);
    let srv = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let client = TestClient::new(addr);

    // 1. Register a 1-key invite WITH encrypted InviteBundle (including pinned_handle;
    //    zero pre-approval member handle list disclosure per #4395).
    let secret = InviteSecret::generate().unwrap();
    let invite_id = secret.invite_id();
    let fetch_token = secret.fetch_token();
    let fetch_token_hash = fetch_token.hash();
    let submit_token = secret.submit_token();
    let submit_token_hash = submit_token.hash();

    let bundle = InviteBundle {
        group_id: fx1.group_id,
        genesis_hash: fx1.state.genesis_hash(),
        pk_owner: fx1.sk_owner.public_key(),
        pen_slug: "homelab".to_owned(),
        pen_apex: DEFAULT_PEN_APEX.to_owned(),
        expires_at_unix: base_now + 600,
        registry_url: Some("https://registry.example.net".to_owned()),
        relay_urls: vec!["https://relay1.example.net".to_owned()],
        pinned_handle: Some("alice".to_owned()),
    };
    let enc_bundle = encrypt_invite_bundle(&secret, &invite_id, &bundle, base_now).unwrap();
    let enc_bundle_cbor = enc_bundle.to_canonical_cbor().unwrap();
    let enc_bundle_hex = hex::encode(&enc_bundle_cbor);

    let invites_path_1 = format!("/v2/pens/{}/invites", fx1.group_id.to_hex());
    let invites_path_2 = format!("/v2/pens/{}/invites", fx2.group_id.to_hex());

    // Reject > 4096 byte enc_bundle_cbor_hex on POST /invites!
    let (st_oversized, _) = client
        .send_authed(
            &fx1.sk_owner,
            Method::POST,
            &invites_path_1,
            serde_json::to_vec(&RegisterInviteRequest {
                invite_id: invite_id.to_hex(),
                submit_token_hash: hex::encode(submit_token_hash.as_bytes()),
                ttl_secs: 600,
                fetch_token_hash_hex: Some(hex::encode(fetch_token_hash.as_bytes())),
                enc_bundle_cbor_hex: Some(hex::encode(vec![0xAA; INVITE_BUNDLE_MAX_BYTES + 1])),
            })
            .unwrap(),
            base_now,
        )
        .await;
    assert_eq!(st_oversized, StatusCode::BAD_REQUEST);

    // Reject half-supplied bundle fields (missing enc_bundle_cbor_hex).
    let (st_half, _) = client
        .send_authed(
            &fx1.sk_owner,
            Method::POST,
            &invites_path_1,
            serde_json::to_vec(&RegisterInviteRequest {
                invite_id: invite_id.to_hex(),
                submit_token_hash: hex::encode(submit_token_hash.as_bytes()),
                ttl_secs: 600,
                fetch_token_hash_hex: Some(hex::encode(fetch_token_hash.as_bytes())),
                enc_bundle_cbor_hex: None,
            })
            .unwrap(),
            base_now,
        )
        .await;
    assert_eq!(st_half, StatusCode::BAD_REQUEST);

    // Happy-path registration.
    let (st_reg, _) = client
        .send_authed(
            &fx1.sk_owner,
            Method::POST,
            &invites_path_1,
            serde_json::to_vec(&RegisterInviteRequest {
                invite_id: invite_id.to_hex(),
                submit_token_hash: hex::encode(submit_token_hash.as_bytes()),
                ttl_secs: 600,
                fetch_token_hash_hex: Some(hex::encode(fetch_token_hash.as_bytes())),
                enc_bundle_cbor_hex: Some(enc_bundle_hex.clone()),
            })
            .unwrap(),
            base_now,
        )
        .await;
    assert_eq!(st_reg, StatusCode::CREATED);
    assert!(store.invite_has_stored_bundle(&invite_id).unwrap());

    // Colliding invite_id on a DIFFERENT pen MUST fail closed with 409 Conflict!
    let (st_collide, _) = client
        .send_authed(
            &fx2.sk_owner,
            Method::POST,
            &invites_path_2,
            serde_json::to_vec(&RegisterInviteRequest {
                invite_id: invite_id.to_hex(),
                submit_token_hash: hex::encode([0x55; 32]),
                ttl_secs: 600,
                fetch_token_hash_hex: None,
                enc_bundle_cbor_hex: None,
            })
            .unwrap(),
            base_now,
        )
        .await;
    assert_eq!(st_collide, StatusCode::CONFLICT);

    // 2. POST /v2/invites/{invite_id}/bundle happy path AND read-only idempotency!
    let fetch_hex = hex::encode(fetch_token.as_bytes());
    let (st_f1, b_f1) = client.post_bundle(&invite_id.to_hex(), &fetch_hex).await;
    assert_eq!(st_f1, StatusCode::OK);
    let resp1: FetchInviteBundleResponse = serde_json::from_slice(&b_f1).unwrap();
    assert_eq!(resp1.enc_bundle_cbor_hex, enc_bundle_hex);

    // Decrypting fetched bundle yields exact original InviteBundle.
    let fetched_enc =
        EncryptedInviteBundle::from_canonical_cbor(&hex::decode(&resp1.enc_bundle_cbor_hex).unwrap())
            .unwrap();
    let fetched_bundle = decrypt_invite_bundle(&secret, &invite_id, &fetched_enc, base_now).unwrap();
    assert_eq!(fetched_bundle, bundle);

    // 2nd fetch succeeds too (strictly read-only)!
    let (st_f2, b_f2) = client.post_bundle(&invite_id.to_hex(), &fetch_hex).await;
    assert_eq!(st_f2, StatusCode::OK);
    assert_eq!(b_f2, b_f1);

    // 3. Zero-oracle uniform 404 across unknown / wrong-token / no-bundle / expired / consumed!
    let expected_404_body = br#"{"error":"invite bundle not found"}"#.as_slice();

    // (a) Unknown invite_id
    let unknown_id = InviteId::generate().unwrap();
    let (st_unk, body_unk) = client.post_bundle(&unknown_id.to_hex(), &fetch_hex).await;
    assert_eq!(st_unk, StatusCode::NOT_FOUND);
    assert_eq!(body_unk.as_ref(), expected_404_body);

    // (b) Wrong fetch_token
    let (st_wrong, body_wrong) = client
        .post_bundle(&invite_id.to_hex(), &hex::encode([0xFFu8; 32]))
        .await;
    assert_eq!(st_wrong, StatusCode::NOT_FOUND);
    assert_eq!(body_wrong.as_ref(), expected_404_body);

    // (c) Invite registered without bundle
    let no_bundle_secret = InviteSecret::generate().unwrap();
    let no_bundle_id = no_bundle_secret.invite_id();
    let (st_reg_nb, _) = client
        .send_authed(
            &fx1.sk_owner,
            Method::POST,
            &invites_path_1,
            serde_json::to_vec(&RegisterInviteRequest {
                invite_id: no_bundle_id.to_hex(),
                submit_token_hash: hex::encode(no_bundle_secret.submit_token().hash().as_bytes()),
                ttl_secs: 600,
                fetch_token_hash_hex: None,
                enc_bundle_cbor_hex: None,
            })
            .unwrap(),
            base_now,
        )
        .await;
    assert_eq!(st_reg_nb, StatusCode::CREATED);
    let (st_nb, body_nb) = client
        .post_bundle(
            &no_bundle_id.to_hex(),
            &hex::encode(no_bundle_secret.fetch_token().as_bytes()),
        )
        .await;
    assert_eq!(st_nb, StatusCode::NOT_FOUND);
    assert_eq!(body_nb.as_ref(), expected_404_body);

    // (d) Expired invite (create a short-lived 10s invite and advance clock)
    let exp_secret = InviteSecret::generate().unwrap();
    let exp_id = exp_secret.invite_id();
    let mut exp_bundle = bundle.clone();
    exp_bundle.expires_at_unix = base_now + 10;
    let exp_enc = encrypt_invite_bundle(&exp_secret, &exp_id, &exp_bundle, base_now).unwrap();
    let (st_reg_exp, _) = client
        .send_authed(
            &fx1.sk_owner,
            Method::POST,
            &invites_path_1,
            serde_json::to_vec(&RegisterInviteRequest {
                invite_id: exp_id.to_hex(),
                submit_token_hash: hex::encode(exp_secret.submit_token().hash().as_bytes()),
                ttl_secs: 10,
                fetch_token_hash_hex: Some(hex::encode(exp_secret.fetch_token().hash().as_bytes())),
                enc_bundle_cbor_hex: Some(hex::encode(exp_enc.to_canonical_cbor().unwrap())),
            })
            .unwrap(),
            base_now,
        )
        .await;
    assert_eq!(st_reg_exp, StatusCode::CREATED);
    clock_val.store(base_now + 10, Ordering::SeqCst);
    let (st_exp, body_exp) = client
        .post_bundle(
            &exp_id.to_hex(),
            &hex::encode(exp_secret.fetch_token().as_bytes()),
        )
        .await;
    assert_eq!(st_exp, StatusCode::NOT_FOUND);
    assert_eq!(body_exp.as_ref(), expected_404_body);

    // GC deletes the expired invite and its stored bundle.
    let gc = store.gc_expired(base_now + 10).unwrap();
    assert_eq!(gc.pending_invites_deleted, 1);
    assert!(!store.invite_has_stored_bundle(&exp_id).unwrap());

    // 4. Single-use Step-2 submission: 1st succeeds 200, 2nd (same OR different device key) -> 409!
    let dev_a = TestDevice::generate();
    let dev_b = TestDevice::generate();
    let meta_a = InviteSubmissionMeta::new("alice", "Home Server", true).unwrap();
    let meta_b = InviteSubmissionMeta::new("mallory", "Rogue Box", false).unwrap();

    let sub_a = InviteSubmission::create(
        &secret,
        fx1.group_id,
        fx1.state.genesis_hash(),
        fx1.sk_owner.public_key(),
        invite_id,
        &dev_a.sk,
        SigAlg::Ed25519,
        dev_a.kem.public_key().unwrap(),
        &meta_a,
    )
    .unwrap();
    let sub_b = InviteSubmission::create(
        &secret,
        fx1.group_id,
        fx1.state.genesis_hash(),
        fx1.sk_owner.public_key(),
        invite_id,
        &dev_b.sk,
        SigAlg::Ed25519,
        dev_b.kem.public_key().unwrap(),
        &meta_b,
    )
    .unwrap();

    let submit_url = format!(
        "/v2/pens/{}/invites/{}/submit",
        fx1.group_id.to_hex(),
        invite_id.to_hex()
    );
    let post_submit = |sub: &InviteSubmission| {
        let req = Request::builder()
            .method(Method::POST)
            .uri(&submit_url)
            .header(header::HOST, addr.to_string())
            .header(header::CONTENT_TYPE, "application/cbor")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", hex::encode(submit_token.as_bytes())),
            )
            .body(Full::new(Bytes::from(sub.to_canonical_cbor().unwrap())))
            .unwrap();
        client.send_raw(req)
    };

    let (st_sub1, _) = post_submit(&sub_a).await;
    assert_eq!(st_sub1, StatusCode::OK);
    // Same device key 2nd submit -> 409 Conflict!
    let (st_sub2_same, _) = post_submit(&sub_a).await;
    assert_eq!(st_sub2_same, StatusCode::CONFLICT);
    // Different device key 2nd submit -> 409 Conflict!
    let (st_sub2_diff, _) = post_submit(&sub_b).await;
    assert_eq!(st_sub2_diff, StatusCode::CONFLICT);

    // 5. Approving via AddDevice IMMEDIATELY deletes enc_bundle_cbor + fetch_token_hash!
    assert!(store.invite_has_stored_bundle(&invite_id).unwrap());
    let add_entry = fx1.sign_add_device(&dev_a, true);
    let entries_path = format!("/v2/pens/{}/entries", fx1.group_id.to_hex());
    let (st_add, _) = client
        .send_authed(
            &fx1.sk_owner,
            Method::POST,
            &entries_path,
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(add_entry.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            base_now + 10,
        )
        .await;
    assert_eq!(st_add, StatusCode::CREATED);

    // Stored bundle + fetch_token_hash MUST now be wiped in SQLite!
    assert!(!store.invite_has_stored_bundle(&invite_id).unwrap());
    // (e) Consumed invite returns IDENTICAL uniform 404!
    let (st_consumed, body_consumed) = client.post_bundle(&invite_id.to_hex(), &fetch_hex).await;
    assert_eq!(st_consumed, StatusCode::NOT_FOUND);
    assert_eq!(body_consumed.as_ref(), expected_404_body);
    // Re-submitting after approval still returns 409 Conflict!
    let (st_after_approve, _) = post_submit(&sub_b).await;
    assert_eq!(st_after_approve, StatusCode::CONFLICT);

    srv.abort();
}

#[tokio::test]
async fn bundle_endpoint_enforces_per_invite_id_attempt_cap_429() {
    let base_now = 1_750_000_000i64;
    let store = Arc::new(
        RegistryStore::open_in_memory(
            StoreConfig::new(vec!["https://relay1.example.net".to_owned()]).unwrap(),
        )
        .unwrap(),
    );
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let state = PublicApiState::with_config_and_clock(
        store,
        relay_sync,
        PublicApiConfig {
            invite_bundle_max_per_ip_per_window: 100,
            invite_bundle_max_per_invite_per_window: 4,
            ..PublicApiConfig::default()
        },
        Arc::new(move || base_now),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_public_router(state);
    let srv = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let client = TestClient::new(addr);

    let target_id = InviteId::generate().unwrap().to_hex();
    let tok = hex::encode([0x11u8; 32]);
    for _ in 0..4 {
        let (st, _) = client.post_bundle(&target_id, &tok).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
    // 5th attempt on same invite_id hits per-invite_id attempt cap -> 429 Too Many Requests!
    let (st_cap, _) = client.post_bundle(&target_id, &tok).await;
    assert_eq!(st_cap, StatusCode::TOO_MANY_REQUESTS);

    // Different invite_id is unaffected by target_id's per-invite cap!
    let other_id = InviteId::generate().unwrap().to_hex();
    let (st_other, _) = client.post_bundle(&other_id, &tok).await;
    assert_eq!(st_other, StatusCode::NOT_FOUND);

    srv.abort();
}

#[test]
fn idempotent_schema_migration_upgrades_legacy_pending_invites_table() {
    let dir = std::env::temp_dir().join(format!(
        "hogman-registry-invite-mig-{}",
        InviteId::generate().unwrap().to_hex()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("registry.sqlite");

    // Pre-populate DB with legacy 5-column pending_invites table.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE pending_invites (
                group_id              BLOB NOT NULL,
                invite_id             BLOB NOT NULL,
                submit_token_hash     BLOB NOT NULL,
                step2_submission_cbor BLOB,
                expires_at            INTEGER NOT NULL,
                PRIMARY KEY (group_id, invite_id)
            );
            ",
        )
        .unwrap();
    }

    // Opening RegistryStore twice MUST idempotently migrate without error.
    let cfg = StoreConfig::new(vec!["https://relay1.example.net".to_owned()]).unwrap();
    let store1 = RegistryStore::open(&db_path, cfg.clone()).unwrap();
    drop(store1);
    let store2 = RegistryStore::open(&db_path, cfg).unwrap();

    let now = 1_750_000_000i64;
    let fx = PenFixture::create();
    store2.create_pen(fx.genesis_entry, &[], now).unwrap();

    let secret = InviteSecret::generate().unwrap();
    let invite_id = secret.invite_id();
    let bundle = InviteBundle {
        group_id: fx.group_id,
        genesis_hash: fx.state.genesis_hash(),
        pk_owner: fx.sk_owner.public_key(),
        pen_slug: "homelab".to_owned(),
        pen_apex: DEFAULT_PEN_APEX.to_owned(),
        expires_at_unix: now + 300,
        registry_url: None,
        relay_urls: vec![],
        pinned_handle: None,
    };
    let enc = encrypt_invite_bundle(&secret, &invite_id, &bundle, now).unwrap();
    let enc_cbor = enc.to_canonical_cbor().unwrap();
    store2
        .register_invite(
            fx.group_id,
            invite_id,
            secret.submit_token().hash(),
            300,
            Some(secret.fetch_token().hash()),
            Some(&enc_cbor),
            now,
        )
        .unwrap();
    let fetched = store2
        .fetch_invite_bundle(&invite_id, &secret.fetch_token(), now)
        .unwrap()
        .expect("bundle fetched after migration");
    assert_eq!(fetched, enc_cbor);

    let _ = std::fs::remove_dir_all(&dir);
}
