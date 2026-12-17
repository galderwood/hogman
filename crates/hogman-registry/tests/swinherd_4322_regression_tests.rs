#![forbid(unsafe_code)]

//! Comprehensive regression suite for Swinherd `#4322` security & protocol fixes in
//! `hogman-registry`:
//! - `#4322 #1`: Deterministic Genesis `GroupId` enforcement + pinned `(genesis_hash, pk_owner)` invites
//! - `#4322 #3`: Zero-CBOR Ed25519 ACME grant proof bundle + mandatory Go↔Rust 4-signature golden vectors
//! - `#4322 #4`: SSE `/watch` `RecvError::Lagged` emits `event: resync` and closes stream (no silent drop)
//! - `#4322 #8`: Non-owner `SequenceConflict` returns HTTP `409` without freezing; `pk_owner` vs `pk_owner` freezes (`423`)
//! - `#4322 #10`: Post-auth Genesis rate limiting, tight per-route body caps (`64 KiB` / `2 MiB`),
//!   bounded public TCP connections, per-pen & global SSE watch caps (`503` + RAII release),
//!   and internal mTLS TLS handshake timeout freeing stalled slots
//! - `#4322` Low: Request auth covers query string + registry authority (staging↔prod replay prevention)
//!   and `500` responses never leak raw `rusqlite` or I/O error details.

use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, CertGrantScope, DirectorySnapshot, DnsScopeCommit,
    Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, GrantId, GrantSubPenAdminOp, GroupId, HybridKemKeyPair, InviteId, InviteSecret,
    InviteSubmission, InviteSubmissionMeta, IssueCertGrantOp, LogOp, RotateOwnerOp, ScopeSalt,
    SigAlg, SignedLogEntry,
    SubPenAddMemberOp, SubPenId, UnsignedLogEntry, WrapAlg, compute_dns_scope_commit,
    compute_key_commit, encrypt_directory, sign_acme_owner_rotate, sign_acme_recovery_rotate,
    sign_acme_root_grant, sign_acme_subpen_delegation, sign_acme_subpen_grant, sign_device_pop,
    verify_acme_owner_rotate, verify_acme_recovery_rotate, verify_acme_root_grant,
    verify_acme_subpen_delegation, verify_acme_subpen_grant, wrap_gmk,
};
use hogman_registry::api::{
    AppendEntryRequest, BoundedTcpListener, CreatePenRequest, HEADER_NONCE, HEADER_PUBKEY,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, MAX_LARGE_BODY_BYTES, MAX_SMALL_BODY_BYTES,
    PublicApiConfig, PublicApiState, PublicConnectInfo, RegisterInviteRequest,
    SubmitEquivocationRequest, build_public_router, sign_request_auth,
};
use hogman_registry::billing::{BillingProofVerifier, sign_payment_set_plan_tier_request};
use hogman_registry::internal_api::{
    InternalApiState, InternalMtlsServer, RolePinRegistry, build_internal_mtls_server_config,
};
use hogman_registry::relay_sync::{
    RelaySyncService, build_pinned_mtls_client_config, post_json_http1,
};
use hogman_registry::store::{
    PendingInviteView, RegistryStore, StoreConfig, VerifyAcmeGrantRequest, VerifyAcmeGrantResponse,
};
use hogman_registry::{
    PlanTier, decode_lower_hex_fixed, ensure_crypto_provider, sha256_bytes,
};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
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

    fn pk(&self) -> Ed25519PublicKey {
        self.sk.public_key()
    }
}

struct PenFixture {
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    recovery: GeneratedRecoveryBundle,
    host1: TestDevice,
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
        Self::with_keys(group_id, sk_owner, recovery)
    }

    fn build_arbitrary_group_id_genesis(
        group_id: GroupId,
    ) -> (GroupId, Ed25519SecretKey, SignedLogEntry) {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let recovery =
            GeneratedRecoveryBundle::generate(&group_id, 1, WrapAlg::X25519MlKem768).unwrap();
        let host1 = TestDevice::generate(true);
        let gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(&group_id, 1, 1, &gmk);
        let h_ek = host1.kem.public_key().unwrap();
        let h_pop = sign_device_pop(&host1.sk, &group_id, &h_ek).unwrap();
        let h_wrap = wrap_gmk(&gmk, &h_ek, &group_id, 1, 1, &host1.pk()).unwrap();
        let r_wrap = wrap_gmk(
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
                initial_device_pubkey: host1.pk(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: h_ek,
                initial_device_pop: h_pop,
                initial_device_is_host: true,
                initial_device_wrap: h_wrap,
                recovery_wrap: r_wrap,
                key_commit: kc,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        (group_id, sk_owner, genesis)
    }

    fn with_keys(
        group_id: GroupId,
        sk_owner: Ed25519SecretKey,
        recovery: GeneratedRecoveryBundle,
    ) -> Self {
        let host1 = TestDevice::generate(true);
        let gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(&group_id, 1, 1, &gmk);
        let h_ek = host1.kem.public_key().unwrap();
        let h_pop = sign_device_pop(&host1.sk, &group_id, &h_ek).unwrap();
        let h_wrap = wrap_gmk(&gmk, &h_ek, &group_id, 1, 1, &host1.pk()).unwrap();
        let r_wrap = wrap_gmk(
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
                initial_device_pubkey: host1.pk(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: h_ek,
                initial_device_pop: h_pop,
                initial_device_is_host: true,
                initial_device_wrap: h_wrap,
                recovery_wrap: r_wrap,
                key_commit: kc,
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
            host1,
            gmk,
            state,
            genesis,
        }
    }

    fn sign_op(
        &self,
        signer: &Ed25519SecretKey,
        wrap_alg: Option<WrapAlg>,
        op: LogOp,
    ) -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: signer.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg,
            op,
        }
        .sign(signer)
        .unwrap()
    }

    fn sign_add_device(&self, dev: &TestDevice) -> SignedLogEntry {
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
        self.sign_op(
            &self.sk_owner,
            Some(WrapAlg::X25519MlKem768),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev.pk(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: dev.is_host,
                device_wrap: wrap,
            })),
        )
    }
}

struct TestClient {
    addr: SocketAddr,
    nonce: AtomicI64,
}

impl TestClient {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            nonce: AtomicI64::new(1),
        }
    }

    fn next_nonce(&self) -> String {
        let n = self.nonce.fetch_add(1, Ordering::Relaxed);
        format!("{n:032x}")
    }

    async fn send_authed(
        &self,
        sk: &Ed25519SecretKey,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        now_unix: i64,
    ) -> (StatusCode, Bytes) {
        let host = self.addr.to_string();
        self.send_authed_with_host(sk, &host, &host, method, path_and_query, content_type, body, now_unix)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_authed_with_host(
        &self,
        sk: &Ed25519SecretKey,
        sign_authority: &str,
        host_header: &str,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        now_unix: i64,
    ) -> (StatusCode, Bytes) {
        let auth = sign_request_auth(
            sk,
            sign_authority,
            method.as_str(),
            path_and_query,
            &body,
            now_unix,
            self.next_nonce(),
        );
        let mut b = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, host_header)
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex);
        if let Some(ct) = content_type {
            b = b.header(header::CONTENT_TYPE, ct);
        }
        let req = b.body(Full::new(Bytes::from(body))).unwrap();
        self.send_raw(req).await
    }

    async fn send_raw(&self, req: Request<Full<Bytes>>) -> (StatusCode, Bytes) {
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, bytes)
    }

    async fn open_sse(
        &self,
        sk: &Ed25519SecretKey,
        path_and_query: &str,
        now_unix: i64,
    ) -> http::Response<hyper::body::Incoming> {
        let host = self.addr.to_string();
        let auth = sign_request_auth(
            sk,
            &host,
            "GET",
            path_and_query,
            &[],
            now_unix,
            self.next_nonce(),
        );
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri(path_and_query)
            .header(header::HOST, host)
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex)
            .body(Body::empty())
            .unwrap();
        sender.send_request(req).await.unwrap()
    }
}

struct TestMtlsPki {
    ca_der: CertificateDer<'static>,
    server_cert: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
    server_pin: [u8; 32],
    ns1_cert: CertificateDer<'static>,
    ns1_key: PrivateKeyDer<'static>,
    ns1_pin: [u8; 32],
    billing_cert: CertificateDer<'static>,
    billing_key: PrivateKeyDer<'static>,
    billing_pin: [u8; 32],
}

impl TestMtlsPki {
    fn generate() -> Self {
        ensure_crypto_provider();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0x10, 0x20, 0x30, 0x40]);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "hogman-4322-test-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = CertificateDer::from(ca_cert.der().to_vec());

        let mut issuer_params = CertificateParams::default();
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        issuer_params.key_identifier_method =
            KeyIdMethod::PreSpecified(vec![0x10, 0x20, 0x30, 0x40]);
        let mut issuer_dn = DistinguishedName::new();
        issuer_dn.push(DnType::CommonName, "hogman-4322-test-ca");
        issuer_params.distinguished_name = issuer_dn;
        let issuer = Issuer::new(issuer_params, ca_key);

        let issue_server = |cn: &str| {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::default();
            params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let cert = params.signed_by(&key, &issuer).unwrap();
            let der = CertificateDer::from(cert.der().to_vec());
            let pin = sha256_bytes(der.as_ref());
            let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
            (der, key_der, pin)
        };
        let issue_client = |cn: &str| {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let cert = params.signed_by(&key, &issuer).unwrap();
            let der = CertificateDer::from(cert.der().to_vec());
            let pin = sha256_bytes(der.as_ref());
            let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
            (der, key_der, pin)
        };

        let (server_cert, server_key, server_pin) = issue_server("registry.internal");
        let (ns1_cert, ns1_key, ns1_pin) = issue_client("ns1.internal");
        let (billing_cert, billing_key, billing_pin) = issue_client("billing.internal");

        Self {
            ca_der,
            server_cert,
            server_key,
            server_pin,
            ns1_cert,
            ns1_key,
            ns1_pin,
            billing_cert,
            billing_key,
            billing_pin,
        }
    }

    fn client_tls(
        &self,
        cert: &CertificateDer<'static>,
        key: &PrivateKeyDer<'static>,
    ) -> Arc<rustls::ClientConfig> {
        build_pinned_mtls_client_config(
            vec![cert.clone()],
            key.clone_key(),
            vec![self.ca_der.clone()],
            vec![self.server_pin],
        )
        .unwrap()
    }
}

async fn spawn_public(
    store: Arc<RegistryStore>,
    cfg: PublicApiConfig,
    now_unix: i64,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let state =
        PublicApiState::with_config_and_clock(store, relay_sync, cfg, Arc::new(move || now_unix));
    let router = build_public_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bounded = BoundedTcpListener::new(listener, 128);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            bounded,
            router.into_make_service_with_connect_info::<PublicConnectInfo>(),
        )
        .await;
    });
    (addr, handle)
}

#[tokio::test]
async fn swinherd_4322_1_deterministic_group_id_and_pinned_invite_roundtrip() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let (addr, server) = spawn_public(store.clone(), PublicApiConfig::default(), now).await;
    let client = TestClient::new(addr);

    // 1. Random / non-deterministic GroupId MUST be rejected by AuthorityState, POST /v2/pens (400) AND store!
    let (bad_gid, bad_owner_sk, bad_genesis) =
        PenFixture::build_arbitrary_group_id_genesis(GroupId([0x99; 32]));
    assert!(AuthorityState::from_genesis(bad_genesis.clone()).is_err());
    let bad_body = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(bad_genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st_bad, _) = client
        .send_authed(
            &bad_owner_sk,
            Method::POST,
            "/v2/pens",
            Some("application/json"),
            bad_body,
            now,
        )
        .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);
    assert!(!store.pen_exists(bad_gid));
    assert_eq!(store.write_gate_count(), 0);
    assert!(store.create_pen(bad_genesis, &[], now).is_err());

    // 2. Deterministic GroupId succeeds 201 Created!
    let fx = PenFixture::new();
    let create_body = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(fx.genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st_ok, _) = client
        .send_authed(
            &fx.sk_owner,
            Method::POST,
            "/v2/pens",
            Some("application/json"),
            create_body,
            now,
        )
        .await;
    assert_eq!(st_ok, StatusCode::CREATED);

    // 3. Register a 2-step invite and verify submit rejects wrong genesis_hash / wrong pk_owner!
    let invite_secret = InviteSecret::generate().unwrap();
    let invite_id = InviteId::generate().unwrap();
    let submit_token = invite_secret.submit_token();
    let bind_key = invite_secret.bind_key();

    let reg_path = format!("/v2/pens/{}/invites", fx.group_id.to_hex());
    let (st_reg, _) = client
        .send_authed(
            &fx.sk_owner,
            Method::POST,
            &reg_path,
            Some("application/json"),
            serde_json::to_vec(&RegisterInviteRequest {
                invite_id: hex::encode(invite_id.as_bytes()),
                submit_token_hash: hex::encode(submit_token.hash().as_bytes()),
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
    let meta = InviteSubmissionMeta::new("alice", "Laptop", false).unwrap();
    let submit_path = format!(
        "/v2/pens/{}/invites/{}/submit",
        fx.group_id.to_hex(),
        hex::encode(invite_id.as_bytes())
    );

    let send_step2 = |sub: &InviteSubmission| {
        let req = Request::builder()
            .method(Method::POST)
            .uri(&submit_path)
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

    // Wrong genesis_hash rejected 400!
    let swapped_genesis_sub = InviteSubmission::create(
        &invite_secret,
        fx.group_id,
        EntryHash([0xEE; 32]),
        pk_owner,
        invite_id,
        &invitee.sk,
        SigAlg::Ed25519,
        invitee.kem.public_key().unwrap(),
        &meta,
    )
    .unwrap();
    let (st_bad_gen, _) = send_step2(&swapped_genesis_sub).await;
    assert_eq!(st_bad_gen, StatusCode::BAD_REQUEST);

    // Wrong pk_owner rejected 400!
    let fake_owner = Ed25519SecretKey::generate().unwrap().public_key();
    let swapped_owner_sub = InviteSubmission::create(
        &invite_secret,
        fx.group_id,
        genesis_hash,
        fake_owner,
        invite_id,
        &invitee.sk,
        SigAlg::Ed25519,
        invitee.kem.public_key().unwrap(),
        &meta,
    )
    .unwrap();
    let (st_bad_owner, _) = send_step2(&swapped_owner_sub).await;
    assert_eq!(st_bad_owner, StatusCode::BAD_REQUEST);

    // Correct pinned (genesis_hash, pk_owner) succeeds 200 and round-trips via GET /invites/{id}!
    let valid_sub = InviteSubmission::create(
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
    let (st_good, _) = send_step2(&valid_sub).await;
    assert_eq!(st_good, StatusCode::OK);

    let get_path = format!(
        "/v2/pens/{}/invites/{}",
        fx.group_id.to_hex(),
        hex::encode(invite_id.as_bytes())
    );
    let (st_get, raw_view) = client
        .send_authed(&fx.sk_owner, Method::GET, &get_path, None, vec![], now)
        .await;
    assert_eq!(st_get, StatusCode::OK);
    let view: PendingInviteView = serde_json::from_slice(&raw_view).unwrap();
    assert!(view.submitted);
    let decoded = InviteSubmission::from_canonical_cbor(
        &hex::decode(view.submission_cbor_hex.unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(decoded.genesis_hash, genesis_hash);
    assert_eq!(decoded.pk_owner, pk_owner);
    decoded
        .verify(&bind_key, &fx.group_id, &genesis_hash, &pk_owner, &invite_id)
        .unwrap();

    server.abort();
}

#[tokio::test]
async fn swinherd_4322_3_golden_go_rust_acme_proof_vectors_and_mtls_roundtrip() {
    // -----------------------------------------------------------------------
    // Part A: MANDATORY Cross-Language Go <-> Rust Golden Vector Parity Check
    // -----------------------------------------------------------------------
    let primary_seed = decode_lower_hex_fixed::<32>(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        "primary_seed",
    )
    .unwrap();
    let primary_sk = Ed25519SecretKey::from_bytes(primary_seed);
    assert_eq!(
        primary_sk.public_key().to_hex(),
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
    );

    let host_seed: [u8; 32] = std::array::from_fn(|i| 0x21 + (i as u8));
    let host_pk = Ed25519SecretKey::from_bytes(host_seed).public_key();
    assert_eq!(
        host_pk.to_hex(),
        "e7f162a10bec559afea195e4dce84b69568d5d2cb0963eb446c0685e2b17f2f0"
    );

    let issuer_seed: [u8; 32] = std::array::from_fn(|i| 0x41 + (i as u8));
    let issuer_sk = Ed25519SecretKey::from_bytes(issuer_seed);
    let issuer_pk = issuer_sk.public_key();
    assert_eq!(
        issuer_pk.to_hex(),
        "adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7"
    );

    let new_owner_seed: [u8; 32] = std::array::from_fn(|i| 0x61 + (i as u8));
    let new_pk_owner = Ed25519SecretKey::from_bytes(new_owner_seed).public_key();
    assert_eq!(
        new_pk_owner.to_hex(),
        "882d0ea3b2864e7a587f3e698cea4459998312e655e05fa5e8b5119d8baac8cd"
    );

    let golden_group_id = GroupId([0x11; 32]);
    let golden_grant_id = GrantId([0xAA; 16]);
    let golden_subpen_id = SubPenId([0xBB; 16]);
    let golden_scope_salt = ScopeSalt([0x33; 32]);
    let golden_expiry_unix: i64 = 1_800_000_000;
    let golden_commit =
        compute_dns_scope_commit(&golden_group_id, "kids", &golden_scope_salt).unwrap();
    assert_eq!(
        golden_commit.to_hex(),
        "e66654063d2097c88798d9a69e3e17faf9814724625244c4f49653f62d53b23c"
    );

    // 1. Root grant (owner_epoch=1, expires_at_unix=1800000000)
    let sig_root = sign_acme_root_grant(
        &primary_sk,
        &golden_group_id,
        1,
        &golden_grant_id,
        &host_pk,
        golden_expiry_unix,
    );
    assert_eq!(
        hex::encode(sig_root.as_bytes()),
        "2bde5110f78aa418f344754a8c1db18f58154b6d43f6fdbe0a539b36fcb135452629dff5d7b3f7359316c714f410a7648978ca700ac4094c969e83ecaf2ece08"
    );

    // 2. Sub-Pen grant (owner_epoch=1, expires_at_unix=1800000000)
    let sig_subpen = sign_acme_subpen_grant(
        &primary_sk,
        &golden_group_id,
        1,
        &golden_grant_id,
        &host_pk,
        &golden_commit,
        golden_expiry_unix,
    );
    assert_eq!(
        hex::encode(sig_subpen.as_bytes()),
        "3e81eceabad4e8c70ac584864c522a0fd5bd5f604e67e27e5dba5fa00e261191ffea216e591d0e32d6bddaea07909492b2d2c43020be6cd431eb2f5e353d5801"
    );

    // 3. Sub-Pen Admin delegation (owner_epoch=0)
    let sig_delegation = sign_acme_subpen_delegation(
        &primary_sk,
        &golden_group_id,
        0,
        &golden_subpen_id,
        &issuer_pk,
        &golden_commit,
    );
    assert_eq!(
        hex::encode(sig_delegation.as_bytes()),
        "2388000ef786417218241bdc072bd256130bbac600274dbc59a422b3d0458e8a80134630ffbb8ffdb4031ad4174ffa4acddecf6940328f64ad98703beebdcb0f"
    );

    // 4. Owner rotation (owner_epoch=1)
    let sig_rotate = sign_acme_owner_rotate(
        &primary_sk,
        &golden_group_id,
        1,
        &new_pk_owner,
    );
    assert_eq!(
        hex::encode(sig_rotate.as_bytes()),
        "5a1f729cc97b763d280acf901b7fa56ca13eca3b9ef444249db395e35500349b5e515f97f004532ab102c4cd131965ca4ee5c03417f6c88d51ac1f1043c7c00a"
    );

    // 5. Dual-signed Recovery key rotation (owner_epoch=1, recovery_epoch=2)
    let (sig_rec_owner, sig_rec_old) = sign_acme_recovery_rotate(
        &primary_sk,
        &issuer_sk,
        &golden_group_id,
        1,
        2,
        &new_pk_owner,
    );
    assert_eq!(
        hex::encode(sig_rec_owner.as_bytes()),
        "1effe6d8018f591d2e5cf8ea57843e2ff472730d8d2a0a28cb1880b9171ffcda9d2eb57b732401f87eeb4a63f861c62e5275b00bc78f57bc1defa2db651a4b00"
    );
    assert_eq!(
        hex::encode(sig_rec_old.as_bytes()),
        "0454a513a5ef1baf6647fe446c7c46b7bfe5a9eb6c507d9094ffd85ab9846e14400471ebe4e6aa67a2605bed82515ee6d3a9b49bfb5117472ee6844faec0160c"
    );
    verify_acme_recovery_rotate(
        &primary_sk.public_key(),
        &issuer_pk,
        &golden_group_id,
        1,
        2,
        &new_pk_owner,
        &sig_rec_owner,
        &sig_rec_old,
    )
    .unwrap();

    // -----------------------------------------------------------------------
    // Part B: Full Live mTLS POST /internal/v2/verify-acme-grant Round-Trips
    // -----------------------------------------------------------------------
    let pki = TestMtlsPki::generate();
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let pins = Arc::new(RolePinRegistry::new(vec![pki.ns1_pin], vec![pki.billing_pin]).unwrap());
    let server_tls = build_internal_mtls_server_config(
        vec![pki.server_cert.clone()],
        pki.server_key.clone_key(),
        vec![pki.ca_der.clone()],
        pins.clone(),
    )
    .unwrap();
    let billing_verifier = Arc::new(
        BillingProofVerifier::from_pubkey_hex(&primary_sk.public_key().to_hex()).unwrap(),
    );
    let now = 1_700_000_000_i64;
    let grant_exp = golden_expiry_unix;
    let srv = InternalMtlsServer::spawn(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        server_tls,
        InternalApiState::with_clock(
            store.clone(),
            billing_verifier,
            relay_sync,
            pins,
            Arc::new(move || now + 60),
        ),
    )
    .await
    .unwrap();
    let verify_url = format!(
        "https://127.0.0.1:{}/internal/v2/verify-acme-grant",
        srv.local_addr().port()
    );
    let ns1_tls = pki.client_tls(&pki.ns1_cert, &pki.ns1_key);

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    let admin = TestDevice::generate(false);
    let e_add = fx.sign_add_device(&admin);
    store
        .append_entry(fx.group_id, e_add.clone(), None, &[], now + 1)
        .unwrap();
    fx.state.apply_entry(e_add, None).unwrap();

    let subpen_id = SubPenId([0x44; 16]);
    let scope_salt = ScopeSalt([0x55; 32]);
    let dns_commit = compute_dns_scope_commit(&fx.group_id, "kids", &scope_salt).unwrap();
    let del_sig = sign_acme_subpen_delegation(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &subpen_id,
        &admin.pk(),
        &dns_commit,
    );
    let e_del = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin.pk(),
            dns_scope_commit: dns_commit,
            ns1_delegation_sig: del_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_del.clone(), None, &[], now + 2)
        .unwrap();
    fx.state.apply_entry(e_del, None).unwrap();

    // Case 1: Owner root grant (owner_epoch=1)
    let g_root = GrantId([0x10; 16]);
    let g_root_sig =
        sign_acme_root_grant(&fx.sk_owner, &fx.group_id, 1, &g_root, &fx.host1.pk(), grant_exp);
    let e_root = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_root,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::RootPen,
            expires_at_unix: grant_exp,
            ns1_grant_sig: g_root_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_root.clone(), None, &[], now + 3)
        .unwrap();
    fx.state.apply_entry(e_root, None).unwrap();

    // Case 2: Owner-issued Sub-Pen grant (owner_epoch=1, subpen_id present, delegation_sig omitted)
    let g_owner_sub = GrantId([0x20; 16]);
    let g_owner_sub_sig = sign_acme_subpen_grant(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &g_owner_sub,
        &fx.host1.pk(),
        &dns_commit,
        grant_exp,
    );
    let e_owner_sub = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_owner_sub,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: dns_commit,
            },
            expires_at_unix: grant_exp,
            ns1_grant_sig: g_owner_sub_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_owner_sub.clone(), None, &[], now + 4)
        .unwrap();
    fx.state.apply_entry(e_owner_sub, None).unwrap();

    // Case 3: Delegated SubPenAdmin grant (owner_epoch=1, subpen_id + delegation_sig present)
    let g_admin_sub = GrantId([0x30; 16]);
    let g_admin_sub_sig = sign_acme_subpen_grant(
        &admin.sk,
        &fx.group_id,
        1,
        &g_admin_sub,
        &fx.host1.pk(),
        &dns_commit,
        grant_exp,
    );
    let e_admin_sub = fx.sign_op(
        &admin.sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_admin_sub,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: dns_commit,
            },
            expires_at_unix: grant_exp,
            ns1_grant_sig: g_admin_sub_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_admin_sub.clone(), None, &[], now + 5)
        .unwrap();
    fx.state.apply_entry(e_admin_sub, None).unwrap();

    let call_verify = |req: &VerifyAcmeGrantRequest| {
        let body = Bytes::from(serde_json::to_vec(req).unwrap());
        let url = verify_url.clone();
        let tls = ns1_tls.clone();
        async move {
            let (st, raw) = post_json_http1(&url, body, None, Some(&tls), Duration::from_secs(3))
                .await
                .unwrap();
            assert_eq!(st, StatusCode::OK);
            let val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            let parsed: VerifyAcmeGrantResponse = serde_json::from_slice(&raw).unwrap();
            (val, parsed)
        }
    };

    let json_keys = |val: &serde_json::Value| -> HashSet<String> {
        val.as_object().unwrap().keys().cloned().collect()
    };

    // Verify Case 1 (Owner RootPen)
    let (v1, r1) = call_verify(&VerifyAcmeGrantRequest {
        group_id: fx.group_id.to_hex(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: fx.sk_owner.public_key().to_hex(),
        grant_id: g_root.to_hex(),
        scope: "root".to_owned(),
        expected_dns_scope_commit: None,
    })
    .await;
    assert!(r1.allowed);
    assert_eq!(r1.owner_epoch, 1);
    assert_eq!(r1.recovery_epoch, 1);
    assert_eq!(r1.expires_at_unix, Some(grant_exp));
    assert_eq!(
        json_keys(&v1),
        HashSet::from([
            "allowed".to_owned(),
            "tier".to_owned(),
            "owner_epoch".to_owned(),
            "recovery_epoch".to_owned(),
            "genesis_pk_owner".to_owned(),
            "genesis_pk_recovery".to_owned(),
            "pk_owner".to_owned(),
            "pk_recovery".to_owned(),
            "issuer_pubkey".to_owned(),
            "expires_at_unix".to_owned(),
            "grant_sig".to_owned(),
        ])
    );
    let r1_sig = Ed25519Signature(
        decode_lower_hex_fixed::<64>(r1.grant_sig.as_deref().unwrap(), "grant_sig").unwrap(),
    );
    let r1_pk_owner = Ed25519PublicKey(
        decode_lower_hex_fixed::<32>(r1.pk_owner.as_deref().unwrap(), "pk_owner").unwrap(),
    );
    verify_acme_root_grant(
        &r1_pk_owner,
        &fx.group_id,
        r1.owner_epoch,
        &g_root,
        &fx.host1.pk(),
        r1.expires_at_unix.unwrap(),
        &r1_sig,
    )
    .unwrap();

    // Verify Case 2 (Owner SubPen: has subpen_id, NO delegation_sig)
    let (v2, r2) = call_verify(&VerifyAcmeGrantRequest {
        group_id: fx.group_id.to_hex(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: fx.sk_owner.public_key().to_hex(),
        grant_id: g_owner_sub.to_hex(),
        scope: "subpen".to_owned(),
        expected_dns_scope_commit: Some(dns_commit.to_hex()),
    })
    .await;
    assert!(r2.allowed);
    assert_eq!(r2.subpen_id.as_deref(), Some(subpen_id.to_hex().as_str()));
    assert!(r2.delegation_sig.is_none());
    assert!(!v2.as_object().unwrap().contains_key("delegation_sig"));
    let r2_sig = Ed25519Signature(
        decode_lower_hex_fixed::<64>(r2.grant_sig.as_deref().unwrap(), "grant_sig").unwrap(),
    );
    verify_acme_subpen_grant(
        &fx.sk_owner.public_key(),
        &fx.group_id,
        r2.owner_epoch,
        &g_owner_sub,
        &fx.host1.pk(),
        &dns_commit,
        r2.expires_at_unix.unwrap(),
        &r2_sig,
    )
    .unwrap();

    // Verify Case 3 (Delegated SubPenAdmin: has subpen_id + delegation_sig + grant_sig)
    let (v3, r3) = call_verify(&VerifyAcmeGrantRequest {
        group_id: fx.group_id.to_hex(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: admin.pk().to_hex(),
        grant_id: g_admin_sub.to_hex(),
        scope: "subpen".to_owned(),
        expected_dns_scope_commit: Some(dns_commit.to_hex()),
    })
    .await;
    assert!(r3.allowed);
    assert_eq!(
        json_keys(&v3),
        HashSet::from([
            "allowed".to_owned(),
            "tier".to_owned(),
            "owner_epoch".to_owned(),
            "recovery_epoch".to_owned(),
            "genesis_pk_owner".to_owned(),
            "genesis_pk_recovery".to_owned(),
            "pk_owner".to_owned(),
            "pk_recovery".to_owned(),
            "issuer_pubkey".to_owned(),
            "expires_at_unix".to_owned(),
            "grant_sig".to_owned(),
            "subpen_id".to_owned(),
            "delegation_sig".to_owned(),
        ])
    );
    let r3_del_sig = Ed25519Signature(
        decode_lower_hex_fixed::<64>(r3.delegation_sig.as_deref().unwrap(), "delegation_sig")
            .unwrap(),
    );
    let r3_grant_sig = Ed25519Signature(
        decode_lower_hex_fixed::<64>(r3.grant_sig.as_deref().unwrap(), "grant_sig").unwrap(),
    );
    verify_acme_subpen_delegation(
        &fx.sk_owner.public_key(),
        &fx.group_id,
        r3.owner_epoch,
        &subpen_id,
        &admin.pk(),
        &dns_commit,
        &r3_del_sig,
    )
    .unwrap();
    verify_acme_subpen_grant(
        &admin.pk(),
        &fx.group_id,
        r3.owner_epoch,
        &g_admin_sub,
        &fx.host1.pk(),
        &dns_commit,
        r3.expires_at_unix.unwrap(),
        &r3_grant_sig,
    )
    .unwrap();

    // Case 4: RotateOwner (owner_epoch=2) + new grant -> includes key_rotations verified under genesis pk_recovery!
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 2, 2, &gmk2);
    let rw2 = wrap_gmk(
        &gmk2,
        &fx.recovery.ek_recovery,
        &fx.group_id,
        2,
        2,
        &fx.recovery.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        2,
        2,
        fx.state.head_seq() + 1,
        &fx.recovery.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let rot_sig = sign_acme_owner_rotate(
        &fx.recovery.sk_recovery,
        &fx.group_id,
        2,
        &new_owner_sk.public_key(),
    );
    let e_rot = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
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
            rollback_to_seq: fx.state.head_seq(),
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rw2,
            directory: dir2,
            ns1_rotate_sig: rot_sig,
        })),
    }
    .sign(&fx.recovery.sk_recovery)
    .unwrap();
    let out_rot = store
        .append_entry(fx.group_id, e_rot.clone(), None, &[], now + 10)
        .unwrap();
    fx.state.apply_entry(e_rot, None).unwrap();

    // Superseded epoch-1 SubPenAdmin grant MUST be denied with owner_epoch=0, recovery_epoch=0 and NO crypto fields!
    let (v_denied, r_denied) = call_verify(&VerifyAcmeGrantRequest {
        group_id: fx.group_id.to_hex(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: admin.pk().to_hex(),
        grant_id: g_admin_sub.to_hex(),
        scope: "subpen".to_owned(),
        expected_dns_scope_commit: Some(dns_commit.to_hex()),
    })
    .await;
    assert!(!r_denied.allowed);
    assert_eq!(r_denied.owner_epoch, 0);
    assert_eq!(r_denied.recovery_epoch, 0);
    assert!(r_denied.reason.is_some());
    assert!(r_denied.key_rotations.is_empty());
    assert_eq!(
        json_keys(&v_denied),
        HashSet::from([
            "allowed".to_owned(),
            "tier".to_owned(),
            "reason".to_owned(),
            "owner_epoch".to_owned(),
            "recovery_epoch".to_owned(),
        ])
    );

    // New epoch-2 grant issued by new_owner_sk includes Genesis-anchored key_rotations!
    let g_epoch2 = GrantId([0x40; 16]);
    let g_epoch2_sig = sign_acme_root_grant(
        &new_owner_sk,
        &fx.group_id,
        2,
        &g_epoch2,
        &fx.host1.pk(),
        grant_exp,
    );
    let e_epoch2 = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: out_rot.seq + 1,
        prev_hash: out_rot.entry_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_epoch2,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::RootPen,
            expires_at_unix: grant_exp,
            ns1_grant_sig: g_epoch2_sig,
        }),
    }
    .sign(&new_owner_sk)
    .unwrap();
    store
        .append_entry(fx.group_id, e_epoch2, None, &[], now + 11)
        .unwrap();

    let (v4, r4) = call_verify(&VerifyAcmeGrantRequest {
        group_id: fx.group_id.to_hex(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: new_owner_sk.public_key().to_hex(),
        grant_id: g_epoch2.to_hex(),
        scope: "root".to_owned(),
        expected_dns_scope_commit: None,
    })
    .await;
    assert!(r4.allowed);
    assert_eq!(r4.owner_epoch, 2);
    assert_eq!(r4.recovery_epoch, 1);
    assert_eq!(r4.expires_at_unix, Some(grant_exp));
    assert_eq!(r4.key_rotations.len(), 1);
    assert_eq!(r4.key_rotations[0].kind, "owner");
    assert_eq!(r4.key_rotations[0].owner_epoch, 2);
    assert_eq!(
        json_keys(&v4),
        HashSet::from([
            "allowed".to_owned(),
            "tier".to_owned(),
            "owner_epoch".to_owned(),
            "recovery_epoch".to_owned(),
            "genesis_pk_owner".to_owned(),
            "genesis_pk_recovery".to_owned(),
            "pk_owner".to_owned(),
            "pk_recovery".to_owned(),
            "issuer_pubkey".to_owned(),
            "expires_at_unix".to_owned(),
            "grant_sig".to_owned(),
            "key_rotations".to_owned(),
        ])
    );
    let r4_rot_sig = Ed25519Signature(
        decode_lower_hex_fixed::<64>(
            r4.key_rotations[0].recovery_sig.as_deref().unwrap(),
            "recovery_sig",
        )
        .unwrap(),
    );
    let r4_grant_sig = Ed25519Signature(
        decode_lower_hex_fixed::<64>(r4.grant_sig.as_deref().unwrap(), "grant_sig").unwrap(),
    );
    verify_acme_owner_rotate(
        &fx.recovery.pk_recovery,
        &fx.group_id,
        2,
        &new_owner_sk.public_key(),
        &r4_rot_sig,
    )
    .unwrap();
    verify_acme_root_grant(
        &new_owner_sk.public_key(),
        &fx.group_id,
        2,
        &g_epoch2,
        &fx.host1.pk(),
        r4.expires_at_unix.unwrap(),
        &r4_grant_sig,
    )
    .unwrap();

    srv.shutdown().await;
}

#[tokio::test]
async fn swinherd_4322_4_sse_watch_lagged_emits_resync_and_closes_without_silent_skip() {
    let mut store_cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    store_cfg.free_max_devices = 500;
    let store = Arc::new(RegistryStore::open_in_memory(store_cfg).unwrap());
    let now = 1_700_000_000_i64;
    let (addr, server) = spawn_public(store.clone(), PublicApiConfig::default(), now).await;
    let client = TestClient::new(addr);

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    let watch_uri = format!("/v2/pens/{}/watch?since_seq=1", fx.group_id.to_hex());
    let mut sse_resp = client.open_sse(&fx.host1.sk, &watch_uri, now).await;
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Push 270 entries (>256 broadcast buffer) while subscriber lags without polling!
    // Use IssueCertGrant entries (lightweight, zero KEM gen per entry).
    for i in 0..270u32 {
        let mut gid_bytes = [0u8; 16];
        gid_bytes[..4].copy_from_slice(&i.to_be_bytes());
        let grant_id = GrantId(gid_bytes);
        let grant_exp = now + 86_400;
        let sig = sign_acme_root_grant(
            &fx.sk_owner,
            &fx.group_id,
            1,
            &grant_id,
            &fx.host1.pk(),
            grant_exp,
        );
        let entry = fx.sign_op(
            &fx.sk_owner,
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: fx.host1.pk(),
                scope: CertGrantScope::RootPen,
                expires_at_unix: grant_exp,
                ns1_grant_sig: sig,
            }),
        );
        store
            .append_entry(fx.group_id, entry.clone(), None, &[], now + (i as i64) + 1)
            .unwrap();
        fx.state.apply_entry(entry, None).unwrap();
    }

    // Drain SSE stream until EOF; MUST see `event: resync` with `"reason":"lagged"` and then
    // immediate clean stream termination (NEVER silent skip to seq 271!).
    let mut collected = String::new();
    let mut saw_resync = false;
    loop {
        let next = tokio::time::timeout(Duration::from_secs(2), sse_resp.body_mut().frame())
            .await
            .expect("lagged SSE stream must emit resync and close cleanly without hanging");
        match next {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    let chunk = String::from_utf8(data.to_vec()).unwrap();
                    if saw_resync {
                        panic!("SSE stream emitted extra frame after resync instead of closing: {chunk}");
                    }
                    collected.push_str(&chunk);
                    if collected.contains("event: resync") {
                        saw_resync = true;
                    }
                }
            }
            Some(Err(err)) => panic!("unexpected SSE read error: {err}"),
            None => break,
        }
    }

    assert!(
        saw_resync,
        "lagged SSE subscriber MUST receive `event: resync`, got: {collected:?}"
    );
    assert!(
        collected.contains("\"reason\":\"lagged\""),
        "resync payload must specify reason=lagged, got: {collected:?}"
    );
    assert!(
        collected.contains("\"missed\":"),
        "resync payload must include missed count, got: {collected:?}"
    );
    assert!(
        !collected.contains("\"seq\":271"),
        "lagged SSE stream must never silently skip to later log_entry events"
    );

    server.abort();
}

#[tokio::test]
async fn swinherd_4322_8_non_owner_sequence_conflict_returns_409_without_freezing() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let (addr, server) = spawn_public(store.clone(), PublicApiConfig::default(), now).await;
    let client = TestClient::new(addr);

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    // Add SubPenAdmin + member device.
    let admin = TestDevice::generate(false);
    let member = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&admin);
    store
        .append_entry(fx.group_id, e2.clone(), None, &[], now + 1)
        .unwrap();
    fx.state.apply_entry(e2, None).unwrap();

    let e3 = fx.sign_add_device(&member);
    store
        .append_entry(fx.group_id, e3.clone(), None, &[], now + 2)
        .unwrap();
    fx.state.apply_entry(e3, None).unwrap();

    let subpen_id = SubPenId([0x88; 16]);
    let dns_commit = DnsScopeCommit([0x77; 32]);
    let del_sig = sign_acme_subpen_delegation(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &subpen_id,
        &admin.pk(),
        &dns_commit,
    );
    let e4 = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin.pk(),
            dns_scope_commit: dns_commit,
            ns1_delegation_sig: del_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e4.clone(), None, &[], now + 3)
        .unwrap();
    fx.state.apply_entry(e4, None).unwrap();

    let entries_path = format!("/v2/pens/{}/entries", fx.group_id.to_hex());
    let equiv_path = format!("/v2/pens/{}/equivocation", fx.group_id.to_hex());

    // Case 1: SubPenAdmin wins seq=5, Owner races at seq=5 -> 409 Conflict WITHOUT freezing!
    let admin_e5 = fx.sign_op(
        &admin.sk,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id,
            device_pubkey: member.pk(),
        }),
    );
    let racing_owner_e5 = fx.sign_add_device(&TestDevice::generate(false));

    let (st_a5, _) = client
        .send_authed(
            &admin.sk,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(admin_e5.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now + 4,
        )
        .await;
    assert_eq!(st_a5, StatusCode::CREATED);
    fx.state.apply_entry(admin_e5, None).unwrap();

    let (st_race_entries, body_race) = client
        .send_authed(
            &fx.sk_owner,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(racing_owner_e5.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now + 5,
        )
        .await;
    assert_eq!(st_race_entries, StatusCode::CONFLICT);
    assert!(!store.get_active_entries(fx.group_id, 0).unwrap().frozen);
    assert!(
        !String::from_utf8_lossy(&body_race).contains("\"frozen\":true"),
        "non-owner race must not freeze: {}",
        String::from_utf8_lossy(&body_race)
    );

    // Submitting that same racing Owner entry to /equivocation MUST ALSO return 409 WITHOUT freezing!
    let (st_race_eq, body_race_eq) = client
        .send_authed(
            &member.sk,
            Method::POST,
            &equiv_path,
            Some("application/json"),
            serde_json::to_vec(&SubmitEquivocationRequest {
                entry_cbor_hex: hex::encode(racing_owner_e5.to_canonical_cbor().unwrap()),
            })
            .unwrap(),
            now + 6,
        )
        .await;
    assert_eq!(st_race_eq, StatusCode::CONFLICT);
    let eq_val: serde_json::Value = serde_json::from_slice(&body_race_eq).unwrap();
    assert_eq!(eq_val["frozen"], false);
    assert!(!store.get_active_entries(fx.group_id, 0).unwrap().frozen);

    // Case 2: Owner wins seq=6, SubPenAdmin races at seq=6 -> 409 Conflict WITHOUT freezing!
    let dev_other = TestDevice::generate(false);
    let owner_e6 = fx.sign_add_device(&dev_other);
    let owner_e6_equiv = fx.sign_add_device(&TestDevice::generate(false));
    let admin_e6_race = fx.sign_op(
        &admin.sk,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id,
            device_pubkey: fx.host1.pk(),
        }),
    );

    let (st_o6, _) = client
        .send_authed(
            &fx.sk_owner,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(owner_e6.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now + 7,
        )
        .await;
    assert_eq!(st_o6, StatusCode::CREATED);
    fx.state.apply_entry(owner_e6, None).unwrap();

    let (st_a6_race, _) = client
        .send_authed(
            &admin.sk,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(admin_e6_race.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now + 8,
        )
        .await;
    assert_eq!(st_a6_race, StatusCode::CONFLICT);
    assert!(!store.get_active_entries(fx.group_id, 0).unwrap().frozen);

    let (st_a6_eq, _) = client
        .send_authed(
            &member.sk,
            Method::POST,
            &equiv_path,
            Some("application/json"),
            serde_json::to_vec(&SubmitEquivocationRequest {
                entry_cbor_hex: hex::encode(admin_e6_race.to_canonical_cbor().unwrap()),
            })
            .unwrap(),
            now + 9,
        )
        .await;
    assert_eq!(st_a6_eq, StatusCode::CONFLICT);
    assert!(!store.get_active_entries(fx.group_id, 0).unwrap().frozen);

    // Case 3: Genuine pk_owner vs pk_owner equivocation at seq=6 STILL freezes -> subsequent write 423 Locked!
    let (st_real_eq, body_real_eq) = client
        .send_authed(
            &fx.sk_owner,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(owner_e6_equiv.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now + 10,
        )
        .await;
    assert_eq!(st_real_eq, StatusCode::CONFLICT);
    let real_eq_json: serde_json::Value = serde_json::from_slice(&body_real_eq).unwrap();
    assert_eq!(real_eq_json["frozen"], true);
    assert!(store.get_active_entries(fx.group_id, 0).unwrap().frozen);

    let e7_blocked = fx.sign_add_device(&TestDevice::generate(false));
    let (st_locked, _) = client
        .send_authed(
            &fx.sk_owner,
            Method::POST,
            &entries_path,
            Some("application/json"),
            serde_json::to_vec(&AppendEntryRequest {
                entry_cbor_hex: hex::encode(e7_blocked.to_canonical_cbor().unwrap()),
                checkpoint_blob_cbor_hex: None,
                wraps: vec![],
            })
            .unwrap(),
            now + 11,
        )
        .await;
    assert_eq!(st_locked, StatusCode::LOCKED);

    server.abort();
}

#[tokio::test]
async fn swinherd_4322_10_unauth_genesis_spam_cannot_exhaust_global_cap() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let api_cfg = PublicApiConfig {
        genesis_rate_window_secs: 3600,
        genesis_max_per_ip_per_window: 10,
        genesis_max_global_per_window: 2,
        ..PublicApiConfig::default()
    };
    let (addr, server) = spawn_public(store.clone(), api_cfg, now).await;
    let client = TestClient::new(addr);

    // 10 unauthenticated junk requests (no auth headers) and 10 invalid-CBOR signed requests
    // MUST NEVER consume the global 2/h Genesis cap!
    for _ in 0..10 {
        let junk = Request::builder()
            .method(Method::POST)
            .uri("/v2/pens")
            .header(header::HOST, addr.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"garbage":true}"#)))
            .unwrap();
        let (st, _) = client.send_raw(junk).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    let junk_sk = Ed25519SecretKey::generate().unwrap();
    for _ in 0..10 {
        let (st, _) = client
            .send_authed(
                &junk_sk,
                Method::POST,
                "/v2/pens",
                Some("application/json"),
                br#"{"entry_cbor_hex":"deadbeef"}"#.to_vec(),
                now,
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // 2 legitimate Genesis creations still succeed (2/2), 3rd hits 429 Too Many Requests!
    for expected in [
        StatusCode::CREATED,
        StatusCode::CREATED,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let fx = PenFixture::new();
        let body = serde_json::to_vec(&CreatePenRequest {
            entry_cbor_hex: hex::encode(fx.genesis.to_canonical_cbor().unwrap()),
            wraps: vec![],
        })
        .unwrap();
        let (st, _) = client
            .send_authed(
                &fx.sk_owner,
                Method::POST,
                "/v2/pens",
                Some("application/json"),
                body,
                now,
            )
            .await;
        assert_eq!(st, expected);
    }

    server.abort();
}

#[tokio::test]
async fn swinherd_4322_10_tight_body_caps_and_bounded_public_connections() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let state = PublicApiState::with_config_and_clock(
        store.clone(),
        relay_sync,
        PublicApiConfig::default(),
        Arc::new(move || now),
    );
    let router = build_public_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Cap concurrent public TCP connections at 2!
    let bounded = BoundedTcpListener::new(listener, 2);
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            bounded,
            router.into_make_service_with_connect_info::<PublicConnectInfo>(),
        )
        .await;
    });
    let client = TestClient::new(addr);

    let fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();
    let gid_hex = fx.group_id.to_hex();

    // 1. Small routes (64 KiB cap): 64 KiB + 1 byte MUST return 413 Payload Too Large!
    let over_small = vec![b'a'; MAX_SMALL_BODY_BYTES + 1];
    for (method, path) in [
        (Method::POST, format!("/v2/pens/{gid_hex}/invites")),
        (
            Method::POST,
            format!("/v2/pens/{gid_hex}/invites/{}/submit", "11".repeat(16)),
        ),
        (Method::PUT, format!("/v2/pens/{gid_hex}/revocation-ack")),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(&path)
            .header(header::HOST, addr.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(over_small.clone())))
            .unwrap();
        let (st, _) = client.send_raw(req).await;
        assert_eq!(
            st,
            StatusCode::PAYLOAD_TOO_LARGE,
            "small route {path} must reject >64 KiB with 413"
        );
    }

    // 2. Large routes (2 MiB cap): 200 KiB passes body limit (reaches auth -> 401, NOT 413),
    //    while 2 MiB + 1 byte returns 413 Payload Too Large!
    let medium_body = vec![b'b'; 200 * 1024];
    let entries_path = format!("/v2/pens/{gid_hex}/entries");
    let req_med = Request::builder()
        .method(Method::POST)
        .uri(&entries_path)
        .header(header::HOST, addr.to_string())
        .body(Full::new(Bytes::from(medium_body)))
        .unwrap();
    let (st_med, _) = client.send_raw(req_med).await;
    assert_eq!(
        st_med,
        StatusCode::UNAUTHORIZED,
        "200 KiB body on /entries must pass 2 MiB body limit and reach auth"
    );

    let over_large = vec![b'c'; MAX_LARGE_BODY_BYTES + 1];
    for path in ["/v2/pens".to_owned(), entries_path] {
        let req_big = Request::builder()
            .method(Method::POST)
            .uri(&path)
            .header(header::HOST, addr.to_string())
            .body(Full::new(Bytes::from(over_large.clone())))
            .unwrap();
        let (st_big, _) = client.send_raw(req_big).await;
        assert_eq!(
            st_big,
            StatusCode::PAYLOAD_TOO_LARGE,
            "large route {path} must reject >2 MiB with 413"
        );
    }

    // 3. Bounded concurrent connections (max = 2): holding 2 open TCP connections stalls a 3rd
    //    until one of the first 2 closes, then the 3rd succeeds immediately!
    let held_1 = TcpStream::connect(addr).await.unwrap();
    let held_2 = TcpStream::connect(addr).await.unwrap();
    // Give the accept loop a moment to accept both sockets and acquire both permits.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let third_handle = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .header(header::HOST, addr.to_string())
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(req).await.unwrap().status()
    });

    // While both permits are held, third request must not complete within 120ms.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        !third_handle.is_finished(),
        "3rd connection must wait while max_public_connections=2 permits are held"
    );

    // Drop one held connection -> permit frees -> 3rd completes 200 OK promptly!
    drop(held_1);
    let st3 = tokio::time::timeout(Duration::from_secs(2), third_handle)
        .await
        .expect("3rd connection must unblock once a permit is released")
        .unwrap();
    assert_eq!(st3, StatusCode::OK);
    drop(held_2);

    server.abort();
}

#[tokio::test]
async fn swinherd_4322_10_sse_per_pen_and_global_caps_return_503_and_release_on_drop() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;
    let api_cfg = PublicApiConfig {
        max_sse_per_pen: 2,
        max_sse_global: 3,
        ..PublicApiConfig::default()
    };
    let (addr, server) = spawn_public(store.clone(), api_cfg, now).await;
    let client = TestClient::new(addr);

    let fx_a = PenFixture::new();
    let fx_b = PenFixture::new();
    store.create_pen(fx_a.genesis.clone(), &[], now).unwrap();
    store.create_pen(fx_b.genesis.clone(), &[], now).unwrap();

    let watch_a = format!("/v2/pens/{}/watch", fx_a.group_id.to_hex());
    let watch_b = format!("/v2/pens/{}/watch", fx_b.group_id.to_hex());

    // Pen A: 2 concurrent SSE streams succeed (2/2 per-pen, 2/3 global).
    let sse_a1 = client.open_sse(&fx_a.host1.sk, &watch_a, now).await;
    assert_eq!(sse_a1.status(), StatusCode::OK);
    let sse_a2 = client.open_sse(&fx_a.host1.sk, &watch_a, now).await;
    assert_eq!(sse_a2.status(), StatusCode::OK);

    // Pen A 3rd stream hits per-pen cap -> 503 Service Unavailable!
    let sse_a3 = client.open_sse(&fx_a.host1.sk, &watch_a, now).await;
    assert_eq!(sse_a3.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Pen B 1st stream succeeds (1/2 per-pen, 3/3 global).
    let sse_b1 = client.open_sse(&fx_b.host1.sk, &watch_b, now).await;
    assert_eq!(sse_b1.status(), StatusCode::OK);

    // Pen B 2nd stream hits global cap (3/3) -> 503 Service Unavailable!
    let sse_b2 = client.open_sse(&fx_b.host1.sk, &watch_b, now).await;
    assert_eq!(sse_b2.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Drop one Pen A stream -> RAII SseConnectionGuard releases slot promptly!
    drop(sse_a1);
    let mut recovered = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let retry = client.open_sse(&fx_a.host1.sk, &watch_a, now).await;
        if retry.status() == StatusCode::OK {
            recovered = true;
            drop(retry);
            break;
        }
    }
    assert!(
        recovered,
        "dropping an SSE watch stream must release its per-pen & global slot"
    );

    drop(sse_a2);
    drop(sse_b1);
    server.abort();
}

#[tokio::test]
async fn swinherd_4322_10_internal_mtls_tls_handshake_timeout_frees_stalled_slots() {
    let pki = TestMtlsPki::generate();
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let pins = Arc::new(RolePinRegistry::new(vec![pki.ns1_pin], vec![pki.billing_pin]).unwrap());
    let server_tls = build_internal_mtls_server_config(
        vec![pki.server_cert.clone()],
        pki.server_key.clone_key(),
        vec![pki.ca_der.clone()],
        pins.clone(),
    )
    .unwrap();
    let verifier = Arc::new(
        BillingProofVerifier::from_pubkey_hex(
            &Ed25519SecretKey::generate().unwrap().public_key().to_hex(),
        )
        .unwrap(),
    );
    // Tight test limits: max_conns = 2, tls_handshake_timeout = 150ms.
    let srv = InternalMtlsServer::spawn_with_limits(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        server_tls,
        InternalApiState::new(store, verifier, relay_sync, pins),
        2,
        Duration::from_millis(150),
    )
    .await
    .unwrap();

    // Open 2 raw TCP connections that NEVER send a TLS ClientHello (saturating all 2 slots!).
    let stalled_1 = TcpStream::connect(srv.local_addr()).await.unwrap();
    let stalled_2 = TcpStream::connect(srv.local_addr()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Real pinned mTLS client connects while both slots are occupied by stalled raw sockets.
    // Because the 150ms TLS handshake timeout drops the stalled sockets and releases permits,
    // the real client MUST succeed cleanly well within 2s!
    let verify_url = format!(
        "https://127.0.0.1:{}/internal/v2/verify-acme-grant",
        srv.local_addr().port()
    );
    let ns1_tls = pki.client_tls(&pki.ns1_cert, &pki.ns1_key);
    let req_body = serde_json::to_vec(&VerifyAcmeGrantRequest {
        group_id: "11".repeat(32),
        host_pubkey: "22".repeat(32),
        signer_pubkey: "33".repeat(32),
        grant_id: "44".repeat(16),
        scope: "root".to_owned(),
        expected_dns_scope_commit: None,
    })
    .unwrap();
    let t0 = std::time::Instant::now();
    let (st, raw) = post_json_http1(
        &verify_url,
        Bytes::from(req_body),
        None,
        Some(&ns1_tls),
        Duration::from_secs(2),
    )
    .await
    .expect("internal mTLS request must succeed after stalled TLS handshakes time out");
    assert_eq!(st, StatusCode::OK);
    let parsed: VerifyAcmeGrantResponse = serde_json::from_slice(&raw).unwrap();
    assert!(!parsed.allowed);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "stalled slots must be freed promptly by TLS handshake timeout"
    );

    drop(stalled_1);
    drop(stalled_2);
    srv.shutdown().await;
}

#[tokio::test]
async fn swinherd_4322_low_request_auth_query_authority_and_sanitized_500s() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-reg-4322-low-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db_path = tmp_dir.join("registry.sqlite");
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open(&db_path, cfg).unwrap());
    let now = 1_700_000_000_i64;

    let api_cfg = PublicApiConfig {
        public_authority: Some("Registry.Hogman.Network:443".to_owned()),
        ..PublicApiConfig::default()
    };
    let (addr, server) = spawn_public(store.clone(), api_cfg, now).await;
    let client = TestClient::new(addr);

    let fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();
    let gid_hex = fx.group_id.to_hex();

    // 1. Valid request signed for canonical prod authority (with :443 normalization) succeeds 200!
    let query_uri = format!("/v2/pens/{gid_hex}/entries?since_seq=0");
    let (st_ok, _) = client
        .send_authed_with_host(
            &fx.host1.sk,
            "registry.hogman.network",
            "Registry.Hogman.Network:443",
            Method::GET,
            &query_uri,
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK);

    // 2. Mutating query string (?since_seq=0 -> ?since_seq=5) invalidates signature -> 401!
    let auth_q0 = sign_request_auth(
        &fx.host1.sk,
        "registry.hogman.network",
        "GET",
        &format!("/v2/pens/{gid_hex}/entries?since_seq=0"),
        &[],
        now,
        client.next_nonce(),
    );
    let mutated_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/v2/pens/{gid_hex}/entries?since_seq=5"))
        .header(header::HOST, "registry.hogman.network")
        .header(HEADER_PUBKEY, auth_q0.pubkey_hex)
        .header(HEADER_TIMESTAMP, auth_q0.timestamp.to_string())
        .header(HEADER_NONCE, auth_q0.nonce_hex)
        .header(HEADER_SIGNATURE, auth_q0.signature_hex)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (st_mut_q, _) = client.send_raw(mutated_req).await;
    assert_eq!(
        st_mut_q,
        StatusCode::UNAUTHORIZED,
        "mutating query string must invalidate Ed25519 request proof"
    );

    // 3. Staging -> Prod replay prevention: request signed for staging authority fails 401
    //    BOTH with staging Host AND if attacker rewrites Host to prod!
    let (st_staging_host, _) = client
        .send_authed_with_host(
            &fx.host1.sk,
            "registry.hogman-test.jp.net",
            "registry.hogman-test.jp.net",
            Method::GET,
            &query_uri,
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_staging_host, StatusCode::UNAUTHORIZED);

    let (st_rewritten_host, _) = client
        .send_authed_with_host(
            &fx.host1.sk,
            "registry.hogman-test.jp.net",
            "registry.hogman.network",
            Method::GET,
            &query_uri,
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_rewritten_host, StatusCode::UNAUTHORIZED);

    // 4. Live HTTP 500 error sanitization on BOTH public API and internal mTLS API:
    //    drop internal SQLite tables via a separate connection and verify NEITHER endpoint
    //    leaks raw `rusqlite` / SQLite table-name strings in the HTTP 500 body!
    let pki = TestMtlsPki::generate();
    let billing_sk = SigningKey::from_bytes(&[0x5A; 32]);
    let billing_verifier = Arc::new(
        BillingProofVerifier::from_pubkey_hex(&hex::encode(billing_sk.verifying_key().to_bytes()))
            .unwrap(),
    );
    let pins = Arc::new(RolePinRegistry::new(vec![pki.ns1_pin], vec![pki.billing_pin]).unwrap());
    let server_tls = build_internal_mtls_server_config(
        vec![pki.server_cert.clone()],
        pki.server_key.clone_key(),
        vec![pki.ca_der.clone()],
        pins.clone(),
    )
    .unwrap();
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let internal_srv = InternalMtlsServer::spawn(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        server_tls,
        InternalApiState::with_clock(
            store.clone(),
            billing_verifier,
            relay_sync,
            pins,
            Arc::new(move || now),
        ),
    )
    .await
    .unwrap();

    // Corrupt SQLite schema externally to trigger real rusqlite errors on both public & internal APIs.
    {
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        raw_conn
            .execute_batch("DROP TABLE log_entries; DROP TABLE billing_applied_events;")
            .unwrap();
    }

    let (st_pub_500, pub_500_body) = client
        .send_authed_with_host(
            &fx.host1.sk,
            "registry.hogman.network",
            "registry.hogman.network",
            Method::GET,
            &query_uri,
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_pub_500, StatusCode::INTERNAL_SERVER_ERROR);
    let pub_500_str = String::from_utf8(pub_500_body.to_vec()).unwrap();
    assert_eq!(pub_500_str, r#"{"error":"internal server error"}"#);
    assert!(!pub_500_str.contains("log_entries"));
    assert!(!pub_500_str.contains("no such table"));

    let billing_tls = pki.client_tls(&pki.billing_cert, &pki.billing_key);
    let billing_url = format!(
        "https://127.0.0.1:{}/internal/v2/set-plan-tier",
        internal_srv.local_addr().port()
    );
    let pay_req = sign_payment_set_plan_tier_request(
        &billing_sk,
        &gid_hex,
        PlanTier::Paid,
        "evt_trigger_500",
        "sub_trigger_500",
        1,
        now - 10,
        now + 600,
    )
    .unwrap();
    let (st_int_500, int_500_body) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&pay_req).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_int_500, StatusCode::INTERNAL_SERVER_ERROR);
    let int_500_str = String::from_utf8(int_500_body.to_vec()).unwrap();
    assert_eq!(int_500_str, r#"{"error":"internal server error"}"#);
    assert!(!int_500_str.contains("billing_applied_events"));
    assert!(!int_500_str.contains("no such table"));

    internal_srv.shutdown().await;
    server.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
