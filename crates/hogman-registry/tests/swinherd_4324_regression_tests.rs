#![forbid(unsafe_code)]

//! Comprehensive Round-2 regression suite for Swinherd `#4324` fixes in `hogman-registry`:
//! - `#4324 #4`: Genesis-anchored `POST /internal/v2/verify-acme-grant` response schema
//!   matching Go `challenge-dns` (`DisallowUnknownFields()`) byte-for-byte across interleaved
//!   `Genesis -> RotateOwner(2) -> RotateRecoveryKey(2) -> RotateOwner(3)` rotations,
//!   post-checkpoint cold-start persistence, and fail-closed `expires_at_unix <= now_unix` expiry.
//! - `#4324` Low: Hardened public HTTP/1.1 server (`PublicHttpServer`) with `10s` header-read
//!   timeout & idle timeout evicting slowloris and idle keep-alive sockets while keeping healthy
//!   SSE `/watch` streams alive cleanly, plus per-caller SSE caps (`503` + RAII release).
//! - `#4324` Low: Paginated `GET /v2/pens/{group_id}/entries?since_seq=&limit=` with default
//!   `200`, max `500`, `400` on `limit=0`, `4 MiB` cumulative byte budget (guaranteed >=1 entry
//!   forward progress), `has_more`, and `next_since_seq`.

use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use hogman_dag::{
    AcmeGrantProofBundle, AddDeviceOp, AuthorityState, CanonicalCbor, CertGrantScope,
    CheckpointBlob, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature,
    EmitCheckpointOp, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId,
    GrantSubPenAdminOp, GroupId, HybridKemKeyPair, IssueCertGrantOp, KeyRotationProof, LogOp,
    RotateOwnerOp, RotateRecoveryKeyOp, ScopeSalt, SigAlg, SignedLogEntry, SubPenId,
    UnsignedLogEntry, WrapAlg, compute_dns_scope_commit, compute_key_commit, encrypt_directory,
    sign_acme_owner_rotate, sign_acme_recovery_rotate, sign_acme_root_grant,
    sign_acme_subpen_delegation, sign_acme_subpen_grant, sign_device_pop, wrap_gmk,
};
use hogman_registry::api::{
    CreatePenRequest, DEFAULT_ENTRIES_PAGE_LIMIT, EntriesResponse, HEADER_NONCE, HEADER_PUBKEY,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, PublicApiConfig, PublicApiState, PublicHttpServer,
    PublicServerConfig, build_public_router, sign_request_auth,
};
use hogman_registry::billing::BillingProofVerifier;
use hogman_registry::internal_api::{
    InternalApiState, InternalMtlsServer, RolePinRegistry, build_internal_mtls_server_config,
};
use hogman_registry::relay_sync::{
    RelaySyncService, build_pinned_mtls_client_config, post_json_http1,
};
use hogman_registry::store::{
    RegistryStore, StoreConfig, VerifyAcmeGrantRequest, VerifyAcmeGrantResponse,
    VerifyAcmeKeyRotation,
};
use hogman_registry::{decode_lower_hex_fixed, ensure_crypto_provider, sha256_bytes};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncWriteExt;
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

    fn sign_add_device(&self, signer: &Ed25519SecretKey, dev: &TestDevice) -> SignedLogEntry {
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
            signer,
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

    fn rotate_owner(
        &mut self,
        rec_sk: &Ed25519SecretKey,
        new_owner_sk: &Ed25519SecretKey,
    ) -> SignedLogEntry {
        let new_owner_epoch = self.state.owner_epoch() + 1;
        let new_gmk = Gmk::generate().unwrap();
        let new_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
        let rollback_to_seq = self.state.head_seq();
        let kc = compute_key_commit(&self.group_id, new_owner_epoch, new_gmk_epoch, &new_gmk);
        let rw = wrap_gmk(
            &new_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            &rec_sk.public_key(),
        )
        .unwrap();
        let dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            rollback_to_seq + 1,
            &rec_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let rot_sig = sign_acme_owner_rotate(
            rec_sk,
            &self.group_id,
            new_owner_epoch,
            &new_owner_sk.public_key(),
        );
        let entry = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: rollback_to_seq + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: new_owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: rec_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch,
                pk_owner_new: new_owner_sk.public_key(),
                pk_owner_new_alg: SigAlg::Ed25519,
                rollback_to_seq,
                revoked_device_pubkeys: BTreeSet::new(),
                gmk_epoch: new_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rw,
                directory: dir,
                ns1_rotate_sig: rot_sig,
            })),
        }
        .sign(rec_sk)
        .unwrap();
        self.gmk = new_gmk;
        entry
    }

    fn rotate_recovery(
        &mut self,
        owner_sk: &Ed25519SecretKey,
        old_rec_sk: &Ed25519SecretKey,
    ) -> (GeneratedRecoveryBundle, SignedLogEntry) {
        let new_rec_epoch = self.state.recovery_epoch() + 1;
        let new_rec = GeneratedRecoveryBundle::generate(
            &self.group_id,
            new_rec_epoch,
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let new_gmk = Gmk::generate().unwrap();
        let new_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
        let kc = compute_key_commit(
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            &new_gmk,
        );
        let rw = wrap_gmk(
            &new_gmk,
            &new_rec.ek_recovery,
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            &new_rec.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            self.state.head_seq() + 1,
            &owner_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let (owner_sig, old_rec_sig) = sign_acme_recovery_rotate(
            owner_sk,
            old_rec_sk,
            &self.group_id,
            self.state.owner_epoch(),
            new_rec_epoch,
            &new_rec.pk_recovery,
        );
        let entry = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: new_rec_epoch,
            author: owner_sk.public_key(),
            co_signer: Some(old_rec_sk.public_key()),
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
                new_recovery_epoch: new_rec_epoch,
                pk_recovery_new: new_rec.pk_recovery,
                pk_recovery_new_alg: SigAlg::Ed25519,
                ek_recovery_new: new_rec.ek_recovery.clone(),
                enc_dk_recovery_new: new_rec.enc_dk_recovery.clone(),
                gmk_epoch: new_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rw,
                directory: dir,
                ns1_recovery_rotate_owner_sig: owner_sig,
                ns1_recovery_rotate_old_sig: old_rec_sig,
            })),
        }
        .co_sign(owner_sk, old_rec_sk)
        .unwrap();
        self.gmk = new_gmk;
        (new_rec, entry)
    }

    fn emit_checkpoint(&self, owner_sk: &Ed25519SecretKey) -> (SignedLogEntry, CheckpointBlob) {
        let blob = self.state.build_checkpoint_blob().unwrap();
        let raw = blob.to_canonical_cbor().unwrap();
        let blob = CheckpointBlob::from_canonical_cbor(&raw).unwrap();
        let entry = self.sign_op(
            owner_sk,
            None,
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        );
        (entry, blob)
    }
}

struct TestClient {
    addr: SocketAddr,
    nonce_seq: AtomicI64,
}

impl TestClient {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            nonce_seq: AtomicI64::new(1),
        }
    }

    fn next_nonce(&self) -> String {
        let n = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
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
        let auth = sign_request_auth(
            sk,
            &host,
            method.as_str(),
            path_and_query,
            &body,
            now_unix,
            self.next_nonce(),
        );
        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, &host)
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex);
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        let req = builder.body(Full::new(Bytes::from(body))).unwrap();
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let st = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (st, bytes)
    }

    async fn open_sse(
        &self,
        sk: &Ed25519SecretKey,
        path_and_query: &str,
        now_unix: i64,
    ) -> hyper::Response<hyper::body::Incoming> {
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
        let req = Request::builder()
            .method(Method::GET)
            .uri(path_and_query)
            .header(header::HOST, &host)
            .header(HEADER_PUBKEY, auth.pubkey_hex)
            .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
            .header(HEADER_NONCE, auth.nonce_hex)
            .header(HEADER_SIGNATURE, auth.signature_hex)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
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
    billing_pin: [u8; 32],
}

impl TestMtlsPki {
    fn generate() -> Self {
        ensure_crypto_provider();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![9, 8, 7, 6]);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "hogman-4324-test-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().clone();

        let mut issuer_params = CertificateParams::default();
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        issuer_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![9, 8, 7, 6]);
        let mut issuer_dn = DistinguishedName::new();
        issuer_dn.push(DnType::CommonName, "hogman-4324-test-ca");
        issuer_params.distinguished_name = issuer_dn;
        let issuer = Issuer::new(issuer_params, ca_key);

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::default();
        srv_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();
        let server_cert = srv_cert.der().clone();
        let server_key = PrivateKeyDer::Pkcs8(srv_key.serialize_der().into());
        let server_pin = sha256_bytes(server_cert.as_ref());

        let mk_client = || {
            let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut p = CertificateParams::default();
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let c = p.signed_by(&k, &issuer).unwrap();
            let der = c.der().clone();
            let pin = sha256_bytes(der.as_ref());
            (der, PrivateKeyDer::Pkcs8(k.serialize_der().into()), pin)
        };
        let (ns1_cert, ns1_key, ns1_pin) = mk_client();
        let (_billing_cert, _billing_key, billing_pin) = mk_client();

        Self {
            ca_der,
            server_cert,
            server_key,
            server_pin,
            ns1_cert,
            ns1_key,
            ns1_pin,
            billing_pin,
        }
    }

    fn ns1_tls(&self) -> Arc<rustls::ClientConfig> {
        build_pinned_mtls_client_config(
            vec![self.ns1_cert.clone()],
            self.ns1_key.clone_key(),
            vec![self.ca_der.clone()],
            vec![self.server_pin],
        )
        .unwrap()
    }
}

/// Reconstructs an [`AcmeGrantProofBundle`] strictly from the wire [`VerifyAcmeGrantResponse`]
/// JSON (mirroring Go `challenge-dns`'s zero-CBOR verification without trusting registry state).
fn proof_bundle_from_wire(resp: &VerifyAcmeGrantResponse) -> AcmeGrantProofBundle {
    let dec_pk = |opt: &Option<String>, f: &str| {
        Ed25519PublicKey(decode_lower_hex_fixed::<32>(opt.as_deref().unwrap(), f).unwrap())
    };
    let dec_sig = |opt: &Option<String>, f: &str| {
        Ed25519Signature(decode_lower_hex_fixed::<64>(opt.as_deref().unwrap(), f).unwrap())
    };

    let key_rotations = resp
        .key_rotations
        .iter()
        .map(|step| match step.kind.as_str() {
            "owner" => KeyRotationProof::Owner {
                owner_epoch: step.owner_epoch,
                new_pk_owner: dec_pk(&step.new_pk_owner, "new_pk_owner"),
                recovery_sig: dec_sig(&step.recovery_sig, "recovery_sig"),
            },
            "recovery" => KeyRotationProof::Recovery {
                owner_epoch: step.owner_epoch,
                recovery_epoch: step.recovery_epoch.unwrap(),
                new_pk_recovery: dec_pk(&step.new_pk_recovery, "new_pk_recovery"),
                owner_sig: dec_sig(&step.owner_sig, "owner_sig"),
                old_recovery_sig: dec_sig(&step.old_recovery_sig, "old_recovery_sig"),
            },
            other => panic!("unexpected rotation kind {other:?}"),
        })
        .collect();

    AcmeGrantProofBundle {
        owner_epoch: resp.owner_epoch,
        recovery_epoch: resp.recovery_epoch,
        genesis_pk_owner: dec_pk(&resp.genesis_pk_owner, "genesis_pk_owner"),
        genesis_pk_recovery: dec_pk(&resp.genesis_pk_recovery, "genesis_pk_recovery"),
        pk_owner: dec_pk(&resp.pk_owner, "pk_owner"),
        pk_recovery: dec_pk(&resp.pk_recovery, "pk_recovery"),
        issuer_pubkey: dec_pk(&resp.issuer_pubkey, "issuer_pubkey"),
        expires_at_unix: resp.expires_at_unix.unwrap(),
        grant_sig: dec_sig(&resp.grant_sig, "grant_sig"),
        subpen_id: resp
            .subpen_id
            .as_deref()
            .map(|h| SubPenId(decode_lower_hex_fixed::<16>(h, "subpen_id").unwrap())),
        delegation_sig: resp
            .delegation_sig
            .as_deref()
            .map(|h| Ed25519Signature(decode_lower_hex_fixed::<64>(h, "delegation_sig").unwrap())),
        key_rotations,
    }
}

#[tokio::test]
async fn swinherd_4324_4_interleaved_rotations_mtls_roundtrip_and_expiry_enforcement() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-reg-4324-interleaved-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("registry.sqlite");

    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open(&db_path, cfg.clone()).unwrap());
    let base_now = 1_700_000_000_i64;
    let grant_exp = 1_800_000_000_i64;
    let clock = Arc::new(AtomicI64::new(grant_exp - 10));

    let pki = TestMtlsPki::generate();
    let pins = Arc::new(RolePinRegistry::new(vec![pki.ns1_pin], vec![pki.billing_pin]).unwrap());
    let billing_verifier = Arc::new(
        BillingProofVerifier::from_pubkey_hex(
            &Ed25519SecretKey::generate().unwrap().public_key().to_hex(),
        )
        .unwrap(),
    );

    let spawn_mtls = |st: Arc<RegistryStore>, clk: Arc<AtomicI64>| {
        let server_tls = build_internal_mtls_server_config(
            vec![pki.server_cert.clone()],
            pki.server_key.clone_key(),
            vec![pki.ca_der.clone()],
            pins.clone(),
        )
        .unwrap();
        let relay_sync = Arc::new(RelaySyncService::new(st.clone(), vec![], None));
        let state = InternalApiState::with_clock(
            st,
            billing_verifier.clone(),
            relay_sync,
            pins.clone(),
            Arc::new(move || clk.load(Ordering::Relaxed)),
        );
        async move {
            InternalMtlsServer::spawn(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), server_tls, state)
                .await
                .unwrap()
        }
    };

    // Build interleaved rotation history:
    // Genesis(O1, R1) -> RotateOwner(O2, ep=2) -> RotateRecoveryKey(R2, rec_ep=2) -> RotateOwner(O3, ep=3)
    let mut fx = PenFixture::new();
    let o1_sk = fx.sk_owner.clone();
    let o1_pk = o1_sk.public_key();
    let r1_sk = fx.recovery.sk_recovery.clone();
    let r1_pk = r1_sk.public_key();

    store.create_pen(fx.genesis.clone(), &[], base_now).unwrap();

    let admin = TestDevice::generate(false);
    let e_add_admin = fx.sign_add_device(&o1_sk, &admin);
    store
        .append_entry(fx.group_id, e_add_admin.clone(), None, &[], base_now + 1)
        .unwrap();
    fx.state.apply_entry(e_add_admin, None).unwrap();

    // Rotation 1: RotateOwner(O1 -> O2, owner_epoch = 2, recovery_epoch = 1)
    let o2_sk = Ed25519SecretKey::generate().unwrap();
    let e_rot_o2 = fx.rotate_owner(&r1_sk, &o2_sk);
    store
        .append_entry(fx.group_id, e_rot_o2.clone(), None, &[], base_now + 10)
        .unwrap();
    fx.state.apply_entry(e_rot_o2, None).unwrap();

    // Rotation 2: RotateRecoveryKey(R1 -> R2, owner_epoch = 2, recovery_epoch = 2)
    let (r2_bundle, e_rot_r2) = fx.rotate_recovery(&o2_sk, &r1_sk);
    store
        .append_entry(fx.group_id, e_rot_r2.clone(), None, &[], base_now + 20)
        .unwrap();
    fx.state.apply_entry(e_rot_r2, None).unwrap();

    // Rotation 3: RotateOwner(O2 -> O3, owner_epoch = 3, recovery_epoch = 2, signed by R2)
    let o3_sk = Ed25519SecretKey::generate().unwrap();
    let e_rot_o3 = fx.rotate_owner(&r2_bundle.sk_recovery, &o3_sk);
    store
        .append_entry(fx.group_id, e_rot_o3.clone(), None, &[], base_now + 30)
        .unwrap();
    fx.state.apply_entry(e_rot_o3, None).unwrap();

    // Delegate SubPenAdmin under O3 (owner_epoch = 3)
    let subpen_id = SubPenId([0x7c; 16]);
    let scope_salt = ScopeSalt([0x4d; 32]);
    let dns_commit = compute_dns_scope_commit(&fx.group_id, "eng", &scope_salt).unwrap();
    let del_sig = sign_acme_subpen_delegation(
        &o3_sk,
        &fx.group_id,
        3,
        &subpen_id,
        &admin.pk(),
        &dns_commit,
    );
    let e_del = fx.sign_op(
        &o3_sk,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin.pk(),
            dns_scope_commit: dns_commit,
            ns1_delegation_sig: del_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_del.clone(), None, &[], base_now + 40)
        .unwrap();
    fx.state.apply_entry(e_del, None).unwrap();

    // Issue RootPen grant (by O3) and SubPen grant (by delegated SubPenAdmin) in owner_epoch = 3
    let root_gid = GrantId([0x11; 16]);
    let root_sig =
        sign_acme_root_grant(&o3_sk, &fx.group_id, 3, &root_gid, &fx.host1.pk(), grant_exp);
    let e_root = fx.sign_op(
        &o3_sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_gid,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::RootPen,
            expires_at_unix: grant_exp,
            ns1_grant_sig: root_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_root.clone(), None, &[], base_now + 50)
        .unwrap();
    fx.state.apply_entry(e_root, None).unwrap();

    let sub_gid = GrantId([0x22; 16]);
    let sub_sig = sign_acme_subpen_grant(
        &admin.sk,
        &fx.group_id,
        3,
        &sub_gid,
        &fx.host1.pk(),
        &dns_commit,
        grant_exp,
    );
    let e_sub = fx.sign_op(
        &admin.sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: sub_gid,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: dns_commit,
            },
            expires_at_unix: grant_exp,
            ns1_grant_sig: sub_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_sub.clone(), None, &[], base_now + 60)
        .unwrap();
    fx.state.apply_entry(e_sub, None).unwrap();

    // Emit checkpoint so we can also test post-GC cold-start persistence!
    let (e_cp, cp_blob) = fx.emit_checkpoint(&o3_sk);
    store
        .append_entry(
            fx.group_id,
            e_cp.clone(),
            Some(cp_blob.clone()),
            &[],
            base_now + 70,
        )
        .unwrap();
    fx.state.apply_entry(e_cp, Some(cp_blob)).unwrap();

    let srv = spawn_mtls(store.clone(), clock.clone()).await;
    let verify_url = format!(
        "https://127.0.0.1:{}/internal/v2/verify-acme-grant",
        srv.local_addr().port()
    );
    let ns1_tls = pki.ns1_tls();

    let call_verify = |url: &str, req: &VerifyAcmeGrantRequest| {
        let body = Bytes::from(serde_json::to_vec(req).unwrap());
        let url = url.to_owned();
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

    let root_req = VerifyAcmeGrantRequest {
        group_id: fx.group_id.to_hex(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: o3_sk.public_key().to_hex(),
        grant_id: root_gid.to_hex(),
        scope: "root".to_owned(),
        expected_dns_scope_commit: None,
    };
    let sub_req = VerifyAcmeGrantRequest {
        group_id: fx.group_id.to_hex(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: admin.pk().to_hex(),
        grant_id: sub_gid.to_hex(),
        scope: "subpen".to_owned(),
        expected_dns_scope_commit: Some(dns_commit.to_hex()),
    };

    // 1. Live mTLS verify at now = grant_exp - 10: BOTH RootPen & SubPenAdmin proofs succeed!
    let (v_root, r_root) = call_verify(&verify_url, &root_req).await;
    assert!(r_root.allowed);
    assert_eq!(r_root.owner_epoch, 3);
    assert_eq!(r_root.recovery_epoch, 2);
    assert_eq!(r_root.genesis_pk_owner.as_deref(), Some(o1_pk.to_hex().as_str()));
    assert_eq!(r_root.genesis_pk_recovery.as_deref(), Some(r1_pk.to_hex().as_str()));
    assert_eq!(r_root.pk_owner.as_deref(), Some(o3_sk.public_key().to_hex().as_str()));
    assert_eq!(r_root.pk_recovery.as_deref(), Some(r2_bundle.pk_recovery.to_hex().as_str()));
    assert_eq!(r_root.expires_at_unix, Some(grant_exp));
    assert_eq!(r_root.key_rotations.len(), 3);

    // Verify exact per-step JSON keys matching Go challenge-dns DisallowUnknownFields()!
    let rots_json = v_root.get("key_rotations").unwrap().as_array().unwrap();
    assert_eq!(rots_json.len(), 3);
    assert_eq!(
        json_keys(&rots_json[0]),
        HashSet::from([
            "kind".to_owned(),
            "owner_epoch".to_owned(),
            "new_pk_owner".to_owned(),
            "recovery_sig".to_owned(),
        ])
    );
    assert_eq!(
        json_keys(&rots_json[1]),
        HashSet::from([
            "kind".to_owned(),
            "owner_epoch".to_owned(),
            "recovery_epoch".to_owned(),
            "new_pk_recovery".to_owned(),
            "owner_sig".to_owned(),
            "old_recovery_sig".to_owned(),
        ])
    );
    assert_eq!(
        json_keys(&rots_json[2]),
        HashSet::from([
            "kind".to_owned(),
            "owner_epoch".to_owned(),
            "new_pk_owner".to_owned(),
            "recovery_sig".to_owned(),
        ])
    );
    // Double-check roundtrip deserialization into VerifyAcmeKeyRotation with deny_unknown_fields:
    let roundtrip_rots: Vec<VerifyAcmeKeyRotation> =
        serde_json::from_value(v_root.get("key_rotations").unwrap().clone()).unwrap();
    assert_eq!(roundtrip_rots, r_root.key_rotations);

    // Independently verify reconstructed Genesis-anchored proof bundle (zero trust in registry)!
    let root_bundle = proof_bundle_from_wire(&r_root);
    root_bundle
        .verify(&fx.group_id, &root_gid, &fx.host1.pk(), None, Some(grant_exp - 1))
        .expect("reconstructed interleaved 3-rotation RootPen proof must verify from group_id");

    let (v_sub, r_sub) = call_verify(&verify_url, &sub_req).await;
    assert!(r_sub.allowed);
    assert_eq!(r_sub.owner_epoch, 3);
    assert_eq!(r_sub.recovery_epoch, 2);
    assert_eq!(r_sub.key_rotations.len(), 3);
    assert_eq!(
        json_keys(&v_sub),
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
            "key_rotations".to_owned(),
        ])
    );
    let sub_bundle = proof_bundle_from_wire(&r_sub);
    sub_bundle
        .verify(
            &fx.group_id,
            &sub_gid,
            &fx.host1.pk(),
            Some(&dns_commit),
            Some(grant_exp - 1),
        )
        .expect("reconstructed interleaved 3-rotation SubPenAdmin proof must verify from group_id");

    // 2. Expiry enforcement boundary: now == grant_exp and now > grant_exp MUST deny fail-closed!
    for expired_now in [grant_exp, grant_exp + 3600] {
        clock.store(expired_now, Ordering::Relaxed);
        let (v_exp, r_exp) = call_verify(&verify_url, &root_req).await;
        assert!(!r_exp.allowed, "expired grant at now={expired_now} must be denied");
        assert_eq!(r_exp.owner_epoch, 0);
        assert_eq!(r_exp.recovery_epoch, 0);
        assert!(r_exp.genesis_pk_owner.is_none());
        assert!(r_exp.genesis_pk_recovery.is_none());
        assert!(r_exp.expires_at_unix.is_none());
        assert!(r_exp.key_rotations.is_empty());
        assert_eq!(
            json_keys(&v_exp),
            HashSet::from([
                "allowed".to_owned(),
                "tier".to_owned(),
                "reason".to_owned(),
                "owner_epoch".to_owned(),
                "recovery_epoch".to_owned(),
            ])
        );
    }

    srv.shutdown().await;
    drop(store);

    // 3. Reopen SQLite store after 30-day GC (cold-start from spine + CheckpointBlob) and confirm
    //    complete interleaved 3-rotation chain persists intact!
    let reopened = Arc::new(RegistryStore::open(&db_path, cfg).unwrap());
    let _ = reopened.gc_expired(base_now + 40 * 86_400).unwrap();
    clock.store(grant_exp - 1, Ordering::Relaxed);
    let srv2 = spawn_mtls(reopened, clock).await;
    let verify_url2 = format!(
        "https://127.0.0.1:{}/internal/v2/verify-acme-grant",
        srv2.local_addr().port()
    );
    let (_, r_cold) = call_verify(&verify_url2, &sub_req).await;
    assert!(r_cold.allowed);
    assert_eq!(r_cold, r_sub);
    proof_bundle_from_wire(&r_cold)
        .verify(
            &fx.group_id,
            &sub_gid,
            &fx.host1.pk(),
            Some(&dns_commit),
            Some(grant_exp - 1),
        )
        .unwrap();

    srv2.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn swinherd_4324_public_listener_slowloris_header_timeout_idle_eviction_and_sse_survival() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let now = 1_700_000_000_i64;

    let api_cfg = PublicApiConfig {
        genesis_rate_window_secs: 3600,
        genesis_max_per_ip_per_window: 1,
        genesis_max_global_per_window: 10,
        ..PublicApiConfig::default()
    };
    let state = PublicApiState::with_config_and_clock(
        store.clone(),
        relay_sync,
        api_cfg,
        Arc::new(move || now),
    );
    let router = build_public_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv = PublicHttpServer::spawn_with_listener(
        listener,
        router,
        PublicServerConfig {
            max_connections: 2,
            header_read_timeout: Duration::from_millis(150),
            idle_timeout: Duration::from_secs(5),
        },
    )
    .unwrap();
    let addr = srv.local_addr();
    let client = TestClient::new(addr);

    // 1. Saturate ALL 2 connection permits with slowloris sockets (one sends 0 bytes, one sends partial headers).
    let slow_zero = TcpStream::connect(addr).await.unwrap();
    let mut slow_partial = TcpStream::connect(addr).await.unwrap();
    slow_partial
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // A legitimate client connecting right now MUST NOT stay locked out: once the 150ms
    // header_read_timeout fires, both slowloris sockets are dropped and /healthz succeeds 200!
    let t0 = std::time::Instant::now();
    let st = tokio::time::timeout(Duration::from_secs(2), async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .header(header::HOST, addr.to_string())
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(req).await.unwrap().status()
    })
    .await
    .expect("legitimate request must complete promptly after slowloris header_read_timeout");
    assert_eq!(st, StatusCode::OK);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "slowloris slots must be reclaimed quickly"
    );
    drop(slow_zero);
    drop(slow_partial);

    // 2. Idle HTTP/1.1 keep-alive socket MUST also be evicted after header_read_timeout (150ms)!
    let idle_tcp = TcpStream::connect(addr).await.unwrap();
    let (mut keep_sender, keep_conn) = http1::handshake(TokioIo::new(idle_tcp)).await.unwrap();
    let keep_task = tokio::spawn(keep_conn);
    let ka_req = Request::builder()
        .method(Method::GET)
        .uri("/healthz")
        .header(header::HOST, addr.to_string())
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(keep_sender.send_request(ka_req).await.unwrap().status(), StatusCode::OK);
    // Leave keep-alive connection idle -> server closes it once 150ms header_read_timeout elapses!
    let _ = tokio::time::timeout(Duration::from_secs(2), keep_task)
        .await
        .expect("idle HTTP/1.1 keep-alive connection must be closed by server timeout");
    drop(keep_sender);

    // Wait briefly for connection task exit and verify zero active connections remain.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(srv.active_connections(), 0);

    // 3. Peer ConnectInfo works cleanly on PublicHttpServer (per-IP Genesis cap = 1 enforced!).
    let fx1 = PenFixture::new();
    let body1 = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(fx1.genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st1, _) = client
        .send_authed(
            &fx1.sk_owner,
            Method::POST,
            "/v2/pens",
            Some("application/json"),
            body1,
            now,
        )
        .await;
    assert_eq!(st1, StatusCode::CREATED);

    let fx2 = PenFixture::new();
    let body2 = serde_json::to_vec(&CreatePenRequest {
        entry_cbor_hex: hex::encode(fx2.genesis.to_canonical_cbor().unwrap()),
        wraps: vec![],
    })
    .unwrap();
    let (st2, _) = client
        .send_authed(
            &fx2.sk_owner,
            Method::POST,
            "/v2/pens",
            Some("application/json"),
            body2,
            now,
        )
        .await;
    assert_eq!(st2, StatusCode::TOO_MANY_REQUESTS);

    // 4. Long-lived SSE /watch stream MUST survive strictly PAST header_read_timeout (400ms > 150ms)
    //    and still receive live log_entry events cleanly!
    let watch_uri = format!("/v2/pens/{}/watch?since_seq=1", fx1.group_id.to_hex());
    let mut sse_resp = client.open_sse(&fx1.host1.sk, &watch_uri, now).await;
    assert_eq!(sse_resp.status(), StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(350)).await;

    let dev2 = TestDevice::generate(false);
    let e2 = fx1.sign_add_device(&fx1.sk_owner, &dev2);
    store
        .append_entry(fx1.group_id, e2, None, &[], now + 5)
        .unwrap();

    let mut received = String::new();
    let got_event = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(frame) = sse_resp.body_mut().frame().await {
            let f = frame.unwrap();
            if let Some(d) = f.data_ref() {
                received.push_str(&String::from_utf8_lossy(d));
                if received.contains("event: log_entry") && received.contains("\"seq\":2") {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap();
    assert!(
        got_event,
        "SSE watch stream must survive past header_read_timeout and deliver seq=2; got: {received}"
    );

    drop(sse_resp);
    srv.shutdown().await;
}

#[tokio::test]
async fn swinherd_4324_per_caller_sse_cap_returns_503_and_releases_on_drop() {
    let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let now = 1_700_000_000_i64;

    let api_cfg = PublicApiConfig {
        max_sse_per_caller: 2,
        max_sse_per_pen: 10,
        max_sse_global: 20,
        ..PublicApiConfig::default()
    };
    let state = PublicApiState::with_config_and_clock(
        store.clone(),
        relay_sync,
        api_cfg,
        Arc::new(move || now),
    );
    let router = build_public_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv = PublicHttpServer::spawn_with_listener(listener, router, PublicServerConfig::default())
        .unwrap();
    let client = TestClient::new(srv.local_addr());

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();
    let dev2 = TestDevice::generate(false);
    let e2 = fx.sign_add_device(&fx.sk_owner, &dev2);
    store
        .append_entry(fx.group_id, e2.clone(), None, &[], now + 1)
        .unwrap();
    fx.state.apply_entry(e2, None).unwrap();

    let watch_uri = format!("/v2/pens/{}/watch", fx.group_id.to_hex());

    // Caller A (host1) opens 2 concurrent SSE streams -> both 200 OK.
    let a1 = client.open_sse(&fx.host1.sk, &watch_uri, now).await;
    assert_eq!(a1.status(), StatusCode::OK);
    let a2 = client.open_sse(&fx.host1.sk, &watch_uri, now).await;
    assert_eq!(a2.status(), StatusCode::OK);

    // Caller A 3rd SSE stream hits per-caller cap (2) -> 503 Service Unavailable!
    let a3 = client.open_sse(&fx.host1.sk, &watch_uri, now).await;
    assert_eq!(a3.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Caller B (dev2) in the SAME pen has its own per-caller budget -> 200 OK!
    let b1 = client.open_sse(&dev2.sk, &watch_uri, now).await;
    assert_eq!(b1.status(), StatusCode::OK);

    // Dropping one of Caller A's streams releases Caller A's per-caller slot promptly!
    drop(a1);
    let mut recovered = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let retry = client.open_sse(&fx.host1.sk, &watch_uri, now).await;
        if retry.status() == StatusCode::OK {
            recovered = true;
            drop(retry);
            break;
        }
    }
    assert!(
        recovered,
        "dropping an SSE stream must release its per-caller slot via RAII guard"
    );

    drop(a2);
    drop(b1);
    srv.shutdown().await;
}

#[tokio::test]
async fn swinherd_4324_paginated_entries_catchup_limit_validation_and_byte_budget() {
    let mut store_cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
    store_cfg.free_max_devices = 500;
    let store = Arc::new(RegistryStore::open_in_memory(store_cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let now = 1_700_000_000_i64;

    let state = PublicApiState::with_config_and_clock(
        store.clone(),
        relay_sync,
        PublicApiConfig::default(),
        Arc::new(move || now),
    );
    let router = build_public_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv = PublicHttpServer::spawn_with_listener(listener, router, PublicServerConfig::default())
        .unwrap();
    let client = TestClient::new(srv.local_addr());

    let mut fx = PenFixture::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    // Append 235 lightweight IssueCertGrant entries -> total 236 active entries (seq 1..=236).
    let grant_exp = now + 86_400;
    for i in 0..235u32 {
        let mut gid_bytes = [0u8; 16];
        gid_bytes[..4].copy_from_slice(&i.to_be_bytes());
        let gid = GrantId(gid_bytes);
        let sig =
            sign_acme_root_grant(&fx.sk_owner, &fx.group_id, 1, &gid, &fx.host1.pk(), grant_exp);
        let entry = fx.sign_op(
            &fx.sk_owner,
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid,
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
    assert_eq!(fx.state.head_seq(), 236);
    let gid_hex = fx.group_id.to_hex();

    // 1. limit=0 MUST be rejected with 400 Bad Request!
    let (st_zero, _) = client
        .send_authed(
            &fx.host1.sk,
            Method::GET,
            &format!("/v2/pens/{gid_hex}/entries?since_seq=0&limit=0"),
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_zero, StatusCode::BAD_REQUEST);

    // 2. Default pagination (no limit param): page 1 returns 200 entries with has_more=true,
    //    page 2 returns remaining 36 entries with has_more=false, page 3 returns 0 entries.
    let (st_p1, raw_p1) = client
        .send_authed(
            &fx.host1.sk,
            Method::GET,
            &format!("/v2/pens/{gid_hex}/entries?since_seq=0"),
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_p1, StatusCode::OK);
    let p1: EntriesResponse = serde_json::from_slice(&raw_p1).unwrap();
    assert_eq!(p1.entries.len(), DEFAULT_ENTRIES_PAGE_LIMIT);
    assert_eq!(p1.entries.first().unwrap().seq, 1);
    assert_eq!(p1.entries.last().unwrap().seq, 200);
    assert!(p1.has_more);
    assert_eq!(p1.next_since_seq, 200);
    assert_eq!(p1.head_seq, 236);

    let (st_p2, raw_p2) = client
        .send_authed(
            &fx.host1.sk,
            Method::GET,
            &format!("/v2/pens/{gid_hex}/entries?since_seq={}", p1.next_since_seq),
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_p2, StatusCode::OK);
    let p2: EntriesResponse = serde_json::from_slice(&raw_p2).unwrap();
    assert_eq!(p2.entries.len(), 36);
    assert_eq!(p2.entries.first().unwrap().seq, 201);
    assert_eq!(p2.entries.last().unwrap().seq, 236);
    assert!(!p2.has_more);
    assert_eq!(p2.next_since_seq, 236);

    let (st_p3, raw_p3) = client
        .send_authed(
            &fx.host1.sk,
            Method::GET,
            &format!("/v2/pens/{gid_hex}/entries?since_seq={}", p2.next_since_seq),
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_p3, StatusCode::OK);
    let p3: EntriesResponse = serde_json::from_slice(&raw_p3).unwrap();
    assert!(p3.entries.is_empty());
    assert!(!p3.has_more);
    assert_eq!(p3.next_since_seq, 236);

    // 3. Explicit multi-page catch-up with ?limit=10 across 24 pages returns strictly contiguous 1..=236!
    let mut cursor = 0u64;
    let mut collected_seqs = Vec::new();
    let mut pages = 0usize;
    loop {
        let (st, raw) = client
            .send_authed(
                &fx.host1.sk,
                Method::GET,
                &format!("/v2/pens/{gid_hex}/entries?since_seq={cursor}&limit=10"),
                None,
                vec![],
                now,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let page: EntriesResponse = serde_json::from_slice(&raw).unwrap();
        pages += 1;
        assert!(page.entries.len() <= 10);
        for e in &page.entries {
            collected_seqs.push(e.seq);
        }
        assert_eq!(page.next_since_seq, page.entries.last().unwrap().seq);
        cursor = page.next_since_seq;
        if !page.has_more {
            break;
        }
    }
    assert_eq!(pages, 24);
    assert_eq!(collected_seqs, (1..=236u64).collect::<Vec<_>>());

    // 4. Oversized limit (?limit=9999) clamps safely to MAX_ENTRIES_PAGE_LIMIT (500) without error.
    let (st_clamped, raw_clamped) = client
        .send_authed(
            &fx.host1.sk,
            Method::GET,
            &format!("/v2/pens/{gid_hex}/entries?since_seq=0&limit=9999"),
            None,
            vec![],
            now,
        )
        .await;
    assert_eq!(st_clamped, StatusCode::OK);
    let clamped: EntriesResponse = serde_json::from_slice(&raw_clamped).unwrap();
    assert_eq!(clamped.entries.len(), 236);
    assert!(!clamped.has_more);
    assert_eq!(clamped.next_since_seq, 236);

    // 5. Cumulative byte budget enforcement guarantees at least 1 entry even when budget < 1 entry,
    //    and stops before exceeding the budget on subsequent entries so clients always make progress!
    let tiny_budget = store
        .get_active_entries_with_budget(fx.group_id, 0, Some(50), 1)
        .unwrap();
    assert_eq!(tiny_budget.entries.len(), 1);
    assert_eq!(tiny_budget.entries[0].seq, 1);
    assert!(tiny_budget.has_more);
    assert_eq!(tiny_budget.next_since_seq, 1);

    let mut budget_cursor = 0u64;
    let mut budget_seqs = Vec::new();
    let mut budget_pages = 0usize;
    loop {
        // Budget of 2,500 bytes fits only a handful of entries per page, well below limit=200.
        let page = store
            .get_active_entries_with_budget(fx.group_id, budget_cursor, Some(200), 2_500)
            .unwrap();
        budget_pages += 1;
        assert!(!page.entries.is_empty());
        for e in &page.entries {
            budget_seqs.push(e.seq);
        }
        budget_cursor = page.next_since_seq;
        if !page.has_more {
            break;
        }
    }
    assert!(
        budget_pages > 10,
        "byte budget must split 236 entries across multiple pages (got {budget_pages})"
    );
    assert_eq!(budget_seqs, (1..=236u64).collect::<Vec<_>>());

    srv.shutdown().await;
}
