#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, CertGrantScope, DirectorySnapshot, DnsScopeCommit,
    Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId,
    GrantSubPenAdminOp, GroupId, HybridKemKeyPair, IssueCertGrantOp, LogOp, RevokeDeviceOp,
    RevokeGrantOp, RevokeSubPenAdminOp, RotateOwnerOp, SigAlg, SignedLogEntry, SubPenId,
    UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_acme_owner_rotate,
    sign_acme_root_grant, sign_acme_subpen_delegation, sign_acme_subpen_grant, sign_device_pop,
    wrap_gmk,
};
use hogman_registry::api::{
    AppendEntryRequest, CreatePenRequest, HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE,
    HEADER_TIMESTAMP, PublicApiState, SubmitEquivocationRequest, build_public_router,
    sign_request_auth,
};
use hogman_registry::billing::{
    BillingProofVerifier, SetPlanTierRequest, SetPlanTierResponse,
    sign_cancel_set_plan_tier_request, sign_payment_set_plan_tier_request,
};
use hogman_registry::internal_api::{
    InternalApiState, InternalMtlsServer, RolePinRegistry, build_internal_mtls_server_config,
};
use hogman_registry::relay_sync::{
    Ns1TargetConfig, RelayAclEntry, RelayAclUpdate, RelayPlanTier, RelaySyncService,
    RelayTargetConfig, build_pinned_mtls_client_config, post_json_http1,
};
use hogman_registry::store::{
    Ns1RevokeNotice, RegistryStore, StoreConfig, VerifyAcmeGrantRequest, VerifyAcmeGrantResponse,
};
use hogman_registry::{
    PlanTier, decode_lower_hex_fixed, ensure_crypto_provider, sha256_bytes,
};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as hyper_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;

/// Exact Go V2 golden billing test vectors for cross-language parity verification.
const GOLDEN_SEED_HEX: &str =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const GOLDEN_PUBKEY_HEX: &str =
    "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
const GOLDEN_GROUP_ID_HEX: &str =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const GOLDEN_PAYMENT_PAYLOAD: &str = "hogman-payment-proof-v2\n0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\nwork\ncs_test_vector_0001\nsub_vector_0001\n7\n1700000000\n1700000900\n";
const GOLDEN_PAYMENT_SIG_HEX: &str = "7d59c019f135d05879693d88d7aade713fa71c89daea32ab0cb82c7969800eeb03ec0b3e6d7f06ed14419a4dfbd3fd92e10e06143a53ac2f89469d8f74d6e602";
const GOLDEN_CANCEL_PAYLOAD: &str = "hogman-cancel-confirmed/v2\n0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\nevt_cancel_vector_0001\nsub_vector_0001\n8\n1700000000\n1700000900\n";
const GOLDEN_CANCEL_SIG_HEX: &str = "88587cbaf1792c96131afab46ddb53b781feaaa1f19a12c5000200046f497b043112b99273c105695037d919c33250bf0c431af3cadcbf71537af9b00a6f9d09";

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
    unknown_cert: CertificateDer<'static>,
    unknown_key: PrivateKeyDer<'static>,
}

impl TestMtlsPki {
    fn generate() -> Self {
        ensure_crypto_provider();

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0xAA, 0xBB, 0xCC, 0xDD]);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "hogman-internal-test-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = CertificateDer::from(ca_cert.der().to_vec());

        let mut issuer_params = CertificateParams::default();
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        issuer_params.key_identifier_method =
            KeyIdMethod::PreSpecified(vec![0xAA, 0xBB, 0xCC, 0xDD]);
        let mut issuer_dn = DistinguishedName::new();
        issuer_dn.push(DnType::CommonName, "hogman-internal-test-ca");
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
            let cert_der = CertificateDer::from(cert.der().to_vec());
            let pin = sha256_bytes(cert_der.as_ref());
            let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
            (cert_der, key_der, pin)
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
            let cert_der = CertificateDer::from(cert.der().to_vec());
            let pin = sha256_bytes(cert_der.as_ref());
            let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
            (cert_der, key_der, pin)
        };

        let (server_cert, server_key, server_pin) = issue_server("registry.internal");
        let (ns1_cert, ns1_key, ns1_pin) = issue_client("ns1.internal");
        let (billing_cert, billing_key, billing_pin) = issue_client("billing.internal");
        let (unknown_cert, unknown_key, _) = issue_client("unpinned.internal");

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
            unknown_cert,
            unknown_key,
        }
    }

    fn client_tls(
        &self,
        cert: &CertificateDer<'static>,
        key: &PrivateKeyDer<'static>,
        server_pin: [u8; 32],
    ) -> Arc<rustls::ClientConfig> {
        build_pinned_mtls_client_config(
            vec![cert.clone()],
            key.clone_key(),
            vec![self.ca_der.clone()],
            vec![server_pin],
        )
        .unwrap()
    }
}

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

struct PenHelper {
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    recovery: GeneratedRecoveryBundle,
    host1: TestDevice,
    gmk: Gmk,
    state: AuthorityState,
    genesis: SignedLogEntry,
}

impl PenHelper {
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

    fn add_device_op(&self, dev: &TestDevice) -> SignedLogEntry {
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

/// Loopback `hogman-relay` ACL receiver implementing `crates/hogman-relay/src/acl.rs`
/// `POST /internal/acl` wire schema, sequence ordering, `409 resync_required`, and Bearer auth.
struct RelayAclReceiver {
    addr: SocketAddr,
    state: Arc<Mutex<RelayReceiverState>>,
    force_gap_once: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Default)]
struct RelayReceiverState {
    applied_seq: u64,
    initialized: bool,
    peers: HashMap<String, RelayAclEntry>,
    snapshot_count: usize,
    delta_count: usize,
}

impl RelayAclReceiver {
    async fn spawn(expected_bearer: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(RelayReceiverState::default()));
        let force_gap_once = Arc::new(AtomicBool::new(false));
        let bearer = expected_bearer.to_owned();

        let st_loop = state.clone();
        let gap_loop = force_gap_once.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let st = st_loop.clone();
                let gap = gap_loop.clone();
                let tok = bearer.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st = st.clone();
                        let gap = gap.clone();
                        let tok = tok.clone();
                        async move {
                            let expected_hdr = format!("Bearer {tok}");
                            let auth_ok = req
                                .headers()
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                == Some(expected_hdr.as_str());
                            if !auth_ok {
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(Full::new(Bytes::from_static(
                                            br#"{"error":"unauthorized"}"#,
                                        )))
                                        .unwrap(),
                                );
                            }
                            if req.method() != Method::POST || req.uri().path() != "/internal/acl" {
                                return Ok(Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            let raw = req.into_body().collect().await.unwrap().to_bytes();
                            let update: RelayAclUpdate = serde_json::from_slice(&raw).unwrap();
                            let mut guard = st.lock().unwrap();
                            match update {
                                RelayAclUpdate::Snapshot { seq, entries } => {
                                    guard.snapshot_count += 1;
                                    guard.applied_seq = seq;
                                    guard.initialized = true;
                                    guard.peers.clear();
                                    for e in entries {
                                        guard.peers.insert(e.peer_id_hex.clone(), e);
                                    }
                                    let body = serde_json::json!({
                                        "status": "applied",
                                        "applied_seq": seq,
                                        "revoked_count": 0
                                    })
                                    .to_string();
                                    Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap())
                                }
                                RelayAclUpdate::Delta {
                                    seq,
                                    upserts,
                                    revocations_hex,
                                } => {
                                    if gap.swap(false, Ordering::AcqRel)
                                        || !guard.initialized
                                        || seq > guard.applied_seq + 1
                                    {
                                        let body = serde_json::json!({
                                            "status": "resync_required",
                                            "resync_required": true,
                                            "applied_seq": guard.applied_seq,
                                            "expected_seq": guard.applied_seq + 1,
                                            "received_seq": seq
                                        })
                                        .to_string();
                                        return Ok(Response::builder()
                                            .status(StatusCode::CONFLICT)
                                            .header(header::CONTENT_TYPE, "application/json")
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap());
                                    }
                                    guard.delta_count += 1;
                                    guard.applied_seq = seq;
                                    for e in upserts {
                                        guard.peers.insert(e.peer_id_hex.clone(), e);
                                    }
                                    for rev in revocations_hex {
                                        if let Some(p) = guard.peers.get_mut(&rev) {
                                            p.active = false;
                                        }
                                    }
                                    let body = serde_json::json!({
                                        "status": "applied",
                                        "applied_seq": seq,
                                        "revoked_count": 0
                                    })
                                    .to_string();
                                    Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap())
                                }
                            }
                        }
                    });
                    let _ = hyper_http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });
        Self {
            addr,
            state,
            force_gap_once,
            task,
        }
    }
}

struct Ns1RevokeReceiver {
    addr: SocketAddr,
    notices: Arc<Mutex<Vec<Ns1RevokeNotice>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Ns1RevokeReceiver {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let notices = Arc::new(Mutex::new(Vec::new()));
        let notices_loop = notices.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let n = notices_loop.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let n = n.clone();
                        async move {
                            assert_eq!(req.method(), Method::POST);
                            assert_eq!(req.uri().path(), "/v1/revoke-host");
                            let raw = req.into_body().collect().await.unwrap().to_bytes();
                            let parsed: Ns1RevokeNotice = serde_json::from_slice(&raw).unwrap();
                            n.lock().unwrap().push(parsed);
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from_static(
                                        br#"{"ok":true,"purged":1}"#,
                                    )))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper_http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });
        Self {
            addr,
            notices,
            task,
        }
    }
}

#[tokio::test]
async fn pinned_tls13_mtls_roles_live_acme_grants_golden_billing_and_relay_sync() {
    let pki = TestMtlsPki::generate();
    let relay_a = RelayAclReceiver::spawn("relay-secret-a").await;
    let relay_b = RelayAclReceiver::spawn("relay-secret-b").await;
    let ns1_rx = Ns1RevokeReceiver::spawn().await;

    let relay_a_url = "https://relay-a.example".to_owned();
    let relay_b_url = "https://relay-b.example".to_owned();
    let mut store_cfg = StoreConfig::new(vec![relay_a_url.clone(), relay_b_url.clone()]).unwrap();
    store_cfg.free_max_devices = 2; // Tight cap to test Paid->Free grandfathering cleanly!
    let store = Arc::new(RegistryStore::open_in_memory(store_cfg).unwrap());

    let relay_sync = Arc::new(RelaySyncService::new(
        store.clone(),
        vec![
            RelayTargetConfig {
                relay_url: relay_a_url.clone(),
                admin_base_url: format!("http://{}", relay_a.addr),
                bearer_token: Some("relay-secret-a".to_owned()),
                tls_config: None,
                allow_insecure_http: true,
            },
            RelayTargetConfig {
                relay_url: relay_b_url.clone(),
                admin_base_url: format!("http://{}", relay_b.addr),
                bearer_token: Some("relay-secret-b".to_owned()),
                tls_config: None,
                allow_insecure_http: true,
            },
        ],
        Some(Ns1TargetConfig {
            base_url: format!("http://{}", ns1_rx.addr),
            tls_config: None,
            timeout: Duration::from_secs(2),
            allow_insecure_http: true,
        }),
    ));

    // Configure role-scoped pinned TLS 1.3 mTLS internal server.
    // Verify disjoint-role invariant rejects overlapping pins!
    assert!(RolePinRegistry::new(vec![pki.ns1_pin], vec![pki.ns1_pin]).is_err());
    let pin_registry = Arc::new(RolePinRegistry::new(vec![pki.ns1_pin], vec![pki.billing_pin]).unwrap());
    let server_tls = build_internal_mtls_server_config(
        vec![pki.server_cert.clone()],
        pki.server_key.clone_key(),
        vec![pki.ca_der.clone()],
        pin_registry.clone(),
    )
    .unwrap();

    let billing_verifier =
        Arc::new(BillingProofVerifier::from_pubkey_hex(GOLDEN_PUBKEY_HEX).unwrap());
    let clock = Arc::new(AtomicI64::new(1_700_000_100));
    let clock_clone = clock.clone();
    let internal_state = InternalApiState::with_clock(
        store.clone(),
        billing_verifier.clone(),
        relay_sync.clone(),
        pin_registry,
        Arc::new(move || clock_clone.load(Ordering::Relaxed)),
    );
    let srv = InternalMtlsServer::spawn(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        server_tls,
        internal_state,
    )
    .await
    .unwrap();
    let base_https = format!("https://127.0.0.1:{}", srv.local_addr().port());

    let ns1_tls = pki.client_tls(&pki.ns1_cert, &pki.ns1_key, pki.server_pin);
    let billing_tls = pki.client_tls(&pki.billing_cert, &pki.billing_key, pki.server_pin);
    let unknown_tls = pki.client_tls(&pki.unknown_cert, &pki.unknown_key, pki.server_pin);
    let bad_server_pin_tls = pki.client_tls(&pki.ns1_cert, &pki.ns1_key, [0x00; 32]);

    // -----------------------------------------------------------------------
    // 1. Setup pen using deterministic Genesis GroupID (BLAKE3(pk_owner, pk_recovery))
    //    and confirm exact Go golden billing proofs verify byte-for-byte.
    // -----------------------------------------------------------------------
    let mut fx = PenHelper::new();
    let pen_gid_hex = fx.group_id.to_hex();
    let genesis_outcome = store
        .create_pen(fx.genesis.clone(), &[], 1_700_000_000)
        .unwrap();
    let pinned_relay = genesis_outcome.pinned_relay_url.clone();
    relay_sync
        .push_delta(genesis_outcome.relay_delta.as_ref().unwrap())
        .await;

    // Verify Free relay pin enforced on initial relay ACL snapshot!
    {
        let st_a = relay_a.state.lock().unwrap();
        let st_b = relay_b.state.lock().unwrap();
        let h1_hex = fx.host1.pk().to_hex();
        if pinned_relay == relay_a_url {
            assert_eq!(st_a.peers.get(&h1_hex).unwrap().tier, RelayPlanTier::Free);
            assert!(st_a.peers.get(&h1_hex).unwrap().active);
            assert!(!st_b.peers.contains_key(&h1_hex));
        } else {
            assert_eq!(st_b.peers.get(&h1_hex).unwrap().tier, RelayPlanTier::Free);
            assert!(st_b.peers.get(&h1_hex).unwrap().active);
            assert!(!st_a.peers.contains_key(&h1_hex));
        }
    }

    // Add Sub-Pen Admin (admin1) and configure Sub-Pen + Root & Sub-Pen CertGrants.
    let admin1 = TestDevice::generate(false);
    let e_add_admin = fx.add_device_op(&admin1);
    let out = store
        .append_entry(fx.group_id, e_add_admin.clone(), None, &[], 1_700_000_010)
        .unwrap();
    fx.state.apply_entry(e_add_admin, None).unwrap();
    relay_sync.push_delta(out.relay_delta.as_ref().unwrap()).await;

    let subpen_id = SubPenId([0x55; 16]);
    let dns_commit = DnsScopeCommit([0x77; 32]);
    let ns1_delegation_sig = sign_acme_subpen_delegation(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &subpen_id,
        &admin1.pk(),
        &dns_commit,
    );
    let e_grant_admin = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin1.pk(),
            dns_scope_commit: dns_commit,
            ns1_delegation_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_grant_admin.clone(), None, &[], 1_700_000_020)
        .unwrap();
    fx.state.apply_entry(e_grant_admin, None).unwrap();

    let test_grant_exp = 1_800_000_000_i64;
    let grant_root = GrantId([0xA1; 16]);
    let ns1_root_sig = sign_acme_root_grant(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &grant_root,
        &fx.host1.pk(),
        test_grant_exp,
    );
    let e_issue_root = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: grant_root,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::RootPen,
            expires_at_unix: test_grant_exp,
            ns1_grant_sig: ns1_root_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_issue_root.clone(), None, &[], 1_700_000_030)
        .unwrap();
    fx.state.apply_entry(e_issue_root, None).unwrap();

    let grant_sub = GrantId([0xB2; 16]);
    let ns1_sub_sig = sign_acme_subpen_grant(
        &admin1.sk,
        &fx.group_id,
        1,
        &grant_sub,
        &fx.host1.pk(),
        &dns_commit,
        test_grant_exp,
    );
    let e_issue_sub = fx.sign_op(
        &admin1.sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: grant_sub,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: dns_commit,
            },
            expires_at_unix: test_grant_exp,
            ns1_grant_sig: ns1_sub_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_issue_sub.clone(), None, &[], 1_700_000_040)
        .unwrap();
    fx.state.apply_entry(e_issue_sub, None).unwrap();

    // -----------------------------------------------------------------------
    // 2. Real TLS 1.3 pinned mTLS handshake & role isolation enforcement
    // -----------------------------------------------------------------------
    let verify_url = format!("{base_https}/internal/v2/verify-acme-grant");
    let billing_url = format!("{base_https}/internal/v2/set-plan-tier");

    let valid_root_req = VerifyAcmeGrantRequest {
        group_id: pen_gid_hex.clone(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: fx.sk_owner.public_key().to_hex(),
        grant_id: grant_root.to_hex(),
        scope: "root".to_owned(),
        expected_dns_scope_commit: None,
    };

    // Unpinned client cert (even signed by same CA!) MUST fail at TLS 1.3 handshake!
    assert!(
        post_json_http1(
            &verify_url,
            Bytes::from(serde_json::to_vec(&valid_root_req).unwrap()),
            None,
            Some(&unknown_tls),
            Duration::from_secs(3),
        )
        .await
        .is_err()
    );

    // Wrong server SHA-256 pin MUST fail at TLS 1.3 handshake!
    assert!(
        post_json_http1(
            &verify_url,
            Bytes::from(serde_json::to_vec(&valid_root_req).unwrap()),
            None,
            Some(&bad_server_pin_tls),
            Duration::from_secs(3),
        )
        .await
        .is_err()
    );

    // Billing cert CANNOT call /internal/v2/verify-acme-grant -> 403 Forbidden!
    let (st_cross_1, _) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&valid_root_req).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_cross_1, StatusCode::FORBIDDEN);

    // Unknown JSON field rejected by #[serde(deny_unknown_fields)] -> 400 Bad Request!
    let (st_unknown_field, _) = post_json_http1(
        &verify_url,
        Bytes::from(
            serde_json::json!({
                "group_id": pen_gid_hex,
                "host_pubkey": fx.host1.pk().to_hex(),
                "signer_pubkey": fx.sk_owner.public_key().to_hex(),
                "grant_id": grant_root.to_hex(),
                "scope": "root",
                "extra_bogus": true
            })
            .to_string(),
        ),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_unknown_field, StatusCode::BAD_REQUEST);

    // -----------------------------------------------------------------------
    // 3. Live verify-acme-grant: root PASS, subpen PASS, wrong commit FAIL
    // -----------------------------------------------------------------------
    let (st, raw) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&valid_root_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    let resp_root: VerifyAcmeGrantResponse = serde_json::from_slice(&raw).unwrap();
    assert!(resp_root.allowed);
    assert_eq!(resp_root.tier, "free");
    assert_eq!(resp_root.owner_epoch, 1);
    assert_eq!(resp_root.recovery_epoch, 1);
    assert_eq!(resp_root.genesis_pk_owner.as_deref(), Some(fx.sk_owner.public_key().to_hex().as_str()));
    assert_eq!(resp_root.genesis_pk_recovery.as_deref(), Some(fx.recovery.pk_recovery.to_hex().as_str()));
    assert_eq!(resp_root.pk_owner.as_deref(), Some(fx.sk_owner.public_key().to_hex().as_str()));
    assert_eq!(resp_root.pk_recovery.as_deref(), Some(fx.recovery.pk_recovery.to_hex().as_str()));
    assert_eq!(resp_root.issuer_pubkey.as_deref(), Some(fx.sk_owner.public_key().to_hex().as_str()));
    assert_eq!(resp_root.expires_at_unix, Some(test_grant_exp));
    assert_eq!(resp_root.grant_sig.as_deref(), Some(hex::encode(ns1_root_sig.as_bytes()).as_str()));
    assert!(resp_root.subpen_id.is_none());
    assert!(resp_root.delegation_sig.is_none());
    assert!(resp_root.key_rotations.is_empty());

    let valid_sub_req = VerifyAcmeGrantRequest {
        group_id: pen_gid_hex.clone(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: admin1.pk().to_hex(),
        grant_id: grant_sub.to_hex(),
        scope: "subpen".to_owned(),
        expected_dns_scope_commit: Some(dns_commit.to_hex()),
    };
    let (st, raw) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&valid_sub_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    let resp_sub: VerifyAcmeGrantResponse = serde_json::from_slice(&raw).unwrap();
    assert!(resp_sub.allowed);
    assert_eq!(resp_sub.tier, "free");
    assert_eq!(resp_sub.owner_epoch, 1);
    assert_eq!(resp_sub.recovery_epoch, 1);
    assert_eq!(resp_sub.expires_at_unix, Some(test_grant_exp));
    assert_eq!(resp_sub.subpen_id.as_deref(), Some(subpen_id.to_hex().as_str()));
    assert_eq!(resp_sub.delegation_sig.as_deref(), Some(hex::encode(ns1_delegation_sig.as_bytes()).as_str()));
    assert_eq!(resp_sub.grant_sig.as_deref(), Some(hex::encode(ns1_sub_sig.as_bytes()).as_str()));
    assert!(resp_sub.key_rotations.is_empty());

    // Wrong dns_scope_commit MUST be denied!
    let mut bad_commit_req = valid_sub_req.clone();
    bad_commit_req.expected_dns_scope_commit = Some(DnsScopeCommit([0x99; 32]).to_hex());
    let (st, raw) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&bad_commit_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    let resp_bad_commit: VerifyAcmeGrantResponse = serde_json::from_slice(&raw).unwrap();
    assert!(!resp_bad_commit.allowed);

    // -----------------------------------------------------------------------
    // 4. Golden Go->Rust billing proofs verified byte-for-byte + live mTLS billing
    // -----------------------------------------------------------------------
    let golden_pay_vector = SetPlanTierRequest {
        group_id: GOLDEN_GROUP_ID_HEX.to_owned(),
        tier: "work".to_owned(),
        proof_type: "payment".to_owned(),
        proof_payload: GOLDEN_PAYMENT_PAYLOAD.to_owned(),
        signature_hex: GOLDEN_PAYMENT_SIG_HEX.to_owned(),
        event_id: "cs_test_vector_0001".to_owned(),
        subscription_id: "sub_vector_0001".to_owned(),
        billing_seq: 7,
    };
    billing_verifier
        .verify_request(&golden_pay_vector, 1_700_000_100)
        .unwrap();
    let golden_cancel_vector = SetPlanTierRequest {
        group_id: GOLDEN_GROUP_ID_HEX.to_owned(),
        tier: "free".to_owned(),
        proof_type: "cancel".to_owned(),
        proof_payload: GOLDEN_CANCEL_PAYLOAD.to_owned(),
        signature_hex: GOLDEN_CANCEL_SIG_HEX.to_owned(),
        event_id: "evt_cancel_vector_0001".to_owned(),
        subscription_id: "sub_vector_0001".to_owned(),
        billing_seq: 8,
    };
    billing_verifier
        .verify_request(&golden_cancel_vector, 1_700_000_100)
        .unwrap();

    let seed = decode_lower_hex_fixed::<32>(GOLDEN_SEED_HEX, "seed").unwrap();
    let billing_sk = SigningKey::from_bytes(&seed);

    let golden_pay_req = sign_payment_set_plan_tier_request(
        &billing_sk,
        &pen_gid_hex,
        PlanTier::Work,
        "cs_test_vector_0001",
        "sub_vector_0001",
        7,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();

    // ns1 cert CANNOT call /internal/v2/set-plan-tier -> 403 Forbidden!
    let (st_cross_2, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&golden_pay_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_cross_2, StatusCode::FORBIDDEN);

    // Force a sequence gap on relay_b to prove automatic 409 resync_required -> Snapshot recovery!
    relay_b.force_gap_once.store(true, Ordering::Release);

    // Billing cert posts EXACT Go golden payment proof (work, seq=7) -> 200 OK!
    let (st_pay, raw_pay) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&golden_pay_req).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_pay, StatusCode::OK, "{}", String::from_utf8_lossy(&raw_pay));
    let pay_resp: SetPlanTierResponse = serde_json::from_slice(&raw_pay).unwrap();
    assert!(pay_resp.ok);
    assert_eq!(pay_resp.tier, "work");
    assert_eq!(pay_resp.billing_seq, 7);
    assert!(!pay_resp.already_applied);

    // Verify relay_b recovered via Snapshot AND BOTH relays now authorize peers at tier="paid"!
    {
        let st_a = relay_a.state.lock().unwrap();
        let st_b = relay_b.state.lock().unwrap();
        let h1_hex = fx.host1.pk().to_hex();
        assert_eq!(st_a.peers.get(&h1_hex).unwrap().tier, RelayPlanTier::Paid);
        assert!(st_a.peers.get(&h1_hex).unwrap().active);
        assert_eq!(st_b.peers.get(&h1_hex).unwrap().tier, RelayPlanTier::Paid);
        assert!(st_b.peers.get(&h1_hex).unwrap().active);
        assert!(st_b.snapshot_count >= 2, "relay_b must have resynced via Snapshot after 409");
    }

    // Replaying exact same golden payment event MUST return already_applied: true (idempotent)!
    let (st_pay_dup, raw_pay_dup) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&golden_pay_req).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_pay_dup, StatusCode::OK);
    let pay_dup: SetPlanTierResponse = serde_json::from_slice(&raw_pay_dup).unwrap();
    assert!(pay_dup.already_applied);

    // Paid/Work unlocks full relay fleet + ACME tier="work" + devices above Free cap (2)!
    let entries_snap = store.get_active_entries(fx.group_id, 0).unwrap();
    assert_eq!(entries_snap.plan_tier, PlanTier::Work);
    assert_eq!(entries_snap.allowed_relay_urls.len(), 2);

    let (st, raw) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&valid_root_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    let resp_work: VerifyAcmeGrantResponse = serde_json::from_slice(&raw).unwrap();
    assert!(resp_work.allowed);
    assert_eq!(resp_work.tier, "work");

    // Add 3rd device (exceeds free_max_devices=2, allowed on Work!).
    let host2 = TestDevice::generate(true);
    let e_add_h2 = fx.add_device_op(&host2);
    let out_h2 = store
        .append_entry(fx.group_id, e_add_h2.clone(), None, &[], 1_700_000_050)
        .unwrap();
    fx.state.apply_entry(e_add_h2, None).unwrap();
    relay_sync
        .push_delta(out_h2.relay_delta.as_ref().unwrap())
        .await;

    // -----------------------------------------------------------------------
    // 5. Signed cancel proof -> Paid->Free grandfathering + Free relay pin!
    // -----------------------------------------------------------------------
    let golden_cancel_req = sign_cancel_set_plan_tier_request(
        &billing_sk,
        &pen_gid_hex,
        "evt_cancel_vector_0001",
        "sub_vector_0001",
        8,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_can, raw_can) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&golden_cancel_req).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_can, StatusCode::OK, "{}", String::from_utf8_lossy(&raw_can));
    let can_resp: SetPlanTierResponse = serde_json::from_slice(&raw_can).unwrap();
    assert!(can_resp.ok);
    assert_eq!(can_resp.tier, "free");
    assert_eq!(can_resp.billing_seq, 8);
    assert!(!can_resp.already_applied);

    // Existing 3 devices are GRANDFATHERED (not kicked!), while 4th AddDevice is BLOCKED,
    // allowed_relay_urls shrinks immediately to [pinned_relay], and non-pinned relay revokes peers!
    let free_snap = store.get_active_entries(fx.group_id, 0).unwrap();
    assert_eq!(free_snap.plan_tier, PlanTier::Free);
    assert_eq!(free_snap.allowed_relay_urls, vec![pinned_relay.clone()]);
    assert!(
        store
            .inspect_caller_role(fx.group_id, &host2.pk())
            .unwrap()
            .is_active_device
    );

    let dev4_blocked = TestDevice::generate(false);
    let e_add_blocked = fx.add_device_op(&dev4_blocked);
    assert!(
        store
            .append_entry(fx.group_id, e_add_blocked, None, &[], 1_700_000_060)
            .is_err(),
        "new AddDevice above Free cap must be blocked after Paid->Free downgrade"
    );

    {
        let st_a = relay_a.state.lock().unwrap();
        let st_b = relay_b.state.lock().unwrap();
        let h1_hex = fx.host1.pk().to_hex();
        if pinned_relay == relay_a_url {
            assert_eq!(st_a.peers.get(&h1_hex).unwrap().tier, RelayPlanTier::Free);
            assert!(st_a.peers.get(&h1_hex).unwrap().active);
            assert!(!st_b.peers.get(&h1_hex).unwrap().active);
        } else {
            assert_eq!(st_b.peers.get(&h1_hex).unwrap().tier, RelayPlanTier::Free);
            assert!(st_b.peers.get(&h1_hex).unwrap().active);
            assert!(!st_a.peers.get(&h1_hex).unwrap().active);
        }
    }

    // -----------------------------------------------------------------------
    // 6. ReplacedSubs & stale billing_seq rejection
    // -----------------------------------------------------------------------
    let pay_sub2 = sign_payment_set_plan_tier_request(
        &billing_sk,
        &pen_gid_hex,
        PlanTier::Paid,
        "evt_sub2_start",
        "sub_replaced_0002",
        9,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_s2, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&pay_sub2).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_s2, StatusCode::OK);

    // Replace sub_replaced_0002 with sub_active_0003 (records sub_replaced_0002 in billing_replaced_subs).
    let pay_sub3 = sign_payment_set_plan_tier_request(
        &billing_sk,
        &pen_gid_hex,
        PlanTier::Work,
        "evt_sub3_takeover",
        "sub_active_0003",
        10,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_s3, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&pay_sub3).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_s3, StatusCode::OK);

    // Stale cancel for replaced sub_replaced_0002 MUST be rejected 409 Conflict!
    let stale_cancel = sign_cancel_set_plan_tier_request(
        &billing_sk,
        &pen_gid_hex,
        "evt_stale_cancel_sub2",
        "sub_replaced_0002",
        11,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_stale_sub, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&stale_cancel).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_stale_sub, StatusCode::CONFLICT);

    // Stale billing_seq (seq=9 <= current 10) with fresh event_id MUST fail 409 Conflict!
    let stale_seq_req = sign_payment_set_plan_tier_request(
        &billing_sk,
        &pen_gid_hex,
        PlanTier::Paid,
        "evt_stale_seq_9",
        "sub_active_0003",
        9,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_stale_seq, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&stale_seq_req).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_stale_seq, StatusCode::CONFLICT);

    // -----------------------------------------------------------------------
    // 7. RevokeGrant, RevokeDevice(host), Equivocation Freeze & ns1 revoke-host hook!
    // -----------------------------------------------------------------------
    let e_rev_grant = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::RevokeGrant(RevokeGrantOp {
            grant_id: grant_sub,
        }),
    );
    let out_rg = store
        .append_entry(fx.group_id, e_rev_grant.clone(), None, &[], 1_700_000_070)
        .unwrap();
    fx.state.apply_entry(e_rev_grant, None).unwrap();
    relay_sync.fire_ns1_revokes(out_rg.ns1_notices).await;

    // Revoked grant MUST immediately return allowed: false!
    let (st, raw) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&valid_sub_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    let resp_rev_sub: VerifyAcmeGrantResponse = serde_json::from_slice(&raw).unwrap();
    assert!(!resp_rev_sub.allowed);

    // Revoke host1 -> root grant immediately denied + ns1 notified + relay revoked!
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 1, 2, &gmk2);
    let rw2 = wrap_gmk(
        &gmk2,
        &fx.recovery.ek_recovery,
        &fx.group_id,
        1,
        2,
        &fx.recovery.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        2,
        fx.state.head_seq() + 1,
        &fx.sk_owner.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let e_rev_h1 = fx.sign_op(
        &fx.sk_owner,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: fx.host1.pk(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rw2,
            directory: dir2,
        })),
    );
    let out_rh1 = store
        .append_entry(fx.group_id, e_rev_h1.clone(), None, &[], 1_700_000_080)
        .unwrap();
    fx.state.apply_entry(e_rev_h1, None).unwrap();
    relay_sync
        .push_delta(out_rh1.relay_delta.as_ref().unwrap())
        .await;
    relay_sync.fire_ns1_revokes(out_rh1.ns1_notices).await;

    let (st, raw) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&valid_root_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert!(!serde_json::from_slice::<VerifyAcmeGrantResponse>(&raw).unwrap().allowed);

    // Verify ns1 received exact revoke-host calls for BOTH RevokeGrant and RevokeDevice(host1)!
    {
        let notices = ns1_rx.notices.lock().unwrap();
        assert_eq!(notices.len(), 2);
        assert_eq!(notices[0].grant_id.as_deref(), Some(grant_sub.to_hex().as_str()));
        assert_eq!(notices[1].host_pubkey.as_deref(), Some(fx.host1.pk().to_hex().as_str()));
    }

    // Issue root grant for host2, freeze pen via equivocation proof -> grant DENIED -> RotateOwner -> UNFREEZES!
    let grant_h2 = GrantId([0xC3; 16]);
    let seq_before_h2_grant = fx.state.head_seq();
    let hash_before_h2_grant = fx.state.head_hash();
    let ns1_h2_sig = sign_acme_root_grant(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &grant_h2,
        &host2.pk(),
        test_grant_exp,
    );
    let e_issue_h2 = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: grant_h2,
            host_pubkey: host2.pk(),
            scope: CertGrantScope::RootPen,
            expires_at_unix: test_grant_exp,
            ns1_grant_sig: ns1_h2_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_issue_h2.clone(), None, &[], 1_700_000_090)
        .unwrap();
    fx.state.apply_entry(e_issue_h2, None).unwrap();

    let h2_grant_req = VerifyAcmeGrantRequest {
        group_id: pen_gid_hex.clone(),
        host_pubkey: host2.pk().to_hex(),
        signer_pubkey: fx.sk_owner.public_key().to_hex(),
        grant_id: grant_h2.to_hex(),
        scope: "root".to_owned(),
        expected_dns_scope_commit: None,
    };
    let (_, raw) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&h2_grant_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert!(serde_json::from_slice::<VerifyAcmeGrantResponse>(&raw).unwrap().allowed);

    // Equivocate at seq = seq_before_h2_grant + 1 with a conflicting owner-signed entry -> FREEZES pen!
    let conflict_gid = GrantId([0xD4; 16]);
    let conflict_sig = sign_acme_root_grant(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &conflict_gid,
        &host2.pk(),
        test_grant_exp,
    );
    let conflicting_grant = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: seq_before_h2_grant + 1,
        prev_hash: hash_before_h2_grant,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: conflict_gid,
            host_pubkey: host2.pk(),
            scope: CertGrantScope::RootPen,
            expires_at_unix: test_grant_exp,
            ns1_grant_sig: conflict_sig,
        }),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    let (_, freeze_delta, freeze_ns1) = store
        .observe_equivocation(fx.group_id, conflicting_grant)
        .unwrap();
    assert!(freeze_delta.is_some());
    assert!(freeze_ns1.as_ref().is_some_and(|n| n.all_hosts));

    // Frozen pen MUST deny even valid grants!
    let (_, raw_frozen) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&h2_grant_req).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let resp_frozen: VerifyAcmeGrantResponse = serde_json::from_slice(&raw_frozen).unwrap();
    assert!(!resp_frozen.allowed);
    assert!(resp_frozen.reason.unwrap().contains("frozen"));

    // RotateOwner pins at head_seq (preserving grant_h2) and unfreezes pen!
    let new_owner = Ed25519SecretKey::generate().unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let kc3 = compute_key_commit(&fx.group_id, 2, 3, &gmk3);
    let rw3 = wrap_gmk(
        &gmk3,
        &fx.recovery.ek_recovery,
        &fx.group_id,
        2,
        3,
        &fx.recovery.pk_recovery,
    )
    .unwrap();
    let dir3 = encrypt_directory(
        &gmk3,
        &fx.group_id,
        2,
        3,
        fx.state.head_seq() + 1,
        &fx.recovery.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let ns1_rotate_sig = sign_acme_owner_rotate(
        &fx.recovery.sk_recovery,
        &fx.group_id,
        2,
        &new_owner.public_key(),
    );
    let e_unfreeze = UnsignedLogEntry {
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
            pk_owner_new: new_owner.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: fx.state.head_seq(),
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 3,
            key_commit: kc3,
            recovery_wrap: rw3,
            directory: dir3,
            ns1_rotate_sig,
        })),
    }
    .sign(&fx.recovery.sk_recovery)
    .unwrap();
    let unfreeze_out = store
        .append_entry(fx.group_id, e_unfreeze.clone(), None, &[], 1_700_000_100)
        .unwrap();

    // Old grant_h2 was issued by the retired compromised owner, so it MUST remain DENIED even if
    // the host spoofs signer_pubkey = new_owner!
    let h2_old_grant_spoofed = VerifyAcmeGrantRequest {
        signer_pubkey: new_owner.public_key().to_hex(),
        ..h2_grant_req.clone()
    };
    let (_, raw_old_denied) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&h2_old_grant_spoofed).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert!(
        !serde_json::from_slice::<VerifyAcmeGrantResponse>(&raw_old_denied)
            .unwrap()
            .allowed,
        "RootPen CertGrant issued by retired old pk_owner must be rejected after RotateOwner"
    );

    // Fresh grant issued by NEW owner passes immediately after unfreezing and carries key_rotations!
    let grant_h2_new = GrantId([0xE5; 16]);
    let ns1_h2_new_sig = sign_acme_root_grant(
        &new_owner,
        &fx.group_id,
        2,
        &grant_h2_new,
        &host2.pk(),
        test_grant_exp,
    );
    let e_issue_h2_new = UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: unfreeze_out.seq + 1,
        prev_hash: unfreeze_out.entry_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: grant_h2_new,
            host_pubkey: host2.pk(),
            scope: CertGrantScope::RootPen,
            expires_at_unix: test_grant_exp,
            ns1_grant_sig: ns1_h2_new_sig,
        }),
    }
    .sign(&new_owner)
    .unwrap();
    store
        .append_entry(fx.group_id, e_issue_h2_new, None, &[], 1_700_000_105)
        .unwrap();

    let h2_grant_new_owner = VerifyAcmeGrantRequest {
        signer_pubkey: new_owner.public_key().to_hex(),
        grant_id: grant_h2_new.to_hex(),
        ..h2_grant_req
    };
    let (_, raw_unfrozen) = post_json_http1(
        &verify_url,
        Bytes::from(serde_json::to_vec(&h2_grant_new_owner).unwrap()),
        None,
        Some(&ns1_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let unfrozen_resp: VerifyAcmeGrantResponse = serde_json::from_slice(&raw_unfrozen).unwrap();
    assert!(unfrozen_resp.allowed);
    assert_eq!(unfrozen_resp.owner_epoch, 2);
    assert_eq!(unfrozen_resp.recovery_epoch, 1);
    assert_eq!(
        unfrozen_resp.genesis_pk_owner.as_deref(),
        Some(fx.sk_owner.public_key().to_hex().as_str())
    );
    assert_eq!(
        unfrozen_resp.genesis_pk_recovery.as_deref(),
        Some(fx.recovery.pk_recovery.to_hex().as_str())
    );
    assert_eq!(unfrozen_resp.expires_at_unix, Some(test_grant_exp));
    assert_eq!(unfrozen_resp.key_rotations.len(), 1);
    assert_eq!(unfrozen_resp.key_rotations[0].kind, "owner");
    assert_eq!(unfrozen_resp.key_rotations[0].owner_epoch, 2);
    assert_eq!(
        unfrozen_resp.key_rotations[0].new_pk_owner.as_deref(),
        Some(new_owner.public_key().to_hex().as_str())
    );
    assert_eq!(
        unfrozen_resp.key_rotations[0].recovery_sig.as_deref(),
        Some(hex::encode(ns1_rotate_sig.as_bytes()).as_str())
    );
    assert_eq!(
        unfrozen_resp.grant_sig.as_deref(),
        Some(hex::encode(ns1_h2_new_sig.as_bytes()).as_str())
    );

    srv.shutdown().await;
    relay_a.task.abort();
    relay_b.task.abort();
    ns1_rx.task.abort();
}

#[tokio::test]
async fn internal_mtls_rejects_tls12_and_sets_cache_control_no_store() {
    let pki = TestMtlsPki::generate();
    let cfg = StoreConfig::new(vec!["https://relay-a.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let pin_registry = Arc::new(RolePinRegistry::new(vec![pki.ns1_pin], vec![pki.billing_pin]).unwrap());
    let server_tls = build_internal_mtls_server_config(
        vec![pki.server_cert.clone()],
        pki.server_key.clone_key(),
        vec![pki.ca_der.clone()],
        pin_registry.clone(),
    )
    .unwrap();
    let verifier = Arc::new(BillingProofVerifier::from_pubkey_hex(GOLDEN_PUBKEY_HEX).unwrap());
    let internal_state = InternalApiState::new(store, verifier, relay_sync, pin_registry);
    let srv = InternalMtlsServer::spawn(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        server_tls,
        internal_state,
    )
    .await
    .unwrap();

    // 1. A TLS 1.2-only client MUST be rejected during the handshake!
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.ca_der.clone()).unwrap();
    let tls12_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![pki.ns1_cert.clone()], pki.ns1_key.clone_key())
        .unwrap(),
    );
    let tcp = tokio::net::TcpStream::connect(srv.local_addr()).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(tls12_cfg);
    let server_name = rustls_pki_types::ServerName::try_from("127.0.0.1".to_owned()).unwrap();
    assert!(
        connector.connect(server_name.clone(), tcp).await.is_err(),
        "TLS 1.2 handshake must be rejected by TLS 1.3-only internal server"
    );

    // 2. Valid TLS 1.3 ns1 call MUST return `Cache-Control: no-store`!
    let ns1_tls = pki.client_tls(&pki.ns1_cert, &pki.ns1_key, pki.server_pin);
    let tcp2 = tokio::net::TcpStream::connect(srv.local_addr()).await.unwrap();
    let tls_stream = tokio_rustls::TlsConnector::from(ns1_tls)
        .connect(server_name, tcp2)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req_body = serde_json::to_vec(&VerifyAcmeGrantRequest {
        group_id: GOLDEN_GROUP_ID_HEX.to_owned(),
        host_pubkey: "11".repeat(32),
        signer_pubkey: "22".repeat(32),
        grant_id: "33".repeat(16),
        scope: "root".to_owned(),
        expected_dns_scope_commit: None,
    })
    .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/internal/v2/verify-acme-grant")
        .header(header::HOST, srv.local_addr().to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(req_body)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn relay_sync_async_retry_recovers_after_transient_outage() {
    // Pick an unbound ephemeral port first, release it, then bind the relay receiver after
    // the initial synchronous push fails so async retry converges automatically!
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = probe.local_addr().unwrap();
    drop(probe);

    let relay_url = "https://relay-retry.example".to_owned();
    let cfg = StoreConfig::new(vec![relay_url.clone()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::with_timeout(
        store.clone(),
        vec![RelayTargetConfig {
            relay_url,
            admin_base_url: format!("http://{relay_addr}"),
            bearer_token: Some("retry-token".to_owned()),
            tls_config: None,
            allow_insecure_http: true,
        }],
        None,
        Duration::from_millis(150),
    ));

    let fx = PenHelper::new();
    let out = store.create_pen(fx.genesis.clone(), &[], 1_700_000_000).unwrap();
    // Initial sync push fails because relay isn't listening yet, and schedules async retry.
    relay_sync.push_delta(out.relay_delta.as_ref().unwrap()).await;

    // Now start the relay listener on the same port and wait for background retry to deliver Snapshot!
    let listener = TcpListener::bind(relay_addr).await.unwrap();
    let applied = Arc::new(AtomicBool::new(false));
    let applied_loop = applied.clone();
    let srv_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let applied_svc = applied_loop.clone();
            let svc = service_fn(move |req: Request<Incoming>| {
                let applied_inner = applied_svc.clone();
                async move {
                    let raw = req.into_body().collect().await.unwrap().to_bytes();
                    let update: RelayAclUpdate = serde_json::from_slice(&raw).unwrap();
                    if let RelayAclUpdate::Snapshot { seq, entries } = update
                        && seq == 1
                        && entries.len() == 1
                    {
                        applied_inner.store(true, Ordering::Release);
                    }
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from_static(
                                br#"{"status":"applied","applied_seq":1,"revoked_count":0}"#,
                            )))
                            .unwrap(),
                    )
                }
            });
            let _ = hyper_http1::Builder::new()
                .serve_connection(TokioIo::new(tcp), svc)
                .await;
        }
    });

    for _ in 0..40 {
        if applied.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        applied.load(Ordering::Acquire),
        "async retry must deliver full ACL Snapshot once relay recovers"
    );
    srv_task.abort();
}

#[tokio::test]
async fn end_to_end_push_into_real_hogman_relay_binary() {
    // Locate sibling `hogman-relay` binary in `target/<profile>/` if already built in this workspace.
    let current_exe = std::env::current_exe().unwrap();
    let profile_dir = current_exe.parent().and_then(|p| p.parent()).unwrap();
    let relay_bin = profile_dir.join(if cfg!(windows) {
        "hogman-relay.exe"
    } else {
        "hogman-relay"
    });
    if !relay_bin.exists() {
        // Keep `cargo test -p hogman-registry` self-contained without pulling `hogman-relay` (and `ring`) into Cargo.toml.
        return;
    }

    // Reserve two ephemeral loopback ports for real `hogman-relay` (public + admin).
    let pub_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = pub_probe.local_addr().unwrap();
    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(pub_probe);
    drop(admin_probe);

    let relay_url = format!("http://{pub_addr}");
    let bearer = "live-e2e-relay-bearer-token";

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let child = std::process::Command::new(&relay_bin)
        .args([
            "--listen",
            &pub_addr.to_string(),
            "--admin-listen",
            &admin_addr.to_string(),
            "--relay-url",
            &relay_url,
            "--acl-bearer-token",
            bearer,
            "--allow-insecure-admin-http",
            "--wait-for-acl-ready",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn real hogman-relay binary");
    let _child_guard = ChildGuard(child);

    // Wait deterministically for real `hogman-relay` admin listener to accept TCP connections.
    let mut ready_tcp = false;
    for _ in 0..60 {
        if tokio::net::TcpStream::connect(admin_addr).await.is_ok() {
            ready_tcp = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready_tcp, "real hogman-relay admin listener did not come up");

    let cfg = StoreConfig::new(vec![relay_url.clone()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(
        store.clone(),
        vec![RelayTargetConfig {
            relay_url,
            admin_base_url: format!("http://{admin_addr}"),
            bearer_token: Some(bearer.to_owned()),
            tls_config: None,
            allow_insecure_http: true,
        }],
        None,
    ));

    // 1. Genesis (seq=1, 1 active peer) -> Snapshot pushed to real hogman-relay!
    let mut fx = PenHelper::new();
    let out1 = store.create_pen(fx.genesis.clone(), &[], 1_700_000_000).unwrap();
    relay_sync.push_delta(out1.relay_delta.as_ref().unwrap()).await;

    // 2. AddDevice (seq=2, 2 active peers) -> Delta pushed to real hogman-relay!
    let dev2 = TestDevice::generate(false);
    let e2 = fx.add_device_op(&dev2);
    let out2 = store
        .append_entry(fx.group_id, e2.clone(), None, &[], 1_700_000_010)
        .unwrap();
    fx.state.apply_entry(e2, None).unwrap();
    relay_sync.push_delta(out2.relay_delta.as_ref().unwrap()).await;

    // 3. RevokeDevice(dev2) (seq=3, 1 active peer remaining) -> Delta pushed to real hogman-relay!
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 1, 2, &gmk2);
    let rw2 = wrap_gmk(
        &gmk2,
        &fx.recovery.ek_recovery,
        &fx.group_id,
        1,
        2,
        &fx.recovery.pk_recovery,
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
    let e3 = fx.sign_op(
        &fx.sk_owner,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: dev2.pk(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rw2,
            directory: dir2,
        })),
    );
    let out3 = store
        .append_entry(fx.group_id, e3, None, &[], 1_700_000_020)
        .unwrap();
    relay_sync.push_delta(out3.relay_delta.as_ref().unwrap()).await;

    // Query real hogman-relay `GET /internal/acl/status` and verify exact state!
    let tcp = tokio::net::TcpStream::connect(admin_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/internal/acl/status")
        .header(header::HOST, admin_addr.to_string())
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let status_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status_json["ready"], true);
    assert_eq!(status_json["applied_seq"], 3);
    assert_eq!(status_json["active_peers"], 1);
}

#[tokio::test]
async fn verify_acme_grant_rejects_revoked_subpen_admin_even_with_spoofed_owner_signer() {
    let cfg = StoreConfig::new(vec!["https://relay-a.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let now = 1_700_000_000_i64;

    let mut fx = PenHelper::new();
    store.create_pen(fx.genesis.clone(), &[], now).unwrap();

    let admin1 = TestDevice::generate(false);
    let e_add_admin = fx.add_device_op(&admin1);
    store
        .append_entry(fx.group_id, e_add_admin.clone(), None, &[], now + 10)
        .unwrap();
    fx.state.apply_entry(e_add_admin, None).unwrap();

    let subpen_id = SubPenId([0x61; 16]);
    let dns_commit = DnsScopeCommit([0x71; 32]);
    let ns1_del_sig = sign_acme_subpen_delegation(
        &fx.sk_owner,
        &fx.group_id,
        1,
        &subpen_id,
        &admin1.pk(),
        &dns_commit,
    );
    let e_grant_admin = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin1.pk(),
            dns_scope_commit: dns_commit,
            ns1_delegation_sig: ns1_del_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_grant_admin.clone(), None, &[], now + 20)
        .unwrap();
    fx.state.apply_entry(e_grant_admin, None).unwrap();

    // SubPenAdmin issues a Sub-Pen CertGrant for host1.
    let grant_sub = GrantId([0xB9; 16]);
    let grant_sub_exp = now + 86_400;
    let ns1_sub_sig = sign_acme_subpen_grant(
        &admin1.sk,
        &fx.group_id,
        1,
        &grant_sub,
        &fx.host1.pk(),
        &dns_commit,
        grant_sub_exp,
    );
    let e_issue_sub = fx.sign_op(
        &admin1.sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: grant_sub,
            host_pubkey: fx.host1.pk(),
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: dns_commit,
            },
            expires_at_unix: grant_sub_exp,
            ns1_grant_sig: ns1_sub_sig,
        }),
    );
    store
        .append_entry(fx.group_id, e_issue_sub.clone(), None, &[], now + 30)
        .unwrap();
    fx.state.apply_entry(e_issue_sub, None).unwrap();

    let req_as_admin = VerifyAcmeGrantRequest {
        group_id: fx.group_id.to_hex(),
        host_pubkey: fx.host1.pk().to_hex(),
        signer_pubkey: admin1.pk().to_hex(),
        grant_id: grant_sub.to_hex(),
        scope: "subpen".to_owned(),
        expected_dns_scope_commit: Some(dns_commit.to_hex()),
    };
    let req_spoofed_owner = VerifyAcmeGrantRequest {
        signer_pubkey: fx.sk_owner.public_key().to_hex(),
        ..req_as_admin.clone()
    };

    // While admin1 is active: matching signer_pubkey passes, mismatched signer_pubkey fails.
    assert!(
        store
            .verify_acme_grant_live_at(&req_as_admin, now + 60)
            .unwrap()
            .allowed
    );
    assert!(
        !store
            .verify_acme_grant_live_at(&req_spoofed_owner, now + 60)
            .unwrap()
            .allowed,
        "signer_pubkey != grant.issuer_pubkey must be rejected"
    );

    // Owner revokes admin1's SubPenAdmin delegation!
    let e_revoke_admin = fx.sign_op(
        &fx.sk_owner,
        None,
        LogOp::RevokeSubPenAdmin(RevokeSubPenAdminOp {
            subpen_id,
            device_pubkey: admin1.pk(),
        }),
    );
    store
        .append_entry(fx.group_id, e_revoke_admin.clone(), None, &[], now + 40)
        .unwrap();
    fx.state.apply_entry(e_revoke_admin, None).unwrap();

    // Now the grant MUST be rejected both with admin1 AND when spoofing pk_owner as signer_pubkey!
    let denied_admin = store
        .verify_acme_grant_live_at(&req_as_admin, now + 60)
        .unwrap();
    assert!(!denied_admin.allowed);
    let denied_spoof = store
        .verify_acme_grant_live_at(&req_spoofed_owner, now + 60)
        .unwrap();
    assert!(
        !denied_spoof.allowed,
        "CertGrant issued by revoked SubPenAdmin must be rejected even if host passes pk_owner as signer_pubkey"
    );
}

#[tokio::test]
async fn billing_cancel_replay_with_fresh_event_id_rejected_without_side_effects() {
    let pki = TestMtlsPki::generate();
    let cfg = StoreConfig::new(vec!["https://relay-a.example".to_owned()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(store.clone(), vec![], None));
    let pin_registry = Arc::new(RolePinRegistry::new(vec![pki.ns1_pin], vec![pki.billing_pin]).unwrap());
    let server_tls = build_internal_mtls_server_config(
        vec![pki.server_cert.clone()],
        pki.server_key.clone_key(),
        vec![pki.ca_der.clone()],
        pin_registry.clone(),
    )
    .unwrap();
    let billing_verifier =
        Arc::new(BillingProofVerifier::from_pubkey_hex(GOLDEN_PUBKEY_HEX).unwrap());
    let now = 1_700_000_100_i64;
    let internal_state = InternalApiState::with_clock(
        store.clone(),
        billing_verifier,
        relay_sync,
        pin_registry,
        Arc::new(move || now),
    );
    let srv = InternalMtlsServer::spawn(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        server_tls,
        internal_state,
    )
    .await
    .unwrap();
    let billing_url = format!(
        "https://127.0.0.1:{}/internal/v2/set-plan-tier",
        srv.local_addr().port()
    );
    let billing_tls = pki.client_tls(&pki.billing_cert, &pki.billing_key, pki.server_pin);

    let seed = decode_lower_hex_fixed::<32>(GOLDEN_SEED_HEX, "seed").unwrap();
    let billing_sk = SigningKey::from_bytes(&seed);
    let fx = PenHelper::new();
    let gid_hex = fx.group_id.to_hex();
    store.create_pen(fx.genesis.clone(), &[], now - 100).unwrap();

    // Cancel on a pen with NO active subscription MUST return 409 without side effects!
    let relay_seq_0 = store.current_relay_acl_seq().unwrap();
    let bad_initial_cancel = sign_cancel_set_plan_tier_request(
        &billing_sk,
        &gid_hex,
        "evt_cancel_no_sub",
        "sub_never_existed_000",
        1,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_init, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&bad_initial_cancel).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_init, StatusCode::CONFLICT);
    assert_eq!(store.count_billing_applied_events(fx.group_id).unwrap(), 0);
    assert_eq!(store.current_relay_acl_seq().unwrap(), relay_seq_0);

    // 1. Upgrade pen to Paid under sub_cancel_once_001.
    let pay_req = sign_payment_set_plan_tier_request(
        &billing_sk,
        &gid_hex,
        PlanTier::Paid,
        "evt_pay_001",
        "sub_cancel_once_001",
        1,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_pay, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&pay_req).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_pay, StatusCode::OK);

    // 2. Valid first Cancel for active sub_cancel_once_001 succeeds.
    let cancel_1 = sign_cancel_set_plan_tier_request(
        &billing_sk,
        &gid_hex,
        "evt_cancel_001",
        "sub_cancel_once_001",
        2,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_c1, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&cancel_1).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_c1, StatusCode::OK);

    let applied_before = store.count_billing_applied_events(fx.group_id).unwrap();
    let relay_seq_before = store.current_relay_acl_seq().unwrap();
    assert_eq!(applied_before, 2);

    // Exact same cancel event_id remains idempotent (200 already_applied, no relay_acl_seq bump).
    let (st_dup, raw_dup) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&cancel_1).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_dup, StatusCode::OK);
    let dup_resp: SetPlanTierResponse = serde_json::from_slice(&raw_dup).unwrap();
    assert!(dup_resp.already_applied);
    assert_eq!(store.current_relay_acl_seq().unwrap(), relay_seq_before);

    // 3. Second Cancel for ALREADY-CANCELED sub_cancel_once_001 with FRESH event_id & higher seq
    //    MUST be rejected 409 WITHOUT inserting into billing_applied_events or bumping relay_acl_seq!
    let cancel_replay_fresh_evt = sign_cancel_set_plan_tier_request(
        &billing_sk,
        &gid_hex,
        "evt_cancel_replay_fresh_002",
        "sub_cancel_once_001",
        3,
        1_700_000_000,
        1_700_000_900,
    )
    .unwrap();
    let (st_c2, _) = post_json_http1(
        &billing_url,
        Bytes::from(serde_json::to_vec(&cancel_replay_fresh_evt).unwrap()),
        None,
        Some(&billing_tls),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(st_c2, StatusCode::CONFLICT);
    assert_eq!(
        store.count_billing_applied_events(fx.group_id).unwrap(),
        applied_before,
        "rejected cancel replay must not insert into billing_applied_events"
    );
    assert_eq!(
        store.current_relay_acl_seq().unwrap(),
        relay_seq_before,
        "rejected cancel replay must not bump relay_acl_seq"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn public_api_equivocation_freezes_pen_and_revokes_relay_and_ns1() {
    let relay = RelayAclReceiver::spawn("equiv-relay-secret").await;
    let ns1_rx = Ns1RevokeReceiver::spawn().await;

    let relay_url = "https://relay-eq.example".to_owned();
    let cfg = StoreConfig::new(vec![relay_url.clone()]).unwrap();
    let store = Arc::new(RegistryStore::open_in_memory(cfg).unwrap());
    let relay_sync = Arc::new(RelaySyncService::new(
        store.clone(),
        vec![RelayTargetConfig {
            relay_url,
            admin_base_url: format!("http://{}", relay.addr),
            bearer_token: Some("equiv-relay-secret".to_owned()),
            tls_config: None,
            allow_insecure_http: true,
        }],
        Some(Ns1TargetConfig {
            base_url: format!("http://{}", ns1_rx.addr),
            tls_config: None,
            timeout: Duration::from_secs(2),
            allow_insecure_http: true,
        }),
    ));

    let now = 1_700_000_000_i64;
    let public_state = PublicApiState::with_clock(
        store.clone(),
        relay_sync.clone(),
        Arc::new(move || now),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_public_router(public_state)).await;
    });

    let nonce_counter = Arc::new(AtomicI64::new(1));
    let send_signed = |sk: &Ed25519SecretKey, method: Method, path: String, body: Vec<u8>| {
        let n = nonce_counter.fetch_add(1, Ordering::Relaxed);
        let authority = pub_addr.to_string();
        let auth = sign_request_auth(
            sk,
            &authority,
            method.as_str(),
            &path,
            &body,
            now,
            format!("{n:032x}"),
        );
        async move {
            let req = Request::builder()
                .method(method)
                .uri(&path)
                .header(header::HOST, authority)
                .header(header::CONTENT_TYPE, "application/json")
                .header(HEADER_PUBKEY, auth.pubkey_hex)
                .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
                .header(HEADER_NONCE, auth.nonce_hex)
                .header(HEADER_SIGNATURE, auth.signature_hex)
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let tcp = tokio::net::TcpStream::connect(pub_addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender.send_request(req).await.unwrap();
            let status = resp.status();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            (status, bytes)
        }
    };

    // --- Path 1: Conflicting active-pk_owner entry sent to POST /v2/pens/{gid}/entries ---
    let mut fx1 = PenHelper::new();
    let (st, _) = send_signed(
        &fx1.sk_owner,
        Method::POST,
        "/v2/pens".to_owned(),
        serde_json::to_vec(&CreatePenRequest {
            entry_cbor_hex: hex::encode(fx1.genesis.to_canonical_cbor().unwrap()),
            wraps: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let dev2 = TestDevice::generate(false);
    let dev3 = TestDevice::generate(false);
    let e2_real = fx1.add_device_op(&dev2);
    let e2_equiv = fx1.add_device_op(&dev3); // SAME seq=2, owner_epoch=1, DIFFERENT entry_hash!

    let entries_path_1 = format!("/v2/pens/{}/entries", fx1.group_id.to_hex());
    let (st, _) = send_signed(
        &fx1.sk_owner,
        Method::POST,
        entries_path_1.clone(),
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(e2_real.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    fx1.state.apply_entry(e2_real, None).unwrap();

    // Confirm both peers are active on the relay before equivocation.
    {
        let st = relay.state.lock().unwrap();
        assert!(st.peers.get(&fx1.host1.pk().to_hex()).unwrap().active);
        assert!(st.peers.get(&dev2.pk().to_hex()).unwrap().active);
    }

    // Submit conflicting active-pk_owner entry at seq=2 via public /entries -> FREEZES pen!
    let (st_eq, eq_body) = send_signed(
        &fx1.sk_owner,
        Method::POST,
        entries_path_1.clone(),
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(e2_equiv.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st_eq, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&eq_body));
    let eq_json: serde_json::Value = serde_json::from_slice(&eq_body).unwrap();
    assert_eq!(eq_json["frozen"], true);
    assert_eq!(eq_json["equiv_seq"], 2);
    assert!(store.get_active_entries(fx1.group_id, 0).unwrap().frozen);

    // Relay peers MUST all be revoked and ns1 MUST receive all_hosts=true!
    {
        let st = relay.state.lock().unwrap();
        assert!(!st.peers.get(&fx1.host1.pk().to_hex()).unwrap().active);
        assert!(!st.peers.get(&dev2.pk().to_hex()).unwrap().active);
    }
    {
        let notices = ns1_rx.notices.lock().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].group_id, fx1.group_id.to_hex());
        assert!(notices[0].all_hosts);
    }

    // Subsequent standard entry on frozen pen -> 423 Locked!
    let e3_blocked = fx1.add_device_op(&dev3);
    let (st_locked, _) = send_signed(
        &fx1.sk_owner,
        Method::POST,
        entries_path_1,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(e3_blocked.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st_locked, StatusCode::LOCKED);

    // --- Path 2: Explicit POST /v2/pens/{gid}/equivocation submitted by non-owner member ---
    let mut fx2 = PenHelper::new();
    let (st, _) = send_signed(
        &fx2.sk_owner,
        Method::POST,
        "/v2/pens".to_owned(),
        serde_json::to_vec(&CreatePenRequest {
            entry_cbor_hex: hex::encode(fx2.genesis.to_canonical_cbor().unwrap()),
            wraps: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let member2 = TestDevice::generate(false);
    let other_dev = TestDevice::generate(false);
    let p2_e2 = fx2.add_device_op(&member2);
    let p2_e2_equiv = fx2.add_device_op(&other_dev);
    let (st, _) = send_signed(
        &fx2.sk_owner,
        Method::POST,
        format!("/v2/pens/{}/entries", fx2.group_id.to_hex()),
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(p2_e2.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: vec![],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    fx2.state.apply_entry(p2_e2, None).unwrap();

    // Non-owner active member submits conflicting owner-signed evidence to /equivocation!
    let equiv_path_2 = format!("/v2/pens/{}/equivocation", fx2.group_id.to_hex());
    let (st_ev, ev_body) = send_signed(
        &member2.sk,
        Method::POST,
        equiv_path_2,
        serde_json::to_vec(&SubmitEquivocationRequest {
            entry_cbor_hex: hex::encode(p2_e2_equiv.to_canonical_cbor().unwrap()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st_ev, StatusCode::OK, "{}", String::from_utf8_lossy(&ev_body));
    let ev_json: serde_json::Value = serde_json::from_slice(&ev_body).unwrap();
    assert_eq!(ev_json["outcome"], "frozen");
    assert_eq!(ev_json["frozen"], true);
    assert_eq!(ev_json["equiv_seq"], 2);
    assert!(store.get_active_entries(fx2.group_id, 0).unwrap().frozen);

    {
        let st = relay.state.lock().unwrap();
        assert!(!st.peers.get(&fx2.host1.pk().to_hex()).unwrap().active);
        assert!(!st.peers.get(&member2.pk().to_hex()).unwrap().active);
    }
    {
        let notices = ns1_rx.notices.lock().unwrap();
        assert_eq!(notices.len(), 2);
        assert_eq!(notices[1].group_id, fx2.group_id.to_hex());
        assert!(notices[1].all_hosts);
    }

    server.abort();
    relay.task.abort();
    ns1_rx.task.abort();
}
