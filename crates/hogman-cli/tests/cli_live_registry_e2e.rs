//! Live End-to-End Integration Tests for the `hogman` V2 CLI wired to a real
//! loopback `hogman-registry` (public HTTP API + pinned TLS 1.3 mTLS internal API).
//!
//! Executes the actual compiled `hogman` CLI binary across independent device state
//! directories (`owner`, `bob` host, `charlie` member):
//!   `init` -> `invite` -> `join` -> `approve` -> `sync` (1.15 KB PQ GMK unwrap)
//!   -> `subpen create` -> `issue-grant` (Root + Sub-Pen)
//!   -> live `POST /internal/v2/verify-acme-grant` (mTLS `ns1` role)
//!   -> `kick` (GMK rotation + remaining device wraps)
//!   -> revoked `bob` `sync`: bare HTTP 403 preserves local GMK & Active state (zero cloud kill-switch);
//!      verified owner-signed Layer-0 `RevokeDevice` confirms revocation, wipes 0600 GMK, & Quarantines
//!   -> unrevoked `charlie` & `owner` `sync` (rotated GMK epoch=2 unwrap)
//!   -> MITM key-substitution rejection during `approve`.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use hogman_cli::state::{
    ClientStore, KeychainSlot, KeychainStore, LocalFileKeychain, PenLifecycleStatus,
};
use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey, EntryHash, GenesisOp, GroupId,
    HybridKemKeyPair, InviteId, InviteSecret, InviteSubmission, SigAlg,
};
use hogman_registry::api::{PublicApiState, build_public_router};
use hogman_registry::billing::BillingProofVerifier;
use hogman_registry::internal_api::{
    InternalApiState, InternalMtlsServer, RolePinRegistry, build_internal_mtls_server_config,
};
use hogman_registry::relay_sync::RelaySyncService;
use hogman_registry::sha256_bytes;
use hogman_registry::store::{
    RegistryStore, StoreConfig, VerifyAcmeGrantRequest, VerifyAcmeGrantResponse,
};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use url::Url;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn hogman_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hogman"))
}

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("hogman-cli-live-reg-{label}-{pid}-{n}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct LiveTestRegistry {
    public_url: Url,
    internal_addr: SocketAddr,
    ns1_tls_config: Arc<ClientConfig>,
    store: Arc<RegistryStore>,
    cancel: CancellationToken,
    public_task: tokio::task::JoinHandle<()>,
    internal_srv: InternalMtlsServer,
}

impl LiveTestRegistry {
    async fn start(db_path: PathBuf) -> Self {
        hogman_registry::ensure_crypto_provider();
        let store = Arc::new(
            RegistryStore::open(
                &db_path,
                StoreConfig::new(vec!["https://relay1.hogman.example".to_owned()]).unwrap(),
            )
            .unwrap(),
        );
        let relay_sync = Arc::new(RelaySyncService::new(store.clone(), Vec::new(), None));
        let public_state = PublicApiState::new(store.clone(), relay_sync.clone());
        let app = build_public_router(public_state);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let pub_addr = listener.local_addr().unwrap();
        let public_url = Url::parse(&format!("http://{pub_addr}")).unwrap();

        let cancel = CancellationToken::new();
        let cancel_pub = cancel.clone();
        let public_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move { cancel_pub.cancelled().await })
            .await;
        });

        // Build internal CA + server cert + pinned ns1 client cert for real TLS 1.3 mTLS
        // `POST /internal/v2/verify-acme-grant` verification.
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Hogman Test Internal CA");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)));
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let ns1_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ns1_params = CertificateParams::new(vec!["ns1.internal.example".to_owned()]).unwrap();
        ns1_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let ns1_cert = ns1_params.signed_by(&ns1_key, &issuer).unwrap();
        let ns1_pin = sha256_bytes(ns1_cert.der().as_ref());

        let billing_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut billing_params =
            CertificateParams::new(vec!["billing.internal.example".to_owned()]).unwrap();
        billing_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let billing_cert = billing_params.signed_by(&billing_key, &issuer).unwrap();
        let billing_pin = sha256_bytes(billing_cert.der().as_ref());

        let pins = Arc::new(RolePinRegistry::new(vec![ns1_pin], vec![billing_pin]).unwrap());
        let srv_tls = build_internal_mtls_server_config(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::Pkcs8(srv_key.serialize_der().into()),
            vec![ca_cert.der().clone()],
            pins.clone(),
        )
        .unwrap();

        let billing_pk = Ed25519SecretKey::generate()
            .unwrap()
            .public_key()
            .validate()
            .unwrap();
        let billing_verifier = Arc::new(BillingProofVerifier::new(vec![billing_pk]).unwrap());
        let internal_state =
            InternalApiState::new(store.clone(), billing_verifier, relay_sync, pins);
        let internal_srv = InternalMtlsServer::spawn(
            (Ipv4Addr::LOCALHOST, 0).into(),
            srv_tls,
            internal_state,
        )
        .await
        .unwrap();
        let internal_addr = internal_srv.local_addr();

        // Build TLS 1.3 client config presenting the pinned ns1 client certificate.
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut ns1_tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(ns1_cert.der().as_ref().to_vec())],
                PrivateKeyDer::Pkcs8(ns1_key.serialize_der().into()),
            )
            .unwrap();
        ns1_tls.alpn_protocols = vec![b"http/1.1".to_vec()];

        Self {
            public_url,
            internal_addr,
            ns1_tls_config: Arc::new(ns1_tls),
            store,
            cancel,
            public_task,
            internal_srv,
        }
    }

    async fn verify_acme_grant_via_mtls(
        &self,
        req_body: &VerifyAcmeGrantRequest,
    ) -> VerifyAcmeGrantResponse {
        let tcp = TcpStream::connect(self.internal_addr).await.unwrap();
        let connector = TlsConnector::from(self.ns1_tls_config.clone());
        let server_name = ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.unwrap();

        let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let payload = serde_json::to_vec(req_body).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/internal/v2/verify-acme-grant")
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(payload)))
            .unwrap();

        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.public_task.await;
        self.internal_srv.shutdown().await;
    }
}

async fn run_hogman(
    state_dir: &Path,
    args: &[&str],
    stdin_data: Option<&str>,
) -> (bool, String, String) {
    let mut cmd = Command::new(hogman_bin());
    cmd.arg("--state-dir")
        .arg(state_dir)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn hogman CLI");
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(input.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let output = child.wait_with_output().await.expect("wait hogman CLI");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

async fn run_hogman_json(state_dir: &Path, args: &[&str], stdin_data: Option<&str>) -> Value {
    let (ok, stdout, stderr) = run_hogman(state_dir, args, stdin_data).await;
    assert!(
        ok,
        "hogman {args:?} failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("hogman {args:?} did not emit valid JSON ({err}):\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}

#[tokio::test]
async fn cli_live_registry_full_lifecycle_init_invite_join_approve_sync_subpen_grant_kick_and_revocation() {
    let tmp = make_temp_dir("full");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let charlie_dir = tmp.join("charlie");
    let registry = LiveTestRegistry::start(tmp.join("registry.sqlite")).await;
    let reg_url = registry.public_url.as_str().trim_end_matches('/');

    // 1. Owner: `hogman init` against live registry (POST /v2/pens)
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "myfarm",
            "--name",
            "My Farm",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;

    let group_id_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let genesis_hash_hex = init_json["genesis_hash"].as_str().unwrap().to_owned();
    let pk_owner_hex = init_json["pk_owner"].as_str().unwrap().to_owned();
    let owner_dev_pk_hex = init_json["device_pubkey"].as_str().unwrap().to_owned();
    let pk_recovery_hex = init_json["pk_recovery"].as_str().unwrap().to_owned();
    assert_eq!(init_json["pen_slug"], "myfarm");
    assert_eq!(init_json["pen_apex"], "p.hogpen.network");
    assert_eq!(init_json["registry_synced"], true);
    assert_eq!(
        init_json["relay_url"].as_str(),
        Some("https://relay1.hogman.example/")
    );
    assert_eq!(
        init_json["recovery_phrase"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .count(),
        24
    );
    assert_ne!(
        owner_dev_pk_hex, pk_owner_hex,
        "hot per-pen device_pubkey must stay strictly separate from cold pk_owner"
    );
    assert_eq!(
        GroupId::from_hex(&group_id_hex).unwrap(),
        GenesisOp::deterministic_group_id(
            &Ed25519PublicKey::from_hex(&pk_owner_hex).unwrap(),
            &Ed25519PublicKey::from_hex(&pk_recovery_hex).unwrap(),
        )
    );

    // 2. Owner: `hogman invite` for Bob (hostd) (POST /v2/pens/{gid}/invites)
    let inv_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "myfarm",
            "--ttl-secs",
            "3600",
        ],
        None,
    )
    .await;
    assert_eq!(inv_bob["group_id"], group_id_hex);
    assert_eq!(inv_bob["genesis_hash"], genesis_hash_hex);
    assert_eq!(inv_bob["pk_owner"], pk_owner_hex);
    assert_eq!(inv_bob["ttl_secs"], 3600);
    assert_eq!(inv_bob["registry_synced"], true);
    let bob_invite_id = inv_bob["invite_id"].as_str().unwrap().to_owned();
    let bob_invite_secret = inv_bob["invite_secret"].as_str().unwrap().to_owned();
    assert_eq!(inv_bob["invite_secret_oob"], bob_invite_secret);
    assert_eq!(inv_bob["submit_token"].as_str().unwrap().len(), 64);
    assert_eq!(inv_bob["bind_key"].as_str().unwrap().len(), 64);
    assert_eq!(
        inv_bob["submit_token_hash_for_registry"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    // 3. Bob (host): `hogman join` piping invite_secret on stdin (POST .../submit)
    let join_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--group-id",
            &group_id_hex,
            "--genesis-hash",
            &genesis_hash_hex,
            "--pk-owner",
            &pk_owner_hex,
            "--invite-id",
            &bob_invite_id,
            "--registry",
            reg_url,
            "--invite-secret-stdin",
            "--host",
        ],
        Some(&format!("{bob_invite_secret}\n")),
    )
    .await;
    let bob_dev_pk_hex = join_bob["device_pubkey"].as_str().unwrap().to_owned();
    assert_eq!(join_bob["group_id"], group_id_hex);
    assert_eq!(join_bob["genesis_hash"], genesis_hash_hex);
    assert_eq!(join_bob["pk_owner"], pk_owner_hex);
    assert_eq!(join_bob["invite_id"], bob_invite_id);
    assert_eq!(join_bob["min_owner_epoch"], 1);
    assert_eq!(join_bob["is_host"], true);
    assert_eq!(join_bob["registry_synced"], true);
    assert_eq!(join_bob["bind_mac"].as_str().unwrap().len(), 64);

    // Bob syncing BEFORE Owner approval MUST fail closed (403 Forbidden from registry).
    let (pre_sync_ok, _, _) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert!(!pre_sync_ok, "sync before Owner approval must fail closed");

    // 4. Owner: `hogman approve --is-host` (GET invite -> verify bind_key -> POST AddDevice)
    let approve_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            "--invite-id",
            &bob_invite_id,
            "--is-host",
        ],
        None,
    )
    .await;
    assert_eq!(approve_bob["group_id"], group_id_hex);
    assert_eq!(approve_bob["invite_id"], bob_invite_id);
    assert_eq!(approve_bob["approved_device_pubkey"], bob_dev_pk_hex);
    assert_eq!(approve_bob["entry_seq"], 2);
    assert_eq!(approve_bob["gmk_epoch"], 1);
    let bob_wrap_bytes = approve_bob["wrapped_gmk_bytes"].as_u64().unwrap();
    assert!(
        (1100..=1250).contains(&bob_wrap_bytes),
        "hybrid PQ WrappedGmk should be ~1.15 KB, got {bob_wrap_bytes}"
    );

    // One-time bind_key MUST be deleted immediately after approve (re-approving fails closed).
    let (reapprove_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            "--invite-id",
            &bob_invite_id,
            "--is-host",
        ],
        None,
    )
    .await;
    assert!(
        !reapprove_ok,
        "re-approving an already-consumed invite must fail closed"
    );

    // 5. Bob: `hogman sync --group-id <gid>` (paginated entries + 1.15 KB PQ WrappedGmk unwrap)
    let sync_bob_1 = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_bob_1["group_id"], group_id_hex);
    assert_eq!(sync_bob_1["head_seq"], 2);
    assert_eq!(sync_bob_1["owner_epoch"], 1);
    assert_eq!(sync_bob_1["gmk_epoch"], 1);
    assert_eq!(sync_bob_1["device_pubkey"], bob_dev_pk_hex);
    assert_eq!(sync_bob_1["wrapped_gmk_bytes"], bob_wrap_bytes);
    assert_eq!(sync_bob_1["gmk_unwrap_ok"], true);
    assert_eq!(sync_bob_1["revoked"], false);
    assert_eq!(sync_bob_1["layer0_revocation_confirmed"], false);
    assert_eq!(sync_bob_1["registry_access_denied"], false);
    assert_eq!(
        sync_bob_1["allowed_relay_urls"],
        serde_json::json!(["https://relay1.hogman.example"])
    );

    // Verify Bob's 0600 GMK file exists in keychain AND Bob learned `pen_slug == "myfarm"`.
    let gid = GroupId::from_hex(&group_id_hex).unwrap();
    let bob_kc = LocalFileKeychain::open(bob_dir.join("keys")).unwrap();
    assert!(
        bob_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .is_some(),
        "Bob must have persisted unwrapped GMK in 0600 keychain"
    );
    let sync_bob_by_slug = run_hogman_json(
        &bob_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "myfarm"],
        None,
    )
    .await;
    assert_eq!(sync_bob_by_slug["gmk_unwrap_ok"], true);

    // 6. Onboard a second non-host member Charlie so we prove GMK rotation wraps cleanly on kick.
    let inv_charlie = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", "myfarm"],
        None,
    )
    .await;
    let charlie_invite_id = inv_charlie["invite_id"].as_str().unwrap().to_owned();
    let charlie_secret = inv_charlie["invite_secret"].as_str().unwrap().to_owned();
    let join_charlie = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--group-id",
            &group_id_hex,
            "--genesis-hash",
            &genesis_hash_hex,
            "--pk-owner",
            &pk_owner_hex,
            "--invite-id",
            &charlie_invite_id,
            "--registry",
            reg_url,
            "--invite-secret-stdin",
        ],
        Some(&format!("{charlie_secret}\n")),
    )
    .await;
    let charlie_dev_pk_hex = join_charlie["device_pubkey"].as_str().unwrap().to_owned();
    let approve_charlie = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            "--invite-id",
            &charlie_invite_id,
        ],
        None,
    )
    .await;
    assert_eq!(approve_charlie["entry_seq"], 3);
    let sync_charlie_1 = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_charlie_1["gmk_unwrap_ok"], true);
    assert_eq!(sync_charlie_1["gmk_epoch"], 1);
    assert_eq!(sync_charlie_1["revoked"], false);
    assert_eq!(sync_charlie_1["layer0_revocation_confirmed"], false);
    assert_eq!(sync_charlie_1["registry_access_denied"], false);

    // 7. Owner: `hogman subpen create --pen myfarm --subpen dev` (seq = 4)
    let subpen_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "create",
            "--pen",
            "myfarm",
            "--subpen",
            "dev",
        ],
        None,
    )
    .await;
    let subpen_id_hex = subpen_json["subpen_id"].as_str().unwrap().to_owned();
    let scope_salt_hex = subpen_json["scope_salt"].as_str().unwrap().to_owned();
    let dns_scope_commit_hex = subpen_json["dns_scope_commit"].as_str().unwrap().to_owned();
    assert_eq!(subpen_json["group_id"], group_id_hex);
    assert_eq!(subpen_json["subpen_slug"], "dev");
    assert_eq!(subpen_json["entry_seq"], 4);
    assert_eq!(subpen_json["registry_synced"], true);

    // 8. Owner: `hogman issue-grant` for Bob (Root-Pen scope, seq = 5)
    let root_grant = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            "myfarm",
            "--host-pubkey",
            &bob_dev_pk_hex,
            "--ttl-days",
            "30",
        ],
        None,
    )
    .await;
    let root_grant_id = root_grant["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(root_grant["group_id"], group_id_hex);
    assert_eq!(root_grant["host_pubkey"], bob_dev_pk_hex);
    assert_eq!(root_grant["scope"], "root");
    assert_eq!(root_grant["entry_seq"], 5);
    assert!(root_grant["expires_at_unix"].as_i64().unwrap() > 1_700_000_000);

    // 9. Owner: `hogman issue-grant` for Bob (Sub-Pen `dev` scope, seq = 6)
    let subpen_grant = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            "myfarm",
            "--host-pubkey",
            &bob_dev_pk_hex,
            "--subpen",
            "dev",
            "--scope-salt",
            &scope_salt_hex,
            "--ttl-days",
            "15",
        ],
        None,
    )
    .await;
    let subpen_grant_id = subpen_grant["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(subpen_grant["group_id"], group_id_hex);
    assert_eq!(subpen_grant["host_pubkey"], bob_dev_pk_hex);
    assert_eq!(subpen_grant["scope"], "subpen");
    assert_eq!(subpen_grant["subpen_id"], subpen_id_hex);
    assert_eq!(subpen_grant["dns_scope_commit"], dns_scope_commit_hex);
    assert_eq!(subpen_grant["entry_seq"], 6);

    // 10. Verify BOTH CLI-issued ACME grants over LIVE TLS 1.3 mTLS `POST /internal/v2/verify-acme-grant`!
    let root_verify = registry
        .verify_acme_grant_via_mtls(&VerifyAcmeGrantRequest {
            group_id: group_id_hex.clone(),
            host_pubkey: bob_dev_pk_hex.clone(),
            signer_pubkey: pk_owner_hex.clone(),
            grant_id: root_grant_id.clone(),
            scope: "root".to_owned(),
            expected_dns_scope_commit: None,
        })
        .await;
    assert!(
        root_verify.allowed,
        "Root ACME grant issued by CLI must be accepted by /internal/v2/verify-acme-grant: {root_verify:?}"
    );
    assert_eq!(
        root_verify.genesis_pk_owner.as_deref(),
        Some(pk_owner_hex.as_str())
    );
    assert!(root_verify.grant_sig.is_some());

    let subpen_verify = registry
        .verify_acme_grant_via_mtls(&VerifyAcmeGrantRequest {
            group_id: group_id_hex.clone(),
            host_pubkey: bob_dev_pk_hex.clone(),
            signer_pubkey: pk_owner_hex.clone(),
            grant_id: subpen_grant_id.clone(),
            scope: "subpen".to_owned(),
            expected_dns_scope_commit: Some(dns_scope_commit_hex.clone()),
        })
        .await;
    assert!(
        subpen_verify.allowed,
        "Sub-Pen ACME grant issued by CLI must be accepted by /internal/v2/verify-acme-grant: {subpen_verify:?}"
    );
    assert_eq!(
        subpen_verify.subpen_id.as_deref(),
        Some(subpen_id_hex.as_str())
    );

    // 11. Verify `hogman share url` JSON and plain text modes.
    let share_url_json = run_hogman_json(
        &owner_dir,
        &[
            "--json",
            "share",
            "url",
            "--pen",
            "myfarm",
            "--share",
            "photos",
            "--subpen",
            "dev",
        ],
        None,
    )
    .await;
    assert_eq!(share_url_json["fqdn"], "photos--dev--myfarm.p.hogpen.network");
    assert_eq!(
        share_url_json["url"],
        "https://photos--dev--myfarm.p.hogpen.network/"
    );
    let (plain_ok, plain_stdout, _) = run_hogman(
        &owner_dir,
        &["share", "url", "--pen", "myfarm", "--share", "photos"],
        None,
    )
    .await;
    assert!(plain_ok);
    assert_eq!(plain_stdout.trim(), "https://photos--myfarm.p.hogpen.network/");

    // 12. Owner: `hogman kick` revokes Bob and rotates GMK (epoch 1 -> 2, seq = 7)!
    let kick_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "myfarm",
            "--device",
            &bob_dev_pk_hex,
            "--confirm",
        ],
        None,
    )
    .await;
    assert_eq!(kick_bob["group_id"], group_id_hex);
    assert_eq!(kick_bob["revoked_device"], bob_dev_pk_hex);
    assert_eq!(kick_bob["gmk_epoch"], 2);
    assert_eq!(kick_bob["gmk_rotated"], true);
    assert_eq!(kick_bob["entry_seq"], 7);
    assert_eq!(kick_bob["registry_synced"], true);

    // Immediately after kick, Bob's ACME grants MUST be denied by /internal/v2/verify-acme-grant!
    let post_kick_verify = registry
        .verify_acme_grant_via_mtls(&VerifyAcmeGrantRequest {
            group_id: group_id_hex.clone(),
            host_pubkey: bob_dev_pk_hex.clone(),
            signer_pubkey: pk_owner_hex.clone(),
            grant_id: root_grant_id,
            scope: "root".to_owned(),
            expected_dns_scope_commit: None,
        })
        .await;
    assert!(
        !post_kick_verify.allowed,
        "revoked host's ACME grant MUST be denied immediately after hogman kick"
    );

    // 13a. Zero cloud kill-switch invariant:
    //      Bob's local Layer-0 log only covers seq <= 2 (no owner-signed RevokeDevice yet).
    //      When hogman-registry returns a bare unsigned HTTP 403, `hogman sync` MUST NOT
    //      wipe Bob's 0600 GMK or quarantine the pen!
    let sync_bob_403 = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_bob_403["registry_access_denied"], true);
    assert_eq!(sync_bob_403["revoked"], false);
    assert_eq!(sync_bob_403["layer0_revocation_confirmed"], false);
    assert_eq!(sync_bob_403["gmk_unwrap_ok"], false);
    assert_eq!(sync_bob_403["wrapped_gmk_bytes"], 0);
    assert!(
        bob_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .is_some(),
        "bare unsigned HTTP 403 from registry MUST NOT wipe local 0600 GMK (zero cloud kill-switch)"
    );
    let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_rec_after_403 = bob_store
        .get_pen(&gid)
        .expect("Active pen record must remain intact after bare 403");
    assert_eq!(
        bob_rec_after_403.status,
        PenLifecycleStatus::Active,
        "bare unsigned HTTP 403 MUST NOT transition pen to Quarantined"
    );

    // 13b. Verified Layer-0 revocation invariant:
    //      Apply the real owner-signed Layer-0 entries (including RevokeDevice(Bob) at seq=7)
    //      directly into Bob's ClientStore (simulating peer/owner Layer-0 gossip), verifying
    //      Genesis pin + signatures. Now `hogman sync` confirms Layer-0 revocation, WIPES
    //      the 0600 GMK, and transitions the pen to Quarantined!
    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_state = owner_store
        .load_pen_authority_log(&gid)
        .unwrap()
        .expect("Owner must have persisted verified Layer-0 authority log");
    let owner_entries: Vec<_> = (1..=owner_state.head_seq())
        .map(|seq| {
            (
                owner_state
                    .entry(seq)
                    .expect("contiguous Layer-0 entry")
                    .clone(),
                None,
            )
        })
        .collect();
    let bob_verified_revoked_state = bob_store
        .verify_and_sync_entries(&gid, owner_entries)
        .expect("Bob must accept valid owner-signed Layer-0 RevokeDevice entry");
    assert!(
        bob_verified_revoked_state
            .revoked_pubkeys()
            .contains(&Ed25519PublicKey::from_hex(&bob_dev_pk_hex).unwrap()),
        "verified Layer-0 state must list Bob in revoked_pubkeys"
    );
    bob_store
        .save_pen_authority_log(&bob_verified_revoked_state)
        .unwrap();

    let sync_bob_revoked = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_bob_revoked["revoked"], true);
    assert_eq!(sync_bob_revoked["layer0_revocation_confirmed"], true);
    assert_eq!(sync_bob_revoked["registry_access_denied"], true);
    assert_eq!(sync_bob_revoked["gmk_unwrap_ok"], false);
    assert_eq!(sync_bob_revoked["wrapped_gmk_bytes"], 0);
    assert_eq!(sync_bob_revoked["head_seq"], 7);
    assert_eq!(sync_bob_revoked["gmk_epoch"], 2);
    assert!(
        bob_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .is_none(),
        "Bob's local 0600 GMK MUST be wiped once verified Layer-0 RevokeDevice is applied"
    );
    let bob_store_after_l0 = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_rec = bob_store_after_l0
        .get_pen(&gid)
        .expect("Quarantined pen record preserved");
    assert!(matches!(
        bob_rec.status,
        PenLifecycleStatus::Quarantined {
            revoked_at_seq: Some(7),
            ..
        }
    ));
    assert_eq!(bob_rec.device_pubkey.to_hex(), bob_dev_pk_hex);
    assert_eq!(bob_rec.genesis_hash.to_hex(), genesis_hash_hex);
    assert_eq!(bob_rec.genesis_pk_owner.to_hex(), pk_owner_hex);
    assert_eq!(bob_rec.pk_recovery.to_hex(), pk_recovery_hex);

    // 14. Unrevoked Charlie AND Owner sync cleanly and unwrap the ROTATED GMK (epoch = 2)!
    let sync_charlie_2 = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_charlie_2["head_seq"], 7);
    assert_eq!(sync_charlie_2["gmk_epoch"], 2);
    assert_eq!(sync_charlie_2["device_pubkey"], charlie_dev_pk_hex);
    assert_eq!(sync_charlie_2["gmk_unwrap_ok"], true);
    assert_eq!(sync_charlie_2["revoked"], false);
    assert_eq!(sync_charlie_2["layer0_revocation_confirmed"], false);
    assert_eq!(sync_charlie_2["registry_access_denied"], false);
    assert!(
        (1100..=1250).contains(&sync_charlie_2["wrapped_gmk_bytes"].as_u64().unwrap()),
        "rotated GMK wrap must be ~1.15 KB"
    );

    let sync_owner_2 = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "myfarm"],
        None,
    )
    .await;
    assert_eq!(sync_owner_2["head_seq"], 7);
    assert_eq!(sync_owner_2["gmk_epoch"], 2);
    assert_eq!(sync_owner_2["device_pubkey"], owner_dev_pk_hex);
    assert_eq!(sync_owner_2["gmk_unwrap_ok"], true);
    assert_eq!(sync_owner_2["revoked"], false);
    assert_eq!(sync_owner_2["layer0_revocation_confirmed"], false);
    assert_eq!(sync_owner_2["registry_access_denied"], false);

    // Verify Charlie and Owner unwrapped the exact same rotated GMK!
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let charlie_kc = LocalFileKeychain::open(charlie_dir.join("keys")).unwrap();
    assert_eq!(
        owner_kc.load_secret(&KeychainSlot::pen_gmk(gid)).unwrap().unwrap().as_slice(),
        charlie_kc.load_secret(&KeychainSlot::pen_gmk(gid)).unwrap().unwrap().as_slice(),
        "Owner and unrevoked member must unwrap identical rotated GMK for epoch 2"
    );

    // Also confirm store state has 2 active devices (owner + charlie) and 1 revoked (bob).
    assert_eq!(registry.store.count_log_rows(gid).unwrap(), 7);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cli_live_registry_rejects_mitm_key_substitution_and_unpinned_sync_and_http_without_flag() {
    let tmp = make_temp_dir("security");
    let owner_dir = tmp.join("owner");
    let stranger_dir = tmp.join("stranger");
    let registry = LiveTestRegistry::start(tmp.join("registry.sqlite")).await;
    let reg_url = registry.public_url.as_str().trim_end_matches('/');

    // 1. Plaintext http:// loopback MUST be refused without --allow-insecure-http.
    let (http_denied_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--json",
            "init",
            "--pen",
            "secpen",
            "--name",
            "Sec Pen",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    assert!(
        !http_denied_ok,
        "hogman init must refuse plaintext http:// without --allow-insecure-http"
    );

    // 2. Initialize pen and register invite legitimately.
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "secpen",
            "--name",
            "Sec Pen",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let gid_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let gh_hex = init_json["genesis_hash"].as_str().unwrap().to_owned();
    let pk_owner_hex = init_json["pk_owner"].as_str().unwrap().to_owned();

    // 3. Unpinned device running `hogman sync --group-id <gid>` MUST fail closed!
    let (unpinned_ok, _, _) = run_hogman(
        &stranger_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
        ],
        None,
    )
    .await;
    assert!(
        !unpinned_ok,
        "hogman sync on an unpinned pen MUST fail closed"
    );

    // 4. MITM key-substitution attack test:
    //    Suppose a compromised registry steals `submit_token` (which it cannot use to forge
    //    `bind_mac` because it never receives `bind_key`) and submits a rogue device's keys
    //    signed with a forged/wrong invite_secret. The registry accepts Step-2 (blind to
    //    bind_key), and `hogman approve` MUST detect the `bind_mac` mismatch and FAIL CLOSED!
    let inv = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", "secpen"],
        None,
    )
    .await;
    let iid_hex = inv["invite_id"].as_str().unwrap().to_owned();
    let stolen_submit_token_hex = inv["submit_token"].as_str().unwrap().to_owned();

    let rogue_sk = Ed25519SecretKey::generate().unwrap();
    let rogue_kem = HybridKemKeyPair::generate().unwrap();
    let wrong_secret = InviteSecret::generate().unwrap();
    let gid = GroupId::from_hex(&gid_hex).unwrap();
    let gh = EntryHash::from_hex(&gh_hex).unwrap();
    let pk_owner = Ed25519PublicKey::from_hex(&pk_owner_hex).unwrap();
    let iid_arr: [u8; 16] = hex::decode(&iid_hex).unwrap().try_into().unwrap();
    let iid = InviteId(iid_arr);

    let rogue_sub = InviteSubmission::create(
        &wrong_secret,
        gid,
        gh,
        pk_owner,
        iid,
        &rogue_sk,
        SigAlg::Ed25519,
        rogue_kem.public_key().unwrap(),
    )
    .unwrap();
    let submit_token_arr: [u8; 32] = hex::decode(&stolen_submit_token_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let stolen_token = hogman_dag::SubmitToken::from_bytes(submit_token_arr);

    let client =
        hogman_cli::registry_client::RegistryClient::new(registry.public_url.clone(), true)
            .unwrap();
    client
        .submit_invite(&gid, &iid, &stolen_token, &rogue_sub.to_canonical_cbor().unwrap())
        .await
        .expect("registry is blind to bind_key and accepts valid submit_token + rogue PoP");

    let (mitm_approve_ok, _, mitm_stderr) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "secpen",
            "--invite-id",
            &iid_hex,
        ],
        None,
    )
    .await;
    assert!(
        !mitm_approve_ok,
        "hogman approve MUST reject MITM key substitution when bind_mac fails!"
    );
    assert!(
        mitm_stderr.contains("bind_mac"),
        "expected bind_mac mismatch diagnostic, got: {mitm_stderr}"
    );
    // Confirm the registry log stayed strictly at seq = 1 (rogue device NEVER admitted).
    assert_eq!(registry.store.count_log_rows(gid).unwrap(), 1);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn registry_client_enforces_pagination_no_redirect_and_response_size_cap() {
    use axum::Router;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use hogman_cli::registry_client::{MAX_RESPONSE_BYTES, RegistryClient};

    let tmp = make_temp_dir("client-hardening");
    let owner_dir = tmp.join("owner");
    let registry = LiveTestRegistry::start(tmp.join("registry.sqlite")).await;
    let reg_url = registry.public_url.as_str().trim_end_matches('/');

    // 1. Seed 5 entries (Genesis + 4 subpen creates) and verify multi-page pagination with limit=2.
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "pagepen",
            "--name",
            "Page Pen",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let gid = GroupId::from_hex(init_json["group_id"].as_str().unwrap()).unwrap();
    for slug in ["sp1", "sp2", "sp3", "sp4"] {
        let _ = run_hogman_json(
            &owner_dir,
            &[
                "--allow-insecure-http",
                "--json",
                "subpen",
                "create",
                "--pen",
                "pagepen",
                "--subpen",
                slug,
            ],
            None,
        )
        .await;
    }

    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let owner_sk_bytes: [u8; 32] = owner_kc
        .load_secret(&KeychainSlot::owner_key(gid))
        .unwrap()
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let owner_sk = Ed25519SecretKey::from_bytes(owner_sk_bytes);

    let client = RegistryClient::new(registry.public_url.clone(), true).unwrap();
    let (entries, meta) = client
        .fetch_entries_paginated_with_limit(&owner_sk, &gid, 0, 2)
        .await
        .expect("multi-page pagination must succeed");
    assert_eq!(entries.len(), 5);
    assert_eq!(meta.head_seq, 5);
    for (idx, item) in entries.iter().enumerate() {
        assert_eq!(item.seq, (idx as u64) + 1);
    }

    // 2. Spin up a tiny mock loopback server returning 302 Redirect and >8 MiB body.
    let mock_app = Router::new()
        .route(
            "/v2/pens/{group_id}/entries",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://127.0.0.1:1/steal-auth")],
                )
                    .into_response()
            }),
        )
        .route(
            "/v2/pens/{group_id}/wraps/{oe}/{ge}/{pk}",
            get(|| async {
                let oversized = vec![b'A'; MAX_RESPONSE_BYTES + 1024];
                (StatusCode::OK, oversized).into_response()
            }),
        );
    let mock_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_cancel = CancellationToken::new();
    let mock_cancel_srv = mock_cancel.clone();
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app)
            .with_graceful_shutdown(async move { mock_cancel_srv.cancelled().await })
            .await;
    });

    let mock_client =
        RegistryClient::new(Url::parse(&format!("http://{mock_addr}")).unwrap(), true).unwrap();

    // Redirect MUST NOT be followed (returns HttpStatus 302 directly).
    let redirect_err = mock_client
        .fetch_entries_paginated(&owner_sk, &gid, 0)
        .await
        .expect_err("302 redirect must not be followed");
    assert_eq!(redirect_err.http_status(), Some(302));

    // >8 MiB response MUST fail closed!
    let oversize_err = mock_client
        .fetch_device_wrap(&owner_sk, &gid, 1, 1, &owner_sk.public_key())
        .await
        .expect_err(">8 MiB response body must fail closed");
    assert!(
        oversize_err.to_string().contains("exceeds") || oversize_err.to_string().contains("exceeded"),
        "expected size-cap error, got: {oversize_err}"
    );

    mock_cancel.cancel();
    let _ = mock_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
