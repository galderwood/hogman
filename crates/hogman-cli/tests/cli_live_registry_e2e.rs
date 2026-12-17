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
    let bob_invite_secret = inv_bob["invite_secret_oob"].as_str().unwrap().to_owned();
    assert_eq!(bob_invite_secret.len(), 64);
    assert!(
        inv_bob.get("submit_token").is_none(),
        "invite --json MUST NOT emit submit_token"
    );
    assert!(
        inv_bob.get("bind_key").is_none(),
        "invite --json MUST NOT emit bind_key"
    );
    assert!(
        inv_bob.get("invite_secret").is_none(),
        "invite --json MUST NOT emit duplicate invite_secret"
    );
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
    assert!(
        join_bob.get("bind_mac").is_none(),
        "join stdout MUST NOT emit bind_mac"
    );
    assert!(
        join_bob.get("submit_token").is_none(),
        "online join stdout MUST NOT emit submit_token"
    );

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
    let charlie_secret = inv_charlie["invite_secret_oob"].as_str().unwrap().to_owned();
    assert!(inv_charlie.get("submit_token").is_none());
    assert!(inv_charlie.get("bind_key").is_none());
    assert!(inv_charlie.get("invite_secret").is_none());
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
    assert!(join_charlie.get("submit_token").is_none());
    assert!(join_charlie.get("bind_mac").is_none());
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
    let inv_secret_oob_hex = inv["invite_secret_oob"].as_str().unwrap().to_owned();
    assert!(inv.get("submit_token").is_none());
    assert!(inv.get("bind_key").is_none());
    assert!(inv.get("invite_secret").is_none());

    // Offline `hogman join --offline --json` DOES emit `submit_token` (for manual Step-2
    // submission) and NEVER emits `bind_mac`.
    let offline_join_dir = tmp.join("offline-joiner");
    let offline_join = run_hogman_json(
        &offline_join_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--group-id",
            &gid_hex,
            "--genesis-hash",
            &gh_hex,
            "--pk-owner",
            &pk_owner_hex,
            "--invite-id",
            &iid_hex,
            "--registry",
            reg_url,
            "--invite-secret-stdin",
            "--offline",
        ],
        Some(&format!("{inv_secret_oob_hex}\n")),
    )
    .await;
    assert_eq!(offline_join["registry_synced"], false);
    assert_eq!(offline_join["submit_token"].as_str().unwrap().len(), 64);
    assert!(
        offline_join.get("bind_mac").is_none(),
        "offline join MUST NOT emit bind_mac"
    );

    // `hogman kick --offline` MUST fail closed (preventing orphaned local GMK state).
    let (kick_offline_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "secpen",
            "--device",
            &pk_owner_hex,
            "--confirm",
            "--offline",
        ],
        None,
    )
    .await;
    assert!(
        !kick_offline_ok,
        "hogman kick --offline MUST fail closed"
    );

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
    let inv_secret_arr: [u8; 32] = hex::decode(&inv_secret_oob_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let stolen_token = InviteSecret::from_bytes(inv_secret_arr).submit_token();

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

#[tokio::test]
async fn cli_live_registry_rejects_truncated_log_rollback_preserves_registry_url_and_accepts_rotate_owner() {
    use std::collections::BTreeSet;

    use axum::Router;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use hogman_cli::registry_client::{RegistryClient, WrapUpload};
    use hogman_dag::{
        DirectorySnapshot, EmitCheckpointOp, Gmk, LogOp, PROTOCOL_VERSION, RecoveryPhrase,
        RotateOwnerOp, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_acme_owner_rotate, wrap_gmk,
    };

    let tmp = make_temp_dir("rollback-pin");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let charlie_dir = tmp.join("charlie");
    let dave_dir = tmp.join("dave");
    let registry = LiveTestRegistry::start(tmp.join("registry.sqlite")).await;
    let reg_url = registry.public_url.as_str().trim_end_matches('/').to_owned();

    // 1. Owner initializes pen (seq=1), onboards Bob (seq=2) and Charlie (seq=3), creates a
    //    subpen (seq=4), and kicks Bob (seq=5, RevokeDevice(Bob), gmk_epoch=2).
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "rbpen",
            "--name",
            "Rollback Pin Pen",
            "--registry",
            &reg_url,
        ],
        None,
    )
    .await;
    let gid_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let gh_hex = init_json["genesis_hash"].as_str().unwrap().to_owned();
    let pk_owner_hex = init_json["pk_owner"].as_str().unwrap().to_owned();
    let recovery_phrase_str = init_json["recovery_phrase"].as_str().unwrap().to_owned();
    let gid = GroupId::from_hex(&gid_hex).unwrap();

    // Onboard Bob (seq=2)
    let inv_bob = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", "rbpen"],
        None,
    )
    .await;
    let bob_iid = inv_bob["invite_id"].as_str().unwrap().to_owned();
    let bob_secret = inv_bob["invite_secret_oob"].as_str().unwrap().to_owned();
    let join_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--group-id",
            &gid_hex,
            "--genesis-hash",
            &gh_hex,
            "--pk-owner",
            &pk_owner_hex,
            "--invite-id",
            &bob_iid,
            "--registry",
            &reg_url,
            "--invite-secret-stdin",
        ],
        Some(&format!("{bob_secret}\n")),
    )
    .await;
    let bob_pk_hex = join_bob["device_pubkey"].as_str().unwrap().to_owned();
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "rbpen",
            "--invite-id",
            &bob_iid,
        ],
        None,
    )
    .await;
    let _ = run_hogman_json(
        &bob_dir,
        &["--allow-insecure-http", "--json", "sync", "--group-id", &gid_hex],
        None,
    )
    .await;

    // Onboard Charlie (seq=3)
    let inv_charlie = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", "rbpen"],
        None,
    )
    .await;
    let charlie_iid = inv_charlie["invite_id"].as_str().unwrap().to_owned();
    let charlie_secret = inv_charlie["invite_secret_oob"].as_str().unwrap().to_owned();
    let join_charlie = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--group-id",
            &gid_hex,
            "--genesis-hash",
            &gh_hex,
            "--pk-owner",
            &pk_owner_hex,
            "--invite-id",
            &charlie_iid,
            "--registry",
            &reg_url,
            "--invite-secret-stdin",
        ],
        Some(&format!("{charlie_secret}\n")),
    )
    .await;
    let charlie_pk_hex = join_charlie["device_pubkey"].as_str().unwrap().to_owned();
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "rbpen",
            "--invite-id",
            &charlie_iid,
        ],
        None,
    )
    .await;

    // Create subpens `ops` (seq=4) and `ops2` (seq=5), then kick Bob (seq=6, RevokeDevice(Bob)).
    for sp in ["ops", "ops2"] {
        let _ = run_hogman_json(
            &owner_dir,
            &[
                "--allow-insecure-http",
                "--json",
                "subpen",
                "create",
                "--pen",
                "rbpen",
                "--subpen",
                sp,
            ],
            None,
        )
        .await;
    }
    let kick_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "rbpen",
            "--device",
            &bob_pk_hex,
            "--confirm",
        ],
        None,
    )
    .await;
    assert_eq!(kick_bob["entry_seq"], 6);
    assert_eq!(kick_bob["gmk_epoch"], 2);

    // Charlie syncs cleanly to seq=6 (persisting RevokeDevice(Bob) + head_seq=6 pin).
    let charlie_sync_6 = run_hogman_json(
        &charlie_dir,
        &["--allow-insecure-http", "--json", "sync", "--group-id", &gid_hex],
        None,
    )
    .await;
    assert_eq!(charlie_sync_6["head_seq"], 6);
    assert_eq!(charlie_sync_6["gmk_epoch"], 2);
    assert_eq!(charlie_sync_6["gmk_unwrap_ok"], true);

    // Prepare a real Step-2 InviteSubmission from Dave so Owner's `hogman approve` passes
    // Step-2 verification and reaches `sync_authority_state_from_registry` against the rogue registry.
    let inv_dave = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", "rbpen"],
        None,
    )
    .await;
    let dave_iid_hex = inv_dave["invite_id"].as_str().unwrap().to_owned();
    let dave_secret = inv_dave["invite_secret_oob"].as_str().unwrap().to_owned();
    let _ = run_hogman_json(
        &dave_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--group-id",
            &gid_hex,
            "--genesis-hash",
            &gh_hex,
            "--pk-owner",
            &pk_owner_hex,
            "--invite-id",
            &dave_iid_hex,
            "--registry",
            &reg_url,
            "--invite-secret-stdin",
        ],
        Some(&format!("{dave_secret}\n")),
    )
    .await;

    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let owner_sk_bytes: [u8; 32] = owner_kc
        .load_secret(&KeychainSlot::owner_key(gid))
        .unwrap()
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let owner_sk = Ed25519SecretKey::from_bytes(owner_sk_bytes);
    let honest_client = RegistryClient::new(registry.public_url.clone(), true).unwrap();
    let dave_iid_arr: [u8; 16] = hex::decode(&dave_iid_hex).unwrap().try_into().unwrap();
    let dave_iid = InviteId(dave_iid_arr);
    let dave_sub = honest_client
        .get_invite_submission(&owner_sk, &gid, &dave_iid)
        .await
        .expect("fetch Dave Step-2 submission");
    let dave_sub_hex = hex::encode(dave_sub.to_canonical_cbor().unwrap());

    // 2. Build a rogue/compromised mock registry serving a TRUNCATED log (seqs 1..=5 ONLY,
    //    cutting off RevokeDevice(Bob) at seq 6!).
    let mut owner_store_snap = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_state_6 = owner_store_snap
        .load_pen_authority_log(&gid)
        .unwrap()
        .expect("owner authority log at seq 6");
    assert_eq!(owner_state_6.head_seq(), 6);
    let seq6_hash = owner_state_6.head_hash();
    let seq5_hash = owner_state_6.entry_hash(5).unwrap();
    let truncated_entries_json: Vec<Value> = (1..=5u64)
        .map(|seq| {
            let e = owner_state_6.entry(seq).unwrap();
            serde_json::json!({
                "seq": seq,
                "owner_epoch": e.body.owner_epoch,
                "entry_hash": e.entry_hash().unwrap().to_hex(),
                "is_spine": seq == 1,
                "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
            })
        })
        .collect();
    let rogue_entries_body = serde_json::to_vec(&serde_json::json!({
        "group_id": gid_hex,
        "head_seq": 5,
        "head_hash": seq5_hash.to_hex(),
        "owner_epoch": 1,
        "recovery_epoch": 1,
        "gmk_epoch": 1,
        "frozen": false,
        "plan_tier": "free",
        "pinned_relay_url": "https://relay1.hogman.example",
        "allowed_relay_urls": ["https://relay1.hogman.example"],
        "entries": truncated_entries_json,
        "has_more": false,
        "next_since_seq": 5,
    }))
    .unwrap();
    let rogue_invite_body = serde_json::to_vec(&serde_json::json!({
        "invite_id": dave_iid_hex,
        "expires_at": 4_000_000_000i64,
        "submitted": true,
        "submission_cbor_hex": dave_sub_hex,
    }))
    .unwrap();

    let rogue_entries_arc = Arc::new(rogue_entries_body);
    let rogue_invite_arc = Arc::new(rogue_invite_body);
    let rogue_app = Router::new()
        .route(
            "/v2/pens/{group_id}/entries",
            get({
                let body = rogue_entries_arc.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}",
            get({
                let body = rogue_invite_arc.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        );
    let rogue_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap();
    let rogue_url = format!("http://{rogue_addr}");
    let rogue_cancel = CancellationToken::new();
    let rogue_cancel_srv = rogue_cancel.clone();
    let rogue_task = tokio::spawn(async move {
        let _ = axum::serve(rogue_listener, rogue_app)
            .with_graceful_shutdown(async move { rogue_cancel_srv.cancelled().await })
            .await;
    });

    // 3. Member `hogman sync` against rogue truncated registry MUST fail closed AND preserve
    //    local authority log (RevokeDevice evidence), pinned (head_seq, head_hash), and registry_url!
    let charlie_log_path = charlie_dir.join("logs").join(format!("{gid_hex}.json"));
    let charlie_log_before = std::fs::read(&charlie_log_path).unwrap();
    let (charlie_trunc_ok, _, charlie_trunc_err) = run_hogman(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
            "--registry",
            &rogue_url,
        ],
        None,
    )
    .await;
    assert!(
        !charlie_trunc_ok,
        "member `hogman sync` MUST fail closed on truncated intra-epoch log!"
    );
    assert!(
        charlie_trunc_err.contains("rollback"),
        "expected rollback diagnostic on member sync, got: {charlie_trunc_err}"
    );
    assert_eq!(
        std::fs::read(&charlie_log_path).unwrap(),
        charlie_log_before,
        "local authority log on disk (with RevokeDevice) MUST NOT be overwritten on rejected sync"
    );
    let charlie_store_after = ClientStore::open(charlie_dir.clone()).unwrap();
    let charlie_rec_after = charlie_store_after.get_pen(&gid).unwrap();
    assert_eq!(charlie_rec_after.head_seq, 6);
    assert_eq!(charlie_rec_after.head_hash, seq6_hash);
    assert_eq!(
        charlie_rec_after.registry_url, registry.public_url,
        "one-off --registry must not mutate stored registry_url"
    );

    // 4. L3 check: one-off `--registry` on an honest alternate URL (`localhost` alias) does NOT
    //    mutate stored `rec.registry_url`, whereas `--registry <url> --save-registry` DOES persist it.
    let alt_honest_url = Url::parse(&format!(
        "http://localhost:{}",
        registry.public_url.port().unwrap()
    ))
    .unwrap();
    let sync_one_off = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
            "--registry",
            alt_honest_url.as_str().trim_end_matches('/'),
        ],
        None,
    )
    .await;
    assert_eq!(sync_one_off["gmk_unwrap_ok"], true);
    let charlie_after_one_off = ClientStore::open(charlie_dir.clone()).unwrap();
    assert_eq!(
        charlie_after_one_off.get_pen(&gid).unwrap().registry_url,
        registry.public_url,
        "one-off --registry without --save-registry MUST NOT overwrite persisted registry_url"
    );
    let sync_saved_reg = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
            "--registry",
            alt_honest_url.as_str().trim_end_matches('/'),
            "--save-registry",
        ],
        None,
    )
    .await;
    assert_eq!(sync_saved_reg["gmk_unwrap_ok"], true);
    let charlie_after_save_reg = ClientStore::open(charlie_dir.clone()).unwrap();
    assert_eq!(
        charlie_after_save_reg.get_pen(&gid).unwrap().registry_url,
        alt_honest_url,
        "--registry with --save-registry MUST persist updated registry_url"
    );

    // 5. Owner `hogman approve` AND `hogman kick` against rogue truncated registry MUST fail
    //    closed without erasing local authority log (RevokeDevice evidence) or pending bind_key!
    let owner_log_path = owner_dir.join("logs").join(format!("{gid_hex}.json"));
    let owner_log_before = std::fs::read(&owner_log_path).unwrap();
    {
        let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
        let mut rec = owner_store.get_pen(&gid).unwrap().clone();
        rec.registry_url = Url::parse(&rogue_url).unwrap();
        owner_store.upsert_pen(rec).unwrap();
    }

    let (owner_approve_ok, _, owner_approve_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "rbpen",
            "--invite-id",
            &dave_iid_hex,
        ],
        None,
    )
    .await;
    assert!(
        !owner_approve_ok,
        "owner `hogman approve` MUST fail closed on truncated intra-epoch log!"
    );
    assert!(
        owner_approve_err.contains("rollback"),
        "expected rollback diagnostic on owner approve, got: {owner_approve_err}"
    );
    assert_eq!(
        std::fs::read(&owner_log_path).unwrap(),
        owner_log_before,
        "owner authority log on disk MUST remain intact after rejected approve"
    );

    let (owner_kick_ok, _, owner_kick_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "rbpen",
            "--device",
            &charlie_pk_hex,
            "--confirm",
        ],
        None,
    )
    .await;
    assert!(
        !owner_kick_ok,
        "owner `hogman kick` MUST fail closed on truncated intra-epoch log!"
    );
    assert!(
        owner_kick_err.contains("rollback"),
        "expected rollback diagnostic on owner kick, got: {owner_kick_err}"
    );
    assert_eq!(
        std::fs::read(&owner_log_path).unwrap(),
        owner_log_before,
        "owner authority log on disk MUST remain intact after rejected kick"
    );
    let owner_store_after_rogue = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_rec_after_rogue = owner_store_after_rogue.get_pen(&gid).unwrap();
    assert_eq!(owner_rec_after_rogue.head_seq, 6);
    assert_eq!(owner_rec_after_rogue.head_hash, seq6_hash);
    assert!(
        owner_store_after_rogue
            .load_pending_invite_bind_key(&gid, &dave_iid)
            .unwrap()
            .is_some(),
        "rejected approve must not delete pending invite bind_key"
    );

    // 6. Genuine `RotateOwner` (owner_epoch 1 -> 2, rolling back to seq=3 so RotateOwner is
    //    seq=4 and post-recovery EmitCheckpoint is seq=5 < pinned head_seq=6!) committed to the
    //    live registry MUST be accepted cleanly by Charlie's `hogman sync`!
    let rec_phrase = RecoveryPhrase::parse(&recovery_phrase_str).unwrap();
    let rec_secrets = rec_phrase.derive_secrets();
    let sk_recovery = rec_secrets.sk_recovery();
    let pk_recovery = rec_secrets.pk_recovery();
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let new_gmk = Gmk::generate().unwrap();
    let seq3_hash = owner_state_6.entry_hash(3).unwrap();
    let dir_epoch2 = DirectorySnapshot {
        pen_name: "Rollback Pin Pen".to_owned(),
        pen_slug: "rbpen".to_owned(),
        ..Default::default()
    };
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 4,
        prev_hash: seq3_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: new_owner_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 3,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 3,
            key_commit: compute_key_commit(&gid, 2, 3, &new_gmk),
            recovery_wrap: wrap_gmk(
                &new_gmk,
                owner_state_6.ek_recovery(),
                &gid,
                2,
                3,
                &pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &new_gmk,
                &gid,
                2,
                3,
                4,
                &new_owner_sk.public_key(),
                &dir_epoch2,
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                sk_recovery,
                &gid,
                2,
                &new_owner_sk.public_key(),
            ),
        })),
    }
    .sign(sk_recovery)
    .unwrap();

    // Build rotated GMK wraps for all 3 devices active at rollback_to_seq=3 (owner, bob, charlie).
    let mut rotate_wraps = Vec::new();
    for seq in 1..=3u64 {
        let e = owner_state_6.entry(seq).unwrap();
        let (dev_pk, dev_ek) = match &e.body.op {
            LogOp::Genesis(g) => (g.initial_device_pubkey, &g.initial_device_ek),
            LogOp::AddDevice(a) => (a.device_pubkey, &a.device_ek),
            other => panic!("unexpected op at seq {seq}: {other:?}"),
        };
        let w = wrap_gmk(&new_gmk, dev_ek, &gid, 2, 3, &dev_pk).unwrap();
        rotate_wraps.push(WrapUpload::from_wrapped_gmk(2, 3, &dev_pk, &w).unwrap());
    }
    let rot_commit = honest_client
        .append_entry(sk_recovery, &gid, &rotate_entry, None, &rotate_wraps)
        .await
        .expect("commit genuine RotateOwner to live registry");
    assert_eq!(rot_commit.seq, 4);
    assert_eq!(rot_commit.owner_epoch, 2);
    assert_eq!(rot_commit.gmk_epoch, 3);

    // New owner emits post-recovery EmitCheckpoint at seq=5 (still < Charlie's old head_seq=6!).
    let mut post_rot_state = owner_state_6.clone();
    post_rot_state.apply_entry(rotate_entry.clone(), None).unwrap();
    let cp_blob = post_rot_state.build_checkpoint_blob().unwrap();
    let cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 5,
        prev_hash: post_rot_state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&new_owner_sk)
    .unwrap();
    let cp_commit = honest_client
        .append_entry(&new_owner_sk, &gid, &cp_entry, Some(&cp_blob), &[])
        .await
        .expect("commit post-RotateOwner EmitCheckpoint");
    assert_eq!(cp_commit.seq, 5);
    assert_eq!(cp_commit.owner_epoch, 2);

    // Charlie (previously pinned at owner_epoch=1, head_seq=6) syncs cleanly into
    // owner_epoch=2, head_seq=5 (< 6) and unwraps the new epoch-2 GMK!
    let charlie_sync_rot = run_hogman_json(
        &charlie_dir,
        &["--allow-insecure-http", "--json", "sync", "--group-id", &gid_hex],
        None,
    )
    .await;
    assert_eq!(charlie_sync_rot["owner_epoch"], 2);
    assert_eq!(charlie_sync_rot["head_seq"], 5);
    assert_eq!(charlie_sync_rot["gmk_epoch"], 3);
    assert_eq!(charlie_sync_rot["gmk_unwrap_ok"], true);
    let mut charlie_store_rot = ClientStore::open(charlie_dir.clone()).unwrap();
    let charlie_rec_rot = charlie_store_rot.get_pen(&gid).unwrap();
    assert_eq!(charlie_rec_rot.owner_epoch, 2);
    assert_eq!(charlie_rec_rot.min_owner_epoch, 2);
    assert_eq!(charlie_rec_rot.head_seq, 5);
    assert_eq!(charlie_rec_rot.head_hash, cp_entry.entry_hash().unwrap());
    // Persisted post-RotateOwner authority log reloads cleanly from disk!
    let charlie_reloaded = charlie_store_rot
        .load_pen_authority_log(&gid)
        .expect("reload post-RotateOwner log from disk")
        .expect("log file present");
    assert_eq!(charlie_reloaded.owner_epoch(), 2);
    assert_eq!(charlie_reloaded.head_seq(), 5);

    // After advancing to owner_epoch=2, the rogue epoch-1 registry MUST still be rejected!
    let (charlie_downgrade_ok, _, _) = run_hogman(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
            "--registry",
            &rogue_url,
        ],
        None,
    )
    .await;
    assert!(
        !charlie_downgrade_ok,
        "replaying epoch-1 log after advancing to owner_epoch=2 MUST fail closed"
    );

    rogue_cancel.cancel();
    let _ = rogue_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cli_live_registry_directory_shares_hostd_init_config_and_rollback_pin() {
    use axum::Router;
    use axum::response::IntoResponse;
    use axum::routing::get;

    let tmp = make_temp_dir("dir-shares-hostd");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let charlie_dir = tmp.join("charlie");
    let registry = LiveTestRegistry::start(tmp.join("registry.sqlite")).await;
    let reg_url = registry.public_url.as_str().trim_end_matches('/');

    // 1. Owner: `hogman init`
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
    let gid = GroupId::from_hex(&group_id_hex).unwrap();

    // 2. Onboard Bob as host (`--host`) and approve with `--is-host --handle host1`.
    let inv_bob = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", "myfarm"],
        None,
    )
    .await;
    let bob_inv_id = inv_bob["invite_id"].as_str().unwrap().to_owned();
    let bob_secret = inv_bob["invite_secret_oob"].as_str().unwrap().to_owned();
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
            &bob_inv_id,
            "--registry",
            reg_url,
            "--invite-secret-stdin",
            "--host",
        ],
        Some(&format!("{bob_secret}\n")),
    )
    .await;
    let bob_pk_hex = join_bob["device_pubkey"].as_str().unwrap().to_owned();

    let approve_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            "--invite-id",
            &bob_inv_id,
            "--is-host",
            "--handle",
            "host1",
            "--device-name",
            "nas-box",
        ],
        None,
    )
    .await;
    assert_eq!(approve_bob["approved_device_pubkey"], bob_pk_hex);
    assert_eq!(approve_bob["is_host"], true);
    assert_eq!(approve_bob["directory_published"], true);
    assert_eq!(approve_bob["directory_seq"], 1);

    // 3. Onboard Charlie as regular member.
    let inv_charlie = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", "myfarm"],
        None,
    )
    .await;
    let charlie_inv_id = inv_charlie["invite_id"].as_str().unwrap().to_owned();
    let charlie_secret = inv_charlie["invite_secret_oob"].as_str().unwrap().to_owned();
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
            &charlie_inv_id,
            "--registry",
            reg_url,
            "--invite-secret-stdin",
        ],
        Some(&format!("{charlie_secret}\n")),
    )
    .await;
    let charlie_pk_hex = join_charlie["device_pubkey"].as_str().unwrap().to_owned();

    let approve_charlie = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            "--invite-id",
            &charlie_inv_id,
            "--handle",
            "charlie",
        ],
        None,
    )
    .await;
    assert_eq!(approve_charlie["directory_published"], true);
    assert_eq!(approve_charlie["directory_seq"], 2);

    // 4. Bob syncs so Bob has verified Layer-0 state and `pen_slug == "myfarm"`.
    let sync_bob = run_hogman_json(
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
    assert_eq!(sync_bob["gmk_unwrap_ok"], true);
    assert_eq!(sync_bob["directory_seq"], 2);

    // 5. Owner creates Sub-Pen `dev` (publishes directory dir_seq = 3).
    let subpen_dev = run_hogman_json(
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
    assert_eq!(subpen_dev["directory_seq"], 3);

    // 6. Owner `share add` rejects non-host pubkey fail-closed.
    let (bad_share_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "add",
            "--pen",
            "myfarm",
            "--share",
            "photos",
            "--host-pubkey",
            &charlie_pk_hex,
        ],
        None,
    )
    .await;
    assert!(
        !bad_share_ok,
        "share add targeting non-host device MUST fail closed"
    );

    // 7. Owner adds root share `photos` (dir_seq = 4) and Sub-Pen share `git` under `dev` (dir_seq = 5).
    let share_photos = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "add",
            "--pen",
            "myfarm",
            "--share",
            "photos",
            "--host-pubkey",
            &bob_pk_hex,
            "--display-name",
            "Family Photos",
        ],
        None,
    )
    .await;
    assert_eq!(share_photos["share_key"], "photos--myfarm");
    assert_eq!(share_photos["fqdn"], "photos--myfarm.p.hogpen.network");
    assert_eq!(share_photos["host_pubkey"], bob_pk_hex);
    assert_eq!(share_photos["dir_seq"], 4);
    assert_eq!(share_photos["registry_synced"], true);

    let share_git = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "add",
            "--pen",
            "myfarm",
            "--share",
            "git",
            "--subpen",
            "dev",
            "--host-pubkey",
            &bob_pk_hex,
        ],
        None,
    )
    .await;
    assert_eq!(share_git["share_key"], "git--dev--myfarm");
    assert_eq!(share_git["fqdn"], "git--dev--myfarm.p.hogpen.network");
    assert_eq!(share_git["dir_seq"], 5);

    // Capture the signed dir_seq=5 CBOR from registry for the rollback-rejection test below.
    let captured_dir_seq5_cbor = registry
        .store
        .get_directory_snapshot(&gid)
        .unwrap()
        .expect("dir_seq=5 stored on registry");

    // 8. Member Charlie runs `hogman sync` and discovers shares, FQDN, host_pubkey, member handle & Sub-Pen!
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
    assert_eq!(sync_charlie_1["directory_seq"], 5);

    let charlie_list_1 = run_hogman_json(
        &charlie_dir,
        &["--json", "share", "list", "--pen", "myfarm"],
        None,
    )
    .await;
    let listed_1 = charlie_list_1["shares"].as_array().unwrap();
    assert_eq!(listed_1.len(), 2);
    let photos_entry = listed_1
        .iter()
        .find(|s| s["share_key"] == "photos--myfarm")
        .expect("Charlie must discover photos--myfarm");
    assert_eq!(photos_entry["fqdn"], "photos--myfarm.p.hogpen.network");
    assert_eq!(photos_entry["host_pubkey"], bob_pk_hex);
    assert_eq!(photos_entry["display_name"], "Family Photos");

    let git_entry = listed_1
        .iter()
        .find(|s| s["share_key"] == "git--dev--myfarm")
        .expect("Charlie must discover git--dev--myfarm");
    assert_eq!(git_entry["fqdn"], "git--dev--myfarm.p.hogpen.network");
    assert_eq!(git_entry["host_pubkey"], bob_pk_hex);
    assert_eq!(git_entry["subpen_slug"], "dev");

    // Verify Charlie's decrypted directory also carries Bob's member handle `host1` & Sub-Pen `dev`.
    let charlie_store_1 = ClientStore::open(charlie_dir.clone()).unwrap();
    let charlie_dir_snap = charlie_store_1
        .get_pen(&gid)
        .unwrap()
        .directory
        .as_ref()
        .expect("Charlie has decrypted directory");
    let bob_pk = Ed25519PublicKey::from_hex(&bob_pk_hex).unwrap();
    assert_eq!(
        charlie_dir_snap
            .members
            .get(&bob_pk)
            .map(|m| m.handle.as_str()),
        Some("host1")
    );
    assert!(
        charlie_dir_snap
            .subpens
            .values()
            .any(|sp| sp.slug == "dev")
    );

    // 9. Owner removes `photos` (dir_seq = 6); Charlie syncs and sees removal!
    let remove_photos = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "remove",
            "--pen",
            "myfarm",
            "--share",
            "photos",
        ],
        None,
    )
    .await;
    assert_eq!(remove_photos["share_key"], "photos--myfarm");
    assert_eq!(remove_photos["dir_seq"], 6);
    assert_eq!(remove_photos["registry_synced"], true);

    let sync_charlie_2 = run_hogman_json(
        &charlie_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "myfarm"],
        None,
    )
    .await;
    assert_eq!(sync_charlie_2["directory_seq"], 6);

    let charlie_list_2 = run_hogman_json(
        &charlie_dir,
        &["--json", "share", "list", "--pen", "myfarm"],
        None,
    )
    .await;
    let listed_2 = charlie_list_2["shares"].as_array().unwrap();
    assert_eq!(listed_2.len(), 1);
    assert_eq!(listed_2[0]["share_key"], "git--dev--myfarm");

    // 10. Host Bob runs `hogman hostd init-config` -> writes 0600 key + valid 0600 hostd.json
    //     WITHOUT leaking the 64-hex host secret key to stdout!
    let hostd_cfg_path = tmp.join("hostd-out").join("hostd.json");
    let hostd_key_path = tmp.join("hostd-out").join("hostd.key");
    let acme_dir = tmp.join("hostd-out").join("acme");

    let (init_cfg_ok, init_cfg_stdout, init_cfg_stderr) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "hostd",
            "init-config",
            "--pen",
            "myfarm",
            "--out",
            hostd_cfg_path.to_str().unwrap(),
            "--key-out",
            hostd_key_path.to_str().unwrap(),
            "--acme-ns1",
            "https://ns1.example.net",
            "--acme-storage-dir",
            acme_dir.to_str().unwrap(),
            "--acme-contact",
            "mailto:ops@example.net",
            "--bind-addr",
            "127.0.0.1:0",
        ],
        None,
    )
    .await;
    assert!(
        init_cfg_ok,
        "hostd init-config failed:\nstdout:\n{init_cfg_stdout}\nstderr:\n{init_cfg_stderr}"
    );
    let init_cfg_json: Value = serde_json::from_str(&init_cfg_stdout).unwrap();
    assert_eq!(init_cfg_json["group_id"], group_id_hex);
    assert_eq!(init_cfg_json["host_pubkey"], bob_pk_hex);
    assert_eq!(init_cfg_json["host_active_verified"], true);
    assert_eq!(init_cfg_json["acme_enabled"], true);

    let key_file_hex = std::fs::read_to_string(&hostd_key_path)
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(key_file_hex.len(), 64);
    assert!(
        !init_cfg_stdout.contains(&key_file_hex),
        "hostd init-config stdout MUST NEVER leak the host secret key seed!"
    );
    assert!(
        !init_cfg_stderr.contains(&key_file_hex),
        "hostd init-config stderr MUST NEVER leak the host secret key seed!"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_mode = std::fs::metadata(&hostd_key_path).unwrap().permissions().mode() & 0o777;
        let cfg_mode = std::fs::metadata(&hostd_cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o600, "hostd.key must have strict 0600 permissions");
        assert_eq!(cfg_mode, 0o600, "hostd.json must have strict 0600 permissions");
    }

    // Load & validate the generated hostd.json directly with real `hogman-hostd`!
    let loaded_hostd_cfg = hogman_hostd::config::HostdConfig::load_from_file(&hostd_cfg_path)
        .expect("generated hostd.json must validate cleanly with hogman_hostd::HostdConfig");
    assert_eq!(loaded_hostd_cfg.group_id, gid);
    assert_eq!(
        loaded_hostd_cfg.pinned_genesis_hash,
        Some(EntryHash::from_hex(&genesis_hash_hex).unwrap())
    );
    assert_eq!(
        loaded_hostd_cfg.pinned_pk_owner,
        Some(Ed25519PublicKey::from_hex(&pk_owner_hex).unwrap())
    );
    assert!(loaded_hostd_cfg.shares.is_empty());
    assert!(loaded_hostd_cfg.acme.is_some());
    let loaded_sk = loaded_hostd_cfg.load_host_secret_key().unwrap();
    assert_eq!(loaded_sk.public_key().to_hex(), bob_pk_hex);

    // Non-host Charlie attempting `hostd init-config` without `--force` MUST fail closed!
    let (charlie_hostd_ok, _, _) = run_hogman(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "hostd",
            "init-config",
            "--pen",
            "myfarm",
            "--out",
            tmp.join("charlie-hostd.json").to_str().unwrap(),
            "--key-out",
            tmp.join("charlie-hostd.key").to_str().unwrap(),
        ],
        None,
    )
    .await;
    assert!(
        !charlie_hostd_ok,
        "non-host device running hostd init-config without --force MUST fail closed"
    );

    // 11. Directory Rollback Refusal (fail-closed):
    //     Stand up a rogue registry serving the real current /entries + real /wraps +
    //     the STALE captured dir_seq=5 CBOR (which still contained removed `photos--myfarm`).
    let real_entries_snap = registry.store.get_active_entries(gid, 0).unwrap();
    let real_entries_bytes = Arc::new(serde_json::to_vec(&real_entries_snap).unwrap());
    let charlie_pk = Ed25519PublicKey::from_hex(&charlie_pk_hex).unwrap();
    let charlie_wrap_bytes = Arc::new(
        registry
            .store
            .get_wrap_blob(hogman_dag::WrapBlobKey::new(gid, 1, 1, charlie_pk))
            .unwrap(),
    );
    let stale_dir_bytes = Arc::new(captured_dir_seq5_cbor);

    let rogue_app = Router::new()
        .route(
            "/v2/pens/{group_id}/entries",
            get({
                let body = real_entries_bytes.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{group_id}/wraps/{owner_epoch}/{gmk_epoch}/{device_pubkey}",
            get({
                let body = charlie_wrap_bytes.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/cbor")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{group_id}/directory",
            get({
                let body = stale_dir_bytes.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/cbor")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        );
    let rogue_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap();
    let rogue_url = format!("http://{rogue_addr}");
    let rogue_cancel = CancellationToken::new();
    let rogue_cancel_srv = rogue_cancel.clone();
    let rogue_task = tokio::spawn(async move {
        let _ = axum::serve(rogue_listener, rogue_app)
            .with_graceful_shutdown(async move { rogue_cancel_srv.cancelled().await })
            .await;
    });

    let (rollback_ok, _, rollback_stderr) = run_hogman(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "myfarm",
            "--registry",
            &rogue_url,
        ],
        None,
    )
    .await;
    assert!(
        !rollback_ok,
        "sync receiving rolled-back directory dir_seq=5 (< pinned 6) MUST fail closed"
    );
    assert!(
        rollback_stderr.contains("directory rollback detected"),
        "expected directory rollback diagnostic, got stderr: {rollback_stderr}"
    );

    // Verify Charlie's ClientStore preserved directory_seq == 6 and did NOT resurrect `photos--myfarm`.
    let charlie_store_after = ClientStore::open(charlie_dir.clone()).unwrap();
    let charlie_rec_after = charlie_store_after.get_pen(&gid).unwrap();
    assert_eq!(charlie_rec_after.directory_seq, 6);
    assert!(
        !charlie_rec_after
            .directory
            .as_ref()
            .unwrap()
            .shares
            .contains_key("photos--myfarm"),
        "rolled-back directory MUST NOT resurrect removed share"
    );

    rogue_cancel.cancel();
    let _ = rogue_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
