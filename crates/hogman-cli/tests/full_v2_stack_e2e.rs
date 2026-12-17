//! Full-Stack Multi-Daemon Hogman V2 End-to-End Integration Test Suite.
//!
//! Spins up ALL 4 V2 Rust components TOGETHER in-process/loopback:
//!   `hogman-registry` + `hogman-relay` + `hogman-hostd` + `hogman-cli`
//! plus a live cross-language Go `challenge-dns` (`ns1`) ↔ Rust `hogman-registry` ↔ Rust `hogman-acme`
//! interop test (executed whenever `HOGMAN_CHALLENGE_DNS_BIN` is set).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hogman_acme::{
    Dns01Client, Ed25519HostSigner, Ns1ClientConfig, Ns1HttpClient, build_certified_key,
};
use hogman_cli::blind_proxy::{
    BlindConnectProxy, BlindProxyConfig, IrohPenTunnelDialer, ShareHostResolver,
};
use hogman_cli::game_client::{
    DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, GameClientTunnel, GameProtocol as CliGameProtocol,
    GameTunnelConfig,
};
use hogman_cli::state::{ClientStore, PenClientRecord, PenLifecycleStatus};
use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, CertGrantScope, DirectorySnapshot,
    Ed25519PublicKey, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GrantId, GrantSubPenAdminOp, HybridKemKeyPair, InviteId, InviteSecret,
    InviteSubmission, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, RecoveryPhrase, RevocationAck,
    RevokeDeviceOp, RotateOwnerOp, RotateRecoveryKeyOp, ScopeSalt, SigAlg, SubPenAddMemberOp,
    SubPenId, SubPenRemoveMemberOp, UnsignedLogEntry, WrapAlg, WrappedGmk,
    compute_dns_scope_commit, compute_key_commit, compute_submit_token_hash, decrypt_directory,
    derive_bind_key, derive_submit_token, encrypt_directory, recover_gmk_from_entries,
    sign_acme_owner_rotate, sign_acme_recovery_rotate, sign_acme_root_grant,
    sign_acme_subpen_delegation, sign_acme_subpen_grant, sign_device_pop, unwrap_gmk, wrap_gmk,
};
use hogman_hostd::HostdServer;
use hogman_hostd::acl::AclScope;
use hogman_hostd::config::{
    GameProtocol as HostdGameProtocol, HostdConfig, RegistryWatchConfig, SetCookieGuardMode,
    ShareConfig, ShareScope, UpstreamTarget,
};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::sidecar::CaBundleConfig;
use hogman_hostd::ssrf::{IdentityHeaderConfig, UpstreamPolicy};
use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::PeerEndpointAddr;
use hogman_registry::api::{
    AppendEntryRequest, CommitResponse, CreatePenRequest, HEADER_NONCE, HEADER_PUBKEY,
    HEADER_SIGNATURE, HEADER_SUBMIT_TOKEN, HEADER_TIMESTAMP, PublicApiState,
    RegisterInviteRequest, build_public_router, sign_request_auth,
};
use hogman_registry::billing::BillingProofVerifier;
use hogman_registry::internal_api::{
    InternalApiState, InternalMtlsServer, RolePinRegistry, build_internal_mtls_server_config,
};
use hogman_registry::relay_sync::{
    Ns1TargetConfig, RelaySyncService, RelayTargetConfig, build_pinned_mtls_client_config,
};
use hogman_registry::store::{
    PendingInviteView, RegistryStore, StoreConfig, StoredRevocationAck, WrapUpload,
};
use hogman_registry::sha256_bytes;
use hogman_relay::acl::{AclPushAuth, AclStore};
use hogman_relay::metrics::RelayMetrics;
use hogman_relay::router::{AdminHttpServer, RelayHttpConfig, RelayHttpServer, RelayRouter, RouterConfig};
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use url::Url;

const TEST_PEN_SLUG: &str = "acme";
const TEST_PEN_APEX: &str = "hogmanpens.example";

static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_nonce_hex() -> String {
    let n = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{n:032x}")
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_750_000_000)
}

fn make_temp_dir(label: &str) -> PathBuf {
    let n = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("hogman-v2-e2e-{label}-{pid}-{n}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

// ---------------------------------------------------------------------------
// Shared Test Helpers: Devices, CA, Relay, Registry HTTP Client, Upstream App
// ---------------------------------------------------------------------------

struct DeviceKeys {
    sk: Ed25519SecretKey,
    pk: Ed25519PublicKey,
    kem: HybridKemKeyPair,
}

impl DeviceKeys {
    fn generate() -> Self {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        Self { sk, pk, kem }
    }

    fn ek(&self) -> hogman_dag::HybridKemPublicKey {
        self.kem.public_key().unwrap()
    }
}

struct ShareTestCa {
    ca_der: CertificateDer<'static>,
    ca_params: CertificateParams,
    ca_key: KeyPair,
}

impl ShareTestCa {
    fn new() -> Self {
        hogman_net::ensure_crypto_provider();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        Self {
            ca_der: ca_cert.der().clone(),
            ca_params,
            ca_key,
        }
    }

    fn issue_single_san(&self, fqdn: &str) -> Arc<CertifiedKey> {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![fqdn.to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = params.signed_by(&leaf_key, &issuer).unwrap();
        build_certified_key(&leaf_cert.pem(), &leaf_key.serialize_pem()).unwrap()
    }

    fn client_tls_config(&self) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }
}

struct StaticShareResolver {
    host_addr: PeerEndpointAddr,
}

impl std::fmt::Debug for StaticShareResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticShareResolver").finish_non_exhaustive()
    }
}

impl ShareHostResolver for StaticShareResolver {
    fn resolve_host(&self, _label: &ShareLabel) -> Option<PeerEndpointAddr> {
        Some(self.host_addr.clone())
    }
}

struct LiveRelay {
    relay_url: Url,
    admin_url: String,
    bearer: String,
    acl_store: Arc<AclStore>,
    router: Arc<RelayRouter>,
    relay_server: RelayHttpServer,
    admin_server: AdminHttpServer,
}

impl LiveRelay {
    async fn start() -> Self {
        hogman_relay::ensure_crypto_provider();
        let metrics = Arc::new(RelayMetrics::new());
        let acl_store = Arc::new(AclStore::new(metrics.clone()));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url_str = format!("http://{addr}");
        let relay_url = Url::parse(&url_str).unwrap();

        let router_cfg = RouterConfig::new([url_str]).unwrap();
        let router = RelayRouter::new(router_cfg, acl_store.clone(), metrics.clone());

        let http_cfg = RelayHttpConfig::new(addr);
        let relay_server =
            RelayHttpServer::spawn_with_listener(listener, http_cfg, router.clone(), metrics.clone())
                .unwrap();

        let bearer = "e2e-relay-sync-secret".to_owned();
        let admin_server = AdminHttpServer::spawn(
            (Ipv4Addr::LOCALHOST, 0).into(),
            None,
            acl_store.clone(),
            Arc::new(AclPushAuth::bearer(bearer.clone())),
            metrics,
        )
        .await
        .unwrap();
        let admin_url = format!("http://{}", admin_server.local_addr());

        Self {
            relay_url,
            admin_url,
            bearer,
            acl_store,
            router,
            relay_server,
            admin_server,
        }
    }

    async fn shutdown(self) {
        self.relay_server.shutdown().await;
        self.admin_server.shutdown().await;
    }
}

struct LiveRegistry {
    base_url: Url,
    store: Arc<RegistryStore>,
    relay_sync: Arc<RelaySyncService>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

impl LiveRegistry {
    async fn start(
        db_path: PathBuf,
        relays: Vec<RelayTargetConfig>,
        ns1: Option<Ns1TargetConfig>,
    ) -> Self {
        hogman_registry::ensure_crypto_provider();
        let relay_urls: Vec<String> = if relays.is_empty() {
            vec!["https://relay1.hogman.example".to_owned()]
        } else {
            relays.iter().map(|r| r.relay_url.clone()).collect()
        };
        let store = Arc::new(
            RegistryStore::open(&db_path, StoreConfig::new(relay_urls).unwrap()).unwrap(),
        );
        let relay_sync = Arc::new(RelaySyncService::new(store.clone(), relays, ns1));
        let state = PublicApiState::new(store.clone(), relay_sync.clone());
        let app = build_public_router(state);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = Url::parse(&format!("http://{addr}")).unwrap();

        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
                .with_graceful_shutdown(async move { cancel_srv.cancelled().await })
                .await;
        });

        Self {
            base_url,
            store,
            relay_sync,
            cancel,
            handle,
        }
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.handle.await;
    }
}

async fn signed_registry_request(
    http: &reqwest::Client,
    base_url: &Url,
    sk: &Ed25519SecretKey,
    method: reqwest::Method,
    path_and_query: &str,
    body: Vec<u8>,
    content_type: Option<&str>,
) -> reqwest::Response {
    let host = base_url.host_str().expect("base_url host").to_ascii_lowercase();
    let authority = match base_url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    let auth = sign_request_auth(
        sk,
        &authority,
        method.as_str(),
        path_and_query,
        &body,
        unix_now(),
        next_nonce_hex(),
    );
    let url = format!("{}{path_and_query}", base_url.as_str().trim_end_matches('/'));
    let mut req = http
        .request(method, url)
        .header(header::HOST, &authority)
        .header(HEADER_PUBKEY, auth.pubkey_hex)
        .header(HEADER_TIMESTAMP, auth.timestamp.to_string())
        .header(HEADER_NONCE, auth.nonce_hex)
        .header(HEADER_SIGNATURE, auth.signature_hex);
    if let Some(ct) = content_type {
        req = req.header(header::CONTENT_TYPE, ct);
    }
    req.body(body).send().await.expect("registry HTTP send")
}

/// Spawns a local HTTP/1.1 + WebSocket (`GET /ws`) upstream backend server.
async fn spawn_http_and_ws_upstream(tag: &'static str) -> (SocketAddr, CancellationToken) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let cancel_loop = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel_loop.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((tcp, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    if req.uri().path() == "/ws"
                        && let Some(ws_key) = req.headers().get("sec-websocket-key")
                    {
                        let accept_key = compute_ws_accept_key(ws_key.as_bytes());
                        tokio::spawn(async move {
                            let Ok(upgraded) = hyper::upgrade::on(req).await else {
                                return;
                            };
                            let mut ws = tokio_websockets::ServerBuilder::new()
                                .serve(TokioIo::new(upgraded));
                            while let Some(Ok(msg)) = ws.next().await {
                                if msg.is_text() {
                                    let text = msg.as_text().unwrap_or("");
                                    let reply = format!("{tag}:{text}");
                                    if ws
                                        .send(tokio_websockets::Message::text(reply))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                } else if msg.is_close() {
                                    break;
                                }
                            }
                        });
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header(header::UPGRADE, "websocket")
                                .header(header::CONNECTION, "Upgrade")
                                .header("sec-websocket-accept", accept_key)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        );
                    }

                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/plain")
                            .body(Full::new(Bytes::from(format!("upstream:{tag}:{}", req.uri().path()))))
                            .unwrap(),
                    )
                });
                let _ = server_http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    (addr, cancel)
}

fn compute_ws_accept_key(key: &[u8]) -> String {
    use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key);
    ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = ctx.finish();
    data_encoding::BASE64.encode(digest.as_ref())
}

/// Opens a real TLS 1.3 (`X25519MLKEM768` preferred!) tunnel through `BlindConnectProxy`
/// (`CONNECT <fqdn>:443` -> TLS handshake -> returns `(TlsStream, key_exchange_group_name)`).
async fn open_pq_tls_via_blind_proxy(
    proxy_addr: SocketAddr,
    fqdn: &str,
    tls_cfg: Arc<ClientConfig>,
) -> (tokio_rustls::client::TlsStream<TcpStream>, String) {
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!("CONNECT {fqdn}:443 HTTP/1.1\r\nHost: {fqdn}:443\r\n\r\n");
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();

    // Read HTTP CONNECT response headers up to \r\n\r\n.
    let mut resp_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.unwrap();
        resp_buf.push(byte[0]);
        assert!(resp_buf.len() < 4096);
    }
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.starts_with("HTTP/1.1 200"),
        "expected 200 from blind CONNECT proxy, got {resp_str:?}"
    );

    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(fqdn.to_owned()).unwrap();
    let tls_stream = connector.connect(server_name, tcp).await.unwrap();
    let kex = tls_stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "unknown".to_owned());
    (tls_stream, kex)
}

async fn send_https_get_over_proxy(
    proxy_addr: SocketAddr,
    fqdn: &str,
    path: &str,
    tls_cfg: Arc<ClientConfig>,
) -> (u16, String, String, String) {
    let (mut tls, kex) = open_pq_tls_via_blind_proxy(proxy_addr, fqdn, tls_cfg).await;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {fqdn}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (headers_part, body_part) = text
        .split_once("\r\n\r\n")
        .expect("valid HTTP response framing");
    let status_line = headers_part.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    (status, headers_part.to_owned(), body_part.to_owned(), kex)
}

async fn open_wss_via_blind_proxy(
    proxy_addr: SocketAddr,
    fqdn: &str,
    path: &str,
    tls_cfg: Arc<ClientConfig>,
) -> tokio_websockets::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>> {
    let (tls, _kex) = open_pq_tls_via_blind_proxy(proxy_addr, fqdn, tls_cfg).await;
    let uri: http::Uri = format!("wss://{fqdn}{path}").parse().unwrap();
    let (ws, resp) = tokio_websockets::ClientBuilder::from_uri(uri)
        .connect_on(tls)
        .await
        .expect("wss:// upgrade through blind proxy + hostd");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws
}

// ===========================================================================
// TEST 1: Complete V2 Stack (Registry + Relay + Hostd + CLI)
//   - Genesis -> Live Relay ACL Push -> 2-Step Invite -> 1.15 KB PQ GMK Unwrap
//   - PQ X25519MLKEM768 HTTPS + wss:// + cap-std Static Folder via Blind Proxy
//   - Sub-Pen Isolation + Live Revocation Cascade across ALL 4 components
// ===========================================================================

#[tokio::test]
async fn e2e_01_full_stack_genesis_relay_invite_blind_proxy_wss_folder_and_revocation_cascade() {
    hogman_net::ensure_crypto_provider();
    let tmp = make_temp_dir("stack01");
    let static_dir = tmp.join("static");
    std::fs::create_dir_all(&static_dir).unwrap();
    std::fs::write(static_dir.join("report.html"), b"<h1>confined-folder-secret-data</h1>").unwrap();
    std::fs::write(static_dir.join(".env"), b"SECRET=must-never-leak").unwrap();

    // 1. Start live hogman-relay + live hogman-registry wired to it!
    let relay = LiveRelay::start().await;
    let registry = LiveRegistry::start(
        tmp.join("registry.sqlite"),
        vec![RelayTargetConfig {
            relay_url: relay.relay_url.to_string(),
            admin_base_url: relay.admin_url.clone(),
            bearer_token: Some(relay.bearer.clone()),
            tls_config: None,
            allow_insecure_http: true,
        }],
        None,
    )
    .await;
    let http = reqwest::Client::new();

    // 2. Owner creates pen Genesis with hostd as initial host device (is_host = true).
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();
    let (group_id, recovery) =
        GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768).unwrap();
    let hostd_dev = DeviceKeys::generate();
    let bob_dev = DeviceKeys::generate();

    let gmk1 = Gmk::generate().unwrap();
    let kc1 = compute_key_commit(&group_id, 1, 1, &gmk1);
    let host_ek = hostd_dev.ek();
    let host_pop = sign_device_pop(&hostd_dev.sk, &group_id, &host_ek).unwrap();
    let host_wrap1 = wrap_gmk(&gmk1, &host_ek, &group_id, 1, 1, &hostd_dev.pk).unwrap();
    let rec_wrap1 = wrap_gmk(
        &gmk1,
        &recovery.ek_recovery,
        &group_id,
        1,
        1,
        &recovery.pk_recovery,
    )
    .unwrap();
    let dir1 = DirectorySnapshot {
        pen_name: "Acme Homelab".to_owned(),
        pen_slug: TEST_PEN_SLUG.to_owned(),
        members: BTreeMap::new(),
        subpens: BTreeMap::new(),
        shares: BTreeMap::new(),
    };
    let enc_dir1 = encrypt_directory(&gmk1, &group_id, 1, 1, 1, &owner_pk, &dir1).unwrap();

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_pk,
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: recovery.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: recovery.ek_recovery.clone(),
            enc_dk_recovery: recovery.enc_dk_recovery.clone(),
            initial_device_pubkey: hostd_dev.pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek,
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: host_wrap1.clone(),
            recovery_wrap: rec_wrap1,
            key_commit: kc1,
            directory: enc_dir1.clone(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(&owner_sk)
    .unwrap();

    let create_req = CreatePenRequest {
        entry_cbor_hex: hex::encode(genesis.to_canonical_cbor().unwrap()),
        wraps: Vec::new(),
    };
    let resp = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        "/v2/pens",
        serde_json::to_vec(&create_req).unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Live ACL push to hogman-relay MUST have authorized hostd immediately!
    assert!(relay.acl_store.is_ready());
    assert!(relay.acl_store.lookup_active(&hostd_dev.pk.0).is_some());

    // 3. Two-step MITM-proof invite (registry NEVER sees bind_key).
    let invite_id = InviteId::generate().unwrap();
    let invite_secret = InviteSecret::generate().unwrap();
    let submit_token = derive_submit_token(&invite_secret);
    let submit_token_hash = compute_submit_token_hash(&submit_token);
    let bind_key = derive_bind_key(&invite_secret);
    let invite_id_hex = hex::encode(invite_id.as_bytes());
    let submit_token_hash_hex = hex::encode(submit_token_hash.as_bytes());

    let reg_invite_path = format!("/v2/pens/{}/invites", group_id.to_hex());
    let resp = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &reg_invite_path,
        serde_json::to_vec(&RegisterInviteRequest {
            invite_id: invite_id_hex.clone(),
            submit_token_hash: submit_token_hash_hex,
            ttl_secs: 300,
            fetch_token_hash_hex: None,
            enc_bundle_cbor_hex: None,
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Bob submits InviteSubmission authenticated ONLY with submit_token!
    let genesis_hash = genesis.entry_hash().unwrap();
    let bob_ek = bob_dev.ek();
    let bob_meta = hogman_dag::InviteSubmissionMeta::new("bob", "bob-desktop", false).unwrap();
    let submission = InviteSubmission::create(
        &invite_secret,
        group_id,
        genesis_hash,
        owner_pk,
        invite_id,
        &bob_dev.sk,
        SigAlg::Ed25519,
        bob_ek.clone(),
        &bob_meta,
    )
    .unwrap();
    let submit_url = format!(
        "{}/v2/pens/{}/invites/{invite_id_hex}/submit",
        registry.base_url.as_str().trim_end_matches('/'),
        group_id.to_hex(),
    );
    let submit_resp = http
        .post(&submit_url)
        .header(HEADER_SUBMIT_TOKEN, hex::encode(submit_token.as_bytes()))
        .header(header::CONTENT_TYPE, "application/cbor")
        .body(submission.to_canonical_cbor().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::OK);

    // Owner fetches submitted invite, verifies bind_key MAC + PoP, and commits AddDevice(Bob).
    let get_inv_path = format!("/v2/pens/{}/invites/{invite_id_hex}", group_id.to_hex());
    let inv_view: PendingInviteView = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::GET,
        &get_inv_path,
        Vec::new(),
        None,
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(inv_view.submitted);
    let fetched_sub = InviteSubmission::from_canonical_cbor(
        &hex::decode(inv_view.submission_cbor_hex.unwrap()).unwrap(),
    )
    .unwrap();
    fetched_sub
        .verify(&bind_key, &group_id, &genesis_hash, &owner_pk, &invite_id)
        .unwrap();

    // Maintain Owner's local AuthorityState to sign linear entries cleanly.
    let mut owner_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let entries_path = format!("/v2/pens/{}/entries", group_id.to_hex());

    let bob_wrap1 = wrap_gmk(&gmk1, &fetched_sub.device_ek, &group_id, 1, 1, &bob_dev.pk).unwrap();
    let bob_wrap1_cbor = bob_wrap1.to_canonical_cbor().unwrap();
    assert!(
        (1100..=1250).contains(&bob_wrap1_cbor.len()),
        "hybrid ML-KEM-768+X25519 WrappedGmk blob should be ~1.15 KB (got {} B)",
        bob_wrap1_cbor.len()
    );

    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: bob_dev.pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: fetched_sub.device_ek,
            device_pop: fetched_sub.device_pop,
            is_host: false,
            device_wrap: bob_wrap1,
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    owner_state.apply_entry(add_bob.clone(), None).unwrap();

    let resp = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(add_bob.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Owner creates Sub-Pen `eng` (with 32-byte scope_salt) and adds Bob to `eng`.
    let eng_subpen_id = SubPenId::generate().unwrap();
    let eng_salt = ScopeSalt::generate().unwrap();
    let eng_commit = compute_dns_scope_commit(&group_id, "eng", &eng_salt).unwrap();

    let eng_delegation_sig = sign_acme_subpen_delegation(
        &owner_sk,
        &group_id,
        1,
        &eng_subpen_id,
        &hostd_dev.pk,
        &eng_commit,
    );
    let grant_eng = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: eng_subpen_id,
            device_pubkey: hostd_dev.pk,
            dns_scope_commit: eng_commit,
            ns1_delegation_sig: eng_delegation_sig,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    owner_state.apply_entry(grant_eng.clone(), None).unwrap();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(grant_eng.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    let add_bob_eng = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: eng_subpen_id,
            device_pubkey: bob_dev.pk,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    owner_state.apply_entry(add_bob_eng.clone(), None).unwrap();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(add_bob_eng.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Bob MUST be authorized on live hogman-relay now!
    assert!(relay.acl_store.lookup_active(&bob_dev.pk.0).is_some());

    // 4. Bob downloads ONLY his own 1.15 KB WrappedGmk (403 on hostd's wrap!),
    //    unwraps GMK, verifies key_commit, and decrypts DirectorySnapshot!
    let host_wrap_path = format!("/v2/pens/{}/wraps/1/1/{}", group_id.to_hex(), hostd_dev.pk.to_hex());
    let forbidden_resp = signed_registry_request(
        &http,
        &registry.base_url,
        &bob_dev.sk,
        reqwest::Method::GET,
        &host_wrap_path,
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);

    let bob_wrap_path = format!("/v2/pens/{}/wraps/1/1/{}", group_id.to_hex(), bob_dev.pk.to_hex());
    let bob_wrap_resp = signed_registry_request(
        &http,
        &registry.base_url,
        &bob_dev.sk,
        reqwest::Method::GET,
        &bob_wrap_path,
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(bob_wrap_resp.status(), StatusCode::OK);
    let fetched_wrap_bytes = bob_wrap_resp.bytes().await.unwrap();
    assert_eq!(fetched_wrap_bytes.len(), bob_wrap1_cbor.len());

    let parsed_wrap = WrappedGmk::from_canonical_cbor(&fetched_wrap_bytes).unwrap();
    let unwrapped_gmk =
        unwrap_gmk(&parsed_wrap, &bob_dev.kem, &group_id, 1, 1, &bob_dev.pk, &kc1).unwrap();
    assert_eq!(compute_key_commit(&group_id, 1, 1, &unwrapped_gmk), kc1);
    let decrypted_dir =
        decrypt_directory(&unwrapped_gmk, &group_id, 1, 1, 1, &owner_pk, &enc_dir1).unwrap();
    assert_eq!(decrypted_dir.pen_name, "Acme Homelab");

    // 5. Start real hogman-hostd connected to BOTH live hogman-relay AND live hogman-registry SSE watch!
    let (root_upstream_addr, root_up_cancel) = spawn_http_and_ws_upstream("root").await;
    let (eng_upstream_addr, eng_up_cancel) = spawn_http_and_ws_upstream("eng").await;

    let root_fqdn = format!("app--{TEST_PEN_SLUG}.{TEST_PEN_APEX}");
    let files_fqdn = format!("files--{TEST_PEN_SLUG}.{TEST_PEN_APEX}");
    let eng_fqdn = format!("engapp--eng--{TEST_PEN_SLUG}.{TEST_PEN_APEX}");

    let ca = ShareTestCa::new();
    let cert_resolver = ShareCertResolver::new();
    cert_resolver.insert_cert(&root_fqdn, ca.issue_single_san(&root_fqdn));
    cert_resolver.insert_cert(&files_fqdn, ca.issue_single_san(&files_fqdn));
    cert_resolver.insert_cert(&eng_fqdn, ca.issue_single_san(&eng_fqdn));

    let hostd_cfg = HostdConfig {
        group_id,
        pen_apex: TEST_PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(hostd_dev.sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(owner_pk),
        min_owner_epoch: 1,
        allowed_relay_urls: vec![relay.relay_url.clone()],
        allow_relay_disabled: false,
        allow_insecure_http: true,
        bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        registry_watch: Some(RegistryWatchConfig {
            registry_url: registry.base_url.clone(),
            initial_backoff_ms: 100,
            max_backoff_ms: 500,
            allow_insecure_http: true,
        }),
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![
            ShareConfig {
                fqdn: root_fqdn.clone(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: Url::parse(&format!("http://{root_upstream_addr}")).unwrap(),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
            },
            ShareConfig {
                fqdn: files_fqdn.clone(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::StaticFolder {
                    root_dir: static_dir.clone(),
                    allow_directory_listing: false,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
            },
            ShareConfig {
                fqdn: eng_fqdn.clone(),
                scope: ShareScope::SubPen {
                    subpen_id: eng_subpen_id,
                    subpen_slug: "eng".to_owned(),
                    scope_salt: None,
                },
                target: UpstreamTarget::Http {
                    url: Url::parse(&format!("http://{eng_upstream_addr}")).unwrap(),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
            },
        ],
        max_streams_per_peer: 64,
        max_requests_per_share: 32,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };

    // Start hostd with ONLY Genesis state; watch stream MUST catch it up to seq 4 live!
    let hostd_initial_state = AuthorityState::from_genesis(genesis).unwrap();
    let hostd = HostdServer::start(hostd_cfg, hostd_initial_state, cert_resolver)
        .await
        .unwrap();
    let hostd_cancel = CancellationToken::new();
    let hostd_run = hostd.clone();
    let hostd_c = hostd_cancel.clone();
    let hostd_task = tokio::spawn(async move {
        let _ = hostd_run.run(hostd_c).await;
    });

    // Wait for hostd to come online on hogman-relay AND catch up to seq 4 via live SSE watch!
    tokio::time::timeout(Duration::from_secs(5), hostd.endpoint().endpoint().online())
        .await
        .expect("hostd online on hogman-relay");
    tokio::time::timeout(Duration::from_secs(5), async {
        while hostd.acl().head_seq().await < 4 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd SSE watch caught up to seq 4");

    // 6. Start Bob's hogman-cli ManagedPenEndpoint + BlindConnectProxy + IrohPenTunnelDialer!
    let mut bob_ep_cfg = PenEndpointConfig::new(
        *group_id.as_bytes(),
        *bob_dev.sk.as_bytes(),
        vec![relay.relay_url.clone()],
    );
    bob_ep_cfg.allow_insecure_http = true;
    bob_ep_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    bob_ep_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    let bob_ep = ManagedPenEndpoint::bind(bob_ep_cfg).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), bob_ep.endpoint().online())
        .await
        .expect("Bob online on hogman-relay");

    // Both hostd and Bob MUST be connected to live hogman-relay in the same GroupID!
    tokio::time::timeout(Duration::from_secs(5), async {
        while relay.router.active_peer_count() < 2 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("both hostd and Bob active on hogman-relay");
    assert_eq!(relay.router.active_group_count(), 1);
    assert_eq!(relay.router.active_peer_count(), 2);

    let dialer = Arc::new(IrohPenTunnelDialer::new(
        bob_ep.clone(),
        Arc::new(StaticShareResolver {
            host_addr: hostd.local_addr(),
        }),
    ));
    let proxy = BlindConnectProxy::start(
        BlindProxyConfig::new(TEST_PEN_SLUG, TEST_PEN_APEX).unwrap(),
        dialer,
    )
    .await
    .unwrap();

    // 7. Full PQ X25519MLKEM768 HTTPS request through BlindConnectProxy -> IrohPenTunnelDialer
    //    (HGM2 WebStreamPreamble) -> hostd Triple-Lock HTTP upstream + cap-std static folder!
    let tls_cfg = ca.client_tls_config();
    let (status, hdrs, body, kex) =
        send_https_get_over_proxy(proxy.local_addr(), &root_fqdn, "/hello", tls_cfg.clone()).await;
    assert_eq!(status, 200);
    assert!(
        kex.contains("MLKEM768") || kex.contains("X25519MLKEM768"),
        "expected post-quantum X25519MLKEM768 key exchange, got {kex}"
    );
    assert!(hdrs.to_ascii_lowercase().contains("origin-agent-cluster: ?1"));
    assert_eq!(body, "upstream:root:/hello");

    let (f_status, f_hdrs, f_body, _) =
        send_https_get_over_proxy(proxy.local_addr(), &files_fqdn, "/report.html", tls_cfg.clone())
            .await;
    assert_eq!(f_status, 200);
    assert!(
        f_hdrs
            .to_ascii_lowercase()
            .contains("content-disposition: attachment")
    );
    assert!(f_hdrs.to_ascii_lowercase().contains("content-security-policy:"));
    assert_eq!(f_body, "<h1>confined-folder-secret-data</h1>");

    // Verify noDotfiles defense blocks /.env on confined static folder!
    let (dot_status, _, _, _) =
        send_https_get_over_proxy(proxy.local_addr(), &files_fqdn, "/.env", tls_cfg.clone()).await;
    assert_eq!(dot_status, 404);

    // 8. Sub-Pen Isolation + Live Revocation Cascade Across ALL 4 Components!
    let mut root_ws = open_wss_via_blind_proxy(proxy.local_addr(), &root_fqdn, "/ws", tls_cfg.clone()).await;
    let mut eng_ws = open_wss_via_blind_proxy(proxy.local_addr(), &eng_fqdn, "/ws", tls_cfg.clone()).await;

    // Verify both WebSockets echo cleanly before any kick.
    root_ws
        .send(tokio_websockets::Message::text("root-before"))
        .await
        .unwrap();
    let m = root_ws.next().await.unwrap().unwrap();
    assert_eq!(m.as_text(), Some("root:root-before"));

    eng_ws
        .send(tokio_websockets::Message::text("eng-before"))
        .await
        .unwrap();
    let m = eng_ws.next().await.unwrap().unwrap();
    assert_eq!(m.as_text(), Some("eng:eng-before"));

    // Step 8a: Owner removes Bob from Sub-Pen `eng` via hogman-registry!
    let kick_eng = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 5,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
            subpen_id: eng_subpen_id,
            device_pubkey: bob_dev.pk,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    owner_state.apply_entry(kick_eng.clone(), None).unwrap();

    let kick_eng_start = std::time::Instant::now();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(kick_eng.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Sub-Pen `eng` wss:// MUST die immediately (<1s) via SSE watch!
    let eng_died = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match eng_ws.next().await {
                None | Some(Err(_)) => break,
                Some(Ok(msg)) if msg.is_close() => break,
                _ => {}
            }
        }
    })
    .await;
    assert!(eng_died.is_ok(), "Sub-Pen wss:// must terminate immediately on kick");
    assert!(
        kick_eng_start.elapsed() < Duration::from_secs(1),
        "Sub-Pen SSE revocation exceeded 1s ({:?})",
        kick_eng_start.elapsed()
    );

    // Root-Pen wss:// MUST stay 100% alive, AND hostd MUST have posted signed RevocationAck(seq=5)!
    root_ws
        .send(tokio_websockets::Message::text("root-still-alive"))
        .await
        .unwrap();
    let m = tokio::time::timeout(Duration::from_secs(2), root_ws.next())
        .await
        .expect("root ws must remain alive")
        .unwrap()
        .unwrap();
    assert_eq!(m.as_text(), Some("root:root-still-alive"));

    let acks_path = format!("/v2/pens/{}/revocation-acks", group_id.to_hex());
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let resp = signed_registry_request(
                &http,
                &registry.base_url,
                &owner_sk,
                reqwest::Method::GET,
                &acks_path,
                Vec::new(),
                None,
            )
            .await;
            let body: serde_json::Value = resp.json().await.unwrap();
            let acks: Vec<StoredRevocationAck> =
                serde_json::from_value(body["acks"].clone()).unwrap();
            if let Some(a) = acks.first() {
                let parsed = RevocationAck::from_canonical_cbor(
                    &hex::decode(&a.ack_cbor_hex).unwrap(),
                )
                .unwrap();
                parsed.verify().unwrap();
                if parsed.body.acked_seq >= 5 {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd must post verified signed RevocationAck for seq 5");

    // Step 8b: Owner kicks Bob from Root Pen via hogman-registry!
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&group_id, 1, 2, &gmk2);
    let host_wrap2 = wrap_gmk(&gmk2, &hostd_dev.ek(), &group_id, 1, 2, &hostd_dev.pk).unwrap();
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        &recovery.ek_recovery,
        &group_id,
        1,
        2,
        &recovery.pk_recovery,
    )
    .unwrap();
    let enc_dir2 = encrypt_directory(&gmk2, &group_id, 1, 2, 6, &owner_pk, &dir1).unwrap();

    let kick_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 6,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: bob_dev.pk,
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec_wrap2,
            directory: enc_dir2,
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    owner_state.apply_entry(kick_root.clone(), None).unwrap();

    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(kick_root.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: vec![WrapUpload {
                owner_epoch: 1,
                gmk_epoch: 2,
                device_pubkey_hex: hostd_dev.pk.to_hex(),
                wrapped_gmk_cbor_hex: hex::encode(host_wrap2.to_canonical_cbor().unwrap()),
            }],
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // 1) hostd kills Root-Pen wss:// & closes Bob's iroh::Connection immediately!
    let root_died = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match root_ws.next().await {
                None | Some(Err(_)) => break,
                Some(Ok(msg)) if msg.is_close() => break,
                _ => {}
            }
        }
    })
    .await;
    assert!(root_died.is_ok(), "Root-Pen wss:// must terminate on Root-Pen kick");

    // 2) hogman-relay live-evicts Bob's WebSocket and removes Bob from ACL!
    assert!(relay.acl_store.lookup_active(&bob_dev.pk.0).is_none());
    tokio::time::timeout(Duration::from_secs(3), async {
        while relay.router.active_peer_count() > 1 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hogman-relay must live-evict Bob's WebSocket on Root-Pen kick");
    assert_eq!(relay.router.active_peer_count(), 1);

    // 3) hostd posts signed RevocationAck at seq 6!
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let resp = signed_registry_request(
                &http,
                &registry.base_url,
                &owner_sk,
                reqwest::Method::GET,
                &acks_path,
                Vec::new(),
                None,
            )
            .await;
            let body: serde_json::Value = resp.json().await.unwrap();
            let acks: Vec<StoredRevocationAck> =
                serde_json::from_value(body["acks"].clone()).unwrap();
            if let Some(a) = acks.first() {
                let parsed = RevocationAck::from_canonical_cbor(
                    &hex::decode(&a.ack_cbor_hex).unwrap(),
                )
                .unwrap();
                parsed.verify().unwrap();
                if parsed.body.acked_seq >= 6 {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd must post verified signed RevocationAck for seq 6");

    // Clean shutdown
    proxy.shutdown().await;
    bob_ep.shutdown().await;
    hostd_cancel.cancel();
    let _ = hostd_task.await;
    root_up_cancel.cancel();
    eng_up_cancel.cancel();
    registry.shutdown().await;
    relay.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ===========================================================================
// TEST 2: Direct-Only ALPN_GAME End-to-End (hogman-cli GameClientTunnel <->
//         hogman-hostd GameHostServer) TCP + 1,300 B & 4,000 B Fragmented UDP
// ===========================================================================

#[tokio::test]
async fn e2e_02_direct_only_alpn_game_tcp_and_1300b_4000b_udp_echo() {
    hogman_net::ensure_crypto_provider();

    // Start local game TCP echo and UDP echo servers on the same loopback port.
    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let game_port = tcp_listener.local_addr().unwrap().port();
    let udp_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, game_port))
        .await
        .expect("bind matching UDP port for TcpUdp game server");
    let game_target = SocketAddr::from((Ipv4Addr::LOCALHOST, game_port));
    let game_cancel = CancellationToken::new();

    let tc = game_cancel.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = tc.cancelled() => break,
                r = tcp_listener.accept() => r,
            };
            let Ok((mut sock, _)) = acc else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let uc = game_cancel.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            let r = tokio::select! {
                biased;
                _ = uc.cancelled() => break,
                res = udp_server.recv_from(&mut buf) => res,
            };
            if let Ok((n, peer)) = r {
                let _ = udp_server.send_to(&buf[..n], peer).await;
            }
        }
    });

    // Build Layer-0 pen authority with hostd + authorized Bob + unauthorized Eve.
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, recovery) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let hostd_dev = DeviceKeys::generate();
    let bob_dev = DeviceKeys::generate();
    let eve_dev = DeviceKeys::generate();

    let gmk = Gmk::generate().unwrap();
    let kc = compute_key_commit(&group_id, 1, 1, &gmk);
    let host_ek = hostd_dev.ek();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_sk.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: recovery.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: recovery.ek_recovery.clone(),
            enc_dk_recovery: recovery.enc_dk_recovery.clone(),
            initial_device_pubkey: hostd_dev.pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: sign_device_pop(&hostd_dev.sk, &group_id, &host_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &hostd_dev.pk).unwrap(),
            recovery_wrap: wrap_gmk(
                &gmk,
                &recovery.ek_recovery,
                &group_id,
                1,
                1,
                &recovery.pk_recovery,
            )
            .unwrap(),
            key_commit: kc,
            directory: encrypt_directory(
                &gmk,
                &group_id,
                1,
                1,
                1,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    let bob_ek = bob_dev.ek();
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: bob_dev.pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek.clone(),
            device_pop: sign_device_pop(&bob_dev.sk, &group_id, &bob_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk, &bob_ek, &group_id, 1, 1, &bob_dev.pk).unwrap(),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(add_bob, None).unwrap();

    // Start real hogman-hostd serving game share!
    let game_fqdn = format!("valheim--{TEST_PEN_SLUG}.{TEST_PEN_APEX}");
    let hostd_cfg = HostdConfig {
        group_id,
        pen_apex: TEST_PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(hostd_dev.sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: game_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Game {
                protocol: HostdGameProtocol::TcpUdp,
                target: game_target,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        }],
        max_streams_per_peer: 64,
        max_requests_per_share: 32,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };
    let hostd = HostdServer::start(hostd_cfg, state, ShareCertResolver::new())
        .await
        .unwrap();
    let hostd_cancel = CancellationToken::new();
    let hc = hostd_cancel.clone();
    let hr = hostd.clone();
    let hostd_task = tokio::spawn(async move {
        let _ = hr.run(hc).await;
    });

    // Unauthorized peer Eve MUST fail closed when dialing GameClientTunnel!
    let mut eve_cfg = PenEndpointConfig::new(*group_id.as_bytes(), *eve_dev.sk.as_bytes(), Vec::new());
    eve_cfg.allow_relay_disabled = true;
    eve_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let eve_ep = ManagedPenEndpoint::bind(eve_cfg).await.unwrap();
    let eve_res = GameClientTunnel::start(
        eve_ep.clone(),
        GameTunnelConfig {
            share_fqdn: game_fqdn.clone(),
            host_addr: hostd.local_addr(),
            protocol: CliGameProtocol::TcpAndUdp,
            local_tcp_port: 0,
            local_udp_port: 0,
            auto_reconnect: false,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        },
    )
    .await;
    assert!(eve_res.is_err(), "unauthorized peer Eve must be rejected by hostd ALPN_GAME");
    eve_ep.shutdown().await;

    // Authorized peer Bob connects via hogman-cli GameClientTunnel -> HGMG GameBindPreamble -> hostd!
    let mut bob_cfg = PenEndpointConfig::new(*group_id.as_bytes(), *bob_dev.sk.as_bytes(), Vec::new());
    bob_cfg.allow_relay_disabled = true;
    bob_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let bob_ep = ManagedPenEndpoint::bind(bob_cfg).await.unwrap();

    let tunnel = GameClientTunnel::start(
        bob_ep.clone(),
        GameTunnelConfig {
            share_fqdn: game_fqdn.clone(),
            host_addr: hostd.local_addr(),
            protocol: CliGameProtocol::TcpAndUdp,
            local_tcp_port: 0,
            local_udp_port: 0,
            auto_reconnect: false,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        },
    )
    .await
    .expect("Bob GameClientTunnel -> hogman-hostd GameHostServer");

    // 1. TCP echo end-to-end
    let mut tcp = TcpStream::connect(tunnel.local_tcp_addr().unwrap())
        .await
        .unwrap();
    let tcp_msg = b"HOGMAN-V2-GAME-TCP-ECHO-PAYLOAD";
    tcp.write_all(tcp_msg).await.unwrap();
    let mut tcp_rx = vec![0u8; tcp_msg.len()];
    tcp.read_exact(&mut tcp_rx).await.unwrap();
    assert_eq!(tcp_rx.as_slice(), tcp_msg);

    // 2. 1,300 B fragmented UDP echo end-to-end (2 fragments)
    let udp_addr = tunnel.local_udp_addr().unwrap();
    let local_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let payload_1300: Vec<u8> = (0..1300).map(|i| (i % 251) as u8).collect();
    local_udp.send_to(&payload_1300, udp_addr).await.unwrap();
    let mut rx_buf = vec![0u8; 8192];
    let (n1, _) = tokio::time::timeout(Duration::from_secs(5), local_udp.recv_from(&mut rx_buf))
        .await
        .expect("1300B UDP echo timeout")
        .unwrap();
    assert_eq!(n1, 1300);
    assert_eq!(&rx_buf[..n1], payload_1300.as_slice());

    // 3. 4,000 B fragmented UDP echo end-to-end (4 fragments)
    let payload_4000: Vec<u8> = (0..4000).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    local_udp.send_to(&payload_4000, udp_addr).await.unwrap();
    let (n2, _) = tokio::time::timeout(Duration::from_secs(5), local_udp.recv_from(&mut rx_buf))
        .await
        .expect("4000B UDP echo timeout")
        .unwrap();
    assert_eq!(n2, 4000);
    assert_eq!(&rx_buf[..n2], payload_4000.as_slice());

    let stats = tunnel.stats();
    assert_eq!(stats.tcp_streams_opened, 1);
    assert_eq!(stats.udp_tx_datagrams, 2);
    assert!(stats.udp_tx_fragments >= 6, "1300B (2) + 4000B (4) must emit >= 6 fragments");
    assert_eq!(stats.udp_rx_datagrams, 2);
    assert_eq!(stats.udp_rx_framing_errors, 0);

    tunnel.shutdown().await;
    bob_ep.shutdown().await;
    hostd_cancel.cancel();
    let _ = hostd_task.await;
    game_cancel.cancel();
}

// ===========================================================================
// TEST 3: Stolen-Laptop RotateOwner(rollback_to_seq) + RotateRecoveryKey +
//         Quarantined Honest Device Recovery against live Registry + Hostd
// ===========================================================================

#[tokio::test]
async fn e2e_03_stolen_laptop_rotate_owner_rollback_rotate_recovery_and_quarantine_recovery() {
    hogman_net::ensure_crypto_provider();
    let tmp = make_temp_dir("stack03");

    let registry = LiveRegistry::start(tmp.join("registry.sqlite"), Vec::new(), None).await;
    let http = reqwest::Client::new();

    let stolen_owner_sk = Ed25519SecretKey::generate().unwrap();
    let stolen_owner_pk = stolen_owner_sk.public_key();
    let (group_id, rec1) =
        GeneratedRecoveryBundle::generate_for_genesis(&stolen_owner_pk, WrapAlg::X25519MlKem768)
            .unwrap();
    let phrase1_str = rec1.phrase.to_phrase_string();

    let hostd_dev = DeviceKeys::generate();
    let honest_bob = DeviceKeys::generate();
    let thief_dev = DeviceKeys::generate();

    // Seq 1: Genesis (hostd as initial host device)
    let gmk1 = Gmk::generate().unwrap();
    let kc1 = compute_key_commit(&group_id, 1, 1, &gmk1);
    let host_ek = hostd_dev.ek();
    let host_wrap1 = wrap_gmk(&gmk1, &host_ek, &group_id, 1, 1, &hostd_dev.pk).unwrap();
    let dir1 = DirectorySnapshot {
        pen_name: "Recovery Test Pen".to_owned(),
        pen_slug: TEST_PEN_SLUG.to_owned(),
        members: BTreeMap::new(),
        subpens: BTreeMap::new(),
        shares: BTreeMap::new(),
    };
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: stolen_owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: stolen_owner_pk,
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec1.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec1.ek_recovery.clone(),
            enc_dk_recovery: rec1.enc_dk_recovery.clone(),
            initial_device_pubkey: hostd_dev.pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: sign_device_pop(&hostd_dev.sk, &group_id, &host_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: host_wrap1.clone(),
            recovery_wrap: wrap_gmk(&gmk1, &rec1.ek_recovery, &group_id, 1, 1, &rec1.pk_recovery)
                .unwrap(),
            key_commit: kc1,
            directory: encrypt_directory(&gmk1, &group_id, 1, 1, 1, &stolen_owner_pk, &dir1)
                .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(&stolen_owner_sk)
    .unwrap();

    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &stolen_owner_sk,
        reqwest::Method::POST,
        "/v2/pens",
        serde_json::to_vec(&CreatePenRequest {
            entry_cbor_hex: hex::encode(genesis.to_canonical_cbor().unwrap()),
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    let mut owner_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let entries_path = format!("/v2/pens/{}/entries", group_id.to_hex());

    // Start live hogman-hostd watching hogman-registry over SSE!
    let genesis_hash = genesis.entry_hash().unwrap();
    let hostd_cfg = HostdConfig {
        group_id,
        pen_apex: TEST_PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(hostd_dev.sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(stolen_owner_pk),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        registry_watch: Some(RegistryWatchConfig {
            registry_url: registry.base_url.clone(),
            initial_backoff_ms: 50,
            max_backoff_ms: 250,
            allow_insecure_http: true,
        }),
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        max_streams_per_peer: 64,
        max_requests_per_share: 32,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };
    let hostd = HostdServer::start(
        hostd_cfg,
        AuthorityState::from_genesis(genesis.clone()).unwrap(),
        ShareCertResolver::new(),
    )
    .await
    .unwrap();
    let hostd_cancel = CancellationToken::new();
    let hc = hostd_cancel.clone();
    let hr = hostd.clone();
    let hostd_task = tokio::spawn(async move {
        let _ = hr.run(hc).await;
    });

    // Seq 2: AddDevice(Honest Bob)
    let bob_ek = honest_bob.ek();
    let bob_wrap1 = wrap_gmk(&gmk1, &bob_ek, &group_id, 1, 1, &honest_bob.pk).unwrap();
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: stolen_owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: honest_bob.pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek.clone(),
            device_pop: sign_device_pop(&honest_bob.sk, &group_id, &bob_ek).unwrap(),
            is_host: false,
            device_wrap: bob_wrap1.clone(),
        })),
    }
    .sign(&stolen_owner_sk)
    .unwrap();
    let seq2_hash = add_bob.entry_hash().unwrap();
    owner_state.apply_entry(add_bob.clone(), None).unwrap();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &stolen_owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(add_bob.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Honest Bob initializes local ClientStore with Active status & pinned pk_recovery!
    let mut bob_store = ClientStore::open(tmp.join("bob-cli")).unwrap();
    let mut bob_rec = PenClientRecord::new_active(
        group_id,
        genesis_hash,
        TEST_PEN_SLUG.to_owned(),
        TEST_PEN_APEX.to_owned(),
        honest_bob.pk,
        stolen_owner_pk,
        rec1.pk_recovery,
        1,
        1,
        1,
        2,
        seq2_hash,
        registry.base_url.clone(),
        Vec::new(),
        Some(dir1.clone()),
    );
    bob_rec.set_gmk(gmk1.clone()).unwrap();
    bob_store.upsert_pen(bob_rec).unwrap();

    // Seq 3 (Thief steals laptop!): Thief adds thief_dev
    let thief_ek = thief_dev.ek();
    let thief_wrap = wrap_gmk(&gmk1, &thief_ek, &group_id, 1, 1, &thief_dev.pk).unwrap();
    let add_thief = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: stolen_owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: thief_dev.pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: thief_ek.clone(),
            device_pop: sign_device_pop(&thief_dev.sk, &group_id, &thief_ek).unwrap(),
            is_host: false,
            device_wrap: thief_wrap,
        })),
    }
    .sign(&stolen_owner_sk)
    .unwrap();
    owner_state.apply_entry(add_thief.clone(), None).unwrap();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &stolen_owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(add_thief.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Seq 4: Thief kicks Honest Bob!
    let gmk_thief = Gmk::generate().unwrap();
    let kick_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: stolen_owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: honest_bob.pk,
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 1, 2, &gmk_thief),
            recovery_wrap: wrap_gmk(
                &gmk_thief,
                &rec1.ek_recovery,
                &group_id,
                1,
                2,
                &rec1.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk_thief,
                &group_id,
                1,
                2,
                4,
                &stolen_owner_pk,
                &dir1,
            )
            .unwrap(),
        })),
    }
    .sign(&stolen_owner_sk)
    .unwrap();
    owner_state.apply_entry(kick_bob.clone(), None).unwrap();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &stolen_owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(kick_bob.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Wait for hostd to process seq 4 via live SSE: Bob MUST be denied, Thief temporarily active!
    tokio::time::timeout(Duration::from_secs(3), async {
        while hostd.acl().head_seq().await < 4 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd synced thief kick");
    assert!(hostd.acl().register_and_authorize(honest_bob.pk, AclScope::RootPen).await.is_err());

    // Honest Bob enters Quarantined state (GMK zeroed, pk_recovery pin preserved!).
    bob_store
        .quarantine_pen(&group_id, "revoked by stolen laptop", Some(4))
        .unwrap();
    let q_rec = bob_store.get_pen(&group_id).unwrap();
    assert!(q_rec.is_quarantined());
    assert!(q_rec.gmk().is_none());
    assert_eq!(q_rec.pk_recovery, rec1.pk_recovery);

    // Real Owner uses ONLY the 24-word BIP-39 phrase + Genesis to recover sk_recovery & roll back!
    let reparsed_phrase1 = RecoveryPhrase::parse(&phrase1_str).unwrap();
    let (recovered1, _recovered_gmk1) =
        recover_gmk_from_entries(&reparsed_phrase1, &genesis, &genesis).unwrap();
    assert_eq!(recovered1.sk_recovery.public_key(), rec1.pk_recovery);

    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let new_owner_pk = new_owner_sk.public_key();
    let gmk_recovered = Gmk::generate().unwrap();
    let new_owner_epoch = 2;
    let new_gmk_epoch = 3; // monotonic past thief's gmk_epoch 2!
    let kc3 = compute_key_commit(&group_id, new_owner_epoch, new_gmk_epoch, &gmk_recovered);
    let bob_wrap3 = wrap_gmk(
        &gmk_recovered,
        &bob_ek,
        &group_id,
        new_owner_epoch,
        new_gmk_epoch,
        &honest_bob.pk,
    )
    .unwrap();
    let host_wrap3 = wrap_gmk(
        &gmk_recovered,
        &host_ek,
        &group_id,
        new_owner_epoch,
        new_gmk_epoch,
        &hostd_dev.pk,
    )
    .unwrap();
    let dir3 = DirectorySnapshot {
        pen_name: "Recovered Pen".to_owned(),
        pen_slug: TEST_PEN_SLUG.to_owned(),
        members: BTreeMap::new(),
        subpens: BTreeMap::new(),
        shares: BTreeMap::new(),
    };
    let enc_dir3 = encrypt_directory(
        &gmk_recovered,
        &group_id,
        new_owner_epoch,
        new_gmk_epoch,
        3,
        &recovered1.sk_recovery.public_key(),
        &dir3,
    )
    .unwrap();

    // RotateOwner(rollback_to_seq = 2): rolls back seq 3 (Thief) & seq 4 (Thief's kick of Bob)!
    let ns1_rotate_sig = sign_acme_owner_rotate(
        &recovered1.sk_recovery,
        &group_id,
        new_owner_epoch,
        &new_owner_pk,
    );
    let rotate_owner = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3, // rollback_to_seq (2) + 1
        prev_hash: seq2_hash,
        owner_epoch: new_owner_epoch,
        recovery_epoch: 1,
        author: recovered1.sk_recovery.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch,
            pk_owner_new: new_owner_pk,
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 2,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: new_gmk_epoch,
            key_commit: kc3,
            recovery_wrap: wrap_gmk(
                &gmk_recovered,
                &recovered1.dk_recovery.public_key().unwrap(),
                &group_id,
                new_owner_epoch,
                new_gmk_epoch,
                &recovered1.sk_recovery.public_key(),
            )
            .unwrap(),
            directory: enc_dir3.clone(),
            ns1_rotate_sig,
        })),
    }
    .sign(&recovered1.sk_recovery)
    .unwrap();
    let rot_owner_hash = rotate_owner.entry_hash().unwrap();
    owner_state.apply_entry(rotate_owner.clone(), None).unwrap();

    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &recovered1.sk_recovery,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(rotate_owner.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: vec![
                WrapUpload {
                    owner_epoch: new_owner_epoch,
                    gmk_epoch: new_gmk_epoch,
                    device_pubkey_hex: hostd_dev.pk.to_hex(),
                    wrapped_gmk_cbor_hex: hex::encode(host_wrap3.to_canonical_cbor().unwrap()),
                },
                WrapUpload {
                    owner_epoch: new_owner_epoch,
                    gmk_epoch: new_gmk_epoch,
                    device_pubkey_hex: honest_bob.pk.to_hex(),
                    wrapped_gmk_cbor_hex: hex::encode(bob_wrap3.to_canonical_cbor().unwrap()),
                },
            ],
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let commit_resp: CommitResponse = r.json().await.unwrap();
    assert_eq!(commit_resp.owner_epoch, 2);
    assert_eq!(commit_resp.seq, 3);

    // Wait for live hogman-hostd SSE watch to transition cleanly to owner_epoch = 2!
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if hostd
                .acl()
                .latest_ack()
                .is_some_and(|ack| ack.body.owner_epoch >= 2)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd transitioned to owner_epoch 2 via SSE RotateOwner");

    // Thief MUST now be rejected by hostd, while Honest Bob is IMMEDIATELY authorized again!
    assert!(hostd.acl().register_and_authorize(thief_dev.pk, AclScope::RootPen).await.is_err());
    let bob_guard = hostd
        .acl()
        .register_and_authorize(honest_bob.pk, AclScope::RootPen)
        .await
        .expect("Honest Bob immediately re-authorized on hostd after RotateOwner rollback");
    drop(bob_guard);

    // Honest Bob downloads his fresh (owner_epoch=2, gmk_epoch=3) WrappedGmk from registry
    // and exits Quarantined state WITHOUT re-inviting!
    let bob_wrap3_path = format!(
        "/v2/pens/{}/wraps/{}/{}/{}",
        group_id.to_hex(),
        new_owner_epoch,
        new_gmk_epoch,
        honest_bob.pk.to_hex()
    );
    let wrap3_resp = signed_registry_request(
        &http,
        &registry.base_url,
        &honest_bob.sk,
        reqwest::Method::GET,
        &bob_wrap3_path,
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(wrap3_resp.status(), StatusCode::OK);
    let wrap3_parsed =
        WrappedGmk::from_canonical_cbor(&wrap3_resp.bytes().await.unwrap()).unwrap();
    let bob_gmk3 = unwrap_gmk(
        &wrap3_parsed,
        &honest_bob.kem,
        &group_id,
        new_owner_epoch,
        new_gmk_epoch,
        &honest_bob.pk,
        &kc3,
    )
    .unwrap();
    assert_eq!(
        compute_key_commit(&group_id, new_owner_epoch, new_gmk_epoch, &bob_gmk3),
        kc3
    );
    let bob_dir3 = decrypt_directory(
        &bob_gmk3,
        &group_id,
        new_owner_epoch,
        new_gmk_epoch,
        3,
        &recovered1.sk_recovery.public_key(),
        &enc_dir3,
    )
    .unwrap();
    assert_eq!(bob_dir3.pen_name, "Recovered Pen");

    bob_store
        .recover_from_quarantine(
            &group_id,
            &recovered1.sk_recovery.public_key(),
            new_owner_epoch,
            new_owner_pk,
            new_gmk_epoch,
            3,
            rot_owner_hash,
            bob_gmk3,
            bob_dir3,
        )
        .unwrap();
    let active_rec = bob_store.get_pen(&group_id).unwrap();
    assert_eq!(active_rec.status, PenLifecycleStatus::Active);
    assert!(active_rec.gmk().is_some());

    // Finally: New Owner executes RotateRecoveryKey (recovery_epoch = 2, co-signed by new_owner + old_recovery)!
    let rec2 = GeneratedRecoveryBundle::generate(&group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk4 = Gmk::generate().unwrap();
    let kc4 = compute_key_commit(&group_id, new_owner_epoch, 4, &gmk4);
    let enc_dir4 = encrypt_directory(
        &gmk4,
        &group_id,
        new_owner_epoch,
        4,
        4,
        &new_owner_pk,
        &dir3,
    )
    .unwrap();
    let (ns1_recovery_rotate_owner_sig, ns1_recovery_rotate_old_sig) = sign_acme_recovery_rotate(
        &new_owner_sk,
        &recovered1.sk_recovery,
        &group_id,
        new_owner_epoch,
        2,
        &rec2.pk_recovery,
    );
    let rotate_rec = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: rot_owner_hash,
        owner_epoch: new_owner_epoch,
        recovery_epoch: 2,
        author: new_owner_pk,
        co_signer: Some(recovered1.sk_recovery.public_key()),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
            new_recovery_epoch: 2,
            pk_recovery_new: rec2.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: rec2.ek_recovery.clone(),
            enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
            gmk_epoch: 4,
            key_commit: kc4,
            recovery_wrap: wrap_gmk(
                &gmk4,
                &rec2.ek_recovery,
                &group_id,
                new_owner_epoch,
                4,
                &rec2.pk_recovery,
            )
            .unwrap(),
            directory: enc_dir4,
            ns1_recovery_rotate_owner_sig,
            ns1_recovery_rotate_old_sig,
        })),
    }
    .co_sign(&new_owner_sk, &recovered1.sk_recovery)
    .unwrap();
    owner_state.apply_entry(rotate_rec.clone(), None).unwrap();

    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &new_owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(rotate_rec.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Wait for hostd to apply RotateRecoveryKey over live SSE & verify new 24-word phrase works while old fails!
    tokio::time::timeout(Duration::from_secs(3), async {
        while hostd.acl().head_seq().await < 4 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd synced RotateRecoveryKey via SSE");

    let phrase2 = RecoveryPhrase::parse(&rec2.phrase.to_phrase_string()).unwrap();
    let (_, gmk4_rec) = recover_gmk_from_entries(&phrase2, &rotate_rec, &rotate_rec).unwrap();
    assert_eq!(gmk4_rec, gmk4);
    assert!(recover_gmk_from_entries(&reparsed_phrase1, &rotate_rec, &rotate_rec).is_err());

    hostd_cancel.cancel();
    let _ = hostd_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ===========================================================================
// TEST 4: LIVE Cross-Language Go `challenge-dns` (ns1) <->
//         Rust `hogman-registry` <-> Rust `hogman-acme` Interop Test
// ===========================================================================

/// Builds a minimal RFC 1035 DNS UDP query for QTYPE=TXT (16), QCLASS=IN (1).
fn build_dns_txt_query(tx_id: u16, fqdn: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes()); // ID
    pkt.extend_from_slice(&[0x01, 0x00]); // Flags: RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in fqdn.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    pkt
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> usize {
    loop {
        let len = pkt[offset];
        if len == 0 {
            return offset + 1;
        }
        if (len & 0xC0) == 0xC0 {
            return offset + 2;
        }
        offset += 1 + (len as usize);
    }
}

/// Sends a real UDP DNS TXT query to `dns_addr` and returns all `(txt_string, ttl_secs)` answers.
async fn query_dns_txt_udp(dns_addr: SocketAddr, fqdn: &str) -> Vec<(String, u32)> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let query = build_dns_txt_query(0x4242, fqdn);
    sock.send_to(&query, dns_addr).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("DNS UDP query timeout")
        .unwrap();
    let pkt = &buf[..n];
    assert!(pkt.len() >= 12);
    assert_eq!(u16::from_be_bytes([pkt[0], pkt[1]]), 0x4242);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off);
        off += 4; // QTYPE + QCLASS
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(pkt, off);
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let ttl = u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        let rdata = &pkt[off..off + rdlen];
        off += rdlen;
        if rtype == 16 {
            let mut pos = 0;
            let mut txt = String::new();
            while pos < rdata.len() {
                let slen = rdata[pos] as usize;
                pos += 1;
                txt.push_str(std::str::from_utf8(&rdata[pos..pos + slen]).unwrap());
                pos += slen;
            }
            answers.push((txt, ttl));
        }
    }
    answers
}

/// Spawns a minimal loopback TLS 1.3 frontend forwarding HTTPS bytes to Go `challenge-dns`'s
/// `CDNS_HTTP_ADDR`, so Rust `hogman-acme::Ns1HttpClient` keeps strict `https_only(true)`!
async fn spawn_https_frontend(
    backend_addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> (SocketAddr, CancellationToken) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let c = cancel.clone();

    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = c.cancelled() => break,
                r = listener.accept() => r,
            };
            let Ok((tcp, _)) = acc else { break };
            let acc_tls = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc_tls.accept(tcp).await else {
                    return;
                };
                let Ok(mut backend) = TcpStream::connect(backend_addr).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut backend).await;
            });
        }
    });

    (listen_addr, cancel)
}

#[tokio::test]
async fn e2e_04_live_go_challenge_dns_rust_registry_rust_acme_interop() {
    let Ok(bin_path) = std::env::var("HOGMAN_CHALLENGE_DNS_BIN") else {
        eprintln!(
            "Skipping live Go challenge-dns interop test (set HOGMAN_CHALLENGE_DNS_BIN to enable)."
        );
        return;
    };

    hogman_registry::ensure_crypto_provider();
    let tmp = make_temp_dir("go-rust-ns1");
    let certs_dir = tmp.join("certs");
    let run_dir = tmp.join("run");
    std::fs::create_dir_all(&certs_dir).unwrap();
    std::fs::create_dir_all(&run_dir).unwrap();

    // 1. Generate internal mTLS PKI + public HTTPS cert for ns1 frontend (127.0.0.1).
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0x10, 0x20, 0x30, 0x40]);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "hogman-interop-test-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());
    let ca_pem = ca_cert.pem();
    let ca_pem_path = certs_dir.join("ca.pem");
    std::fs::write(&ca_pem_path, &ca_pem).unwrap();

    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let issue_cert = |cn: &str, server: bool, client: bool| {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::default();
        p.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let mut ekus = Vec::new();
        if server {
            ekus.push(ExtendedKeyUsagePurpose::ServerAuth);
        }
        if client {
            ekus.push(ExtendedKeyUsagePurpose::ClientAuth);
        }
        p.extended_key_usages = ekus;
        let cert = p.signed_by(&key, &issuer).unwrap();
        let der = CertificateDer::from(cert.der().to_vec());
        let pin = sha256_bytes(der.as_ref());
        let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        (der, cert.pem(), key_der, key.serialize_pem(), pin)
    };

    // Registry internal mTLS server cert + client cert (for calling ns1 /v1/revoke-host)
    let (reg_srv_der, _reg_srv_pem, reg_srv_key, _, reg_srv_pin) =
        issue_cert("registry.internal", true, false);
    let (reg_cli_der, _reg_cli_pem, reg_cli_key, _, reg_cli_pin) =
        issue_cert("registry-client.internal", false, true);
    // ns1 client cert (for calling registry /internal/v2/verify-acme-grant) + server cert (for /v1/revoke-host)
    let (_ns1_cli_der, ns1_cli_pem, _, ns1_cli_key_pem, ns1_cli_pin) =
        issue_cert("ns1-client.internal", false, true);
    let (ns1_srv_der, ns1_srv_pem, ns1_srv_key_der, ns1_srv_key_pem, ns1_srv_pin) =
        issue_cert("ns1-server.internal", true, false);

    let ns1_cli_cert_path = certs_dir.join("ns1-client.pem");
    let ns1_cli_key_path = certs_dir.join("ns1-client.key");
    let ns1_srv_cert_path = certs_dir.join("ns1-server.pem");
    let ns1_srv_key_path = certs_dir.join("ns1-server.key");
    let ns1_pinned_peers_path = certs_dir.join("pinned-peers.json");
    std::fs::write(&ns1_cli_cert_path, &ns1_cli_pem).unwrap();
    std::fs::write(&ns1_cli_key_path, &ns1_cli_key_pem).unwrap();
    std::fs::write(&ns1_srv_cert_path, &ns1_srv_pem).unwrap();
    std::fs::write(&ns1_srv_key_path, &ns1_srv_key_pem).unwrap();
    std::fs::write(
        &ns1_pinned_peers_path,
        serde_json::to_string(&serde_json::json!({
            hex::encode(reg_cli_pin): "registry-1"
        }))
        .unwrap(),
    )
    .unwrap();

    // Reserve free loopback ports for Go challenge-dns DNS, HTTP, and Internal mTLS listeners.
    let reserve_tcp_port = || {
        let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let dns_port = {
        let u = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        u.local_addr().unwrap().port()
    };
    let cdns_http_port = reserve_tcp_port();
    let cdns_mtls_port = reserve_tcp_port();
    let cdns_dns_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let cdns_http_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cdns_http_port));
    let cdns_mtls_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cdns_mtls_port));

    // 2. Start live Rust hogman-registry (Public API + Internal pinned TLS 1.3 mTLS server
    //    + RelaySyncService wired to Go challenge-dns POST /v1/revoke-host over pinned TLS 1.3 mTLS!).
    let ns1_client_tls = build_pinned_mtls_client_config(
        vec![reg_cli_der],
        reg_cli_key,
        vec![ca_der.clone()],
        vec![ns1_srv_pin],
    )
    .unwrap();
    let registry = LiveRegistry::start(
        tmp.join("registry.sqlite"),
        Vec::new(),
        Some(Ns1TargetConfig {
            base_url: format!("https://{cdns_mtls_addr}"),
            tls_config: Some(ns1_client_tls),
            timeout: Duration::from_secs(5),
            allow_insecure_http: false,
        }),
    )
    .await;

    let pins = Arc::new(RolePinRegistry::new(vec![ns1_cli_pin], Vec::new()).unwrap());
    let reg_mtls_cfg = build_internal_mtls_server_config(
        vec![reg_srv_der],
        reg_srv_key,
        vec![ca_der.clone()],
        pins.clone(),
    )
    .unwrap();
    let billing_key = Ed25519SecretKey::generate().unwrap();
    let billing_verifier =
        Arc::new(BillingProofVerifier::from_pubkey_hex(&billing_key.public_key().to_hex()).unwrap());
    let internal_state = InternalApiState::new(
        registry.store.clone(),
        billing_verifier,
        registry.relay_sync.clone(),
        pins,
    );
    let reg_mtls_srv = InternalMtlsServer::spawn(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        reg_mtls_cfg,
        internal_state,
    )
    .await
    .unwrap();
    let reg_mtls_addr = reg_mtls_srv.local_addr();

    // 3. Create pen on Rust hogman-registry with hostd + Root CertGrant + Sub-Pen `eng` CertGrant!
    let http = reqwest::Client::new();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();
    let (group_id, rec) =
        GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768).unwrap();
    let hostd_dev = DeviceKeys::generate();
    let gmk = Gmk::generate().unwrap();
    let host_ek = hostd_dev.ek();
    let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &hostd_dev.pk).unwrap();

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_pk,
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec.ek_recovery.clone(),
            enc_dk_recovery: rec.enc_dk_recovery.clone(),
            initial_device_pubkey: hostd_dev.pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: sign_device_pop(&hostd_dev.sk, &group_id, &host_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: host_wrap.clone(),
            recovery_wrap: wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &group_id,
                1,
                1,
                1,
                &owner_pk,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(&owner_sk)
    .unwrap();

    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        "/v2/pens",
        serde_json::to_vec(&CreatePenRequest {
            entry_cbor_hex: hex::encode(genesis.to_canonical_cbor().unwrap()),
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    let mut owner_state = AuthorityState::from_genesis(genesis).unwrap();
    let entries_path = format!("/v2/pens/{}/entries", group_id.to_hex());

    // Seq 2: IssueCertGrant(RootPen)
    let grant_expires = unix_now() + 30 * 86_400;
    let root_grant_id = GrantId::generate().unwrap();
    let root_grant_sig = sign_acme_root_grant(
        &owner_sk,
        &group_id,
        1,
        &root_grant_id,
        &hostd_dev.pk,
        grant_expires,
    );
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: hostd_dev.pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: grant_expires,
            ns1_grant_sig: root_grant_sig,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    owner_state.apply_entry(issue_root.clone(), None).unwrap();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(issue_root.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Seq 3: GrantSubPenAdmin(`eng`, 32-byte scope_salt -> dns_scope_commit)
    let eng_subpen_id = SubPenId::generate().unwrap();
    let eng_salt = ScopeSalt::generate().unwrap();
    let eng_commit = compute_dns_scope_commit(&group_id, "eng", &eng_salt).unwrap();
    let eng_delegation_sig = sign_acme_subpen_delegation(
        &owner_sk,
        &group_id,
        1,
        &eng_subpen_id,
        &hostd_dev.pk,
        &eng_commit,
    );
    let grant_admin = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: eng_subpen_id,
            device_pubkey: hostd_dev.pk,
            dns_scope_commit: eng_commit,
            ns1_delegation_sig: eng_delegation_sig,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    owner_state.apply_entry(grant_admin.clone(), None).unwrap();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(grant_admin.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Seq 4: IssueCertGrant(SubPen `eng`, signed by delegated SubPenAdmin hostd_dev!)
    let eng_grant_id = GrantId::generate().unwrap();
    let eng_grant_sig = sign_acme_subpen_grant(
        &hostd_dev.sk,
        &group_id,
        1,
        &eng_grant_id,
        &hostd_dev.pk,
        &eng_commit,
        grant_expires,
    );
    let issue_eng = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: hostd_dev.pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: eng_grant_id,
            host_pubkey: hostd_dev.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: eng_subpen_id,
                dns_scope_commit: eng_commit,
            },
            expires_at_unix: grant_expires,
            ns1_grant_sig: eng_grant_sig,
        }),
    }
    .sign(&hostd_dev.sk)
    .unwrap();
    owner_state.apply_entry(issue_eng.clone(), None).unwrap();
    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &hostd_dev.sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(issue_eng.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // 4. Spawn REAL compiled Go `challenge-dns serve` wired over real TLS 1.3 pinned mTLS!
    let mut go_child = tokio::process::Command::new(&bin_path)
        .arg("serve")
        .env("CDNS_LISTEN", cdns_dns_addr.to_string())
        .env("CDNS_PEN_APEX", TEST_PEN_APEX)
        .env("CDNS_HTTP_ADDR", cdns_http_addr.to_string())
        .env("CDNS_STATE", tmp.join("state.json"))
        .env("CDNS_ADMIN_SOCK", run_dir.join("admin.sock"))
        .env("CDNS_REGISTRY_URL", format!("https://{reg_mtls_addr}"))
        .env("CDNS_REGISTRY_CERT", &ns1_cli_cert_path)
        .env("CDNS_REGISTRY_KEY", &ns1_cli_key_path)
        .env("CDNS_REGISTRY_CA", &ca_pem_path)
        .env("CDNS_REGISTRY_PIN_SHA256", hex::encode(reg_srv_pin))
        .env("CDNS_INTERNAL_MTLS_LISTEN", cdns_mtls_addr.to_string())
        .env("CDNS_INTERNAL_MTLS_CERT", &ns1_srv_cert_path)
        .env("CDNS_INTERNAL_MTLS_KEY", &ns1_srv_key_path)
        .env("CDNS_INTERNAL_MTLS_CA", &ca_pem_path)
        .env("CDNS_INTERNAL_MTLS_PINNED_PEERS", &ns1_pinned_peers_path)
        .kill_on_drop(true)
        .spawn()
        .expect("spawn Go challenge-dns binary");

    // Wait until Go challenge-dns HTTP & internal mTLS TCP listeners are accepting connections.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if TcpStream::connect(cdns_http_addr).await.is_ok()
                && TcpStream::connect(cdns_mtls_addr).await.is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Go challenge-dns listeners did not become ready");

    // Mount TLS frontend in front of CDNS_HTTP_ADDR so Rust Ns1HttpClient stays strictly https_only(true)!
    let (ns1_https_addr, ns1_tls_cancel) =
        spawn_https_frontend(cdns_http_addr, ns1_srv_der, ns1_srv_key_der).await;

    // 5. Build REAL Rust hogman-acme::Ns1HttpClient instances (Root + Sub-Pen `eng`)!
    let host_signer = Arc::new(Ed25519HostSigner::from_seed(hostd_dev.sk.as_bytes()).unwrap());
    let root_ns1_client = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: format!("https://{ns1_https_addr}"),
        pen_apex: TEST_PEN_APEX.to_owned(),
        group_id: group_id.to_hex(),
        signer_pubkey: owner_pk.to_hex(),
        grant_id: root_grant_id.to_hex(),
        scope_salt: None,
        host_signer: host_signer.clone(),
        custom_root_pem: Some(ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: None,
    })
    .unwrap();

    let eng_ns1_client = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: format!("https://{ns1_https_addr}"),
        pen_apex: TEST_PEN_APEX.to_owned(),
        group_id: group_id.to_hex(),
        signer_pubkey: hostd_dev.pk.to_hex(),
        grant_id: eng_grant_id.to_hex(),
        scope_salt: Some(eng_salt.to_hex()),
        host_signer,
        custom_root_pem: Some(ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: None,
    })
    .unwrap();

    let root_challenge = format!("_acme-challenge.app--{TEST_PEN_SLUG}.{TEST_PEN_APEX}");
    let eng_challenge = format!("_acme-challenge.engapp--eng--{TEST_PEN_SLUG}.{TEST_PEN_APEX}");
    let root_txt_val = "RootChallengeToken0123456789abcdefghijklmno";
    let eng_txt_val = "SubPenChallengeToken0123456789abcdefghijklm";

    // 5a. Root scope: POST /v1/check -> POST /v1/txt -> real DNS UDP query (5 s TTL!)
    root_ns1_client.check_txt(&root_challenge).await.unwrap();
    root_ns1_client
        .present_txt(&root_challenge, root_txt_val)
        .await
        .unwrap();
    let root_answers = query_dns_txt_udp(cdns_dns_addr, &root_challenge).await;
    assert_eq!(root_answers, vec![(root_txt_val.to_owned(), 5)]);

    // 5b. Sub-Pen `eng` scope: POST /v1/txt with 32-byte scope_salt -> real DNS UDP query (5 s TTL!)
    eng_ns1_client
        .present_txt(&eng_challenge, eng_txt_val)
        .await
        .unwrap();
    let eng_answers = query_dns_txt_udp(cdns_dns_addr, &eng_challenge).await;
    assert_eq!(eng_answers, vec![(eng_txt_val.to_owned(), 5)]);

    // 5c. DELETE /v1/txt on Root scope -> DNS UDP query immediately empty!
    root_ns1_client
        .delete_txt(&root_challenge, root_txt_val)
        .await
        .unwrap();
    assert!(query_dns_txt_udp(cdns_dns_addr, &root_challenge).await.is_empty());

    // 5d. Re-present Root TXT alongside live Sub-Pen TXT, then revoke hostd via Rust hogman-registry!
    root_ns1_client
        .present_txt(&root_challenge, root_txt_val)
        .await
        .unwrap();
    assert_eq!(
        query_dns_txt_udp(cdns_dns_addr, &root_challenge).await,
        vec![(root_txt_val.to_owned(), 5)]
    );

    // Revoke hostd on Rust hogman-registry -> automatically pushes pinned-mTLS POST /v1/revoke-host
    // to Go challenge-dns purging BOTH Root AND Sub-Pen live TXT records!
    let gmk2 = Gmk::generate().unwrap();
    let revoke_host = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 5,
        prev_hash: owner_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: hostd_dev.pk,
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rec.ek_recovery, &group_id, 1, 2, &rec.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                1,
                2,
                5,
                &owner_pk,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
        })),
    }
    .sign(&owner_sk)
    .unwrap();

    let r = signed_registry_request(
        &http,
        &registry.base_url,
        &owner_sk,
        reqwest::Method::POST,
        &entries_path,
        serde_json::to_vec(&AppendEntryRequest {
            entry_cbor_hex: hex::encode(revoke_host.to_canonical_cbor().unwrap()),
            checkpoint_blob_cbor_hex: None,
            wraps: Vec::new(),
        })
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Both Root AND Sub-Pen live TXT records MUST be immediately purged from Go challenge-dns!
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let r_ans = query_dns_txt_udp(cdns_dns_addr, &root_challenge).await;
            let e_ans = query_dns_txt_udp(cdns_dns_addr, &eng_challenge).await;
            if r_ans.is_empty() && e_ans.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("POST /v1/revoke-host must live-purge both Root and Sub-Pen TXT records");

    // Subsequent POST /v1/txt from revoked host MUST fail closed with 403 Forbidden (zero positive caching)!
    let err_root = root_ns1_client
        .present_txt(&root_challenge, root_txt_val)
        .await
        .unwrap_err();
    assert!(
        err_root.to_string().contains("403"),
        "revoked root grant must return 403, got {err_root}"
    );
    let err_eng = eng_ns1_client
        .present_txt(&eng_challenge, eng_txt_val)
        .await
        .unwrap_err();
    assert!(
        err_eng.to_string().contains("403"),
        "revoked subpen grant must return 403, got {err_eng}"
    );

    // Clean teardown
    ns1_tls_cancel.cancel();
    let _ = go_child.kill().await;
    let _ = go_child.wait().await;
    reg_mtls_srv.shutdown().await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
