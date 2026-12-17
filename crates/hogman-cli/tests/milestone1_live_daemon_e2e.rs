//! Milestone 1 Live Runtime End-to-End Integration Tests:
//!
//! 1. `milestone1_full_live_stack_hostd_auto_acme_daemon_proxy_admin_ui_and_revocation`:
//!    - Boots real `hogman-registry`, real `hogman-relay`, local mock HTTPS ACME v2 CA +
//!      mock `ns1`, and a real loopback HTTP app server (`GET /hello -> 200 "hello-from-hostd-v2"`).
//!    - Owner runs `init`, Host runs `join --host`, Owner runs `approve --is-host`,
//!      Owner runs `issue-grant`, Owner runs `share add` (`app--<pen>.p.hogman-test.jp.net`),
//!      Host syncs and runs `ops::init_hostd_config`.
//!    - Starts real `hogman-hostd` (`bootstrap_authority_log_from_registry` + `HostdServer::start` +
//!      live registry SSE watch + background ACME worker), verifying `hogman-hostd` auto-mints a
//!      real single-SAN TLS cert and hot-loads it into `ShareCertResolver`.
//!    - Member joins -> approved -> starts `DaemonRuntime` (with `0600` `UnixDaemonSnapshotServer`
//!      and live `AdminUiServer` WS subscriber) and Owner starts `AdminUiServer` (with mock-approved
//!      `OwnerConfirmGate` and `LiveAdminActionExecutor`).
//!    - Verifies `UnixSocketSnapshotSource::fetch_snapshot()` returns `version == "2"`, `port > 0`,
//!      `up == true`.
//!    - Opens a real TLS connection through `127.0.0.1:<proxy.port>` via HTTP `CONNECT`, verifies
//!      the leaf cert against the mock ACME root CA + exact single SAN, sends `GET /hello HTTP/1.1`,
//!      and asserts `200 OK` + `"hello-from-hostd-v2"`.
//!    - Owner kicks Member via `AdminUiServer` `POST /api/owner/mutate` (`RevokeDevice`):
//!      - Verifies `hogman-hostd` receives live revocation via registry SSE watch without restarting.
//!      - Verifies Member `DaemonRuntime` detects verified Layer-0 revocation, wipes 0600 GMK,
//!        tears down `BlindConnectProxy`, republishes `NativeHostSnapshot`
//!        (`port: 0, up: false, quarantined: true`) + live WS `AdminDashboardSnapshot`, and a
//!        subsequent `CONNECT` fails closed.
//!
//! 2. `milestone1_unsigned_403_preserves_proxy_and_gmk_and_terminal_gate_fails_closed`:
//!    - Verifies a rogue registry returning bare unsigned HTTP 403 does NOT kill Member's
//!      `BlindConnectProxy`, does NOT deactivate `ManagedPenEndpoint` (`Layer0RevocationVerifier`
//!      returns `KeepRunning`), and does NOT wipe 0600 GMK.
//!    - Verifies `TerminalOwnerConfirmGate` fails closed when non-TTY / denied and `AdminUiServer`
//!      returns `403 Forbidden` (and `400 Bad Request` on browser `RotateOwner`).

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use http::{HeaderName, HeaderValue, header};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SerialNumber,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use tokio_websockets::{ClientBuilder, Message};
use url::Url;

use hogman_acme::ns1::{IssuedCertRequest, TxtRecordRequest};
use hogman_acme::{HostPoP, Ns1Action, compute_chain_pem_digest, verify_host_pop};
use hogman_cli::admin_ui::{
    AdminUiConfig, AdminUiServer, ConfirmFuture, OwnerConfirmDecision, OwnerConfirmGate,
    OwnerMutationKind, OwnerMutationRequest, TerminalOwnerConfirmGate,
};
use hogman_cli::daemon::{
    DaemonConfig, DaemonRuntime, Layer0RevocationVerifier, LiveAdminActionExecutor,
};
use hogman_cli::ops::{self, InitHostdConfigRequest};
use hogman_cli::state::{ClientStore, KeychainSlot, KeychainStore, LocalFileKeychain};
use hogman_dag::{Ed25519PublicKey, GroupId};
use hogman_hostd::HostdServer;
use hogman_hostd::acl::{AclScope, bootstrap_authority_log_from_registry};
use hogman_hostd::config::{
    HostdConfig, SetCookieGuardMode, ShareConfig, ShareScope, UpstreamTarget,
};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::ssrf::IdentityHeaderConfig;
use hogman_net::endpoint::{RevocationAction, RevocationVerifier};
use hogman_registry::api::{PublicApiState, build_public_router};
use hogman_registry::relay_sync::{RelaySyncService, RelayTargetConfig};
use hogman_registry::store::{RegistryStore, StoreConfig};
use hogman_relay::acl::{AclPushAuth, AclStore};
use hogman_relay::metrics::RelayMetrics;
use hogman_relay::router::{AdminHttpServer, RelayHttpConfig, RelayHttpServer, RelayRouter, RouterConfig};

const TEST_PEN_SLUG: &str = "m1farm";
const TEST_PEN_APEX: &str = "p.hogman-test.jp.net";

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn new(tag: &str) -> Self {
        hogman_net::ensure_crypto_provider();
        let mut rnd = [0u8; 4];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-{tag}-{}", hex::encode(rnd)));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn run_hogman_json(state_dir: &Path, args: &[&str], stdin_data: Option<&str>) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hogman"));
    cmd.env("HOGMAN_STATE_DIR", state_dir)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn hogman binary");
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let output = child.wait_with_output().await.expect("wait hogman");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "hogman {args:?} failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    serde_json::from_str(&stdout)
        .unwrap_or_else(|err| panic!("invalid JSON from hogman {args:?}: {err}\nstdout:\n{stdout}"))
}

// ---------------------------------------------------------------------------
// Live hogman-relay + hogman-registry harnesses
// ---------------------------------------------------------------------------

struct LiveRelay {
    relay_url: Url,
    admin_url: String,
    bearer: String,
    acl_store: Arc<AclStore>,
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
            RelayHttpServer::spawn_with_listener(listener, http_cfg, router, metrics.clone())
                .unwrap();

        let bearer = "m1-e2e-relay-sync-secret".to_owned();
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
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

impl LiveRegistry {
    async fn start(db_path: PathBuf, relays: Vec<RelayTargetConfig>) -> Self {
        hogman_registry::ensure_crypto_provider();
        let relay_urls: Vec<String> = relays.iter().map(|r| r.relay_url.clone()).collect();
        let store = Arc::new(
            RegistryStore::open(&db_path, StoreConfig::new(relay_urls).unwrap()).unwrap(),
        );
        let relay_sync = Arc::new(RelaySyncService::new(store.clone(), relays, None));
        let state = PublicApiState::new(store, relay_sync);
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
            cancel,
            handle,
        }
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.handle.await;
    }
}

// ---------------------------------------------------------------------------
// Mock HTTPS ACME v2 CA + Mock ns1 + Loopback HTTP App Server
// ---------------------------------------------------------------------------

struct MockAcmePki {
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    ca_pem_path: PathBuf,
    ca_issuer: Issuer<'static, KeyPair>,
    server_tls_config: Arc<ServerConfig>,
}

impl MockAcmePki {
    fn new(work_dir: &Path) -> Self {
        hogman_net::ensure_crypto_provider();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0xCA, 0xFE, 0x00, 0x01]);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().clone();

        let ca_pem_path = work_dir.join("mock-acme-root.pem");
        fs::write(&ca_pem_path, &ca_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(work_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&ca_pem_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut issuer_params = CertificateParams::default();
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        issuer_params.key_identifier_method =
            KeyIdMethod::PreSpecified(vec![0xCA, 0xFE, 0x00, 0x01]);
        let ca_issuer = Issuer::new(issuer_params, ca_key);

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        srv_params.distinguished_name = DistinguishedName::new();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let cert_chain = vec![
            CertificateDer::from(srv_cert.der().to_vec()),
            CertificateDer::from(ca_der.to_vec()),
        ];
        let key_der = PrivateKeyDer::Pkcs8(srv_key.serialize_der().into());
        let server_tls_config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .unwrap(),
        );

        Self {
            ca_pem,
            ca_der,
            ca_pem_path,
            ca_issuer,
            server_tls_config,
        }
    }

    fn issue_leaf_from_csr_pem(&self, csr_der: &[u8], serial_num: u64) -> String {
        struct RawP256PubKey(Vec<u8>);
        impl rcgen::PublicKeyData for RawP256PubKey {
            fn der_bytes(&self) -> &[u8] {
                &self.0
            }
            fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
                &PKCS_ECDSA_P256_SHA256
            }
        }
        let csr_info = hogman_acme::x509::parse_csr_sans(csr_der).unwrap();
        let mut params = CertificateParams::new(csr_info.dns_sans).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.serial_number = Some(SerialNumber::from(serial_num));
        params.use_authority_key_identifier_extension = true;
        let pub_key = RawP256PubKey(csr_info.subject_public_key_bytes);
        let cert = params.signed_by(&pub_key, &self.ca_issuer).unwrap();
        format!("{}\n{}", cert.pem(), self.ca_pem)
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

struct MockHttpReq {
    method: String,
    path: String,
    body: Vec<u8>,
}

struct MockHttpResp {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockHttpResp {
    fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(value).unwrap(),
        }
    }

    fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

async fn read_mock_http_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<MockHttpReq> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some(MockHttpReq { method, path, body })
}

async fn write_mock_http_response<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    resp: &MockHttpResp,
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    for (k, v) in &resp.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        resp.body.len()
    ));
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await?;
    Ok(())
}

async fn spawn_https_mock<F>(
    tls_cfg: Arc<ServerConfig>,
    cancel: CancellationToken,
    handler: F,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(MockHttpReq) -> MockHttpResp + Send + Sync + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg);
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let tcp = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                if let Some(req) = read_mock_http_request(&mut stream).await {
                    let resp = handler(req);
                    let _ = write_mock_http_response(&mut stream, &resp).await;
                }
            });
        }
    });
    (addr, handle)
}

fn decode_base64url_nopad(input: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val: u8 = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => panic!("invalid base64url byte {b}"),
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn decode_jws_payload(body: &[u8]) -> Value {
    let jws: Value = serde_json::from_slice(body).unwrap();
    let payload_b64 = jws["payload"].as_str().unwrap();
    if payload_b64.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&decode_base64url_nopad(payload_b64)).unwrap()
}

struct MockNs1State {
    expected_group_id: String,
    expected_host_pubkey: [u8; 32],
    seen_nonces: HashSet<String>,
    active_txt: HashMap<String, String>,
    issued_fqdns: Vec<String>,
}

async fn start_mock_ns1(
    pki: &MockAcmePki,
    group_id: &GroupId,
    host_pubkey: [u8; 32],
    cancel: CancellationToken,
) -> (Url, Arc<Mutex<MockNs1State>>, tokio::task::JoinHandle<()>) {
    let state = Arc::new(Mutex::new(MockNs1State {
        expected_group_id: group_id.to_hex(),
        expected_host_pubkey: host_pubkey,
        seen_nonces: HashSet::new(),
        active_txt: HashMap::new(),
        issued_fqdns: Vec::new(),
    }));
    let st_clone = Arc::clone(&state);
    let (addr, task) = spawn_https_mock(Arc::clone(&pki.server_tls_config), cancel, move |req| {
        let mut st = st_clone.lock().unwrap();
        let now = unix_now_secs();
        let mut verify =
            |auth: &HostPoP, action: Ns1Action, fqdn: &str, value: &str| -> Result<(), String> {
                let pk = verify_host_pop(auth, action, fqdn, value, now)
                    .map_err(|e| e.to_string())?;
                if pk != st.expected_host_pubkey || auth.group_id != st.expected_group_id {
                    return Err("host or group mismatch".into());
                }
                if !st.seen_nonces.insert(auth.nonce.clone()) {
                    return Err("replayed nonce".into());
                }
                Ok(())
            };
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/v1/txt") => {
                let body: TxtRecordRequest = serde_json::from_slice(&req.body).unwrap();
                if let Err(e) = verify(&body.auth, Ns1Action::PutTxt, &body.fqdn, &body.value) {
                    return MockHttpResp::json(403, "Forbidden", &json!({"error": e}));
                }
                st.active_txt.insert(body.fqdn, body.value);
                MockHttpResp::json(201, "Created", &json!({"ok": true}))
            }
            ("DELETE", "/v1/txt") => {
                let body: TxtRecordRequest = serde_json::from_slice(&req.body).unwrap();
                if let Err(e) = verify(&body.auth, Ns1Action::DeleteTxt, &body.fqdn, &body.value) {
                    return MockHttpResp::json(403, "Forbidden", &json!({"error": e}));
                }
                st.active_txt.remove(&body.fqdn);
                MockHttpResp::json(204, "No Content", &json!({}))
            }
            ("POST", "/v1/issued") => {
                let body: IssuedCertRequest = serde_json::from_slice(&req.body).unwrap();
                let challenge_fqdn = format!("_acme-challenge.{}", body.fqdn);
                let digest = compute_chain_pem_digest(body.chain_pem.as_bytes());
                if let Err(e) =
                    verify(&body.auth, Ns1Action::RecordIssued, &challenge_fqdn, &digest)
                {
                    return MockHttpResp::json(403, "Forbidden", &json!({"error": e}));
                }
                st.issued_fqdns.push(body.fqdn);
                MockHttpResp::json(200, "OK", &json!({"ok": true}))
            }
            _ => MockHttpResp::json(404, "Not Found", &json!({"error": "not found"})),
        }
    })
    .await;
    (Url::parse(&format!("https://{addr}")).unwrap(), state, task)
}

struct MockOrderRecord {
    fqdn: String,
    status: String,
    authz_status: String,
    cert_pem: Option<String>,
}

struct MockAcmeState {
    base_url: String,
    next_order_id: usize,
    next_serial: u64,
    orders: HashMap<usize, MockOrderRecord>,
    ns1_state: Arc<Mutex<MockNs1State>>,
    issued_sans: Vec<String>,
}

async fn start_mock_acme(
    pki: Arc<MockAcmePki>,
    ns1_state: Arc<Mutex<MockNs1State>>,
    cancel: CancellationToken,
) -> (Url, Arc<Mutex<MockAcmeState>>, tokio::task::JoinHandle<()>) {
    let state = Arc::new(Mutex::new(MockAcmeState {
        base_url: String::new(),
        next_order_id: 1,
        next_serial: 9000,
        orders: HashMap::new(),
        ns1_state,
        issued_sans: Vec::new(),
    }));
    let nonce_counter = Arc::new(AtomicUsize::new(1));
    let st_clone = Arc::clone(&state);
    let pki_clone = Arc::clone(&pki);

    let (addr, task) = spawn_https_mock(Arc::clone(&pki.server_tls_config), cancel, move |req| {
        let nonce = format!("n-{}", nonce_counter.fetch_add(1, Ordering::SeqCst));
        let mut st = st_clone.lock().unwrap();
        let base = st.base_url.clone();

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/directory") => MockHttpResp::json(
                200,
                "OK",
                &json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                }),
            ),
            ("HEAD", "/new-nonce") => MockHttpResp {
                status: 200,
                reason: "OK",
                headers: vec![("Replay-Nonce".into(), nonce)],
                body: Vec::new(),
            },
            ("POST", "/new-account") => MockHttpResp::json(201, "Created", &json!({"status": "valid"}))
                .with_header("Location", format!("{base}/acct/1"))
                .with_header("Replay-Nonce", nonce),
            ("POST", "/new-order") => {
                let payload = decode_jws_payload(&req.body);
                let fqdn = payload["identifiers"][0]["value"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let oid = st.next_order_id;
                st.next_order_id += 1;
                st.orders.insert(
                    oid,
                    MockOrderRecord {
                        fqdn,
                        status: "pending".into(),
                        authz_status: "pending".into(),
                        cert_pem: None,
                    },
                );
                MockHttpResp::json(
                    201,
                    "Created",
                    &json!({
                        "status": "pending",
                        "authorizations": [format!("{base}/authz/{oid}")],
                        "finalize": format!("{base}/finalize/{oid}"),
                    }),
                )
                .with_header("Location", format!("{base}/order/{oid}"))
                .with_header("Replay-Nonce", nonce)
            }
            ("POST", p) if p.starts_with("/authz/") => {
                let oid: usize = p.trim_start_matches("/authz/").parse().unwrap();
                let ord = st.orders.get(&oid).unwrap();
                MockHttpResp::json(
                    200,
                    "OK",
                    &json!({
                        "identifier": { "type": "dns", "value": ord.fqdn },
                        "status": ord.authz_status,
                        "challenges": [{
                            "type": "dns-01",
                            "url": format!("{base}/chall/{oid}"),
                            "status": "pending",
                            "token": format!("tok-m1-{oid}-abcdef0123456789"),
                        }],
                    }),
                )
                .with_header("Replay-Nonce", nonce)
            }
            ("POST", p) if p.starts_with("/chall/") => {
                let oid: usize = p.trim_start_matches("/chall/").parse().unwrap();
                let fqdn = st.orders.get(&oid).unwrap().fqdn.clone();
                let challenge_name = format!("_acme-challenge.{fqdn}");
                assert!(
                    st.ns1_state
                        .lock()
                        .unwrap()
                        .active_txt
                        .contains_key(&challenge_name),
                    "expected live DNS-01 TXT record for {challenge_name} during validation"
                );
                let ord = st.orders.get_mut(&oid).unwrap();
                ord.status = "ready".into();
                ord.authz_status = "valid".into();
                MockHttpResp::json(
                    200,
                    "OK",
                    &json!({
                        "type": "dns-01",
                        "url": format!("{base}/chall/{oid}"),
                        "status": "valid",
                        "token": format!("tok-m1-{oid}-abcdef0123456789"),
                    }),
                )
                .with_header("Replay-Nonce", nonce)
            }
            ("POST", p) if p.starts_with("/order/") => {
                let oid: usize = p.trim_start_matches("/order/").parse().unwrap();
                let ord = st.orders.get(&oid).unwrap();
                let mut body = json!({
                    "status": ord.status,
                    "authorizations": [format!("{base}/authz/{oid}")],
                    "finalize": format!("{base}/finalize/{oid}"),
                });
                if ord.cert_pem.is_some() {
                    body["certificate"] = json!(format!("{base}/cert/{oid}"));
                }
                MockHttpResp::json(200, "OK", &body).with_header("Replay-Nonce", nonce)
            }
            ("POST", p) if p.starts_with("/finalize/") => {
                let oid: usize = p.trim_start_matches("/finalize/").parse().unwrap();
                let payload = decode_jws_payload(&req.body);
                let csr_der = decode_base64url_nopad(payload["csr"].as_str().unwrap());
                let csr_info = hogman_acme::x509::parse_csr_sans(&csr_der).unwrap();
                assert_eq!(csr_info.dns_sans.len(), 1, "CSR must carry exactly 1 SAN");
                let serial = st.next_serial;
                st.next_serial += 1;
                let cert_pem = pki_clone.issue_leaf_from_csr_pem(&csr_der, serial);
                st.issued_sans.push(csr_info.dns_sans[0].clone());
                let ord = st.orders.get_mut(&oid).unwrap();
                ord.status = "valid".into();
                ord.cert_pem = Some(cert_pem);
                MockHttpResp::json(
                    200,
                    "OK",
                    &json!({
                        "status": "valid",
                        "authorizations": [format!("{base}/authz/{oid}")],
                        "finalize": format!("{base}/finalize/{oid}"),
                        "certificate": format!("{base}/cert/{oid}"),
                    }),
                )
                .with_header("Replay-Nonce", nonce)
            }
            ("POST", p) if p.starts_with("/cert/") => {
                let oid: usize = p.trim_start_matches("/cert/").parse().unwrap();
                let pem = st.orders.get(&oid).unwrap().cert_pem.clone().unwrap();
                MockHttpResp {
                    status: 200,
                    reason: "OK",
                    headers: vec![
                        ("Content-Type".into(), "application/pem-certificate-chain".into()),
                        ("Replay-Nonce".into(), nonce),
                    ],
                    body: pem.into_bytes(),
                }
            }
            _ => MockHttpResp::json(404, "Not Found", &json!({"error": "not found"})),
        }
    })
    .await;

    let base_url = format!("https://{addr}");
    state.lock().unwrap().base_url = base_url.clone();
    (
        Url::parse(&format!("{base_url}/directory")).unwrap(),
        state,
        task,
    )
}

async fn spawn_hello_app(cancel: CancellationToken) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let mut tcp = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            tokio::spawn(async move {
                if let Some(req) = read_mock_http_request(&mut tcp).await {
                    let resp = if req.method == "GET" && req.path == "/hello" {
                        MockHttpResp {
                            status: 200,
                            reason: "OK",
                            headers: vec![("Content-Type".into(), "text/plain".into())],
                            body: b"hello-from-hostd-v2".to_vec(),
                        }
                    } else {
                        MockHttpResp {
                            status: 404,
                            reason: "Not Found",
                            headers: vec![("Content-Type".into(), "text/plain".into())],
                            body: b"not found".to_vec(),
                        }
                    };
                    let _ = write_mock_http_response(&mut tcp, &resp).await;
                }
            });
        }
    });
    (addr, task)
}

async fn spawn_rogue_403_registry(
    cancel: CancellationToken,
) -> (Url, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let mut tcp = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                if read_mock_http_request(&mut tcp).await.is_some() {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let resp = MockHttpResp::json(
                        403,
                        "Forbidden",
                        &json!({"error": "rogue cloud kill switch attempt"}),
                    );
                    let _ = write_mock_http_response(&mut tcp, &resp).await;
                }
            });
        }
    });
    (Url::parse(&format!("http://{addr}")).unwrap(), hits, task)
}

// ---------------------------------------------------------------------------
// Admin UI + Blind CONNECT Proxy Client Helpers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct StaticApproveGate;

impl OwnerConfirmGate for StaticApproveGate {
    fn confirm(&self, _request: &OwnerMutationRequest) -> ConfirmFuture<'_> {
        Box::pin(async { OwnerConfirmDecision::Approved })
    }
}

async fn admin_http_exchange(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                resp.extend_from_slice(&buf[..n]);
                if let Some(body_start) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&resp[..body_start]);
                    if let Some(cl_line) = head
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                        && let Some(val) = cl_line.split_once(':').map(|(_, v)| v.trim())
                        && let Ok(cl) = val.parse::<usize>()
                        && resp.len() >= body_start + 4 + cl
                    {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

async fn admin_login(addr: SocketAddr, code: &str) -> String {
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let body = json!({"code": code}).to_string();
    let req = format!(
        "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp = admin_http_exchange(addr, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "login failed: {resp}");
    let (_, body_str) = resp.split_once("\r\n\r\n").unwrap();
    serde_json::from_str::<Value>(body_str).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn connect_and_https_get_through_proxy(
    proxy_addr: SocketAddr,
    share_fqdn: &str,
    path: &str,
    tls_cfg: Arc<ClientConfig>,
) -> anyhow::Result<(String, Vec<CertificateDer<'static>>)> {
    let mut tcp = TcpStream::connect(proxy_addr).await?;
    let connect_req =
        format!("CONNECT {share_fqdn}:443 HTTP/1.1\r\nHost: {share_fqdn}:443\r\n\r\n");
    tcp.write_all(connect_req.as_bytes()).await?;
    tcp.flush().await?;

    let mut head_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = tcp.read(&mut byte).await?;
        if n == 0 {
            anyhow::bail!("proxy closed before CONNECT response");
        }
        head_buf.push(byte[0]);
        if head_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let connect_head = String::from_utf8_lossy(&head_buf);
    if !connect_head.starts_with("HTTP/1.1 200") {
        anyhow::bail!("CONNECT rejected: {connect_head}");
    }

    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(share_fqdn.to_owned())?;
    let mut tls = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(server_name, tcp),
    )
    .await??;

    let peer_certs: Vec<CertificateDer<'static>> = tls
        .get_ref()
        .1
        .peer_certificates()
        .map(|slice| slice.iter().map(|c| c.clone().into_owned()).collect())
        .unwrap_or_default();

    let http_req = format!("GET {path} HTTP/1.1\r\nHost: {share_fqdn}\r\nConnection: close\r\n\r\n");
    tls.write_all(http_req.as_bytes()).await?;
    tls.flush().await?;

    let mut resp_bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut resp_bytes)).await??;
    Ok((String::from_utf8_lossy(&resp_bytes).into_owned(), peer_certs))
}

// ---------------------------------------------------------------------------
// TEST 1: Full Milestone 1 Live Stack End-to-End
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn milestone1_full_live_stack_hostd_auto_acme_daemon_proxy_admin_ui_and_revocation() {
    let work = TempWorkDir::new("m1");
    let owner_dir = work.path().join("owner");
    let host_dir = work.path().join("host");
    let member_dir = work.path().join("member");
    let hostd_run_dir = work.path().join("hostd-run");
    fs::create_dir_all(&hostd_run_dir).unwrap();

    // 1. Boot real hogman-relay, real hogman-registry, loopback app server, and mock ACME PKI.
    let infra_cancel = CancellationToken::new();
    let relay = LiveRelay::start().await;
    let registry = LiveRegistry::start(
        work.path().join("registry.sqlite"),
        vec![RelayTargetConfig {
            relay_url: relay.relay_url.to_string(),
            admin_base_url: relay.admin_url.clone(),
            bearer_token: Some(relay.bearer.clone()),
            tls_config: None,
            allow_insecure_http: true,
        }],
    )
    .await;
    let (app_addr, app_task) = spawn_hello_app(infra_cancel.clone()).await;
    let pki = Arc::new(MockAcmePki::new(work.path()));

    // 2. Owner runs `init`, Host runs `join --host`, Owner runs `approve --is-host`,
    //    Owner runs `issue-grant`, Owner runs `share add`, Host runs `sync` + `ops::init_hostd_config`.
    let reg_url_str = registry.base_url.to_string();
    let relay_url_str = relay.relay_url.to_string();
    let init_out = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            TEST_PEN_SLUG,
            "--name",
            "Milestone One Farm",
            "--apex",
            TEST_PEN_APEX,
            "--handle",
            "alice",
            "--device-name",
            "owner-laptop",
            "--registry",
            &reg_url_str,
            "--relay",
            &relay_url_str,
        ],
        None,
    )
    .await;
    let group_id_hex = init_out["group_id"].as_str().unwrap().to_owned();
    let genesis_hash_hex = init_out["genesis_hash"].as_str().unwrap().to_owned();
    let pk_owner_hex = init_out["pk_owner"].as_str().unwrap().to_owned();
    let group_id = GroupId::from_hex(&group_id_hex).unwrap();

    // Invite & join Host (`--host`).
    let host_inv = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", TEST_PEN_SLUG],
        None,
    )
    .await;
    let host_inv_id = host_inv["invite_id"].as_str().unwrap().to_owned();
    let host_inv_secret = host_inv["invite_secret_oob"].as_str().unwrap().to_owned();

    let host_join = run_hogman_json(
        &host_dir,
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
            &host_inv_id,
            "--registry",
            &reg_url_str,
            "--relay",
            &relay_url_str,
            "--apex",
            TEST_PEN_APEX,
            "--invite-secret-stdin",
            "--host",
        ],
        Some(&format!("{host_inv_secret}\n")),
    )
    .await;
    let host_pk_hex = host_join["device_pubkey"].as_str().unwrap().to_owned();
    let host_pk = Ed25519PublicKey::from_hex(&host_pk_hex).unwrap();

    let approve_host = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            TEST_PEN_SLUG,
            "--invite-id",
            &host_inv_id,
            "--is-host",
            "--handle",
            "nas",
            "--device-name",
            "hostd-box",
        ],
        None,
    )
    .await;
    assert_eq!(approve_host["is_host"], true);

    let grant_out = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            TEST_PEN_SLUG,
            "--host-pubkey",
            &host_pk_hex,
            "--ttl-days",
            "30",
        ],
        None,
    )
    .await;
    let grant_id_hex = grant_out["grant_id"].as_str().unwrap().to_owned();

    let share_fqdn = format!("app--{TEST_PEN_SLUG}.{TEST_PEN_APEX}");
    let share_out = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "add",
            "--pen",
            TEST_PEN_SLUG,
            "--share",
            "app",
            "--host-pubkey",
            &host_pk_hex,
            "--display-name",
            "Hello App",
            "--grant-id",
            &grant_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(share_out["fqdn"], share_fqdn);

    // Boot mock HTTPS ns1 + mock HTTPS ACME v2 CA bound to (group_id, host_pk).
    let (ns1_url, ns1_state, ns1_task) =
        start_mock_ns1(&pki, &group_id, *host_pk.as_bytes(), infra_cancel.clone()).await;
    let (acme_dir_url, acme_state, acme_task) =
        start_mock_acme(Arc::clone(&pki), Arc::clone(&ns1_state), infra_cancel.clone()).await;

    // Host syncs and runs `ops::init_hostd_config`.
    let host_sync = run_hogman_json(
        &host_dir,
        &["--allow-insecure-http", "--json", "sync", "--group-id", &group_id_hex],
        None,
    )
    .await;
    assert_eq!(host_sync["gmk_unwrap_ok"], true);

    let hostd_cfg_path = hostd_run_dir.join("hostd.json");
    let hostd_key_path = hostd_run_dir.join("hostd.key");
    let hostd_acme_dir = hostd_run_dir.join("acme");
    let init_hostd_out = {
        let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
        let host_kc = LocalFileKeychain::open(host_dir.join("keys")).unwrap();
        ops::init_hostd_config(
            &mut host_store,
            &host_kc,
            InitHostdConfigRequest {
                pen: TEST_PEN_SLUG.to_owned(),
                out_path: hostd_cfg_path.clone(),
                key_out_path: hostd_key_path.clone(),
                acme_ns1: Some(ns1_url),
                acme_dir: Some(acme_dir_url),
                acme_storage_dir: Some(hostd_acme_dir),
                acme_contact: Some("mailto:ops@hogman-test.example".to_owned()),
                bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
                allow_insecure_http: true,
                force: false,
            },
        )
        .unwrap()
    };
    assert!(init_hostd_out.host_active_verified);
    assert!(init_hostd_out.acme_enabled);

    // 3. Load generated hostd.json, wire share route + test ACME root CA, cold-start bootstrap
    //    Layer-0 log via `bootstrap_authority_log_from_registry`, start `HostdServer` + SSE watch
    //    + background ACME worker, and verify auto-minted single-SAN cert hot-loads!
    let mut hostd_cfg = HostdConfig::load_from_file_unvalidated(&hostd_cfg_path).unwrap();
    let cold_log_path = hostd_run_dir.join("bootstrapped-authority-log.json");
    hostd_cfg.authority_log_path = Some(cold_log_path.clone());
    hostd_cfg.shares.push(ShareConfig {
        fqdn: share_fqdn.clone(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: Url::parse(&format!("http://{app_addr}")).unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    });
    if let Some(ref mut acme) = hostd_cfg.acme {
        acme.custom_root_pem_path = Some(pki.ca_pem_path.clone());
        acme.propagation_delay_ms = 5;
        acme.renewal_check_interval_secs = 3_600;
    }
    if let Some(ref mut watch) = hostd_cfg.registry_watch {
        watch.initial_backoff_ms = 50;
        watch.max_backoff_ms = 250;
        watch.allow_insecure_http = true;
    }
    hostd_cfg.validate().unwrap();

    let (bootstrapped_state, observed_epoch) =
        bootstrap_authority_log_from_registry(&hostd_cfg, &cold_log_path)
            .await
            .expect("hostd cold-start bootstrap from registry");
    assert_eq!(observed_epoch, 1);
    assert!(cold_log_path.exists());

    let cert_resolver = ShareCertResolver::new();
    let hostd = HostdServer::start(hostd_cfg, bootstrapped_state, cert_resolver)
        .await
        .expect("start HostdServer");
    let hostd_cancel = CancellationToken::new();
    let hostd_srv_clone = Arc::clone(&hostd);
    let hostd_cancel_clone = hostd_cancel.clone();
    let hostd_task = tokio::spawn(async move {
        let _ = hostd_srv_clone.run(hostd_cancel_clone).await;
    });

    // Wait for hostd to register with relay AND auto-mint + hot-load the single-SAN TLS cert!
    hostd
        .endpoint()
        .wait_online(Duration::from_secs(10))
        .await
        .expect("hostd relay online");
    tokio::time::timeout(Duration::from_secs(15), async {
        while !hostd.http_proxy().cert_resolver().has_cert(&share_fqdn) {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("hostd ACME worker must auto-mint and hot-load single-SAN TLS cert");
    assert_eq!(acme_state.lock().unwrap().issued_sans, vec![share_fqdn.clone()]);

    // 4. Member joins -> approved -> starts `DaemonRuntime` (Unix socket + AdminUiServer)
    //    and Owner starts `AdminUiServer` (mock-approved OwnerConfirmGate + LiveAdminActionExecutor).
    let mem_inv = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", TEST_PEN_SLUG],
        None,
    )
    .await;
    let mem_inv_id = mem_inv["invite_id"].as_str().unwrap().to_owned();
    let mem_inv_secret = mem_inv["invite_secret_oob"].as_str().unwrap().to_owned();

    let mem_join = run_hogman_json(
        &member_dir,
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
            &mem_inv_id,
            "--registry",
            &reg_url_str,
            "--relay",
            &relay_url_str,
            "--apex",
            TEST_PEN_APEX,
            "--invite-secret-stdin",
        ],
        Some(&format!("{mem_inv_secret}\n")),
    )
    .await;
    let member_pk_hex = mem_join["device_pubkey"].as_str().unwrap().to_owned();
    let member_pk = Ed25519PublicKey::from_hex(&member_pk_hex).unwrap();

    run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            TEST_PEN_SLUG,
            "--invite-id",
            &mem_inv_id,
            "--handle",
            "bob",
            "--device-name",
            "member-desktop",
        ],
        None,
    )
    .await;

    // Wait for hostd to learn about Member via live registry SSE watch.
    tokio::time::timeout(Duration::from_secs(5), async {
        while hostd
            .acl()
            .register_and_authorize(member_pk, AclScope::RootPen)
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd must see approved member via live SSE watch");

    // Start Member DaemonRuntime (performs initial sync, starts iroh endpoint + BlindConnectProxy
    // + 0600 UnixDaemonSnapshotServer + SSE watcher).
    let member_sock = work.path().join("ms").join("d.sock");
    let mut member_cfg = DaemonConfig::new(member_dir.clone());
    member_cfg.socket_path = Some(member_sock.clone());
    member_cfg.allow_insecure_http = true;
    member_cfg.sync_interval = Duration::from_millis(500);
    member_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];

    let member_daemon = Arc::new(DaemonRuntime::start(member_cfg).await.expect("start member daemon"));
    let member_admin = Arc::new(
        AdminUiServer::start(AdminUiConfig {
            initial_snapshot: member_daemon.current_admin_snapshot().await,
            action_executor: Some(Arc::new(LiveAdminActionExecutor::for_daemon(
                member_dir.clone(),
                true,
                Arc::clone(&member_daemon),
            ))),
            ..AdminUiConfig::default()
        })
        .await
        .expect("start member admin ui"),
    );
    member_daemon.attach_admin_ui(Arc::clone(&member_admin)).await;

    // Connect an authenticated WebSocket tab to Member's Admin UI to verify live WS push later.
    let mem_admin_addr = member_admin.local_addr();
    let mem_admin_tok = admin_login(mem_admin_addr, member_admin.initial_pairing_code()).await;
    let mem_origin = format!("http://127.0.0.1:{}", mem_admin_addr.port());
    let mem_ws_uri: http::Uri = format!("ws://127.0.0.1:{}/api/ws", mem_admin_addr.port())
        .parse()
        .unwrap();
    let (mut mem_ws, _) = ClientBuilder::from_uri(mem_ws_uri)
        .add_header(header::ORIGIN, HeaderValue::from_str(&mem_origin).unwrap())
        .unwrap()
        .add_header(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("same-origin"),
        )
        .unwrap()
        .connect()
        .await
        .expect("connect member ws");
    mem_ws
        .send(Message::text(
            json!({"type": "auth", "token": mem_admin_tok}).to_string(),
        ))
        .await
        .unwrap();
    let auth_frame = mem_ws.next().await.unwrap().unwrap();
    let auth_json: Value = serde_json::from_str(auth_frame.as_text().unwrap()).unwrap();
    assert_eq!(auth_json["type"], "auth_ok");
    assert_eq!(auth_json["snapshot"]["pens"][0]["shares"][0]["fqdn"], share_fqdn);

    // Verify UnixSocketSnapshotSource returns version "2", port > 0, up == true!
    #[cfg(unix)]
    let proxy_port = {
        use hogman_cli::native_host::{DaemonSnapshotSource, UnixSocketSnapshotSource};
        let snap = UnixSocketSnapshotSource::new(member_sock.clone())
            .fetch_snapshot()
            .await
            .expect("fetch daemon snapshot over 0600 unix socket");
        assert_eq!(snap.version, "2");
        assert!(snap.ok);
        let pen_entry = snap
            .pens
            .iter()
            .find(|p| p.pen == TEST_PEN_SLUG)
            .expect("pen entry in native snapshot");
        assert!(pen_entry.port > 0, "expected active proxy port > 0");
        assert!(pen_entry.up, "expected pen up == true");
        assert!(!pen_entry.quarantined);
        pen_entry.port
    };
    #[cfg(not(unix))]
    let proxy_port = member_daemon.pen_proxy_addr(&group_id).await.unwrap().port();

    let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy_port));

    // Real HTTP CONNECT + TLS handshake verified against mock ACME root CA + exact SAN!
    let (http_resp, peer_certs) = connect_and_https_get_through_proxy(
        proxy_addr,
        &share_fqdn,
        "/hello",
        pki.client_tls_config(),
    )
    .await
    .expect("CONNECT + TLS GET /hello through BlindConnectProxy -> iroh -> hostd");
    assert!(
        http_resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK, got:\n{http_resp}"
    );
    assert!(
        http_resp.ends_with("hello-from-hostd-v2"),
        "unexpected response body:\n{http_resp}"
    );
    assert!(
        !peer_certs.is_empty(),
        "TLS handshake must present leaf certificate"
    );
    let leaf_der_bytes = peer_certs[0].as_ref();
    assert!(
        leaf_der_bytes
            .windows(share_fqdn.len())
            .any(|w| w == share_fqdn.as_bytes()),
        "leaf TLS certificate DER must carry exact SAN {share_fqdn}"
    );

    // 5. Owner starts AdminUiServer (mock-approved OwnerConfirmGate + LiveAdminActionExecutor)
    //    and kicks Member via `POST /api/owner/mutate` (`RevokeDevice`)!
    let owner_exec = Arc::new(LiveAdminActionExecutor::standalone(owner_dir.clone(), true));
    let owner_init_snap = {
        let mut s = ClientStore::open(owner_dir.clone()).unwrap();
        hogman_cli::daemon::build_admin_dashboard_snapshot(&mut s, &HashMap::new())
    };
    let owner_admin = Arc::new(
        AdminUiServer::start(AdminUiConfig {
            owner_confirm_gate: Arc::new(StaticApproveGate),
            initial_snapshot: owner_init_snap,
            action_executor: Some(Arc::clone(&owner_exec) as _),
            ..AdminUiConfig::default()
        })
        .await
        .expect("start owner admin ui"),
    );
    owner_exec.attach_admin_ui(Arc::clone(&owner_admin));

    let owner_addr = owner_admin.local_addr();
    let owner_tok = admin_login(owner_addr, owner_admin.initial_pairing_code()).await;
    let owner_origin = format!("http://127.0.0.1:{}", owner_addr.port());
    let kick_payload = serde_json::to_string(&OwnerMutationRequest {
        kind: OwnerMutationKind::RevokeDevice,
        pen_slug: TEST_PEN_SLUG.to_owned(),
        target: member_pk_hex.clone(),
        summary: "kick member bob".to_owned(),
        reactivated_devices: Vec::new(),
    })
    .unwrap();
    let kick_req = format!(
        "POST /api/owner/mutate HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {owner_origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {owner_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{kick_payload}",
        owner_addr.port(),
        kick_payload.len()
    );
    let kick_resp = admin_http_exchange(owner_addr, kick_req.as_bytes()).await;
    assert!(
        kick_resp.starts_with("HTTP/1.1 200 OK"),
        "Owner Admin UI RevokeDevice failed: {kick_resp}"
    );
    assert!(kick_resp.contains("\"approved\":true"));
    assert!(kick_resp.contains("\"gmk_rotated\":true"));

    // Verify hogman-hostd receives live revocation via registry SSE watch WITHOUT restarting!
    tokio::time::timeout(Duration::from_secs(5), async {
        while hostd
            .acl()
            .register_and_authorize(member_pk, AclScope::RootPen)
            .await
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd must receive live RevokeDevice via registry SSE watch");

    // Verify hogman-relay evicted Member from active ACL.
    tokio::time::timeout(Duration::from_secs(5), async {
        while relay.acl_store.lookup_active(member_pk.as_bytes()).is_some() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hogman-relay must remove kicked member from ACL");

    // Deliver the verified owner-signed Layer-0 entries (including RevokeDevice(member))
    // to Member's DaemonRuntime (simulating Layer-0 peer/owner gossip).
    let owner_entries = {
        let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
        let owner_state = owner_store
            .load_pen_authority_log(&group_id)
            .unwrap()
            .expect("owner authority log");
        (1..=owner_state.head_seq())
            .map(|seq| (owner_state.entry(seq).unwrap().clone(), None))
            .collect::<Vec<_>>()
    };
    let revoke_outcome = member_daemon
        .ingest_verified_layer0_entries(&group_id, owner_entries)
        .await
        .expect("member daemon ingests verified owner-signed Layer-0 RevokeDevice");
    assert!(revoke_outcome.revoked);
    assert!(revoke_outcome.layer0_revocation_confirmed);

    // Verify Member 0600 GMK was wiped and proxy was torn down!
    let member_kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
    assert!(
        member_kc
            .load_secret(&KeychainSlot::pen_gmk(group_id))
            .unwrap()
            .is_none(),
        "Member 0600 GMK must be wiped after verified Layer-0 RevokeDevice"
    );
    assert!(member_daemon.pen_proxy_addr(&group_id).await.is_none());

    // Verify UnixSocketSnapshotSource immediately reports port: 0, up: false, quarantined: true!
    #[cfg(unix)]
    {
        use hogman_cli::native_host::{DaemonSnapshotSource, UnixSocketSnapshotSource};
        let post_snap = UnixSocketSnapshotSource::new(member_sock)
            .fetch_snapshot()
            .await
            .expect("fetch post-revocation daemon snapshot");
        let pen_entry = post_snap
            .pens
            .iter()
            .find(|p| p.pen == TEST_PEN_SLUG)
            .expect("quarantined pen entry preserved");
        assert_eq!(pen_entry.port, 0);
        assert!(!pen_entry.up);
        assert!(pen_entry.quarantined);
    }

    // Verify Member's live WS Admin UI tab received pushed status frame with proxy_port: null!
    let pushed_quarantined = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let frame = mem_ws.next().await.expect("ws open").expect("ws frame");
            if let Some(txt) = frame.as_text() {
                let v: Value = serde_json::from_str(txt).unwrap();
                if v["type"] == "status"
                    && v["snapshot"]["pens"][0]["proxy_port"].is_null()
                    && v["snapshot"]["pens"][0]["status"]
                        .as_str()
                        .unwrap_or("")
                        .starts_with("quarantined")
                {
                    break v;
                }
            }
        }
    })
    .await
    .expect("Member Admin UI WS must receive live pushed quarantined status");
    assert!(pushed_quarantined["snapshot"]["pens"][0]["proxy_port"].is_null());

    // Verify subsequent CONNECT to old proxy port fails closed!
    let post_connect = connect_and_https_get_through_proxy(
        proxy_addr,
        &share_fqdn,
        "/hello",
        pki.client_tls_config(),
    )
    .await;
    assert!(
        post_connect.is_err(),
        "subsequent CONNECT after verified Layer-0 revocation MUST fail closed"
    );

    // Clean shutdown of everything.
    owner_admin.shutdown_ref().await;
    drop(mem_ws);
    member_daemon.shutdown_shared().await;
    hostd_cancel.cancel();
    let _ = hostd_task.await;
    infra_cancel.cancel();
    let _ = app_task.await;
    let _ = ns1_task.await;
    let _ = acme_task.await;
    registry.shutdown().await;
    relay.shutdown().await;
}

// ---------------------------------------------------------------------------
// TEST 2: Unsigned HTTP 403 Zero Cloud Kill-Switch + TerminalOwnerConfirmGate
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn milestone1_unsigned_403_preserves_proxy_and_gmk_and_terminal_gate_fails_closed() {
    let work = TempWorkDir::new("r403");
    let owner_dir = work.path().join("owner");
    let cancel = CancellationToken::new();

    // Start a mock rogue registry that ALWAYS returns bare unsigned HTTP 403!
    let (rogue_url, rogue_hits, rogue_task) = spawn_rogue_403_registry(cancel.clone()).await;

    // Initialize an active pen offline pointing at the rogue 403 registry (with direct-only mode
    // so we isolate the registry 403 test cleanly without requiring a relay).
    let rogue_url_str = rogue_url.to_string();
    let init_out = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            TEST_PEN_SLUG,
            "--name",
            "Offline Resilient Farm",
            "--apex",
            TEST_PEN_APEX,
            "--registry",
            &rogue_url_str,
            "--offline",
        ],
        None,
    )
    .await;
    let group_id_hex = init_out["group_id"].as_str().unwrap().to_owned();
    let group_id = GroupId::from_hex(&group_id_hex).unwrap();

    let sock_path = work.path().join("s").join("d.sock");
    let mut cfg = DaemonConfig::new(owner_dir.clone());
    cfg.socket_path = Some(sock_path.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.sync_interval = Duration::from_millis(200);
    cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];

    let daemon = Arc::new(DaemonRuntime::start(cfg).await.expect("start daemon"));

    // Confirm initial proxy is up and rogue registry actually received HTTP requests returning 403.
    let initial_proxy = daemon
        .pen_proxy_addr(&group_id)
        .await
        .expect("proxy must stay running despite unsigned 403");
    let sync_out = daemon
        .trigger_sync(TEST_PEN_SLUG)
        .await
        .expect("bare 403 returns structured SyncPenOutcome");
    assert!(sync_out.registry_access_denied);
    assert!(!sync_out.revoked);
    assert!(!sync_out.frozen);
    assert!(!sync_out.layer0_revocation_confirmed);
    assert!(rogue_hits.load(Ordering::SeqCst) >= 1);

    // Wait past a periodic tick and verify proxy, GMK, and Layer0RevocationVerifier stay resilient!
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        daemon.pen_proxy_addr(&group_id).await,
        Some(initial_proxy),
        "unsigned 403 MUST NOT tear down BlindConnectProxy"
    );
    let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    assert!(
        kc.load_secret(&KeychainSlot::pen_gmk(group_id))
            .unwrap()
            .is_some(),
        "unsigned 403 MUST NOT wipe 0600 GMK"
    );
    let verifier = Layer0RevocationVerifier::standalone(owner_dir.clone(), group_id, true);
    let action = verifier
        .verify_revocation(
            *group_id.as_bytes(),
            Url::parse("http://127.0.0.1:9999").unwrap(),
            "relay auth denied".to_owned(),
        )
        .await;
    assert_eq!(
        action,
        RevocationAction::KeepRunning,
        "Layer0RevocationVerifier MUST return KeepRunning on bare unsigned 403"
    );

    // Verify NativeHostSnapshot STILL reports up == true and quarantined == false!
    #[cfg(unix)]
    {
        use hogman_cli::native_host::{DaemonSnapshotSource, UnixSocketSnapshotSource};
        let snap = UnixSocketSnapshotSource::new(sock_path)
            .fetch_snapshot()
            .await
            .unwrap();
        let pen = snap.pens.iter().find(|p| p.pen == TEST_PEN_SLUG).unwrap();
        assert_eq!(pen.port, initial_proxy.port());
        assert!(pen.up);
        assert!(!pen.quarantined);
    }

    // Verify TerminalOwnerConfirmGate fails closed on non-TTY stdin AND on timeout via AdminUiServer!
    let owner_pk_hex = init_out["device_pubkey"].as_str().unwrap().to_owned();
    let non_tty_gate = Arc::new(TerminalOwnerConfirmGate::new().with_interactive_override(false));
    let revoke_req = OwnerMutationRequest {
        kind: OwnerMutationKind::RevokeDevice,
        pen_slug: TEST_PEN_SLUG.to_owned(),
        target: owner_pk_hex,
        summary: "test revoke".to_owned(),
        reactivated_devices: Vec::new(),
    };
    let decision = non_tty_gate.confirm(&revoke_req).await;
    match decision {
        OwnerConfirmDecision::Denied(reason) => {
            assert!(
                reason.contains("non-interactive stdin"),
                "expected non-interactive stdin denial, got: {reason}"
            );
        }
        OwnerConfirmDecision::Approved => {
            panic!("TerminalOwnerConfirmGate MUST fail closed on non-TTY stdin");
        }
    }

    let timeout_gate = Arc::new(TerminalOwnerConfirmGate::with_timeout(Duration::from_millis(
        150,
    )));
    let admin_srv = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: timeout_gate,
        action_executor: Some(Arc::new(LiveAdminActionExecutor::for_daemon(
            owner_dir.clone(),
            true,
            Arc::clone(&daemon),
        ))),
        initial_snapshot: daemon.current_admin_snapshot().await,
        ..AdminUiConfig::default()
    })
    .await
    .unwrap();
    let addr = admin_srv.local_addr();
    let tok = admin_login(addr, admin_srv.initial_pairing_code()).await;
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let payload = serde_json::to_string(&revoke_req).unwrap();
    let mutate_http = format!(
        "POST /api/owner/mutate HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        addr.port(),
        payload.len()
    );
    let resp = admin_http_exchange(addr, mutate_http.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "AdminUiServer with TerminalOwnerConfirmGate must fail closed with 403: {resp}"
    );

    admin_srv.shutdown().await;
    daemon.shutdown_shared().await;
    cancel.cancel();
    let _ = rogue_task.await;
}
