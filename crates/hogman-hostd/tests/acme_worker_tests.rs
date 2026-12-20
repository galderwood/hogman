//! End-to-end integration tests for `hogman-hostd` background ACME worker,
//! `AclBackedNs1Client`, live `state_rev_rx` wakeup, zero-backoff missing-grant preflight,
//! and live `ShareCertResolver` hot-reload without restarting `hostd`.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hogman_acme::ns1::{IssuedCertRequest, TxtRecordRequest};
use hogman_acme::{AcmeStorage, HostPoP, Ns1Action, compute_chain_pem_digest, verify_host_pop};
use hogman_dag::{
    AuthorityState, CertGrantScope, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, GrantSubPenAdminOp, GroupId,
    HybridKemKeyPair, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, ScopeSalt, SigAlg, SignedLogEntry,
    SubPenId, UnsignedLogEntry, WrapAlg, compute_dns_scope_commit, compute_key_commit,
    encrypt_directory, sign_acme_root_grant, sign_acme_subpen_delegation, sign_acme_subpen_grant,
    sign_device_pop, wrap_gmk,
};
use hogman_hostd::acl::AclController;
use hogman_hostd::acme_worker::{AcmeWorkerParams, spawn_acme_worker};
use hogman_hostd::config::{
    AcmeHostdConfig, CertStatusFile, GameProtocol, SetCookieGuardMode, ShareCertStatus,
    ShareConfig, ShareScope, UpstreamTarget,
};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::ssrf::IdentityHeaderConfig;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, IsCa, Issuer, KeyIdMethod, KeyPair,
    PKCS_ECDSA_P256_SHA256, SerialNumber,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use url::Url;

const TEST_APEX: &str = "pens.example";

fn test_pinned_acl(
    state: AuthorityState,
    host_pk: hogman_dag::Ed25519PublicKey,
    host_sk: Option<Ed25519SecretKey>,
) -> Arc<AclController> {
    let genesis_hash = state.genesis_hash();
    let genesis_pk_owner = state.genesis_pk_owner();
    let min_owner_epoch = state.owner_epoch().max(1);
    AclController::with_pin_and_persistence(
        state,
        host_pk,
        host_sk,
        genesis_hash,
        genesis_pk_owner,
        min_owner_epoch,
        None,
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// Test PKI & Minimal HTTPS/1.1 Server Harness
// ---------------------------------------------------------------------------

struct TestPki {
    ca_pem: String,
    ca_pem_path: PathBuf,
    ca_issuer: Issuer<'static, KeyPair>,
    server_tls_config: Arc<ServerConfig>,
    temp_dir: PathBuf,
}

impl TestPki {
    fn new(name: &str) -> Self {
        hogman_net::ensure_crypto_provider();
        let mut rand_buf = [0u8; 6];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut rand_buf)
            .unwrap();
        let temp_dir = std::env::temp_dir().join(format!(
            "hogman-hostd-acme-worker-{name}-{}",
            hex::encode(rand_buf)
        ));
        fs::create_dir_all(&temp_dir).unwrap();

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0xCA, 0xFE, 0xBA, 0xBE]);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let ca_pem_path = temp_dir.join("test-root-ca.pem");
        fs::write(&ca_pem_path, &ca_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&ca_pem_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut issuer_params = CertificateParams::default();
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_identifier_method =
            KeyIdMethod::PreSpecified(vec![0xCA, 0xFE, 0xBA, 0xBE]);
        let ca_issuer = Issuer::new(issuer_params, ca_key);

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        srv_params.distinguished_name = DistinguishedName::new();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let cert_chain = vec![
            CertificateDer::from(srv_cert.der().to_vec()),
            CertificateDer::from(ca_cert.der().to_vec()),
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
            ca_pem_path,
            ca_issuer,
            server_tls_config,
            temp_dir,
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
        params.serial_number = Some(SerialNumber::from(serial_num));
        params.use_authority_key_identifier_extension = true;
        let pub_key = RawP256PubKey(csr_info.subject_public_key_bytes);
        let cert = params.signed_by(&pub_key, &self.ca_issuer).unwrap();
        format!("{}\n{}", cert.pem(), self.ca_pem)
    }
}

impl Drop for TestPki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

struct HttpReq {
    method: String,
    path: String,
    body: Vec<u8>,
}

struct HttpResp {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(value).unwrap(),
        }
    }

    fn problem(status: u16, reason: &'static str, ty: &str, detail: &str) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "application/problem+json".into())],
            body: serde_json::to_vec(&json!({
                "type": ty,
                "detail": detail,
                "status": status,
            }))
            .unwrap(),
        }
    }

    fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

async fn spawn_https_server<F>(
    tls_cfg: Arc<ServerConfig>,
    handler: F,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(HttpReq) -> HttpResp + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg);
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                loop {
                    let Some(req) = read_http_request(&mut stream).await else {
                        break;
                    };
                    let resp = handler(req);
                    if write_http_response(&mut stream, &resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn read_http_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<HttpReq> {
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
    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0);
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
    Some(HttpReq { method, path, body })
}

async fn write_http_response<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    resp: &HttpResp,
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
    let decoded = decode_base64url_nopad(payload_b64);
    serde_json::from_slice(&decoded).unwrap()
}

// ---------------------------------------------------------------------------
// Mock ns1 Server (Strict Ed25519 PoP + Nonce Replay + Grant Verification)
// ---------------------------------------------------------------------------

struct MockNs1State {
    expected_group_id: String,
    expected_host_pubkey: [u8; 32],
    now_unix: Arc<AtomicI64>,
    seen_nonces: HashSet<String>,
    active_txt: HashMap<String, String>,
    seen_grants: Vec<(String, String, Option<String>)>,
    present_count: usize,
    delete_count: usize,
    issued_fqdns: Vec<String>,
    seen_pen_slug_bindings: Vec<Option<hogman_dag::PenSlugBinding>>,
    seen_admission_vouchers: Vec<Option<hogman_dag::SignupAdmissionVoucher>>,
    /// Optional `(retry_after_secs, scope)` injected HTTP 429 response on `POST /v1/txt`.
    rate_limit_txt: Option<(Option<u64>, String)>,
}

struct MockNs1Server {
    base_url: Url,
    state: Arc<Mutex<MockNs1State>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockNs1Server {
    async fn start(
        pki: &TestPki,
        group_id: &GroupId,
        host_pubkey: [u8; 32],
        now_unix: Arc<AtomicI64>,
    ) -> Self {
        let state = Arc::new(Mutex::new(MockNs1State {
            expected_group_id: group_id.to_hex(),
            expected_host_pubkey: host_pubkey,
            now_unix,
            seen_nonces: HashSet::new(),
            active_txt: HashMap::new(),
            seen_grants: Vec::new(),
            present_count: 0,
            delete_count: 0,
            issued_fqdns: Vec::new(),
            seen_pen_slug_bindings: Vec::new(),
            seen_admission_vouchers: Vec::new(),
            rate_limit_txt: None,
        }));

        let st_clone = Arc::clone(&state);
        let (addr, task) = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
            let mut st = st_clone.lock().unwrap();
            let now = st.now_unix.load(Ordering::SeqCst);

            let mut verify = |auth: &HostPoP,
                              action: Ns1Action,
                              fqdn: &str,
                              value: &str|
             -> Result<(), String> {
                let pk =
                    verify_host_pop(auth, action, fqdn, value, now).map_err(|e| e.to_string())?;
                if pk != st.expected_host_pubkey {
                    return Err("unexpected host_pubkey".into());
                }
                if auth.group_id != st.expected_group_id {
                    return Err("unexpected group_id".into());
                }
                if !st.seen_nonces.insert(auth.nonce.clone()) {
                    return Err("replayed nonce".into());
                }
                st.seen_grants.push((
                    auth.grant_id.clone(),
                    auth.signer_pubkey.clone(),
                    auth.scope_salt.clone(),
                ));
                Ok(())
            };

            match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/v1/txt") => {
                    let body: TxtRecordRequest = serde_json::from_slice(&req.body).unwrap();
                    if let Err(e) = verify(&body.auth, Ns1Action::PutTxt, &body.fqdn, &body.value) {
                        return HttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    if let Some((retry_after_secs, ref scope)) = st.rate_limit_txt {
                        let mut resp = HttpResp::json(
                            429,
                            "Too Many Requests",
                            &json!({"scope": scope, "error": "rate limit exceeded"}),
                        );
                        if let Some(secs) = retry_after_secs {
                            resp = resp.with_header("Retry-After", secs.to_string());
                        }
                        return resp;
                    }
                    st.seen_pen_slug_bindings.push(body.pen_slug_binding);
                    st.seen_admission_vouchers.push(body.admission_voucher);
                    st.active_txt.insert(body.fqdn, body.value);
                    st.present_count += 1;
                    HttpResp::json(201, "Created", &json!({"ok": true}))
                }
                ("DELETE", "/v1/txt") => {
                    let body: TxtRecordRequest = serde_json::from_slice(&req.body).unwrap();
                    if let Err(e) =
                        verify(&body.auth, Ns1Action::DeleteTxt, &body.fqdn, &body.value)
                    {
                        return HttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.active_txt.remove(&body.fqdn);
                    st.delete_count += 1;
                    HttpResp::json(204, "No Content", &json!({}))
                }
                ("POST", "/v1/issued") => {
                    let body: IssuedCertRequest = serde_json::from_slice(&req.body).unwrap();
                    let challenge_fqdn = format!("_acme-challenge.{}", body.fqdn);
                    let digest = compute_chain_pem_digest(body.chain_pem.as_bytes());
                    if let Err(e) = verify(
                        &body.auth,
                        Ns1Action::RecordIssued,
                        &challenge_fqdn,
                        &digest,
                    ) {
                        return HttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.issued_fqdns.push(body.fqdn);
                    HttpResp::json(200, "OK", &json!({"ok": true}))
                }
                _ => HttpResp::json(404, "Not Found", &json!({"error": "not found"})),
            }
        })
        .await;

        Self {
            base_url: Url::parse(&format!("https://{addr}")).unwrap(),
            state,
            _task: task,
        }
    }
}

// ---------------------------------------------------------------------------
// Mock ACME v2 Server (RFC 8555)
// ---------------------------------------------------------------------------

struct MockOrderRecord {
    fqdn: String,
    status: String,
    authz_status: String,
    cert_pem: Option<String>,
}

struct MockAcmeState {
    base_url: String,
    fail_new_order: bool,
    directory_requests: usize,
    account_count: usize,
    order_count: usize,
    next_order_id: usize,
    next_serial: u64,
    orders: HashMap<usize, MockOrderRecord>,
    ns1_state: Arc<Mutex<MockNs1State>>,
    txt_seen_at_validation: Vec<String>,
}

struct MockAcmeServer {
    directory_url: Url,
    state: Arc<Mutex<MockAcmeState>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockAcmeServer {
    async fn start(
        pki: Arc<TestPki>,
        ns1_state: Arc<Mutex<MockNs1State>>,
        fail_new_order: bool,
    ) -> Self {
        let state = Arc::new(Mutex::new(MockAcmeState {
            base_url: String::new(),
            fail_new_order,
            directory_requests: 0,
            account_count: 0,
            order_count: 0,
            next_order_id: 1,
            next_serial: 5000,
            orders: HashMap::new(),
            ns1_state,
            txt_seen_at_validation: Vec::new(),
        }));
        let nonce_counter = Arc::new(AtomicUsize::new(1));
        let st_clone = Arc::clone(&state);
        let pki_clone = Arc::clone(&pki);

        let (addr, task) = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
            let nonce = format!("nonce-{}", nonce_counter.fetch_add(1, Ordering::SeqCst));
            let mut st = st_clone.lock().unwrap();
            let base = st.base_url.clone();

            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/directory") => {
                    st.directory_requests += 1;
                    HttpResp::json(
                        200,
                        "OK",
                        &json!({
                            "newNonce": format!("{base}/new-nonce"),
                            "newAccount": format!("{base}/new-account"),
                            "newOrder": format!("{base}/new-order"),
                        }),
                    )
                }
                ("HEAD", "/new-nonce") => HttpResp {
                    status: 200,
                    reason: "OK",
                    headers: vec![("Replay-Nonce".into(), nonce)],
                    body: Vec::new(),
                },
                ("POST", "/new-account") => {
                    st.account_count += 1;
                    let acct_url = format!("{base}/acct/{}", st.account_count);
                    HttpResp::json(201, "Created", &json!({"status": "valid"}))
                        .with_header("Location", acct_url)
                        .with_header("Replay-Nonce", nonce)
                }
                ("POST", "/new-order") => {
                    st.order_count += 1;
                    if st.fail_new_order {
                        return HttpResp::problem(
                            400,
                            "Bad Request",
                            "urn:ietf:params:acme:error:malformed",
                            "simulated CA order rejection",
                        )
                        .with_header("Replay-Nonce", nonce);
                    }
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
                    HttpResp::json(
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
                    HttpResp::json(
                        200,
                        "OK",
                        &json!({
                            "identifier": { "type": "dns", "value": ord.fqdn },
                            "status": ord.authz_status,
                            "challenges": [{
                                "type": "dns-01",
                                "url": format!("{base}/chall/{oid}"),
                                "status": "pending",
                                "token": format!("tok-worker-{oid}-0123456789abcdef"),
                            }],
                        }),
                    )
                    .with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/chall/") => {
                    let oid: usize = p.trim_start_matches("/chall/").parse().unwrap();
                    let fqdn = st.orders.get(&oid).unwrap().fqdn.clone();
                    let challenge_name = format!("_acme-challenge.{fqdn}");
                    let txt_live = st
                        .ns1_state
                        .lock()
                        .unwrap()
                        .active_txt
                        .contains_key(&challenge_name);
                    if txt_live {
                        st.txt_seen_at_validation.push(challenge_name);
                    }
                    let ord = st.orders.get_mut(&oid).unwrap();
                    ord.status = "ready".into();
                    ord.authz_status = "valid".into();
                    HttpResp::json(
                        200,
                        "OK",
                        &json!({
                            "type": "dns-01",
                            "url": format!("{base}/chall/{oid}"),
                            "status": "valid",
                            "token": format!("tok-worker-{oid}-0123456789abcdef"),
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
                    HttpResp::json(200, "OK", &body).with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/finalize/") => {
                    let oid: usize = p.trim_start_matches("/finalize/").parse().unwrap();
                    let payload = decode_jws_payload(&req.body);
                    let csr_der = decode_base64url_nopad(payload["csr"].as_str().unwrap());
                    let serial = st.next_serial;
                    st.next_serial += 1;
                    let cert_pem = pki_clone.issue_leaf_from_csr_pem(&csr_der, serial);
                    let ord = st.orders.get_mut(&oid).unwrap();
                    ord.status = "valid".into();
                    ord.cert_pem = Some(cert_pem);
                    HttpResp::json(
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
                    HttpResp {
                        status: 200,
                        reason: "OK",
                        headers: vec![
                            (
                                "Content-Type".into(),
                                "application/pem-certificate-chain".into(),
                            ),
                            ("Replay-Nonce".into(), nonce),
                        ],
                        body: pem.into_bytes(),
                    }
                }
                _ => HttpResp::json(404, "Not Found", &json!({"error": "not found"})),
            }
        })
        .await;

        let base_url = format!("https://{addr}");
        state.lock().unwrap().base_url = base_url.clone();

        Self {
            directory_url: Url::parse(&format!("{base_url}/directory")).unwrap(),
            state,
            _task: task,
        }
    }
}

fn make_test_pen_with_rec(
    owner_sk: &Ed25519SecretKey,
    host_sk: &Ed25519SecretKey,
) -> (GroupId, GeneratedRecoveryBundle, AuthorityState) {
    let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let host_pk = host_sk.public_key();
    let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(host_sk, &group_id, &host_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let genesis: SignedLogEntry = UnsignedLogEntry {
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
            pk_recovery: rec.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec.ek_recovery.clone(),
            enc_dk_recovery: rec.enc_dk_recovery.clone(),
            initial_device_pubkey: host_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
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
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec.sk_recovery,
                group_id,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(owner_sk)
    .unwrap();
    let state = AuthorityState::from_genesis(genesis).unwrap();
    (group_id, rec, state)
}

fn make_test_pen(
    owner_sk: &Ed25519SecretKey,
    host_sk: &Ed25519SecretKey,
) -> (GroupId, AuthorityState) {
    let (group_id, _rec, state) = make_test_pen_with_rec(owner_sk, host_sk);
    (group_id, state)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn acme_worker_waits_for_grant_without_backoff_then_wakes_and_hot_reloads_live() {
    let pki = Arc::new(TestPki::new("live-wake"));
    let storage_dir = pki.temp_dir.join("acme-storage");
    let now_unix = Arc::new(AtomicI64::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    ));

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut mirror_state) = make_test_pen(&owner_sk, &host_sk);

    let acl = test_pinned_acl(mirror_state.clone(), host_pk, Some(host_sk.clone()));
    let cert_resolver = ShareCertResolver::new();

    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&now_unix)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    // Pre-populate a stale certificate directory for a deleted share to verify startup GC.
    let stale_dir = storage_dir.join("certs").join("stale--mypen.pens.example");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("meta.json"), b"{}").unwrap();

    let root_fqdn = "app--mypen.pens.example";
    let subpen_fqdn = "dash--ops--mypen.pens.example";
    let game_fqdn = "mc--mypen.pens.example";
    let subpen_id = SubPenId([0x55; 16]);
    let scope_salt = ScopeSalt([0x99; 32]);

    let shares = vec![
        ShareConfig {
            fqdn: root_fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        },
        ShareConfig {
            fqdn: subpen_fqdn.to_owned(),
            scope: ShareScope::SubPen {
                subpen_id,
                subpen_slug: "ops".to_owned(),
                scope_salt: Some(scope_salt),
            },
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8081").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        },
        ShareConfig {
            fqdn: game_fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Game {
                protocol: GameProtocol::TcpUdp,
                target: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 25565),
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        },
    ];

    let acme_cfg = AcmeHostdConfig {
        ns1_url: ns1.base_url.clone(),
        directory_url: Some(acme.directory_url.clone()),
        fallback_directory_url: None,
        disable_gts_fallback: true,
        contact_email: Some("mailto:ops@example.com".to_owned()),
        custom_root_pem_path: Some(pki.ca_pem_path.clone()),
        // Long 1-hour interval proves wakeup is driven by `state_rev_rx`, NOT polling!
        renewal_check_interval_secs: 3_600,
        propagation_delay_ms: 0,
    };

    let cancel = CancellationToken::new();
    let now_clk = Arc::clone(&now_unix);
    let worker_handle = spawn_acme_worker(
        AcmeWorkerParams {
            acl: Arc::clone(&acl),
            cert_resolver: Arc::clone(&cert_resolver),
            pen_apex: TEST_APEX.to_owned(),
            storage_dir: storage_dir.clone(),
            cert_status_file: None,
            acme_config: acme_cfg,
            pen_admission: hogman_hostd::acme_worker::new_pen_admission_slot(None, None),
            shares,
            shares_watch: None,
            host_secret_key_bytes: *host_sk.as_bytes(),
            allow_insecure_http: false,
            clock: Some(Arc::new(move || now_clk.load(Ordering::SeqCst))),
        },
        cancel.clone(),
    )
    .expect("ACME worker must start cleanly");

    // Startup GC must have removed the stale deleted-share directory.
    assert!(
        !stale_dir.exists(),
        "startup gc_deleted_shares must remove stale deleted share cert dir"
    );

    // Phase 1: Wait briefly while NO CertGrant exists -> ZERO ACME requests & ZERO retry.json!
    tokio::time::sleep(Duration::from_millis(250)).await;
    {
        let acme_st = acme.state.lock().unwrap();
        assert_eq!(
            acme_st.directory_requests, 0,
            "missing grant MUST NOT contact ACME CA"
        );
        assert_eq!(acme_st.order_count, 0);
    }
    assert_eq!(ns1.state.lock().unwrap().present_count, 0);
    assert!(
        !storage_dir.join("retry.json").exists(),
        "missing grant MUST NOT write retry.json backoff"
    );
    assert!(!cert_resolver.has_cert(root_fqdn));
    assert!(!cert_resolver.has_cert(subpen_fqdn));

    // Phase 2: Dynamically apply Root-Pen IssueCertGrant -> immediate wakeup & live hot-reload!
    let now_val = now_unix.load(Ordering::SeqCst);
    let root_grant_id = GrantId([0xA1; 16]);
    let root_exp = now_val + 86_400;
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: root_exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                mirror_state.owner_epoch(),
                &root_grant_id,
                &host_pk,
                root_exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(issue_root.clone(), None).unwrap();
    acl.apply_log_entry(issue_root, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(root_fqdn)
            || ns1.state.lock().unwrap().issued_fqdns.is_empty()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("state_rev_rx wakeup must issue and hot-reload Root-Pen cert without restart");

    assert!(cert_resolver.has_cert(root_fqdn));
    assert!(
        !cert_resolver.has_cert(game_fqdn),
        "UpstreamTarget::Game shares MUST NEVER receive ACME TLS certs"
    );
    assert!(
        !cert_resolver.has_cert(subpen_fqdn),
        "Sub-Pen share must still wait for Sub-Pen CertGrant"
    );
    assert!(
        !storage_dir.join("retry.json").exists(),
        "Sub-Pen share waiting for grant must NOT write retry.json"
    );

    // Phase 3: Dynamically establish Sub-Pen commitment + issue Sub-Pen CertGrant!
    let dns_scope_commit = compute_dns_scope_commit(&group_id, "ops", &scope_salt).unwrap();
    let grant_admin = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: host_pk,
            dns_scope_commit,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &owner_sk,
                &group_id,
                mirror_state.owner_epoch(),
                &subpen_id,
                &host_pk,
                &dns_scope_commit,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(grant_admin.clone(), None).unwrap();
    acl.apply_log_entry(grant_admin, None).await.unwrap();

    let sub_grant_id = GrantId([0xB2; 16]);
    let sub_exp = now_val + 86_400;
    let issue_sub = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: sub_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit,
            },
            expires_at_unix: sub_exp,
            ns1_grant_sig: sign_acme_subpen_grant(
                &owner_sk,
                &group_id,
                mirror_state.owner_epoch(),
                &sub_grant_id,
                &host_pk,
                &dns_scope_commit,
                sub_exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(issue_sub.clone(), None).unwrap();
    acl.apply_log_entry(issue_sub, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(subpen_fqdn)
            || ns1.state.lock().unwrap().issued_fqdns.len() < 2
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("state_rev_rx wakeup must issue and hot-reload Sub-Pen cert with scope_salt");

    // Verify 1 LE account per hostd, immediate TXT cleanup, and exact ns1 grants/salts.
    {
        let acme_st = acme.state.lock().unwrap();
        assert_eq!(
            acme_st.account_count, 1,
            "ONE CertManager must reuse a single LE account across all shares"
        );
        assert_eq!(acme_st.order_count, 2);
        assert_eq!(acme_st.txt_seen_at_validation.len(), 2);
    }
    {
        let ns1_st = ns1.state.lock().unwrap();
        assert_eq!(ns1_st.present_count, 2);
        assert_eq!(ns1_st.delete_count, 2);
        assert!(
            ns1_st.active_txt.is_empty(),
            "all DNS-01 TXT records must be immediately deleted after validation"
        );
        assert!(ns1_st.issued_fqdns.contains(&root_fqdn.to_owned()));
        assert!(ns1_st.issued_fqdns.contains(&subpen_fqdn.to_owned()));
        assert!(
            ns1_st
                .seen_grants
                .iter()
                .any(|(gid, _, salt)| gid == &root_grant_id.to_hex() && salt.is_none()),
            "Root-Pen ns1 auth must carry Root-Pen grant_id and scope_salt=None"
        );
        assert!(
            ns1_st.seen_grants.iter().any(|(gid, _, salt)| {
                gid == &sub_grant_id.to_hex() && salt.as_deref() == Some(&scope_salt.to_hex())
            }),
            "Sub-Pen ns1 auth must carry Sub-Pen grant_id and exact scope_salt hex"
        );
    }
    assert!(!cert_resolver.has_cert(game_fqdn));

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), worker_handle).await;
}

#[tokio::test]
async fn acme_worker_ca_failure_records_retry_backoff_without_crashing() {
    let pki = Arc::new(TestPki::new("backoff"));
    let storage_dir = pki.temp_dir.join("acme-storage");
    let now_unix = Arc::new(AtomicI64::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    ));

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut state) = make_test_pen(&owner_sk, &host_sk);

    // Pre-issue an active Root-Pen CertGrant so the worker immediately attempts ACME.
    let now_val = now_unix.load(Ordering::SeqCst);
    let gid = GrantId([0xCC; 16]);
    let exp = now_val + 86_400;
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: gid,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &gid,
                &host_pk,
                exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(issue_root, None).unwrap();

    let acl = test_pinned_acl(state, host_pk, Some(host_sk.clone()));
    let cert_resolver = ShareCertResolver::new();
    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&now_unix)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), true).await;

    let fqdn = "fail--mypen.pens.example";
    let acme_cfg = AcmeHostdConfig {
        ns1_url: ns1.base_url.clone(),
        directory_url: Some(acme.directory_url.clone()),
        fallback_directory_url: None,
        disable_gts_fallback: true,
        contact_email: None,
        custom_root_pem_path: Some(pki.ca_pem_path.clone()),
        renewal_check_interval_secs: 60,
        propagation_delay_ms: 0,
    };

    let cancel = CancellationToken::new();
    let now_clk = Arc::clone(&now_unix);
    let worker_handle = spawn_acme_worker(
        AcmeWorkerParams {
            acl: Arc::clone(&acl),
            cert_resolver: Arc::clone(&cert_resolver),
            pen_apex: TEST_APEX.to_owned(),
            storage_dir: storage_dir.clone(),
            cert_status_file: None,
            acme_config: acme_cfg,
            pen_admission: hogman_hostd::acme_worker::new_pen_admission_slot(None, None),
            shares: vec![ShareConfig {
                fqdn: fqdn.to_owned(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: Url::parse("http://127.0.0.1:8080").unwrap(),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
            }],
            shares_watch: None,
            host_secret_key_bytes: *host_sk.as_bytes(),
            allow_insecure_http: false,
            clock: Some(Arc::new(move || now_clk.load(Ordering::SeqCst))),
        },
        cancel.clone(),
    )
    .unwrap();

    let storage = AcmeStorage::open(&storage_dir).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(rs) = storage.load_retry_state()
                && rs.entries.get(fqdn).is_some_and(|e| e.failures >= 1)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("CA order failure must persist retry.json backoff");

    let rs = storage.load_retry_state().unwrap();
    let entry = rs.entries.get(fqdn).unwrap();
    assert!(entry.next_attempt_unix > now_val);
    assert!(
        !worker_handle.is_finished(),
        "ACME CA error must not crash the background worker"
    );
    assert!(!cert_resolver.has_cert(fqdn));

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), worker_handle)
        .await
        .expect("worker must exit cleanly on cancel")
        .expect("worker task must not panic");
}

#[tokio::test]
async fn hostd_server_run_wires_acme_worker_and_reuses_cached_cert_across_restarts() {
    use hogman_hostd::HostdServer;
    use hogman_hostd::config::HostdConfig;
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;

    let pki = Arc::new(TestPki::new("hostd-server-run"));
    let storage_dir = pki.temp_dir.join("acme-storage");
    let now_unix = Arc::new(AtomicI64::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    ));

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut state) = make_test_pen(&owner_sk, &host_sk);

    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&now_unix)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    let fqdn = "web--mypen.pens.example";
    let cfg = HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: Some(storage_dir.clone()),
        acme: Some(AcmeHostdConfig {
            ns1_url: ns1.base_url.clone(),
            directory_url: Some(acme.directory_url.clone()),
            fallback_directory_url: None,
            disable_gts_fallback: true,
            contact_email: Some("mailto:ops@example.com".to_owned()),
            custom_root_pem_path: Some(pki.ca_pem_path.clone()),
            renewal_check_interval_secs: 3_600,
            propagation_delay_ms: 0,
        }),
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        }],
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    // Start HostdServer with empty ShareCertResolver and no CertGrant yet.
    let server1 = HostdServer::start(cfg.clone(), state.clone(), ShareCertResolver::new())
        .await
        .unwrap();
    let cancel1 = CancellationToken::new();
    let run1 = {
        let srv = Arc::clone(&server1);
        let c = cancel1.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Issue Root-Pen CertGrant dynamically while HostdServer is running.
    let now_val = now_unix.load(Ordering::SeqCst);
    let gid = GrantId([0xDD; 16]);
    let exp = now_val + 86_400;
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: gid,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &gid,
                &host_pk,
                exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(issue_root.clone(), None).unwrap();
    server1
        .acl()
        .apply_log_entry(issue_root, None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !server1.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("HostdServer::run ACME worker must issue and hot-swap cert into ShareCertResolver");

    assert_eq!(acme.state.lock().unwrap().order_count, 1);
    cancel1.cancel();
    tokio::time::timeout(Duration::from_secs(5), run1)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Restart a fresh HostdServer with an EMPTY ShareCertResolver against the same storage_dir:
    // the worker must load the cached valid cert into ShareCertResolver with ZERO new ACME orders!
    let server2 = HostdServer::start(cfg, state, ShareCertResolver::new())
        .await
        .unwrap();
    let cancel2 = CancellationToken::new();
    let run2 = {
        let srv = Arc::clone(&server2);
        let c = cancel2.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        while !server2.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect(
        "restarted HostdServer ACME worker must load cached UpToDate cert into ShareCertResolver",
    );

    assert_eq!(
        acme.state.lock().unwrap().order_count,
        1,
        "cached UpToDate cert must be loaded without creating a second ACME order"
    );
    cancel2.cancel();
    tokio::time::timeout(Duration::from_secs(5), run2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn acme_worker_never_reopens_custom_root_pem_path_after_startup_validation() {
    let pki = Arc::new(TestPki::new("no-toctou-pem"));
    let now_unix = Arc::new(AtomicI64::new(1_750_000_000));
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut state) = make_test_pen(&owner_sk, &host_sk);
    let acl = test_pinned_acl(state.clone(), host_pk, Some(host_sk.clone()));
    let cert_resolver = ShareCertResolver::new();

    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&now_unix)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    let fqdn = "toctou--mypen.pens.example";
    let storage_dir = pki.temp_dir.join("acme-storage");
    // Copy CA PEM to a dedicated file that we will DELETE right after spawn_acme_worker!
    let ephemeral_ca_path = pki.temp_dir.join("ephemeral-ca-copy.pem");
    std::fs::copy(&pki.ca_pem_path, &ephemeral_ca_path).unwrap();

    let shares = vec![ShareConfig {
        fqdn: fqdn.to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    }];

    let acme_cfg = AcmeHostdConfig {
        ns1_url: ns1.base_url.clone(),
        directory_url: Some(acme.directory_url.clone()),
        fallback_directory_url: None,
        disable_gts_fallback: true,
        contact_email: Some("mailto:ops@example.com".to_owned()),
        custom_root_pem_path: Some(ephemeral_ca_path.clone()),
        renewal_check_interval_secs: 3_600,
        propagation_delay_ms: 0,
    };

    let cancel = CancellationToken::new();
    let now_clk = Arc::clone(&now_unix);
    let worker_handle = spawn_acme_worker(
        AcmeWorkerParams {
            acl: Arc::clone(&acl),
            cert_resolver: Arc::clone(&cert_resolver),
            pen_apex: TEST_APEX.to_owned(),
            storage_dir,
            cert_status_file: None,
            acme_config: acme_cfg,
            pen_admission: hogman_hostd::acme_worker::new_pen_admission_slot(None, None),
            shares,
            shares_watch: None,
            host_secret_key_bytes: *host_sk.as_bytes(),
            allow_insecure_http: false,
            clock: Some(Arc::new(move || now_clk.load(Ordering::SeqCst))),
        },
        cancel.clone(),
    )
    .expect("ACME worker must start cleanly");

    // Delete the original PEM file BEFORE any CertGrant exists or any ACME HTTP/TLS call runs!
    // Because acme_worker passes validated in-memory `custom_root_pem` bytes and sets
    // `custom_root_pem_path = None`, hogman-acme must NEVER re-open `ephemeral_ca_path`.
    std::fs::remove_file(&ephemeral_ca_path).unwrap();
    assert!(!ephemeral_ca_path.exists());

    let now_val = now_unix.load(Ordering::SeqCst);
    let gid = GrantId([0xEE; 16]);
    let exp = now_val + 86_400;
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: gid,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &gid,
                &host_pk,
                exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(issue_root.clone(), None).unwrap();
    acl.apply_log_entry(issue_root, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect(
        "ACME issuance MUST succeed using in-memory custom_root_pem after original file is deleted",
    );

    assert_eq!(acme.state.lock().unwrap().order_count, 1);
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_handle).await;
}

#[tokio::test]
async fn acme_worker_unloads_cached_cert_on_revoke_grant_and_grant_expiry_without_retry_backoff() {
    use hogman_dag::RevokeGrantOp;

    let pki = Arc::new(TestPki::new("a2-unload-cert"));
    let storage_dir = pki.temp_dir.join("acme-storage");
    let now_unix = Arc::new(AtomicI64::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    ));

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut mirror_state) = make_test_pen(&owner_sk, &host_sk);

    let root_fqdn = "app--mypen.pens.example";
    let subpen_fqdn = "dash--ops--mypen.pens.example";
    let subpen_id = SubPenId([0x66; 16]);
    let scope_salt = ScopeSalt([0x77; 32]);
    let dns_scope_commit = compute_dns_scope_commit(&group_id, "ops", &scope_salt).unwrap();

    // Establish Sub-Pen delegation and issue both Root-Pen and short-TTL Sub-Pen grants.
    let now_val = now_unix.load(Ordering::SeqCst);
    let root_grant_id = GrantId([0xD1; 16]);
    let root_exp = now_val + 86_400;
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: root_exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                mirror_state.owner_epoch(),
                &root_grant_id,
                &host_pk,
                root_exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(issue_root, None).unwrap();

    let grant_admin = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: host_pk,
            dns_scope_commit,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &owner_sk,
                &group_id,
                mirror_state.owner_epoch(),
                &subpen_id,
                &host_pk,
                &dns_scope_commit,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(grant_admin, None).unwrap();

    let sub_grant_id = GrantId([0xD2; 16]);
    // Short 2-second TTL so the worker automatically wakes on grant expiry after mock clock advances.
    let sub_exp = now_val + 2;
    let issue_sub = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: sub_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit,
            },
            expires_at_unix: sub_exp,
            ns1_grant_sig: sign_acme_subpen_grant(
                &owner_sk,
                &group_id,
                mirror_state.owner_epoch(),
                &sub_grant_id,
                &host_pk,
                &dns_scope_commit,
                sub_exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(issue_sub, None).unwrap();

    let acl = test_pinned_acl(mirror_state.clone(), host_pk, Some(host_sk.clone()));
    let cert_resolver = ShareCertResolver::new();
    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&now_unix)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    let shares = vec![
        ShareConfig {
            fqdn: root_fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        },
        ShareConfig {
            fqdn: subpen_fqdn.to_owned(),
            scope: ShareScope::SubPen {
                subpen_id,
                subpen_slug: "ops".to_owned(),
                scope_salt: Some(scope_salt),
            },
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8081").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        },
    ];

    let acme_cfg = AcmeHostdConfig {
        ns1_url: ns1.base_url.clone(),
        directory_url: Some(acme.directory_url.clone()),
        fallback_directory_url: None,
        disable_gts_fallback: true,
        contact_email: Some("mailto:ops@example.com".to_owned()),
        custom_root_pem_path: Some(pki.ca_pem_path.clone()),
        renewal_check_interval_secs: 3_600,
        propagation_delay_ms: 0,
    };

    let cancel = CancellationToken::new();
    let now_clk = Arc::clone(&now_unix);
    let worker_handle = spawn_acme_worker(
        AcmeWorkerParams {
            acl: Arc::clone(&acl),
            cert_resolver: Arc::clone(&cert_resolver),
            pen_apex: TEST_APEX.to_owned(),
            storage_dir: storage_dir.clone(),
            cert_status_file: None,
            acme_config: acme_cfg,
            pen_admission: hogman_hostd::acme_worker::new_pen_admission_slot(None, None),
            shares,
            shares_watch: None,
            host_secret_key_bytes: *host_sk.as_bytes(),
            allow_insecure_http: false,
            clock: Some(Arc::new(move || now_clk.load(Ordering::SeqCst))),
        },
        cancel.clone(),
    )
    .expect("ACME worker must start cleanly");

    // Wait for BOTH certs to be issued and hot-loaded into ShareCertResolver + disk storage.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(root_fqdn) || !cert_resolver.has_cert(subpen_fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("both Root-Pen and Sub-Pen certs must be issued initially");

    let storage = AcmeStorage::open(&storage_dir).unwrap();
    assert!(storage.load_cert(root_fqdn).unwrap().is_some());
    assert!(storage.load_cert(subpen_fqdn).unwrap().is_some());
    assert!(
        storage_dir.join("account-le.json").exists(),
        "CA account key file must exist after issuance"
    );

    // Phase 1: Apply RevokeGrant for Root-Pen grant -> immediate wakeup via state_rev_rx
    // removes Root-Pen cert from BOTH ShareCertResolver AND disk storage without touching
    // Sub-Pen cert, CA account key, or writing retry.json!
    let revoke_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::RevokeGrant(RevokeGrantOp {
            grant_id: root_grant_id,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(revoke_root.clone(), None).unwrap();
    acl.apply_log_entry(revoke_root, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while cert_resolver.has_cert(root_fqdn) || storage.load_cert(root_fqdn).unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("RevokeGrant MUST immediately unload Root-Pen cert from ShareCertResolver and disk");

    assert!(!cert_resolver.has_cert(root_fqdn));
    assert!(storage.load_cert(root_fqdn).unwrap().is_none());
    assert!(
        cert_resolver.has_cert(subpen_fqdn),
        "unrelated active Sub-Pen share cert must stay loaded"
    );
    assert!(storage.load_cert(subpen_fqdn).unwrap().is_some());
    assert!(
        storage_dir.join("account-le.json").exists(),
        "disk cleanup MUST preserve CA account keys"
    );
    assert!(
        !storage_dir.join("retry.json").exists(),
        "RevokeGrant unload MUST NOT write spurious retry.json backoff"
    );

    // Phase 2: Advance mock clock past sub_exp -> scheduled grant-expiry sweep unloads
    // Sub-Pen cert from BOTH ShareCertResolver AND disk storage without touching account keys!
    now_unix.store(sub_exp + 10, Ordering::SeqCst);

    tokio::time::timeout(Duration::from_secs(6), async {
        while cert_resolver.has_cert(subpen_fqdn)
            || storage.load_cert(subpen_fqdn).unwrap().is_some()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("expired CertGrant MUST unload Sub-Pen cert from ShareCertResolver and disk on sweep");

    assert!(cert_resolver.is_empty());
    assert!(storage.load_cert(subpen_fqdn).unwrap().is_none());
    assert!(
        storage_dir.join("account-le.json").exists(),
        "grant expiry cleanup MUST preserve CA account keys"
    );
    assert!(
        !storage_dir.join("retry.json").exists(),
        "grant expiry unload MUST NOT write spurious retry.json backoff"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), worker_handle).await;
}

#[tokio::test]
async fn hostd_run_with_active_acme_worker_clears_disk_certs_on_live_revocation() {
    use hogman_dag::{AddDeviceOp, RevokeDeviceOp};
    use hogman_hostd::HostdServer;
    use hogman_hostd::config::HostdConfig;
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;

    let pki = Arc::new(TestPki::new("h2-live-hostd-revoke"));
    let storage_dir = pki.temp_dir.join("acme-storage");
    let now_unix = Arc::new(AtomicI64::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    ));

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut mirror_state) = make_test_pen(&owner_sk, &host_sk);

    // Enroll a second active device so revoking `host_pk` leaves a remaining active pen device.
    let peer_sk = Ed25519SecretKey::generate().unwrap();
    let peer_pk = peer_sk.public_key();
    let peer_ek = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768)
        .unwrap()
        .public_key()
        .unwrap();
    let peer_pop = sign_device_pop(&peer_sk, &group_id, &peer_ek).unwrap();
    let peer_wrap = wrap_gmk(
        &Gmk::generate().unwrap(),
        &peer_ek,
        &group_id,
        mirror_state.owner_epoch(),
        mirror_state.gmk_epoch(),
        &peer_pk,
    )
    .unwrap();
    let add_peer = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: peer_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: peer_ek,
            device_pop: peer_pop,
            is_host: false,
            device_wrap: peer_wrap,
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(add_peer, None).unwrap();

    // Issue an active RootPen CertGrant so HostdServer's ACME worker immediately issues a disk cert.
    let now_val = now_unix.load(Ordering::SeqCst);
    let root_grant_id = GrantId([0xF1; 16]);
    let root_exp = now_val + 86_400;
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: root_exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                mirror_state.owner_epoch(),
                &root_grant_id,
                &host_pk,
                root_exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    mirror_state.apply_entry(issue_root, None).unwrap();

    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&now_unix)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    let fqdn = "app--mypen.pens.example";
    let cfg = HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(mirror_state.genesis_hash()),
        pinned_pk_owner: Some(owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: Some(storage_dir.clone()),
        acme: Some(AcmeHostdConfig {
            ns1_url: ns1.base_url.clone(),
            directory_url: Some(acme.directory_url.clone()),
            fallback_directory_url: None,
            disable_gts_fallback: true,
            contact_email: Some("mailto:ops@example.com".to_owned()),
            custom_root_pem_path: Some(pki.ca_pem_path.clone()),
            renewal_check_interval_secs: 3_600,
            propagation_delay_ms: 0,
        }),
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        }],
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    let cert_resolver = ShareCertResolver::new();
    let hostd = HostdServer::start(cfg, mirror_state.clone(), Arc::clone(&cert_resolver))
        .await
        .expect("start hostd with ACME worker");
    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Wait for HostdServer's background ACME worker to issue and persist the share cert.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("HostdServer ACME worker must issue and install cert");

    let storage = AcmeStorage::open(&storage_dir).unwrap();
    assert!(storage.load_cert(fqdn).unwrap().is_some());
    assert!(storage_dir.join("account-le.json").exists());

    // Revoke this host live (simulating host demotion/revocation while ACME worker is active).
    let next_gmk = Gmk::generate().unwrap();
    let next_gmk_epoch = mirror_state.gmk_epoch() + 1;
    let revoke_host = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: mirror_state.head_seq() + 1,
        prev_hash: mirror_state.head_hash(),
        owner_epoch: mirror_state.owner_epoch(),
        recovery_epoch: mirror_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: host_pk,
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(
                &group_id,
                mirror_state.owner_epoch(),
                next_gmk_epoch,
                &next_gmk,
            ),
            recovery_wrap: wrap_gmk(
                &next_gmk,
                mirror_state.ek_recovery(),
                &group_id,
                mirror_state.owner_epoch(),
                next_gmk_epoch,
                &mirror_state.pk_recovery(),
            )
            .unwrap(),
            directory: encrypt_directory(
                &next_gmk,
                &group_id,
                mirror_state.owner_epoch(),
                next_gmk_epoch,
                mirror_state.head_seq() + 1,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            additional_device_pubkeys: std::collections::BTreeSet::new(),
        })),
    }
    .sign(&owner_sk)
    .unwrap();

    let outcome = hostd
        .acl()
        .apply_log_entry(revoke_host, None)
        .await
        .expect("apply RevokeDevice");
    assert!(outcome.self_revoked);

    // HostdServer::run must exit cleanly AND synchronously leave certs/ empty while keeping CA accounts.
    tokio::time::timeout(Duration::from_secs(5), run_task)
        .await
        .expect("HostdServer::run must exit cleanly after self-revocation")
        .unwrap()
        .unwrap();

    assert!(cert_resolver.is_empty());
    assert!(
        storage.load_cert(fqdn).unwrap().is_none()
            && !storage_dir.join("certs").join(fqdn).exists(),
        "H2: disk cert under certs/ MUST be cleared synchronously when HostdServer::run exits"
    );
    assert!(
        storage_dir.join("account-le.json").exists(),
        "H2: CA account key must remain intact"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn hostd_live_sighup_reload_reconciles_acme_issues_new_cert_and_gcs_removed_share() {
    use hogman_hostd::HostdServer;
    use hogman_hostd::config::{HostdConfig, LocalShareSpec, LocalSharesFile, read_pid_file};
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;

    let pki = Arc::new(TestPki::new("hostd-sighup-acme"));
    let storage_dir = pki.temp_dir.join("acme-store");
    let shares_path = pki.temp_dir.join("shares.json");
    let pid_path = pki.temp_dir.join("hostd.pid");

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut state) = make_test_pen(&owner_sk, &host_sk);
    let now_unix = hogman_acme::ns1::system_unix_secs();
    let root_grant_id = GrantId([0x99; 16]);
    let root_exp = now_unix + 86_400;
    let grant_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: root_exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &root_grant_id,
                &host_pk,
                root_exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(grant_entry, None).unwrap();

    let now_clock = Arc::new(AtomicI64::new(now_unix));
    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&now_clock)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    let fqdn1 = "alpha--mypen.pens.example";
    let fqdn2 = "beta--mypen.pens.example";

    // Write initial 0600 shares.json with 1 share (`alpha`).
    let mut shares_file = LocalSharesFile::empty(Some("mypen".to_owned()));
    shares_file.upsert_share(LocalShareSpec::web("alpha", "http://127.0.0.1:18081"));
    shares_file.save_to_file(&shares_path).unwrap();

    let cfg = HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: Some(storage_dir.clone()),
        acme: Some(AcmeHostdConfig {
            ns1_url: ns1.base_url.clone(),
            directory_url: Some(acme.directory_url.clone()),
            fallback_directory_url: None,
            disable_gts_fallback: true,
            contact_email: Some("mailto:ops@example.com".to_owned()),
            custom_root_pem_path: Some(pki.ca_pem_path.clone()),
            renewal_check_interval_secs: 3_600,
            propagation_delay_ms: 0,
        }),
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: Some(shares_path.clone()),
        pid_file: None,         // defaults to <shares_file_dir>/hostd.pid
        cert_status_file: None, // defaults to <shares_file_dir>/cert_status.json
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    };

    let cert_resolver = ShareCertResolver::new();
    let hostd = HostdServer::start(cfg, state, Arc::clone(&cert_resolver))
        .await
        .expect("start hostd with shares_file + ACME worker");
    assert_eq!(hostd.pid_file_path().as_deref(), Some(pid_path.as_path()));
    let pid = read_pid_file(&pid_path).expect("hostd.pid must exist with 0600");
    assert_eq!(pid, std::process::id());
    assert!(hostd.http_proxy().has_route(fqdn1));
    assert!(!hostd.http_proxy().has_route(fqdn2));

    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // 1. Wait for ACME worker to issue cert for `alpha`.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(fqdn1) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must issue initial share cert for alpha");
    let storage = AcmeStorage::open(&storage_dir).unwrap();
    let cert_status_path = shares_path.parent().unwrap().join("cert_status.json");
    assert_eq!(
        hostd.cert_status_file_path().as_deref(),
        Some(cert_status_path.as_path())
    );
    let cert_status_after_init = CertStatusFile::load_from_file(&cert_status_path)
        .expect("cert_status.json must be written 0600 alongside shares.json");
    assert!(matches!(
        cert_status_after_init.shares.get(fqdn1),
        Some(ShareCertStatus::Ready { .. })
    ));
    assert!(storage.load_cert(fqdn1).unwrap().is_some());
    assert!(storage_dir.join("account-le.json").exists());
    assert_eq!(acme.state.lock().unwrap().account_count, 1);

    // 2. Add a 2nd share (`beta`) into shares.json and send real SIGHUP!
    shares_file.upsert_share(LocalShareSpec::web("beta", "http://127.0.0.1:18082"));
    shares_file.save_to_file(&shares_path).unwrap();
    let status = std::process::Command::new("/bin/kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("send SIGHUP via /bin/kill");
    assert!(status.success(), "kill -HUP failed");

    // Verify route + ACME cert for `beta` reconcile live while reusing the single CA account!
    tokio::time::timeout(Duration::from_secs(10), async {
        while !hostd.http_proxy().has_route(fqdn2) || !cert_resolver.has_cert(fqdn2) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("SIGHUP reload must add route and trigger ACME issuance for beta");
    assert!(hostd.http_proxy().has_route(fqdn1));
    assert!(cert_resolver.has_cert(fqdn1));
    assert!(storage.load_cert(fqdn2).unwrap().is_some());
    assert_eq!(
        acme.state.lock().unwrap().account_count,
        1,
        "ACME worker must reuse the single CA account across SIGHUP share additions"
    );

    // 3. Write an INVALID target (cloud metadata IMDS) into shares.json and send SIGHUP:
    //    hostd MUST reject the reload and keep BOTH alpha & beta routes and certs alive!
    let mut bad_file = LocalSharesFile::empty(Some("mypen".to_owned()));
    bad_file.upsert_share(LocalShareSpec::web(
        "evil",
        "http://169.254.169.254/latest/meta-data/",
    ));
    bad_file.save_to_file(&shares_path).unwrap();
    let status = std::process::Command::new("/bin/kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("send SIGHUP for invalid reload");
    assert!(status.success());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(hostd.http_proxy().has_route(fqdn1));
    assert!(hostd.http_proxy().has_route(fqdn2));
    assert!(!hostd.http_proxy().has_route("evil--mypen.pens.example"));
    assert!(cert_resolver.has_cert(fqdn1));
    assert!(cert_resolver.has_cert(fqdn2));

    // 4. Remove `alpha` (keeping only `beta`) and send SIGHUP:
    //    `alpha` route + in-memory cert + disk cert MUST be removed/GC'd while keeping `beta`
    //    AND preserving the ACME CA account key on disk!
    assert!(shares_file.remove_share("alpha", None));
    shares_file.save_to_file(&shares_path).unwrap();
    let status = std::process::Command::new("/bin/kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("send SIGHUP for share removal");
    assert!(status.success());

    tokio::time::timeout(Duration::from_secs(10), async {
        while hostd.http_proxy().has_route(fqdn1)
            || cert_resolver.has_cert(fqdn1)
            || storage.load_cert(fqdn1).unwrap().is_some()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("SIGHUP share removal must unload alpha cert and GC disk cert");

    assert!(hostd.http_proxy().has_route(fqdn2));
    assert!(cert_resolver.has_cert(fqdn2));
    assert!(storage.load_cert(fqdn2).unwrap().is_some());
    let cert_status_after_prune = CertStatusFile::load_from_file(&cert_status_path)
        .expect("cert_status.json must remain valid after SIGHUP share removal");
    assert!(
        !cert_status_after_prune.shares.contains_key(fqdn1),
        "removed share alpha must be pruned from cert_status.json"
    );
    assert!(matches!(
        cert_status_after_prune.shares.get(fqdn2),
        Some(ShareCertStatus::Ready { .. })
    ));
    assert!(
        storage_dir.join("account-le.json").exists(),
        "ACME CA account key MUST be preserved when GC'ing removed shares"
    );

    // 5. Shutdown cleanly and verify hostd.pid is removed.
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), run_task)
        .await
        .expect("HostdServer::run must exit cleanly on cancel")
        .unwrap()
        .unwrap();
    assert!(
        !pid_path.exists(),
        "hostd.pid must be removed cleanly on shutdown"
    );
}

#[tokio::test]
async fn acme_worker_writes_rate_limited_with_real_retry_after_and_sanitized_error_to_cert_status()
{
    let pki = Arc::new(TestPki::new("cert-status-rl"));
    let now_unix = 1_750_000_000_i64;
    let clock_val = Arc::new(AtomicI64::new(now_unix));
    let clock_fn: hogman_acme::ns1::ClockFn = {
        let c = Arc::clone(&clock_val);
        Arc::new(move || c.load(Ordering::SeqCst))
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut state) = make_test_pen(&owner_sk, &host_sk);
    let root_grant_id = GrantId([0x77; 16]);
    let root_exp = now_unix + 3_600;
    let grant_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: root_exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &root_grant_id,
                &host_pk,
                root_exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(grant_entry, None).unwrap();

    let fqdn_rl = "rate--mypen.pens.example";
    let fqdn_no_ra = "nora--mypen.pens.example";
    let mk_share = |fqdn: &str| ShareConfig {
        fqdn: fqdn.to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    };

    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&clock_val)).await;
    ns1.state.lock().unwrap().rate_limit_txt = Some((Some(840), "pen".to_owned()));
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    let storage_dir = pki.temp_dir.join("acme-storage");
    let cert_status_path = pki.temp_dir.join("cert_status.json");
    let acl = test_pinned_acl(state, host_pk, None);
    let cert_resolver = ShareCertResolver::new();
    let cancel = CancellationToken::new();

    // 1. Real 429 with Retry-After: 840 -> RateLimited { retry_after_unix: now + 840, scope: "pen" }
    let worker = spawn_acme_worker(
        AcmeWorkerParams {
            acl: Arc::clone(&acl),
            cert_resolver: Arc::clone(&cert_resolver),
            pen_apex: TEST_APEX.to_owned(),
            storage_dir: storage_dir.clone(),
            cert_status_file: Some(cert_status_path.clone()),
            acme_config: AcmeHostdConfig {
                ns1_url: ns1.base_url.clone(),
                directory_url: Some(acme.directory_url.clone()),
                fallback_directory_url: None,
                disable_gts_fallback: true,
                contact_email: Some("mailto:ops@example.com".to_owned()),
                custom_root_pem_path: Some(pki.ca_pem_path.clone()),
                renewal_check_interval_secs: 3_600,
                propagation_delay_ms: 0,
            },
            pen_admission: hogman_hostd::acme_worker::new_pen_admission_slot(None, None),
            shares: vec![mk_share(fqdn_rl)],
            shares_watch: None,
            host_secret_key_bytes: *host_sk.as_bytes(),
            allow_insecure_http: false,
            clock: Some(clock_fn.clone()),
        },
        cancel.clone(),
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(Some(st)) = CertStatusFile::load_from_file_optional(&cert_status_path)
                && matches!(
                    st.shares.get(fqdn_rl),
                    Some(ShareCertStatus::RateLimited { .. })
                )
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must write RateLimited with real Retry-After");

    let st_rl = CertStatusFile::load_from_file(&cert_status_path).unwrap();
    assert_eq!(
        st_rl.shares.get(fqdn_rl),
        Some(&ShareCertStatus::RateLimited {
            retry_after_unix: now_unix + 840,
            scope: "pen".to_owned(),
        })
    );
    let raw_rl = fs::read_to_string(&cert_status_path).unwrap();
    assert!(
        !raw_rl.contains("https://"),
        "cert_status.json must never leak ACME/ns1 URLs"
    );
    assert!(
        !raw_rl.contains("nonce-"),
        "cert_status.json must never leak ACME nonces"
    );
    cancel.cancel();
    let _ = worker.await;

    // 2. 429 WITHOUT Retry-After header -> MUST write Error (never fabricate retry_after_unix!)
    ns1.state.lock().unwrap().rate_limit_txt = Some((None, "pen".to_owned()));
    let storage_dir2 = pki.temp_dir.join("acme-storage-2");
    let cert_status_path2 = pki.temp_dir.join("cert_status_2.json");
    let cancel2 = CancellationToken::new();
    let worker2 = spawn_acme_worker(
        AcmeWorkerParams {
            acl: Arc::clone(&acl),
            cert_resolver: Arc::clone(&cert_resolver),
            pen_apex: TEST_APEX.to_owned(),
            storage_dir: storage_dir2,
            cert_status_file: Some(cert_status_path2.clone()),
            acme_config: AcmeHostdConfig {
                ns1_url: ns1.base_url.clone(),
                directory_url: Some(acme.directory_url.clone()),
                fallback_directory_url: None,
                disable_gts_fallback: true,
                contact_email: Some("mailto:ops@example.com".to_owned()),
                custom_root_pem_path: Some(pki.ca_pem_path.clone()),
                renewal_check_interval_secs: 3_600,
                propagation_delay_ms: 0,
            },
            pen_admission: hogman_hostd::acme_worker::new_pen_admission_slot(None, None),
            shares: vec![mk_share(fqdn_no_ra)],
            shares_watch: None,
            host_secret_key_bytes: *host_sk.as_bytes(),
            allow_insecure_http: false,
            clock: Some(clock_fn),
        },
        cancel2.clone(),
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(Some(st)) = CertStatusFile::load_from_file_optional(&cert_status_path2)
                && matches!(
                    st.shares.get(fqdn_no_ra),
                    Some(ShareCertStatus::Error { .. })
                )
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("429 without Retry-After must write Error without inventing a guessed wait time");
    let raw_no_ra = fs::read_to_string(&cert_status_path2).unwrap();
    assert!(!raw_no_ra.contains("https://"));
    assert!(!raw_no_ra.contains("retry_after_unix"));
    cancel2.cancel();
    let _ = worker2.await;
}

#[tokio::test]
async fn acme_worker_forwards_owner_signed_pen_slug_binding_to_ns1_and_hostd_rejects_forged_binding()
 {
    use hogman_dag::sign_pen_slug_binding;

    let pki = Arc::new(TestPki::new("pen-slug-binding"));
    let now_unix = 1_750_000_000_i64;
    let clock_val = Arc::new(AtomicI64::new(now_unix));
    let clock_fn: hogman_acme::ns1::ClockFn = {
        let c = Arc::clone(&clock_val);
        Arc::new(move || c.load(Ordering::SeqCst))
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut state) = make_test_pen(&owner_sk, &host_sk);

    let root_grant_id = GrantId([0x88; 16]);
    let root_exp = now_unix + 3_600;
    let grant_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: root_exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &root_grant_id,
                &host_pk,
                root_exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(grant_entry, None).unwrap();

    let binding = sign_pen_slug_binding(&owner_sk, group_id, state.owner_epoch(), "mypen").unwrap();
    state
        .verify_pen_slug_binding(&binding)
        .expect("valid owner-signed PenSlugBinding verifies against AuthorityState");

    let fqdn = "bound--mypen.pens.example";
    let share = ShareConfig {
        fqdn: fqdn.to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: Url::parse("http://127.0.0.1:8080").unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    };

    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&clock_val)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    let storage_dir = pki.temp_dir.join("acme-binding-storage");
    let acl = test_pinned_acl(state.clone(), host_pk, Some(host_sk.clone()));
    let cert_resolver = ShareCertResolver::new();
    let cancel = CancellationToken::new();
    let voucher = hogman_dag::SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: group_id.to_hex(),
        pen_slug: "mypen".to_owned(),
        tier: "paid".to_owned(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_900,
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        signature_hex: "dd".repeat(64),
    };

    let worker = spawn_acme_worker(
        AcmeWorkerParams {
            acl: Arc::clone(&acl),
            cert_resolver: Arc::clone(&cert_resolver),
            pen_apex: TEST_APEX.to_owned(),
            storage_dir,
            cert_status_file: None,
            acme_config: AcmeHostdConfig {
                ns1_url: ns1.base_url.clone(),
                directory_url: Some(acme.directory_url.clone()),
                fallback_directory_url: None,
                disable_gts_fallback: true,
                contact_email: Some("mailto:ops@example.com".to_owned()),
                custom_root_pem_path: Some(pki.ca_pem_path.clone()),
                renewal_check_interval_secs: 3_600,
                propagation_delay_ms: 0,
            },
            pen_admission: hogman_hostd::acme_worker::new_pen_admission_slot(
                Some(binding.clone()),
                Some(voucher.clone()),
            ),
            shares: vec![share],
            shares_watch: None,
            host_secret_key_bytes: *host_sk.as_bytes(),
            allow_insecure_http: false,
            clock: Some(clock_fn),
        },
        cancel.clone(),
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !cert_resolver.has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must issue cert while forwarding pen_slug_binding");

    cancel.cancel();
    let _ = worker.await;

    let seen = ns1.state.lock().unwrap().seen_pen_slug_bindings.clone();
    let seen_vouchers = ns1.state.lock().unwrap().seen_admission_vouchers.clone();
    assert!(
        !seen.is_empty(),
        "mock ns1 must receive at least one POST /v1/txt"
    );
    assert!(
        seen.iter().all(|b| b.as_ref() == Some(&binding)),
        "every POST /v1/txt must carry the configured owner-signed pen_slug_binding: {seen:?}"
    );
    assert!(
        seen_vouchers.iter().all(|v| v.as_ref() == Some(&voucher)),
        "every POST /v1/txt must carry the configured admission_voucher: {seen_vouchers:?}"
    );

    // Forged pen_slug_binding (signed by a non-owner key) MUST fail HostdServer::start!
    let attacker_sk = Ed25519SecretKey::generate().unwrap();
    let forged =
        sign_pen_slug_binding(&attacker_sk, group_id, state.owner_epoch(), "mypen").unwrap();
    let bad_cfg = hogman_hostd::config::HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(state.genesis_pk_owner()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: Vec::new(),
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: Some(forged),
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: hogman_hostd::sidecar::CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: hogman_hostd::ssrf::UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    };
    let err = hogman_hostd::HostdServer::start(bad_cfg, state, ShareCertResolver::new())
        .await
        .expect_err("HostdServer::start MUST reject forged pen_slug_binding");
    assert!(
        err.to_string().contains("PenSlugBinding"),
        "unexpected error for forged pen_slug_binding: {err}"
    );
}

#[tokio::test]
async fn c5_stale_pen_slug_binding_allows_startup_while_forged_stale_and_future_fail_closed() {
    use hogman_dag::{
        RotateOwnerOp, sign_acme_owner_rotate, sign_epoch_freshness_attestation,
        sign_pen_slug_binding,
    };
    use hogman_hostd::HostdServer;
    use hogman_hostd::config::HostdConfig;
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;
    use std::collections::BTreeSet;

    let owner1_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec, mut state) = make_test_pen_with_rec(&owner1_sk, &host_sk);
    let binding_ep1 = sign_pen_slug_binding(&owner1_sk, group_id, 1, "mypen").unwrap();

    // RotateOwner -> epoch 2.
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60;
    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 1,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rec.ek_recovery, &group_id, 2, 2, &rec.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                2,
                2,
                2,
                &owner2_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec.sk_recovery,
                &group_id,
                2,
                &owner2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec.sk_recovery,
                group_id,
                2,
                1,
                1,
                *state.head_hash().as_bytes(),
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec.sk_recovery)
    .unwrap();
    state.apply_entry(rot_entry, None).unwrap();

    let make_cfg = |binding: Option<hogman_dag::PenSlugBinding>| HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(state.genesis_pk_owner()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: Vec::new(),
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: binding,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    };

    // 1. Genuinely signed stale epoch-1 binding MUST NOT prevent HostdServer::start; drops to None!
    let srv = HostdServer::start(
        make_cfg(Some(binding_ep1.clone())),
        state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .expect("HostdServer::start MUST succeed with stale epoch-1 pen_slug_binding");
    assert_eq!(srv.active_pen_slug_binding(), None);

    // 2. Forged stale epoch-1 binding MUST still fail closed!
    let mut forged_stale = binding_ep1;
    forged_stale.signature[0] ^= 0xFF;
    assert!(
        HostdServer::start(
            make_cfg(Some(forged_stale)),
            state.clone(),
            ShareCertResolver::new(),
        )
        .await
        .is_err(),
        "forged stale-epoch pen_slug_binding MUST fail HostdServer::start"
    );

    // 3. Future-epoch (epoch 3 > active 2) binding MUST fail closed!
    let future_binding = sign_pen_slug_binding(&owner2_sk, group_id, 3, "mypen").unwrap();
    assert!(
        HostdServer::start(
            make_cfg(Some(future_binding)),
            state.clone(),
            ShareCertResolver::new(),
        )
        .await
        .is_err(),
        "future-epoch pen_slug_binding MUST fail HostdServer::start"
    );

    // 4. Current epoch-2 binding starts cleanly and remains active!
    let binding_ep2 = sign_pen_slug_binding(&owner2_sk, group_id, 2, "mypen").unwrap();
    let srv2 = HostdServer::start(
        make_cfg(Some(binding_ep2.clone())),
        state,
        ShareCertResolver::new(),
    )
    .await
    .expect("HostdServer::start with current epoch-2 binding succeeds");
    assert_eq!(srv2.active_pen_slug_binding(), Some(binding_ep2));
}

#[tokio::test]
async fn acme_worker_preserves_disk_certs_during_delete_pen_and_reloads_on_cancel_delete() {
    use hogman_dag::{CancelDeleteOp, DeletePenOp};
    use hogman_hostd::HostdServer;
    use hogman_hostd::config::HostdConfig;
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;

    let pki = Arc::new(TestPki::new("delete-pen-preserve"));
    let storage_dir = pki.temp_dir.join("acme-storage");
    let now_unix = Arc::new(AtomicI64::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    ));

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, mut state) = make_test_pen(&owner_sk, &host_sk);

    let ns1 =
        MockNs1Server::start(&pki, &group_id, *host_pk.as_bytes(), Arc::clone(&now_unix)).await;
    let acme = MockAcmeServer::start(Arc::clone(&pki), Arc::clone(&ns1.state), false).await;

    let fqdn = "web--mypen.pens.example";
    let gid = GrantId([0xE1; 16]);
    let exp = now_unix.load(Ordering::SeqCst) + 86_400;
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: gid,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &gid,
                &host_pk,
                exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(issue_root, None).unwrap();

    let cfg = HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: Some(storage_dir.clone()),
        acme: Some(AcmeHostdConfig {
            ns1_url: ns1.base_url.clone(),
            directory_url: Some(acme.directory_url.clone()),
            fallback_directory_url: None,
            disable_gts_fallback: true,
            contact_email: Some("mailto:ops@example.com".to_owned()),
            custom_root_pem_path: Some(pki.ca_pem_path.clone()),
            renewal_check_interval_secs: 3_600,
            propagation_delay_ms: 0,
        }),
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        }],
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    let server = HostdServer::start(cfg, state.clone(), ShareCertResolver::new())
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&server);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        while !server.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must issue initial cert");

    let storage = hogman_acme::AcmeStorage::open(&storage_dir).unwrap();
    assert!(storage.load_cert(fqdn).unwrap().is_some());
    let orders_before = acme.state.lock().unwrap().order_count;

    // Apply DeletePen: in-memory resolver MUST clear, disk cert MUST be preserved.
    let delete_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    let delete_seq = delete_entry.body.seq;
    state.apply_entry(delete_entry.clone(), None).unwrap();
    server
        .acl()
        .apply_log_entry(delete_entry, None)
        .await
        .unwrap();

    // Give the worker time to wake and sweep during pending_delete.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !server.http_proxy().cert_resolver().has_cert(fqdn),
        "in-memory cert resolver must be cleared during DeletePen"
    );
    assert!(
        storage.load_cert(fqdn).unwrap().is_some(),
        "disk cert cache MUST be preserved during reversible DeletePen grace window"
    );

    // Apply CancelDelete: cert MUST reload from disk without issuing a new ACME order.
    let cancel_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(cancel_entry.clone(), None).unwrap();
    server
        .acl()
        .apply_log_entry(cancel_entry, None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        while !server.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ACME worker must reload preserved cert on CancelDelete");
    assert_eq!(
        acme.state.lock().unwrap().order_count,
        orders_before,
        "CancelDelete must reload preserved disk cert without issuing a new ACME order"
    );

    cancel.cancel();
    let _ = run_task.await;
}

#[tokio::test]
async fn cached_cert_watcher_reloads_on_cancel_delete_live_and_after_restart() {
    use hogman_acme::{AcmeProvider, AcmeStorage, CertMetadata, StoredCertificate};
    use hogman_dag::{CancelDeleteOp, DeletePenOp};
    use hogman_hostd::HostdServer;
    use hogman_hostd::config::HostdConfig;
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;

    let temp_dir = std::env::temp_dir().join(format!(
        "hogman-cached-watcher-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let acme_dir = temp_dir.join("acme-storage");
    std::fs::create_dir_all(&acme_dir).unwrap();

    let fqdn = "web--mypen.pens.example";
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![fqdn.to_owned()]).unwrap();
    let cert_pem = cert.pem();
    let key_pem = signing_key.serialize_pem();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let storage = AcmeStorage::open(&acme_dir).unwrap();
    storage
        .save_cert(&StoredCertificate {
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            meta: CertMetadata {
                fqdn: fqdn.to_owned(),
                provider: AcmeProvider::LetsEncrypt,
                ca_directory_url: "https://acme.example/directory".to_owned(),
                account_id: "acct-1".to_owned(),
                ari_cert_id: None,
                issued_at_unix: now_unix - 60,
                not_before_unix: now_unix - 60,
                not_after_unix: now_unix + 86_400 * 60,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_explanation_url: None,
            },
        })
        .unwrap();

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, mut state) = make_test_pen(&owner_sk, &host_sk);
    let genesis_hash = state.genesis_hash();

    let make_cfg = || HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: Some(acme_dir.clone()),
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        }],
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    // Case 1: Live DeletePen -> CancelDelete with acme: None and acme_storage_dir: Some(...).
    let resolver1 = ShareCertResolver::new();
    resolver1.insert_cert(
        fqdn,
        hogman_acme::build_certified_key(&cert_pem, &key_pem).unwrap(),
    );
    let server1 = HostdServer::start(make_cfg(), state.clone(), resolver1)
        .await
        .unwrap();
    let cancel1 = CancellationToken::new();
    let run1 = {
        let srv = Arc::clone(&server1);
        let c = cancel1.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(server1.http_proxy().cert_resolver().has_cert(fqdn));

    let delete1 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    let delete1_seq = delete1.body.seq;
    state.apply_entry(delete1.clone(), None).unwrap();
    server1.acl().apply_log_entry(delete1, None).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while server1.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("live DeletePen must clear pre-cached cert resolver");
    assert!(storage.load_cert(fqdn).unwrap().is_some());

    let cancel1_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: delete1_seq,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(cancel1_entry.clone(), None).unwrap();
    server1
        .acl()
        .apply_log_entry(cancel1_entry, None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while !server1.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("live CancelDelete must reload pre-cached cert from AcmeStorage");
    cancel1.cancel();
    let _ = run1.await;

    // Case 2: Simulated restart DURING pending_delete, followed by CancelDelete.
    let delete2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_100,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    let delete2_seq = delete2.body.seq;
    state.apply_entry(delete2, None).unwrap();

    let server2 = HostdServer::start(make_cfg(), state.clone(), ShareCertResolver::new())
        .await
        .unwrap();
    let cancel2 = CancellationToken::new();
    let run2 = {
        let srv = Arc::clone(&server2);
        let c = cancel2.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!server2.http_proxy().cert_resolver().has_cert(fqdn));

    let cancel2_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: delete2_seq,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(cancel2_entry.clone(), None).unwrap();
    server2
        .acl()
        .apply_log_entry(cancel2_entry, None)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while !server2.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("restart during pending_delete followed by CancelDelete must reload pre-cached cert");
    cancel2.cancel();
    let _ = run2.await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn live_equivocation_freeze_clears_cert_resolver_wakes_watcher_and_preserves_disk_certs() {
    use hogman_acme::{AcmeProvider, CertMetadata, StoredCertificate};
    use hogman_dag::{CommitOwnerEkOp, DagError};
    use hogman_hostd::config::HostdConfig;
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;
    use hogman_hostd::{HostdError, HostdServer};

    hogman_net::ensure_crypto_provider();
    let mut rand_buf = [0u8; 6];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut rand_buf)
        .unwrap();
    let temp_dir = std::env::temp_dir().join(format!(
        "hogman-hostd-live-freeze-{}",
        hex::encode(rand_buf)
    ));
    let acme_dir = temp_dir.join("acme");
    fs::create_dir_all(&acme_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&acme_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let fqdn = "app--alpha.pens.example";
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert_params = CertificateParams::new(vec![fqdn.to_owned()]).unwrap();
    let cert = cert_params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let storage = AcmeStorage::open(&acme_dir).unwrap();
    storage
        .save_cert(&StoredCertificate {
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            meta: CertMetadata {
                fqdn: fqdn.to_owned(),
                provider: AcmeProvider::LetsEncrypt,
                ca_directory_url: "https://acme.example/directory".to_owned(),
                account_id: "acct-1".to_owned(),
                ari_cert_id: None,
                issued_at_unix: now_unix - 60,
                not_before_unix: now_unix - 60,
                not_after_unix: now_unix + 86_400 * 60,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_explanation_url: None,
            },
        })
        .unwrap();

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, state) = make_test_pen(&owner_sk, &host_sk);
    let genesis_hash = state.genesis_hash();

    let cfg = HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: Some(acme_dir),
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        }],
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    let server = HostdServer::start(cfg, state.clone(), ShareCertResolver::new())
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&server);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Cached cert watcher startup must reload pre-cached cert when active.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !server.http_proxy().cert_resolver().has_cert(fqdn) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("cached cert watcher must load pre-cached cert on startup when active");

    let next_seq = state.head_seq() + 1;
    let prev_hash = state.head_hash();
    let entry_a = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: next_seq,
        prev_hash,
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: [0x11; 32],
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    let entry_b = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: next_seq,
        prev_hash,
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: [0x22; 32],
        }),
    }
    .sign(&owner_sk)
    .unwrap();

    server.acl().apply_log_entry(entry_a, None).await.unwrap();
    assert!(server.http_proxy().cert_resolver().has_cert(fqdn));

    let mut rev_rx = server.acl().subscribe_state_rev();
    let _ = rev_rx.borrow_and_update();

    let err = server
        .acl()
        .apply_log_entry(entry_b, None)
        .await
        .expect_err("conflicting active-epoch owner entry must freeze pen");
    assert!(matches!(
        err,
        HostdError::Dag(DagError::Equivocation { .. })
    ));
    assert!(server.acl().is_frozen().await);
    assert!(
        !server.http_proxy().cert_resolver().has_cert(fqdn),
        "live equivocation freeze must clear attached ShareCertResolver"
    );
    tokio::time::timeout(Duration::from_secs(2), rev_rx.changed())
        .await
        .expect("live equivocation freeze must wake state_rev_rx")
        .expect("state_rev channel open");
    assert!(
        storage.load_cert(fqdn).unwrap().is_some(),
        "live equivocation freeze must preserve disk certs while frozen"
    );

    // Re-attaching a resolver while frozen must also clear it immediately via atomic flag.
    let late_resolver = ShareCertResolver::new();
    late_resolver.insert_cert(
        fqdn,
        hogman_acme::build_certified_key(&cert_pem, &key_pem).unwrap(),
    );
    server
        .acl()
        .attach_cert_resolver(Arc::clone(&late_resolver));
    assert!(
        late_resolver.is_empty(),
        "attach_cert_resolver must clear certs while pen is frozen"
    );

    cancel.cancel();
    let _ = run_task.await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}
