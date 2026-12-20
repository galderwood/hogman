//! End-to-end HTTPS integration tests for `hogman-acme` against real local TLS
//! mock ACME v2 (LE + GTS) and mock `ns1` servers.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use hogman_acme::ari::{fetch_directory_info, fetch_renewal_info};
use hogman_acme::ns1::{
    CheckTxtRequest, EabRequest, EabResponse, IssuedCertRequest, TxtRecordRequest,
};
use hogman_acme::{
    AcmeConfig, AcmeError, AcmeProvider, CertManager, Dns01Client, Ed25519HostSigner,
    HostKeySigner, HostPoP, LockMode, MAX_JSON_RESPONSE_BYTES, Ns1Action, Ns1ClientConfig,
    Ns1HttpClient, RenewalDecision, compute_chain_pem_digest, verify_host_pop,
};
use instant_acme::RetryPolicy;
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

const TEST_APEX: &str = "hogmanpens.example";
const TEST_GROUP_ID: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const TEST_SIGNER_PUBKEY: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TEST_GRANT_ID: &str = "0123456789abcdef0123456789abcdef";
const TEST_SCOPE_SALT: &str =
    "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";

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
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let temp_dir = unique_temp_dir(name);

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0xDE, 0xAD, 0xBE, 0xEF]);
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
            KeyIdMethod::PreSpecified(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let ca_issuer = Issuer::new(issuer_params, ca_key);

        // Server TLS cert for 127.0.0.1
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

    fn issue_leaf_pem(&self, sans: Vec<String>, serial_num: u64) -> String {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(sans).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params.serial_number = Some(SerialNumber::from(serial_num));
        params.use_authority_key_identifier_extension = true;
        let leaf = params.signed_by(&leaf_key, &self.ca_issuer).unwrap();
        format!("{}\n{}", leaf.pem(), self.ca_pem)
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

async fn spawn_https_server<F>(tls_cfg: Arc<ServerConfig>, handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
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
                // Support multiple sequential HTTP/1.1 requests per connection.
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
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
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

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn unique_temp_dir(name: &str) -> PathBuf {
    let mut rand_buf = [0u8; 6];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut rand_buf)
        .unwrap();
    let dir = std::env::temp_dir().join(format!("hogman-acme-e2e-{name}-{}", hex::encode(rand_buf)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------------------------------------------------------------------------
// Mock ns1 Server (Strict Ed25519 PoP + Replay Nonce + TXT Store + EAB Mint)
// ---------------------------------------------------------------------------

struct MockNs1State {
    expected_group_id: String,
    expected_pubkey: [u8; 32],
    expected_signer_pubkey: String,
    expected_grant_id: String,
    expected_scope_salt: Option<String>,
    now_unix: Arc<AtomicI64>,
    seen_nonces: HashSet<String>,
    active_txt: HashMap<String, String>,
    present_count: usize,
    delete_count: usize,
    check_count: usize,
    issued_count: usize,
    eab_mint_count: usize,
}

struct MockNs1Server {
    base_url: String,
    state: Arc<Mutex<MockNs1State>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockNs1Server {
    async fn start(
        pki: &TestPki,
        expected_pubkey: [u8; 32],
        grant_id: &str,
        scope_salt: Option<&str>,
        now_unix: Arc<AtomicI64>,
    ) -> Self {
        let state = Arc::new(Mutex::new(MockNs1State {
            expected_group_id: TEST_GROUP_ID.to_owned(),
            expected_pubkey,
            expected_signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
            expected_grant_id: grant_id.to_owned(),
            expected_scope_salt: scope_salt.map(str::to_owned),
            now_unix,
            seen_nonces: HashSet::new(),
            active_txt: HashMap::new(),
            present_count: 0,
            delete_count: 0,
            check_count: 0,
            issued_count: 0,
            eab_mint_count: 0,
        }));

        let st_clone = Arc::clone(&state);
        let (addr, task) = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
            let mut st = st_clone.lock().unwrap();
            let now = st.now_unix.load(Ordering::SeqCst);

            match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/v1/txt") => {
                    let body: TxtRecordRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return HttpResp::json(400, "Bad Request", &json!({"error": e.to_string()}));
                        }
                    };
                    if let Err(e) = verify_pop_and_nonce(
                        &mut st,
                        &body.auth,
                        Ns1Action::PutTxt,
                        &body.fqdn,
                        &body.value,
                        now,
                    ) {
                        return HttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.active_txt.insert(body.fqdn, body.value);
                    st.present_count += 1;
                    HttpResp::json(201, "Created", &json!({"ok": true}))
                }
                ("DELETE", "/v1/txt") => {
                    let body: TxtRecordRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return HttpResp::json(400, "Bad Request", &json!({"error": e.to_string()}));
                        }
                    };
                    if let Err(e) = verify_pop_and_nonce(
                        &mut st,
                        &body.auth,
                        Ns1Action::DeleteTxt,
                        &body.fqdn,
                        &body.value,
                        now,
                    ) {
                        return HttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.active_txt.remove(&body.fqdn);
                    st.delete_count += 1;
                    HttpResp::json(204, "No Content", &json!({}))
                }
                ("POST", "/v1/check") => {
                    let body: CheckTxtRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return HttpResp::json(400, "Bad Request", &json!({"error": e.to_string()}));
                        }
                    };
                    if let Err(e) = verify_pop_and_nonce(
                        &mut st,
                        &body.auth,
                        Ns1Action::CheckTxt,
                        &body.fqdn,
                        "",
                        now,
                    ) {
                        return HttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.check_count += 1;
                    HttpResp::json(200, "OK", &json!({"ok": true}))
                }
                ("POST", "/v1/issued") => {
                    let body: IssuedCertRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return HttpResp::json(400, "Bad Request", &json!({"error": e.to_string()}));
                        }
                    };
                    let canon_fqdn = if body.fqdn.starts_with("_acme-challenge.") {
                        body.fqdn.clone()
                    } else {
                        format!("_acme-challenge.{}", body.fqdn)
                    };
                    let chain_digest = compute_chain_pem_digest(body.chain_pem.as_bytes());
                    if let Err(e) = verify_pop_and_nonce(
                        &mut st,
                        &body.auth,
                        Ns1Action::RecordIssued,
                        &canon_fqdn,
                        &chain_digest,
                        now,
                    ) {
                        return HttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.issued_count += 1;
                    HttpResp::json(200, "OK", &json!({"ok": true}))
                }
                ("POST", "/v1/eab") => {
                    let body: EabRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return HttpResp::json(400, "Bad Request", &json!({"error": e.to_string()}));
                        }
                    };
                    let fqdn = body.fqdn.as_deref().unwrap_or("");
                    if let Err(e) = verify_pop_and_nonce(
                        &mut st,
                        &body.auth,
                        Ns1Action::MintEab,
                        fqdn,
                        "",
                        now,
                    ) {
                        return HttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.eab_mint_count += 1;
                    let resp = EabResponse {
                        kid: format!("gts-eab-kid-{}", st.eab_mint_count),
                        hmac_b64url: BASE64URL_NOPAD.encode(b"super-secret-gts-hmac-key-32bytes"),
                        contact: "mailto:acme-ops@example.com".to_owned(),
                    };
                    HttpResp::json(201, "Created", &serde_json::to_value(resp).unwrap())
                }
                _ => HttpResp::json(404, "Not Found", &json!({"error": "not found"})),
            }
        })
        .await;

        Self {
            base_url: format!("https://{addr}"),
            state,
            _task: task,
        }
    }

    fn has_txt(&self, challenge_fqdn: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .active_txt
            .contains_key(challenge_fqdn)
    }
}

fn verify_pop_and_nonce(
    st: &mut MockNs1State,
    auth: &HostPoP,
    action: Ns1Action,
    fqdn: &str,
    value: &str,
    now_unix: i64,
) -> Result<(), String> {
    let pubkey =
        verify_host_pop(auth, action, fqdn, value, now_unix).map_err(|e| e.to_string())?;
    if pubkey != st.expected_pubkey {
        return Err("unexpected host_pubkey".into());
    }
    if auth.group_id != st.expected_group_id {
        return Err("unexpected group_id".into());
    }
    if auth.signer_pubkey != st.expected_signer_pubkey {
        return Err("unexpected signer_pubkey".into());
    }
    if auth.grant_id != st.expected_grant_id {
        return Err("unexpected grant_id".into());
    }
    let is_subpen = if fqdn.is_empty() {
        false
    } else {
        hogman_acme::ShareFqdn::parse_challenge_fqdn(fqdn, TEST_APEX)
            .map_err(|e| e.to_string())?
            .subpen()
            .is_some()
    };
    let expected_salt = if is_subpen {
        st.expected_scope_salt.as_deref()
    } else {
        None
    };
    if auth.scope_salt.as_deref() != expected_salt {
        return Err("unexpected scope_salt for scope".into());
    }
    if !st.seen_nonces.insert(auth.nonce.clone()) {
        return Err("replayed single-use nonce".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Mock ACME v2 Server (RFC 8555 + EAB + RFC 9773 ARI)
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum OrderBehavior {
    Normal,
    FailNewOrder {
        status: u16,
        ty: &'static str,
        detail: &'static str,
    },
    RejectReplacesOnce {
        status: u16,
        ty: &'static str,
    },
    FailChallengeDns,
    IssueMaliciousWildcardCert,
}

struct MockOrderRecord {
    fqdn: String,
    status: String,
    authz_status: String,
    chall_error: Option<Value>,
    replaces: Option<String>,
    cert_pem: Option<String>,
}

struct MockAcmeState {
    base_url: String,
    supports_ari: bool,
    require_eab: bool,
    behavior: OrderBehavior,
    account_count: usize,
    account_contacts: Vec<Vec<String>>,
    new_order_replaces_seen: Vec<Option<String>>,
    ari_queries: Vec<String>,
    ari_window_start: String,
    ari_window_end: String,
    next_order_id: usize,
    next_serial: u64,
    orders: HashMap<usize, MockOrderRecord>,
    ns1_state: Option<Arc<Mutex<MockNs1State>>>,
    txt_present_at_validation: bool,
}

struct MockAcmeServer {
    directory_url: String,
    state: Arc<Mutex<MockAcmeState>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockAcmeServer {
    async fn start(
        pki: Arc<TestPki>,
        supports_ari: bool,
        require_eab: bool,
        ns1_state: Option<Arc<Mutex<MockNs1State>>>,
    ) -> Self {
        let state = Arc::new(Mutex::new(MockAcmeState {
            base_url: String::new(),
            supports_ari,
            require_eab,
            behavior: OrderBehavior::Normal,
            account_count: 0,
            account_contacts: Vec::new(),
            new_order_replaces_seen: Vec::new(),
            ari_queries: Vec::new(),
            ari_window_start: "2020-01-01T00:00:00Z".to_owned(),
            ari_window_end: "2020-01-02T00:00:00Z".to_owned(),
            next_order_id: 1,
            next_serial: 1000,
            orders: HashMap::new(),
            ns1_state,
            txt_present_at_validation: false,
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
                    let mut doc = json!({
                        "newNonce": format!("{base}/new-nonce"),
                        "newAccount": format!("{base}/new-account"),
                        "newOrder": format!("{base}/new-order"),
                    });
                    if st.supports_ari {
                        doc["renewalInfo"] = json!(format!("{base}/ari"));
                    }
                    HttpResp::json(200, "OK", &doc)
                }
                ("HEAD", "/new-nonce") => HttpResp {
                    status: 200,
                    reason: "OK",
                    headers: vec![("Replay-Nonce".into(), nonce)],
                    body: Vec::new(),
                },
                ("POST", "/new-account") => {
                    let payload = decode_jws_payload(&req.body);
                    if st.require_eab {
                        if payload.get("externalAccountBinding").is_none() {
                            return HttpResp::problem(
                                400,
                                "Bad Request",
                                "urn:ietf:params:acme:error:externalAccountRequired",
                                "EAB is required for GTS",
                            )
                            .with_header("Replay-Nonce", nonce);
                        }
                        let contacts: Vec<String> = payload
                            .get("contact")
                            .and_then(|c| c.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        if contacts.is_empty() || !contacts[0].starts_with("mailto:") {
                            return HttpResp::problem(
                                400,
                                "Bad Request",
                                "urn:ietf:params:acme:error:invalidContact",
                                "GTS requires mailto: contact",
                            )
                            .with_header("Replay-Nonce", nonce);
                        }
                        st.account_contacts.push(contacts);
                    }
                    st.account_count += 1;
                    let acct_url = format!("{base}/acct/{}", st.account_count);
                    HttpResp::json(201, "Created", &json!({"status": "valid"}))
                        .with_header("Location", acct_url)
                        .with_header("Replay-Nonce", nonce)
                }
                ("POST", "/new-order") => {
                    let payload = decode_jws_payload(&req.body);
                    let replaces = payload
                        .get("replaces")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    st.new_order_replaces_seen.push(replaces.clone());

                    match st.behavior.clone() {
                        OrderBehavior::FailNewOrder { status, ty, detail } => {
                            let reason = match status {
                                429 => "Too Many Requests",
                                503 => "Service Unavailable",
                                400 => "Bad Request",
                                403 => "Forbidden",
                                409 => "Conflict",
                                _ => "Error",
                            };
                            return HttpResp::problem(status, reason, ty, detail)
                                .with_header("Replay-Nonce", nonce);
                        }
                        OrderBehavior::RejectReplacesOnce { status, ty } if replaces.is_some() => {
                            let reason = if status == 409 {
                                "Conflict"
                            } else if status == 403 {
                                "Forbidden"
                            } else {
                                "Bad Request"
                            };
                            return HttpResp::problem(
                                status,
                                reason,
                                ty,
                                "replaces cert already replaced or unauthorized",
                            )
                            .with_header("Replay-Nonce", nonce);
                        }
                        _ => {}
                    }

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
                            chall_error: None,
                            replaces: replaces.clone(),
                            cert_pem: None,
                        },
                    );
                    let mut body = json!({
                        "status": "pending",
                        "authorizations": [format!("{base}/authz/{oid}")],
                        "finalize": format!("{base}/finalize/{oid}"),
                    });
                    if let Some(rep) = replaces {
                        body["replaces"] = json!(rep);
                    }
                    HttpResp::json(201, "Created", &body)
                        .with_header("Location", format!("{base}/order/{oid}"))
                        .with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/authz/") => {
                    let oid: usize = p.trim_start_matches("/authz/").parse().unwrap();
                    let ord = st.orders.get(&oid).unwrap();
                    let mut chall = json!({
                        "type": "dns-01",
                        "url": format!("{base}/chall/{oid}"),
                        "status": if ord.authz_status == "invalid" { "invalid" } else { "pending" },
                        "token": format!("tok-order-{oid}-abcdef0123456789"),
                    });
                    if let Some(err) = &ord.chall_error {
                        chall["error"] = err.clone();
                    }
                    HttpResp::json(
                        200,
                        "OK",
                        &json!({
                            "identifier": { "type": "dns", "value": ord.fqdn },
                            "status": ord.authz_status,
                            "challenges": [chall],
                        }),
                    )
                    .with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/chall/") => {
                    let oid: usize = p.trim_start_matches("/chall/").parse().unwrap();
                    let fqdn = st.orders.get(&oid).unwrap().fqdn.clone();
                    let expected_challenge_name = format!("_acme-challenge.{fqdn}");

                    // Verify TXT record is live on mock ns1 right now!
                    let txt_present = st.ns1_state.as_ref().is_some_and(|ns1| {
                        ns1.lock()
                            .unwrap()
                            .active_txt
                            .contains_key(&expected_challenge_name)
                    });
                    if st.ns1_state.is_some() {
                        st.txt_present_at_validation = txt_present;
                    }

                    let behavior = st.behavior.clone();
                    let ord = st.orders.get_mut(&oid).unwrap();
                    if matches!(behavior, OrderBehavior::FailChallengeDns) {
                        ord.status = "invalid".into();
                        ord.authz_status = "invalid".into();
                        ord.chall_error = Some(json!({
                            "type": "urn:ietf:params:acme:error:dns",
                            "detail": "DNS problem: NXDOMAIN looking up TXT",
                            "status": 400
                        }));
                        HttpResp::json(
                            200,
                            "OK",
                            &json!({
                                "type": "dns-01",
                                "url": format!("{base}/chall/{oid}"),
                                "status": "processing",
                                "token": format!("tok-order-{oid}-abcdef0123456789"),
                            }),
                        )
                        .with_header("Replay-Nonce", nonce)
                    } else {
                        ord.status = "ready".into();
                        ord.authz_status = "valid".into();
                        HttpResp::json(
                            200,
                            "OK",
                            &json!({
                                "type": "dns-01",
                                "url": format!("{base}/chall/{oid}"),
                                "status": "valid",
                                "token": format!("tok-order-{oid}-abcdef0123456789"),
                            }),
                        )
                        .with_header("Replay-Nonce", nonce)
                    }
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
                    if let Some(rep) = &ord.replaces {
                        body["replaces"] = json!(rep);
                    }
                    HttpResp::json(200, "OK", &body).with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/finalize/") => {
                    let oid: usize = p.trim_start_matches("/finalize/").parse().unwrap();
                    let payload = decode_jws_payload(&req.body);
                    let csr_b64 = payload["csr"].as_str().unwrap();
                    let csr_der = BASE64URL_NOPAD.decode(csr_b64.as_bytes()).unwrap();

                    let serial = st.next_serial;
                    st.next_serial += 1;
                    let behavior = st.behavior.clone();
                    let cert_pem = if matches!(behavior, OrderBehavior::IssueMaliciousWildcardCert)
                    {
                        pki_clone.issue_leaf_pem(vec![format!("*.{TEST_APEX}")], serial)
                    } else {
                        pki_clone.issue_leaf_from_csr_pem(&csr_der, serial)
                    };

                    let ord = st.orders.get_mut(&oid).unwrap();
                    ord.status = "valid".into();
                    ord.cert_pem = Some(cert_pem);
                    let mut body = json!({
                        "status": "valid",
                        "authorizations": [format!("{base}/authz/{oid}")],
                        "finalize": format!("{base}/finalize/{oid}"),
                        "certificate": format!("{base}/cert/{oid}"),
                    });
                    if let Some(rep) = &ord.replaces {
                        body["replaces"] = json!(rep);
                    }
                    HttpResp::json(200, "OK", &body).with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/cert/") => {
                    let oid: usize = p.trim_start_matches("/cert/").parse().unwrap();
                    let pem = st.orders.get(&oid).unwrap().cert_pem.clone().unwrap();
                    HttpResp {
                        status: 200,
                        reason: "OK",
                        headers: vec![
                            ("Content-Type".into(), "application/pem-certificate-chain".into()),
                            ("Replay-Nonce".into(), nonce),
                        ],
                        body: pem.into_bytes(),
                    }
                }
                ("GET", p) if p.starts_with("/ari/") => {
                    let cert_id = p.trim_start_matches("/ari/").to_owned();
                    st.ari_queries.push(cert_id);
                    HttpResp::json(
                        200,
                        "OK",
                        &json!({
                            "suggestedWindow": {
                                "start": st.ari_window_start,
                                "end": st.ari_window_end,
                            },
                            "explanationURL": "https://acme.example/ari-notice"
                        }),
                    )
                    .with_header("Retry-After", "3600")
                }
                _ => HttpResp::problem(
                    404,
                    "Not Found",
                    "urn:ietf:params:acme:error:malformed",
                    "unknown endpoint",
                ),
            }
        })
        .await;

        let base_url = format!("https://{addr}");
        state.lock().unwrap().base_url = base_url.clone();

        Self {
            directory_url: format!("{base_url}/directory"),
            state,
            _task: task,
        }
    }

    fn set_behavior(&self, behavior: OrderBehavior) {
        self.state.lock().unwrap().behavior = behavior;
    }
}

fn decode_jws_payload(body: &[u8]) -> Value {
    let jws: Value = serde_json::from_slice(body).unwrap();
    let payload_b64 = jws["payload"].as_str().unwrap_or("");
    if payload_b64.is_empty() {
        return json!({});
    }
    let decoded = BASE64URL_NOPAD.decode(payload_b64.as_bytes()).unwrap();
    serde_json::from_slice(&decoded).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn build_test_manager(
    pki: &TestPki,
    storage_dir: PathBuf,
    le_url: &str,
    gts_url: Option<&str>,
    ns1_url: &str,
    signer: Arc<Ed25519HostSigner>,
    clock_val: Arc<AtomicI64>,
    lock_mode: LockMode,
) -> CertManager {
    let c1 = Arc::clone(&clock_val);
    let c2 = Arc::clone(&clock_val);
    let dns_client = Arc::new(
        Ns1HttpClient::new(Ns1ClientConfig {
            base_url: ns1_url.to_owned(),
            pen_apex: TEST_APEX.to_owned(),
            group_id: TEST_GROUP_ID.to_owned(),
            signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
            grant_id: TEST_GRANT_ID.to_owned(),
            scope_salt: Some(TEST_SCOPE_SALT.to_owned()),
            pen_slug_binding: None,
            admission_voucher: None,
            host_signer: signer,
            custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
            request_timeout: Duration::from_secs(5),
            clock: Some(Arc::new(move || c1.load(Ordering::SeqCst))),
        })
        .unwrap(),
    );

    let mut cfg = AcmeConfig::new(TEST_APEX, storage_dir);
    cfg.primary_ca_url = le_url.to_owned();
    cfg.fallback_ca_url = gts_url.map(str::to_owned);
    cfg.custom_root_pem_path = Some(pki.ca_pem_path.clone());
    cfg.propagation_delay = Duration::ZERO;
    cfg.order_retry_policy = RetryPolicy::new()
        .initial_delay(Duration::from_millis(5))
        .backoff(1.2)
        .timeout(Duration::from_secs(5));
    cfg.lock_mode = lock_mode;
    cfg.clock = Some(Arc::new(move || c2.load(Ordering::SeqCst)));

    CertManager::new(cfg, dns_client).unwrap()
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_le_happy_path_pop_signing_immediate_delete_and_certified_key() {
    let pki = Arc::new(TestPki::new("happy"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;
    let le = MockAcmeServer::start(Arc::clone(&pki), true, false, Some(Arc::clone(&ns1.state))).await;
    let gts = MockAcmeServer::start(Arc::clone(&pki), false, true, Some(Arc::clone(&ns1.state))).await;

    let storage_dir = pki.temp_dir.join("storage");
    let mgr = build_test_manager(
        &pki,
        storage_dir.clone(),
        &le.directory_url,
        Some(&gts.directory_url),
        &ns1.base_url,
        signer,
        now,
        LockMode::Auto,
    );

    // Issue 3-part sub-pen share cert
    let fqdn1 = "photos--media--my-pen.hogmanpens.example";
    let issued1 = mgr.ensure_certificate(fqdn1).await.unwrap();
    assert_eq!(issued1.fqdn, fqdn1);
    assert_eq!(issued1.metadata.provider, AcmeProvider::LetsEncrypt);
    assert!(issued1.metadata.ari_cert_id.is_some());

    // Ready CertifiedKey for hogman-hostd
    let ck = issued1.to_certified_key().unwrap();
    assert!(ck.keys_match().is_ok());
    assert!(mgr.load_certified_key(fqdn1).unwrap().is_some());

    // Verify TXT was live during CA validation AND immediately deleted after!
    assert!(le.state.lock().unwrap().txt_present_at_validation);
    assert!(!ns1.has_txt(&format!("_acme-challenge.{fqdn1}")));
    {
        let ns1_st = ns1.state.lock().unwrap();
        assert_eq!(ns1_st.present_count, 1);
        assert_eq!(ns1_st.delete_count, 1);
        assert_eq!(ns1_st.eab_mint_count, 0, "GTS EAB must NOT be minted when LE succeeds");
    }
    assert!(storage_dir.join("account-le.json").exists());
    assert!(!storage_dir.join("account-gts.json").exists());

    // Issue second share: MUST reuse the single LE account (never 1 account per share)
    let fqdn2 = "blog--my-pen.hogmanpens.example";
    let issued2 = mgr.ensure_certificate(fqdn2).await.unwrap();
    assert_eq!(issued2.metadata.provider, AcmeProvider::LetsEncrypt);
    assert_eq!(le.state.lock().unwrap().account_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 0);
}

#[tokio::test]
async fn e2e_immediate_delete_on_validation_failure_and_no_failover_on_dns_or_400_errors() {
    let pki = Arc::new(TestPki::new("nofailover"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;
    let le = MockAcmeServer::start(Arc::clone(&pki), true, false, Some(Arc::clone(&ns1.state))).await;
    let gts = MockAcmeServer::start(Arc::clone(&pki), false, true, Some(Arc::clone(&ns1.state))).await;

    let storage_dir = pki.temp_dir.join("storage");
    let mgr = build_test_manager(
        &pki,
        storage_dir.clone(),
        &le.directory_url,
        Some(&gts.directory_url),
        &ns1.base_url,
        signer,
        Arc::clone(&now),
        LockMode::Auto,
    );

    // 1. DNS validation failure -> immediate DELETE runs AND ZERO failover to GTS!
    le.set_behavior(OrderBehavior::FailChallengeDns);
    let fqdn_dns = "dnsfail--pen.hogmanpens.example";
    let err = mgr.ensure_certificate(fqdn_dns).await.unwrap_err();
    assert!(matches!(err, AcmeError::AcmeProblem { .. }));
    assert!(!ns1.has_txt(&format!("_acme-challenge.{fqdn_dns}")));
    {
        let ns1_st = ns1.state.lock().unwrap();
        assert_eq!(ns1_st.present_count, 1);
        assert_eq!(ns1_st.delete_count, 1, "DELETE must fire even on validation failure");
        assert_eq!(ns1_st.eab_mint_count, 0);
    }
    assert_eq!(gts.state.lock().unwrap().account_count, 0);
    assert!(gts.state.lock().unwrap().new_order_replaces_seen.is_empty());

    // Immediate retry hits persisted retry.json backoff
    let err_backoff = mgr.ensure_certificate(fqdn_dns).await.unwrap_err();
    assert!(matches!(err_backoff, AcmeError::BackoffActive { .. }));

    // 2. HTTP 400 malformed -> ZERO failover to GTS!
    le.set_behavior(OrderBehavior::FailNewOrder {
        status: 400,
        ty: "urn:ietf:params:acme:error:malformed",
        detail: "malformed identifier",
    });
    let err_400 = mgr
        .ensure_certificate("badreq--pen.hogmanpens.example")
        .await
        .unwrap_err();
    assert!(matches!(err_400, AcmeError::AcmeProblem { status: Some(400), .. }));
    assert_eq!(ns1.state.lock().unwrap().eab_mint_count, 0);
    assert_eq!(gts.state.lock().unwrap().account_count, 0);
}

#[tokio::test]
async fn e2e_failover_le_to_lazy_gts_on_429_and_503_reuses_single_gts_account() {
    let pki = Arc::new(TestPki::new("failover"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;
    let le = MockAcmeServer::start(Arc::clone(&pki), true, false, Some(Arc::clone(&ns1.state))).await;
    let gts = MockAcmeServer::start(Arc::clone(&pki), false, true, Some(Arc::clone(&ns1.state))).await;

    let storage_dir = pki.temp_dir.join("storage");
    let mgr = build_test_manager(
        &pki,
        storage_dir.clone(),
        &le.directory_url,
        Some(&gts.directory_url),
        &ns1.base_url,
        Arc::clone(&signer),
        Arc::clone(&now),
        LockMode::Auto,
    );

    // Share #1: LE returns 429 rateLimited -> lazy GTS account created with 1 EAB mint + mailto:
    le.set_behavior(OrderBehavior::FailNewOrder {
        status: 429,
        ty: "urn:ietf:params:acme:error:rateLimited",
        detail: "too many certificates for registered domain",
    });
    let cert1 = mgr
        .ensure_certificate("app1--pen.hogmanpens.example")
        .await
        .unwrap();
    assert_eq!(cert1.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_eq!(ns1.state.lock().unwrap().eab_mint_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 1);
    assert_eq!(
        gts.state.lock().unwrap().account_contacts,
        vec![vec!["mailto:acme-ops@example.com".to_owned()]]
    );
    assert!(storage_dir.join("account-gts.json").exists());

    // Share #2: LE returns 503 serverInternal -> reuses cached GTS account, ZERO extra EAB mints!
    le.set_behavior(OrderBehavior::FailNewOrder {
        status: 503,
        ty: "urn:ietf:params:acme:error:serverInternal",
        detail: "LE maintenance outage",
    });
    let cert2 = mgr
        .ensure_certificate("app2--pen.hogmanpens.example")
        .await
        .unwrap();
    assert_eq!(cert2.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_eq!(ns1.state.lock().unwrap().eab_mint_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 1);

    // Share #3 across a simulated hostd restart (fresh CertManager loaded from disk):
    // MUST restore account-gts.json and STILL never mint a second EAB!
    let mgr_restarted = build_test_manager(
        &pki,
        storage_dir,
        &le.directory_url,
        Some(&gts.directory_url),
        &ns1.base_url,
        signer,
        now,
        LockMode::Auto,
    );
    let cert3 = mgr_restarted
        .ensure_certificate("app3--pen.hogmanpens.example")
        .await
        .unwrap();
    assert_eq!(cert3.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_eq!(ns1.state.lock().unwrap().eab_mint_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 1);
}

#[tokio::test]
async fn e2e_ari_replaces_matching_account_and_one_shot_retry_on_409_and_403() {
    let pki = Arc::new(TestPki::new("ari"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;
    let le = MockAcmeServer::start(Arc::clone(&pki), true, false, Some(Arc::clone(&ns1.state))).await;
    let gts = MockAcmeServer::start(Arc::clone(&pki), true, true, Some(Arc::clone(&ns1.state))).await;

    let storage_dir = pki.temp_dir.join("storage");
    let mgr = build_test_manager(
        &pki,
        storage_dir,
        &le.directory_url,
        Some(&gts.directory_url),
        &ns1.base_url,
        signer,
        Arc::clone(&now),
        LockMode::Auto,
    );

    let fqdn = "ariapp--pen.hogmanpens.example";

    // 1. Initial issuance: no prior cert -> replaces = None
    let cert1 = mgr.ensure_certificate(fqdn).await.unwrap();
    let cert1_ari = cert1.metadata.ari_cert_id.clone().unwrap();
    assert_eq!(le.state.lock().unwrap().new_order_replaces_seen, vec![None]);

    // 2. ARI renewal check: window starts in 2020 (< now) -> RenewNow!
    let decision = mgr.check_ari_renewal(fqdn).await.unwrap();
    assert!(matches!(decision, RenewalDecision::RenewNow { .. }));
    assert_eq!(le.state.lock().unwrap().ari_queries, vec![cert1_ari.clone()]);

    // 3. Normal renewal on same (LE, account): passes exact `replaces = Some(cert1_ari)`!
    let cert2 = mgr.renew_now(fqdn).await.unwrap();
    let cert2_ari = cert2.metadata.ari_cert_id.clone().unwrap();
    assert_ne!(cert1_ari, cert2_ari);
    assert_eq!(
        le.state.lock().unwrap().new_order_replaces_seen,
        vec![None, Some(cert1_ari)]
    );

    // 4. CA rejects `replaces` with HTTP 409 alreadyReplaced -> 1-shot retry WITHOUT `replaces`!
    le.set_behavior(OrderBehavior::RejectReplacesOnce {
        status: 409,
        ty: "urn:ietf:params:acme:error:alreadyReplaced",
    });
    let cert3 = mgr.renew_now(fqdn).await.unwrap();
    let cert3_ari = cert3.metadata.ari_cert_id.clone().unwrap();
    assert_eq!(
        le.state.lock().unwrap().new_order_replaces_seen.as_slice()[2..],
        [Some(cert2_ari), None]
    );

    // 5. CA rejects `replaces` with HTTP 403 unauthorized -> 1-shot retry WITHOUT `replaces`!
    le.set_behavior(OrderBehavior::RejectReplacesOnce {
        status: 403,
        ty: "urn:ietf:params:acme:error:unauthorized",
    });
    let cert4 = mgr.renew_now(fqdn).await.unwrap();
    let cert4_ari = cert4.metadata.ari_cert_id.clone().unwrap();
    assert_eq!(
        le.state.lock().unwrap().new_order_replaces_seen.as_slice()[4..],
        [Some(cert3_ari), None]
    );

    // 6. CA rejects `replaces` with HTTP 400 malformed -> 1-shot retry WITHOUT `replaces`!
    le.set_behavior(OrderBehavior::RejectReplacesOnce {
        status: 400,
        ty: "urn:ietf:params:acme:error:malformed",
    });
    let cert5 = mgr.renew_now(fqdn).await.unwrap();
    let cert5_ari = cert5.metadata.ari_cert_id.clone().unwrap();
    assert_eq!(
        le.state.lock().unwrap().new_order_replaces_seen.as_slice()[6..],
        [Some(cert4_ari), None]
    );

    // 7. Failover to GTS when prior cert was issued by LE -> MUST NOT send LE's `replaces` to GTS!
    le.set_behavior(OrderBehavior::FailNewOrder {
        status: 503,
        ty: "urn:ietf:params:acme:error:serverInternal",
        detail: "LE outage",
    });
    let cert6 = mgr.renew_now(fqdn).await.unwrap();
    assert_eq!(cert6.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_ne!(cert6.metadata.ari_cert_id.as_deref(), Some(cert5_ari.as_str()));
    assert_eq!(
        gts.state.lock().unwrap().new_order_replaces_seen,
        vec![None],
        "GTS must NOT receive a replaces cert ID belonging to LE"
    );
}

#[tokio::test]
async fn e2e_failover_on_le_transport_outage_and_no_failover_on_duplicate_cert_429() {
    let pki = Arc::new(TestPki::new("outage_and_dup429"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;
    let le = MockAcmeServer::start(Arc::clone(&pki), true, false, Some(Arc::clone(&ns1.state))).await;
    let gts = MockAcmeServer::start(Arc::clone(&pki), false, true, Some(Arc::clone(&ns1.state))).await;

    // 1. Duplicate-cert 429 ("exact set of identifiers") -> MUST NOT fail over to GTS!
    le.set_behavior(OrderBehavior::FailNewOrder {
        status: 429,
        ty: "urn:ietf:params:acme:error:rateLimited",
        detail: "too many certificates (5) already issued for this exact set of identifiers",
    });
    let mgr_dup = build_test_manager(
        &pki,
        pki.temp_dir.join("storage-dup"),
        &le.directory_url,
        Some(&gts.directory_url),
        &ns1.base_url,
        Arc::clone(&signer),
        Arc::clone(&now),
        LockMode::Auto,
    );
    let err = mgr_dup
        .ensure_certificate("dup--pen.hogmanpens.example")
        .await
        .unwrap_err();
    assert!(matches!(err, AcmeError::AcmeProblem { status: Some(429), .. }));
    assert_eq!(ns1.state.lock().unwrap().eab_mint_count, 0);
    assert_eq!(gts.state.lock().unwrap().account_count, 0);

    // 2. Unreachable/dead primary CA port (transport outage) -> MUST fail over to lazy GTS!
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let dead_le_url = format!("https://{dead_addr}/directory");

    let mgr_outage = build_test_manager(
        &pki,
        pki.temp_dir.join("storage-outage"),
        &dead_le_url,
        Some(&gts.directory_url),
        &ns1.base_url,
        signer,
        now,
        LockMode::Auto,
    );
    let cert = mgr_outage
        .ensure_certificate("outage--pen.hogmanpens.example")
        .await
        .unwrap();
    assert_eq!(cert.metadata.provider, AcmeProvider::GoogleTrustServices);
    assert_eq!(ns1.state.lock().unwrap().eab_mint_count, 1);
    assert_eq!(gts.state.lock().unwrap().account_count, 1);
}

#[tokio::test]
async fn e2e_no_ari_queries_or_replaces_when_ca_directory_lacks_renewal_info() {
    let pki = Arc::new(TestPki::new("noari"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;
    // supports_ari = false!
    let le = MockAcmeServer::start(Arc::clone(&pki), false, false, Some(Arc::clone(&ns1.state))).await;

    let mgr = build_test_manager(
        &pki,
        pki.temp_dir.join("storage"),
        &le.directory_url,
        None,
        &ns1.base_url,
        signer,
        now,
        LockMode::Auto,
    );

    let fqdn = "noari--pen.hogmanpens.example";
    let _c1 = mgr.ensure_certificate(fqdn).await.unwrap();
    let _decision = mgr.check_ari_renewal(fqdn).await.unwrap();
    let _c2 = mgr.renew_now(fqdn).await.unwrap();

    let st = le.state.lock().unwrap();
    assert!(st.ari_queries.is_empty(), "must never hit /ari when directory omits renewalInfo");
    assert_eq!(st.new_order_replaces_seen, vec![None, None]);
}

#[tokio::test]
async fn e2e_rejects_wildcard_leaf_cert_and_runs_nfs_fallback_plus_gc() {
    let pki = Arc::new(TestPki::new("single_san_and_gc"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;
    let le = MockAcmeServer::start(Arc::clone(&pki), true, false, Some(Arc::clone(&ns1.state))).await;
    let gts = MockAcmeServer::start(Arc::clone(&pki), false, true, Some(Arc::clone(&ns1.state))).await;

    let mgr = build_test_manager(
        &pki,
        pki.temp_dir.join("storage"),
        &le.directory_url,
        Some(&gts.directory_url),
        &ns1.base_url,
        signer,
        now,
        LockMode::ForceExclusiveFallback,
    );

    // 1. CA returns a wildcard cert -> SingleSanViolation, NOT stored, NO failover
    le.set_behavior(OrderBehavior::IssueMaliciousWildcardCert);
    let err = mgr
        .ensure_certificate("wildcheck--pen.hogmanpens.example")
        .await
        .unwrap_err();
    assert!(matches!(err, AcmeError::SingleSanViolation(_)));
    assert!(
        mgr.load_certified_key("wildcheck--pen.hogmanpens.example")
            .unwrap()
            .is_none()
    );
    assert_eq!(gts.state.lock().unwrap().account_count, 0);

    // 2. Normal issuance using ForceExclusiveFallback (NFS O_CREAT|O_EXCL lock path) + GC
    le.set_behavior(OrderBehavior::Normal);
    let keep = "keep--pen.hogmanpens.example";
    let drop_me = "deleted--pen.hogmanpens.example";
    mgr.ensure_certificate(keep).await.unwrap();
    mgr.ensure_certificate(drop_me).await.unwrap();

    let active: HashSet<String> = [keep.to_owned()].into();
    let gc_removed = mgr.gc_deleted_shares(&active).unwrap();
    assert_eq!(gc_removed, vec![drop_me.to_owned()]);
    assert!(mgr.load_certified_key(keep).unwrap().is_some());
    assert!(mgr.load_certified_key(drop_me).unwrap().is_none());
    assert!(mgr.storage().account_path(AcmeProvider::LetsEncrypt).exists());
}

#[tokio::test]
async fn e2e_ns1_check_txt_and_record_issued_routes() {
    let pki = Arc::new(TestPki::new("check_and_issued"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;

    let clock = Arc::clone(&now);
    let client = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: ns1.base_url.clone(),
        pen_apex: TEST_APEX.to_owned(),
        group_id: TEST_GROUP_ID.to_owned(),
        signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
        grant_id: TEST_GRANT_ID.to_owned(),
        scope_salt: Some(TEST_SCOPE_SALT.to_owned()),
        pen_slug_binding: None,
        admission_voucher: None,
        host_signer: signer,
        custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(move || clock.load(Ordering::SeqCst))),
    })
    .unwrap();

    // Sub-Pen POST /v1/check and POST /v1/issued
    client
        .check_txt("_acme-challenge.app--eng--pen.hogmanpens.example")
        .await
        .unwrap();
    client
        .record_issued(
            "app--eng--pen.hogmanpens.example",
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
        )
        .await
        .unwrap();

    // Root-Pen POST /v1/check (omits scope_salt automatically)
    client
        .check_txt("_acme-challenge.app--pen.hogmanpens.example")
        .await
        .unwrap();

    let st = ns1.state.lock().unwrap();
    assert_eq!(st.check_count, 2);
    assert_eq!(st.issued_count, 1);
}

// ---------------------------------------------------------------------------
// Security Hardening Regression Tests (Redirects, Bounded Reads, ARI Clamp, HTTP Opt-in)
// ---------------------------------------------------------------------------

async fn spawn_chunked_https_server(
    tls_cfg: Arc<ServerConfig>,
    status_line: &'static str,
    content_type: &'static str,
    chunk_size: usize,
    total_chunks: usize,
    chunks_sent: Arc<AtomicUsize>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let chunks_sent = Arc::clone(&chunks_sent);
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                if read_http_request(&mut stream).await.is_none() {
                    return;
                }
                let headers = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                );
                if stream.write_all(headers.as_bytes()).await.is_err() {
                    return;
                }
                let payload = vec![b'A'; chunk_size];
                let chunk_header = format!("{chunk_size:x}\r\n");
                for _ in 0..total_chunks {
                    if stream.write_all(chunk_header.as_bytes()).await.is_err()
                        || stream.write_all(&payload).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                        || stream.flush().await.is_err()
                    {
                        return;
                    }
                    chunks_sent.fetch_add(1, Ordering::SeqCst);
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.flush().await;
            });
        }
    });

    (addr, handle)
}

fn build_test_ca_reqwest_client(pki: &TestPki) -> reqwest::Client {
    let certs = reqwest::Certificate::from_pem_bundle(pki.ca_pem.as_bytes()).unwrap();
    reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .tls_certs_only(certs)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

#[tokio::test]
async fn e2e_ns1_307_redirect_fails_closed_without_replaying_pop() {
    let pki = Arc::new(TestPki::new("ns1_redirect"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    // Redirect sink server: MUST receive zero requests (no replayed HostPoP!).
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let sink_hits_clone = Arc::clone(&sink_hits);
    let (sink_addr, _sink_task) =
        spawn_https_server(Arc::clone(&pki.server_tls_config), move |_req| {
            sink_hits_clone.fetch_add(1, Ordering::SeqCst);
            HttpResp::json(200, "OK", &json!({"ok": true}))
        })
        .await;

    // Malicious/misconfigured ns1 returning 307 Temporary Redirect to sink.
    let (redir_addr, _redir_task) =
        spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
            HttpResp::json(307, "Temporary Redirect", &json!({"redirect": true}))
                .with_header("Location", format!("https://{sink_addr}{}", req.path))
        })
        .await;

    let clock = Arc::clone(&now);
    let client = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: format!("https://{redir_addr}"),
        pen_apex: TEST_APEX.to_owned(),
        group_id: TEST_GROUP_ID.to_owned(),
        signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
        grant_id: TEST_GRANT_ID.to_owned(),
        scope_salt: Some(TEST_SCOPE_SALT.to_owned()),
        pen_slug_binding: None,
        admission_voucher: None,
        host_signer: signer,
        custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(move || clock.load(Ordering::SeqCst))),
    })
    .unwrap();

    let challenge = "_acme-challenge.app--pen.hogmanpens.example";
    let txt_val = "RedirectTestToken0123456789abcdefghijklmno";

    for res in [
        client.present_txt(challenge, txt_val).await,
        client.delete_txt(challenge, txt_val).await,
        client.check_txt(challenge).await,
        client
            .record_issued(
                "app--pen.hogmanpens.example",
                "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
            )
            .await,
        client.request_gts_eab_for(Some(challenge)).await.map(|_| ()),
    ] {
        let err = res.expect_err("307 redirect from ns1 must fail closed");
        match err {
            AcmeError::DnsChallenge(msg) => {
                assert!(
                    msg.contains("HTTP 307"),
                    "expected HTTP 307 failure, got: {msg}"
                );
            }
            other => panic!("expected AcmeError::DnsChallenge for 307 redirect, got {other:?}"),
        }
    }

    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "Ns1HttpClient must NEVER follow HTTP 307 redirects or replay signed HostPoP to another host"
    );
}

#[tokio::test]
async fn e2e_acme_directory_and_ari_redirects_fail_closed_without_following() {
    let pki = Arc::new(TestPki::new("ca_redirect"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    let sink_hits = Arc::new(AtomicUsize::new(0));
    let sink_hits_clone = Arc::clone(&sink_hits);
    let (sink_addr, _sink_task) =
        spawn_https_server(Arc::clone(&pki.server_tls_config), move |_req| {
            sink_hits_clone.fetch_add(1, Ordering::SeqCst);
            HttpResp::json(200, "OK", &json!({"ok": true}))
        })
        .await;

    let (redir_addr, _redir_task) =
        spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
            let (status, reason) = if req.path.starts_with("/ari/") {
                (302, "Found")
            } else {
                (307, "Temporary Redirect")
            };
            HttpResp::json(status, reason, &json!({"redirect": true}))
                .with_header("Location", format!("https://{sink_addr}{}", req.path))
        })
        .await;

    let ns1 = MockNs1Server::start(
        &pki,
        signer.public_key_bytes(),
        TEST_GRANT_ID,
        Some(TEST_SCOPE_SALT),
        Arc::clone(&now),
    )
    .await;

    let mgr = build_test_manager(
        &pki,
        pki.temp_dir.join("storage"),
        &format!("https://{redir_addr}/directory"),
        None,
        &ns1.base_url,
        signer,
        now,
        LockMode::Auto,
    );

    let err = mgr
        .ensure_certificate("redir--pen.hogmanpens.example")
        .await
        .expect_err("307 redirect on CA directory must fail closed");
    match err {
        AcmeError::Protocol(msg) => {
            assert!(msg.contains("HTTP 307"), "expected HTTP 307, got {msg}");
        }
        other => panic!("expected AcmeError::Protocol on CA directory redirect, got {other:?}"),
    }

    let http = build_test_ca_reqwest_client(&pki);
    let ari_err = fetch_renewal_info(
        &http,
        &format!("https://{redir_addr}/ari"),
        "wP_u.AMr-",
        1_750_000_000,
    )
    .await
    .expect_err("302 redirect on ARI must fail closed");
    match ari_err {
        AcmeError::Protocol(msg) => {
            assert!(msg.contains("HTTP 302"), "expected HTTP 302, got {msg}");
        }
        other => panic!("expected AcmeError::Protocol on ARI redirect, got {other:?}"),
    }

    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "ACME directory and ARI clients must NEVER follow redirects"
    );
}

#[tokio::test]
async fn e2e_oversized_http_response_bodies_fail_closed_without_oom() {
    let pki = Arc::new(TestPki::new("oversized_body"));
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());

    // 1. Server sending Content-Length = 256 KiB + 1 byte (and exact 256 KiB control on /exact).
    let (cl_addr, _cl_task) =
        spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
            match req.path.as_str() {
                "/v1/eab" | "/directory" | "/ari/oversized" => HttpResp {
                    status: 200,
                    reason: "OK",
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: vec![b'x'; MAX_JSON_RESPONSE_BYTES + 1],
                },
                "/v1/check" => HttpResp {
                    status: 500,
                    reason: "Internal Server Error",
                    headers: vec![("Content-Type".into(), "text/plain".into())],
                    body: vec![b'E'; MAX_JSON_RESPONSE_BYTES + 1024],
                },
                "/exact-directory" => {
                    let prefix = br#"{"newNonce":"https://127.0.0.1/n","newAccount":"https://127.0.0.1/a","newOrder":"https://127.0.0.1/o"}"#;
                    let mut body = Vec::with_capacity(MAX_JSON_RESPONSE_BYTES);
                    body.extend_from_slice(prefix);
                    body.resize(MAX_JSON_RESPONSE_BYTES, b' ');
                    HttpResp {
                        status: 200,
                        reason: "OK",
                        headers: vec![("Content-Type".into(), "application/json".into())],
                        body,
                    }
                }
                _ => HttpResp::json(404, "Not Found", &json!({"error": "not found"})),
            }
        })
        .await;

    // 2. Chunked server (NO Content-Length header) attempting to stream 1 MiB (32 x 32 KiB chunks).
    let chunks_sent = Arc::new(AtomicUsize::new(0));
    let (chunked_addr, _chunked_task) = spawn_chunked_https_server(
        Arc::clone(&pki.server_tls_config),
        "200 OK",
        "application/json",
        32 * 1024,
        32,
        Arc::clone(&chunks_sent),
    )
    .await;

    let clock_cl = Arc::clone(&now);
    let ns1_cl = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: format!("https://{cl_addr}"),
        pen_apex: TEST_APEX.to_owned(),
        group_id: TEST_GROUP_ID.to_owned(),
        signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
        grant_id: TEST_GRANT_ID.to_owned(),
        scope_salt: None,
        pen_slug_binding: None,
        admission_voucher: None,
        host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
        custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(move || clock_cl.load(Ordering::SeqCst))),
    })
    .unwrap();

    // Content-Length > 256 KiB fails closed on ns1 POST /v1/eab.
    let eab_err = ns1_cl
        .request_gts_eab_for(None)
        .await
        .expect_err("oversized Content-Length on /v1/eab must fail closed");
    assert!(
        matches!(&eab_err, AcmeError::DnsChallenge(msg) if msg.contains("exceeds maximum allowed")),
        "unexpected error for oversized /v1/eab: {eab_err:?}"
    );

    // Oversized HTTP 500 error body on /v1/check is safely bounded without OOM.
    let check_err = ns1_cl
        .check_txt("_acme-challenge.app--pen.hogmanpens.example")
        .await
        .expect_err("HTTP 500 with oversized body must fail closed cleanly");
    assert!(
        matches!(&check_err, AcmeError::DnsChallenge(msg) if msg.contains("HTTP 500") && msg.contains("exceeds maximum allowed")),
        "unexpected error for oversized 500 body: {check_err:?}"
    );

    // Streaming Transfer-Encoding: chunked (> 256 KiB, no Content-Length) fails closed on ns1 POST /v1/eab.
    let clock_chunked = Arc::clone(&now);
    let ns1_chunked = Ns1HttpClient::new(Ns1ClientConfig {
        base_url: format!("https://{chunked_addr}"),
        pen_apex: TEST_APEX.to_owned(),
        group_id: TEST_GROUP_ID.to_owned(),
        signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
        grant_id: TEST_GRANT_ID.to_owned(),
        scope_salt: None,
        pen_slug_binding: None,
        admission_voucher: None,
        host_signer: signer,
        custom_root_pem: Some(pki.ca_pem.as_bytes().to_vec()),
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(move || clock_chunked.load(Ordering::SeqCst))),
    })
    .unwrap();

    let chunked_eab_err = ns1_chunked
        .request_gts_eab_for(None)
        .await
        .expect_err("chunked body > 256 KiB on /v1/eab must fail closed");
    assert!(
        matches!(&chunked_eab_err, AcmeError::DnsChallenge(msg) if msg.contains("exceeds maximum allowed")),
        "unexpected error for chunked /v1/eab: {chunked_eab_err:?}"
    );

    // Oversized CA directory JSON (both Content-Length and chunked) & ARI JSON fail closed.
    let http = build_test_ca_reqwest_client(&pki);
    let dir_cl_err = fetch_directory_info(&http, &format!("https://{cl_addr}/directory"))
        .await
        .expect_err("oversized CA directory Content-Length must fail closed");
    assert!(matches!(dir_cl_err, AcmeError::Protocol(_)));

    let dir_chunked_err = fetch_directory_info(&http, &format!("https://{chunked_addr}/directory"))
        .await
        .expect_err("oversized chunked CA directory must fail closed");
    assert!(matches!(dir_chunked_err, AcmeError::Protocol(_)));

    let ari_cl_err = fetch_renewal_info(
        &http,
        &format!("https://{cl_addr}/ari"),
        "oversized",
        1_750_000_000,
    )
    .await
    .expect_err("oversized ARI Content-Length must fail closed");
    assert!(matches!(ari_cl_err, AcmeError::Protocol(_)));

    let ari_chunked_err = fetch_renewal_info(
        &http,
        &format!("https://{chunked_addr}/ari"),
        "chunked",
        1_750_000_000,
    )
    .await
    .expect_err("oversized chunked ARI body must fail closed");
    assert!(matches!(ari_chunked_err, AcmeError::Protocol(_)));

    // Control: response at exact 256 KiB limit succeeds.
    let exact_dir = fetch_directory_info(&http, &format!("https://{cl_addr}/exact-directory"))
        .await
        .expect("exact 256 KiB directory JSON must succeed");
    assert_eq!(exact_dir.new_order, "https://127.0.0.1/o");
}

#[tokio::test]
async fn e2e_ari_retry_after_header_clamped_over_https() {
    let pki = Arc::new(TestPki::new("ari_clamp"));
    let (addr, _task) = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
        let retry_header = match req.path.as_str() {
            "/ari/zero" => "0",
            "/ari/short" => "5",
            "/ari/normal" => "3600",
            "/ari/huge" => "999999999",
            _ => "3600",
        };
        HttpResp::json(
            200,
            "OK",
            &json!({
                "suggestedWindow": {
                    "start": "2026-01-01T00:00:00Z",
                    "end": "2026-01-02T00:00:00Z",
                }
            }),
        )
        .with_header("Retry-After", retry_header)
    })
    .await;

    let http = build_test_ca_reqwest_client(&pki);
    let base = format!("https://{addr}/ari");
    let now = 1_750_000_000;

    let r0 = fetch_renewal_info(&http, &base, "zero", now).await.unwrap();
    assert_eq!(r0.retry_after, Duration::from_secs(60));

    let r5 = fetch_renewal_info(&http, &base, "short", now).await.unwrap();
    assert_eq!(r5.retry_after, Duration::from_secs(60));

    let r3600 = fetch_renewal_info(&http, &base, "normal", now).await.unwrap();
    assert_eq!(r3600.retry_after, Duration::from_secs(3600));

    let rhuge = fetch_renewal_info(&http, &base, "huge", now).await.unwrap();
    assert_eq!(rhuge.retry_after, Duration::from_secs(86_400));
}

#[tokio::test]
async fn e2e_ns1_plaintext_http_refused_by_default_and_allowed_with_explicit_opt_in() {
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let now = Arc::new(AtomicI64::new(1_750_000_000));

    // Plaintext loopback HTTP server (no TLS): /v1/check -> 200 OK, /v1/txt -> 307 redirect.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let _srv = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut tcp).await else {
                    return;
                };
                let resp = if req.path == "/v1/check" {
                    HttpResp::json(200, "OK", &json!({"ok": true}))
                } else {
                    HttpResp::json(307, "Temporary Redirect", &json!({}))
                        .with_header("Location", format!("http://{http_addr}/v1/check"))
                };
                let _ = write_http_response(&mut tcp, &resp).await;
            });
        }
    });

    let mk_cfg = || {
        let clock = Arc::clone(&now);
        Ns1ClientConfig {
            base_url: format!("http://{http_addr}"),
            pen_apex: TEST_APEX.to_owned(),
            group_id: TEST_GROUP_ID.to_owned(),
            signer_pubkey: TEST_SIGNER_PUBKEY.to_owned(),
            grant_id: TEST_GRANT_ID.to_owned(),
            scope_salt: None,
            pen_slug_binding: None,
            admission_voucher: None,
            host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
            custom_root_pem: None,
            request_timeout: Duration::from_secs(5),
            clock: Some(Arc::new(move || clock.load(Ordering::SeqCst))),
        }
    };

    // Default Ns1HttpClient::new refuses plaintext http://.
    assert!(matches!(
        Ns1HttpClient::new(mk_cfg()),
        Err(AcmeError::DnsChallenge(_))
    ));

    // Explicit opt-in succeeds against loopback plaintext HTTP...
    let client = Ns1HttpClient::new_with_insecure_http(mk_cfg(), true).unwrap();
    client
        .check_txt("_acme-challenge.app--pen.hogmanpens.example")
        .await
        .unwrap();

    // ...and still disables HTTP redirects!
    let redir_err = client
        .present_txt(
            "_acme-challenge.app--pen.hogmanpens.example",
            "PlaintextRedirectToken0123456789abcdefghijk",
        )
        .await
        .expect_err("307 redirect must fail closed even with allow_insecure_http=true");
    assert!(matches!(redir_err, AcmeError::DnsChallenge(msg) if msg.contains("HTTP 307")));
}
