//! Shared mock `ns1` DNS-01 server, mock ACME v2 CA server (RFC 8555 + EAB + RFC 9773 ARI),
//! and bundled [`MockAcmeStack`] for end-to-end certificate issuance tests.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use rustls::ClientConfig;
use serde_json::{Value, json};
use url::Url;

use crate::ns1::{
    CheckTxtRequest, EabRequest, EabResponse, IssuedCertRequest, TxtRecordRequest,
};
use crate::{HostPoP, Ns1Action, ShareFqdn, compute_chain_pem_digest, verify_host_pop};

use super::http::{MockHttpResp, MockHttpsHandle, decode_jws_payload, spawn_https_server};
use super::pki::TestPki;

fn live_unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs() as i64
}

// ---------------------------------------------------------------------------
// Mock ns1 Server (Strict Ed25519 PoP + Replay Nonce + TXT Store + EAB Mint)
// ---------------------------------------------------------------------------

/// Observable & configurable state for [`MockNs1Server`].
#[derive(Debug)]
pub struct MockNs1State {
    pub expected_group_id: String,
    pub expected_pubkey: [u8; 32],
    pub expected_signer_pubkey: Option<String>,
    pub expected_grant_id: Option<String>,
    pub expected_apex: Option<String>,
    pub now_unix: Option<Arc<AtomicI64>>,
    pub seen_nonces: HashSet<String>,
    pub active_txt: HashMap<String, String>,
    pub seen_grants: Vec<(String, String)>,
    pub present_count: usize,
    pub delete_count: usize,
    pub check_count: usize,
    pub issued_count: usize,
    pub issued_fqdns: Vec<String>,
    pub eab_mint_count: usize,
    pub seen_pen_slug_bindings: Vec<Option<hogman_dag::PenSlugBinding>>,
    pub seen_admission_vouchers: Vec<Option<hogman_dag::SignupAdmissionVoucher>>,
    /// Optional `(retry_after_secs, scope)` injected HTTP 429 response on `POST /v1/txt`.
    pub rate_limit_txt: Option<(Option<u64>, String)>,
}

/// Loopback HTTPS mock `ns1` server enforcing Ed25519 `HostPoP`, single-use replay nonces,
/// optional grant/signer/apex pins, TXT lifecycle, EAB minting, and optional 429 fault injection.
///
/// Aborts its background listener task automatically on [`Drop`].
pub struct MockNs1Server {
    pub base_url: String,
    pub state: Arc<Mutex<MockNs1State>>,
    _handle: MockHttpsHandle,
}

impl fmt::Debug for MockNs1Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockNs1Server")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl MockNs1Server {
    /// Starts a mock `ns1` server verifying `group_id` + `expected_pubkey` and recording all
    /// observed `(grant_id, signer_pubkey)` pairs in `state.seen_grants`.
    ///
    /// Pass `now_unix = None` to validate `HostPoP` timestamps against the live wall clock.
    pub async fn start(
        pki: &TestPki,
        group_id: &str,
        expected_pubkey: [u8; 32],
        now_unix: Option<Arc<AtomicI64>>,
    ) -> Self {
        Self::start_inner(
            pki,
            MockNs1State {
                expected_group_id: group_id.to_owned(),
                expected_pubkey,
                expected_signer_pubkey: None,
                expected_grant_id: None,
                expected_apex: None,
                now_unix,
                seen_nonces: HashSet::new(),
                active_txt: HashMap::new(),
                seen_grants: Vec::new(),
                present_count: 0,
                delete_count: 0,
                check_count: 0,
                issued_count: 0,
                issued_fqdns: Vec::new(),
                eab_mint_count: 0,
                seen_pen_slug_bindings: Vec::new(),
                seen_admission_vouchers: Vec::new(),
                rate_limit_txt: None,
            },
        )
        .await
    }

    /// Starts a mock `ns1` server that additionally pins `expected_signer_pubkey`,
    /// `expected_grant_id`, and `expected_apex`.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_expected_grant(
        pki: &TestPki,
        group_id: &str,
        expected_pubkey: [u8; 32],
        expected_signer_pubkey: &str,
        expected_grant_id: &str,
        expected_apex: &str,
        now_unix: Arc<AtomicI64>,
    ) -> Self {
        Self::start_inner(
            pki,
            MockNs1State {
                expected_group_id: group_id.to_owned(),
                expected_pubkey,
                expected_signer_pubkey: Some(expected_signer_pubkey.to_owned()),
                expected_grant_id: Some(expected_grant_id.to_owned()),
                expected_apex: Some(expected_apex.to_owned()),
                now_unix: Some(now_unix),
                seen_nonces: HashSet::new(),
                active_txt: HashMap::new(),
                seen_grants: Vec::new(),
                present_count: 0,
                delete_count: 0,
                check_count: 0,
                issued_count: 0,
                issued_fqdns: Vec::new(),
                eab_mint_count: 0,
                seen_pen_slug_bindings: Vec::new(),
                seen_admission_vouchers: Vec::new(),
                rate_limit_txt: None,
            },
        )
        .await
    }

    async fn start_inner(pki: &TestPki, initial: MockNs1State) -> Self {
        let state = Arc::new(Mutex::new(initial));
        let st_clone = Arc::clone(&state);

        let handle = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
            let mut st = st_clone.lock().expect("mock ns1 mutex poisoned");
            let now = st
                .now_unix
                .as_ref()
                .map_or_else(live_unix_now_secs, |c| c.load(Ordering::SeqCst));

            match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/v1/txt") => {
                    let body: TxtRecordRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return MockHttpResp::json(
                                400,
                                "Bad Request",
                                &json!({"error": e.to_string()}),
                            );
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
                        return MockHttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    if let Some((retry_after_secs, ref scope)) = st.rate_limit_txt {
                        let mut resp = MockHttpResp::json(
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
                    MockHttpResp::json(201, "Created", &json!({"ok": true}))
                }
                ("DELETE", "/v1/txt") => {
                    let body: TxtRecordRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return MockHttpResp::json(
                                400,
                                "Bad Request",
                                &json!({"error": e.to_string()}),
                            );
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
                        return MockHttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.active_txt.remove(&body.fqdn);
                    st.delete_count += 1;
                    MockHttpResp::json(204, "No Content", &json!({}))
                }
                ("POST", "/v1/check") => {
                    let body: CheckTxtRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return MockHttpResp::json(
                                400,
                                "Bad Request",
                                &json!({"error": e.to_string()}),
                            );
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
                        return MockHttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.check_count += 1;
                    MockHttpResp::json(200, "OK", &json!({"ok": true}))
                }
                ("POST", "/v1/issued") => {
                    let body: IssuedCertRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return MockHttpResp::json(
                                400,
                                "Bad Request",
                                &json!({"error": e.to_string()}),
                            );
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
                        return MockHttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.issued_count += 1;
                    st.issued_fqdns.push(body.fqdn);
                    MockHttpResp::json(200, "OK", &json!({"ok": true}))
                }
                ("POST", "/v1/eab") => {
                    let body: EabRequest = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => {
                            return MockHttpResp::json(
                                400,
                                "Bad Request",
                                &json!({"error": e.to_string()}),
                            );
                        }
                    };
                    let fqdn = body.fqdn.as_deref().unwrap_or("");
                    if let Err(e) =
                        verify_pop_and_nonce(&mut st, &body.auth, Ns1Action::MintEab, fqdn, "", now)
                    {
                        return MockHttpResp::json(403, "Forbidden", &json!({"error": e}));
                    }
                    st.eab_mint_count += 1;
                    let resp = EabResponse {
                        kid: format!("gts-eab-kid-{}", st.eab_mint_count),
                        hmac_b64url: BASE64URL_NOPAD.encode(b"super-secret-gts-hmac-key-32bytes"),
                        contact: "mailto:acme-ops@example.com".to_owned(),
                    };
                    MockHttpResp::json(
                        201,
                        "Created",
                        &serde_json::to_value(resp).expect("serialize EabResponse"),
                    )
                }
                _ => MockHttpResp::json(404, "Not Found", &json!({"error": "not found"})),
            }
        })
        .await;

        Self {
            base_url: format!("https://{}", handle.addr),
            state,
            _handle: handle,
        }
    }

    /// Returns the parsed `https://127.0.0.1:<port>` base [`Url`].
    pub fn url(&self) -> Url {
        Url::parse(&self.base_url).expect("valid mock ns1 URL")
    }

    /// Returns `true` iff `challenge_fqdn` currently has an active TXT record in memory.
    pub fn has_txt(&self, challenge_fqdn: &str) -> bool {
        self.state
            .lock()
            .expect("mock ns1 mutex poisoned")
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
    let pubkey = verify_host_pop(auth, action, fqdn, value, now_unix).map_err(|e| e.to_string())?;
    if pubkey != st.expected_pubkey {
        return Err("unexpected host_pubkey".into());
    }
    if auth.group_id != st.expected_group_id {
        return Err("unexpected group_id".into());
    }
    if let Some(ref expected_signer) = st.expected_signer_pubkey
        && auth.signer_pubkey != *expected_signer
    {
        return Err("unexpected signer_pubkey".into());
    }
    if let Some(ref expected_grant) = st.expected_grant_id
        && auth.grant_id != *expected_grant
    {
        return Err("unexpected grant_id".into());
    }
    if let Some(ref expected_apex) = st.expected_apex
        && !fqdn.is_empty()
    {
        ShareFqdn::parse_challenge_fqdn(fqdn, expected_apex).map_err(|e| e.to_string())?;
    }
    if !st.seen_nonces.insert(auth.nonce.clone()) {
        return Err("replayed single-use nonce".into());
    }
    st.seen_grants
        .push((auth.grant_id.clone(), auth.signer_pubkey.clone()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Mock ACME v2 Server (RFC 8555 + EAB + RFC 9773 ARI)
// ---------------------------------------------------------------------------

/// Configurable fault-injection behavior for [`MockAcmeServer`].
#[derive(Debug, Clone)]
pub enum AcmeOrderBehavior {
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
    IssueMaliciousWildcardCert {
        apex: String,
    },
}

#[derive(Debug)]
struct MockOrderRecord {
    fqdn: String,
    status: String,
    authz_status: String,
    chall_error: Option<Value>,
    replaces: Option<String>,
    cert_pem: Option<String>,
}

/// Observable & configurable state for [`MockAcmeServer`].
#[derive(Debug)]
pub struct MockAcmeState {
    pub base_url: String,
    pub supports_ari: bool,
    pub require_eab: bool,
    pub behavior: AcmeOrderBehavior,
    pub directory_requests: usize,
    pub account_count: usize,
    pub order_count: usize,
    pub account_contacts: Vec<Vec<String>>,
    pub new_order_replaces_seen: Vec<Option<String>>,
    pub ari_queries: Vec<String>,
    pub ari_window_start: String,
    pub ari_window_end: String,
    pub issued_sans: Vec<String>,
    pub txt_seen_at_validation: Vec<String>,
    pub txt_present_at_validation: bool,
    pub next_order_id: usize,
    pub next_serial: u64,
    orders: HashMap<usize, MockOrderRecord>,
    ns1_state: Option<Arc<Mutex<MockNs1State>>>,
}

/// Loopback HTTPS mock ACME v2 server supporting RFC 8555 orders, EAB enforcement, RFC 9773 ARI,
/// DNS-01 TXT presence observation, and fault injection via [`AcmeOrderBehavior`].
///
/// Aborts its background listener task automatically on [`Drop`].
pub struct MockAcmeServer {
    pub directory_url: String,
    pub state: Arc<Mutex<MockAcmeState>>,
    _handle: MockHttpsHandle,
}

impl fmt::Debug for MockAcmeServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockAcmeServer")
            .field("directory_url", &self.directory_url)
            .finish_non_exhaustive()
    }
}

impl MockAcmeServer {
    /// Starts a loopback HTTPS mock ACME v2 server backed by `pki`.
    pub async fn start(
        pki: Arc<TestPki>,
        supports_ari: bool,
        require_eab: bool,
        ns1_state: Option<Arc<Mutex<MockNs1State>>>,
    ) -> Self {
        let state = Arc::new(Mutex::new(MockAcmeState {
            base_url: String::new(),
            supports_ari,
            require_eab,
            behavior: AcmeOrderBehavior::Normal,
            directory_requests: 0,
            account_count: 0,
            order_count: 0,
            account_contacts: Vec::new(),
            new_order_replaces_seen: Vec::new(),
            ari_queries: Vec::new(),
            ari_window_start: "2020-01-01T00:00:00Z".to_owned(),
            ari_window_end: "2020-01-02T00:00:00Z".to_owned(),
            issued_sans: Vec::new(),
            txt_seen_at_validation: Vec::new(),
            txt_present_at_validation: false,
            next_order_id: 1,
            next_serial: 1000,
            orders: HashMap::new(),
            ns1_state,
        }));

        let nonce_counter = Arc::new(AtomicUsize::new(1));
        let st_clone = Arc::clone(&state);
        let pki_clone = Arc::clone(&pki);

        let handle = spawn_https_server(Arc::clone(&pki.server_tls_config), move |req| {
            let nonce = format!("nonce-{}", nonce_counter.fetch_add(1, Ordering::SeqCst));
            let mut st = st_clone.lock().expect("mock acme mutex poisoned");
            let base = st.base_url.clone();

            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/directory") => {
                    st.directory_requests += 1;
                    let mut doc = json!({
                        "newNonce": format!("{base}/new-nonce"),
                        "newAccount": format!("{base}/new-account"),
                        "newOrder": format!("{base}/new-order"),
                    });
                    if st.supports_ari {
                        doc["renewalInfo"] = json!(format!("{base}/ari"));
                    }
                    MockHttpResp::json(200, "OK", &doc)
                }
                ("HEAD", "/new-nonce") => MockHttpResp {
                    status: 200,
                    reason: "OK",
                    headers: vec![("Replay-Nonce".into(), nonce)],
                    body: Vec::new(),
                },
                ("POST", "/new-account") => {
                    let payload = decode_jws_payload(&req.body);
                    if st.require_eab {
                        if payload.get("externalAccountBinding").is_none() {
                            return MockHttpResp::problem(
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
                            return MockHttpResp::problem(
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
                    MockHttpResp::json(201, "Created", &json!({"status": "valid"}))
                        .with_header("Location", acct_url)
                        .with_header("Replay-Nonce", nonce)
                }
                ("POST", "/new-order") => {
                    st.order_count += 1;
                    let payload = decode_jws_payload(&req.body);
                    let replaces = payload
                        .get("replaces")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    st.new_order_replaces_seen.push(replaces.clone());

                    match st.behavior.clone() {
                        AcmeOrderBehavior::FailNewOrder { status, ty, detail } => {
                            let reason = match status {
                                429 => "Too Many Requests",
                                503 => "Service Unavailable",
                                400 => "Bad Request",
                                403 => "Forbidden",
                                409 => "Conflict",
                                _ => "Error",
                            };
                            return MockHttpResp::problem(status, reason, ty, detail)
                                .with_header("Replay-Nonce", nonce);
                        }
                        AcmeOrderBehavior::RejectReplacesOnce { status, ty }
                            if replaces.is_some() =>
                        {
                            let reason = if status == 409 {
                                "Conflict"
                            } else if status == 403 {
                                "Forbidden"
                            } else {
                                "Bad Request"
                            };
                            return MockHttpResp::problem(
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
                        .expect("order identifier value")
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
                    MockHttpResp::json(201, "Created", &body)
                        .with_header("Location", format!("{base}/order/{oid}"))
                        .with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/authz/") => {
                    let oid: usize = p.trim_start_matches("/authz/").parse().expect("authz oid");
                    let ord = st.orders.get(&oid).expect("order exists for authz");
                    let mut chall = json!({
                        "type": "dns-01",
                        "url": format!("{base}/chall/{oid}"),
                        "status": if ord.authz_status == "invalid" { "invalid" } else { "pending" },
                        "token": format!("tok-order-{oid}-abcdef0123456789"),
                    });
                    if let Some(err) = &ord.chall_error {
                        chall["error"] = err.clone();
                    }
                    MockHttpResp::json(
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
                    let oid: usize = p.trim_start_matches("/chall/").parse().expect("chall oid");
                    let fqdn = st
                        .orders
                        .get(&oid)
                        .expect("order exists for chall")
                        .fqdn
                        .clone();
                    let expected_challenge_name = format!("_acme-challenge.{fqdn}");

                    let txt_present = st.ns1_state.as_ref().is_some_and(|ns1| {
                        ns1.lock()
                            .expect("mock ns1 mutex poisoned")
                            .active_txt
                            .contains_key(&expected_challenge_name)
                    });
                    if st.ns1_state.is_some() {
                        st.txt_present_at_validation = txt_present;
                        if txt_present {
                            st.txt_seen_at_validation.push(expected_challenge_name);
                        }
                    }

                    let behavior = st.behavior.clone();
                    let ord = st.orders.get_mut(&oid).expect("order exists for chall mut");
                    if matches!(behavior, AcmeOrderBehavior::FailChallengeDns) {
                        ord.status = "invalid".into();
                        ord.authz_status = "invalid".into();
                        ord.chall_error = Some(json!({
                            "type": "urn:ietf:params:acme:error:dns",
                            "detail": "DNS problem: NXDOMAIN looking up TXT",
                            "status": 400
                        }));
                        MockHttpResp::json(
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
                        MockHttpResp::json(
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
                    let oid: usize = p.trim_start_matches("/order/").parse().expect("order oid");
                    let ord = st.orders.get(&oid).expect("order exists");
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
                    MockHttpResp::json(200, "OK", &body).with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/finalize/") => {
                    let oid: usize = p
                        .trim_start_matches("/finalize/")
                        .parse()
                        .expect("finalize oid");
                    let payload = decode_jws_payload(&req.body);
                    let csr_b64 = payload["csr"].as_str().expect("CSR base64url");
                    let csr_der = BASE64URL_NOPAD
                        .decode(csr_b64.as_bytes())
                        .expect("decode CSR base64url");

                    let serial = st.next_serial;
                    st.next_serial += 1;
                    let behavior = st.behavior.clone();
                    let cert_pem = match behavior {
                        AcmeOrderBehavior::IssueMaliciousWildcardCert { apex } => {
                            pki_clone.issue_leaf_pem(vec![format!("*.{apex}")], serial)
                        }
                        _ => {
                            let csr_info = crate::x509::parse_csr_sans(&csr_der)
                                .expect("parse CSR SANs on finalize");
                            st.issued_sans.extend(csr_info.dns_sans);
                            pki_clone.issue_leaf_from_csr_pem(&csr_der, serial)
                        }
                    };

                    let ord = st.orders.get_mut(&oid).expect("order exists on finalize");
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
                    MockHttpResp::json(200, "OK", &body).with_header("Replay-Nonce", nonce)
                }
                ("POST", p) if p.starts_with("/cert/") => {
                    let oid: usize = p.trim_start_matches("/cert/").parse().expect("cert oid");
                    let pem = st
                        .orders
                        .get(&oid)
                        .expect("order exists on cert")
                        .cert_pem
                        .clone()
                        .expect("cert PEM finalized");
                    MockHttpResp {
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
                ("GET", p) if p.starts_with("/ari/") => {
                    let cert_id = p.trim_start_matches("/ari/").to_owned();
                    st.ari_queries.push(cert_id);
                    MockHttpResp::json(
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
                _ => MockHttpResp::problem(
                    404,
                    "Not Found",
                    "urn:ietf:params:acme:error:malformed",
                    "unknown endpoint",
                ),
            }
        })
        .await;

        let base_url = format!("https://{}", handle.addr);
        state
            .lock()
            .expect("mock acme mutex poisoned")
            .base_url
            .clone_from(&base_url);

        Self {
            directory_url: format!("{base_url}/directory"),
            state,
            _handle: handle,
        }
    }

    /// Returns the parsed `https://127.0.0.1:<port>/directory` [`Url`].
    pub fn url(&self) -> Url {
        Url::parse(&self.directory_url).expect("valid mock ACME directory URL")
    }

    /// Updates the active fault-injection [`AcmeOrderBehavior`].
    pub fn set_behavior(&self, behavior: AcmeOrderBehavior) {
        self.state.lock().expect("mock acme mutex poisoned").behavior = behavior;
    }
}

// ---------------------------------------------------------------------------
// Bundled MockAcmeStack (TestPki + MockNs1Server + MockAcmeServer LE + opt GTS)
// ---------------------------------------------------------------------------

/// Self-contained local HTTPS ACME test stack pairing [`TestPki`], [`MockNs1Server`], primary
/// Let's Encrypt [`MockAcmeServer`], and optional fallback GTS [`MockAcmeServer`].
///
/// Dropping [`MockAcmeStack`] aborts all background HTTPS servers and removes the temp PKI dir.
#[derive(Debug)]
pub struct MockAcmeStack {
    pub pki: Arc<TestPki>,
    pub ns1: MockNs1Server,
    pub le: MockAcmeServer,
    pub gts: Option<MockAcmeServer>,
}

impl MockAcmeStack {
    /// Starts a stack with dynamic grant recording on `ns1`, an ARI-enabled LE mock CA, and an
    /// optional EAB-requiring GTS fallback CA.
    pub async fn start(
        name: &str,
        group_id: &str,
        host_pubkey: [u8; 32],
        now_unix: Option<Arc<AtomicI64>>,
        with_gts: bool,
    ) -> Self {
        let pki = Arc::new(TestPki::new(name));
        let ns1 = MockNs1Server::start(&pki, group_id, host_pubkey, now_unix).await;
        let le =
            MockAcmeServer::start(Arc::clone(&pki), true, false, Some(Arc::clone(&ns1.state)))
                .await;
        let gts = if with_gts {
            Some(
                MockAcmeServer::start(Arc::clone(&pki), false, true, Some(Arc::clone(&ns1.state)))
                    .await,
            )
        } else {
            None
        };
        Self { pki, ns1, le, gts }
    }

    /// Starts a stack whose `ns1` server additionally enforces `expected_signer_pubkey`,
    /// `expected_grant_id`, and `expected_apex`, with explicit LE/GTS ARI toggles.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_expected_grant(
        name: &str,
        group_id: &str,
        host_pubkey: [u8; 32],
        expected_signer_pubkey: &str,
        expected_grant_id: &str,
        expected_apex: &str,
        now_unix: Arc<AtomicI64>,
        le_supports_ari: bool,
        gts_supports_ari: Option<bool>,
    ) -> Self {
        let pki = Arc::new(TestPki::new(name));
        let ns1 = MockNs1Server::start_with_expected_grant(
            &pki,
            group_id,
            host_pubkey,
            expected_signer_pubkey,
            expected_grant_id,
            expected_apex,
            now_unix,
        )
        .await;
        let le = MockAcmeServer::start(
            Arc::clone(&pki),
            le_supports_ari,
            false,
            Some(Arc::clone(&ns1.state)),
        )
        .await;
        let gts = match gts_supports_ari {
            Some(ari) => Some(
                MockAcmeServer::start(Arc::clone(&pki), ari, true, Some(Arc::clone(&ns1.state)))
                    .await,
            ),
            None => None,
        };
        Self { pki, ns1, le, gts }
    }

    /// Returns a `rustls::ClientConfig` trusting this stack's root CA.
    pub fn client_tls_config(&self) -> Arc<ClientConfig> {
        self.pki.client_tls_config()
    }

    /// Returns the filesystem path to this stack's root CA PEM file.
    pub fn ca_pem_path(&self) -> &Path {
        &self.pki.ca_pem_path
    }

    /// Returns this stack's root CA PEM string.
    pub fn ca_pem(&self) -> &str {
        &self.pki.ca_pem
    }

    /// Returns the primary (Let's Encrypt) mock directory URL.
    pub fn le_directory_url(&self) -> &str {
        &self.le.directory_url
    }

    /// Returns the optional fallback (GTS) mock directory URL.
    pub fn gts_directory_url(&self) -> Option<&str> {
        self.gts.as_ref().map(|g| g.directory_url.as_str())
    }

    /// Returns the mock `ns1` base HTTPS URL.
    pub fn ns1_base_url(&self) -> &str {
        &self.ns1.base_url
    }
}
