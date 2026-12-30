//! End-to-end integration tests for Step 2B:
//! - Opt-in `<state_dir>/api/api.sock` HTTP/1.1 + JSON/SSE server (`developer_api.json`),
//!   permissions (`0700` dir / `0600` socket), `DialGuard` exclusion, all 10 v1 endpoints,
//!   `413 Payload Too Large` on oversize/non-empty bodies, `409 Conflict` on duplicate slugs,
//!   empty `allowed_pens` fail-closed, `SecretDrop` metadata-only, `"pin": true` rejection,
//!   Owner routes unreachable, `directory_updated` and `pen_revoked` closing `/v1/events`,
//!   and per-item poison-pill isolation.
//! - Daemon offline startup & SSE-reconnect PO Box drain emitting metadata-only events to
//!   `<state_dir>/ipc.sock` `events` (and slow-reader lag disconnect + single-pen `PenRevoked`
//!   auto-close).
//! - Real `hogman` binary E2E for `hogman status --json` (`dir_seq`/`directory_etag`),
//!   `hogman share list --json` (`cert_ready`), `hogman msg --peer ... --app ... '<json>'`,
//!   `hogman inbox --watch --json` (daemon-only with `api.sock` disabled, single-line NDJSON,
//!   `--from-start`/`--app`, SSE-reconnect live delivery), `hogman inbox --shouts --json`,
//!   and `hogman inbox delete --sender <64-hex> <msg_id>`.

#![forbid(unsafe_code)]
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;

use hogman_cli::daemon::{
    DAEMON_EVENT_BUS_CAPACITY, DaemonConfig, DaemonEvent, DaemonRuntime, EventsConsumer,
    default_api_socket_dir, default_api_socket_path, default_ipc_socket_path,
    developer_api_config_path, subscribe_events_via_daemon_ipc,
};
use hogman_cli::ops::{
    CERT_STATUS_FILE_VERSION, CertStatusFile, ShareCertStatus, default_cert_status_path,
    default_shares_file_path, load_master_seed_readonly, load_owner_secret_key,
    load_verified_pen_gmk, store_device_hybrid_kem,
};
use hogman_cli::registry_client::RegistryClient;
use hogman_cli::state::{
    AgentResultEnvelope, ClientStore, InboxEntry, InboxKind, open_device_keychains, PenClientRecord,
    PoboxReplayCache, append_inbox_entries, list_agent_results, list_inbox_entries,
    store_agent_result, store_sealed_secret,
};
use hogman_dag::pobox::{
    MailBody, MailScope, POBOX_VERSION, SignedMailPayload, seal_direct_mail,
};
use hogman_dag::{
    AddDeviceOp, CanonicalCbor, Ed25519PublicKey, Ed25519Signature, GroupId, HybridKemKeyPair,
    LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry,
    WrapAlg, derive_pen_transport_key, sign_device_pop, wrap_gmk,
};

use common::mock_registry::MockRegistry;

const TEST_APEX: &str = "p.step2test.example";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 4];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_secs() as i64
}

fn hogman_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hogman")
}

async fn run_hogman(state_dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", state_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("spawn hogman binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn run_hogman_json(state_dir: &Path, args: &[&str]) -> serde_json::Value {
    let (ok, stdout, stderr) = run_hogman(state_dir, args).await;
    assert!(
        ok,
        "hogman {args:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON from hogman {args:?}: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}

fn write_private_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Sends one HTTP/1.1 request over the Unix socket `sock_path` and returns `(status, body_bytes)`.
async fn unix_http_request(
    sock_path: &Path,
    method: Method,
    uri: &str,
    body: Bytes,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Bytes) {
    let stream = UnixStream::connect(sock_path)
        .await
        .expect("connect api.sock");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("http1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost");
    for (k, v) in extra_headers {
        req_builder = req_builder.header(*k, *v);
    }
    let req = req_builder
        .body(Full::new(body))
        .expect("build HTTP request");
    let resp = sender.send_request(req).await.expect("send HTTP request");
    let status = resp.status();
    let collected = resp
        .into_body()
        .collect()
        .await
        .expect("collect HTTP response body")
        .to_bytes();
    conn_task.abort();
    (status, collected)
}

/// Enrolls a second member device (`member_dir`) directly onto `MockRegistry` from `owner_dir`.
async fn enroll_member_device(
    owner_dir: &Path,
    member_dir: &Path,
    pen_slug: &str,
    reg_url: &url::Url,
    handle: &str,
    device_name: &str,
) -> (GroupId, Ed25519PublicKey) {
    std::fs::create_dir_all(member_dir).unwrap();
    std::fs::set_permissions(member_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut owner_store = ClientStore::open(owner_dir.to_path_buf()).unwrap();
    let owner_kc = open_device_keychains(owner_dir).unwrap();
    let owner_rec = owner_store.find_by_slug(pen_slug).unwrap().clone();
    let gid = owner_rec.group_id;
    let sk_owner = load_owner_secret_key(&owner_kc, gid).unwrap();
    let mut state = owner_store
        .load_pen_authority_log(&gid)
        .unwrap()
        .expect("owner authority log");
    let gmk = load_verified_pen_gmk(&owner_kc, &state).unwrap();

    let mem_kc = open_device_keychains(member_dir).unwrap();
    let mem_seed = hogman_cli::ops::load_or_init_master_seed(&mem_kc).unwrap();
    let mem_sk = derive_pen_transport_key(&mem_seed, &gid);
    let mem_pk = mem_sk.public_key();
    let mem_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&mem_kc, gid, &mem_kem).unwrap();
    let mem_ek = mem_kem.public_key().unwrap();

    let add = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: mem_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: mem_ek.clone(),
            device_pop: sign_device_pop(&mem_sk, &gid, &mem_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(
                &gmk,
                &mem_ek,
                &gid,
                state.owner_epoch(),
                state.gmk_epoch(),
                &mem_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add.clone(), None).unwrap();

    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    reg_client
        .append_entry(&sk_owner, &gid, &add, None, &[])
        .await
        .unwrap();

    let mut dir = owner_rec.directory.clone().unwrap();
    let member_id = common::member_id_for_test_directory(&dir, handle);
    dir.members.insert(
        mem_pk,
        MemberProfile {
            handle: handle.to_owned(),
            device_name: device_name.to_owned(),
            member_id,
        },
    );
    let dir_seq = owner_rec.directory_seq + 1;
    let signed_dir = SignedDirectorySnapshot::sign(
        &sk_owner,
        gid,
        state.owner_epoch(),
        state.gmk_epoch(),
        dir_seq,
        &gmk,
        &dir,
    )
    .unwrap();
    reg_client
        .put_directory(&gid, &sk_owner, &signed_dir.to_canonical_cbor().unwrap())
        .await
        .unwrap();

    owner_store.save_pen_authority_log(&state).unwrap();
    owner_store
        .mutate_pen_atomic(&gid, |r| {
            r.record_verified_authority_head(&state);
            r.directory = Some(dir.clone());
            r.directory_seq = dir_seq;
            Ok(())
        })
        .unwrap();

    let mut mem_store = ClientStore::open(member_dir.to_path_buf()).unwrap();
    let mut mem_rec = PenClientRecord::new_joined_pin(
        gid,
        owner_rec.genesis_hash,
        sk_owner.public_key(),
        mem_pk,
    );
    mem_rec.registry_url = reg_url.clone();
    mem_rec.pen_slug = pen_slug.to_owned();
    mem_rec.pen_apex = owner_rec.pen_apex.clone();
    mem_store.upsert_pen(mem_rec).unwrap();

    // Sync member once so Bob holds GMK, verified authority log, and directory.
    let (ok, stdout, stderr) = run_hogman(
        member_dir,
        &["--allow-insecure-http", "sync", "--pen", pen_slug],
    )
    .await;
    assert!(ok, "member sync failed:\n{stdout}\n{stderr}");

    (gid, mem_pk)
}

#[tokio::test]
async fn api_sock_all_v1_endpoints_bounds_security_and_owner_isolation() {
    hogman_net::ensure_crypto_provider();
    let reg = MockRegistry::start().await;
    let work = TempDirGuard::new("api-v1");
    let alice_dir = work.path().join("alice");
    let bob_dir = work.path().join("bob");
    std::fs::create_dir_all(&alice_dir).unwrap();
    std::fs::set_permissions(&alice_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Initialize pen "dev-lab" on MockRegistry as Alice (host+owner).
    let reg_url_str = reg.url_str();
    let init_json = run_hogman_json(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "dev-lab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "alice-box",
            "--registry",
            &reg_url_str,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let _ = init_json;

    // 2. Enroll Bob so we have a second active member + device.
    let (gid, bob_pk) = enroll_member_device(
        &alice_dir,
        &bob_dir,
        "dev-lab",
        reg.public_url(),
        "bob",
        "bob-laptop",
    )
    .await;

    // 3. Publish a local web share and write a validated `0600` `cert_status.json` marking it Ready.
    let (share_ok, share_out, share_err) = run_hogman(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "share",
            "hello",
            "http://127.0.0.1:8080",
            "--pen",
            "dev-lab",
            "--no-wait",
        ],
    )
    .await;
    assert!(share_ok, "hogman share failed:\n{share_out}\n{share_err}");

    let expected_fqdn = format!("hello--dev-lab.{TEST_APEX}");
    let cert_status_path =
        default_cert_status_path(&default_shares_file_path(&alice_dir, &gid));
    let mut cert_shares = BTreeMap::new();
    cert_shares.insert(
        expected_fqdn.clone(),
        ShareCertStatus::Ready {
            issued_at_unix: unix_now_secs() - 60,
        },
    );
    let cert_file = CertStatusFile {
        version: CERT_STATUS_FILE_VERSION,
        shares: cert_shares,
    };
    write_private_file(
        &cert_status_path,
        &serde_json::to_vec_pretty(&cert_file).unwrap(),
    );

    // 4. Verify `hogman status --json` exposes `group_id`, `this_peer_id`, `dir_seq`, and
    //    `directory_etag`, and `hogman share list --json` exposes `cert_ready: true` and
    //    `local_owned: true`.
    let expected_alice_pk = ClientStore::open_readonly(alice_dir.clone())
        .unwrap()
        .get_pen(&gid)
        .unwrap()
        .device_pubkey;
    let status_json = run_hogman_json(&alice_dir, &["--json", "status"]).await;
    let pen_status = &status_json["pens"][0];
    assert_eq!(pen_status["pen_slug"], "dev-lab");
    let status_gid = pen_status["group_id"]
        .as_str()
        .expect("group_id in status --json");
    assert_eq!(status_gid.len(), 64);
    assert_eq!(status_gid, gid.to_hex());
    let status_this_peer_id = pen_status["this_peer_id"]
        .as_str()
        .expect("this_peer_id in status --json");
    assert_eq!(status_this_peer_id.len(), 64);
    assert_eq!(status_this_peer_id, expected_alice_pk.to_hex());
    let dir_seq = pen_status["dir_seq"].as_u64().expect("dir_seq in status --json");
    assert!(dir_seq >= 1);
    assert_eq!(
        pen_status["directory_etag"].as_str(),
        Some(format!("1:1:{dir_seq}").as_str())
    );

    let share_list_json = run_hogman_json(
        &alice_dir,
        &["--json", "share", "list", "--pen", "dev-lab"],
    )
    .await;
    let listed_share = &share_list_json["shares"][0];
    assert_eq!(listed_share["share_slug"], "hello");
    assert_eq!(listed_share["cert_ready"], true);
    assert_eq!(listed_share["local_owned"], true);

    // 5. Seed local inbox with:
    //    - 1 DirectText DM
    //    - 2 Shouts (#1 regular, #2 pinned)
    //    - 1 valid AgentResult (`app: "bot/v1"`)
    //    - 1 poison-pill corrupt non-CBOR AgentResult
    //    - 1 poison-pill deep-JSON (> 32) AgentResult
    //    - 1 sealed SecretDrop containing a canary secret (MUST stay metadata-only!)
    let alice_store = ClientStore::open(alice_dir.clone()).unwrap();
    let alice_rec = alice_store.get_pen(&gid).unwrap().clone();
    let alice_pk = alice_rec.device_pubkey;
    let now = unix_now_secs();

    append_inbox_entries(
        &alice_store,
        &gid,
        &[
            InboxEntry {
                kind: InboxKind::DirectText,
                sender_pubkey_hex: bob_pk.to_hex(),
                msg_id_hex: "01".repeat(16),
                sent_at_unix: now - 50,
                received_at_unix: now - 50,
                shout_seq: None,
                body_text: "hello from bob".to_owned(),
            },
            InboxEntry {
                kind: InboxKind::Shout,
                sender_pubkey_hex: bob_pk.to_hex(),
                msg_id_hex: "02".repeat(16),
                sent_at_unix: now - 40,
                received_at_unix: now - 40,
                shout_seq: Some(1),
                body_text: "shout one".to_owned(),
            },
            InboxEntry {
                kind: InboxKind::PinnedShout,
                sender_pubkey_hex: alice_pk.to_hex(),
                msg_id_hex: "03".repeat(16),
                sent_at_unix: now - 30,
                received_at_unix: now - 30,
                shout_seq: Some(2),
                body_text: "shout two pinned".to_owned(),
            },
        ],
    )
    .unwrap();

    let good_ar_id = [0x11u8; 16];
    let good_ar_cbor = AgentResultEnvelope::new(
        "bot/v1",
        "application/json",
        br#"{"task":"build","ok":true}"#.to_vec(),
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &good_ar_id,
        now - 20,
        now - 20,
        &good_ar_cbor,
    )
    .unwrap();

    let bad_cbor_id = [0x22u8; 16];
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &bad_cbor_id,
        now - 15,
        now - 15,
        b"not-valid-cbor-poison-pill",
    )
    .unwrap();

    let deep_ar_id = [0x33u8; 16];
    let deep_json = format!("{}0{}", "[".repeat(40), "]".repeat(40));
    let deep_ar_cbor = AgentResultEnvelope::new("bot/v1", "application/json", deep_json.into_bytes())
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &deep_ar_id,
        now - 10,
        now - 10,
        &deep_ar_cbor,
    )
    .unwrap();

    // Seal a real SecretDrop envelope with a recognizable canary string.
    let alice_kc = open_device_keychains(&alice_dir).unwrap();
    let alice_kem = hogman_cli::ops::load_device_hybrid_kem(&alice_kc, gid).unwrap();
    let bob_kc = open_device_keychains(&bob_dir).unwrap();
    let bob_seed = load_master_seed_readonly(&bob_kc).unwrap();
    let bob_sk = derive_pen_transport_key(&bob_seed, &gid);
    let secret_msg_id = [0x44u8; 16];
    let mut secret_payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: gid,
        msg_id: secret_msg_id,
        sent_at_unix: now - 5,
        sender_pubkey: bob_pk,
        scope: MailScope::Direct {
            recipient_device_pubkey: alice_pk,
        },
        body: MailBody::SecretDrop(b"SUPER_SECRET_CANARY_DO_NOT_LEAK".to_vec()),
        sig: Ed25519Signature([0u8; 64]),
    };
    secret_payload.sign(&bob_sk).unwrap();
    let sealed_env = seal_direct_mail(&alice_kem.public_key().unwrap(), &secret_payload)
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
    store_sealed_secret(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &secret_msg_id,
        &sealed_env,
        now + 86_400 * 7,
    )
    .unwrap();
    drop(alice_store);

    // 6. Enable opt-in `developer_api.json` (`0600`) scoped strictly to `["dev-lab"]` and start daemon.
    write_private_file(
        &developer_api_config_path(&alice_dir),
        br#"{"enabled": true, "allowed_pens": ["dev-lab"]}"#,
    );

    let mut cfg = DaemonConfig::new(alice_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.socket_path = Some(alice_dir.join("daemon.sock"));
    cfg.ipc_socket_path = Some(default_ipc_socket_path(&alice_dir));
    cfg.sync_interval = Duration::from_secs(30);

    let daemon = DaemonRuntime::start(cfg).await.expect("start alice daemon");
    assert!(daemon.is_api_server_running().await);

    // Verify `<state_dir>/api` is 0700, `<state_dir>/api/api.sock` is 0600, and DialGuard blocks it!
    let api_dir = default_api_socket_dir(&alice_dir);
    let api_sock = default_api_socket_path(&alice_dir);
    assert_eq!(
        std::fs::symlink_metadata(&api_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(&api_sock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        daemon.dial_guard().check_unix_socket_path(&api_sock).is_err(),
        "DialGuard MUST forbid dialing api.sock"
    );

    // 7. Test GET /v1/status
    let (st, body) = unix_http_request(&api_sock, Method::GET, "/v1/status", Bytes::new(), &[]).await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["healthy"], true);
    assert_eq!(v["allowed_active_pens"], 1);
    assert_eq!(v["pens"][0]["pen_slug"], "dev-lab");
    assert_eq!(v["pens"][0]["proxy_up"], true);

    // 8. Test GET /v1/pens
    let (st, body) = unix_http_request(&api_sock, Method::GET, "/v1/pens", Bytes::new(), &[]).await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["pens"].as_array().unwrap().len(), 1);
    assert_eq!(v["pens"][0]["pen_slug"], "dev-lab");
    assert_eq!(v["pens"][0]["group_id"], gid.to_hex());
    assert_eq!(v["pens"][0]["role"], "owner");
    assert_eq!(v["pens"][0]["is_host"], true);
    assert_eq!(v["pens"][0]["dir_seq"], dir_seq);
    assert_eq!(v["pens"][0]["directory_etag"], format!("1:1:{dir_seq}"));
    assert!(v["pens"][0]["proxy_url"].as_str().unwrap().starts_with("http://127.0.0.1:"));
    assert!(v["pens"][0]["unread_count"].as_u64().unwrap() >= 6);

    // 9. Test GET /v1/pens/dev-lab/members
    let (st, body) =
        unix_http_request(&api_sock, Method::GET, "/v1/pens/dev-lab/members", Bytes::new(), &[])
            .await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["owner_epoch"], 1);
    assert_eq!(v["gmk_epoch"], 1);
    assert_eq!(v["dir_seq"], dir_seq);
    assert_eq!(v["directory_etag"], format!("1:1:{dir_seq}"));
    let members = v["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|m| m["handle"] == "alice" && m["is_self"] == true));
    assert!(members.iter().any(|m| m["handle"] == "bob" && m["is_self"] == false));

    // 10. Test GET /v1/pens/dev-lab/shares
    let (st, body) =
        unix_http_request(&api_sock, Method::GET, "/v1/pens/dev-lab/shares", Bytes::new(), &[])
            .await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let shares = v["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["share_slug"], "hello");
    assert_eq!(shares[0]["fqdn"], expected_fqdn);
    assert_eq!(shares[0]["cert_ready"], true);
    assert_eq!(shares[0]["local_owned"], true);

    // 11. Test GET /v1/pens/dev-lab/messages (SecretDrop metadata-only + poison-pill isolation + ?app pagination)
    let (st, body) =
        unix_http_request(&api_sock, Method::GET, "/v1/pens/dev-lab/messages", Bytes::new(), &[])
            .await;
    assert_eq!(st, StatusCode::OK);
    let body_text = String::from_utf8_lossy(&body);
    assert!(
        !body_text.contains("SUPER_SECRET_CANARY_DO_NOT_LEAK"),
        "SecretDrop plaintext MUST NEVER appear in GET /messages"
    );
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let msgs = v["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 5, "expected 1 DM + 3 AgentResults + 1 SecretDrop metadata: {msgs:?}");
    let sec_item = msgs.iter().find(|m| m["kind"] == "secret_drop").unwrap();
    assert!(sec_item.get("body").is_none());
    assert!(sec_item.get("body_b64").is_none());
    assert!(sec_item["byte_len"].as_u64().unwrap() > 0);

    let good_item = msgs
        .iter()
        .find(|m| m["msg_id"] == hex::encode(good_ar_id))
        .unwrap();
    assert_eq!(good_item["envelope_valid"], true);
    assert_eq!(good_item["body"]["task"], "build");

    let bad_cbor_item = msgs
        .iter()
        .find(|m| m["msg_id"] == hex::encode(bad_cbor_id))
        .unwrap();
    assert_eq!(bad_cbor_item["envelope_valid"], false);
    assert!(bad_cbor_item["body_b64"].as_str().is_some());

    let deep_item = msgs
        .iter()
        .find(|m| m["msg_id"] == hex::encode(deep_ar_id))
        .unwrap();
    assert_eq!(deep_item["envelope_valid"], false);
    assert!(deep_item["body_b64"].as_str().is_some());

    // Indexed `?app=bot/v1&limit=1` pagination:
    let (st, body) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/pens/dev-lab/messages?app=bot/v1&limit=1",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let page1: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page1["messages"].as_array().unwrap().len(), 1);
    assert_eq!(page1["messages"][0]["msg_id"], hex::encode(good_ar_id));
    let next_cursor = page1["next_cursor"].as_str().unwrap().to_owned();

    let (st, body) = unix_http_request(
        &api_sock,
        Method::GET,
        &format!("/v1/pens/dev-lab/messages?app=bot/v1&since={next_cursor}"),
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let page2: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page2["messages"].as_array().unwrap().len(), 1);
    assert_eq!(page2["messages"][0]["msg_id"], hex::encode(deep_ar_id));

    // 12. Test GET /v1/pens/dev-lab/shouts (+ ?since=1)
    let (st, body) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/pens/dev-lab/shouts?since=1",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let shouts_v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let shouts = shouts_v["shouts"].as_array().unwrap();
    assert_eq!(shouts.len(), 1);
    assert_eq!(shouts[0]["shout_seq"], 2);
    assert_eq!(shouts[0]["pinned"], true);
    assert_eq!(shouts[0]["body"], "shout two pinned");

    // 13. Test POST /v1/pens/dev-lab/messages (DM + typed app + validation + 413)
    let (st, body) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/messages",
        Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": bob_pk.to_hex(),
                "app": "ci-bot/v1",
                "body": {"status": "green"}
            }))
            .unwrap(),
        ),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "POST app msg failed: {}", String::from_utf8_lossy(&body));
    let send_v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(send_v["accepted"].as_array().unwrap().len(), 1);

    // Also test plain text DM over POST /v1/pens/dev-lab/messages + >16 KiB text 413 + depth >32 400:
    let (st, dm_body) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/messages",
        Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "recipient": "@bob",
                "text": "hello dm via api.sock"
            }))
            .unwrap(),
        ),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "POST text DM failed: {}", String::from_utf8_lossy(&dm_body));

    let (st, _) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/messages",
        Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": bob_pk.to_hex(),
                "text": "x".repeat(16 * 1024 + 1)
            }))
            .unwrap(),
        ),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    let deep_send_json: serde_json::Value =
        serde_json::from_str(&format!("{}0{}", "[".repeat(34), "]".repeat(34))).unwrap();
    let (st, _) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/messages",
        Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": bob_pk.to_hex(),
                "app": "ci-bot/v1",
                "body": deep_send_json
            }))
            .unwrap(),
        ),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject app with @handle fan-out (400):
    let (st, _) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/messages",
        Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "recipient": "@bob",
                "app": "ci-bot/v1",
                "body": {"x": 1}
            }))
            .unwrap(),
        ),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject oversize POST /messages (> 64 KiB) with 413 Payload Too Large:
    let (st, _) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/messages",
        Bytes::from(vec![b'a'; 65 * 1024]),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // Reject non-empty body on GET (0 B cap) with 413 Payload Too Large:
    let (st, _) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/status",
        Bytes::from_static(b"x"),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // 14. Test POST /v1/pens/dev-lab/shouts (allowed plain shout + pin:true forbidden + >32 KiB 413)
    let (st, body) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/shouts",
        Bytes::from(r#"{"text":"hello via api.sock"}"#),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "POST shout failed: {}", String::from_utf8_lossy(&body));
    let shout_resp: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(shout_resp["pinned"], false);

    // `"pin": true` MUST be strictly rejected (`403 Forbidden`)!
    let (st, _) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/shouts",
        Bytes::from(r#"{"text":"forbidden pin","pin":true}"#),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Oversize POST /shouts (> 32 KiB) MUST return `413 Payload Too Large`!
    let (st, _) = unix_http_request(
        &api_sock,
        Method::POST,
        "/v1/pens/dev-lab/shouts",
        Bytes::from(vec![b'b'; 33 * 1024]),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // 15. Test DELETE /v1/pens/dev-lab/messages/{sender}/{msg_id} (zero-wipe + replay.json tombstone)
    let del_uri = format!(
        "/v1/pens/dev-lab/messages/{}/{}",
        bob_pk.to_hex(),
        hex::encode(good_ar_id)
    );
    let (st, body) = unix_http_request(&api_sock, Method::DELETE, &del_uri, Bytes::new(), &[]).await;
    assert_eq!(st, StatusCode::OK, "DELETE failed: {}", String::from_utf8_lossy(&body));
    let del_v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(del_v["deleted"], true);

    // Second DELETE -> 404 Not Found
    let (st, _) = unix_http_request(&api_sock, Method::DELETE, &del_uri, Bytes::new(), &[]).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Verify replay.json tombstoned the deleted AgentResult!
    {
        let st_check = ClientStore::open(alice_dir.clone()).unwrap();
        let mut replay = PoboxReplayCache::load(&st_check, &gid).unwrap();
        assert!(
            !replay
                .check_and_record(*bob_pk.as_bytes(), good_ar_id, now - 20, now)
                .unwrap(),
            "DELETE over api.sock MUST tombstone replay.json"
        );
    }

    // 16. Verify NO Owner or forbidden routes are reachable on api.sock!
    for (method, path, expected_status) in [
        (Method::POST, "/v1/pens/dev-lab/kick", StatusCode::NOT_FOUND),
        (Method::POST, "/v1/pens/dev-lab/approve", StatusCode::NOT_FOUND),
        (Method::POST, "/v1/pens/dev-lab/open", StatusCode::NOT_FOUND),
        (Method::POST, "/v1/pens/dev-lab/leave", StatusCode::NOT_FOUND),
        (Method::DELETE, "/v1/pens/dev-lab", StatusCode::NOT_FOUND),
        (Method::POST, "/v1/pens/dev-lab/shares", StatusCode::METHOD_NOT_ALLOWED),
        (Method::POST, "/v1/pens/dev-lab/tunnels", StatusCode::NOT_FOUND),
    ] {
        let (st, _) = unix_http_request(&api_sock, method, path, Bytes::new(), &[]).await;
        assert_eq!(
            st, expected_status,
            "forbidden route {path} returned unexpected status {st}"
        );
    }

    // Disallowed pen fails closed with 403 Forbidden:
    let (st, _) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/pens/other-pen/members",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 17. Test SSE `/v1/events?pen=dev-lab` receives `directory_updated` and closes cleanly
    //     immediately after emitting `pen_revoked`!
    let ev_stream = UnixStream::connect(&api_sock).await.unwrap();
    let (mut ev_sender, ev_conn) = hyper::client::conn::http1::handshake(TokioIo::new(ev_stream))
        .await
        .unwrap();
    let ev_conn_task = tokio::spawn(async move {
        let _ = ev_conn.await;
    });
    let ev_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/events?pen=dev-lab")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ev_resp = ev_sender.send_request(ev_req).await.unwrap();
    assert_eq!(ev_resp.status(), StatusCode::OK);
    assert_eq!(
        ev_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );

    // Emit `directory_updated` followed by `pen_revoked` on daemon event bus.
    daemon.event_bus().publish(DaemonEvent::DirectoryUpdated {
        pen: "dev-lab".to_owned(),
        group_id: gid.to_hex(),
        owner_epoch: 1,
        gmk_epoch: 2,
        dir_seq: 1,
        directory_etag: "1:2:1".to_owned(),
    });
    daemon.event_bus().publish(DaemonEvent::PenRevoked {
        pen: "dev-lab".to_owned(),
        group_id: gid.to_hex(),
        reason: "revoked in test".to_owned(),
    });

    // Stream MUST yield both events and terminate cleanly right after `pen_revoked`!
    let sse_bytes = tokio::time::timeout(Duration::from_secs(3), ev_resp.into_body().collect())
        .await
        .expect("SSE stream must close immediately after pen_revoked")
        .expect("collect SSE body")
        .to_bytes();
    let sse_text = String::from_utf8(sse_bytes.to_vec()).unwrap();
    assert!(
        sse_text.contains("event: directory_updated\n") && sse_text.contains("\"directory_etag\":\"1:2:1\""),
        "missing directory_updated SSE frame:\n{sse_text}"
    );
    assert!(
        sse_text.contains("event: pen_revoked\n") && sse_text.contains("revoked in test"),
        "missing pen_revoked SSE frame:\n{sse_text}"
    );
    ev_conn_task.abort();

    // 18. Test NDJSON mode on `/v1/events` (`Accept: application/x-ndjson`) + slow-reader lag disconnect!
    let nd_stream = UnixStream::connect(&api_sock).await.unwrap();
    let (mut nd_sender, nd_conn) = hyper::client::conn::http1::handshake(TokioIo::new(nd_stream))
        .await
        .unwrap();
    let nd_conn_task = tokio::spawn(async move {
        let _ = nd_conn.await;
    });
    let nd_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/events?pen=dev-lab")
        .header(header::HOST, "localhost")
        .header(header::ACCEPT, "application/x-ndjson")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let nd_resp = nd_sender.send_request(nd_req).await.unwrap();
    assert_eq!(nd_resp.status(), StatusCode::OK);
    assert_eq!(
        nd_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-ndjson"
    );
    // Flood > 64 events while client isn't reading -> bounded queue disconnects slow reader cleanly!
    for i in 0..(DAEMON_EVENT_BUS_CAPACITY + 20) {
        daemon.event_bus().publish(DaemonEvent::ShoutReceived {
            pen: "dev-lab".to_owned(),
            group_id: gid.to_hex(),
            msg_id: format!("{i:032x}"),
            sender_peer_id: bob_pk.to_hex(),
            received_at_unix: now + i as i64,
        });
    }
    let nd_bytes = tokio::time::timeout(Duration::from_secs(3), nd_resp.into_body().collect())
        .await
        .expect("NDJSON /v1/events stream must disconnect cleanly on lag")
        .expect("collect NDJSON bytes")
        .to_bytes();
    let nd_text = String::from_utf8(nd_bytes.to_vec()).unwrap();
    for line in nd_text.lines() {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("every NDJSON line must be valid single-line JSON");
        assert_eq!(parsed["type"], "shout_received");
    }
    nd_conn_task.abort();

    daemon.shutdown().await;
    reg.shutdown().await;
}

#[tokio::test]
async fn api_sock_empty_allowed_pens_fails_closed_and_duplicate_slug_returns_409() {
    hogman_net::ensure_crypto_provider();
    let reg = MockRegistry::start().await;
    let work = TempDirGuard::new("api-409");
    let state_dir = work.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let reg_url_str = reg.url_str();
    // Create pen 1 with slug "dup-pen" on MockRegistry.
    let (ok, stdout, stderr) = run_hogman(
        &state_dir,
        &[
            "--allow-insecure-http",
            "init",
            "--pen",
            "dup-pen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "box-1",
            "--registry",
            &reg_url_str,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    assert!(ok, "init 1 failed:\n{stdout}\n{stderr}");

    // Create pen 2 in a temporary dir with the SAME slug "dup-pen", then import its record +
    // authority log + GMK into `state_dir` so `state_dir` holds TWO active pens sharing "dup-pen"!
    let tmp_second = work.path().join("second");
    std::fs::create_dir_all(&tmp_second).unwrap();
    std::fs::set_permissions(&tmp_second, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (ok, stdout, stderr) = run_hogman(
        &tmp_second,
        &[
            "--allow-insecure-http",
            "init",
            "--pen",
            "dup-pen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "box-2",
            "--registry",
            &reg_url_str,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    assert!(ok, "init 2 failed:\n{stdout}\n{stderr}");

    let second_store = ClientStore::open(tmp_second.clone()).unwrap();
    let second_rec = second_store.list_pens()[0].clone();
    let gid2 = second_rec.group_id;
    let second_auth = second_store
        .load_pen_authority_log_readonly(&gid2)
        .unwrap()
        .unwrap();
    let mut main_store = ClientStore::open(state_dir.clone()).unwrap();
    let gid1 = main_store.list_pens()[0].group_id;
    assert_ne!(gid1, gid2);
    main_store.upsert_pen(second_rec).unwrap();
    main_store.save_pen_authority_log(&second_auth).unwrap();
    drop(main_store);

    // 1. Empty `allowed_pens` MUST fail closed across every endpoint!
    write_private_file(
        &developer_api_config_path(&state_dir),
        br#"{"enabled": true, "allowed_pens": []}"#,
    );
    let mut cfg = DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.socket_path = Some(state_dir.join("daemon.sock"));
    cfg.ipc_socket_path = Some(default_ipc_socket_path(&state_dir));
    let daemon = DaemonRuntime::start(cfg.clone()).await.unwrap();
    let api_sock = default_api_socket_path(&state_dir);

    let (st, body) = unix_http_request(&api_sock, Method::GET, "/v1/status", Bytes::new(), &[]).await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["allowed_active_pens"], 0);

    let (st, body) = unix_http_request(&api_sock, Method::GET, "/v1/pens", Bytes::new(), &[]).await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["pens"].as_array().unwrap().is_empty());

    let (st, _) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/pens/dup-pen/members",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/events?pen=dup-pen",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    daemon.shutdown().await;

    // 2. Wildcard `["*"]` with duplicate active slug "dup-pen" -> `409 Conflict` by slug,
    //    `200 OK` by explicit 64-hex `group_id`!
    write_private_file(
        &developer_api_config_path(&state_dir),
        br#"{"enabled": true, "allowed_pens": ["*"]}"#,
    );
    let daemon2 = DaemonRuntime::start(cfg.clone()).await.unwrap();

    let (st, _) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/pens/dup-pen/members",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "duplicate active slug MUST return 409 Conflict requiring 64-hex group_id"
    );

    let (st, body) = unix_http_request(
        &api_sock,
        Method::GET,
        &format!("/v1/pens/{}/members", gid1.to_hex()),
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v1: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v1["group_id"], gid1.to_hex());

    let (st, body) = unix_http_request(
        &api_sock,
        Method::GET,
        &format!("/v1/pens/{}/members", gid2.to_hex()),
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v2: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v2["group_id"], gid2.to_hex());

    daemon2.shutdown().await;

    // 3. Invalid `developer_api.json` fails closed to OFF without crashing daemon!
    write_private_file(&developer_api_config_path(&state_dir), b"{ invalid json");
    let daemon3 = DaemonRuntime::start(cfg).await.unwrap();
    assert!(!daemon3.is_api_server_running().await);
    assert!(!api_sock.exists());
    daemon3.shutdown().await;

    reg.shutdown().await;
}

#[tokio::test]
async fn daemon_offline_startup_and_sse_reconnect_pobox_sync_and_inbox_watch_ndjson_e2e() {
    hogman_net::ensure_crypto_provider();
    let reg = MockRegistry::start().await;
    let work = TempDirGuard::new("pobox");
    let alice_dir = work.path().join("alice");
    let bob_dir = work.path().join("bob");
    std::fs::create_dir_all(&alice_dir).unwrap();
    std::fs::set_permissions(&alice_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let reg_url_str = reg.url_str();
    let (ok, stdout, stderr) = run_hogman(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "init",
            "--pen",
            "bot-pen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "alice-box",
            "--registry",
            &reg_url_str,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");

    let (gid, bob_pk) = enroll_member_device(
        &alice_dir,
        &bob_dir,
        "bot-pen",
        reg.public_url(),
        "bob",
        "bob-bot",
    )
    .await;

    let alice_pk = ClientStore::open_readonly(alice_dir.clone())
        .unwrap()
        .get_pen(&gid)
        .unwrap()
        .device_pubkey;

    // 1. BEFORE Bob's daemon starts (Bob is offline!), Alice sends an AgentResult via real
    //    `hogman msg --peer @bob/bob-bot --app echo-bot/req/v1 '{"text":"queued-offline"}'`
    //    AND posts a shout via `hogman shout "offline-shout"`.
    let send1 = run_hogman_json(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "msg",
            "--pen",
            "bot-pen",
            "--peer",
            "@bob/bob-bot",
            "--app",
            "echo-bot/req/v1",
            r#"{"text":"queued-offline"}"#,
        ],
    )
    .await;
    assert_eq!(send1["accepted"].as_array().unwrap().len(), 1);
    assert_eq!(send1["app"], "echo-bot/req/v1");
    assert_eq!(send1["content_type"], "application/json");
    let msg1_id = send1["accepted"][0].as_str().unwrap().to_owned();

    let (sh_ok, sh_out, sh_err) = run_hogman(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "shout",
            "--pen",
            "bot-pen",
            "offline-shout",
        ],
    )
    .await;
    assert!(sh_ok, "hogman shout failed:\n{sh_out}\n{sh_err}");

    // 2. Start Bob's daemon (Notice: NO developer_api.json -> api.sock is OFF! Only ipc.sock is on.)
    let mut bob_cfg = DaemonConfig::new(bob_dir.clone());
    bob_cfg.allow_insecure_http = true;
    bob_cfg.allow_relay_disabled = true;
    bob_cfg.socket_path = Some(bob_dir.join("daemon.sock"));
    bob_cfg.ipc_socket_path = Some(default_ipc_socket_path(&bob_dir));
    bob_cfg.sse_initial_backoff = Duration::from_millis(100);
    bob_cfg.sse_max_backoff = Duration::from_millis(200);
    bob_cfg.sync_interval = Duration::from_secs(60);

    let bob_daemon = DaemonRuntime::start(bob_cfg)
        .await
        .expect("start bob daemon");
    assert!(
        !bob_daemon.is_api_server_running().await,
        "api.sock must stay OFF by default"
    );

    // 3. Wait for Bob's daemon startup PO Box drain (`DX-07`/`RT-04`) to automatically pull
    //    BOTH the queued offline AgentResult AND the queued offline shout without manual `hogman inbox`!
    let drained_startup = wait_until(Duration::from_secs(5), || {
        let dir = bob_dir.clone();
        let want_id = msg1_id.clone();
        async move {
            let Ok(st) = ClientStore::open_readonly(dir) else {
                return false;
            };
            let ar_ok = list_agent_results(&st, &gid)
                .map(|v| v.iter().any(|m| m.msg_id_hex == want_id))
                .unwrap_or(false);
            let sh_ok = list_inbox_entries(&st, &gid)
                .map(|v| v.iter().any(|e| e.body_text == "offline-shout"))
                .unwrap_or(false);
            ar_ok && sh_ok
        }
    })
    .await;
    assert!(
        drained_startup,
        "daemon MUST automatically drain queued offline AgentResult and shout on pen startup"
    );

    // Also wait for Bob's initial SSE `/watch` connection to register on MockRegistry.
    let sse_connected = wait_until(Duration::from_secs(5), || async {
        reg.sse_connect_count(gid) >= 1
    })
    .await;
    assert!(sse_connected, "bob daemon should connect SSE /watch");
    let initial_sse_count = reg.sse_connect_count(gid);

    // 4. Spawn REAL `hogman inbox --watch --json --app echo-bot/req/v1 --from-start` binary
    //    (daemon-only over ipc.sock, with api.sock OFF!).
    let mut watch_child = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &bob_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "inbox",
            "--watch",
            "--json",
            "--app",
            "echo-bot/req/v1",
            "--from-start",
            "--pen",
            "bot-pen",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hogman inbox --watch --json");

    let stdout = watch_child.stdout.take().unwrap();
    let mut lines = BufReader::new(stdout).lines();

    // First compact single-line NDJSON object must be the replayed `--from-start` message!
    let line1 = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .expect("timed out reading first NDJSON line")
        .expect("io reading line1")
        .expect("expected first NDJSON line");
    let obj1: serde_json::Value =
        serde_json::from_str(&line1).expect("line1 must be valid compact single-line JSON");
    assert_eq!(obj1["kind"], "agent_result");
    assert_eq!(obj1["pen"], "bot-pen");
    assert_eq!(obj1["msg_id"], msg1_id);
    assert_eq!(obj1["sender_peer_id"], alice_pk.to_hex());
    assert_eq!(obj1["app"], "echo-bot/req/v1");
    assert_eq!(obj1["content_type"], "application/json");
    assert_eq!(obj1["envelope_valid"], true);
    assert_eq!(obj1["body"]["text"], "queued-offline");

    // 5. Exercise SSE `/watch` reconnect PO Box drain (`DX-07`/`RT-04`):
    //    Alice queues a SECOND AgentResult (MockRegistry emits NO pobox_* SSE frames!),
    //    then we drop Bob's open SSE connection so Bob reconnects `/watch`, drains PO Box on
    //    reconnect, emits `MessageReceived` onto `ipc.sock` `events`, and `hogman inbox --watch`
    //    immediately flushes line 2!
    //    Advance past `msg1`'s integer second so `msg2.received_at_unix > msg1.received_at_unix`
    //    deterministically for the `--since <msg1_id>` assertion below (independent of random msg_id).
    let msg1_received_at = obj1["received_at_unix"]
        .as_i64()
        .expect("obj1 must carry received_at_unix");
    let ticked = wait_until(Duration::from_secs(3), || async {
        unix_now_secs() > msg1_received_at
    })
    .await;
    assert!(ticked, "clock must advance past msg1 received_at_unix");
    let send2 = run_hogman_json(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "msg",
            "--pen",
            "bot-pen",
            "--peer",
            &bob_pk.to_hex(),
            "--app",
            "echo-bot/req/v1",
            r#"{"text":"after-sse-reconnect"}"#,
        ],
    )
    .await;
    let msg2_id = send2["accepted"][0].as_str().unwrap().to_owned();
    reg.drop_sse_watchers(gid);

    let reconnected = wait_until(Duration::from_secs(5), || async {
        reg.sse_connect_count(gid) > initial_sse_count
    })
    .await;
    assert!(reconnected, "bob daemon must reconnect SSE /watch");

    let line2 = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .expect("timed out reading second NDJSON line after SSE reconnect")
        .expect("io reading line2")
        .expect("expected second NDJSON line");
    let obj2: serde_json::Value =
        serde_json::from_str(&line2).expect("line2 must be valid compact single-line JSON");
    assert_eq!(obj2["kind"], "agent_result");
    assert_eq!(obj2["msg_id"], msg2_id);
    assert_eq!(obj2["body"]["text"], "after-sse-reconnect");

    let _ = watch_child.kill().await;
    let _ = watch_child.wait().await;

    // 5b. Verify `--since <msg1_id>` replays ONLY `msg2_id` (plus a poison-pill AgentResult
    //     projected with `envelope_valid: false` + `body_b64` without aborting the stream!),
    //     while cold-start default emits ZERO pre-existing items!
    let poison_id = [0xeeu8; 16];
    {
        let bob_st = ClientStore::open(bob_dir.clone()).unwrap();
        let deep_payload = AgentResultEnvelope::new(
            "echo-bot/req/v1",
            "application/json",
            format!("{}0{}", "[".repeat(40), "]".repeat(40)).into_bytes(),
        )
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
        store_agent_result(
            &bob_st,
            &gid,
            &alice_pk.to_hex(),
            &poison_id,
            unix_now_secs() + 10,
            unix_now_secs() + 10,
            &deep_payload,
        )
        .unwrap();
    }

    let mut since_child = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &bob_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "inbox",
            "--watch",
            "--json",
            "--app",
            "echo-bot/req/v1",
            "--since",
            &msg1_id,
            "--pen",
            "bot-pen",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hogman inbox --watch --since");
    let mut since_lines = BufReader::new(since_child.stdout.take().unwrap()).lines();
    let s_line1 = tokio::time::timeout(Duration::from_secs(5), since_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .expect("expected msg2 from --since");
    let s_obj1: serde_json::Value = serde_json::from_str(&s_line1).unwrap();
    assert_eq!(s_obj1["msg_id"], msg2_id);
    assert_eq!(s_obj1["envelope_valid"], true);

    let s_line2 = tokio::time::timeout(Duration::from_secs(5), since_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .expect("expected poison pill item from --since without aborting");
    let s_obj2: serde_json::Value = serde_json::from_str(&s_line2).unwrap();
    assert_eq!(s_obj2["msg_id"], hex::encode(poison_id));
    assert_eq!(s_obj2["envelope_valid"], false);
    assert!(s_obj2["body_b64"].as_str().is_some());
    assert!(s_obj2.get("body").is_none());

    let _ = since_child.kill().await;
    let _ = since_child.wait().await;

    // 6. Verify `hogman inbox --shouts --json` returns the drained shout.
    let shouts_json = run_hogman_json(
        &bob_dir,
        &["--json", "inbox", "--shouts", "--pen", "bot-pen"],
    )
    .await;
    let shouts = shouts_json["shouts"].as_array().unwrap();
    assert_eq!(shouts.len(), 1);
    assert_eq!(shouts[0]["body"], "offline-shout");

    // 7. Verify `hogman inbox delete --sender <64-hex> <msg_id> --json` deletes + tombstones!
    let del_json = run_hogman_json(
        &bob_dir,
        &[
            "--json",
            "inbox",
            "delete",
            "--sender",
            &alice_pk.to_hex(),
            &msg1_id,
            "--pen",
            "bot-pen",
        ],
    )
    .await;
    assert_eq!(del_json["deleted"], true);
    assert_eq!(del_json["msg_id"], msg1_id);

    // 8. Verify `ipc.sock` `events` slow-reader lag disconnect (> 64 events) AND single-pen
    //    `PenRevoked` clean auto-close!
    let bob_ipc = default_ipc_socket_path(&bob_dir);
    let mut lagged_sub =
        subscribe_events_via_daemon_ipc(&bob_ipc, Some(gid.to_hex()), EventsConsumer::InboxWatch)
            .await
            .expect("subscribe lagged");
    for i in 0..(DAEMON_EVENT_BUS_CAPACITY + 10) {
        bob_daemon.event_bus().publish(DaemonEvent::ShoutReceived {
            pen: "bot-pen".to_owned(),
            group_id: gid.to_hex(),
            msg_id: format!("{i:032x}"),
            sender_peer_id: alice_pk.to_hex(),
            received_at_unix: 1_750_000_000 + i as i64,
        });
    }
    // Wait briefly for server task to observe `RecvError::Lagged` and close the socket.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut saw_eof = false;
    for _ in 0..(DAEMON_EVENT_BUS_CAPACITY + 16) {
        match tokio::time::timeout(Duration::from_secs(2), lagged_sub.next_event()).await {
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => {
                saw_eof = true;
                break;
            }
            other => panic!("unexpected result on lagged ipc.sock events stream: {other:?}"),
        }
    }
    assert!(
        saw_eof,
        "slow ipc.sock events subscriber experiencing > 64 lag MUST be disconnected cleanly"
    );

    // Single-pen `PenRevoked` delivers final event then closes cleanly!
    let mut revoke_sub =
        subscribe_events_via_daemon_ipc(&bob_ipc, Some(gid.to_hex()), EventsConsumer::InboxWatch)
            .await
            .expect("subscribe revoke");
    bob_daemon.event_bus().publish(DaemonEvent::PenRevoked {
        pen: "bot-pen".to_owned(),
        group_id: gid.to_hex(),
        reason: "kicked".to_owned(),
    });
    let ev = tokio::time::timeout(Duration::from_secs(2), revoke_sub.next_event())
        .await
        .unwrap()
        .unwrap()
        .expect("must receive PenRevoked");
    assert!(ev.is_pen_revoked());
    let eof = tokio::time::timeout(Duration::from_secs(2), revoke_sub.next_event())
        .await
        .unwrap()
        .unwrap();
    assert!(
        eof.is_none(),
        "single-pen ipc.sock events stream must close immediately after PenRevoked"
    );

    bob_daemon.shutdown().await;
    reg.shutdown().await;
}

#[tokio::test]
async fn inbox_read_result_cli_json_isolation_sender_scope_expiry_and_sanitization_e2e() {
    hogman_net::ensure_crypto_provider();
    let reg = MockRegistry::start().await;
    let work = TempDirGuard::new("read-result");
    let alice_dir = work.path().join("alice");
    let bob_dir = work.path().join("bob");
    std::fs::create_dir_all(&alice_dir).unwrap();
    std::fs::set_permissions(&alice_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let reg_url_str = reg.url_str();
    let (ok, stdout, stderr) = run_hogman(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "init",
            "--pen",
            "dx-pen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "alice-box",
            "--registry",
            &reg_url_str,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");

    let (gid, bob_pk) = enroll_member_device(
        &alice_dir,
        &bob_dir,
        "dx-pen",
        reg.public_url(),
        "bob",
        "bob-worker",
    )
    .await;

    let alice_store = ClientStore::open(alice_dir.clone()).unwrap();
    let alice_pk = alice_store.get_pen(&gid).unwrap().device_pubkey;
    let now = unix_now_secs();

    // 1. Valid application/json AgentResult from Bob.
    let json_id = [0x11u8; 16];
    let json_cbor = AgentResultEnvelope::new(
        "build-bot/v1",
        "application/json",
        br#"{"status":"ok","steps":3}"#.to_vec(),
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &json_id,
        now - 30,
        now - 30,
        &json_cbor,
    )
    .unwrap();

    // 2. Poison-pill raw invalid CBOR AgentResult from Bob.
    let poison_id = [0x22u8; 16];
    let poison_raw = b"\xff\xfe\x1b[31mnot-valid-cbor-poison-pill";
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &poison_id,
        now - 25,
        now - 25,
        poison_raw,
    )
    .unwrap();

    // 3. Valid text/plain AgentResult containing ANSI CSI, OSC 52, BEL, and BiDi overrides.
    let escape_id = [0x33u8; 16];
    let escape_text = "hello \x1b[31mred\x1b]52;c;ZXZpbA==\x07 \u{202e}spoof";
    let escape_cbor =
        AgentResultEnvelope::new("log-bot/v1", "text/plain", escape_text.as_bytes().to_vec())
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &escape_id,
        now - 20,
        now - 20,
        &escape_cbor,
    )
    .unwrap();

    // 4. Valid application/json AgentResult containing BiDi and ESC inside JSON strings.
    let json_escape_id = [0x34u8; 16];
    let json_escape_payload = serde_json::to_vec(&serde_json::json!({
        "msg": "val \x1b[31mred\x07 \u{202e}spoof"
    }))
    .unwrap();
    let json_escape_cbor =
        AgentResultEnvelope::new("log-bot/v1", "application/json", json_escape_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &json_escape_id,
        now - 18,
        now - 18,
        &json_escape_cbor,
    )
    .unwrap();

    // 5. Valid binary (application/octet-stream) AgentResult.
    let bin_id = [0x44u8; 16];
    let bin_payload = vec![0x00, 0x1b, 0x7f, 0xff, 0xde, 0xad, 0xbe, 0xef];
    let bin_cbor = AgentResultEnvelope::new(
        "bin-bot/v1",
        "application/octet-stream",
        bin_payload.clone(),
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &bin_id,
        now - 15,
        now - 15,
        &bin_cbor,
    )
    .unwrap();

    // 6. Expired AgentResult (> 7 days old) — must be swept and fail closed as not found!
    let expired_id = [0x55u8; 16];
    let old_ts = now - (8 * 86_400);
    store_agent_result(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &expired_id,
        old_ts,
        old_ts,
        &json_cbor,
    )
    .unwrap();

    // 7. Sealed SecretDrop from Bob — MUST NEVER be decrypted or returned by `inbox read-result`!
    let alice_kc = open_device_keychains(&alice_dir).unwrap();
    let alice_kem = hogman_cli::ops::load_device_hybrid_kem(&alice_kc, gid).unwrap();
    let bob_kc = open_device_keychains(&bob_dir).unwrap();
    let bob_seed = load_master_seed_readonly(&bob_kc).unwrap();
    let bob_sk = derive_pen_transport_key(&bob_seed, &gid);
    let secret_id = [0x66u8; 16];
    let mut secret_payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: gid,
        msg_id: secret_id,
        sent_at_unix: now - 5,
        sender_pubkey: bob_pk,
        scope: MailScope::Direct {
            recipient_device_pubkey: alice_pk,
        },
        body: MailBody::SecretDrop(b"SECRET_DROP_CANARY_NEVER_READ_RESULT".to_vec()),
        sig: Ed25519Signature([0u8; 64]),
    };
    secret_payload.sign(&bob_sk).unwrap();
    let sealed_env = seal_direct_mail(&alice_kem.public_key().unwrap(), &secret_payload)
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
    store_sealed_secret(
        &alice_store,
        &gid,
        &bob_pk.to_hex(),
        &secret_id,
        &sealed_env,
        now + 86_400 * 7,
    )
    .unwrap();
    drop(alice_store);

    let bob_hex = bob_pk.to_hex();
    let alice_hex = alice_pk.to_hex();

    // (a) Valid application/json AgentResult via `inbox read-result --json`
    let res_json = run_hogman_json(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(json_id),
            "--pen",
            "dx-pen",
            "--json",
        ],
    )
    .await;
    assert_eq!(res_json["kind"], "agent_result");
    assert_eq!(res_json["pen"], "dx-pen");
    assert_eq!(res_json["sender_peer_id"], bob_hex);
    assert_eq!(res_json["sender_handle"], "bob");
    assert_eq!(res_json["sender_device_name"], "bob-worker");
    assert_eq!(res_json["msg_id"], hex::encode(json_id));
    assert_eq!(res_json["app"], "build-bot/v1");
    assert_eq!(res_json["content_type"], "application/json");
    assert_eq!(res_json["envelope_valid"], true);
    assert_eq!(res_json["body"], serde_json::json!({"status": "ok", "steps": 3}));
    assert!(res_json.get("body_b64").is_none());

    // Confirm non-destructive read: a second read-result still returns the exact same payload!
    let res_json_again = run_hogman_json(
        &alice_dir,
        &[
            "--json",
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(json_id),
            "--pen",
            "dx-pen",
        ],
    )
    .await;
    assert_eq!(res_json_again, res_json);

    // (b) Poison-pill / invalid CBOR bytes isolate cleanly (`envelope_valid: false`, `body_b64`).
    let poison_json = run_hogman_json(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(poison_id),
            "--pen",
            "dx-pen",
            "--json",
        ],
    )
    .await;
    assert_eq!(poison_json["kind"], "agent_result");
    assert_eq!(poison_json["envelope_valid"], false);
    assert!(poison_json.get("body").is_none());
    assert_eq!(
        poison_json["body_b64"],
        data_encoding::BASE64.encode(poison_raw)
    );

    // Human-readable output on poison pill and binary payload never dumps raw bytes/escapes.
    let (ok_poison_txt, poison_stdout, poison_stderr) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(poison_id),
            "--pen",
            "dx-pen",
        ],
    )
    .await;
    assert!(
        ok_poison_txt,
        "human read-result on poison pill failed:\n{poison_stdout}\n{poison_stderr}"
    );
    assert!(!poison_stdout.contains('\x1b'));
    assert!(
        poison_stdout.contains(&format!(
            "<binary {} bytes; pass --json for body_b64>",
            poison_raw.len()
        )),
        "expected binary fallback notice:\n{poison_stdout}"
    );

    let (ok_bin_txt, bin_stdout, bin_stderr) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(bin_id),
            "--pen",
            "dx-pen",
        ],
    )
    .await;
    assert!(
        ok_bin_txt,
        "human read-result on binary payload failed:\n{bin_stdout}\n{bin_stderr}"
    );
    assert!(!bin_stdout.contains('\x1b'));
    assert!(
        bin_stdout.contains(&format!(
            "<binary {} bytes; pass --json for body_b64>",
            bin_payload.len()
        )),
        "expected binary fallback notice:\n{bin_stdout}"
    );

    // (c) Wrong `--sender` fails closed (sender-scoped isolation).
    let (wrong_ok, wrong_out, wrong_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &alice_hex,
            &hex::encode(json_id),
            "--pen",
            "dx-pen",
            "--json",
        ],
    )
    .await;
    assert!(
        !wrong_ok,
        "wrong --sender MUST fail closed:\nstdout={wrong_out}\nstderr={wrong_err}"
    );
    assert!(wrong_err.contains("not found"), "stderr={wrong_err}");

    // (d) SecretDrop msg_id fails closed and NEVER decrypts or leaks plaintext.
    let (sec_ok, sec_out, sec_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(secret_id),
            "--pen",
            "dx-pen",
            "--json",
        ],
    )
    .await;
    assert!(!sec_ok, "SecretDrop MUST NEVER be returned by read-result");
    assert!(!sec_out.contains("SECRET_DROP_CANARY_NEVER_READ_RESULT"));
    assert!(!sec_err.contains("SECRET_DROP_CANARY_NEVER_READ_RESULT"));

    // (e) Expired AgentResult was swept on read-result and exits non-zero.
    let (exp_ok, _, exp_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(expired_id),
            "--pen",
            "dx-pen",
            "--json",
        ],
    )
    .await;
    assert!(!exp_ok, "expired AgentResult must be swept and fail closed");
    assert!(exp_err.contains("not found"), "stderr={exp_err}");

    // (f) Missing msg_id and explicitly deleted msg_id both exit non-zero.
    let (miss_ok, _, miss_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &"99".repeat(16),
            "--pen",
            "dx-pen",
        ],
    )
    .await;
    assert!(!miss_ok, "missing msg_id must exit non-zero");
    assert!(miss_err.contains("not found"), "stderr={miss_err}");

    let del_json = run_hogman_json(
        &alice_dir,
        &[
            "--json",
            "inbox",
            "delete",
            "--sender",
            &bob_hex,
            &hex::encode(json_id),
            "--pen",
            "dx-pen",
        ],
    )
    .await;
    assert_eq!(del_json["deleted"], true);

    let (after_del_ok, _, after_del_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(json_id),
            "--pen",
            "dx-pen",
            "--json",
        ],
    )
    .await;
    assert!(
        !after_del_ok,
        "deleted msg_id must exit non-zero on read-result"
    );
    assert!(after_del_err.contains("not found"), "stderr={after_del_err}");

    // (g) Human-readable output sanitizes ANSI CSI, OSC 52, BEL, and BiDi control sequences
    //     for both `text/plain` and `application/json` payloads.
    let (esc_ok, esc_out, esc_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(escape_id),
            "--pen",
            "dx-pen",
        ],
    )
    .await;
    assert!(esc_ok, "human read-result text failed:\n{esc_out}\n{esc_err}");
    assert!(!esc_out.contains('\x1b'), "raw ESC leaked:\n{esc_out}");
    assert!(!esc_out.contains('\x07'), "raw BEL leaked:\n{esc_out}");
    assert!(!esc_out.contains('\u{202e}'), "raw BiDi leaked:\n{esc_out}");
    assert!(
        esc_out.contains("\\u{1b}[31mred\\u{1b}]52;c;ZXZpbA==\\u{7} \\u{202e}spoof"),
        "expected visibly escaped text body:\n{esc_out}"
    );
    assert!(esc_out.contains("App:            log-bot/v1"));
    assert!(esc_out.contains("Content-Type:   text/plain"));

    let (jesc_ok, jesc_out, jesc_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            &bob_hex,
            &hex::encode(json_escape_id),
            "--pen",
            "dx-pen",
        ],
    )
    .await;
    assert!(
        jesc_ok,
        "human read-result json failed:\n{jesc_out}\n{jesc_err}"
    );
    assert!(!jesc_out.contains('\x1b'), "raw ESC leaked:\n{jesc_out}");
    assert!(!jesc_out.contains('\x07'), "raw BEL leaked:\n{jesc_out}");
    assert!(!jesc_out.contains('\u{202e}'), "raw BiDi leaked:\n{jesc_out}");
    assert!(jesc_out.contains("\\u{202e}spoof"), "BiDi must be escaped:\n{jesc_out}");

    reg.shutdown().await;
}

#[tokio::test]
async fn e2e_fric013_inbox_watch_shouts_since_hint_and_handle_sender() {
    use hogman_cli::state::{
        AgentResultEnvelope, InboxEntry, InboxKind, append_inbox_entries, store_agent_result,
    };

    hogman_net::ensure_crypto_provider();
    let reg = MockRegistry::start().await;
    let work = TempDirGuard::new("fric013");
    let alice_dir = work.path().join("alice");
    let bob_dir = work.path().join("bob");
    let carol1_dir = work.path().join("carol1");
    let carol2_dir = work.path().join("carol2");
    std::fs::create_dir_all(&alice_dir).unwrap();
    std::fs::set_permissions(&alice_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let reg_url_str = reg.url_str();
    let (ok, stdout, stderr) = run_hogman(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "init",
            "--pen",
            "ergo-pen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "alice-box",
            "--registry",
            &reg_url_str,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    assert!(ok, "init failed:\n{stdout}\n{stderr}");

    let (gid, bob_pk) = enroll_member_device(
        &alice_dir,
        &bob_dir,
        "ergo-pen",
        reg.public_url(),
        "bob",
        "worker",
    )
    .await;
    let (_, _carol1_pk) = enroll_member_device(
        &alice_dir,
        &carol1_dir,
        "ergo-pen",
        reg.public_url(),
        "carol",
        "dup",
    )
    .await;
    let (_, _carol2_pk) = enroll_member_device(
        &alice_dir,
        &carol2_dir,
        "ergo-pen",
        reg.public_url(),
        "carol",
        "dup",
    )
    .await;

    let (sync_ok, sync_out, sync_err) = run_hogman(
        &alice_dir,
        &["--allow-insecure-http", "sync", "--pen", "ergo-pen"],
    )
    .await;
    assert!(sync_ok, "alice sync failed:\n{sync_out}\n{sync_err}");

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let dm_id = [0x10u8; 16];
    let shout1_id = [0x21u8; 16];
    let shout2_id = [0x22u8; 16];
    let live_shout_id = [0x23u8; 16];
    let live_dm_id = [0x24u8; 16];
    let txt_res_id = [0x31u8; 16];
    {
        let store = ClientStore::open(alice_dir.clone()).unwrap();
        append_inbox_entries(
            &store,
            &gid,
            &[
                InboxEntry {
                    kind: InboxKind::DirectText,
                    sender_pubkey_hex: bob_pk.to_hex(),
                    msg_id_hex: hex::encode(dm_id),
                    sent_at_unix: now_unix - 30,
                    received_at_unix: now_unix - 30,
                    shout_seq: None,
                    body_text: "dm-should-be-filtered".to_owned(),
                },
                InboxEntry {
                    kind: InboxKind::Shout,
                    sender_pubkey_hex: bob_pk.to_hex(),
                    msg_id_hex: hex::encode(shout1_id),
                    sent_at_unix: now_unix - 20,
                    received_at_unix: now_unix - 20,
                    shout_seq: Some(1),
                    body_text: "shout-one".to_owned(),
                },
                InboxEntry {
                    kind: InboxKind::PinnedShout,
                    sender_pubkey_hex: bob_pk.to_hex(),
                    msg_id_hex: hex::encode(shout2_id),
                    sent_at_unix: now_unix - 10,
                    received_at_unix: now_unix - 10,
                    shout_seq: Some(2),
                    body_text: "shout-two".to_owned(),
                },
            ],
        )
        .unwrap();

        let multiline_env = AgentResultEnvelope::new(
            "log-bot/v1",
            "text/plain",
            "first line \x1b[31mred\nsecond line \u{202e}spoof".as_bytes().to_vec(),
        )
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
        store_agent_result(
            &store,
            &gid,
            &bob_pk.to_hex(),
            &txt_res_id,
            now_unix - 5,
            now_unix - 5,
            &multiline_env,
        )
        .unwrap();
    }

    // 1. `@handle/device` works for `inbox read-result` (both JSON & human multiline text/plain),
    //    while bare `@bob` and ambiguous `@carol/dup` fail closed!
    let (rr_ok, rr_out, rr_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            "@bob/worker",
            &hex::encode(txt_res_id),
            "--pen",
            "ergo-pen",
        ],
    )
    .await;
    assert!(rr_ok, "read-result with @bob/worker failed:\n{rr_out}\n{rr_err}");
    assert!(!rr_out.contains('\x1b') && !rr_out.contains('\u{202e}'));
    assert!(
        !rr_out.contains("\\u{a}")
            && rr_out.contains("first line \\u{1b}[31mred\nsecond line \\u{202e}spoof"),
        "multiline text/plain must preserve real newlines while escaping ANSI/BiDi:\n{rr_out}"
    );

    let (bare_ok, _, bare_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            "@bob",
            &hex::encode(txt_res_id),
            "--pen",
            "ergo-pen",
        ],
    )
    .await;
    assert!(!bare_ok, "bare @bob must fail closed");
    assert!(bare_err.contains("expected a 64-hex peer_id or @handle/device"), "err={bare_err}");

    let (ambig_ok, _, ambig_err) = run_hogman(
        &alice_dir,
        &[
            "inbox",
            "read-result",
            "--sender",
            "@carol/dup",
            &hex::encode(txt_res_id),
            "--pen",
            "ergo-pen",
        ],
    )
    .await;
    assert!(!ambig_ok, "ambiguous @carol/dup must fail closed");
    assert!(ambig_err.contains("ambiguous"), "err={ambig_err}");

    // 2. `@handle/device` works for `inbox delete --sender @bob/worker`!
    let del_json = run_hogman_json(
        &alice_dir,
        &[
            "--json",
            "inbox",
            "delete",
            "--sender",
            "@bob/worker",
            &hex::encode(txt_res_id),
            "--pen",
            "ergo-pen",
        ],
    )
    .await;
    assert_eq!(del_json["deleted"], true);
    assert_eq!(del_json["sender_peer_id"], bob_pk.to_hex());

    // Start alice's daemon to verify `--watch --since 0` hint AND `--watch --shouts` live stream!
    let mut cfg = DaemonConfig::new(alice_dir.clone());
    cfg.ipc_socket_path = Some(default_ipc_socket_path(&alice_dir));
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.sync_interval = Duration::from_secs(300);
    let alice_daemon = DaemonRuntime::start(cfg).await.expect("start alice daemon");

    // 3. `hogman inbox --watch --since 0` emits explicit `--from-start` hint!
    let (since0_ok, _, since0_err) = run_hogman(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "inbox",
            "--watch",
            "--since",
            "0",
            "--pen",
            "ergo-pen",
        ],
    )
    .await;
    assert!(!since0_ok, "--watch --since 0 must fail closed");
    assert!(
        since0_err.contains("(pass --from-start to replay from the beginning)"),
        "expected --from-start hint:\n{since0_err}"
    );

    // 4. `hogman inbox --watch --shouts --from-start --json` replays ONLY shouts and streams
    //    newly arriving `ShoutReceived` events while ignoring DMs!
    let mut watch_child = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &alice_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "--json",
            "inbox",
            "--watch",
            "--shouts",
            "--from-start",
            "--pen",
            "ergo-pen",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn inbox --watch --shouts");

    let mut lines = BufReader::new(watch_child.stdout.take().unwrap()).lines();
    let s1: serde_json::Value = serde_json::from_str(
        &tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .expect("expected shout 1"),
    )
    .unwrap();
    let s2: serde_json::Value = serde_json::from_str(
        &tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .expect("expected shout 2"),
    )
    .unwrap();
    assert_eq!(s1["kind"], "shout");
    assert_eq!(s1["body"], "shout-one");
    assert_eq!(s2["kind"], "shout");
    assert_eq!(s2["body"], "shout-two");
    assert_eq!(s2["pinned"], true);

    // Persist + publish a live DM (must be ignored!) AND a live shout (must be streamed!).
    {
        let store = ClientStore::open(alice_dir.clone()).unwrap();
        append_inbox_entries(
            &store,
            &gid,
            &[
                InboxEntry {
                    kind: InboxKind::DirectText,
                    sender_pubkey_hex: bob_pk.to_hex(),
                    msg_id_hex: hex::encode(live_dm_id),
                    sent_at_unix: now_unix,
                    received_at_unix: now_unix,
                    shout_seq: None,
                    body_text: "live-dm-ignored".to_owned(),
                },
                InboxEntry {
                    kind: InboxKind::Shout,
                    sender_pubkey_hex: bob_pk.to_hex(),
                    msg_id_hex: hex::encode(live_shout_id),
                    sent_at_unix: now_unix + 1,
                    received_at_unix: now_unix + 1,
                    shout_seq: Some(3),
                    body_text: "shout-live-three".to_owned(),
                },
            ],
        )
        .unwrap();
    }
    alice_daemon.event_bus().publish(DaemonEvent::MessageReceived {
        pen: "ergo-pen".to_owned(),
        group_id: gid.to_hex(),
        kind: "dm".to_owned(),
        msg_id: hex::encode(live_dm_id),
        sender_peer_id: bob_pk.to_hex(),
        app: None,
        received_at_unix: now_unix,
    });
    alice_daemon.event_bus().publish(DaemonEvent::ShoutReceived {
        pen: "ergo-pen".to_owned(),
        group_id: gid.to_hex(),
        msg_id: hex::encode(live_shout_id),
        sender_peer_id: bob_pk.to_hex(),
        received_at_unix: now_unix + 1,
    });

    let s3: serde_json::Value = serde_json::from_str(
        &tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .expect("expected live shout 3"),
    )
    .unwrap();
    assert_eq!(s3["kind"], "shout");
    assert_eq!(s3["body"], "shout-live-three");
    assert_eq!(s3["shout_seq"], 3);

    let _ = watch_child.kill().await;
    let _ = watch_child.wait().await;
    alice_daemon.shutdown().await;
    reg.shutdown().await;
}

/// `#5608` / `RT-1` live isolation test: `DaemonEvent::DialStateChanged` MUST be delivered to
/// host-only `ipc.sock` (`hogman events`) and MUST NEVER cross onto opt-in container
/// `api.sock` `GET /v1/events`, while `DirectoryUpdated` reaches both.
#[tokio::test]
async fn rt1_5608_dial_state_changed_reaches_ipc_events_and_is_strictly_hidden_from_api_sock() {
    let reg = MockRegistry::start().await;
    let work = TempDirGuard::new("rt1-5608");
    let state_dir = work.path().join("alice");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let reg_url_str = reg.url_str();
    let init = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "iso-pen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "host-box",
            "--registry",
            &reg_url_str,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid_hex = init["group_id"].as_str().unwrap().to_owned();

    // Explicitly enable opt-in `api.sock` for `iso-pen`.
    let dev_api_cfg = serde_json::json!({
        "enabled": true,
        "allowed_pens": [gid_hex],
    });
    write_private_file(
        &developer_api_config_path(&state_dir),
        serde_json::to_vec_pretty(&dev_api_cfg).unwrap().as_slice(),
    );

    let ipc_sock = default_ipc_socket_path(&state_dir);
    let api_sock = default_api_socket_path(&state_dir);
    let mut cfg = DaemonConfig::new(state_dir.clone());
    cfg.ipc_socket_path = Some(ipc_sock.clone());
    cfg.api_socket_path = Some(api_sock.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.sync_interval = Duration::from_secs(300);
    let daemon = DaemonRuntime::start(cfg).await.expect("start daemon");
    assert!(
        daemon.is_api_server_running().await,
        "api.sock must be running for #5608 isolation test"
    );

    // 1. Subscribe on host-only `ipc.sock` (`hogman events` consumer pool).
    let mut ipc_events = subscribe_events_via_daemon_ipc(
        &ipc_sock,
        Some(gid_hex.clone()),
        EventsConsumer::EventsCli,
    )
    .await
    .expect("subscribe ipc.sock events");

    // 2. Subscribe on container `api.sock` `GET /v1/events` (NDJSON).
    let api_stream = UnixStream::connect(&api_sock)
        .await
        .expect("connect api.sock");
    let (mut api_sender, api_conn) = hyper::client::conn::http1::handshake(TokioIo::new(api_stream))
        .await
        .expect("api.sock http1 handshake");
    let api_conn_task = tokio::spawn(async move {
        let _ = api_conn.await;
    });
    let api_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/events?pen=iso-pen")
        .header(header::HOST, "localhost")
        .header(header::ACCEPT, "application/x-ndjson")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let api_resp = api_sender
        .send_request(api_req)
        .await
        .expect("GET /v1/events");
    assert_eq!(api_resp.status(), StatusCode::OK);
    let mut api_body = api_resp.into_body();

    // Allow the background SSE/NDJSON forwarder task to register its bus subscription cleanly.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Emit `DialStateChanged` (host-only!) followed by `DirectoryUpdated` (API-visible).
    let dial_ev = DaemonEvent::DialStateChanged {
        pen: "iso-pen".to_owned(),
        group_id: gid_hex.clone(),
        name: "tickets".to_owned(),
        service: "tickets".to_owned(),
        peer_id: "ab".repeat(32),
        state: "connected".to_owned(),
        reason: None,
    };
    assert!(!dial_ev.is_api_visible());
    let dir_ev = DaemonEvent::DirectoryUpdated {
        pen: "iso-pen".to_owned(),
        group_id: gid_hex.clone(),
        owner_epoch: 1,
        gmk_epoch: 2,
        dir_seq: 9,
        directory_etag: "1:2:9".to_owned(),
    };
    assert!(dir_ev.is_api_visible());

    daemon.event_bus().publish(dial_ev.clone());
    daemon.event_bus().publish(dir_ev.clone());

    // 4. Host-only `ipc.sock` MUST receive BOTH events in order (`DialStateChanged` then `DirectoryUpdated`).
    let ipc_ev1 = tokio::time::timeout(Duration::from_secs(3), ipc_events.next_event())
        .await
        .expect("ipc ev1 timeout")
        .expect("ipc ev1 ok")
        .expect("ipc ev1 some");
    let ipc_ev2 = tokio::time::timeout(Duration::from_secs(3), ipc_events.next_event())
        .await
        .expect("ipc ev2 timeout")
        .expect("ipc ev2 ok")
        .expect("ipc ev2 some");
    assert_eq!(ipc_ev1, dial_ev, "ipc.sock must receive DialStateChanged");
    assert_eq!(ipc_ev2, dir_ev, "ipc.sock must receive DirectoryUpdated");

    // 5. Container `api.sock` `GET /v1/events` MUST receive ONLY `DirectoryUpdated` and NEVER `DialStateChanged`!
    let first_frame = tokio::time::timeout(Duration::from_secs(3), api_body.frame())
        .await
        .expect("api.sock frame timeout")
        .expect("api.sock stream open")
        .expect("api.sock frame ok");
    let frame_bytes = first_frame.into_data().expect("data frame");
    let frame_str = String::from_utf8(frame_bytes.to_vec()).unwrap();
    assert!(
        !frame_str.contains("dial_state_changed") && !frame_str.contains("tickets"),
        "DialStateChanged leaked onto api.sock (#5608): {frame_str:?}"
    );
    let parsed: DaemonEvent = serde_json::from_str(frame_str.trim()).unwrap();
    assert_eq!(
        parsed, dir_ev,
        "api.sock first event must be DirectoryUpdated (DialStateChanged must be dropped)"
    );

    drop(api_body);
    api_conn_task.abort();
    drop(ipc_events);
    daemon.shutdown().await;
    reg.shutdown().await;
}

/// Live PR 3 `api.sock` E2E test:
/// - `GET /v1/pens/{pen}/shares` keeps `shares[]` strictly `Web | Folder | Game` (non-null
///   `fqdn: String` & `cert_ready: bool`) and returns additive `stream_services[]` from
///   `resolve_effective_stream_services`.
/// - `GET /v1/events` emits `DaemonEvent::StreamShareUpdated` (`action: "added"` / `"removed"`)
///   when a host publishes/removes a persistent stream listener and the daemon syncs!
#[tokio::test]
async fn pr3_api_sock_shares_exposes_stream_services_and_events_emits_stream_share_updated() {
    let reg = MockRegistry::start().await;
    let reg_url_str = reg.url_str();
    let work = TempDirGuard::new("pr3-api-streams");
    let host_dir = work.path().join("host");
    let client_dir = work.path().join("client");
    for d in [&host_dir, &client_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "apilab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "srv",
            "--registry",
            &reg_url_str,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid_hex = init["group_id"].as_str().unwrap().to_owned();
    let host_pk_hex = init["device_pubkey"].as_str().unwrap().to_owned();

    let (client_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &client_dir, "apilab", &reg_url_str, "bob", "agent-box", false, false,
    )
    .await;
    for d in [&host_dir, &client_dir] {
        let _ = run_hogman_json(
            d,
            &["--allow-insecure-http", "--json", "sync", "--pen", "apilab"],
        )
        .await;
    }

    // Host publishes one Web share `docs` (`shares.json`).
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "docs",
            "http://127.0.0.1:18088",
            "--pen",
            "apilab",
            "--no-wait",
        ],
    )
    .await;

    // Enable opt-in `api.sock` on Bob's client daemon for `apilab`.
    let dev_api_cfg = serde_json::json!({
        "enabled": true,
        "allowed_pens": [gid_hex],
    });
    write_private_file(
        &developer_api_config_path(&client_dir),
        serde_json::to_vec_pretty(&dev_api_cfg).unwrap().as_slice(),
    );

    let api_sock = default_api_socket_path(&client_dir);
    let mut cfg = DaemonConfig::new(client_dir.clone());
    cfg.ipc_socket_path = Some(default_ipc_socket_path(&client_dir));
    cfg.api_socket_path = Some(api_sock.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.sync_interval = Duration::from_secs(300);
    let client_daemon = DaemonRuntime::start(cfg).await.expect("start client daemon");
    client_daemon.trigger_sync("apilab").await.expect("initial sync");

    // 1. Before any stream listener: `shares[]` has `docs`, `stream_services[]` is empty.
    let (st0, body0) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/pens/apilab/shares",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st0, StatusCode::OK);
    let v0: serde_json::Value = serde_json::from_slice(&body0).unwrap();
    assert_eq!(v0["shares"].as_array().unwrap().len(), 1);
    assert_eq!(v0["shares"][0]["share_slug"], "docs");
    assert!(v0["shares"][0]["fqdn"].is_string());
    assert!(v0["shares"][0]["cert_ready"].is_boolean());
    assert_eq!(v0["stream_services"].as_array().unwrap().len(), 0);

    // 2. Subscribe to `GET /v1/events?pen=apilab` (NDJSON) on `api.sock`.
    let api_stream = UnixStream::connect(&api_sock).await.expect("connect api.sock");
    let (mut api_sender, api_conn) = hyper::client::conn::http1::handshake(TokioIo::new(api_stream))
        .await
        .expect("api.sock http1 handshake");
    let api_conn_task = tokio::spawn(async move {
        let _ = api_conn.await;
    });
    let api_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/events?pen=apilab")
        .header(header::HOST, "localhost")
        .header(header::ACCEPT, "application/x-ndjson")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let api_resp = api_sender.send_request(api_req).await.expect("GET /v1/events");
    assert_eq!(api_resp.status(), StatusCode::OK);
    let mut api_body = api_resp.into_body();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Host persists stream `tickets` via `hogman.toml` + `hogman apply` -> Bob syncs ->
    //    `api.sock` `/v1/events` receives `StreamShareUpdated(action="added")` AND
    //    `GET /v1/pens/apilab/shares` keeps `shares[]` unchanged (`docs` only) while returning
    //    `stream_services: [tickets]`!
    let add_stream_toml = work.path().join("add-stream.toml");
    std::fs::write(
        &add_stream_toml,
        format!(
            "version = 1\n\n[pens.apilab.listeners.tickets]\ntarget = \"127.0.0.1:18099\"\nallow_peers = [\"{}\"]\nhttp_identity = true\nallow_loopback_identity_headers = true\n",
            client_pk.to_hex()
        ),
    )
    .unwrap();
    let apply_add = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "apply",
            add_stream_toml.to_str().unwrap(),
            "--yes",
            "--allow-unsafe",
        ],
    )
    .await;
    assert_eq!(apply_add["ok"], true, "apply add stream failed: {apply_add}");
    client_daemon
        .trigger_sync("apilab")
        .await
        .expect("sync after stream add");

    let added_frame = tokio::time::timeout(Duration::from_secs(3), api_body.frame())
        .await
        .expect("added frame timeout")
        .expect("stream open")
        .expect("added frame ok")
        .into_data()
        .expect("data frame");
    let added_ev: DaemonEvent =
        serde_json::from_str(std::str::from_utf8(&added_frame).unwrap().trim()).unwrap();
    assert_eq!(
        added_ev,
        DaemonEvent::StreamShareUpdated {
            pen: "apilab".to_owned(),
            group_id: gid_hex.clone(),
            slug: "tickets".to_owned(),
            host_peer_id: host_pk_hex.clone(),
            action: "added".to_owned(),
        }
    );

    let (st1, body1) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/pens/apilab/shares",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let v1: serde_json::Value = serde_json::from_slice(&body1).unwrap();
    assert_eq!(
        v1["shares"].as_array().unwrap().len(),
        1,
        "RT-4: Stream must NEVER enter api.sock shares[]"
    );
    assert_eq!(v1["shares"][0]["share_slug"], "docs");
    let ss1 = v1["stream_services"].as_array().unwrap();
    assert_eq!(ss1.len(), 1);
    assert_eq!(ss1[0]["slug"], "tickets");
    assert_eq!(ss1[0]["host_peer_id"], host_pk_hex);
    assert_eq!(ss1[0]["host_handle"], "alice");
    assert_eq!(ss1[0]["host_device_name"], "srv");
    assert_eq!(ss1[0]["http_identity"], true);
    assert_eq!(ss1[0]["allow_relay"], false);
    assert_eq!(ss1[0]["local_owned"], false);

    // 4. Host removes persistent stream `tickets` via `hogman apply --prune` (preserving `docs`) ->
    //    Bob syncs -> `api.sock` `/v1/events` receives `StreamShareUpdated(action="removed")` AND
    //    `stream_services[]` is empty!
    let rem_stream_toml = work.path().join("rem-stream.toml");
    std::fs::write(
        &rem_stream_toml,
        "version = 1\n\n[pens.apilab.shares.docs]\nkind = \"web\"\ntarget = \"http://127.0.0.1:18080\"\n",
    )
    .unwrap();
    let apply_rem = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "apply",
            rem_stream_toml.to_str().unwrap(),
            "--prune",
            "--yes",
        ],
    )
    .await;
    assert_eq!(apply_rem["ok"], true, "apply remove stream failed: {apply_rem}");
    client_daemon
        .trigger_sync("apilab")
        .await
        .expect("sync after stream remove");

    let rem_frame = tokio::time::timeout(Duration::from_secs(3), api_body.frame())
        .await
        .expect("removed frame timeout")
        .expect("stream open")
        .expect("removed frame ok")
        .into_data()
        .expect("data frame");
    let rem_ev: DaemonEvent =
        serde_json::from_str(std::str::from_utf8(&rem_frame).unwrap().trim()).unwrap();
    assert_eq!(
        rem_ev,
        DaemonEvent::StreamShareUpdated {
            pen: "apilab".to_owned(),
            group_id: gid_hex,
            slug: "tickets".to_owned(),
            host_peer_id: host_pk_hex,
            action: "removed".to_owned(),
        }
    );

    let (st2, body2) = unix_http_request(
        &api_sock,
        Method::GET,
        "/v1/pens/apilab/shares",
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let v2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!(v2["shares"].as_array().unwrap().len(), 1);
    assert_eq!(v2["stream_services"].as_array().unwrap().len(), 0);

    drop(api_body);
    api_conn_task.abort();
    client_daemon.shutdown().await;
    reg.shutdown().await;
}
