//! End-to-end integration tests for Content-Blind PO Box Wakes PR 3:
//! - Live `api.sock` DM/App trigger + `400` reject unknown fields + `/shouts` 0 wakes +
//!   `/v1/events` filtering all 4 wake events while `ipc.sock` `events` delivers them.
//! - Live `ipc.sock` `wake_notify` handoff + standalone inline fallback + negative validation.
//! - `sync_loop::handle_pobox_wake_with_bus` emitting host-only `WakeConfigReceived` /
//!   `WakeConfigRotated` (never `MessageReceived`).
//! - Revoked `published_wakers` Design v2.1 §4.2 stderr warnings across `hogman sync`,
//!   `hogman inbox`, `hogman kick`, and deduplicated `DaemonEvent::WakeRotationRequired` in
//!   `hogman daemon`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;

use url::Url;

use hogman_dag::pobox::{
    MailBody, SignedWakeConfig, WAKE_CONFIG_VERSION, WakeAction, WakeUpsertConfig,
};
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, Ed25519Signature, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GroupId, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
    WrapAlg, compute_key_commit, derive_pen_transport_key, encrypt_directory, sign_device_pop,
    sign_genesis_freshness_attestation, wrap_gmk,
};

use crate::cli::pobox::{
    collect_inbox_revoked_waker_warnings, dispatch_cli_post_send_wakes_with_executor,
};
use crate::cli::{ApprovePromptIo, execute_kick_with_io, execute_sync_with_io};
use crate::mock_registry::MockRegistry;
use crate::ops::pobox::{RecipientTarget, send_direct_message};
use crate::ops::wake_http::{WakeHttpBoxFuture, WakeHttpExecutor, WakeHttpOutcome};
use crate::ops::{
    load_or_init_master_seed, store_device_hybrid_kem, store_owner_secret_key, store_pen_gmk,
    unix_now_secs,
};
use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{
    ClientStore, LocalManualWakeInput, PenClientRecord, WakeHookSecrets, open_device_keychains,
    record_published_waker_atomic, set_local_manual_wake_atomic, trust_wake_binding_atomic,
};

use super::ipc::{MAX_WAKE_NOTIFY_DEVICES, validate_wake_notify_fields};
use super::sync_loop::{PoboxWake, handle_pobox_wake_with_bus};
use super::{DaemonConfig, DaemonEvent, DaemonEventBus, DaemonRuntime};

#[cfg(unix)]
use super::{
    DeveloperApiConfig, EventsConsumer, default_api_socket_path, default_ipc_socket_path,
    developer_api_config_path, notify_wake_via_daemon_ipc, subscribe_events_via_daemon_ipc,
};

fn unique_tmp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

struct RecordingMockExecutor {
    calls: AtomicUsize,
    called_bots: Mutex<Vec<Ed25519PublicKey>>,
    outcome: Mutex<WakeHttpOutcome>,
}

impl RecordingMockExecutor {
    fn new(outcome: WakeHttpOutcome) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            called_bots: Mutex::new(Vec::new()),
            outcome: Mutex::new(outcome),
        })
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn called_bots(&self) -> Vec<Ed25519PublicKey> {
        self.called_bots.lock().unwrap().clone()
    }
}

impl WakeHttpExecutor for RecordingMockExecutor {
    fn execute_wake<'a>(
        &'a self,
        _pen_slug: &'a str,
        bot_device_pubkey: &'a Ed25519PublicKey,
        _secrets: &'a WakeHookSecrets,
    ) -> WakeHttpBoxFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.called_bots.lock().unwrap().push(*bot_device_pubkey);
        let out = *self.outcome.lock().unwrap();
        Box::pin(async move { out })
    }
}

struct CaptureIo {
    prompts: String,
    output: String,
}

impl CaptureIo {
    fn new() -> Self {
        Self {
            prompts: String::new(),
            output: String::new(),
        }
    }
}

impl ApprovePromptIo for CaptureIo {
    fn write_prompt(&mut self, text: &str) -> io::Result<()> {
        self.prompts.push_str(text);
        Ok(())
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(None)
    }

    fn write_output(&mut self, text: &str) -> io::Result<()> {
        self.output.push_str(text);
        Ok(())
    }
}

struct DeviceNode {
    state_dir: PathBuf,
    sk_device: Ed25519SecretKey,
    pk_device: Ed25519PublicKey,
}

struct LiveWakePenFixture {
    root: PathBuf,
    _registry: MockRegistry,
    reg_url: Url,
    group_id: GroupId,
    pen_slug: String,
    owner: DeviceNode,
    bot_a: DeviceNode,
    bot_b: DeviceNode,
    waker: DeviceNode,
    state: AuthorityState,
    dir: DirectorySnapshot,
}

impl Drop for LiveWakePenFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl LiveWakePenFixture {
    async fn setup(tag: &str) -> Self {
        hogman_net::ensure_crypto_provider();
        let root = unique_tmp_dir(tag);
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = unix_now_secs();
        let pen_slug = "wakelab".to_owned();

        let init_node = |sub: &str| -> (DeviceNode, hogman_dag::HybridKemPublicKey) {
            let state_dir = root.join(sub);
            std::fs::create_dir_all(&state_dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let kc = open_device_keychains(&state_dir).unwrap();
            let seed = load_or_init_master_seed(&kc).unwrap();
            let sk_device = derive_pen_transport_key(&seed, &group_id);
            let pk_device = sk_device.public_key();
            let kp = HybridKemKeyPair::generate().unwrap();
            let ek = kp.public_key().unwrap();
            store_device_hybrid_kem(&kc, group_id, &kp).unwrap();
            store_pen_gmk(&kc, group_id, &gmk).unwrap();
            (
                DeviceNode {
                    state_dir,
                    sk_device,
                    pk_device,
                },
                ek,
            )
        };

        let (owner, owner_ek) = init_node("owner");
        let (bot_a, bot_a_ek) = init_node("bot-a");
        let (bot_b, bot_b_ek) = init_node("bot-b");
        let (waker, waker_ek) = init_node("waker");

        let owner_kc = open_device_keychains(&owner.state_dir).unwrap();
        store_owner_secret_key(&owner_kc, group_id, &owner_sk).unwrap();

        let mut dir = DirectorySnapshot {
            pen_name: "Wake Lab".to_owned(),
            pen_slug: pen_slug.clone(),
            ..Default::default()
        };
        dir.members.insert(
            owner.pk_device,
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-box".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bot_a.pk_device,
            MemberProfile {
                handle: "bota".to_owned(),
                device_name: "worker-a".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bot_b.pk_device,
            MemberProfile {
                handle: "botb".to_owned(),
                device_name: "worker-b".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            waker.pk_device,
            MemberProfile {
                handle: "waker".to_owned(),
                device_name: "waker-box".to_owned(),
                member_id: None,
            },
        );

        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let owner_wrap = wrap_gmk(&gmk, &owner_ek, &group_id, 1, 1, &owner.pk_device).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_sk.public_key(), &dir).unwrap();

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
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: owner.pk_device,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek.clone(),
                initial_device_pop: sign_device_pop(&owner.sk_device, &group_id, &owner_ek)
                    .unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: owner_wrap.clone(),
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        let owner_wrap_upload =
            WrapUpload::from_wrapped_gmk(1, 1, &owner.pk_device, &owner_wrap).unwrap();
        client
            .create_pen(&owner_sk, &genesis, &[owner_wrap_upload], None)
            .await
            .unwrap();

        let mut state = AuthorityState::from_genesis(genesis).unwrap();
        for (node, ek) in [(&bot_a, &bot_a_ek), (&bot_b, &bot_b_ek), (&waker, &waker_ek)] {
            let wrap = wrap_gmk(&gmk, ek, &group_id, 1, 1, &node.pk_device).unwrap();
            let add_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: node.pk_device,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(&node.sk_device, &group_id, ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap.clone(),
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            state.apply_entry(add_entry.clone(), None).unwrap();
            let upload = WrapUpload::from_wrapped_gmk(1, 1, &node.pk_device, &wrap).unwrap();
            client
                .append_entry(&owner_sk, &group_id, &add_entry, None, &[upload])
                .await
                .unwrap();
        }

        let signed_dir = hogman_dag::SignedDirectorySnapshot::sign(
            &owner_sk,
            group_id,
            1,
            1,
            1,
            &gmk,
            &dir,
        )
        .unwrap();
        client
            .put_directory(
                &group_id,
                &owner_sk,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();

        for node in [&owner, &bot_a, &bot_b, &waker] {
            let mut store = ClientStore::open(node.state_dir.clone()).unwrap();
            let mut rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                pen_slug.clone(),
                "pens.example".to_owned(),
                node.pk_device,
                owner_sk.public_key(),
                rec_bundle.pk_recovery,
                1,
                1,
                1,
                state.head_seq(),
                state.head_hash(),
                reg_url.clone(),
                vec![],
                None,
            );
            rec.record_verified_authority_head(&state);
            rec.directory = Some(dir.clone());
            rec.directory_seq = 1;
            store.upsert_pen(rec).unwrap();
            store.save_pen_authority_log(&state).unwrap();
        }

        Self {
            root,
            _registry: registry,
            reg_url,
            group_id,
            pen_slug,
            owner,
            bot_a,
            bot_b,
            waker,
            state,
            dir,
        }
    }

    fn seed_trusted_binding(&self, state_dir: &Path, bot_pk: &Ed25519PublicKey, host: &str) {
        let now = unix_now_secs();
        set_local_manual_wake_atomic(
            state_dir,
            &self.group_id,
            bot_pk,
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url: format!("https://{host}/v1/secret-hook-path-01"),
                    authorization: Some("Bearer wake-test-canary-token-21".to_owned()),
                    accept: Some("application/json".to_owned()),
                    static_body: br#"{"wake":"ping"}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 50,
                expires_at_unix: Some(now + 86_400),
            },
            now,
        )
        .unwrap();
    }
}

#[test]
fn validate_wake_notify_fields_rejects_invalid_empty_and_oversize_requests() {
    let gid_hex = GroupId([0xaa; 32]).to_hex();
    let pk = Ed25519SecretKey::generate().unwrap().public_key();

    assert!(validate_wake_notify_fields("not-hex".to_owned(), vec![pk.to_hex()]).is_err());
    assert!(validate_wake_notify_fields(gid_hex.clone(), vec![]).is_err());
    assert!(validate_wake_notify_fields(gid_hex.clone(), vec!["bad-pk".to_owned()]).is_err());

    let too_many: Vec<String> = (0..=MAX_WAKE_NOTIFY_DEVICES)
        .map(|_| Ed25519SecretKey::generate().unwrap().public_key().to_hex())
        .collect();
    assert!(validate_wake_notify_fields(gid_hex.clone(), too_many).is_err());

    // Duplicate pubkeys are deduplicated preserving order.
    let valid = validate_wake_notify_fields(gid_hex, vec![pk.to_hex(), pk.to_hex()]).unwrap();
    assert_eq!(valid.recipient_devices, vec![pk]);
}

#[tokio::test]
async fn cli_post_send_wakes_dispatches_inline_when_daemon_ipc_absent() {
    let fx = LiveWakePenFixture::setup("hm-wake-cli-inline").await;
    fx.seed_trusted_binding(&fx.owner.state_dir, &fx.bot_a.pk_device, "hooks.bota.example");
    fx.seed_trusted_binding(&fx.owner.state_dir, &fx.bot_b.pk_device, "hooks.botb.example");

    let inline_mock = RecordingMockExecutor::new(WakeHttpOutcome::HttpStatus {
        status: 200,
        retry_after_secs: None,
        latency_ms: 3,
    });
    let notices = dispatch_cli_post_send_wakes_with_executor(
        &fx.owner.state_dir,
        &fx.group_id,
        &fx.state,
        &[fx.bot_a.pk_device, fx.bot_b.pk_device],
        inline_mock.as_ref(),
        unix_now_secs(),
    )
    .await;
    assert!(notices.is_empty());
    assert_eq!(inline_mock.count(), 2);
    assert_eq!(
        inline_mock.called_bots(),
        vec![fx.bot_a.pk_device, fx.bot_b.pk_device]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn live_api_sock_dm_and_app_trigger_wakes_rejects_unknown_fields_and_filters_events() {
    use bytes::Bytes;
    use http::{Method, Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let fx = LiveWakePenFixture::setup("hm-wake-api").await;
    fx.seed_trusted_binding(&fx.owner.state_dir, &fx.bot_a.pk_device, "hooks.bota.example");
    fx.seed_trusted_binding(&fx.owner.state_dir, &fx.bot_b.pk_device, "hooks.botb.example");

    // Enable opt-in api.sock for `wakelab`.
    let dev_api_cfg = DeveloperApiConfig {
        enabled: true,
        allowed_pens: vec![fx.pen_slug.clone()],
        allowed_dial_services: Vec::new(),
        allow_dial_relay: false,
    };
    let dev_cfg_path = developer_api_config_path(&fx.owner.state_dir);
    std::fs::write(&dev_cfg_path, serde_json::to_vec(&dev_api_cfg).unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dev_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mock_exec = RecordingMockExecutor::new(WakeHttpOutcome::HttpStatus {
        status: 200,
        retry_after_secs: None,
        latency_ms: 3,
    });
    let mut cfg = DaemonConfig::new(fx.owner.state_dir.clone());
    cfg.ipc_socket_path = Some(default_ipc_socket_path(&fx.owner.state_dir));
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let daemon = DaemonRuntime::start_with_wake_executor(
        cfg,
        Arc::clone(&mock_exec) as Arc<dyn WakeHttpExecutor>,
    )
    .await
    .expect("start daemon with mock wake executor");
    assert!(daemon.is_api_server_running().await);

    let api_sock = default_api_socket_path(&fx.owner.state_dir);
    let ipc_sock = default_ipc_socket_path(&fx.owner.state_dir);

    let post_api = |uri: &'static str, body: serde_json::Value| {
        let sock = api_sock.clone();
        async move {
            let stream = UnixStream::connect(&sock).await.unwrap();
            let io = TokioIo::new(stream);
            let (mut client, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::HOST, "localhost")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
                .unwrap();
            let resp = client.send_request(req).await.unwrap();
            let status = resp.status();
            let _ = resp.into_body().collect().await.unwrap();
            conn_task.abort();
            status
        }
    };

    // 1. DM to bot_a triggers wake (calls == 1).
    let st_dm = post_api(
        "/v1/pens/wakelab/messages",
        serde_json::json!({
            "peer_id": fx.bot_a.pk_device.to_hex(),
            "text": "hello bot a"
        }),
    )
    .await;
    assert_eq!(st_dm, StatusCode::OK);
    for _ in 0..60 {
        if mock_exec.count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(mock_exec.count(), 1);
    assert_eq!(mock_exec.called_bots(), vec![fx.bot_a.pk_device]);

    // 2. App AgentResult to bot_b triggers wake (calls == 2).
    let st_app = post_api(
        "/v1/pens/wakelab/messages",
        serde_json::json!({
            "peer_id": fx.bot_b.pk_device.to_hex(),
            "app": "agent-board.wake",
            "content_type": "application/json",
            "body": {"thread_id": "42"}
        }),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK);
    for _ in 0..60 {
        if mock_exec.count() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(mock_exec.count(), 2);
    assert_eq!(
        mock_exec.called_bots(),
        vec![fx.bot_a.pk_device, fx.bot_b.pk_device]
    );

    // 3. Unknown wake URL field rejected 400 Bad Request (`deny_unknown_fields`), 0 wakes.
    let st_bad = post_api(
        "/v1/pens/wakelab/messages",
        serde_json::json!({
            "peer_id": fx.bot_a.pk_device.to_hex(),
            "text": "bad",
            "wake_url": "https://evil.example/inject"
        }),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // 4. POST /v1/pens/wakelab/shouts returns 200 OK and triggers ZERO wakes.
    let st_shout = post_api(
        "/v1/pens/wakelab/shouts",
        serde_json::json!({"text": "pen-wide shout"}),
    )
    .await;
    assert_eq!(st_shout, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        mock_exec.count(),
        2,
        "shouts and rejected 400 requests must trigger ZERO wakes"
    );

    // 5. Live `/v1/events` (api.sock NDJSON) MUST filter out ALL 4 host-only wake events
    //    while host-only `ipc.sock` `events` delivers all 4 wake events + sentinel.
    let mut ipc_stream = subscribe_events_via_daemon_ipc(
        &ipc_sock,
        Some(fx.group_id.to_hex()),
        EventsConsumer::EventsCli,
    )
    .await
    .expect("subscribe ipc.sock events");

    let mut api_ev_stream = UnixStream::connect(&api_sock).await.unwrap();
    api_ev_stream
        .write_all(
            b"GET /v1/events?pen=wakelab HTTP/1.1\r\nHost: localhost\r\nAccept: application/x-ndjson\r\n\r\n",
        )
        .await
        .unwrap();
    let mut api_reader = BufReader::new(api_ev_stream);
    let mut status_line = String::new();
    api_reader.read_line(&mut status_line).await.unwrap();
    assert!(status_line.contains("200"), "unexpected status: {status_line}");
    loop {
        let mut hdr = String::new();
        api_reader.read_line(&mut hdr).await.unwrap();
        if hdr == "\r\n" || hdr.is_empty() {
            break;
        }
    }

    let gid_hex = fx.group_id.to_hex();
    let wake_events = vec![
        DaemonEvent::WakeConfigReceived {
            pen: fx.pen_slug.clone(),
            group_id: gid_hex.clone(),
            bot_peer_id: fx.bot_a.pk_device.to_hex(),
            config_seq: 1,
            state: "pending_consent".to_owned(),
            url_host: Some("hooks.bota.example".to_owned()),
            path_fp: Some("deadbeef".to_owned()),
        },
        DaemonEvent::WakeConfigRotated {
            pen: fx.pen_slug.clone(),
            group_id: gid_hex.clone(),
            bot_peer_id: fx.bot_a.pk_device.to_hex(),
            config_seq: 2,
            path_changed: true,
        },
        DaemonEvent::WakeCircuitBreakerTripped {
            pen: fx.pen_slug.clone(),
            group_id: gid_hex.clone(),
            bot_peer_id: fx.bot_a.pk_device.to_hex(),
            reason: "consecutive_4xx".to_owned(),
        },
        DaemonEvent::WakeRotationRequired {
            pen: fx.pen_slug.clone(),
            group_id: gid_hex.clone(),
            waker_peer_id: fx.waker.pk_device.to_hex(),
            url_host: "hooks.bota.example".to_owned(),
            config_seq: 3,
        },
    ];
    for ev in &wake_events {
        assert!(!ev.is_api_visible());
        daemon.event_bus().publish(ev.clone());
    }
    let sentinel = DaemonEvent::DirectoryUpdated {
        pen: fx.pen_slug.clone(),
        group_id: gid_hex,
        owner_epoch: 1,
        gmk_epoch: 1,
        dir_seq: 99,
        directory_etag: "1:1:99".to_owned(),
    };
    daemon.event_bus().publish(sentinel.clone());

    // Read chunked NDJSON from api.sock until sentinel arrives -> ZERO wake event types!
    let mut api_received_types = Vec::new();
    let api_read_res = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut line = String::new();
            let n = api_reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.starts_with('{') {
                let parsed: serde_json::Value = serde_json::from_str(trimmed).unwrap();
                let ev_type = parsed["type"].as_str().unwrap().to_owned();
                let is_sentinel = ev_type == "directory_updated" && parsed["dir_seq"] == 99;
                api_received_types.push(ev_type);
                if is_sentinel {
                    break;
                }
            }
        }
    })
    .await;
    assert!(api_read_res.is_ok(), "timed out waiting for sentinel on api.sock");
    assert_eq!(
        api_received_types,
        vec!["directory_updated"],
        "api.sock /v1/events MUST filter out all 4 host-only wake events"
    );

    // Read events from host-only ipc.sock -> MUST contain all 4 wake events + sentinel!
    let mut ipc_received_types = Vec::new();
    for _ in 0..10 {
        let ev = tokio::time::timeout(Duration::from_secs(3), ipc_stream.next_event())
            .await
            .expect("ipc.sock event timeout")
            .expect("ipc.sock read err")
            .expect("ipc.sock eof");
        ipc_received_types.push(ev.event_type().to_owned());
        if ev == sentinel {
            break;
        }
    }
    assert_eq!(
        ipc_received_types,
        vec![
            "wake_config_received",
            "wake_config_rotated",
            "wake_circuit_breaker_tripped",
            "wake_rotation_required",
            "directory_updated",
        ]
    );

    daemon.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn live_ipc_sock_wake_notify_handoff_and_standalone_fallback() {
    let fx = LiveWakePenFixture::setup("hm-wake-ipc").await;
    fx.seed_trusted_binding(&fx.owner.state_dir, &fx.bot_a.pk_device, "hooks.bota.example");
    fx.seed_trusted_binding(&fx.owner.state_dir, &fx.bot_b.pk_device, "hooks.botb.example");

    let daemon_mock = RecordingMockExecutor::new(WakeHttpOutcome::HttpStatus {
        status: 200,
        retry_after_secs: None,
        latency_ms: 2,
    });
    let mut cfg = DaemonConfig::new(fx.owner.state_dir.clone());
    cfg.ipc_socket_path = Some(default_ipc_socket_path(&fx.owner.state_dir));
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let daemon = DaemonRuntime::start_with_wake_executor(
        cfg,
        Arc::clone(&daemon_mock) as Arc<dyn WakeHttpExecutor>,
    )
    .await
    .expect("start daemon");

    // 1. With daemon running, CLI post-send helper hands off via `ipc.sock` `wake_notify`
    //    and does NOT run the inline executor.
    let cli_inline_mock = RecordingMockExecutor::new(WakeHttpOutcome::HttpStatus {
        status: 500,
        retry_after_secs: None,
        latency_ms: 5,
    });
    let notices = dispatch_cli_post_send_wakes_with_executor(
        &fx.owner.state_dir,
        &fx.group_id,
        &fx.state,
        &[fx.bot_a.pk_device],
        cli_inline_mock.as_ref(),
        unix_now_secs(),
    )
    .await;
    assert!(notices.is_empty());
    assert_eq!(cli_inline_mock.count(), 0, "daemon IPC handoff must bypass inline executor");
    for _ in 0..60 {
        if daemon_mock.count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(daemon_mock.count(), 1);
    assert_eq!(daemon_mock.called_bots(), vec![fx.bot_a.pk_device]);

    // Unknown pen rejected cleanly over ipc.sock.
    let ipc_sock = default_ipc_socket_path(&fx.owner.state_dir);
    let unknown_gid = GroupId([0xee; 32]);
    assert!(
        notify_wake_via_daemon_ipc(&ipc_sock, &unknown_gid, &[fx.bot_a.pk_device])
            .await
            .is_err()
    );

    // 2. Shut down daemon (ipc.sock gone) -> CLI falls back cleanly to inline best-effort wake
    //    and returns secret-free InlineWakeNotice on failure!
    daemon.shutdown().await;
    let fallback_notices = dispatch_cli_post_send_wakes_with_executor(
        &fx.owner.state_dir,
        &fx.group_id,
        &fx.state,
        &[fx.bot_b.pk_device],
        cli_inline_mock.as_ref(),
        unix_now_secs(),
    )
    .await;
    assert_eq!(cli_inline_mock.count(), 1, "standalone fallback must invoke inline executor once");
    assert_eq!(fallback_notices.len(), 1);
    assert_eq!(fallback_notices[0].http_status, Some(500));
    let warning = fallback_notices[0].format_warning();
    assert!(!warning.contains("hooks.botb.example"));
    assert!(!warning.contains("secret-hook-path-01"));
    assert!(!warning.contains("wake-test-canary-token-21"));
}

#[tokio::test]
async fn sync_loop_emits_host_only_wake_config_received_and_rotated_never_message_received() {
    let fx = LiveWakePenFixture::setup("hm-wake-sync-loop").await;
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let bus = DaemonEventBus::new();
    let mut rx = bus.subscribe();
    let now = unix_now_secs();

    let send_wake_cfg = |seq: u64, action: WakeAction| {
        let client = client.clone();
        let state = fx.state.clone();
        let dir = fx.dir.clone();
        let gid = fx.group_id;
        let bot_sk = Ed25519SecretKey::from_bytes(*fx.bot_a.sk_device.as_bytes());
        let bot_pk = fx.bot_a.pk_device;
        let waker_pk = fx.waker.pk_device;
        async move {
            let mut cfg = SignedWakeConfig {
                version: WAKE_CONFIG_VERSION,
                group_id: gid,
                bot_device_pubkey: bot_pk,
                waker_device_pubkey: waker_pk,
                config_seq: seq,
                action,
                sig: Ed25519Signature([0u8; 64]),
            };
            cfg.sign(&bot_sk).unwrap();
            send_direct_message(
                &client,
                &bot_sk,
                &state,
                &dir,
                RecipientTarget::Device(waker_pk),
                MailBody::WakeConfig(cfg.to_canonical_cbor().unwrap()),
                now,
            )
            .await
            .unwrap();
        }
    };

    // 1. Initial Upsert (seq=1) -> WakeConfigReceived { state: "pending_consent" }, 0 MessageReceived.
    send_wake_cfg(
        1,
        WakeAction::Upsert(WakeUpsertConfig {
            target_url: "https://hooks.bota.example/v1/path-a".to_owned(),
            authorization: Some("Bearer wake-test-canary-token-31".to_owned()),
            accept: None,
            static_body: br#"{"wake":1}"#.to_vec(),
            min_interval_secs: 60,
            max_per_day: 50,
            expires_at_unix: Some(now + 86_400),
        }),
    )
    .await;
    handle_pobox_wake_with_bus(
        &fx.waker.state_dir,
        &fx.group_id,
        &fx.reg_url,
        true,
        PoboxWake::Direct,
        Some(&bus),
        None,
    )
    .await;

    let ev1 = rx.try_recv().expect("expected WakeConfigReceived (pending_consent)");
    assert!(!ev1.is_api_visible());
    assert!(matches!(
        ev1,
        DaemonEvent::WakeConfigReceived {
            config_seq: 1,
            ref state,
            url_host: Some(ref h),
            path_fp: Some(_),
            ..
        } if state == "pending_consent" && h == "hooks.bota.example"
    ));
    assert!(rx.try_recv().is_err(), "must NEVER emit MessageReceived for WakeConfig");

    // Trust binding so seq=2 triggers same-host rotation.
    trust_wake_binding_atomic(
        &fx.waker.state_dir,
        &fx.group_id,
        &fx.bot_a.pk_device,
        "hooks.bota.example",
        None,
        None,
        now,
    )
    .unwrap();

    // 2. Same-host rotation with new path (seq=2) -> WakeConfigRotated { path_changed: true }.
    send_wake_cfg(
        2,
        WakeAction::Upsert(WakeUpsertConfig {
            target_url: "https://hooks.bota.example/v2/path-b".to_owned(),
            authorization: Some("Bearer wake-test-canary-token-32".to_owned()),
            accept: None,
            static_body: br#"{"wake":2}"#.to_vec(),
            min_interval_secs: 60,
            max_per_day: 50,
            expires_at_unix: Some(now + 86_400),
        }),
    )
    .await;
    handle_pobox_wake_with_bus(
        &fx.waker.state_dir,
        &fx.group_id,
        &fx.reg_url,
        true,
        PoboxWake::Direct,
        Some(&bus),
        None,
    )
    .await;
    let ev2 = rx.try_recv().expect("expected WakeConfigRotated");
    assert!(!ev2.is_api_visible());
    assert!(matches!(
        ev2,
        DaemonEvent::WakeConfigRotated {
            config_seq: 2,
            path_changed: true,
            ..
        }
    ));
    assert!(rx.try_recv().is_err());

    // 3. Different-host update (seq=3) -> WakeConfigReceived { state: "reconsent_required" }.
    send_wake_cfg(
        3,
        WakeAction::Upsert(WakeUpsertConfig {
            target_url: "https://hooks.other-host.example/v1/path-c".to_owned(),
            authorization: None,
            accept: None,
            static_body: br#"{"wake":3}"#.to_vec(),
            min_interval_secs: 60,
            max_per_day: 50,
            expires_at_unix: Some(now + 86_400),
        }),
    )
    .await;
    handle_pobox_wake_with_bus(
        &fx.waker.state_dir,
        &fx.group_id,
        &fx.reg_url,
        true,
        PoboxWake::Direct,
        Some(&bus),
        None,
    )
    .await;
    let ev3 = rx.try_recv().expect("expected WakeConfigReceived (reconsent_required)");
    assert!(!ev3.is_api_visible());
    assert!(matches!(
        ev3,
        DaemonEvent::WakeConfigReceived {
            config_seq: 3,
            ref state,
            url_host: Some(ref h),
            ..
        } if state == "reconsent_required" && h == "hooks.other-host.example"
    ));
    assert!(rx.try_recv().is_err());

    // 4. Clear (seq=4) -> WakeConfigReceived { state: "cleared" }.
    send_wake_cfg(4, WakeAction::Clear).await;
    handle_pobox_wake_with_bus(
        &fx.waker.state_dir,
        &fx.group_id,
        &fx.reg_url,
        true,
        PoboxWake::Direct,
        Some(&bus),
        None,
    )
    .await;
    let ev4 = rx.try_recv().expect("expected WakeConfigReceived (cleared)");
    assert!(!ev4.is_api_visible());
    assert!(matches!(
        ev4,
        DaemonEvent::WakeConfigReceived {
            config_seq: 4,
            ref state,
            url_host: None,
            path_fp: None,
            ..
        } if state == "cleared"
    ));
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn revoked_published_wakers_warnings_across_kick_sync_inbox_and_daemon_dedup() {
    let fx = LiveWakePenFixture::setup("hm-wake-rot-warn").await;
    let now = unix_now_secs();
    let waker_prefix = &fx.waker.pk_device.to_hex()[..12];

    // Record `waker` in `published_wakers` on BOTH owner (for kick test) and bot_a (for sync/inbox/daemon tests).
    record_published_waker_atomic(
        &fx.owner.state_dir,
        &fx.group_id,
        &fx.waker.pk_device,
        2,
        "hooks.owner-bot.example",
        now,
    )
    .unwrap();
    record_published_waker_atomic(
        &fx.bot_a.state_dir,
        &fx.group_id,
        &fx.waker.pk_device,
        5,
        "hooks.bota-trigger.example",
        now,
    )
    .unwrap();

    // 1. `hogman kick --yes --json`: stdout stays valid JSON, stderr (`prompts`) gets exact §4.2 warning!
    let mut kick_io = CaptureIo::new();
    execute_kick_with_io(
        &fx.owner.state_dir,
        true,
        true,
        fx.pen_slug.clone(),
        Some(fx.waker.pk_device.to_hex()),
        None,
        false,
        true,
        false,
        &mut kick_io,
    )
    .await
    .expect("kick waker");
    let kick_json: serde_json::Value =
        serde_json::from_str(&kick_io.output).expect("kick --json stdout must stay valid JSON");
    assert_eq!(kick_json["revoked_device"], fx.waker.pk_device.to_hex());
    assert!(
        kick_io.prompts.contains("WARNING: Previously authorized waker")
            && kick_io.prompts.contains("@waker/waker-box")
            && kick_io.prompts.contains(waker_prefix)
            && kick_io.prompts.contains("hooks.owner-bot.example")
            && kick_io.prompts.contains("hogman wake publish"),
        "missing expected §4.2 warning on kick stderr: {:?}",
        kick_io.prompts
    );

    // 2. `hogman sync --json` on bot_a: stdout stays valid JSON, stderr (`prompts`) gets exact §4.2 warning!
    let mut sync_io = CaptureIo::new();
    execute_sync_with_io(
        &fx.bot_a.state_dir,
        true,
        true,
        None,
        Some(fx.pen_slug.clone()),
        None,
        false,
        &mut sync_io,
    )
    .await
    .expect("sync bot_a");
    let _sync_json: serde_json::Value =
        serde_json::from_str(&sync_io.output).expect("sync --json stdout must stay valid JSON");
    assert!(
        sync_io.prompts.contains("WARNING: Previously authorized waker")
            && sync_io.prompts.contains(waker_prefix)
            && sync_io.prompts.contains("hooks.bota-trigger.example")
            && sync_io.prompts.contains("hogman wake publish"),
        "missing expected §4.2 warning on sync stderr: {:?}",
        sync_io.prompts
    );

    // 3. `hogman inbox` helper on bot_a returns exact §4.2 warning.
    let bot_a_store = ClientStore::open_readonly(fx.bot_a.state_dir.clone()).unwrap();
    let bot_a_state = bot_a_store
        .load_pen_authority_log_readonly(&fx.group_id)
        .unwrap()
        .unwrap();
    let inbox_warnings = collect_inbox_revoked_waker_warnings(
        &fx.bot_a.state_dir,
        &fx.group_id,
        &bot_a_state,
        Some(&fx.dir),
    );
    assert_eq!(inbox_warnings.len(), 1);
    assert!(inbox_warnings[0].contains("WARNING: Previously authorized waker"));
    assert!(inbox_warnings[0].contains("hooks.bota-trigger.example"));
    assert!(inbox_warnings[0].contains(waker_prefix));

    // 4. `hogman daemon` on bot_a emits host-only `WakeRotationRequired` ONCE and deduplicates
    //    across repeated `trigger_sync` / `refresh_from_store` passes!
    let mut cfg = DaemonConfig::new(fx.bot_a.state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let daemon = DaemonRuntime::start(cfg).await.expect("start bot_a daemon");
    let mut ev_rx = daemon.event_bus().subscribe();

    // Clear already-emitted cache via a fresh published_wakers seq bump (seq=6) so we observe
    // live emission + deduplication deterministically on `ev_rx`.
    record_published_waker_atomic(
        &fx.bot_a.state_dir,
        &fx.group_id,
        &fx.waker.pk_device,
        6,
        "hooks.bota-trigger.example",
        now + 10,
    )
    .unwrap();

    daemon.trigger_sync(&fx.pen_slug).await.expect("1st trigger_sync");
    daemon.trigger_sync(&fx.pen_slug).await.expect("2nd trigger_sync");
    daemon.refresh_from_store().await.expect("refresh_from_store");

    let mut rot_events = Vec::new();
    while let Ok(ev) = ev_rx.try_recv() {
        if let DaemonEvent::WakeRotationRequired { .. } = ev {
            assert!(!ev.is_api_visible());
            rot_events.push(ev);
        }
    }
    assert_eq!(
        rot_events.len(),
        1,
        "daemon must deduplicate WakeRotationRequired per (group_id, waker, host, seq), got {rot_events:?}"
    );
    assert!(matches!(
        &rot_events[0],
        DaemonEvent::WakeRotationRequired {
            waker_peer_id,
            url_host,
            config_seq: 6,
            ..
        } if waker_peer_id == &fx.waker.pk_device.to_hex() && url_host == "hooks.bota-trigger.example"
    ));

    daemon.shutdown().await;
}
