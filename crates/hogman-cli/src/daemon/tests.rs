use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use url::Url;

use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, ScopeSalt,
    ShareDefinition, SigAlg, SubPenId, SubPenProfile, UnsignedLogEntry, WrapAlg,
    compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
};

use crate::blind_proxy::ShareHostResolver;
use crate::native_host::{DaemonSnapshotSource, NativeHostSnapshot, NativePenEntry};

use super::resolver::{
    DynamicShareHostResolver, LivePenRouteTable, MAX_DAEMON_GOSSIP_ENTRIES,
    extract_recent_gossip_cbor,
};
use super::sync_loop::{SseEvent, SseLineParser};

fn sample_genesis_state() -> AuthorityState {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&sk_owner.public_key(), WrapAlg::X25519MlKem768)
            .unwrap();
    let sk_dev = Ed25519SecretKey::generate().unwrap();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let dev_pop = sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &sk_dev.public_key()).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let mut dir = DirectorySnapshot {
        pen_name: "Test Pen".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        sk_dev.public_key(),
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "laptop".to_owned(),
        },
    );
    let enc_dir = encrypt_directory(
        &gmk,
        &group_id,
        1,
        1,
        1,
        &sk_owner.public_key(),
        &dir,
    )
    .unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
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
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: sk_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: true,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    AuthorityState::from_genesis(genesis).unwrap()
}

#[test]
fn route_table_matches_root_and_subpen_shares_and_exposes_gossip() {
    let root_host = Ed25519SecretKey::generate().unwrap().public_key();
    let eng_host = Ed25519SecretKey::generate().unwrap().public_key();
    let eng_id = SubPenId::generate().unwrap();
    let relay_url = Url::parse("https://relay.example.net").unwrap();
    let direct_hint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41234);

    let mut dir = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    dir.subpens.insert(
        eng_id,
        SubPenProfile {
            name: "Engineering".to_owned(),
            slug: "eng".to_owned(),
            scope_salt: ScopeSalt::generate().unwrap(),
        },
    );
    dir.shares.insert(
        "app--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "app".to_owned(),
            display_name: "Root App".to_owned(),
            subpen_id: None,
            host_pubkey: root_host,
            grant_id: None,
        },
    );
    dir.shares.insert(
        "app--eng--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "app".to_owned(),
            display_name: "Eng App".to_owned(),
            subpen_id: Some(eng_id),
            host_pubkey: eng_host,
            grant_id: None,
        },
    );

    let state = sample_genesis_state();
    let gossip = extract_recent_gossip_cbor(&state, MAX_DAEMON_GOSSIP_ENTRIES);
    assert_eq!(gossip.len(), 1);

    let mut direct_addrs = HashMap::new();
    direct_addrs.insert(root_host, vec![direct_hint]);

    let table = Arc::new(RwLock::new(LivePenRouteTable::new(
        Some(dir),
        vec![relay_url.clone()],
        gossip.clone(),
        direct_addrs,
    )));
    let resolver = DynamicShareHostResolver::new(Arc::clone(&table));

    let root_label = ShareLabel::new("app", None, "myfarm").unwrap();
    let root_addr = resolver.resolve_host(&root_label).expect("root share resolved");
    assert_eq!(root_addr.peer_id, *root_host.as_bytes());
    assert_eq!(root_addr.relay_urls, vec![relay_url.clone()]);
    assert_eq!(root_addr.direct_addrs, vec![direct_hint]);

    let eng_label = ShareLabel::new("app", Some("eng"), "myfarm").unwrap();
    let eng_addr = resolver.resolve_host(&eng_label).expect("subpen share resolved");
    assert_eq!(eng_addr.peer_id, *eng_host.as_bytes());
    assert_eq!(eng_addr.relay_urls, vec![relay_url]);
    assert!(eng_addr.direct_addrs.is_empty());

    let missing_subpen = ShareLabel::new("app", Some("ops"), "myfarm").unwrap();
    assert!(resolver.resolve_host(&missing_subpen).is_none());

    let provider = resolver.gossip_provider();
    assert_eq!(provider(), gossip);

    // Clearing the table removes all routes & gossip immediately (revocation/freeze).
    table.write().unwrap().clear();
    assert!(resolver.resolve_host(&root_label).is_none());
    assert!(provider().is_empty());
}

#[test]
fn sse_line_parser_parses_events_and_enforces_frame_limit() {
    let mut parser = SseLineParser::new(256);
    let stream = b": keep-alive\n\nevent: log_entry\ndata: {\"seq\":2}\n\nevent: directory_updated\ndata: {\"dir_seq\":3}\n\n";
    let events = parser.push_bytes(stream).unwrap();
    assert_eq!(
        events,
        vec![
            SseEvent {
                event: Some("log_entry".to_owned()),
                data: "{\"seq\":2}".to_owned(),
            },
            SseEvent {
                event: Some("directory_updated".to_owned()),
                data: "{\"dir_seq\":3}".to_owned(),
            },
        ]
    );

    let oversized = vec![b'a'; 300];
    assert!(parser.push_bytes(&oversized).is_err());
}

#[derive(Debug)]
struct MutableSnapshotSource {
    current: Arc<RwLock<NativeHostSnapshot>>,
}

impl DaemonSnapshotSource for MutableSnapshotSource {
    fn fetch_snapshot(&self) -> crate::native_host::SnapshotFuture<'_> {
        let snap = self.current.read().unwrap().clone();
        Box::pin(async move { Ok(snap) })
    }
}

#[tokio::test]
async fn native_host_polling_watcher_forwards_live_port_and_quarantine_changes() {
    let initial = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("myfarm", "pens.example", 51234, true).unwrap(),
    ]);
    let shared = Arc::new(RwLock::new(initial.clone()));
    let source: Arc<dyn DaemonSnapshotSource> = Arc::new(MutableSnapshotSource {
        current: Arc::clone(&shared),
    });

    let cancel = CancellationToken::new();
    let (mut rx, task) = crate::cli::spawn_native_snapshot_watcher(
        source,
        Duration::from_millis(60),
        cancel.clone(),
    )
    .await;
    assert_eq!(*rx.borrow(), initial);

    let mut q_entry = NativePenEntry::new("myfarm", "pens.example", 0, false).unwrap();
    q_entry.quarantined = true;
    let updated = NativeHostSnapshot::v2(vec![q_entry]);
    *shared.write().unwrap() = updated.clone();

    tokio::time::timeout(Duration::from_secs(2), rx.changed())
        .await
        .expect("watcher should detect updated snapshot")
        .expect("watch channel open");
    assert_eq!(*rx.borrow(), updated);

    cancel.cancel();
    let _ = task.await;
}

#[test]
fn admin_dashboard_snapshot_omits_malicious_share_key_with_invalid_share_slug() {
    use std::collections::BTreeMap;

    use crate::state::{ClientStore, PenClientRecord};

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir_path = std::env::temp_dir().join(format!("hm-snap-mal-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir_path).unwrap();

    let mut store = ClientStore::open(dir_path.clone()).unwrap();
    let state = sample_genesis_state();
    let host_pk = *state.active_devices().keys().next().unwrap();

    let mut shares = BTreeMap::new();
    shares.insert(
        "app--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "app".to_owned(),
            display_name: "Legit App".to_owned(),
            subpen_id: None,
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    shares.insert(
        "evil.com/phish?x=".to_owned(),
        ShareDefinition {
            share_slug: "bad/slug".to_owned(),
            display_name: "Phish".to_owned(),
            subpen_id: None,
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    shares.insert(
        "orphan--missing--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "orphan".to_owned(),
            display_name: "Orphan".to_owned(),
            subpen_id: Some(SubPenId::generate().unwrap()),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );

    let rec = PenClientRecord::new_active(
        state.group_id(),
        state.genesis_hash(),
        "myfarm".to_owned(),
        "pens.example".to_owned(),
        host_pk,
        state.pk_owner(),
        state.pk_recovery(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.gmk_epoch(),
        state.head_seq(),
        state.head_hash(),
        Url::parse("https://registry.example.net").unwrap(),
        Vec::new(),
        Some(DirectorySnapshot {
            pen_name: "My Farm".to_owned(),
            pen_slug: "myfarm".to_owned(),
            shares,
            ..Default::default()
        }),
    );
    store.upsert_pen(rec).unwrap();

    let snap = super::snapshots::build_admin_dashboard_snapshot(&mut store, &HashMap::new());
    assert_eq!(snap.pens.len(), 1);
    assert_eq!(snap.pens[0].shares.len(), 1);
    assert_eq!(snap.pens[0].shares[0].share_slug, "app");
    assert_eq!(snap.pens[0].shares[0].fqdn, "app--myfarm.pens.example");
    assert!(
        !snap.pens[0]
            .shares
            .iter()
            .any(|s| s.fqdn.contains("evil.com") || s.fqdn.contains("phish"))
    );

    let _ = std::fs::remove_dir_all(&dir_path);
}

#[tokio::test]
async fn sse_watcher_rejects_registry_url_with_query_or_fragment() {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use super::sync_loop::{PenSseWatchParams, spawn_pen_sse_watcher, validate_sse_registry_url};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv_cancel = CancellationToken::new();
    let srv_cancel_c = srv_cancel.clone();
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = srv_cancel_c.cancelled() => break,
                res = listener.accept() => {
                    if res.is_ok() {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }
    });

    let clean = Url::parse(&format!("http://{addr}/prefix")).unwrap();
    assert!(validate_sse_registry_url(&clean, true).is_ok());

    for bad_str in [
        format!("http://{addr}?evil=1"),
        format!("http://{addr}#frag"),
        format!("http://{addr}/v2?since_seq=999"),
    ] {
        let bad_url = Url::parse(&bad_str).unwrap();
        assert!(
            validate_sse_registry_url(&bad_url, true).is_err(),
            "expected error for {bad_str}"
        );

        let sk = Ed25519SecretKey::generate().unwrap();
        let cancel = CancellationToken::new();
        let handle = spawn_pen_sse_watcher(PenSseWatchParams {
            group_id: hogman_dag::GroupId([7u8; 32]),
            registry_url: bad_url,
            sk_transport: sk,
            head_seq: Arc::new(AtomicU64::new(1)),
            sync_notify: Arc::new(Notify::new()),
            allow_insecure_http: true,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(100),
            cancel: cancel.clone(),
        });
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("SSE watcher must exit immediately on invalid query/fragment URL")
            .expect("watcher task should not panic");
    }

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "SSE watcher must never connect when registry_url carries query or fragment"
    );

    srv_cancel.cancel();
    let _ = accept_task.await;
}

#[tokio::test]
async fn concurrent_refresh_from_store_serializes_without_duplicate_proxies() {
    use hogman_dag::derive_pen_transport_key;

    use crate::ops::{load_or_init_master_seed, store_pen_gmk};
    use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

    hogman_net::ensure_crypto_provider();
    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-reconcile-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = LocalFileKeychain::open(state_dir.join("keys")).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();
    let state = sample_genesis_state();
    let gid = state.group_id();
    let sk_transport = derive_pen_transport_key(&master_seed, &gid);
    let gmk = Gmk::generate().unwrap();
    store_pen_gmk(&keychain, gid, &gmk).unwrap();

    let rec = PenClientRecord::new_active(
        gid,
        state.genesis_hash(),
        "myfarm".to_owned(),
        "pens.example".to_owned(),
        sk_transport.public_key(),
        state.pk_owner(),
        state.pk_recovery(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.gmk_epoch(),
        state.head_seq(),
        state.head_hash(),
        Url::parse("http://127.0.0.1:9").unwrap(),
        Vec::new(),
        Some(DirectorySnapshot {
            pen_name: "My Farm".to_owned(),
            pen_slug: "myfarm".to_owned(),
            ..Default::default()
        }),
    );
    store.upsert_pen(rec).unwrap();

    let mut cfg = super::DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let daemon = Arc::new(super::DaemonRuntime::start(cfg).await.expect("start daemon"));

    // Trigger a concurrent wave of refresh_from_store() calls while flipping pen_slug
    // to force restart serialization through reconcile_lock.
    {
        let store_lock = daemon.store_lock();
        let _guard = store_lock.lock().await;
        let mut s = ClientStore::open(state_dir.clone()).unwrap();
        let mut r = s.get_pen(&gid).unwrap().clone();
        r.pen_slug = "myfarm2".to_owned();
        s.upsert_pen(r).unwrap();
    }

    let mut futs = Vec::new();
    for _ in 0..6 {
        let d = Arc::clone(&daemon);
        futs.push(async move { d.refresh_from_store().await });
    }
    let results = futures_util::future::join_all(futs).await;
    for res in results {
        res.expect("concurrent refresh_from_store should succeed cleanly");
    }

    let ports = daemon.active_pen_ports().await;
    assert_eq!(ports.len(), 1);
    assert!(daemon.pen_proxy_addr(&gid).await.is_some());

    daemon.shutdown_shared().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[derive(Debug)]
struct CaptureConfirmGate {
    seen: Arc<std::sync::Mutex<Vec<crate::admin_ui::OwnerMutationRequest>>>,
    approve: bool,
}

impl crate::admin_ui::OwnerConfirmGate for CaptureConfirmGate {
    fn confirm(
        &self,
        request: &crate::admin_ui::OwnerMutationRequest,
    ) -> crate::admin_ui::ConfirmFuture<'_> {
        self.seen.lock().unwrap().push(request.clone());
        let approve = self.approve;
        Box::pin(async move {
            if approve {
                crate::admin_ui::OwnerConfirmDecision::Approved
            } else {
                crate::admin_ui::OwnerConfirmDecision::Denied("operator denied".to_owned())
            }
        })
    }
}

async fn daemon_test_http_exchange(addr: SocketAddr, req: &[u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(req).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                resp.extend_from_slice(&buf[..n]);
                if let Some(body_start) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head_str = String::from_utf8_lossy(&resp[..body_start]);
                    if let Some(cl_line) = head_str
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

async fn daemon_test_admin_login(addr: SocketAddr, code: &str) -> String {
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let body = format!("{{\"code\":\"{code}\"}}");
    let req = format!(
        "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp = daemon_test_http_exchange(addr, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "login failed: {resp}");
    let (_, json_str) = resp.split_once("\r\n\r\n").unwrap();
    serde_json::from_str::<serde_json::Value>(json_str).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn c1_c2_live_executor_builds_server_verified_prompts_and_pins_approve_pubkey() {
    use hogman_dag::{AddDeviceOp, CanonicalCbor, InviteSecret, InviteSubmission};
    use hogman_registry::api::{PublicApiState, build_public_router};
    use hogman_registry::relay_sync::RelaySyncService;
    use hogman_registry::store::{RegistryStore, StoreConfig};

    use crate::admin_ui::{AdminUiConfig, AdminUiServer, OwnerMutationKind, OwnerMutationRequest};
    use crate::ops::{
        commit_approve_invite, create_invite, format_device_fingerprint, prepare_approve_invite,
        store_device_hybrid_kem, store_pen_gmk,
    };
    use crate::registry_client::RegistryClient;
    use crate::state::{
        ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    };

    hogman_net::ensure_crypto_provider();
    hogman_registry::ensure_crypto_provider();

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work_dir = std::env::temp_dir().join(format!("hm-c1c2-live-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work_dir).unwrap();

    // Start real in-process hogman-registry.
    let reg_store = Arc::new(
        RegistryStore::open(
            &work_dir.join("registry.sqlite"),
            StoreConfig::new(vec!["https://relay.example.net".to_owned()]).unwrap(),
        )
        .unwrap(),
    );
    let relay_sync = Arc::new(RelaySyncService::new(reg_store.clone(), Vec::new(), None));
    let app = build_public_router(PublicApiState::new(reg_store, relay_sync));
    let reg_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let reg_url = Url::parse(&format!("http://{reg_addr}")).unwrap();
    let reg_cancel = CancellationToken::new();
    let reg_cancel_srv = reg_cancel.clone();
    let reg_task = tokio::spawn(async move {
        let _ = axum::serve(
            reg_listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { reg_cancel_srv.cancelled().await })
        .await;
    });

    // Provision pen with Owner (host) + Member alice ("work-laptop", PERSONAL DEVICE).
    let state_dir = work_dir.join("owner-state");
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = LocalFileKeychain::open(state_dir.join("keys")).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&sk_owner.public_key(), WrapAlg::X25519MlKem768)
            .unwrap();
    let sk_host = Ed25519SecretKey::generate().unwrap();
    let host_kem = HybridKemKeyPair::generate().unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(&sk_host, &group_id, &host_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &sk_host.public_key()).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();

    let alice_sk = Ed25519SecretKey::generate().unwrap();
    let alice_pk = alice_sk.public_key();
    let alice_kem = HybridKemKeyPair::generate().unwrap();
    let alice_ek = alice_kem.public_key().unwrap();
    let alice_pop = sign_device_pop(&alice_sk, &group_id, &alice_ek).unwrap();
    let alice_wrap = wrap_gmk(&gmk, &alice_ek, &group_id, 1, 1, &alice_pk).unwrap();

    let mut dir = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        sk_host.public_key(),
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "prod-server".to_owned(),
        },
    );
    dir.members.insert(
        alice_pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "work-laptop".to_owned(),
        },
    );
    let enc_dir = encrypt_directory(
        &gmk,
        &group_id,
        1,
        1,
        1,
        &sk_owner.public_key(),
        &dir,
    )
    .unwrap();

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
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
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: sk_host.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek,
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: host_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let add_alice = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(alice_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: alice_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: alice_ek,
            device_pop: alice_pop,
            is_host: false,
            device_wrap: alice_wrap,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add_alice.clone(), None).unwrap();

    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    reg_client.create_pen(&sk_owner, &genesis, &[]).await.unwrap();
    reg_client
        .append_entry(&sk_owner, &group_id, &add_alice, None, &[])
        .await
        .unwrap();

    keychain
        .store_secret(
            &KeychainSlot::owner_key(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_owner.as_bytes(),
        )
        .unwrap();
    store_device_hybrid_kem(&keychain, group_id, &host_kem).unwrap();
    store_pen_gmk(&keychain, group_id, &gmk).unwrap();

    let rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "myfarm".to_owned(),
        "pens.example".to_owned(),
        sk_host.public_key(),
        sk_owner.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        state.head_seq(),
        state.head_hash(),
        reg_url.clone(),
        Vec::new(),
        Some(dir),
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    // 1. C2: Send hostile summary + forged reactivated_devices to POST /api/owner/mutate.
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let exec = Arc::new(super::LiveAdminActionExecutor::standalone(
        state_dir.clone(),
        true,
    ));
    let srv = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: Arc::new(CaptureConfirmGate {
            seen: seen.clone(),
            approve: false,
        }),
        action_executor: Some(Arc::clone(&exec) as _),
        ..AdminUiConfig::default()
    })
    .await
    .unwrap();
    let addr = srv.local_addr();
    let port = addr.port();
    let origin = format!("http://127.0.0.1:{port}");
    let token = daemon_test_admin_login(addr, srv.initial_pairing_code()).await;

    let forged_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let hostile_body = serde_json::to_string(&OwnerMutationRequest {
        kind: OwnerMutationKind::RevokeDevice,
        pen_slug: "myfarm".to_owned(),
        target: alice_pk.to_hex(),
        summary: "totally harmless test".to_owned(),
        reactivated_devices: vec![crate::state::ReactivatedDevice {
            device_pubkey: forged_pk,
            revoked_at_seq: 1,
            handle: Some("fake".to_owned()),
            device_name: Some("fake".to_owned()),
        }],
    })
    .unwrap();
    let hostile_req = format!(
        "POST /api/owner/mutate HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{hostile_body}",
        hostile_body.len()
    );
    let resp = daemon_test_http_exchange(addr, hostile_req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");

    {
        let captured = seen.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let prompt = &captured[0];
        let alice_fp = format_device_fingerprint(&alice_pk);
        assert_eq!(prompt.kind, OwnerMutationKind::RevokeDevice);
        assert_eq!(prompt.pen_slug, "myfarm");
        assert!(prompt.target.contains(&alice_fp), "target={}", prompt.target);
        assert!(
            prompt.target.contains(&alice_pk.to_hex()),
            "target={}",
            prompt.target
        );
        assert!(
            !prompt.summary.contains("totally harmless test"),
            "hostile browser summary leaked: {}",
            prompt.summary
        );
        assert!(prompt.summary.contains("PERSONAL DEVICE"));
        assert!(prompt.summary.contains("alice"));
        assert!(prompt.summary.contains("work-laptop"));
        assert!(prompt.reactivated_devices.is_empty());
    }
    srv.shutdown().await;

    // 2. C1 + C2 ApproveDevice: prepare fetches & verifies Step-2 InviteSubmission so the
    //    confirmation prompt displays the server-verified submitter fingerprint + SERVER role
    //    (ignoring spoofed browser labels), and commits pinned to that verified pubkey!
    let inv = create_invite(&store, &keychain, "myfarm", 3600, false, true)
        .await
        .expect("create_invite");
    let inv_secret_bytes: [u8; 32] = hex::decode(&*inv.invite_secret_oob)
        .unwrap()
        .try_into()
        .unwrap();
    let inv_secret = InviteSecret::from_bytes(inv_secret_bytes);
    let invitee_sk = Ed25519SecretKey::generate().unwrap();
    let invitee_pk = invitee_sk.public_key();
    let invitee_kem = HybridKemKeyPair::generate().unwrap();
    let submission = InviteSubmission::create(
        &inv_secret,
        group_id,
        state.genesis_hash(),
        sk_owner.public_key(),
        inv.invite_id,
        &invitee_sk,
        SigAlg::Ed25519,
        invitee_kem.public_key().unwrap(),
    )
    .unwrap();
    reg_client
        .submit_invite(
            &group_id,
            &inv.invite_id,
            &inv_secret.submit_token(),
            &submission.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // Verify commit_approve_invite fails closed if pinned submitter_device_pubkey mismatches!
    let mut tampered_prepared = prepare_approve_invite(
        &mut store,
        &keychain,
        "myfarm",
        &hex::encode(inv.invite_id.as_bytes()),
        true,
        Some("new-srv".to_owned()),
        Some("box-1".to_owned()),
        true,
    )
    .await
    .expect("prepare_approve_invite");
    assert_eq!(tampered_prepared.submitter_device_pubkey, invitee_pk);
    tampered_prepared.submitter_device_pubkey = forged_pk;
    let pin_err = commit_approve_invite(&mut store, &keychain, &tampered_prepared, true)
        .await
        .expect_err("commit_approve_invite MUST fail closed if submitter pubkey changed");
    assert!(
        pin_err.to_string().contains("changed during confirmation"),
        "unexpected error: {pin_err}"
    );

    // Now approve via AdminUiServer -> confirm gate must see verified SERVER + fingerprint + invite_id.
    let approve_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let approve_srv = AdminUiServer::start(AdminUiConfig {
        owner_confirm_gate: Arc::new(CaptureConfirmGate {
            seen: approve_seen.clone(),
            approve: true,
        }),
        action_executor: Some(Arc::clone(&exec) as _),
        ..AdminUiConfig::default()
    })
    .await
    .unwrap();
    let a_addr = approve_srv.local_addr();
    let a_port = a_addr.port();
    let a_origin = format!("http://127.0.0.1:{a_port}");
    let a_tok = daemon_test_admin_login(a_addr, approve_srv.initial_pairing_code()).await;
    let inv_id_hex = hex::encode(inv.invite_id.as_bytes());
    let approve_body = serde_json::json!({
        "pen": "myfarm",
        "invite_id": inv_id_hex,
        "is_host": true,
        "handle": "spoofed-browser-label",
        "device_name": "spoofed-device",
    })
    .to_string();
    let approve_req = format!(
        "POST /api/actions/approve HTTP/1.1\r\nHost: 127.0.0.1:{a_port}\r\nOrigin: {a_origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {a_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{approve_body}",
        approve_body.len()
    );
    let approve_resp = daemon_test_http_exchange(a_addr, approve_req.as_bytes()).await;
    assert!(
        approve_resp.starts_with("HTTP/1.1 200 OK"),
        "approve failed: {approve_resp}"
    );

    {
        let captured = approve_seen.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let prompt = &captured[0];
        let invitee_fp = format_device_fingerprint(&invitee_pk);
        assert_eq!(prompt.kind, OwnerMutationKind::ApproveDevice);
        assert_eq!(prompt.pen_slug, "myfarm");
        assert!(prompt.target.contains(&invitee_fp));
        assert!(prompt.target.contains(&invitee_pk.to_hex()));
        assert!(prompt.summary.contains("SERVER"));
        assert!(prompt.summary.contains(&invitee_fp));
        assert!(prompt.summary.contains(&inv_id_hex));
        assert!(
            !prompt.summary.contains("spoofed-browser-label"),
            "approve prompt must NOT trust browser-supplied handle: {}",
            prompt.summary
        );
    }

    // 3. Snapshot builder Nit: verify mismatched share_key in directory.shares is skipped.
    let mut check_store = ClientStore::open(state_dir.clone()).unwrap();
    let mut r = check_store.get_pen(&group_id).unwrap().clone();
    let mut d = r.directory.clone().unwrap();
    d.shares.insert(
        "wrongkey--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "actual".to_owned(),
            display_name: "Wrong Key".to_owned(),
            subpen_id: None,
            host_pubkey: sk_host.public_key(),
            grant_id: None,
        },
    );
    d.shares.insert(
        "good--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "good".to_owned(),
            display_name: "Good Share".to_owned(),
            subpen_id: None,
            host_pubkey: sk_host.public_key(),
            grant_id: None,
        },
    );
    r.directory = Some(d);
    check_store.upsert_pen(r).unwrap();
    let snap = super::build_admin_dashboard_snapshot(&mut check_store, &HashMap::new());
    let share_slugs: Vec<&str> = snap.pens[0]
        .shares
        .iter()
        .map(|s| s.share_slug.as_str())
        .collect();
    assert_eq!(share_slugs, vec!["good"]);

    approve_srv.shutdown().await;
    reg_cancel.cancel();
    let _ = reg_task.await;
    let _ = std::fs::remove_dir_all(&work_dir);
}
