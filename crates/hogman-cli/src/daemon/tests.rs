use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use url::Url;

use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, ShareDefinition,
    SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop,
    wrap_gmk,
};

use crate::blind_proxy::ShareHostResolver;
use crate::native_host::{DaemonSnapshotSource, NativeHostSnapshot, NativePenEntry};

use super::resolver::{
    DynamicShareHostResolver, LivePenRouteTable, MAX_DAEMON_GOSSIP_ENTRIES,
    VerifiedAuthorityRoutes, extract_recent_gossip_cbor,
};
use super::sync_loop::{SseEvent, SseLineParser};

fn sample_genesis_state() -> AuthorityState {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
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
            member_id: None,
        },
    );
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();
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
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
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
    .sign(&sk_owner)
    .unwrap();
    AuthorityState::from_genesis(genesis).unwrap()
}

#[test]
fn route_table_matches_shares_and_exposes_gossip() {
    let root_host = Ed25519SecretKey::generate().unwrap().public_key();
    let second_host = Ed25519SecretKey::generate().unwrap().public_key();
    let relay_url = Url::parse("https://relay.example.net").unwrap();
    let direct_hint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41234);

    let mut dir = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    dir.shares.insert(
        "app--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "app".to_owned(),
            display_name: "Root App".to_owned(),
            host_pubkey: root_host,
            grant_id: None,
        },
    );
    dir.shares.insert(
        "wiki--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "wiki".to_owned(),
            display_name: "Wiki App".to_owned(),
            host_pubkey: second_host,
            grant_id: None,
        },
    );

    let state = sample_genesis_state();
    let gossip = extract_recent_gossip_cbor(&state, MAX_DAEMON_GOSSIP_ENTRIES);
    assert_eq!(gossip.len(), 1);

    let mut active_hosts = HashSet::new();
    active_hosts.insert(root_host);
    active_hosts.insert(second_host);
    let authority = VerifiedAuthorityRoutes {
        active_members: active_hosts.clone(),
        active_hosts,
        recent_gossip_cbor: gossip.clone(),
        owner_epoch: 1,
    };

    let mut direct_addrs = HashMap::new();
    direct_addrs.insert(root_host, vec![direct_hint]);

    let future_exp = crate::ops::unix_now_secs() + 86_400;
    let resolved_shares = vec![
        crate::ops::ResolvedShareRoute {
            scope_key: crate::state::canonical_share_scope_key("app"),
            share_slug: "app".to_owned(),
            fqdn: "app--myfarm.pens.example".to_owned(),
            url: "https://app--myfarm.pens.example/".to_owned(),
            display_name: "Root App".to_owned(),
            kind: hogman_dag::HostShareKind::Web,
            game_proto: None,
            default_port: None,
            host_pubkey: root_host,
            grant_expires_at_unix: future_exp,
            from_owner_directory: true,
            has_verified_host_metadata: true,
        },
        crate::ops::ResolvedShareRoute {
            scope_key: crate::state::canonical_share_scope_key("wiki"),
            share_slug: "wiki".to_owned(),
            fqdn: "wiki--myfarm.pens.example".to_owned(),
            url: "https://wiki--myfarm.pens.example/".to_owned(),
            display_name: "Wiki App".to_owned(),
            kind: hogman_dag::HostShareKind::Web,
            game_proto: None,
            default_port: None,
            host_pubkey: second_host,
            grant_expires_at_unix: future_exp,
            from_owner_directory: true,
            has_verified_host_metadata: true,
        },
    ];
    let _ = &dir;

    let table = Arc::new(RwLock::new(LivePenRouteTable::new(
        resolved_shares.clone(),
        vec![relay_url.clone()],
        authority,
        direct_addrs,
    )));
    let resolver = DynamicShareHostResolver::new(Arc::clone(&table));

    let root_label = ShareLabel::new("app", "myfarm").unwrap();
    let root_addr = resolver
        .resolve_host(&root_label)
        .expect("root share resolved");
    assert_eq!(root_addr.peer_id, *root_host.as_bytes());
    assert_eq!(root_addr.relay_urls, vec![relay_url.clone()]);
    assert_eq!(root_addr.direct_addrs, vec![direct_hint]);

    let wiki_label = ShareLabel::new("wiki", "myfarm").unwrap();
    let wiki_addr = resolver
        .resolve_host(&wiki_label)
        .expect("second share resolved");
    assert_eq!(wiki_addr.peer_id, *second_host.as_bytes());
    assert_eq!(wiki_addr.relay_urls, vec![relay_url.clone()]);
    assert!(wiki_addr.direct_addrs.is_empty());

    let missing_share = ShareLabel::new("ops", "myfarm").unwrap();
    assert!(resolver.resolve_host(&missing_share).is_none());

    // C4: Demoting root_host out of verified Layer-0 active_hosts MUST refuse dialing immediately!
    {
        let mut guard = table.write().unwrap();
        let demoted_auth = VerifiedAuthorityRoutes {
            active_members: HashSet::from([root_host, second_host]),
            active_hosts: HashSet::from([second_host]),
            recent_gossip_cbor: gossip.clone(),
            owner_epoch: 1,
        };
        guard.update(resolved_shares, vec![relay_url], demoted_auth);
        assert!(
            guard.resolve(&root_label).is_none(),
            "demoted or personal-device host MUST fail closed on ALPN_WEB resolution"
        );
        assert!(
            guard.resolve(&wiki_label).is_some(),
            "active server host must still resolve"
        );
    }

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

    tokio::time::timeout(Duration::from_secs(5), rx.changed())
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
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    shares.insert(
        "evil.com/phish?x=".to_owned(),
        ShareDefinition {
            share_slug: "bad/slug".to_owned(),
            display_name: "Phish".to_owned(),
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
            proxy: None,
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
    use crate::state::{ClientStore, open_device_keychains, PenClientRecord};

    hogman_net::ensure_crypto_provider();
    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-reconcile-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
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
    let daemon = Arc::new(
        super::DaemonRuntime::start(cfg)
            .await
            .expect("start daemon"),
    );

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

#[tokio::test]
async fn snapshot_omits_shares_without_active_cert_grant_and_mismatched_key() {
    use hogman_dag::AddDeviceOp;

    use crate::mock_registry::MockRegistry;
    use crate::ops::{store_device_hybrid_kem, store_pen_gmk};
    use crate::registry_client::RegistryClient;
    use crate::state::{
        ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord,
        open_device_keychains,
    };

    hogman_net::ensure_crypto_provider();

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work_dir = std::env::temp_dir().join(format!("hm-c1c2-live-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work_dir).unwrap();

    // Start in-memory loopback mock HTTP registry.
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    // Provision pen with Owner (host) + Member alice ("work-laptop", PERSONAL DEVICE).
    let state_dir = work_dir.join("owner-state");
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let owner_master_seed = crate::ops::load_or_init_master_seed(&keychain).unwrap();
    let sk_host = hogman_dag::derive_pen_transport_key(&owner_master_seed, &group_id);
    let host_kem = HybridKemKeyPair::generate().unwrap();
    crate::ops::store_device_hybrid_kem(&keychain, group_id, &host_kem).unwrap();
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
            member_id: None,
        },
    );
    dir.members.insert(
        alice_pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "work-laptop".to_owned(),
            member_id: None,
        },
    );
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();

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
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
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
    reg_client
        .create_pen(&sk_owner, &genesis, &[], None)
        .await
        .unwrap();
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

    // Snapshot builder: shares without an active CertGrant are hidden fail-closed, and once
    // a RootPen CertGrant is issued, mismatched share_key in directory.shares is still skipped.
    let mut check_store = ClientStore::open(state_dir.clone()).unwrap();
    let check_kc = open_device_keychains(&state_dir).unwrap();
    {
        let mut r = check_store.get_pen(&group_id).unwrap().clone();
        let mut d = r.directory.clone().unwrap();
        d.shares.insert(
            "good--myfarm".to_owned(),
            ShareDefinition {
                share_slug: "good".to_owned(),
                display_name: "Good Share".to_owned(),
                host_pubkey: sk_host.public_key(),
                grant_id: None,
            },
        );
        r.directory = Some(d);
        check_store.upsert_pen(r).unwrap();
        let pre_grant_snap =
            super::build_admin_dashboard_snapshot(&mut check_store, &HashMap::new());
        assert!(
            pre_grant_snap.pens[0].shares.is_empty(),
            "shares hosted by a server with no active CertGrant MUST be omitted fail-closed"
        );
    }

    crate::ops::issue_cert_grant(
        &mut check_store,
        &check_kc,
        &crate::ops::PenTarget {
            pen_slug: "myfarm".to_owned(),
        },
        &sk_host.public_key().to_hex(),
        30,
        false,
        false,
        true,
    )
    .await
    .expect("issue CertGrant for genesis host");
    let mut r = check_store.get_pen(&group_id).unwrap().clone();
    let mut d = r.directory.clone().unwrap();
    d.shares.insert(
        "wrongkey--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "actual".to_owned(),
            display_name: "Wrong Key".to_owned(),
            host_pubkey: sk_host.public_key(),
            grant_id: None,
        },
    );
    d.shares.insert(
        "good--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "good".to_owned(),
            display_name: "Good Share".to_owned(),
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

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn c5_lock_free_sync_never_holds_store_lock_and_revocation_verifier_enforces_cooldown() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use hogman_net::endpoint::{RevocationAction, RevocationVerifier};

    use crate::ops::{load_or_init_master_seed, store_device_hybrid_kem, store_pen_gmk};
    use crate::state::{
        ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord,
        open_device_keychains,
    };

    let mut r = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r).unwrap();
    let work_dir = std::env::temp_dir().join(format!("hogman-c5-test-{}", hex::encode(r)));
    let state_dir = work_dir.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    // 1. Slow mock registry for Pen A: notifies `entered` and waits on `release` before replying 403.
    let slow_entered = Arc::new(Notify::new());
    let slow_release = Arc::new(Notify::new());
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let slow_entered_c = Arc::clone(&slow_entered);
    let slow_release_c = Arc::clone(&slow_release);
    let slow_hits_c = Arc::clone(&slow_hits);
    let slow_app = Router::new().route(
        "/v2/pens/{group_id}/entries",
        get(move || {
            let entered = Arc::clone(&slow_entered_c);
            let release = Arc::clone(&slow_release_c);
            let hits = Arc::clone(&slow_hits_c);
            async move {
                let n = hits.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    entered.notify_one();
                    release.notified().await;
                }
                (StatusCode::FORBIDDEN, "unsigned deny")
            }
        }),
    );
    let slow_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_cancel = CancellationToken::new();
    let sc = slow_cancel.clone();
    let slow_task = tokio::spawn(async move {
        let _ = axum::serve(slow_listener, slow_app)
            .with_graceful_shutdown(async move { sc.cancelled().await })
            .await;
    });
    let slow_url = Url::parse(&format!("http://{slow_addr}")).unwrap();

    // Provision a valid active pen in ClientStore pointing at the slow mock registry.
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let sk_dev = hogman_dag::derive_pen_transport_key(&master_seed, &group_id);
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let gmk = Gmk::generate().unwrap();
    let dir = DirectorySnapshot {
        pen_name: "Slow Pen".to_owned(),
        pen_slug: "slowpen".to_owned(),
        ..Default::default()
    };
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
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: sk_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek.clone(),
            initial_device_pop: sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &sk_dev.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(
                &gmk,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir)
                .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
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
    .sign(&sk_owner)
    .unwrap();
    let state = AuthorityState::from_genesis(genesis).unwrap();
    keychain
        .store_secret(
            &KeychainSlot::owner_key(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_owner.as_bytes(),
        )
        .unwrap();
    store_device_hybrid_kem(&keychain, group_id, &dev_kem).unwrap();
    store_pen_gmk(&keychain, group_id, &gmk).unwrap();
    let rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "slowpen".to_owned(),
        "pens.example".to_owned(),
        sk_dev.public_key(),
        sk_owner.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        state.head_seq(),
        state.head_hash(),
        slow_url,
        Vec::new(),
        Some(dir),
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    // Start DaemonRuntime with long sync interval so only our explicit sync drives the slow server.
    // Release the startup sync immediately after it hits (n == 0).
    let mut cfg = super::DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.sync_interval = Duration::from_secs(300);
    cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];

    // Spawn DaemonRuntime::start while the slow HTTP handler is blocked on `slow_release`.
    let start_task = tokio::spawn(super::DaemonRuntime::start(cfg));
    tokio::time::timeout(Duration::from_secs(3), slow_entered.notified())
        .await
        .expect("startup sync should reach slow mock registry");
    slow_release.notify_one();
    let daemon = Arc::new(start_task.await.unwrap().expect("daemon started"));

    // Now test a live blocked sync on Pen A: reset hits = 0 so the next fetch suspends on `slow_release`.
    slow_hits.store(0, Ordering::SeqCst);
    let inner_c = Arc::clone(&daemon.inner);
    let sync_task = tokio::spawn(async move { inner_c.sync_and_apply_pen(group_id, false).await });
    tokio::time::timeout(Duration::from_secs(3), slow_entered.notified())
        .await
        .expect("explicit sync should be suspended inside HTTP I/O");

    // While Pen A's HTTP fetch is blocked indefinitely, daemon snapshot + store_lock MUST NOT block!
    let snap = tokio::time::timeout(
        Duration::from_secs(3),
        daemon.current_admin_snapshot(),
    )
    .await
    .expect("C5: daemon snapshot MUST NOT block on store_lock while another pen sync is in HTTP I/O");
    assert_eq!(snap.pens.len(), 1);
    assert_eq!(snap.pens[0].pen_slug, "slowpen");

    // Release the blocked HTTP response and let sync finish cleanly.
    slow_release.notify_one();
    let sync_out = sync_task.await.unwrap().expect("sync finished");
    assert!(sync_out.registry_access_denied);
    assert!(!sync_out.revoked);

    // 2. C5 per-pen deny cooldown on Layer0RevocationVerifier:
    //    10 rapid Deny hints within a 10-second cooldown window MUST hit the registry ONLY ONCE!
    let verifier = super::Layer0RevocationVerifier::for_daemon(&daemon.inner, group_id)
        .with_cooldown(Duration::from_secs(10));
    let dummy_relay = Url::parse("https://relay.example").unwrap();
    slow_hits.store(100, Ordering::SeqCst); // >= 1 so handler returns 403 immediately
    for _ in 0..10 {
        let action = verifier
            .verify_revocation(
                *group_id.as_bytes(),
                dummy_relay.clone(),
                "denied".to_owned(),
            )
            .await;
        assert_eq!(
            action,
            RevocationAction::KeepRunning,
            "unsigned 403 must never confirm revocation"
        );
    }
    // Each un-throttled sync tries transport key + fallback owner key (2 HTTP calls),
    // so 1 sync = 2 HTTP hits (not 20!).
    let hits_after_burst = slow_hits.load(Ordering::SeqCst) - 100;
    assert!(
        hits_after_burst <= 2,
        "C5: 10 rapid Deny hints within cooldown MUST trigger at most 1 sync (got {hits_after_burst} HTTP hits)"
    );

    // After cooldown expires (reset deterministically without wall-clock sleep),
    // the next Deny hint triggers exactly 1 fresh sync.
    verifier.reset_cooldown_for_test();
    assert_eq!(
        verifier
            .verify_revocation(*group_id.as_bytes(), dummy_relay, "denied".to_owned())
            .await,
        RevocationAction::KeepRunning
    );
    let hits_after_cooldown = slow_hits.load(Ordering::SeqCst) - 100;
    assert!(
        hits_after_cooldown > hits_after_burst && hits_after_cooldown <= 4,
        "expected fresh sync after cooldown elapsed (before={hits_after_burst}, after={hits_after_cooldown})"
    );

    daemon.shutdown_shared().await;
    slow_cancel.cancel();
    let _ = slow_task.await;
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn h1_pending_join_poller_activates_pen_without_self_abort_or_store_watcher() {
    use crate::mock_registry::MockRegistry;
    use crate::ops::{load_or_init_master_seed, store_device_hybrid_kem};
    use crate::registry_client::RegistryClient;
    use crate::state::{ClientStore, open_device_keychains, PenClientRecord};

    let mut r = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r).unwrap();
    let work_dir = std::env::temp_dir().join(format!("hogman-h1-poller-{}", hex::encode(r)));
    let owner_dir = work_dir.join("owner");
    let bob_dir = work_dir.join("bob");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&bob_dir).unwrap();

    // 1. Start in-memory loopback mock HTTP registry.
    hogman_net::ensure_crypto_provider();
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    // 2. Owner initializes pen on registry and creates a 1-key invite.
    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&owner_dir).unwrap();
    let owner_master = load_or_init_master_seed(&owner_kc).unwrap();
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let owner_dev_sk = hogman_dag::derive_pen_transport_key(&owner_master, &group_id);
    let owner_kem = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kem.public_key().unwrap();
    let gmk = Gmk::generate().unwrap();
    let mut dir = DirectorySnapshot {
        pen_name: "Poller Farm".to_owned(),
        pen_slug: "pollerfarm".to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        owner_dev_sk.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: None,
        },
    );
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
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: owner_dev_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: owner_ek.clone(),
            initial_device_pop: sign_device_pop(&owner_dev_sk, &group_id, &owner_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(
                &gmk,
                &owner_ek,
                &group_id,
                1,
                1,
                &owner_dev_sk.public_key(),
            )
            .unwrap(),
            recovery_wrap: wrap_gmk(
                &gmk,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir)
                .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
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
    .sign(&sk_owner)
    .unwrap();
    let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    reg_client
        .create_pen(&sk_owner, &genesis, &[], None)
        .await
        .expect("create pen");
    use crate::state::{KeySyncPolicy, KeychainSlot, KeychainStore};
    owner_kc
        .store_secret(
            &KeychainSlot::owner_key(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_owner.as_bytes(),
        )
        .unwrap();
    store_device_hybrid_kem(&owner_kc, group_id, &owner_kem).unwrap();
    crate::ops::store_pen_gmk(&owner_kc, group_id, &gmk).unwrap();
    let owner_rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "pollerfarm".to_owned(),
        "p.hogpen.network".to_owned(),
        owner_dev_sk.public_key(),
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
    owner_store.upsert_pen(owner_rec).unwrap();
    owner_store.save_pen_authority_log(&state).unwrap();

    // 3. Bob persists pending head_seq == 0 record + KEM key (awaiting owner approval).
    let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_kc = open_device_keychains(&bob_dir).unwrap();
    let bob_master = load_or_init_master_seed(&bob_kc).unwrap();
    let bob_sk = hogman_dag::derive_pen_transport_key(&bob_master, &group_id);
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&bob_kc, group_id, &bob_kem).unwrap();
    let bob_ek = bob_kem.public_key().unwrap();
    let mut bob_rec = PenClientRecord::new_joined_pin(
        group_id,
        state.genesis_hash(),
        sk_owner.public_key(),
        bob_sk.public_key(),
    );
    bob_rec.registry_url = reg_url.clone();
    bob_rec.pen_slug = "pollerfarm".to_owned();
    bob_rec.pending_invite_expires_at_unix = Some(crate::ops::unix_now_secs() + 3600);
    bob_store.upsert_pen(bob_rec).unwrap();

    // 4. Start Bob's DaemonRuntime and IMMEDIATELY STOP the store watcher task so ONLY the
    //    pending-join poller can activate the pen!
    let mut bob_cfg = super::DaemonConfig::new(bob_dir.clone());
    bob_cfg.allow_insecure_http = true;
    bob_cfg.allow_relay_disabled = true;
    bob_cfg.sync_interval = Duration::from_millis(60);
    bob_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let bob_daemon = Arc::new(
        super::DaemonRuntime::start(bob_cfg)
            .await
            .expect("start bob daemon"),
    );

    if let Some(watcher) = bob_daemon.inner.store_watcher_task.lock().await.take() {
        watcher.abort();
        let _ = watcher.await;
    }

    assert!(bob_daemon.pen_proxy_addr(&group_id).await.is_none());
    assert_eq!(
        bob_daemon.current_admin_snapshot().await.pens[0].status,
        "pending"
    );
    assert!(
        bob_daemon
            .inner
            .pending_join_tasks
            .lock()
            .unwrap()
            .contains_key(&group_id),
        "pending-join poller must be running before approval"
    );

    // 5. Owner approves Bob via AddDevice -> the pending-join poller ALONE (without any store-watcher tick)
    //    MUST complete `refresh_from_store()` without self-aborting, start the proxy, and
    //    immediately publish an active snapshot!
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(hogman_dag::AddDeviceOp {
            device_pubkey: bob_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek.clone(),
            device_pop: sign_device_pop(&bob_sk, &group_id, &bob_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(
                &gmk,
                &bob_ek,
                &group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &bob_sk.public_key(),
            )
            .unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    reg_client
        .append_entry(&sk_owner, &group_id, &add_bob, None, &[])
        .await
        .expect("owner appends add_bob");

    let proxy_addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(addr) = bob_daemon.pen_proxy_addr(&group_id).await
                && bob_daemon
                    .current_admin_snapshot()
                    .await
                    .pens
                    .first()
                    .is_some_and(|p| p.status == "active")
            {
                return addr;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("H1: pending-join poller MUST finish refresh_from_store() uninterrupted and publish active snapshot without store-watcher");

    assert!(proxy_addr.port() > 0);
    let admin_snap = bob_daemon.current_admin_snapshot().await;
    assert_eq!(admin_snap.pens.len(), 1);
    assert_eq!(admin_snap.pens[0].status, "active");
    assert_eq!(admin_snap.pens[0].proxy_port, Some(proxy_addr.port()));

    let native_snap = bob_daemon.current_native_snapshot().await;
    assert_eq!(native_snap.pens.len(), 1);
    assert!(native_snap.pens[0].up);
    assert_eq!(native_snap.pens[0].port, proxy_addr.port());
    assert!(
        !bob_daemon
            .inner
            .pending_join_tasks
            .lock()
            .unwrap()
            .contains_key(&group_id),
        "completed pending-join poller handle must be removed cleanly"
    );

    bob_daemon.shutdown_shared().await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn native_host_snapshot_emits_verified_sorted_http_shares_and_excludes_game_and_inactive() {
    use std::collections::BTreeMap;

    use hogman_dag::{
        AddDeviceOp, GameProtocol, GrantId, HostShareEntry, HostShareKind, IssueCertGrantOp,
        sign_acme_root_grant,
    };

    use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir_path = std::env::temp_dir().join(format!("hm-native-shares-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir_path).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let sk_host = Ed25519SecretKey::generate().unwrap();
    let host_pk = sk_host.public_key();
    let host_kem = HybridKemKeyPair::generate().unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(&sk_host, &group_id, &host_ek).unwrap();

    let sk_client = Ed25519SecretKey::generate().unwrap();
    let client_pk = sk_client.public_key();
    let client_kem = HybridKemKeyPair::generate().unwrap();
    let client_ek = client_kem.public_key().unwrap();
    let client_pop = sign_device_pop(&sk_client, &group_id, &client_ek).unwrap();

    let dead_host_pk = Ed25519SecretKey::generate().unwrap().public_key();

    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap();
    let client_wrap = wrap_gmk(&gmk, &client_ek, &group_id, 1, 1, &client_pk).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();

    let mut dir_shares = BTreeMap::new();
    dir_shares.insert(
        "zebra--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "zebra".to_owned(),
            display_name: "Zebra App".to_owned(),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    dir_shares.insert(
        "nometa--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "nometa".to_owned(),
            display_name: "Missing Host Metadata".to_owned(),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    dir_shares.insert(
        "badgame--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "badgame".to_owned(),
            display_name: "Invalid Game Metadata".to_owned(),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    dir_shares.insert(
        "dead--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "dead".to_owned(),
            display_name: "Inactive Host".to_owned(),
            host_pubkey: dead_host_pk,
            grant_id: None,
        },
    );
    let dir = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        shares: dir_shares,
        ..Default::default()
    };
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();

    let now_unix = crate::ops::unix_now_secs();
    let future_exp = now_unix + 86_400;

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
            initial_device_pubkey: host_pk,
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
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                now_unix - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();

    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    // seq 2: Add client device (personal device).
    let add_client = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(client_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: client_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: client_ek,
            device_pop: client_pop,
            is_host: false,
            device_wrap: client_wrap,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add_client, None).unwrap();

    // seq 3: RootPen CertGrant for host_pk.
    let root_grant_id = GrantId::generate().unwrap();
    let root_grant_sig = sign_acme_root_grant(
        &sk_owner,
        &group_id,
        1,
        &root_grant_id,
        &host_pk,
        future_exp,
    );
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            expires_at_unix: future_exp,
            ns1_grant_sig: root_grant_sig,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(issue_root, None).unwrap();

    let mut store = ClientStore::open(dir_path.clone()).unwrap();
    let mut rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "myfarm".to_owned(),
        "p.hogpen.network".to_owned(),
        client_pk,
        state.pk_owner(),
        state.pk_recovery(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.gmk_epoch(),
        state.head_seq(),
        state.head_hash(),
        Url::parse("https://registry.example.net").unwrap(),
        Vec::new(),
        Some(dir),
    );
    rec.cached_host_shares.insert(
        host_pk,
        vec![
            HostShareEntry {
                slug: "zebra".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Zebra Host Label".to_owned()),
                game_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            // Invalid game metadata (missing required game_proto) must NOT fall back to Web!
            HostShareEntry {
                slug: "badgame".to_owned(),
                kind: HostShareKind::Game,
                display_name: Some("Broken Game".to_owned()),
                game_proto: None,
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "alpha".to_owned(),
                kind: HostShareKind::Folder,
                display_name: Some("Alpha Files".to_owned()),
                game_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "minecraft".to_owned(),
                kind: HostShareKind::Game,
                display_name: Some("Survival".to_owned()),
                game_proto: Some(GameProtocol::Tcp),
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
        ],
    );
    store.upsert_pen(rec.clone()).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    // 1. Active running pen emits verified Web + Folder shares, sorted by display_name,
    //    excluding Game shares and inactive hosts.
    let active_ports = HashMap::from([(group_id, 54321u16)]);
    let snap = super::snapshots::build_native_host_snapshot(&store, &active_ports);
    snap.validate()
        .expect("snapshot must pass strict validation");
    assert_eq!(snap.pens.len(), 1);
    let pen = &snap.pens[0];
    assert!(pen.up);
    assert_eq!(pen.port, 54321);
    assert!(!pen.quarantined);
    assert!(!pen.shares_omitted);
    assert_eq!(pen.share_count, 2);
    assert_eq!(
        pen.shares,
        vec![
            crate::native_host::NativeShareEntry {
                name: "alpha".to_owned(),
                display_name: "Alpha Files".to_owned(),
                url: "https://alpha--myfarm.p.hogpen.network/".to_owned(),
            },
            crate::native_host::NativeShareEntry {
                name: "zebra".to_owned(),
                display_name: "Zebra App".to_owned(),
                url: "https://zebra--myfarm.p.hogpen.network/".to_owned(),
            },
        ]
    );

    // 2. Down pen (no active port) emits empty shares.
    let down_snap = super::snapshots::build_native_host_snapshot(&store, &HashMap::new());
    down_snap.validate().unwrap();
    assert!(!down_snap.pens[0].up);
    assert!(down_snap.pens[0].shares.is_empty());
    assert!(!down_snap.pens[0].shares_omitted);
    assert_eq!(down_snap.pens[0].share_count, 0);

    // 3. > MAX_NATIVE_SHARES_PER_PEN verified HTTP shares omits the whole pen (D-56, never truncates).
    let mut overcap_rec = rec.clone();
    let overcap_total = crate::native_host::MAX_NATIVE_SHARES_PER_PEN + 5;
    let overcap_entries: Vec<HostShareEntry> = (0..overcap_total)
        .map(|i| HostShareEntry {
            slug: format!("app{i:03}"),
            kind: HostShareKind::Web,
            display_name: Some(format!("App {i:03}")),
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        })
        .collect();
    overcap_rec
        .cached_host_shares
        .insert(host_pk, overcap_entries);
    store.upsert_pen(overcap_rec).unwrap();
    let overcap_snap = super::snapshots::build_native_host_snapshot(&store, &active_ports);
    overcap_snap
        .validate()
        .expect("over-cap omitted snapshot must validate");
    assert_eq!(overcap_snap.pens.len(), 1);
    assert!(overcap_snap.pens[0].up);
    assert_eq!(overcap_snap.pens[0].port, 54321);
    assert!(
        overcap_snap.pens[0].shares.is_empty(),
        "over-cap pen MUST omit whole share list instead of truncating to 64"
    );
    assert!(overcap_snap.pens[0].shares_omitted);
    assert_eq!(overcap_snap.pens[0].share_count as usize, overcap_total);

    // 4. Quarantined pen emits quarantined=true, up=false, port=0, and empty shares.
    rec.status = PenLifecycleStatus::Quarantined {
        reason: "revoked".to_owned(),
        revoked_at_seq: Some(9),
        webview_cache_purged: true,
    };
    store.upsert_pen(rec).unwrap();
    let quar_snap = super::snapshots::build_native_host_snapshot(&store, &active_ports);
    quar_snap.validate().unwrap();
    assert!(quar_snap.pens[0].quarantined);
    assert!(!quar_snap.pens[0].up);
    assert_eq!(quar_snap.pens[0].port, 0);
    assert!(quar_snap.pens[0].shares.is_empty());
    assert!(!quar_snap.pens[0].shares_omitted);
    assert_eq!(quar_snap.pens[0].share_count, 0);

    let _ = std::fs::remove_dir_all(&dir_path);
}

#[test]
fn native_host_snapshot_excludes_shares_with_missing_or_invalid_host_metadata() {
    use std::collections::BTreeMap;

    use hogman_dag::{
        GrantId, HostShareEntry, HostShareKind, IssueCertGrantOp, sign_acme_root_grant,
    };

    use crate::state::{ClientStore, PenClientRecord};

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir_path =
        std::env::temp_dir().join(format!("hm-native-unknown-kind-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir_path).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let sk_host = Ed25519SecretKey::generate().unwrap();
    let host_pk = sk_host.public_key();
    let host_kem = HybridKemKeyPair::generate().unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(&sk_host, &group_id, &host_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();

    let mut dir_shares = BTreeMap::new();
    for (slug, title) in [
        ("missing", "No Host Entry"),
        ("invalidgame", "Invalid Game Entry"),
        ("invalidweb", "Invalid Web Entry"),
        ("validweb", "Verified Web Share"),
    ] {
        dir_shares.insert(
            format!("{slug}--myfarm"),
            ShareDefinition {
                share_slug: slug.to_owned(),
                display_name: title.to_owned(),
                host_pubkey: host_pk,
                grant_id: None,
            },
        );
    }
    let dir = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        shares: dir_shares,
        ..Default::default()
    };
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();

    let now_unix = crate::ops::unix_now_secs();
    let future_exp = now_unix + 86_400;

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
            initial_device_pubkey: host_pk,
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
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                now_unix - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();

    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let root_grant_id = GrantId::generate().unwrap();
    let root_grant_sig = sign_acme_root_grant(
        &sk_owner,
        &group_id,
        1,
        &root_grant_id,
        &host_pk,
        future_exp,
    );
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            expires_at_unix: future_exp,
            ns1_grant_sig: root_grant_sig,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(issue_root, None).unwrap();

    let mut store = ClientStore::open(dir_path.clone()).unwrap();
    let mut rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "myfarm".to_owned(),
        "p.hogpen.network".to_owned(),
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
        Some(dir),
    );
    rec.cached_host_shares.insert(
        host_pk,
        vec![
            // `missing` intentionally has NO entry in cached_host_shares.
            // `invalidgame` fails HostShareEntry::validate() (Game missing game_proto).
            HostShareEntry {
                slug: "invalidgame".to_owned(),
                kind: HostShareKind::Game,
                display_name: Some("Broken Game".to_owned()),
                game_proto: None,
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            // `invalidweb` fails HostShareEntry::validate() (Web with forbidden default_port).
            HostShareEntry {
                slug: "invalidweb".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Broken Web".to_owned()),
                game_proto: None,
                default_port: Some(8080),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            // `validweb` has valid verified host metadata.
            HostShareEntry {
                slug: "validweb".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Host Verified Web".to_owned()),
                game_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
        ],
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    let active_ports = HashMap::from([(group_id, 54321u16)]);
    let snap = super::snapshots::build_native_host_snapshot(&store, &active_ports);
    snap.validate().expect("snapshot validates cleanly");
    assert_eq!(snap.pens.len(), 1);
    assert_eq!(snap.pens[0].share_count, 1);
    assert!(!snap.pens[0].shares_omitted);
    assert_eq!(
        snap.pens[0].shares,
        vec![crate::native_host::NativeShareEntry {
            name: "validweb".to_owned(),
            display_name: "Verified Web Share".to_owned(),
            url: "https://validweb--myfarm.p.hogpen.network/".to_owned(),
        }]
    );

    let _ = std::fs::remove_dir_all(&dir_path);
}

#[test]
fn daemon_evaluate_local_state_transition_clears_matching_default_pen_on_self_revocation() {
    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
        RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
    };

    use crate::ops::store_pen_gmk;
    use crate::state::{ClientStore, open_device_keychains, PenClientRecord};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir_path = std::env::temp_dir().join(format!("hm-daemon-eval-rev-{}", hex::encode(rnd)));
    let mut store = ClientStore::open(dir_path.clone()).unwrap();
    let keychain = open_device_keychains(&dir_path).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let owner_dev_sk = Ed25519SecretKey::generate().unwrap();
    let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
    let owner_dev_ek = owner_dev_kem.public_key().unwrap();

    let member_sk = Ed25519SecretKey::generate().unwrap();
    let member_pk = member_sk.public_key();
    let member_kem = HybridKemKeyPair::generate().unwrap();
    let member_ek = member_kem.public_key().unwrap();

    let gmk1 = Gmk::generate().unwrap();
    store_pen_gmk(&keychain, group_id, &gmk1).unwrap();
    let now_unix = crate::ops::unix_now_secs();
    let dir_snap = DirectorySnapshot {
        pen_name: "Rev Pen".to_owned(),
        pen_slug: "revpen".to_owned(),
        ..Default::default()
    };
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
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: owner_dev_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: owner_dev_ek.clone(),
            initial_device_pop: sign_device_pop(&owner_dev_sk, &group_id, &owner_dev_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(
                &gmk1,
                &owner_dev_ek,
                &group_id,
                1,
                1,
                &owner_dev_sk.public_key(),
            )
            .unwrap(),
            recovery_wrap: wrap_gmk(&gmk1, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &group_id,
                1,
                1,
                1,
                &sk_owner.public_key(),
                &dir_snap,
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                group_id,
                now_unix - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    let add_member = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: member_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: member_ek.clone(),
            device_pop: sign_device_pop(&member_sk, &group_id, &member_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk1, &member_ek, &group_id, 1, 1, &member_pk).unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add_member, None).unwrap();

    let rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "revpen".to_owned(),
        "pens.example".to_owned(),
        member_pk,
        state.pk_owner(),
        state.pk_recovery(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.gmk_epoch(),
        state.head_seq(),
        state.head_hash(),
        Url::parse("https://registry.example.net").unwrap(),
        Vec::new(),
        Some(dir_snap.clone()),
    );
    store.upsert_pen(rec.clone()).unwrap();

    // Owner revokes `member_pk` in Layer-0 at seq=3 with GMK rotation to epoch 2.
    let gmk2 = Gmk::generate().unwrap();
    let revoke_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: member_pk,
            additional_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rb.ek_recovery, &group_id, 1, 2, &rb.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                1,
                2,
                3,
                &sk_owner.public_key(),
                &dir_snap,
            )
            .unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(revoke_entry, None).unwrap();

    // 1. Set config.json `default_pen = "revpen"` and invoke `evaluate_local_state_transition` directly!
    crate::config::save_config(
        &dir_path,
        &crate::config::HogmanConfig {
            default_pen: Some("revpen".to_owned()),
            ..Default::default()
        },
        true,
    )
    .unwrap();

    let out = super::revocation::evaluate_local_state_transition(
        &mut store, &keychain, &rec, &state, true,
    )
    .expect("evaluate_local_state_transition succeeds");
    assert!(out.revoked && out.layer0_revocation_confirmed);
    assert!(store.get_pen(&group_id).unwrap().is_quarantined());
    assert!(
        crate::ops::load_pen_gmk(&keychain, group_id)
            .unwrap()
            .is_none(),
        "GMK must be wiped from keychain on self-revocation"
    );
    assert_eq!(
        crate::config::load_config(&dir_path, true)
            .unwrap()
            .default_pen,
        None,
        "evaluate_local_state_transition must clear matching default_pen on self-revocation"
    );

    // 2. A non-matching `default_pen` must be preserved untouched.
    crate::config::save_config(
        &dir_path,
        &crate::config::HogmanConfig {
            default_pen: Some("keeppen".to_owned()),
            ..Default::default()
        },
        true,
    )
    .unwrap();
    let _ = super::revocation::evaluate_local_state_transition(
        &mut store, &keychain, &rec, &state, true,
    )
    .unwrap();
    assert_eq!(
        crate::config::load_config(&dir_path, true)
            .unwrap()
            .default_pen
            .as_deref(),
        Some("keeppen"),
        "non-matching default_pen must stay intact"
    );

    let _ = std::fs::remove_dir_all(&dir_path);
}

#[tokio::test]
async fn daemon_refuses_sse_watch_when_config_json_is_corrupt() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hogman_dag::derive_pen_transport_key;

    use crate::ops::{load_or_init_master_seed, store_pen_gmk};
    use crate::state::{ClientStore, open_device_keychains, PenClientRecord};

    hogman_net::ensure_crypto_provider();
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-daemon-badcfg-{}", hex::encode(rnd)));

    // Bind a trap TCP listener acting as the pen's registry URL; SSE must NEVER connect to it!
    let trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let trap_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = trap.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let kc = open_device_keychains(&state_dir).unwrap();
    let seed = load_or_init_master_seed(&kc).unwrap();
    let group_id = hogman_dag::GroupId::generate().unwrap();
    let sk_transport = derive_pen_transport_key(&seed, &group_id);
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let sk_rec = Ed25519SecretKey::generate().unwrap();
    let gmk = hogman_dag::Gmk::generate().unwrap();
    store_pen_gmk(&kc, group_id, &gmk).unwrap();
    let rec = PenClientRecord::new_active(
        group_id,
        hogman_dag::EntryHash([0x55; 32]),
        "corruptcfgpen".to_owned(),
        "pens.example".to_owned(),
        sk_transport.public_key(),
        sk_owner.public_key(),
        sk_rec.public_key(),
        1,
        1,
        1,
        1,
        hogman_dag::EntryHash([0x56; 32]),
        Url::parse(&format!("http://{trap_addr}")).unwrap(),
        Vec::new(),
        None,
    );
    store.upsert_pen(rec).unwrap();

    // Write a corrupt config.json (`0600` on Unix) so `load_configured_proxy` returns Err!
    let cfg_path = state_dir.join("config.json");
    std::fs::write(&cfg_path, b"{corrupt json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut cfg = super::DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.sync_interval = Duration::from_secs(60);
    cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let daemon = super::DaemonRuntime::start(cfg)
        .await
        .expect("daemon starts with local offline pen runtime");

    {
        let pens = daemon.inner.active_pens.lock().await;
        let running = pens.get(&group_id).expect("pen runtime started");
        assert!(
            running.sse_task.is_none(),
            "daemon MUST refuse to spawn SSE watcher when config.json fails to load"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "daemon must NOT connect direct without proxy when config.json is corrupt"
    );

    daemon.shutdown().await;
    trap_task.abort();
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn reconcile_tears_down_locally_wiped_pen_while_keeping_sibling_pen_live() {
    use hogman_dag::derive_pen_transport_key;

    use crate::ops::{load_or_init_master_seed, store_pen_gmk, wipe_pen_local_state};
    use crate::state::{ClientStore, open_device_keychains, PenClientRecord};

    hogman_net::ensure_crypto_provider();
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-multi-wipe-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();

    let make_active_pen =
        |slug: &str, store: &mut ClientStore| -> (hogman_dag::GroupId, PenClientRecord) {
            let state = sample_genesis_state();
            let gid = state.group_id();
            let sk_transport = derive_pen_transport_key(&master_seed, &gid);
            let gmk = Gmk::generate().unwrap();
            store_pen_gmk(&keychain, gid, &gmk).unwrap();
            let rec = PenClientRecord::new_active(
                gid,
                state.genesis_hash(),
                slug.to_owned(),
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
                    pen_name: format!("Pen {slug}"),
                    pen_slug: slug.to_owned(),
                    ..Default::default()
                }),
            );
            store.upsert_pen(rec.clone()).unwrap();
            (gid, rec)
        };

    let (pen_a_gid, pen_a_rec) = make_active_pen("pena", &mut store);
    let (pen_b_gid, _pen_b_rec) = make_active_pen("penb", &mut store);

    let mut cfg = super::DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.sync_interval = Duration::from_secs(60);
    cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let daemon = Arc::new(
        super::DaemonRuntime::start(cfg)
            .await
            .expect("start daemon with two active pens"),
    );

    // Stop store_watcher so teardown can only come from pen_a's reconcile path.
    if let Some(watcher) = daemon.inner.store_watcher_task.lock().await.take() {
        watcher.abort();
    }

    assert!(daemon.pen_proxy_addr(&pen_a_gid).await.is_some());
    assert!(daemon.pen_proxy_addr(&pen_b_gid).await.is_some());
    let before_snap = daemon.current_native_snapshot().await;
    assert!(before_snap.pens.iter().any(|p| p.pen == "pena"));
    assert!(before_snap.pens.iter().any(|p| p.pen == "penb"));

    // Wipe pen_a locally while pen_b remains in ClientStore.
    let report = {
        let store_lock = daemon.store_lock();
        let _guard = store_lock.lock().await;
        let mut s = ClientStore::open(state_dir.clone()).unwrap();
        let kc = open_device_keychains(&state_dir).unwrap();
        wipe_pen_local_state(&mut s, &kc, &pen_a_rec, false, true).expect("wipe pen_a")
    };
    assert_eq!(report.remaining_pens, 1);

    // Calling pen_a's reconcile path must treat local removal as Ok(None) and tear down immediately.
    let outcome = daemon
        .inner
        .sync_and_apply_pen_outcome(pen_a_gid, false)
        .await
        .expect("removed pen reconcile returns Ok(None)");
    assert!(outcome.is_none());

    assert!(
        daemon.pen_proxy_addr(&pen_a_gid).await.is_none(),
        "wiped pen_a proxy must be torn down immediately"
    );
    assert!(
        daemon.pen_proxy_addr(&pen_b_gid).await.is_some(),
        "sibling pen_b proxy must remain live"
    );
    let after_snap = daemon.current_native_snapshot().await;
    assert!(
        !after_snap.pens.iter().any(|p| p.pen == "pena"),
        "wiped pen_a must be absent from native snapshot"
    );
    assert!(
        after_snap.pens.iter().any(|p| p.pen == "penb"),
        "sibling pen_b must remain present in native snapshot"
    );

    daemon.shutdown_shared().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn cli1_refresh_from_store_preserves_live_routes_on_authority_log_read_error() {
    use crate::ops::{load_or_init_master_seed, store_pen_gmk};
    use crate::state::{ClientStore, open_device_keychains, PenClientRecord};
    use hogman_dag::derive_pen_transport_key;

    hogman_net::ensure_crypto_provider();
    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-cli1-routes-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();

    let state = sample_genesis_state();
    let gid = state.group_id();
    let sk_transport = derive_pen_transport_key(&master_seed, &gid);
    let gmk = Gmk::generate().unwrap();
    store_pen_gmk(&keychain, gid, &gmk).unwrap();

    let host_pk = *state.active_devices().keys().next().unwrap();
    let mut dir = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    dir.shares.insert(
        "photos--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "photos".to_owned(),
            display_name: "Photos".to_owned(),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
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
        Some(dir),
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    let mut cfg = super::DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.sync_interval = Duration::from_secs(60);
    cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let daemon = Arc::new(
        super::DaemonRuntime::start(cfg)
            .await
            .expect("start daemon with valid authority log"),
    );

    let live_authority_counts = || async {
        daemon
            .inner
            .active_pens
            .lock()
            .await
            .get(&gid)
            .map(|p| {
                let routes = p.routes.read().unwrap();
                (routes.active_hosts.len(), routes.recent_gossip_cbor.len())
            })
            .unwrap_or((0, 0))
    };
    assert_eq!(
        live_authority_counts().await,
        (1, 1),
        "initial live route table must contain active host and verified gossip"
    );

    // Corrupt logs/<gid>.json to trigger an unexpected load_pen_authority_log error.
    let log_path = store.authority_log_path(&gid);
    std::fs::write(&log_path, b"{corrupt json").unwrap();

    daemon
        .refresh_from_store()
        .await
        .expect("refresh_from_store succeeds");
    assert_eq!(
        live_authority_counts().await,
        (1, 1),
        "unexpected authority log read error must preserve existing live routes instead of silently wiping to empty"
    );

    daemon.shutdown_shared().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn cli3_concurrent_teardown_and_revocation_never_leave_live_pen_or_deadlock() {
    use crate::ops::{load_or_init_master_seed, store_pen_gmk};
    use crate::state::{
        ClientStore, KeychainSlot, KeychainStore, open_device_keychains, PenClientRecord,
    };
    use hogman_dag::derive_pen_transport_key;

    hogman_net::ensure_crypto_provider();
    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-cli3-teardown-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();

    let state = sample_genesis_state();
    let gid = state.group_id();
    let sk_transport = derive_pen_transport_key(&master_seed, &gid);
    let gmk = Gmk::generate().unwrap();
    store_pen_gmk(&keychain, gid, &gmk).unwrap();

    let rec = PenClientRecord::new_active(
        gid,
        state.genesis_hash(),
        "racepen".to_owned(),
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
            pen_name: "Race Pen".to_owned(),
            pen_slug: "racepen".to_owned(),
            ..Default::default()
        }),
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    let mut cfg = super::DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.sync_interval = Duration::from_secs(60);
    cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let daemon = Arc::new(
        super::DaemonRuntime::start(cfg)
            .await
            .expect("start daemon"),
    );
    if let Some(watcher) = daemon.inner.store_watcher_task.lock().await.take() {
        watcher.abort();
    }
    assert!(daemon.pen_proxy_addr(&gid).await.is_some());
    assert!(
        daemon
            .inner
            .endpoint_mgr
            .get_active(gid.as_bytes())
            .is_some()
    );

    // 1. Deadlock-freedom check: simulate revocation monitor calling `teardown_pen(&gid, false, false)`
    //    while `reconcile_lock` is ALREADY held (must complete promptly without deadlocking).
    {
        let _reconcile_guard = daemon.inner.reconcile_lock.lock().await;
        tokio::time::timeout(
            Duration::from_secs(3),
            daemon.inner.teardown_pen(&gid, false, false),
        )
        .await
        .expect("teardown_pen(..., false, false) must NEVER deadlock against reconcile_lock");
    }
    daemon.inner.deactivate_endpoint_if_inactive(&gid).await;
    assert!(daemon.pen_proxy_addr(&gid).await.is_none());
    assert!(
        daemon
            .inner
            .endpoint_mgr
            .get_active(gid.as_bytes())
            .is_none()
    );

    // 2. Race `refresh_from_store()` (starting the pen) against quarantine + `teardown_pen`
    //    repeatedly and verify a revoked pen NEVER survives in `active_pens` or `endpoint_mgr`.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let d_refresh = Arc::clone(&daemon);
    let b1 = Arc::clone(&barrier);
    let t_refresh = tokio::spawn(async move {
        b1.wait().await;
        d_refresh.refresh_from_store().await.expect("refresh")
    });

    let d_revoke = Arc::clone(&daemon);
    let b2 = Arc::clone(&barrier);
    let state_dir_rev = state_dir.clone();
    let t_revoke = tokio::spawn(async move {
        b2.wait().await;
        {
            let _guard = d_revoke.inner.store_lock.lock().await;
            let mut s = ClientStore::open(state_dir_rev.clone()).unwrap();
            let kc = open_device_keychains(&state_dir_rev).unwrap();
            kc.delete_secret(&KeychainSlot::pen_gmk(gid)).unwrap();
            s.quarantine_pen(&gid, "revoked during startup race", Some(2))
                .unwrap();
        }
        d_revoke.inner.teardown_pen(&gid, true, false).await;
    });

    t_refresh.await.expect("join refresh");
    t_revoke.await.expect("join revoke");

    assert!(
        daemon.pen_proxy_addr(&gid).await.is_none(),
        "revoked pen MUST NOT remain in active_pens after startup/teardown race"
    );
    assert!(
        daemon
            .inner
            .endpoint_mgr
            .get_active(gid.as_bytes())
            .is_none(),
        "revoked pen MUST NOT leave an active endpoint in PenEndpointManager"
    );

    daemon.shutdown_shared().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn admin_dashboard_snapshot_populates_enriched_member_share_and_pen_metadata() {
    use std::collections::BTreeMap;

    use hogman_dag::{
        AddDeviceOp, GameProtocol, GrantId, HostShareEntry, HostShareKind, IssueCertGrantOp,
        SelfRevokeDeviceOp, SetDeviceHostOp, sign_acme_root_grant,
    };

    use crate::ops::{
        LocalIdentityHeaderConfig, LocalSetCookieGuardMode, LocalShareKind, LocalShareSpec,
        LocalSharesFile, default_shares_file_path, format_device_fingerprint,
        format_short_device_fingerprint, save_local_shares_file, unix_now_secs,
    };
    use crate::state::{
        AutoRenewGrantRecord, AutoRenewScope, ClientStore, InboxEntry, InboxKind, KeySyncPolicy,
        KeychainSlot, KeychainStore, open_device_keychains, PenClientRecord, PendingNotice,
        append_inbox_entries, store_agent_result, store_sealed_secret,
    };

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work_dir = std::env::temp_dir().join(format!("hm-snap-stage1a-{}", hex::encode(rnd)));
    let state_dir = work_dir.join("state");
    let shared_docs_dir = work_dir.join("shared-docs");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&shared_docs_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let gmk = Gmk::generate().unwrap();
    let now = unix_now_secs();

    let sk_owner_laptop = Ed25519SecretKey::generate().unwrap();
    let kem_owner_laptop = HybridKemKeyPair::generate().unwrap();
    let ek_owner_laptop = kem_owner_laptop.public_key().unwrap();

    let sk_owner_phone = Ed25519SecretKey::generate().unwrap();
    let kem_owner_phone = HybridKemKeyPair::generate().unwrap();
    let ek_owner_phone = kem_owner_phone.public_key().unwrap();

    let sk_bob_nas = Ed25519SecretKey::generate().unwrap();
    let kem_bob_nas = HybridKemKeyPair::generate().unwrap();
    let ek_bob_nas = kem_bob_nas.public_key().unwrap();

    let sk_unprofiled_srv = Ed25519SecretKey::generate().unwrap();
    let kem_unprofiled_srv = HybridKemKeyPair::generate().unwrap();
    let ek_unprofiled_srv = kem_unprofiled_srv.public_key().unwrap();

    let sk_demoted_srv = Ed25519SecretKey::generate().unwrap();
    let kem_demoted_srv = HybridKemKeyPair::generate().unwrap();
    let ek_demoted_srv = kem_demoted_srv.public_key().unwrap();

    let sk_dave_left = Ed25519SecretKey::generate().unwrap();
    let kem_dave_left = HybridKemKeyPair::generate().unwrap();
    let ek_dave_left = kem_dave_left.public_key().unwrap();

    let mut dir = DirectorySnapshot {
        pen_name: "Stage 1A Pen".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        sk_owner_laptop.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: None,
        },
    );
    // Mixed-case secondary owner device handle should still match normalized owner handle.
    dir.members.insert(
        sk_owner_phone.public_key(),
        MemberProfile {
            handle: "ALICE".to_owned(),
            device_name: "phone".to_owned(),
            member_id: None,
        },
    );
    dir.members.insert(
        sk_bob_nas.public_key(),
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "nas-box".to_owned(),
            member_id: None,
        },
    );
    dir.members.insert(
        sk_demoted_srv.public_key(),
        MemberProfile {
            handle: "charlie".to_owned(),
            device_name: "old-srv".to_owned(),
            member_id: None,
        },
    );
    // Intentionally omit `sk_unprofiled_srv` from `dir.members` to verify short key ID fallback.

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
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: sk_owner_laptop.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: ek_owner_laptop.clone(),
            initial_device_pop: sign_device_pop(&sk_owner_laptop, &group_id, &ek_owner_laptop)
                .unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(
                &gmk,
                &ek_owner_laptop,
                &group_id,
                1,
                1,
                &sk_owner_laptop.public_key(),
            )
            .unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir)
                .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                group_id,
                now - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    let add_device = |st: &mut AuthorityState,
                      sk: &Ed25519SecretKey,
                      ek: &hogman_dag::HybridKemPublicKey,
                      is_host: bool| {
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: st.head_seq() + 1,
            prev_hash: st.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek.clone(),
                device_pop: sign_device_pop(sk, &group_id, ek).unwrap(),
                is_host,
                device_wrap: wrap_gmk(&gmk, ek, &group_id, 1, 1, &sk.public_key()).unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        st.apply_entry(entry, None).unwrap();
    };

    add_device(&mut state, &sk_owner_phone, &ek_owner_phone, false);
    add_device(&mut state, &sk_bob_nas, &ek_bob_nas, true);
    add_device(&mut state, &sk_unprofiled_srv, &ek_unprofiled_srv, true);
    add_device(&mut state, &sk_demoted_srv, &ek_demoted_srv, true);
    add_device(&mut state, &sk_dave_left, &ek_dave_left, false);

    // Demote `sk_demoted_srv` via SetDeviceHost(false).
    let demote_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: sk_demoted_srv.public_key(),
            is_host: false,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(demote_entry, None).unwrap();

    // Dave self-revokes (increments revoked_device_count and self_revokes_since_gmk_rotation).
    let self_revoke = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_dave_left.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: sk_dave_left.public_key(),
        }),
    }
    .sign(&sk_dave_left)
    .unwrap();
    state.apply_entry(self_revoke, None).unwrap();

    // Issue active CertGrants for local laptop, bob's NAS, and unprofiled server.
    let laptop_grant_exp = now + 60 * 86_400;
    let bob_grant_exp = now + 45 * 86_400;
    let unprofiled_grant_exp = now + 30 * 86_400;
    let laptop_grant_id = GrantId::from_bytes([0x11; 16]);
    let bob_grant_id = GrantId::from_bytes([0x22; 16]);
    let unprofiled_grant_id = GrantId::from_bytes([0x33; 16]);

    for (grant_id, host_pk, exp) in [
        (
            laptop_grant_id,
            sk_owner_laptop.public_key(),
            laptop_grant_exp,
        ),
        (bob_grant_id, sk_bob_nas.public_key(), bob_grant_exp),
        (
            unprofiled_grant_id,
            sk_unprofiled_srv.public_key(),
            unprofiled_grant_exp,
        ),
    ] {
        let ns1_grant_sig = sign_acme_root_grant(&sk_owner, &group_id, 1, &grant_id, &host_pk, exp);
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix: exp,
                ns1_grant_sig,
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(grant_entry, None).unwrap();
    }

    // Store sk_owner and a staged pending_owner_key in local keychain.
    keychain
        .store_secret(
            &KeychainSlot::owner_key(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_owner.as_bytes(),
        )
        .unwrap();
    let mut staged_payload = Vec::new();
    staged_payload.extend_from_slice(&2u64.to_be_bytes());
    staged_payload.extend_from_slice(b"STAGED-KEY-MATERIAL-NEVER-LEAKED");
    keychain
        .store_secret(
            &KeychainSlot::pending_owner_key(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            &staged_payload,
        )
        .unwrap();

    // Directory shares: owner claims `remote-app` on `bob_nas` so local shares.json cannot leak onto it.
    let mut dir_shares = BTreeMap::new();
    dir_shares.insert(
        "remote-app--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "remote-app".to_owned(),
            display_name: "Bob Remote App".to_owned(),
            host_pubkey: sk_bob_nas.public_key(),
            grant_id: Some(bob_grant_id),
        },
    );
    dir_shares.insert(
        "orphan--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "orphan".to_owned(),
            display_name: "Unprofiled Host Share".to_owned(),
            host_pubkey: sk_unprofiled_srv.public_key(),
            grant_id: Some(unprofiled_grant_id),
        },
    );
    dir.shares = dir_shares;

    let mut rec = PenClientRecord::new_active(
        state.group_id(),
        state.genesis_hash(),
        "myfarm".to_owned(),
        "pens.example".to_owned(),
        sk_owner_laptop.public_key(),
        state.pk_owner(),
        state.pk_recovery(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.gmk_epoch(),
        state.head_seq(),
        state.head_hash(),
        Url::parse("https://registry.example.net").unwrap(),
        Vec::new(),
        Some(dir),
    );
    rec.is_host = true;
    rec.cached_host_shares.insert(
        sk_owner_laptop.public_key(),
        vec![
            HostShareEntry {
                slug: "photos".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Photos".to_owned()),
                game_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "docs".to_owned(),
                kind: HostShareKind::Folder,
                display_name: Some("Docs".to_owned()),
                game_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "minecraft".to_owned(),
                kind: HostShareKind::Game,
                display_name: Some("Minecraft".to_owned()),
                game_proto: Some(GameProtocol::Tcp),
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
        ],
    );
    rec.record_auto_renew_grant(AutoRenewGrantRecord {
        grant_id: bob_grant_id,
        host_pubkey: sk_bob_nas.public_key(),
        scope: AutoRenewScope::RootPen,
        ttl_days: 90,
        last_renewed_at_unix: now - 3600,
        expires_at_unix: bob_grant_exp,
    });
    // Stale auto-renew grant for demoted host must report `auto_renew_enabled == false`.
    rec.record_auto_renew_grant(AutoRenewGrantRecord {
        grant_id: GrantId::from_bytes([0x99; 16]),
        host_pubkey: sk_demoted_srv.public_key(),
        scope: AutoRenewScope::RootPen,
        ttl_days: 90,
        last_renewed_at_unix: now - 3600,
        expires_at_unix: now + 86_400,
    });
    rec.pending_notices = vec![
        PendingNotice::NewMemberDevice {
            handle: "alice".to_owned(),
            device_name: "phone".to_owned(),
            device_pubkey_hex: sk_owner_phone.public_key().to_hex(),
            fingerprint: format_device_fingerprint(&sk_owner_phone.public_key()),
        },
        PendingNotice::NewMemberDeviceOverflow { count: 3 },
        PendingNotice::HostingEnabled,
    ];
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    // Save local 0600 shares.json including local shares AND a decoy matching remote slug `remote-app`.
    let shares_path = default_shares_file_path(store.root_dir(), &group_id);
    let local_shares_file = LocalSharesFile {
        version: crate::ops::LOCAL_SHARES_FILE_VERSION,
        pen_slug: Some("myfarm".to_owned()),
        shares: vec![
            LocalShareSpec {
                slug: "photos".to_owned(),
                fqdn: Some("photos--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:8080/".to_owned()),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                root_dir: None,
                allow_directory_listing: false,
                download_only: false,
                trusted_site: false,
                game_proto: None,
                backend_addr: None,
                identity_headers: LocalIdentityHeaderConfig::default(),
                set_cookie_guard: LocalSetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: None,
            },
            LocalShareSpec {
                slug: "docs".to_owned(),
                fqdn: Some("docs--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Folder,
                upstream_url: None,
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                root_dir: Some(shared_docs_dir.clone()),
                allow_directory_listing: true,
                download_only: false,
                trusted_site: false,
                game_proto: None,
                backend_addr: None,
                identity_headers: LocalIdentityHeaderConfig::default(),
                set_cookie_guard: LocalSetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: None,
            },
            LocalShareSpec {
                slug: "minecraft".to_owned(),
                fqdn: Some("minecraft--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Game,
                upstream_url: None,
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                root_dir: None,
                allow_directory_listing: false,
                download_only: false,
                trusted_site: false,
                game_proto: Some("tcp".to_owned()),
                backend_addr: Some("127.0.0.1:25565".to_owned()),
                identity_headers: LocalIdentityHeaderConfig::default(),
                set_cookie_guard: LocalSetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: None,
            },
            LocalShareSpec {
                slug: "remote-app".to_owned(),
                fqdn: Some("remote-app--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:9999/should-never-appear".to_owned()),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                root_dir: None,
                allow_directory_listing: false,
                download_only: false,
                trusted_site: false,
                game_proto: None,
                backend_addr: None,
                identity_headers: LocalIdentityHeaderConfig::default(),
                set_cookie_guard: LocalSetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: None,
            },
        ],
    };
    save_local_shares_file(&shares_path, &local_shares_file).unwrap();

    // Populate PO Box inbox, sealed secret, and agent result.
    let bob_pk_hex = sk_bob_nas.public_key().to_hex();
    let unknown_pk_hex = "fe".repeat(32);
    append_inbox_entries(
        &store,
        &group_id,
        &[
            InboxEntry {
                kind: InboxKind::DirectText,
                sender_pubkey_hex: bob_pk_hex.clone(),
                msg_id_hex: "aa".repeat(16),
                sent_at_unix: now - 120,
                received_at_unix: now - 119,
                shout_seq: None,
                body_text: "hello direct".to_owned(),
            },
            InboxEntry {
                kind: InboxKind::Shout,
                sender_pubkey_hex: unknown_pk_hex.clone(),
                msg_id_hex: "bb".repeat(16),
                sent_at_unix: now - 60,
                received_at_unix: now - 59,
                shout_seq: Some(4),
                body_text: "hello shout".to_owned(),
            },
            InboxEntry {
                kind: InboxKind::PinnedShout,
                sender_pubkey_hex: sk_owner_laptop.public_key().to_hex(),
                msg_id_hex: "cc".repeat(16),
                sent_at_unix: now - 30,
                received_at_unix: now - 29,
                shout_seq: Some(5),
                body_text: "pinned notice".to_owned(),
            },
        ],
    )
    .unwrap();
    let secret_sentinel = b"SEALED-SECRET-CIPHERTEXT-DO-NOT-READ";
    store_sealed_secret(
        &store,
        &group_id,
        &bob_pk_hex,
        &[0xdd; 16],
        secret_sentinel,
        now + 7 * 86_400,
    )
    .unwrap();
    let agent_sentinel = b"RAW-AGENT-BYTES-DO-NOT-READ";
    store_agent_result(
        &store,
        &group_id,
        &bob_pk_hex,
        &[0xee; 16],
        now - 10,
        now - 9,
        agent_sentinel,
    )
    .unwrap();

    let mut proxy_ports = HashMap::new();
    proxy_ports.insert(group_id, 54321);

    let snap = super::snapshots::build_admin_dashboard_snapshot(&mut store, &proxy_ports);
    assert!(snap.warnings.is_empty(), "warnings: {:?}", snap.warnings);
    assert_eq!(snap.pens.len(), 1);
    let pen = &snap.pens[0];

    // Pen-level fields.
    assert_eq!(pen.group_id_hex, group_id.to_hex());
    assert!(pen.local_is_owner);
    assert!(pen.local_is_host);
    assert_eq!(pen.self_revokes_since_gmk_rotation, 1);
    assert_eq!(pen.revoked_device_count, 1);
    assert_eq!(pen.delete_at_unix, None);
    assert_eq!(pen.proxy_port, Some(54321));
    assert_eq!(
        pen.staged_recovery_keys,
        vec!["pending_owner_key staged for owner_epoch=2 (current=1)".to_owned()]
    );
    assert_eq!(pen.pending_notices.len(), 3);
    assert_eq!(pen.pending_notices[0].kind, "new_member_device");
    assert_eq!(pen.pending_notices[0].handle.as_deref(), Some("alice"));
    assert_eq!(pen.pending_notices[0].device_name.as_deref(), Some("phone"));
    assert_eq!(
        pen.pending_notices[0].short_fingerprint.as_deref(),
        Some(format_short_device_fingerprint(&sk_owner_phone.public_key()).as_str())
    );
    assert_eq!(pen.pending_notices[1].kind, "new_member_device_overflow");
    assert_eq!(pen.pending_notices[1].overflow_count, Some(3));
    assert_eq!(pen.pending_notices[2].kind, "hosting_enabled");

    // Member-level fields.
    let find_member = |pk: &hogman_dag::Ed25519PublicKey| {
        let hex = pk.to_hex();
        pen.members
            .iter()
            .find(|m| m.device_pubkey_hex == hex)
            .expect("member present")
    };
    let m_laptop = find_member(&sk_owner_laptop.public_key());
    assert!(m_laptop.is_this_device);
    assert!(m_laptop.is_owner_handle);
    assert!(m_laptop.is_host);
    assert_eq!(
        m_laptop.fingerprint,
        format_device_fingerprint(&sk_owner_laptop.public_key())
    );
    assert_eq!(
        m_laptop.active_cert_grant_expires_at_unix,
        Some(laptop_grant_exp)
    );
    assert!(!m_laptop.auto_renew_enabled);
    assert_eq!(m_laptop.share_count, 3);

    let m_phone = find_member(&sk_owner_phone.public_key());
    assert!(!m_phone.is_this_device);
    assert!(
        m_phone.is_owner_handle,
        "secondary device sharing normalized owner handle must have is_owner_handle=true"
    );
    assert!(!m_phone.is_host);
    assert_eq!(m_phone.active_cert_grant_expires_at_unix, None);
    assert_eq!(m_phone.share_count, 0);

    let m_bob = find_member(&sk_bob_nas.public_key());
    assert!(!m_bob.is_this_device);
    assert!(!m_bob.is_owner_handle);
    assert!(m_bob.is_host);
    assert_eq!(m_bob.active_cert_grant_expires_at_unix, Some(bob_grant_exp));
    assert!(m_bob.auto_renew_enabled);
    assert_eq!(m_bob.share_count, 1);

    let m_demoted = find_member(&sk_demoted_srv.public_key());
    assert!(!m_demoted.is_host, "demoted server must have is_host=false");
    assert_eq!(m_demoted.active_cert_grant_expires_at_unix, None);
    assert!(!m_demoted.auto_renew_enabled);
    assert_eq!(m_demoted.share_count, 0);

    // Share-level fields.
    let find_share = |slug: &str| {
        pen.shares
            .iter()
            .find(|s| s.share_slug == slug)
            .expect("share present")
    };
    let s_photos = find_share("photos");
    assert_eq!(s_photos.kind, HostShareKind::Web);
    assert_eq!(s_photos.game_proto, None);
    assert_eq!(s_photos.default_port, None);
    assert_eq!(s_photos.host_device_name, "laptop");
    assert!(s_photos.hosted_by_this_device);
    assert_eq!(
        s_photos.upstream_target.as_deref(),
        Some("http://127.0.0.1:8080/")
    );

    let s_docs = find_share("docs");
    assert_eq!(s_docs.kind, HostShareKind::Folder);
    assert!(s_docs.hosted_by_this_device);
    assert_eq!(
        s_docs.upstream_target,
        Some(shared_docs_dir.display().to_string())
    );

    let s_mc = find_share("minecraft");
    assert_eq!(s_mc.kind, HostShareKind::Game);
    assert_eq!(s_mc.game_proto, Some(GameProtocol::Tcp));
    assert_eq!(s_mc.default_port, Some(25565));
    assert!(s_mc.hosted_by_this_device);
    assert_eq!(s_mc.upstream_target.as_deref(), Some("127.0.0.1:25565"));
    assert_eq!(s_mc.cert_status, None);

    let s_remote = find_share("remote-app");
    assert_eq!(s_remote.host_pubkey_hex, bob_pk_hex);
    assert_eq!(s_remote.host_device_name, "nas-box");
    assert!(!s_remote.hosted_by_this_device);
    assert_eq!(
        s_remote.upstream_target, None,
        "remote share MUST NOT expose local shares.json upstream_target"
    );

    let s_orphan = find_share("orphan");
    assert_eq!(
        s_orphan.host_device_name,
        sk_unprofiled_srv.public_key().to_hex()[..12]
    );
    assert!(!s_orphan.hosted_by_this_device);
    assert_eq!(s_orphan.upstream_target, None);

    // PO Box inbox + metadata-only sealed secrets & agent results.
    assert_eq!(pen.inbox_messages.len(), 3);
    assert_eq!(pen.inbox_messages[0].kind_label, "direct_text");
    assert_eq!(pen.inbox_messages[0].sender_handle, "bob");
    assert!(!pen.inbox_messages[0].pinned);
    assert_eq!(pen.inbox_messages[1].kind_label, "shout");
    assert_eq!(pen.inbox_messages[1].sender_handle, &unknown_pk_hex[..12]);
    assert_eq!(pen.inbox_messages[1].shout_seq, Some(4));
    assert!(!pen.inbox_messages[1].pinned);
    assert_eq!(pen.inbox_messages[2].kind_label, "pinned_shout");
    assert_eq!(pen.inbox_messages[2].sender_handle, "alice");
    assert_eq!(pen.inbox_messages[2].shout_seq, Some(5));
    assert!(pen.inbox_messages[2].pinned);

    assert_eq!(pen.sealed_secrets.len(), 1);
    assert_eq!(pen.sealed_secrets[0].msg_id_hex, "dd".repeat(16));
    assert_eq!(pen.sealed_secrets[0].sender_handle, "bob");
    assert_eq!(pen.sealed_secrets[0].sender_pubkey_hex, bob_pk_hex);
    assert_eq!(pen.sealed_secrets[0].sent_at_unix, None);
    assert_eq!(pen.sealed_secrets[0].expires_at_unix, now + 7 * 86_400);
    assert_eq!(
        pen.sealed_secrets[0].size_bytes,
        Some(secret_sentinel.len() as u64)
    );

    assert_eq!(pen.agent_results.len(), 1);
    assert_eq!(pen.agent_results[0].msg_id_hex, "ee".repeat(16));
    assert_eq!(pen.agent_results[0].sender_handle, "bob");
    assert_eq!(pen.agent_results[0].sender_pubkey_hex, bob_pk_hex);
    assert_eq!(pen.agent_results[0].sent_at_unix, now - 10);
    assert_eq!(pen.agent_results[0].size_bytes, agent_sentinel.len() as u64);

    // Serialize round-trip & secret hygiene check: NO secret/key/raw-blob bytes leaked!
    let json = serde_json::to_string(&snap).unwrap();
    for forbidden in [
        "SEALED-SECRET-CIPHERTEXT-DO-NOT-READ",
        "RAW-AGENT-BYTES-DO-NOT-READ",
        "STAGED-KEY-MATERIAL-NEVER-LEAKED",
        "should-never-appear",
    ] {
        assert!(
            !json.contains(forbidden),
            "forbidden secret/local material leaked into snapshot JSON: {forbidden}"
        );
    }
    let roundtrip: super::AdminDashboardSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(roundtrip, snap);

    // Removing sk_owner flips local_is_owner=false and zeroes owner-only self_revokes notice.
    keychain
        .delete_secret(&KeychainSlot::owner_key(group_id))
        .unwrap();
    let non_owner_snap = super::snapshots::build_admin_dashboard_snapshot(&mut store, &proxy_ports);
    assert!(!non_owner_snap.pens[0].local_is_owner);
    assert_eq!(non_owner_snap.pens[0].self_revokes_since_gmk_rotation, 0);

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn admin_dashboard_snapshot_surfaces_pending_delete_timestamp_and_clears_active_grants() {
    use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work_dir = std::env::temp_dir().join(format!("hm-snap-del-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work_dir).unwrap();

    let mut store = ClientStore::open(work_dir.clone()).unwrap();
    let state = sample_genesis_state();
    let host_pk = *state.active_devices().keys().next().unwrap();

    let mut rec = PenClientRecord::new_active(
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
        None,
    );
    rec.status = PenLifecycleStatus::PendingDelete {
        delete_seq: 9,
        requested_at_unix: 1_700_000_000,
        delete_at_unix: Some(1_700_259_200),
    };
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    let mut ports = HashMap::new();
    ports.insert(state.group_id(), 51111);
    let snap = super::snapshots::build_admin_dashboard_snapshot(&mut store, &ports);
    assert_eq!(snap.pens.len(), 1);
    let pen = &snap.pens[0];
    assert_eq!(pen.status, "pending_delete");
    assert_eq!(pen.delete_at_unix, Some(1_700_259_200));
    assert_eq!(pen.proxy_port, None);
    assert!(pen.shares.is_empty());
    assert!(
        pen.members
            .iter()
            .all(|m| m.active_cert_grant_expires_at_unix.is_none() && !m.auto_renew_enabled)
    );

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn g2_non_host_daemon_pen_endpoint_binds_with_empty_alpns() {
    use hogman_dag::derive_pen_transport_key;

    use crate::ops::{load_or_init_master_seed, store_pen_gmk};
    use crate::state::{ClientStore, open_device_keychains, PenClientRecord};

    hogman_net::ensure_crypto_provider();
    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-nonhost-alpns-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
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
    let daemon = super::DaemonRuntime::start(cfg)
        .await
        .expect("start daemon");

    let endpoint = daemon
        .inner
        .endpoint_mgr
        .get_active(gid.as_bytes())
        .expect("active pen endpoint");
    assert!(
        endpoint.alpns().is_empty(),
        "G2: non-host daemon pen endpoint must bind with alpns = [] (got {:?})",
        endpoint.alpns()
    );

    daemon.shutdown().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn daemon_evaluate_local_state_transition_wipes_gmk_under_exclusive_state_lock() {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    use hogman_dag::{
        AddDeviceOp, DeletePenOp, DirectorySnapshot, Ed25519SecretKey, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp,
        SetDeviceHostOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
    };

    use crate::state::{
        ClientStore, DeviceKeychains, KeySyncPolicy, KeychainSlot, KeychainStore, open_device_keychains,
        PenClientRecord, PenLifecycleStatus,
    };

    #[derive(Debug)]
    struct LockAssertingKeychain {
        inner: DeviceKeychains,
        state_dir: PathBuf,
        expected_gmk_slot_id: String,
        saw_gmk_delete: AtomicBool,
        lock_held_during_gmk_delete: AtomicBool,
    }

    impl crate::state::HotKeychainStore for LockAssertingKeychain {
        fn store_hot_secret(
            &self,
            slot: &crate::state::HotKeySlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.store_secret(&slot.to_keychain_slot(), policy, secret)
        }

        fn load_hot_secret(
            &self,
            slot: &crate::state::HotKeySlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.load_secret(&slot.to_keychain_slot())
        }

        fn delete_hot_secret(&self, slot: &crate::state::HotKeySlot) -> crate::Result<()> {
            self.delete_secret(&slot.to_keychain_slot())
        }
    }

    impl crate::state::OwnerKeyVaultStore for LockAssertingKeychain {
        fn inspect_owner_state(
            &self,
            group_id: hogman_dag::GroupId,
        ) -> crate::Result<crate::state::OwnerVaultInspection> {
            crate::state::inspect_owner_state_from_owner_slots(self, group_id)
        }

        fn try_load_unattended(
            &self,
            group_id: hogman_dag::GroupId,
        ) -> crate::Result<crate::state::OwnerKeyAccess> {
            crate::state::try_load_unattended_from_owner_slots(self, group_id)
        }

        fn store_owner_secret(
            &self,
            slot: &crate::state::OwnerKeySlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.store_secret(&slot.to_keychain_slot(), policy, secret)
        }

        fn load_owner_secret(
            &self,
            slot: &crate::state::OwnerKeySlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.load_secret(&slot.to_keychain_slot())
        }

        fn delete_owner_secret(&self, slot: &crate::state::OwnerKeySlot) -> crate::Result<()> {
            self.delete_secret(&slot.to_keychain_slot())
        }
    }

    impl KeychainStore for LockAssertingKeychain {
        fn store_secret(
            &self,
            slot: &KeychainSlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.inner.store_secret(slot, policy, secret)
        }

        fn load_secret(
            &self,
            slot: &KeychainSlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.inner.load_secret(slot)
        }

        fn delete_secret(&self, slot: &KeychainSlot) -> crate::Result<()> {
            if slot.slot_id() == self.expected_gmk_slot_id {
                self.saw_gmk_delete.store(true, Ordering::Release);
                let lock_path = self.state_dir.join(".state.lock");
                let probe = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&lock_path)
                    .expect("open .state.lock during GMK delete");
                let held = matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock));
                self.lock_held_during_gmk_delete
                    .store(held, Ordering::Release);
            }
            self.inner.delete_secret(slot)
        }
    }

    let make_case = |label: &str| {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir_path =
            std::env::temp_dir().join(format!("hm-eval-lock-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir_path).unwrap();
        let mut store = ClientStore::open(dir_path.clone()).unwrap();
        let inner_kc = open_device_keychains(&dir_path).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_dev_sk = Ed25519SecretKey::generate().unwrap();
        let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
        let owner_dev_ek = owner_dev_kem.public_key().unwrap();
        let member_sk = Ed25519SecretKey::generate().unwrap();
        let member_pk = member_sk.public_key();
        let member_kem = HybridKemKeyPair::generate().unwrap();
        let member_ek = member_kem.public_key().unwrap();
        let gmk1 = Gmk::generate().unwrap();
        crate::ops::store_pen_gmk(&inner_kc, group_id, &gmk1).unwrap();

        let mut dir_snap = DirectorySnapshot {
            pen_name: "Lock Test Pen".to_owned(),
            pen_slug: "lockpen".to_owned(),
            ..Default::default()
        };
        dir_snap.members.insert(
            owner_dev_sk.public_key(),
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "host".to_owned(),
                member_id: None,
            },
        );
        dir_snap.members.insert(
            member_pk,
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "laptop".to_owned(),
                member_id: None,
            },
        );

        let now_unix = crate::ops::unix_now_secs();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: hogman_dag::EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: owner_dev_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_dev_ek.clone(),
                initial_device_pop: sign_device_pop(&owner_dev_sk, &group_id, &owner_dev_ek)
                    .unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &owner_dev_ek,
                    &group_id,
                    1,
                    1,
                    &owner_dev_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(&gmk1, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &dir_snap,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = hogman_dag::AuthorityState::from_genesis(genesis).unwrap();
        let add_member = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: member_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: member_ek.clone(),
                device_pop: sign_device_pop(&member_sk, &group_id, &member_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk1, &member_ek, &group_id, 1, 1, &member_pk).unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_member, None).unwrap();

        let rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "lockpen".to_owned(),
            "pens.example".to_owned(),
            member_pk,
            state.pk_owner(),
            state.pk_recovery(),
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.example.net").unwrap(),
            Vec::new(),
            Some(dir_snap.clone()),
        );
        store.upsert_pen(rec.clone()).unwrap();
        let spy = LockAssertingKeychain {
            inner: inner_kc,
            state_dir: dir_path.clone(),
            expected_gmk_slot_id: KeychainSlot::pen_gmk(group_id).slot_id(),
            saw_gmk_delete: AtomicBool::new(false),
            lock_held_during_gmk_delete: AtomicBool::new(false),
        };
        (dir_path, store, spy, rec, state, sk_owner, rb, dir_snap)
    };

    // Case 1: Equivocation freeze wipes GMK strictly under exclusive `.state.lock`.
    {
        let (dir_path, mut store, spy, rec, mut state, sk_owner, _, _) = make_case("frozen");
        let conflicting_seq2 = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: rec.group_id,
            seq: 2,
            prev_hash: state.genesis_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: rec.device_pubkey,
                is_host: true,
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        let _ = state.observe_conflicting_entry(&conflicting_seq2).unwrap();
        assert!(state.is_frozen());

        let out =
            super::revocation::evaluate_local_state_transition(&mut store, &spy, &rec, &state, true)
                .expect("evaluate_local_state_transition frozen");
        assert!(out.frozen && out.layer0_revocation_confirmed);
        assert!(spy.saw_gmk_delete.load(Ordering::Acquire));
        assert!(
            spy.lock_held_during_gmk_delete.load(Ordering::Acquire),
            "GMK deletion on Frozen transition MUST execute while exclusive .state.lock is held"
        );
        assert_eq!(
            store.get_pen(&rec.group_id).unwrap().status,
            PenLifecycleStatus::Frozen { equiv_seq: 2 }
        );
        assert!(
            crate::ops::load_pen_gmk(&spy, rec.group_id)
                .unwrap()
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&dir_path);
    }

    // Case 2: Self-revocation wipes GMK strictly under exclusive `.state.lock`.
    {
        let (dir_path, mut store, spy, rec, mut state, sk_owner, rb, dir_snap) =
            make_case("revoked");
        let gmk2 = Gmk::generate().unwrap();
        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: rec.group_id,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: rec.device_pubkey,
                additional_device_pubkeys: std::collections::BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&rec.group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rb.ek_recovery,
                    &rec.group_id,
                    1,
                    2,
                    &rb.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &rec.group_id,
                    1,
                    2,
                    3,
                    &sk_owner.public_key(),
                    &dir_snap,
                )
                .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(revoke, None).unwrap();

        let out =
            super::revocation::evaluate_local_state_transition(&mut store, &spy, &rec, &state, true)
                .expect("evaluate_local_state_transition revoked");
        assert!(out.revoked && out.layer0_revocation_confirmed);
        assert!(spy.saw_gmk_delete.load(Ordering::Acquire));
        assert!(
            spy.lock_held_during_gmk_delete.load(Ordering::Acquire),
            "GMK deletion on Quarantined transition MUST execute while exclusive .state.lock is held"
        );
        assert!(store.get_pen(&rec.group_id).unwrap().is_quarantined());
        let _ = std::fs::remove_dir_all(&dir_path);
    }

    // Case 3: PendingDelete wipes GMK strictly under exclusive `.state.lock`.
    {
        let (dir_path, mut store, spy, rec, mut state, sk_owner, _, _) = make_case("pending-delete");
        let pd = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: rec.group_id,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::DeletePen(DeletePenOp {
                requested_at_unix: 1_700_000_000,
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(pd, None).unwrap();

        let out =
            super::revocation::evaluate_local_state_transition(&mut store, &spy, &rec, &state, true)
                .expect("evaluate_local_state_transition pending_delete");
        assert!(out.pending_delete && out.layer0_revocation_confirmed);
        assert!(spy.saw_gmk_delete.load(Ordering::Acquire));
        assert!(
            spy.lock_held_during_gmk_delete.load(Ordering::Acquire),
            "GMK deletion on PendingDelete transition MUST execute while exclusive .state.lock is held"
        );
        assert!(store.get_pen(&rec.group_id).unwrap().is_pending_delete());
        let _ = std::fs::remove_dir_all(&dir_path);
    }
}

#[test]
fn post_commit_delete_failure_still_commits_non_active_and_startup_sync_sweeps_gmk() {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use hogman_dag::{
        AddDeviceOp, DeletePenOp, DirectorySnapshot, Ed25519SecretKey, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp,
        SetDeviceHostOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        derive_pen_transport_key, encrypt_directory, sign_device_pop,
        sign_genesis_freshness_attestation, wrap_gmk,
    };

    use crate::ops::{FetchedPenSync, apply_pen_sync_result, load_or_init_master_seed, prepare_pen_sync};
    use crate::state::{
        ClientStore, DeviceKeychains, KeySyncPolicy, KeychainSlot, KeychainStore, open_device_keychains,
        PenClientRecord, PenLifecycleStatus,
    };

    #[derive(Debug)]
    struct FaultInjectingKeychain {
        inner: DeviceKeychains,
        state_dir: PathBuf,
        fail_slot_ids: Mutex<Vec<String>>,
        delete_calls: AtomicUsize,
        all_deletes_held_lock: AtomicBool,
    }

    impl FaultInjectingKeychain {
        fn new(inner: DeviceKeychains, state_dir: PathBuf) -> Self {
            Self {
                inner,
                state_dir,
                fail_slot_ids: Mutex::new(Vec::new()),
                delete_calls: AtomicUsize::new(0),
                all_deletes_held_lock: AtomicBool::new(true),
            }
        }

        fn set_fail_slots(&self, slots: Vec<String>) {
            *self.fail_slot_ids.lock().unwrap() = slots;
        }
    }

    impl crate::state::HotKeychainStore for FaultInjectingKeychain {
        fn store_hot_secret(
            &self,
            slot: &crate::state::HotKeySlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.store_secret(&slot.to_keychain_slot(), policy, secret)
        }

        fn load_hot_secret(
            &self,
            slot: &crate::state::HotKeySlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.load_secret(&slot.to_keychain_slot())
        }

        fn delete_hot_secret(&self, slot: &crate::state::HotKeySlot) -> crate::Result<()> {
            self.delete_secret(&slot.to_keychain_slot())
        }
    }

    impl crate::state::OwnerKeyVaultStore for FaultInjectingKeychain {
        fn inspect_owner_state(
            &self,
            group_id: hogman_dag::GroupId,
        ) -> crate::Result<crate::state::OwnerVaultInspection> {
            crate::state::inspect_owner_state_from_owner_slots(self, group_id)
        }

        fn try_load_unattended(
            &self,
            group_id: hogman_dag::GroupId,
        ) -> crate::Result<crate::state::OwnerKeyAccess> {
            crate::state::try_load_unattended_from_owner_slots(self, group_id)
        }

        fn store_owner_secret(
            &self,
            slot: &crate::state::OwnerKeySlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.store_secret(&slot.to_keychain_slot(), policy, secret)
        }

        fn load_owner_secret(
            &self,
            slot: &crate::state::OwnerKeySlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.load_secret(&slot.to_keychain_slot())
        }

        fn delete_owner_secret(&self, slot: &crate::state::OwnerKeySlot) -> crate::Result<()> {
            self.delete_secret(&slot.to_keychain_slot())
        }
    }

    impl KeychainStore for FaultInjectingKeychain {
        fn store_secret(
            &self,
            slot: &KeychainSlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.inner.store_secret(slot, policy, secret)
        }

        fn load_secret(
            &self,
            slot: &KeychainSlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.inner.load_secret(slot)
        }

        fn delete_secret(&self, slot: &KeychainSlot) -> crate::Result<()> {
            self.delete_calls.fetch_add(1, Ordering::AcqRel);
            let lock_path = self.state_dir.join(".state.lock");
            let probe = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_path)
                .expect("open .state.lock during delete_secret");
            if !matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)) {
                self.all_deletes_held_lock.store(false, Ordering::Release);
            }
            if self
                .fail_slot_ids
                .lock()
                .unwrap()
                .iter()
                .any(|s| s == &slot.slot_id())
            {
                return Err(crate::CliError::Io(std::io::Error::other(
                    "injected keychain delete_secret failure",
                )));
            }
            self.inner.delete_secret(slot)
        }
    }

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir_path = std::env::temp_dir().join(format!("hm-gmk-sweep-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir_path).unwrap();

    let mut store = ClientStore::open(dir_path.clone()).unwrap();
    let inner_kc = open_device_keychains(&dir_path).unwrap();
    let master_seed = load_or_init_master_seed(&inner_kc).unwrap();

    let add_pen = |store: &mut ClientStore, slug: &str| {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_dev_sk = Ed25519SecretKey::generate().unwrap();
        let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
        let owner_dev_ek = owner_dev_kem.public_key().unwrap();
        let member_sk = derive_pen_transport_key(&master_seed, &group_id);
        let member_pk = member_sk.public_key();
        let member_kem = HybridKemKeyPair::generate().unwrap();
        let member_ek = member_kem.public_key().unwrap();
        let gmk1 = Gmk::generate().unwrap();
        crate::ops::store_pen_gmk(&inner_kc, group_id, &gmk1).unwrap();

        let mut dir_snap = DirectorySnapshot {
            pen_name: format!("Pen {slug}"),
            pen_slug: slug.to_owned(),
            ..Default::default()
        };
        dir_snap.members.insert(
            owner_dev_sk.public_key(),
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "host".to_owned(),
                member_id: None,
            },
        );
        dir_snap.members.insert(
            member_pk,
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "laptop".to_owned(),
                member_id: None,
            },
        );

        let now_unix = crate::ops::unix_now_secs();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: hogman_dag::EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: owner_dev_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_dev_ek.clone(),
                initial_device_pop: sign_device_pop(&owner_dev_sk, &group_id, &owner_dev_ek)
                    .unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &owner_dev_ek,
                    &group_id,
                    1,
                    1,
                    &owner_dev_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(&gmk1, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &dir_snap,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = hogman_dag::AuthorityState::from_genesis(genesis).unwrap();
        let add_member = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: member_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: member_ek.clone(),
                device_pop: sign_device_pop(&member_sk, &group_id, &member_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk1, &member_ek, &group_id, 1, 1, &member_pk).unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_member, None).unwrap();

        let rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            slug.to_owned(),
            "pens.example".to_owned(),
            member_pk,
            state.pk_owner(),
            state.pk_recovery(),
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.example.net").unwrap(),
            Vec::new(),
            Some(dir_snap.clone()),
        );
        store.upsert_pen(rec.clone()).unwrap();
        store.save_pen_authority_log(&state).unwrap();
        (rec, state, sk_owner, rb, dir_snap, gmk1)
    };

    let (active_rec, _active_state, _, _, _, active_gmk) = add_pen(&mut store, "activepen");
    let (frozen_rec, mut frozen_state, frozen_sk_owner, _, _, frozen_gmk) =
        add_pen(&mut store, "frozenpen");
    let (revoked_rec, mut revoked_state, revoked_sk_owner, revoked_rb, revoked_dir, revoked_gmk) =
        add_pen(&mut store, "revokedpen");
    let (pd_rec, mut pd_state, pd_sk_owner, _, _, pd_gmk) = add_pen(&mut store, "pdpen");

    // Set default_pen to revokedpen so we also prove default_pen is still cleared even when
    // `delete_secret` fails inside `after_commit`.
    crate::config::save_config(
        &dir_path,
        &crate::config::HogmanConfig {
            default_pen: Some("revokedpen".to_owned()),
            ..Default::default()
        },
        true,
    )
    .unwrap();

    let fault_kc = FaultInjectingKeychain::new(inner_kc.clone(), dir_path.clone());
    fault_kc.set_fail_slots(vec![
        KeychainSlot::pen_gmk(frozen_rec.group_id).slot_id(),
        KeychainSlot::pen_gmk(revoked_rec.group_id).slot_id(),
        KeychainSlot::pen_gmk(pd_rec.group_id).slot_id(),
    ]);

    // 1. Fault-inject `delete_secret` failure during `evaluate_local_state_transition` -> Frozen.
    let conflicting_seq2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: frozen_rec.group_id,
        seq: 2,
        prev_hash: frozen_state.genesis_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: frozen_sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: frozen_rec.device_pubkey,
            is_host: true,
        }),
    }
    .sign(&frozen_sk_owner)
    .unwrap();
    let _ = frozen_state
        .observe_conflicting_entry(&conflicting_seq2)
        .unwrap();
    let frozen_err = super::revocation::evaluate_local_state_transition(
        &mut store,
        &fault_kc,
        &frozen_rec,
        &frozen_state,
        true,
    )
    .expect_err("injected delete_secret failure must bubble up");
    assert!(
        frozen_err
            .to_string()
            .contains("injected keychain delete_secret failure"),
        "unexpected frozen error: {frozen_err}"
    );

    // 2. Fault-inject `delete_secret` failure during `apply_pen_sync_result(Revoked)`.
    let gmk2 = Gmk::generate().unwrap();
    let revoke_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: revoked_rec.group_id,
        seq: 3,
        prev_hash: revoked_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: revoked_sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: revoked_rec.device_pubkey,
            additional_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&revoked_rec.group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &revoked_rb.ek_recovery,
                &revoked_rec.group_id,
                1,
                2,
                &revoked_rb.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &revoked_rec.group_id,
                1,
                2,
                3,
                &revoked_sk_owner.public_key(),
                &revoked_dir,
            )
            .unwrap(),
        })),
    }
    .sign(&revoked_sk_owner)
    .unwrap();
    revoked_state.apply_entry(revoke_entry, None).unwrap();
    let prepared_revoked = prepare_pen_sync(
        &store,
        &inner_kc,
        &revoked_rec.group_id.to_hex(),
        None,
        true,
    )
    .unwrap();
    // Re-seed frozen_pen GMK that prepare_pen_sync just swept so we can test startup sweep on all 3!
    assert!(
        crate::ops::load_pen_gmk(&inner_kc, frozen_rec.group_id)
            .unwrap()
            .is_none(),
        "prepare_pen_sync MUST have swept already-Frozen pen's leftover GMK"
    );
    crate::ops::store_pen_gmk(&inner_kc, frozen_rec.group_id, &frozen_gmk).unwrap();

    let revoked_err = apply_pen_sync_result(
        &mut store,
        &fault_kc,
        &prepared_revoked,
        FetchedPenSync::Revoked {
            state: Box::new(revoked_state),
        },
        false,
        false,
    )
    .expect_err("injected delete_secret failure on Revoked apply must bubble up");
    assert!(
        revoked_err
            .to_string()
            .contains("injected keychain delete_secret failure"),
        "unexpected revoked error: {revoked_err}"
    );
    assert_eq!(
        crate::config::load_config(&dir_path, true)
            .unwrap()
            .default_pen,
        None,
        "default_pen must still be cleared on self-revocation even when delete_secret fails"
    );

    // 3. Fault-inject `delete_secret` failure during `evaluate_local_state_transition` -> PendingDelete.
    let pd_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pd_rec.group_id,
        seq: 3,
        prev_hash: pd_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pd_sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    }
    .sign(&pd_sk_owner)
    .unwrap();
    pd_state.apply_entry(pd_entry, None).unwrap();
    let pd_err = super::revocation::evaluate_local_state_transition(
        &mut store, &fault_kc, &pd_rec, &pd_state, true,
    )
    .expect_err("injected delete_secret failure on PendingDelete must bubble up");
    assert!(
        pd_err
            .to_string()
            .contains("injected keychain delete_secret failure"),
        "unexpected pending-delete error: {pd_err}"
    );

    // Verify ALL 3 non-Active statuses were STILL committed fail-closed to `client_state.json`
    // despite `after_commit`'s `delete_secret` failing, while residual GMKs remain on disk.
    let reopened = ClientStore::open(dir_path.clone()).unwrap();
    assert_eq!(
        reopened.get_pen(&active_rec.group_id).unwrap().status,
        PenLifecycleStatus::Active
    );
    assert_eq!(
        reopened.get_pen(&frozen_rec.group_id).unwrap().status,
        PenLifecycleStatus::Frozen { equiv_seq: 2 }
    );
    assert!(reopened.get_pen(&revoked_rec.group_id).unwrap().is_quarantined());
    assert!(reopened.get_pen(&pd_rec.group_id).unwrap().is_pending_delete());
    assert!(crate::ops::load_pen_gmk(&inner_kc, frozen_rec.group_id).unwrap().is_some());
    assert!(crate::ops::load_pen_gmk(&inner_kc, revoked_rec.group_id).unwrap().is_some());
    assert!(crate::ops::load_pen_gmk(&inner_kc, pd_rec.group_id).unwrap().is_some());

    // 4. Daemon startup sweep clears all 3 non-Active pens' leftover GMKs and leaves Active intact.
    super::sync_loop::sweep_non_active_pen_gmks_on_startup(&dir_path);
    assert!(crate::ops::load_pen_gmk(&inner_kc, frozen_rec.group_id).unwrap().is_none());
    assert!(crate::ops::load_pen_gmk(&inner_kc, revoked_rec.group_id).unwrap().is_none());
    assert!(crate::ops::load_pen_gmk(&inner_kc, pd_rec.group_id).unwrap().is_none());
    assert_eq!(
        crate::ops::load_pen_gmk(&inner_kc, active_rec.group_id)
            .unwrap()
            .expect("Active pen GMK preserved")
            .as_bytes(),
        active_gmk.as_bytes()
    );

    // 5. Idempotency: re-running sweep when slots are already absent succeeds cleanly.
    assert_eq!(reopened.sweep_non_active_pen_gmks(&inner_kc).unwrap(), 3);
    assert_eq!(
        crate::ops::load_pen_gmk(&inner_kc, active_rec.group_id)
            .unwrap()
            .expect("Active pen GMK still preserved")
            .as_bytes(),
        active_gmk.as_bytes()
    );

    // 6. Partial failure + exclusive `.state.lock` assertion: failing on 1 non-Active pen
    //    must still sweep the other 2 non-Active pens, hold `.state.lock`, and return Err.
    crate::ops::store_pen_gmk(&inner_kc, frozen_rec.group_id, &frozen_gmk).unwrap();
    crate::ops::store_pen_gmk(&inner_kc, revoked_rec.group_id, &revoked_gmk).unwrap();
    crate::ops::store_pen_gmk(&inner_kc, pd_rec.group_id, &pd_gmk).unwrap();
    fault_kc.set_fail_slots(vec![KeychainSlot::pen_gmk(frozen_rec.group_id).slot_id()]);
    fault_kc.delete_calls.store(0, Ordering::Release);
    fault_kc.all_deletes_held_lock.store(true, Ordering::Release);
    let partial_err = reopened
        .sweep_non_active_pen_gmks(&fault_kc)
        .expect_err("partial sweep failure must bubble up first error");
    assert!(
        partial_err
            .to_string()
            .contains("injected keychain delete_secret failure")
    );
    assert_eq!(fault_kc.delete_calls.load(Ordering::Acquire), 3);
    assert!(
        fault_kc.all_deletes_held_lock.load(Ordering::Acquire),
        "sweep_non_active_pen_gmks MUST hold exclusive .state.lock across every delete_secret"
    );
    assert!(crate::ops::load_pen_gmk(&inner_kc, frozen_rec.group_id).unwrap().is_some());
    assert!(crate::ops::load_pen_gmk(&inner_kc, revoked_rec.group_id).unwrap().is_none());
    assert!(crate::ops::load_pen_gmk(&inner_kc, pd_rec.group_id).unwrap().is_none());
    assert_eq!(
        crate::ops::load_pen_gmk(&inner_kc, active_rec.group_id)
            .unwrap()
            .expect("Active pen GMK untouched on partial sweep")
            .as_bytes(),
        active_gmk.as_bytes()
    );

    // 7. Sync sweep (`prepare_pen_sync` on Active pen) clears the last leftover Frozen GMK.
    let _prepared_active = prepare_pen_sync(
        &reopened,
        &inner_kc,
        &active_rec.group_id.to_hex(),
        None,
        true,
    )
    .expect("prepare_pen_sync on Active pen succeeds");
    assert!(
        crate::ops::load_pen_gmk(&inner_kc, frozen_rec.group_id)
            .unwrap()
            .is_none(),
        "sync pre-flight sweep must delete leftover GMK for Frozen pen"
    );
    assert_eq!(
        crate::ops::load_pen_gmk(&inner_kc, active_rec.group_id)
            .unwrap()
            .expect("Active pen GMK preserved across sync sweep")
            .as_bytes(),
        active_gmk.as_bytes()
    );

    let _ = std::fs::remove_dir_all(&dir_path);
}

#[test]
fn daemon_revocation_hooks_6_7_wipe_wakes_on_revoked_and_pending_delete_and_preserve_frozen() {
    use crate::state::{ClientStore, InMemoryKeychain, PenClientRecord};
    use hogman_dag::{
        AddDeviceOp, DeletePenOp, RevokeDeviceOp, SetDeviceHostOp,
        sign_genesis_freshness_attestation,
    };

    let now = 1_760_000_000i64;
    let dir_path = std::env::temp_dir().join(format!(
        "hogman-daemon-revocation-wakes-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir_path);
    std::fs::create_dir_all(&dir_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let mut store = ClientStore::open(dir_path.clone()).unwrap();
    let kc = InMemoryKeychain::new();
    let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();

    let seed_pen_with_wakes = |store: &mut ClientStore,
                               kc: &InMemoryKeychain,
                               slug: &str,
                               gmk_byte: u8| {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let dev_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let gmk = Gmk::from_bytes([gmk_byte; 32]);
        let dir = DirectorySnapshot {
            pen_name: slug.to_owned(),
            pen_slug: slug.to_owned(),
            ..Default::default()
        };
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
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
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: dev_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev_ek.clone(),
                initial_device_pop: sign_device_pop(&dev_sk, &gid, &dev_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(&gmk, &dev_ek, &gid, 1, 1, &dev_sk.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();
        let peer_sk = Ed25519SecretKey::generate().unwrap();
        let peer_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let add_peer = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: peer_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: peer_ek.clone(),
                device_pop: sign_device_pop(&peer_sk, &gid, &peer_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk, &peer_ek, &gid, 1, 1, &peer_sk.public_key()).unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_peer, None).unwrap();
        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            slug.to_owned(),
            "hogman.example".to_owned(),
            dev_sk.public_key(),
            sk_owner.public_key(),
            rec_bundle.pk_recovery,
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            Url::parse("http://127.0.0.1:9").unwrap(),
            vec![Url::parse("https://relay.example").unwrap()],
            Some(dir.clone()),
        );
        rec.record_verified_authority_head(&state);
        store.upsert_pen(rec.clone()).unwrap();
        crate::ops::store_pen_gmk(kc, gid, &gmk).unwrap();
        crate::state::set_local_manual_wake_atomic(
            store.root_dir(),
            &gid,
            &bot_pk,
            crate::state::LocalManualWakeInput {
                secrets: crate::state::WakeHookSecrets {
                    target_url: format!("https://hooks.{slug}.example/v1/hook"),
                    authorization: Some("Bearer wake-test-canary-token-01".to_owned()),
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 100,
                expires_at_unix: None,
            },
            now,
        )
        .unwrap();
        let wakes_path = crate::state::pen_wakes_file_path(store.root_dir(), &gid);
        assert!(wakes_path.exists());
        (rec, state, sk_owner, dev_sk, rec_bundle, dir, wakes_path)
    };

    // Hook 6: daemon/revocation.rs RevokeDevice(self) -> Quarantined -> wipes wakes.json.
    let (rev_rec, mut rev_state, rev_owner, rev_dev, rev_bundle, rev_dir, rev_wakes) =
        seed_pen_with_wakes(&mut store, &kc, "daemon-revoked", 0xB1);
    let gmk2 = Gmk::from_bytes([0xBB; 32]);
    let rev_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rev_rec.group_id,
        seq: rev_state.head_seq() + 1,
        prev_hash: rev_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: rev_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: rev_dev.public_key(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&rev_rec.group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rev_bundle.ek_recovery,
                &rev_rec.group_id,
                1,
                2,
                &rev_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &rev_rec.group_id,
                1,
                2,
                2,
                &rev_owner.public_key(),
                &rev_dir,
            )
            .unwrap(),
            additional_device_pubkeys: std::collections::BTreeSet::new(),
        })),
    }
    .sign(&rev_owner)
    .unwrap();
    rev_state.apply_entry(rev_entry, None).unwrap();
    super::revocation::evaluate_local_state_transition(&mut store, &kc, &rev_rec, &rev_state, true)
        .unwrap();
    assert!(
        !rev_wakes.exists(),
        "Hook 6: daemon revocation Quarantined must wipe wakes.json"
    );

    // Hook 7: daemon/revocation.rs DeletePen -> PendingDelete -> wipes wakes.json.
    let (pd_rec, mut pd_state, pd_owner, _pd_dev, _pd_bundle, _pd_dir, pd_wakes) =
        seed_pen_with_wakes(&mut store, &kc, "daemon-pd", 0xB2);
    let pd_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pd_rec.group_id,
        seq: pd_state.head_seq() + 1,
        prev_hash: pd_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pd_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp {
            requested_at_unix: now as u64,
        }),
    }
    .sign(&pd_owner)
    .unwrap();
    pd_state.apply_entry(pd_entry, None).unwrap();
    super::revocation::evaluate_local_state_transition(&mut store, &kc, &pd_rec, &pd_state, true)
        .unwrap();
    assert!(
        !pd_wakes.exists(),
        "Hook 7: daemon revocation PendingDelete must wipe wakes.json"
    );

    // Frozen preservation: daemon/revocation.rs Frozen preserves wakes.json.
    let (frz_rec, mut frz_state, frz_owner, frz_dev, _frz_bundle, _frz_dir, frz_wakes) =
        seed_pen_with_wakes(&mut store, &kc, "daemon-frozen", 0xB3);
    let seq2_b = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: frz_rec.group_id,
        seq: 2,
        prev_hash: frz_state.genesis_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: frz_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: frz_dev.public_key(),
            is_host: true,
        }),
    }
    .sign(&frz_owner)
    .unwrap();
    let _ = frz_state.observe_conflicting_entry(&seq2_b).unwrap();
    assert!(frz_state.is_frozen());
    super::revocation::evaluate_local_state_transition(
        &mut store, &kc, &frz_rec, &frz_state, true,
    )
    .unwrap();
    assert!(
        frz_wakes.exists(),
        "daemon revocation Frozen must preserve wakes.json"
    );

    let _ = std::fs::remove_dir_all(&dir_path);
}
