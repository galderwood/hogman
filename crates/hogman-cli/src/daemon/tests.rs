use std::collections::{HashMap, HashSet};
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

    let local_member = Ed25519SecretKey::generate().unwrap().public_key();
    let mut active_hosts = HashSet::new();
    active_hosts.insert(root_host);
    active_hosts.insert(eng_host);
    let mut active_subpens = HashSet::new();
    active_subpens.insert(eng_id);
    let mut subpen_members = HashMap::new();
    subpen_members.insert(eng_id, HashSet::from([local_member]));
    let authority = VerifiedAuthorityRoutes {
        active_hosts,
        active_subpens,
        subpen_members,
        subpen_admins: HashMap::new(),
        recent_gossip_cbor: gossip.clone(),
    };

    let mut direct_addrs = HashMap::new();
    direct_addrs.insert(root_host, vec![direct_hint]);

    let future_exp = crate::ops::unix_now_secs() + 86_400;
    let resolved_shares = vec![
        crate::ops::ResolvedShareRoute {
            scope_key: crate::state::canonical_share_scope_key(None, "app"),
            share_slug: "app".to_owned(),
            subpen_slug: None,
            subpen_id: None,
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
            scope_key: crate::state::canonical_share_scope_key(Some("eng"), "app"),
            share_slug: "app".to_owned(),
            subpen_slug: Some("eng".to_owned()),
            subpen_id: Some(eng_id),
            fqdn: "app--eng--myfarm.pens.example".to_owned(),
            url: "https://app--eng--myfarm.pens.example/".to_owned(),
            display_name: "Eng App".to_owned(),
            kind: hogman_dag::HostShareKind::Web,
            game_proto: None,
            default_port: None,
            host_pubkey: eng_host,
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
        Some(local_member),
    )));
    let resolver = DynamicShareHostResolver::new(Arc::clone(&table));

    let root_label = ShareLabel::new("app", None, "myfarm").unwrap();
    let root_addr = resolver
        .resolve_host(&root_label)
        .expect("root share resolved");
    assert_eq!(root_addr.peer_id, *root_host.as_bytes());
    assert_eq!(root_addr.relay_urls, vec![relay_url.clone()]);
    assert_eq!(root_addr.direct_addrs, vec![direct_hint]);

    let eng_label = ShareLabel::new("app", Some("eng"), "myfarm").unwrap();
    let eng_addr = resolver
        .resolve_host(&eng_label)
        .expect("subpen share resolved");
    assert_eq!(eng_addr.peer_id, *eng_host.as_bytes());
    assert_eq!(eng_addr.relay_urls, vec![relay_url.clone()]);
    assert!(eng_addr.direct_addrs.is_empty());

    let missing_subpen = ShareLabel::new("app", Some("ops"), "myfarm").unwrap();
    assert!(resolver.resolve_host(&missing_subpen).is_none());

    // C4: Demoting root_host out of verified Layer-0 active_hosts MUST refuse dialing immediately!
    {
        let mut guard = table.write().unwrap();
        let mut demoted_auth = VerifiedAuthorityRoutes {
            active_hosts: HashSet::from([eng_host]),
            active_subpens: HashSet::from([eng_id]),
            subpen_members: HashMap::from([(eng_id, HashSet::from([local_member]))]),
            subpen_admins: HashMap::new(),
            recent_gossip_cbor: gossip.clone(),
        };
        guard.update(
            resolved_shares.clone(),
            vec![relay_url.clone()],
            demoted_auth.clone(),
        );
        assert!(
            guard.resolve(&root_label).is_none(),
            "demoted or personal-device host MUST fail closed on ALPN_WEB resolution"
        );
        assert!(
            guard.resolve(&eng_label).is_some(),
            "active server host in valid Sub-Pen must still resolve"
        );

        // Removing local client from Sub-Pen members also fails closed for Sub-Pen shares.
        demoted_auth.subpen_members.clear();
        guard.update(resolved_shares, vec![relay_url], demoted_auth);
        assert!(
            guard.resolve(&eng_label).is_none(),
            "client outside Sub-Pen membership MUST NOT dial Sub-Pen share"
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
        ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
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
    let keychain = LocalFileKeychain::open(state_dir.join("keys")).unwrap();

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
        },
    );
    dir.members.insert(
        alice_pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "work-laptop".to_owned(),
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
    let check_kc = LocalFileKeychain::open(state_dir.join("keys")).unwrap();
    {
        let mut r = check_store.get_pen(&group_id).unwrap().clone();
        let mut d = r.directory.clone().unwrap();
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
            subpen_slug: None,
        },
        &sk_host.public_key().to_hex(),
        None,
        30,
        false,
        false,
        true,
    )
    .await
    .expect("issue RootPen CertGrant for genesis host");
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
        ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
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
    let keychain = LocalFileKeychain::open(state_dir.join("keys")).unwrap();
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
    use hogman_dag::{CanonicalCbor, InviteSubmission, InviteSubmissionMeta, parse_invite_token};

    use crate::mock_registry::MockRegistry;
    use crate::ops::{
        approve_invite, create_invite, load_or_init_master_seed, store_device_hybrid_kem,
    };
    use crate::registry_client::RegistryClient;
    use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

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
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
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

    let inv = create_invite(&mut owner_store, &owner_kc, "pollerfarm", 3600, false, true)
        .await
        .expect("create invite");
    let inv_secret = parse_invite_token(&inv.invite_token_oob).unwrap();

    // 3. Bob joins (persists pending head_seq == 0 record + KEM key and submits Step-2).
    let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_kc = LocalFileKeychain::open(bob_dir.join("keys")).unwrap();
    let bob_master = load_or_init_master_seed(&bob_kc).unwrap();
    let bob_sk = hogman_dag::derive_pen_transport_key(&bob_master, &group_id);
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&bob_kc, group_id, &bob_kem).unwrap();
    let bob_meta = InviteSubmissionMeta::new("bob", "bob-laptop", false).unwrap();
    let bob_sub = InviteSubmission::create(
        &inv_secret,
        group_id,
        state.genesis_hash(),
        sk_owner.public_key(),
        inv.invite_id,
        &bob_sk,
        SigAlg::Ed25519,
        bob_kem.public_key().unwrap(),
        &bob_meta,
    )
    .unwrap();
    reg_client
        .submit_invite(
            &group_id,
            &inv.invite_id,
            &inv_secret.submit_token(),
            &bob_sub.to_canonical_cbor().unwrap(),
        )
        .await
        .expect("bob submit_invite");
    let mut bob_rec = PenClientRecord::new_joined_pin(
        group_id,
        state.genesis_hash(),
        sk_owner.public_key(),
        bob_sk.public_key(),
    );
    bob_rec.registry_url = reg_url.clone();
    bob_rec.pen_slug = "pollerfarm".to_owned();
    bob_rec.pending_invite_expires_at_unix = Some(inv.expires_at_unix);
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

    // 5. Owner approves Bob -> the pending-join poller ALONE (without any store-watcher tick)
    //    MUST complete `refresh_from_store()` without self-aborting, start the proxy, and
    //    immediately publish an active snapshot!
    approve_invite(
        &mut owner_store,
        &owner_kc,
        "pollerfarm",
        &inv.invite_id.to_hex(),
        None,
        false,
        true,
    )
    .await
    .expect("owner approves bob");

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
fn native_host_snapshot_emits_verified_sorted_http_shares_and_excludes_game_inactive_and_unjoined_subpens()
 {
    use std::collections::BTreeMap;

    use hogman_dag::names::compute_dns_scope_commit;
    use hogman_dag::{
        AddDeviceOp, CertGrantScope, GameProtocol, GrantId, GrantSubPenAdminOp, HostShareEntry,
        HostShareKind, IssueCertGrantOp, SubPenAddMemberOp, sign_acme_root_grant,
        sign_acme_subpen_delegation, sign_acme_subpen_grant,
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

    let eng_id = SubPenId::generate().unwrap();
    let eng_salt = ScopeSalt::generate().unwrap();
    let eng_commit = compute_dns_scope_commit(&group_id, "eng", &eng_salt).unwrap();

    let secret_id = SubPenId::generate().unwrap();
    let secret_salt = ScopeSalt::generate().unwrap();
    let secret_commit = compute_dns_scope_commit(&group_id, "secret", &secret_salt).unwrap();

    let mut subpens = BTreeMap::new();
    subpens.insert(
        eng_id,
        SubPenProfile {
            name: "Engineering".to_owned(),
            slug: "eng".to_owned(),
            scope_salt: eng_salt,
        },
    );
    subpens.insert(
        secret_id,
        SubPenProfile {
            name: "Secret".to_owned(),
            slug: "secret".to_owned(),
            scope_salt: secret_salt,
        },
    );
    let mut dir_shares = BTreeMap::new();
    dir_shares.insert(
        "zebra--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "zebra".to_owned(),
            display_name: "Zebra App".to_owned(),
            subpen_id: None,
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    dir_shares.insert(
        "nometa--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "nometa".to_owned(),
            display_name: "Missing Host Metadata".to_owned(),
            subpen_id: None,
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    dir_shares.insert(
        "badgame--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "badgame".to_owned(),
            display_name: "Invalid Game Metadata".to_owned(),
            subpen_id: None,
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    dir_shares.insert(
        "dead--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "dead".to_owned(),
            display_name: "Inactive Host".to_owned(),
            subpen_id: None,
            host_pubkey: dead_host_pk,
            grant_id: None,
        },
    );
    let dir = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        subpens,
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
            scope: CertGrantScope::RootPen,
            expires_at_unix: future_exp,
            ns1_grant_sig: root_grant_sig,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(issue_root, None).unwrap();

    // seq 4-6: Establish Sub-Pen `eng`, add `client_pk` as member, and issue Sub-Pen CertGrant.
    let eng_del_sig =
        sign_acme_subpen_delegation(&sk_owner, &group_id, 1, &eng_id, &host_pk, &eng_commit);
    let grant_eng_admin = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: eng_id,
            device_pubkey: host_pk,
            dns_scope_commit: eng_commit,
            ns1_delegation_sig: eng_del_sig,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(grant_eng_admin, None).unwrap();

    let add_eng_member = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 5,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: eng_id,
            device_pubkey: client_pk,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add_eng_member, None).unwrap();

    let eng_grant_id = GrantId::generate().unwrap();
    let eng_grant_sig = sign_acme_subpen_grant(
        &sk_owner,
        &group_id,
        1,
        &eng_grant_id,
        &host_pk,
        &eng_commit,
        future_exp,
    );
    let issue_eng = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 6,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: eng_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id: eng_id,
                dns_scope_commit: eng_commit,
            },
            expires_at_unix: future_exp,
            ns1_grant_sig: eng_grant_sig,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(issue_eng, None).unwrap();

    // seq 7-8: Establish Sub-Pen `secret` WITHOUT adding `client_pk`, and issue Sub-Pen CertGrant.
    let secret_del_sig = sign_acme_subpen_delegation(
        &sk_owner,
        &group_id,
        1,
        &secret_id,
        &host_pk,
        &secret_commit,
    );
    let grant_secret_admin = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 7,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: secret_id,
            device_pubkey: host_pk,
            dns_scope_commit: secret_commit,
            ns1_delegation_sig: secret_del_sig,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(grant_secret_admin, None).unwrap();

    let secret_grant_id = GrantId::generate().unwrap();
    let secret_grant_sig = sign_acme_subpen_grant(
        &sk_owner,
        &group_id,
        1,
        &secret_grant_id,
        &host_pk,
        &secret_commit,
        future_exp,
    );
    let issue_secret = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 8,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: secret_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id: secret_id,
                dns_scope_commit: secret_commit,
            },
            expires_at_unix: future_exp,
            ns1_grant_sig: secret_grant_sig,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(issue_secret, None).unwrap();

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
                subpen_slug: None,
                kind: HostShareKind::Web,
                display_name: Some("Zebra Host Label".to_owned()),
                game_proto: None,
                default_port: None,
            },
            // Invalid game metadata (missing required game_proto) must NOT fall back to Web!
            HostShareEntry {
                slug: "badgame".to_owned(),
                subpen_slug: None,
                kind: HostShareKind::Game,
                display_name: Some("Broken Game".to_owned()),
                game_proto: None,
                default_port: Some(25565),
            },
            HostShareEntry {
                slug: "alpha".to_owned(),
                subpen_slug: None,
                kind: HostShareKind::Folder,
                display_name: Some("Alpha Files".to_owned()),
                game_proto: None,
                default_port: None,
            },
            HostShareEntry {
                slug: "docs".to_owned(),
                subpen_slug: Some("eng".to_owned()),
                kind: HostShareKind::Web,
                display_name: Some("Eng Docs".to_owned()),
                game_proto: None,
                default_port: None,
            },
            HostShareEntry {
                slug: "vault".to_owned(),
                subpen_slug: Some("secret".to_owned()),
                kind: HostShareKind::Web,
                display_name: Some("Secret Vault".to_owned()),
                game_proto: None,
                default_port: None,
            },
            HostShareEntry {
                slug: "minecraft".to_owned(),
                subpen_slug: None,
                kind: HostShareKind::Game,
                display_name: Some("Survival".to_owned()),
                game_proto: Some(GameProtocol::Tcp),
                default_port: Some(25565),
            },
        ],
    );
    store.upsert_pen(rec.clone()).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    // 1. Active running pen emits verified Web + Folder shares, sorted by display_name,
    //    excluding Game shares, inactive hosts, and Sub-Pens this device does not belong to.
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
    assert_eq!(pen.share_count, 3);
    assert_eq!(
        pen.shares,
        vec![
            crate::native_host::NativeShareEntry {
                name: "alpha".to_owned(),
                display_name: "Alpha Files".to_owned(),
                url: "https://alpha--myfarm.p.hogpen.network/".to_owned(),
                subpen: None,
            },
            crate::native_host::NativeShareEntry {
                name: "docs".to_owned(),
                display_name: "Eng Docs".to_owned(),
                url: "https://docs--eng--myfarm.p.hogpen.network/".to_owned(),
                subpen: Some("eng".to_owned()),
            },
            crate::native_host::NativeShareEntry {
                name: "zebra".to_owned(),
                display_name: "Zebra App".to_owned(),
                url: "https://zebra--myfarm.p.hogpen.network/".to_owned(),
                subpen: None,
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
            subpen_slug: None,
            kind: HostShareKind::Web,
            display_name: Some(format!("App {i:03}")),
            game_proto: None,
            default_port: None,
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
        CertGrantScope, GrantId, HostShareEntry, HostShareKind, IssueCertGrantOp,
        sign_acme_root_grant,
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
                subpen_id: None,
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
            scope: CertGrantScope::RootPen,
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
                subpen_slug: None,
                kind: HostShareKind::Game,
                display_name: Some("Broken Game".to_owned()),
                game_proto: None,
                default_port: Some(25565),
            },
            // `invalidweb` fails HostShareEntry::validate() (Web with forbidden default_port).
            HostShareEntry {
                slug: "invalidweb".to_owned(),
                subpen_slug: None,
                kind: HostShareKind::Web,
                display_name: Some("Broken Web".to_owned()),
                game_proto: None,
                default_port: Some(8080),
            },
            // `validweb` has valid verified host metadata.
            HostShareEntry {
                slug: "validweb".to_owned(),
                subpen_slug: None,
                kind: HostShareKind::Web,
                display_name: Some("Host Verified Web".to_owned()),
                game_proto: None,
                default_port: None,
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
            subpen: None,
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
    use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir_path = std::env::temp_dir().join(format!("hm-daemon-eval-rev-{}", hex::encode(rnd)));
    let mut store = ClientStore::open(dir_path.clone()).unwrap();
    let keychain = LocalFileKeychain::open(dir_path.join("keys")).unwrap();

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
    use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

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
    let kc = LocalFileKeychain::open(state_dir.join("keys")).unwrap();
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
    use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

    hogman_net::ensure_crypto_provider();
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-multi-wipe-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&state_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = LocalFileKeychain::open(state_dir.join("keys")).unwrap();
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
        let kc = LocalFileKeychain::open(state_dir.join("keys")).unwrap();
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
