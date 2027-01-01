use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use url::Url;

use hogman_dag::names::ShareLabel;
use hogman_dag::test_support::{AddedDevice, DagFixture, TempStateDir};
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, Gmk, MemberProfile,
    ShareDefinition, derive_pen_transport_key,
};

use crate::blind_proxy::ShareHostResolver;
use crate::native_host::{DaemonSnapshotSource, NativeHostSnapshot, NativePenEntry};
use crate::ops::{load_or_init_master_seed, store_device_hybrid_kem, store_pen_gmk};
use crate::state::{
    ClientStore, HotKeychain, KeySyncPolicy, OwnerKeySlot, OwnerKeyVaultStore, PenClientRecord,
    open_hot_keychain, open_owner_vault,
};

use super::resolver::{
    DynamicShareHostResolver, LivePenRouteTable, MAX_DAEMON_GOSSIP_ENTRIES,
    VerifiedAuthorityRoutes, extract_recent_gossip_cbor,
};
use super::sync_loop::{SseEvent, SseLineParser};

fn sample_genesis_state() -> AuthorityState {
    DagFixture::new_pen_with_builder(
        "myfarm",
        true,
        false,
        |_| Ed25519SecretKey::generate().unwrap(),
        |dir, _, _, dev_pk| {
            dir.pen_name = "Test Pen".to_owned();
            dir.members.insert(
                *dev_pk,
                MemberProfile {
                    handle: "owner".to_owned(),
                    device_name: "laptop".to_owned(),
                    member_id: None,
                },
            );
        },
    )
    .state
}

fn active_record_from_state(
    state: &AuthorityState,
    slug: &str,
    apex: &str,
    device_pk: Ed25519PublicKey,
    registry_url: &str,
    dir: Option<DirectorySnapshot>,
) -> PenClientRecord {
    PenClientRecord::new_active(
        state.group_id(),
        state.genesis_hash(),
        slug.to_owned(),
        apex.to_owned(),
        device_pk,
        state.pk_owner(),
        state.pk_recovery(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.gmk_epoch(),
        state.head_seq(),
        state.head_hash(),
        Url::parse(registry_url).unwrap(),
        Vec::new(),
        dir,
    )
}

fn test_daemon_cfg(state_dir: PathBuf, sync_interval: Duration) -> super::DaemonConfig {
    let mut cfg = super::DaemonConfig::new(state_dir);
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.sync_interval = sync_interval;
    cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    cfg
}

fn seed_local_daemon_pen(
    store: &mut ClientStore,
    kc: &HotKeychain,
    master_seed: &[u8; 32],
    slug: &str,
    dir: Option<DirectorySnapshot>,
    save_log: bool,
) -> (AuthorityState, PenClientRecord) {
    let state = sample_genesis_state();
    let gid = state.group_id();
    let sk_transport = derive_pen_transport_key(master_seed, &gid);
    store_pen_gmk(kc, gid, &Gmk::generate().unwrap()).unwrap();
    let rec = active_record_from_state(
        &state,
        slug,
        "pens.example",
        sk_transport.public_key(),
        "http://127.0.0.1:9",
        dir.or_else(|| {
            Some(DirectorySnapshot {
                pen_name: format!("Pen {slug}"),
                pen_slug: slug.to_owned(),
                ..Default::default()
            })
        }),
    );
    store.upsert_pen(rec.clone()).unwrap();
    if save_log {
        store.save_pen_authority_log(&state).unwrap();
    }
    (state, rec)
}

fn seed_member_revocation_pen(
    store: &mut ClientStore,
    kc: &HotKeychain,
    master_seed: Option<&[u8; 32]>,
    slug: &str,
    save_log: bool,
) -> (DagFixture, AddedDevice, PenClientRecord) {
    let mut dag = DagFixture::new_pen_with_builder(
        slug,
        false,
        false,
        |_| Ed25519SecretKey::generate().unwrap(),
        |dir, _, _, owner_dev_pk| {
            dir.pen_name = format!("Pen {slug}");
            dir.members.insert(
                *owner_dev_pk,
                MemberProfile {
                    handle: "owner".to_owned(),
                    device_name: "host".to_owned(),
                    member_id: None,
                },
            );
        },
    );
    let member = match master_seed {
        Some(seed) => dag.add_device_with_key(derive_pen_transport_key(seed, &dag.group_id), false),
        None => dag.add_device(false),
    };
    dag.directory.members.insert(
        member.pk,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: None,
        },
    );
    store_pen_gmk(kc, dag.group_id, &dag.gmk).unwrap();
    let rec = active_record_from_state(
        &dag.state,
        slug,
        "pens.example",
        member.pk,
        "https://registry.example.net",
        Some(dag.directory.clone()),
    );
    store.upsert_pen(rec.clone()).unwrap();
    if save_log {
        store.save_pen_authority_log(&dag.state).unwrap();
    }
    (dag, member, rec)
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
    let (mut rx, task) = crate::native_host::spawn_native_snapshot_watcher(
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

    let tmp = TempStateDir::new("snap-mal");
    let mut store = ClientStore::open(tmp.path().to_path_buf()).unwrap();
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

    let rec = active_record_from_state(
        &state,
        "myfarm",
        "pens.example",
        host_pk,
        "https://registry.example.net",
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
    hogman_net::ensure_crypto_provider();
    let tmp = TempStateDir::new("reconcile");
    let state_dir = tmp.path().to_path_buf();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_hot_keychain(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();
    let (state, _) = seed_local_daemon_pen(&mut store, &keychain, &master_seed, "myfarm", None, false);
    let gid = state.group_id();

    let mut cfg = test_daemon_cfg(state_dir.clone(), Duration::from_secs(30));
    cfg.sync_interval = super::DaemonConfig::new(state_dir.clone()).sync_interval;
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
        let mut s = ClientStore::open(state_dir).unwrap();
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
}

#[tokio::test]
async fn snapshot_omits_shares_without_active_cert_grant_and_mismatched_key() {
    use crate::mock_registry::MockRegistry;
    use crate::registry_client::RegistryClient;

    hogman_net::ensure_crypto_provider();
    let work = TempStateDir::new("c1c2-live");

    // Start in-memory loopback mock HTTP registry.
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    // Provision pen with Owner (host) + Member alice ("work-laptop", PERSONAL DEVICE).
    let state_dir = work.child("owner-state");
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_hot_keychain(&state_dir).unwrap();
    let owner_vault = open_owner_vault(&state_dir).unwrap();
    let owner_master_seed = load_or_init_master_seed(&keychain).unwrap();

    let mut dag = DagFixture::new_pen_with_builder(
        "myfarm",
        true,
        false,
        |gid| derive_pen_transport_key(&owner_master_seed, gid),
        |dir, _, _, host_pk| {
            dir.pen_name = "My Farm".to_owned();
            dir.members.insert(
                *host_pk,
                MemberProfile {
                    handle: "owner".to_owned(),
                    device_name: "prod-server".to_owned(),
                    member_id: None,
                },
            );
        },
    );
    let alice = dag.add_device(false);
    dag.directory.members.insert(
        alice.pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "work-laptop".to_owned(),
            member_id: None,
        },
    );

    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    reg_client
        .create_pen(&dag.owner_sk, dag.genesis_entry(), &[], None)
        .await
        .unwrap();
    reg_client
        .append_entry(&dag.owner_sk, &dag.group_id, &alice.entry, None, &[])
        .await
        .unwrap();

    owner_vault
        .store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(dag.group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            dag.owner_sk.as_bytes(),
        )
        .unwrap();
    store_device_hybrid_kem(&keychain, dag.group_id, &dag.initial_device_kem).unwrap();
    store_pen_gmk(&keychain, dag.group_id, &dag.gmk).unwrap();

    let rec = active_record_from_state(
        &dag.state,
        "myfarm",
        "pens.example",
        dag.initial_device_pk,
        reg_url.as_str(),
        Some(dag.directory.clone()),
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&dag.state).unwrap();

    let group_id = dag.group_id;
    let host_pk = dag.initial_device_pk;

    // Snapshot builder: shares without an active CertGrant are hidden fail-closed, and once
    // a RootPen CertGrant is issued, mismatched share_key in directory.shares is still skipped.
    let mut check_store = ClientStore::open(state_dir.clone()).unwrap();
    let check_hot = open_hot_keychain(&state_dir).unwrap();
    let check_owner = open_owner_vault(&state_dir).unwrap();
    {
        let mut r = check_store.get_pen(&group_id).unwrap().clone();
        let mut d = r.directory.clone().unwrap();
        d.shares.insert(
            "good--myfarm".to_owned(),
            ShareDefinition {
                share_slug: "good".to_owned(),
                display_name: "Good Share".to_owned(),
                host_pubkey: host_pk,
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
        &check_hot,
        &check_owner,
        &crate::ops::PenTarget {
            pen_slug: "myfarm".to_owned(),
        },
        &host_pk.to_hex(),
        30,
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
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    d.shares.insert(
        "good--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "good".to_owned(),
            display_name: "Good Share".to_owned(),
            host_pubkey: host_pk,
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

    let work = TempStateDir::new("c5-test");
    let state_dir = work.child("state");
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
    let slow_url = format!("http://{slow_addr}");

    // Provision a valid active pen in ClientStore pointing at the slow mock registry.
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_hot_keychain(&state_dir).unwrap();
    let owner_vault = open_owner_vault(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();
    let dag = DagFixture::new_pen_with_builder(
        "slowpen",
        true,
        false,
        |gid| derive_pen_transport_key(&master_seed, gid),
        |dir, _, _, _| {
            dir.pen_name = "Slow Pen".to_owned();
        },
    );
    let group_id = dag.group_id;
    owner_vault
        .store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            dag.owner_sk.as_bytes(),
        )
        .unwrap();
    store_device_hybrid_kem(&keychain, group_id, &dag.initial_device_kem).unwrap();
    store_pen_gmk(&keychain, group_id, &dag.gmk).unwrap();
    let rec = active_record_from_state(
        &dag.state,
        "slowpen",
        "pens.example",
        dag.initial_device_pk,
        &slow_url,
        Some(dag.directory),
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&dag.state).unwrap();

    // Start DaemonRuntime with long sync interval so only our explicit sync drives the slow server.
    // Release the startup sync immediately after it hits (n == 0).
    let cfg = test_daemon_cfg(state_dir, Duration::from_secs(300));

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
    // `hogman-daemon` never performs an sk_owner 403 fallback (`I-137`), so 1 sync = 1 HTTP hit.
    let hits_after_burst = slow_hits.load(Ordering::SeqCst) - 100;
    assert_eq!(
        hits_after_burst, 1,
        "C5/I-137: 10 rapid Deny hints within cooldown MUST trigger exactly 1 hot-key HTTP hit (zero sk_owner fallback; got {hits_after_burst})"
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
    assert_eq!(
        hits_after_cooldown, 2,
        "expected exactly 1 fresh hot-key sync after cooldown elapsed (before={hits_after_burst}, after={hits_after_cooldown})"
    );

    daemon.shutdown_shared().await;
    slow_cancel.cancel();
    let _ = slow_task.await;
}

#[tokio::test]
async fn h1_pending_join_poller_activates_pen_without_self_abort_or_store_watcher() {
    use crate::mock_registry::MockRegistry;
    use crate::registry_client::RegistryClient;

    let work = TempStateDir::new("h1-poller");
    let owner_dir = work.child("owner");
    let bob_dir = work.child("bob");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&bob_dir).unwrap();

    // 1. Start in-memory loopback mock HTTP registry.
    hogman_net::ensure_crypto_provider();
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    // 2. Owner initializes pen on registry and creates a 1-key invite.
    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = open_hot_keychain(&owner_dir).unwrap();
    let owner_vault = open_owner_vault(&owner_dir).unwrap();
    let owner_master = load_or_init_master_seed(&owner_kc).unwrap();
    let mut dag = DagFixture::new_pen_with_builder(
        "pollerfarm",
        true,
        false,
        |gid| derive_pen_transport_key(&owner_master, gid),
        |dir, _, _, owner_dev_pk| {
            dir.pen_name = "Poller Farm".to_owned();
            dir.members.insert(
                *owner_dev_pk,
                MemberProfile {
                    handle: "alice".to_owned(),
                    device_name: "alice-laptop".to_owned(),
                    member_id: None,
                },
            );
        },
    );
    let group_id = dag.group_id;
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    reg_client
        .create_pen(&dag.owner_sk, dag.genesis_entry(), &[], None)
        .await
        .expect("create pen");
    owner_vault
        .store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            dag.owner_sk.as_bytes(),
        )
        .unwrap();
    store_device_hybrid_kem(&owner_kc, group_id, &dag.initial_device_kem).unwrap();
    store_pen_gmk(&owner_kc, group_id, &dag.gmk).unwrap();
    let owner_rec = active_record_from_state(
        &dag.state,
        "pollerfarm",
        "p.hogpen.network",
        dag.initial_device_pk,
        reg_url.as_str(),
        Some(dag.directory.clone()),
    );
    owner_store.upsert_pen(owner_rec).unwrap();
    owner_store.save_pen_authority_log(&dag.state).unwrap();

    // 3. Bob persists pending head_seq == 0 record + KEM key (awaiting owner approval).
    let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_kc = open_hot_keychain(&bob_dir).unwrap();
    let bob_master = load_or_init_master_seed(&bob_kc).unwrap();
    let bob_sk = derive_pen_transport_key(&bob_master, &group_id);
    let bob_dev = dag.add_device_with_key(bob_sk, false);
    store_device_hybrid_kem(&bob_kc, group_id, &bob_dev.kem).unwrap();
    let mut bob_rec = PenClientRecord::new_joined_pin(
        group_id,
        dag.genesis_hash(),
        dag.owner_pk,
        bob_dev.pk,
    );
    bob_rec.registry_url = reg_url.clone();
    bob_rec.pen_slug = "pollerfarm".to_owned();
    bob_rec.pending_invite_expires_at_unix = Some(crate::ops::unix_now_secs() + 3600);
    bob_store.upsert_pen(bob_rec).unwrap();

    // 4. Start Bob's DaemonRuntime and IMMEDIATELY STOP the store watcher task so ONLY the
    //    pending-join poller can activate the pen!
    let bob_cfg = test_daemon_cfg(bob_dir, Duration::from_millis(60));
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
    reg_client
        .append_entry(&dag.owner_sk, &group_id, &bob_dev.entry, None, &[])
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
}

#[test]
fn native_host_snapshot_emits_verified_sorted_http_shares_and_excludes_game_and_inactive() {
    use hogman_dag::{HostShareEntry, HostShareKind, StreamProto};
    use crate::state::PenLifecycleStatus;

    let tmp = TempStateDir::new("native-shares");
    let dead_host_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let mut dag = DagFixture::new_pen_with_builder(
        "myfarm",
        true,
        false,
        |_| Ed25519SecretKey::generate().unwrap(),
        |dir, _, _, host_pk| {
            dir.pen_name = "My Farm".to_owned();
            for (slug, title, pk) in [
                ("zebra", "Zebra App", *host_pk),
                ("nometa", "Missing Host Metadata", *host_pk),
                ("badgame", "Invalid Game Metadata", *host_pk),
                ("dead", "Inactive Host", dead_host_pk),
            ] {
                dir.shares.insert(
                    format!("{slug}--myfarm"),
                    ShareDefinition {
                        share_slug: slug.to_owned(),
                        display_name: title.to_owned(),
                        host_pubkey: pk,
                        grant_id: None,
                    },
                );
            }
        },
    );
    let host_pk = dag.initial_device_pk;
    let client = dag.add_device(false);
    dag.issue_grant(host_pk, 86_400);

    let mut store = ClientStore::open(tmp.path().to_path_buf()).unwrap();
    let mut rec = active_record_from_state(
        &dag.state,
        "myfarm",
        "p.hogpen.network",
        client.pk,
        "https://registry.example.net",
        Some(dag.directory),
    );
    rec.cached_host_shares.insert(
        host_pk,
        vec![
            HostShareEntry {
                slug: "zebra".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Zebra Host Label".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            // Invalid stream metadata (explicit StreamProto::Tcp is non-canonical) must NOT fall back to Web!
            HostShareEntry {
                slug: "badgame".to_owned(),
                kind: HostShareKind::Stream,
                display_name: Some("Broken Stream".to_owned()),
                stream_proto: Some(StreamProto::Tcp),
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "alpha".to_owned(),
                kind: HostShareKind::Folder,
                display_name: Some("Alpha Files".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "minecraft".to_owned(),
                kind: HostShareKind::Stream,
                display_name: Some("Survival".to_owned()),
                stream_proto: Some(StreamProto::TcpUdp),
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
        ],
    );
    store.upsert_pen(rec.clone()).unwrap();
    store.save_pen_authority_log(&dag.state).unwrap();

    // 1. Active running pen emits verified Web + Folder shares, sorted by display_name,
    //    excluding Game shares and inactive hosts.
    let active_ports = HashMap::from([(dag.group_id, 54321u16)]);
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
            stream_proto: None,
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
}

#[test]
fn native_host_snapshot_excludes_shares_with_missing_or_invalid_host_metadata() {
    use hogman_dag::{HostShareEntry, HostShareKind};

    let tmp = TempStateDir::new("native-unknown-kind");
    let mut dag = DagFixture::new_pen_with_builder(
        "myfarm",
        true,
        false,
        |_| Ed25519SecretKey::generate().unwrap(),
        |dir, _, _, host_pk| {
            dir.pen_name = "My Farm".to_owned();
            for (slug, title) in [
                ("missing", "No Host Entry"),
                ("invalidgame", "Invalid Game Entry"),
                ("invalidweb", "Invalid Web Entry"),
                ("validweb", "Verified Web Share"),
            ] {
                dir.shares.insert(
                    format!("{slug}--myfarm"),
                    ShareDefinition {
                        share_slug: slug.to_owned(),
                        display_name: title.to_owned(),
                        host_pubkey: *host_pk,
                        grant_id: None,
                    },
                );
            }
        },
    );
    let host_pk = dag.initial_device_pk;
    dag.issue_grant(host_pk, 86_400);

    let mut store = ClientStore::open(tmp.path().to_path_buf()).unwrap();
    let mut rec = active_record_from_state(
        &dag.state,
        "myfarm",
        "p.hogpen.network",
        host_pk,
        "https://registry.example.net",
        Some(dag.directory),
    );
    rec.cached_host_shares.insert(
        host_pk,
        vec![
            // `missing` intentionally has NO entry in cached_host_shares.
            // `invalidgame` fails HostShareEntry::validate() (explicit StreamProto::Tcp is non-canonical).
            HostShareEntry {
                slug: "invalidgame".to_owned(),
                kind: HostShareKind::Stream,
                display_name: Some("Broken Stream".to_owned()),
                stream_proto: Some(hogman_dag::StreamProto::Tcp),
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            // `invalidweb` fails HostShareEntry::validate() (Web with forbidden default_port).
            HostShareEntry {
                slug: "invalidweb".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Broken Web".to_owned()),
                stream_proto: None,
                default_port: Some(8080),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            // `validweb` has valid verified host metadata.
            HostShareEntry {
                slug: "validweb".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Host Verified Web".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
        ],
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&dag.state).unwrap();

    let active_ports = HashMap::from([(dag.group_id, 54321u16)]);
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
}

#[test]
fn d131_native_host_snapshot_exits_resolve_layer0_verified_provider_and_fail_closed_on_revocation_or_quarantine()
{
    let tmp = TempStateDir::new("native-exits");
    let mut dag = DagFixture::new_pen_with_builder(
        "homepen",
        true,
        false,
        |_| Ed25519SecretKey::generate().unwrap(),
        |dir, _, _, host_pk| {
            dir.pen_name = "Home Pen".to_owned();
            dir.members.insert(
                *host_pk,
                hogman_dag::MemberProfile {
                    handle: "alice".to_owned(),
                    device_name: "home-mini".to_owned(),
                    member_id: None,
                },
            );
        },
    );
    let host_pk = dag.initial_device_pk;
    let client = dag.add_device(false);
    let client_pk = client.pk;

    let mut store = ClientStore::open(tmp.path().to_path_buf()).unwrap();
    let mut rec = active_record_from_state(
        &dag.state,
        "homepen",
        "p.hogpen.network",
        client_pk,
        "https://registry.example.net",
        Some(dag.directory.clone()),
    );
    store.upsert_pen(rec.clone()).unwrap();
    store.save_pen_authority_log(&dag.state).unwrap();

    let active_ports = HashMap::from([(dag.group_id, 54321u16)]);
    let live_exits = HashMap::from([(
        dag.group_id,
        vec![super::connects::LiveBrowserExitStatus {
            name: "home-exit".to_owned(),
            service: "home-exit".to_owned(),
            port: 1080,
            up: true,
            resolved_host_pubkey: Some(host_pk),
        }],
    )]);

    // 1. Active pen + verified Layer-0 host + directory profile -> up: true, provider: Some("@alice/home-mini").
    let snap = super::snapshots::build_native_host_snapshot_with_cache_and_exits(
        &store,
        &active_ports,
        &live_exits,
        None,
    );
    snap.validate().expect("snapshot with verified exit must validate");
    assert_eq!(snap.exits.len(), 1);
    assert_eq!(snap.exits[0].pen, "homepen");
    assert_eq!(snap.exits[0].name, "home-exit");
    assert_eq!(snap.exits[0].service, "home-exit");
    assert_eq!(snap.exits[0].port, 1080);
    assert!(snap.exits[0].up);
    assert_eq!(snap.exits[0].provider.as_deref(), Some("@alice/home-mini"));

    // 2. Missing directory profile -> up stays true (Layer-0 host still active) with provider: None.
    let mut no_dir_rec = rec.clone();
    no_dir_rec.directory = None;
    store.upsert_pen(no_dir_rec).unwrap();
    let no_dir_snap = super::snapshots::build_native_host_snapshot_with_cache_and_exits(
        &store,
        &active_ports,
        &live_exits,
        None,
    );
    no_dir_snap.validate().unwrap();
    assert_eq!(no_dir_snap.exits.len(), 1);
    assert!(no_dir_snap.exits[0].up);
    assert_eq!(no_dir_snap.exits[0].provider, None);

    // 3. Unverified / non-host peer -> fails closed (up: false, provider: None) even if live.up was true.
    store.upsert_pen(rec.clone()).unwrap();
    let non_host_exits = HashMap::from([(
        dag.group_id,
        vec![super::connects::LiveBrowserExitStatus {
            name: "home-exit".to_owned(),
            service: "home-exit".to_owned(),
            port: 1080,
            up: true,
            resolved_host_pubkey: Some(client_pk), // client_pk is NOT a host in Layer-0!
        }],
    )]);
    let non_host_snap = super::snapshots::build_native_host_snapshot_with_cache_and_exits(
        &store,
        &active_ports,
        &non_host_exits,
        None,
    );
    non_host_snap.validate().unwrap();
    assert_eq!(non_host_snap.exits.len(), 1);
    assert!(!non_host_snap.exits[0].up);
    assert_eq!(non_host_snap.exits[0].provider, None);

    // 4. Quarantined pen -> ZERO exits emitted (never leaks up: true).
    rec.status = crate::state::PenLifecycleStatus::Quarantined {
        reason: "revoked".to_owned(),
        revoked_at_seq: Some(5),
        webview_cache_purged: true,
    };
    store.upsert_pen(rec).unwrap();
    let quar_snap = super::snapshots::build_native_host_snapshot_with_cache_and_exits(
        &store,
        &active_ports,
        &live_exits,
        None,
    );
    quar_snap.validate().unwrap();
    assert!(quar_snap.exits.is_empty());
}

#[test]
fn daemon_evaluate_local_state_transition_clears_matching_default_pen_on_self_revocation() {
    let tmp = TempStateDir::new("daemon-eval-rev");
    let dir_path = tmp.path();
    let mut store = ClientStore::open(dir_path.to_path_buf()).unwrap();
    let keychain = open_hot_keychain(dir_path).unwrap();

    let (mut dag, member, rec) =
        seed_member_revocation_pen(&mut store, &keychain, None, "revpen", false);
    // Owner revokes `member.pk` in Layer-0 at seq=3 with GMK rotation to epoch 2.
    dag.revoke_device(member.pk);

    // 1. Set config.json `default_pen = "revpen"` and invoke `evaluate_local_state_transition` directly!
    crate::config::save_config(
        dir_path,
        &crate::config::HogmanConfig {
            default_pen: Some("revpen".to_owned()),
            ..Default::default()
        },
        true,
    )
    .unwrap();

    let out = super::revocation::evaluate_local_state_transition(
        &mut store, &keychain, &rec, &dag.state, true,
    )
    .expect("evaluate_local_state_transition succeeds");
    assert!(out.revoked && out.layer0_revocation_confirmed);
    assert!(store.get_pen(&dag.group_id).unwrap().is_quarantined());
    assert!(
        crate::ops::load_pen_gmk(&keychain, dag.group_id)
            .unwrap()
            .is_none(),
        "GMK must be wiped from keychain on self-revocation"
    );
    assert_eq!(
        crate::config::load_config(dir_path, true)
            .unwrap()
            .default_pen,
        None,
        "evaluate_local_state_transition must clear matching default_pen on self-revocation"
    );

    // 2. A non-matching `default_pen` must be preserved untouched.
    crate::config::save_config(
        dir_path,
        &crate::config::HogmanConfig {
            default_pen: Some("keeppen".to_owned()),
            ..Default::default()
        },
        true,
    )
    .unwrap();
    let _ = super::revocation::evaluate_local_state_transition(
        &mut store, &keychain, &rec, &dag.state, true,
    )
    .unwrap();
    assert_eq!(
        crate::config::load_config(dir_path, true)
            .unwrap()
            .default_pen
            .as_deref(),
        Some("keeppen"),
        "non-matching default_pen must stay intact"
    );
}

#[tokio::test]
async fn daemon_refuses_sse_watch_when_config_json_is_corrupt() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    hogman_net::ensure_crypto_provider();
    let tmp = TempStateDir::new("daemon-badcfg");
    let state_dir = tmp.path().to_path_buf();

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
    let kc = open_hot_keychain(&state_dir).unwrap();
    let seed = load_or_init_master_seed(&kc).unwrap();
    let group_id = hogman_dag::GroupId::generate().unwrap();
    let sk_transport = derive_pen_transport_key(&seed, &group_id);
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let sk_rec = Ed25519SecretKey::generate().unwrap();
    store_pen_gmk(&kc, group_id, &Gmk::generate().unwrap()).unwrap();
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

    let cfg = test_daemon_cfg(state_dir, Duration::from_secs(60));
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
}

#[tokio::test]
async fn t50_daemon_fails_closed_on_corrupt_config_with_remote_relay_and_wires_proxy_to_endpoint() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    hogman_net::ensure_crypto_provider();

    // Part A: When a pen has configured remote relays and config.json is corrupt, daemon MUST
    // fail closed and NOT start the pen runtime (never bypassing corporate proxy).
    let tmp_bad = TempStateDir::new("daemon-t50-bad");
    let state_dir_bad = tmp_bad.path().to_path_buf();
    let group_id_bad = {
        let mut store = ClientStore::open(state_dir_bad.clone()).unwrap();
        let kc = open_hot_keychain(&state_dir_bad).unwrap();
        let seed = load_or_init_master_seed(&kc).unwrap();
        let group_id = hogman_dag::GroupId::generate().unwrap();
        let sk_transport = derive_pen_transport_key(&seed, &group_id);
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_rec = Ed25519SecretKey::generate().unwrap();
        store_pen_gmk(&kc, group_id, &Gmk::generate().unwrap()).unwrap();
        let rec = PenClientRecord::new_active(
            group_id,
            hogman_dag::EntryHash([0x61; 32]),
            "badcfgrelay".to_owned(),
            "pens.example".to_owned(),
            sk_transport.public_key(),
            sk_owner.public_key(),
            sk_rec.public_key(),
            1,
            1,
            1,
            1,
            hogman_dag::EntryHash([0x62; 32]),
            Url::parse("https://registry.example.invalid").unwrap(),
            vec![Url::parse("https://relay-bad.example.invalid:443").unwrap()],
            None,
        );
        store.upsert_pen(rec).unwrap();
        group_id
    };
    let bad_cfg_path = state_dir_bad.join("config.json");
    std::fs::write(&bad_cfg_path, b"{corrupt json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let daemon_bad = super::DaemonRuntime::start(test_daemon_cfg(
        state_dir_bad,
        Duration::from_secs(60),
    ))
    .await
    .expect("daemon starts cleanly while failing closed for pen with corrupt config");
    assert!(
        !daemon_bad
            .inner
            .active_pens
            .lock()
            .await
            .contains_key(&group_id_bad),
        "pen with remote relays MUST NOT start when config.json cannot be loaded safely"
    );
    daemon_bad.shutdown().await;

    // Part B: With valid config.json `"proxy"`, daemon wires proxy_url into ManagedPenEndpoint
    // so iroh dials the configured corporate proxy for the pen's non-loopback relay!
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (relay_connect_tx, relay_connect_rx) = tokio::sync::oneshot::channel::<String>();
    let relay_connect_tx = Arc::new(tokio::sync::Mutex::new(Some(relay_connect_tx)));
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = proxy_listener.accept().await {
            let tx_slot = Arc::clone(&relay_connect_tx);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    if req.contains("relay-t50.example.invalid:443")
                        && let Some(tx) = tx_slot.lock().await.take()
                    {
                        let _ = tx.send(req);
                    }
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    let tmp_ok = TempStateDir::new("daemon-t50-ok");
    let state_dir_ok = tmp_ok.path().to_path_buf();
    let group_id_ok = {
        let mut store = ClientStore::open(state_dir_ok.clone()).unwrap();
        let kc = open_hot_keychain(&state_dir_ok).unwrap();
        let seed = load_or_init_master_seed(&kc).unwrap();
        let group_id = hogman_dag::GroupId::generate().unwrap();
        let sk_transport = derive_pen_transport_key(&seed, &group_id);
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_rec = Ed25519SecretKey::generate().unwrap();
        store_pen_gmk(&kc, group_id, &Gmk::generate().unwrap()).unwrap();
        let rec = PenClientRecord::new_active(
            group_id,
            hogman_dag::EntryHash([0x63; 32]),
            "goodcfgrelay".to_owned(),
            "pens.example".to_owned(),
            sk_transport.public_key(),
            sk_owner.public_key(),
            sk_rec.public_key(),
            1,
            1,
            1,
            1,
            hogman_dag::EntryHash([0x64; 32]),
            Url::parse("https://registry.example.invalid").unwrap(),
            vec![Url::parse("https://relay-t50.example.invalid:443").unwrap()],
            None,
        );
        store.upsert_pen(rec).unwrap();
        group_id
    };
    let ok_cfg_path = state_dir_ok.join("config.json");
    std::fs::write(
        &ok_cfg_path,
        format!("{{\"proxy\":\"http://{proxy_addr}\"}}\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ok_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let daemon_ok = super::DaemonRuntime::start(test_daemon_cfg(
        state_dir_ok,
        Duration::from_secs(60),
    ))
    .await
    .expect("daemon starts with valid proxy config");
    assert!(
        daemon_ok
            .inner
            .active_pens
            .lock()
            .await
            .contains_key(&group_id_ok),
        "pen runtime must start when config.json proxy is valid"
    );

    let captured = tokio::time::timeout(Duration::from_secs(5), relay_connect_rx)
        .await
        .expect("daemon pen endpoint must route remote relay through configured proxy")
        .expect("proxy captured CONNECT");
    assert!(
        captured.contains("CONNECT relay-t50.example.invalid:443"),
        "expected CONNECT to remote relay through proxy, got: {captured:?}"
    );

    daemon_ok.shutdown().await;
    proxy_task.abort();
}

#[tokio::test]
async fn reconcile_tears_down_locally_wiped_pen_while_keeping_sibling_pen_live() {
    use crate::ops::wipe_pen_local_state;

    hogman_net::ensure_crypto_provider();
    let tmp = TempStateDir::new("multi-wipe");
    let state_dir = tmp.path().to_path_buf();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_hot_keychain(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();

    let (_, pen_a_rec) =
        seed_local_daemon_pen(&mut store, &keychain, &master_seed, "pena", None, false);
    let (_, pen_b_rec) =
        seed_local_daemon_pen(&mut store, &keychain, &master_seed, "penb", None, false);
    let pen_a_gid = pen_a_rec.group_id;
    let pen_b_gid = pen_b_rec.group_id;

    let cfg = test_daemon_cfg(state_dir.clone(), Duration::from_secs(60));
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
        let hot = open_hot_keychain(&state_dir).unwrap();
        let owner = open_owner_vault(&state_dir).unwrap();
        wipe_pen_local_state(&mut s, &hot, &owner, &pen_a_rec, false, true).expect("wipe pen_a")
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
}

#[tokio::test]
async fn cli1_refresh_from_store_preserves_live_routes_on_authority_log_read_error() {
    hogman_net::ensure_crypto_provider();
    let tmp = TempStateDir::new("cli1-routes");
    let state_dir = tmp.path().to_path_buf();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_hot_keychain(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();

    let (state, mut rec) =
        seed_local_daemon_pen(&mut store, &keychain, &master_seed, "myfarm", None, true);
    let gid = state.group_id();
    let host_pk = *state.active_devices().keys().next().unwrap();
    if let Some(ref mut dir) = rec.directory {
        dir.shares.insert(
            "photos--myfarm".to_owned(),
            ShareDefinition {
                share_slug: "photos".to_owned(),
                display_name: "Photos".to_owned(),
                host_pubkey: host_pk,
                grant_id: None,
            },
        );
    }
    store.upsert_pen(rec).unwrap();

    let cfg = test_daemon_cfg(state_dir, Duration::from_secs(60));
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
}

#[tokio::test]
async fn cli3_concurrent_teardown_and_revocation_never_leave_live_pen_or_deadlock() {
    use crate::state::{HotKeySlot, HotKeychainStore};

    hogman_net::ensure_crypto_provider();
    let tmp = TempStateDir::new("cli3-teardown");
    let state_dir = tmp.path().to_path_buf();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_hot_keychain(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();
    let (state, _) =
        seed_local_daemon_pen(&mut store, &keychain, &master_seed, "racepen", None, true);
    let gid = state.group_id();

    let cfg = test_daemon_cfg(state_dir.clone(), Duration::from_secs(60));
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
    let state_dir_rev = state_dir;
    let t_revoke = tokio::spawn(async move {
        b2.wait().await;
        {
            let _guard = d_revoke.inner.store_lock.lock().await;
            let mut s = ClientStore::open(state_dir_rev.clone()).unwrap();
            let kc = open_hot_keychain(&state_dir_rev).unwrap();
            kc.delete_hot_secret(&HotKeySlot::PenGmk(gid)).unwrap();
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
}

#[test]
fn admin_dashboard_snapshot_populates_enriched_member_share_and_pen_metadata() {
    use std::collections::BTreeMap;

    use hogman_dag::{
        GrantId, HostShareEntry, HostShareKind, LogOp, SelfRevokeDeviceOp, StreamProto,
    };

    use crate::ops::{
        LocalShareKind, LocalShareSpec, LocalSharesFile, LocalStreamsFile,
        default_shares_file_path, default_streams_file_path, format_device_fingerprint,
        format_short_device_fingerprint, save_local_shares_file, unix_now_secs,
    };
    use crate::state::{EnvelopeLane, PendingEnvelope, PendingNotice, PoboxEnvelopeStore};

    let work = TempStateDir::new("snap-stage1a");
    let state_dir = work.child("state");
    let shared_docs_dir = work.child("shared-docs");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&shared_docs_dir).unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let owner_vault = open_owner_vault(&state_dir).unwrap();
    let now = unix_now_secs();

    let mut dag = DagFixture::new_pen_with_builder(
        "myfarm",
        true,
        false,
        |_| Ed25519SecretKey::generate().unwrap(),
        |dir, _, _, laptop_pk| {
            dir.pen_name = "Stage 1A Pen".to_owned();
            dir.members.insert(
                *laptop_pk,
                MemberProfile {
                    handle: "alice".to_owned(),
                    device_name: "laptop".to_owned(),
                    member_id: None,
                },
            );
        },
    );
    let group_id = dag.group_id;
    let owner_laptop_pk = dag.initial_device_pk;
    let owner_phone = dag.add_device(false);
    let bob_nas = dag.add_device(true);
    let unprofiled_srv = dag.add_device(true);
    let demoted_srv = dag.add_device(true);
    let dave_left = dag.add_device(false);

    // Mixed-case secondary owner device handle should still match normalized owner handle.
    // Intentionally omit `unprofiled_srv` from `dir.members` to verify short key ID fallback.
    dag.directory.members.insert(
        owner_phone.pk,
        MemberProfile {
            handle: "ALICE".to_owned(),
            device_name: "phone".to_owned(),
            member_id: None,
        },
    );
    dag.directory.members.insert(
        bob_nas.pk,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "nas-box".to_owned(),
            member_id: None,
        },
    );
    dag.directory.members.insert(
        demoted_srv.pk,
        MemberProfile {
            handle: "charlie".to_owned(),
            device_name: "old-srv".to_owned(),
            member_id: None,
        },
    );

    // Demote `demoted_srv` via SetDeviceHost(false).
    dag.set_device_host(demoted_srv.pk, false);

    // Dave self-revokes (increments revoked_device_count and self_revokes_since_gmk_rotation).
    let self_revoke = dag.sign_as(
        &dave_left.sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: dave_left.pk,
        }),
    );
    dag.state.apply_entry(self_revoke, None).unwrap();

    // Issue active CertGrants for local laptop, bob's NAS, and unprofiled server.
    let laptop_grant_exp = now + 60 * 86_400;
    let bob_grant_exp = now + 45 * 86_400;
    let unprofiled_grant_exp = now + 30 * 86_400;
    let laptop_grant_id = GrantId::from_bytes([0x11; 16]);
    let bob_grant_id = GrantId::from_bytes([0x22; 16]);
    let unprofiled_grant_id = GrantId::from_bytes([0x33; 16]);
    dag.issue_grant_with_id(owner_laptop_pk, laptop_grant_id, laptop_grant_exp);
    dag.issue_grant_with_id(bob_nas.pk, bob_grant_id, bob_grant_exp);
    dag.issue_grant_with_id(unprofiled_srv.pk, unprofiled_grant_id, unprofiled_grant_exp);

    // Store sk_owner and a staged pending_owner_key in local owner vault.
    owner_vault
        .store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            dag.owner_sk.as_bytes(),
        )
        .unwrap();
    let mut staged_payload = Vec::new();
    staged_payload.extend_from_slice(&2u64.to_be_bytes());
    staged_payload.extend_from_slice(b"STAGED-KEY-MATERIAL-NEVER-LEAKED");
    owner_vault
        .store_owner_secret(
            &OwnerKeySlot::PendingOwnerSigningKey(group_id),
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
            host_pubkey: bob_nas.pk,
            grant_id: Some(bob_grant_id),
        },
    );
    dir_shares.insert(
        "orphan--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "orphan".to_owned(),
            display_name: "Unprofiled Host Share".to_owned(),
            host_pubkey: unprofiled_srv.pk,
            grant_id: Some(unprofiled_grant_id),
        },
    );
    dag.directory.shares = dir_shares;

    let mut rec = active_record_from_state(
        &dag.state,
        "myfarm",
        "pens.example",
        owner_laptop_pk,
        "https://registry.example.net",
        Some(dag.directory),
    );
    rec.is_host = true;
    rec.host_shares_pins
        .insert(owner_laptop_pk, (dag.state.gmk_epoch(), 1));
    rec.cached_host_shares.insert(
        owner_laptop_pk,
        vec![
            HostShareEntry {
                slug: "photos".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Photos".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "docs".to_owned(),
                kind: HostShareKind::Folder,
                display_name: Some("Docs".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "minecraft".to_owned(),
                kind: HostShareKind::Stream,
                display_name: Some("Minecraft".to_owned()),
                stream_proto: Some(StreamProto::TcpUdp),
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
        ],
    );
    rec.pending_notices = vec![
        PendingNotice::NewMemberDevice {
            handle: "alice".to_owned(),
            device_name: "phone".to_owned(),
            device_pubkey_hex: owner_phone.pk.to_hex(),
            fingerprint: format_device_fingerprint(&owner_phone.pk),
        },
        PendingNotice::NewMemberDeviceOverflow { count: 3 },
        PendingNotice::HostingEnabled,
    ];
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&dag.state).unwrap();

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
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            },
            LocalShareSpec {
                slug: "docs".to_owned(),
                fqdn: Some("docs--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Folder,
                upstream_url: None,
                tls_pin: None,
                root_dir: Some(shared_docs_dir.clone()),
                direct_only: false,
            },
            LocalShareSpec {
                slug: "remote-app".to_owned(),
                fqdn: Some("remote-app--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:9999/should-never-appear".to_owned()),
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            },
        ],
    };
    save_local_shares_file(&shares_path, &local_shares_file).unwrap();
    let streams_path = default_streams_file_path(&state_dir, &group_id);
    let local_streams_file = LocalStreamsFile::new(vec![
        hogman_hostd::config::LocalStreamSpec::tcp_udp(
            "minecraft",
            "127.0.0.1:25565".parse().unwrap(),
            hogman_hostd::config::LocalAllowedPeers::All,
        ),
    ]);
    local_streams_file.save_to_file(&streams_path).unwrap();

    // Populate unified PO Box envelopes (DM, shout, pinned shout, and custom app envelope).
    let bob_pk = bob_nas.pk;
    let bob_pk_hex = bob_pk.to_hex();
    let unknown_pk_bytes = [0xfe; 32];
    let unknown_pk_hex = "fe".repeat(32);
    let env_store = PoboxEnvelopeStore::for_store(&store, group_id);
    let app_sentinel = b"RAW-APP-ENVELOPE-BYTES-DO-NOT-READ";
    for (env, rx_ts) in [
        (
            PendingEnvelope {
                lane: EnvelopeLane::Direct,
                app: hogman_dag::pobox::POBOX_APP_DM.to_owned(),
                sender_pk: *bob_pk.as_bytes(),
                msg_id: [0xaa; 16],
                sent_at_unix: now - 120,
                shout_seq: None,
                pinned: false,
                payload: b"hello direct".to_vec(),
            },
            now - 119,
        ),
        (
            PendingEnvelope {
                lane: EnvelopeLane::Shout,
                app: hogman_dag::pobox::POBOX_APP_SHOUT.to_owned(),
                sender_pk: unknown_pk_bytes,
                msg_id: [0xbb; 16],
                sent_at_unix: now - 60,
                shout_seq: Some(4),
                pinned: false,
                payload: b"hello shout".to_vec(),
            },
            now - 59,
        ),
        (
            PendingEnvelope {
                lane: EnvelopeLane::Shout,
                app: hogman_dag::pobox::POBOX_APP_SHOUT.to_owned(),
                sender_pk: *owner_laptop_pk.as_bytes(),
                msg_id: [0xcc; 16],
                sent_at_unix: now - 30,
                shout_seq: Some(5),
                pinned: true,
                payload: b"pinned notice".to_vec(),
            },
            now - 29,
        ),
        (
            PendingEnvelope {
                lane: EnvelopeLane::Direct,
                app: "ci-bot/v1".to_owned(),
                sender_pk: *bob_pk.as_bytes(),
                msg_id: [0xee; 16],
                sent_at_unix: now - 10,
                shout_seq: None,
                pinned: false,
                payload: app_sentinel.to_vec(),
            },
            now - 9,
        ),
    ] {
        env_store.store_untracked(&env, rx_ts).unwrap();
    }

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
        Some(format_short_device_fingerprint(&owner_phone.pk).as_str())
    );
    assert_eq!(pen.pending_notices[1].kind, "new_member_device_overflow");
    assert_eq!(pen.pending_notices[1].overflow_count, Some(3));
    assert_eq!(pen.pending_notices[2].kind, "hosting_enabled");

    // Member-level fields.
    let find_member = |pk: &Ed25519PublicKey| {
        let hex = pk.to_hex();
        pen.members
            .iter()
            .find(|m| m.device_pubkey_hex == hex)
            .expect("member present")
    };
    let m_laptop = find_member(&owner_laptop_pk);
    assert!(m_laptop.is_this_device);
    assert!(m_laptop.is_owner_handle);
    assert!(m_laptop.is_host);
    assert_eq!(m_laptop.fingerprint, format_device_fingerprint(&owner_laptop_pk));
    assert_eq!(m_laptop.active_cert_grant_expires_at_unix, Some(laptop_grant_exp));
    assert_eq!(m_laptop.share_count, 2);
    assert_eq!(m_laptop.stream_service_count, 1);

    let m_phone = find_member(&owner_phone.pk);
    assert!(!m_phone.is_this_device);
    assert!(
        m_phone.is_owner_handle,
        "secondary device sharing normalized owner handle must have is_owner_handle=true"
    );
    assert!(!m_phone.is_host);
    assert_eq!(m_phone.active_cert_grant_expires_at_unix, None);
    assert_eq!(m_phone.share_count, 0);

    let m_bob = find_member(&bob_nas.pk);
    assert!(!m_bob.is_this_device);
    assert!(!m_bob.is_owner_handle);
    assert!(m_bob.is_host);
    assert_eq!(m_bob.active_cert_grant_expires_at_unix, Some(bob_grant_exp));
    assert_eq!(m_bob.share_count, 1);

    let m_demoted = find_member(&demoted_srv.pk);
    assert!(!m_demoted.is_host, "demoted server must have is_host=false");
    assert_eq!(m_demoted.active_cert_grant_expires_at_unix, None);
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
    assert_eq!(s_photos.stream_proto, None);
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
    assert_eq!(s_mc.kind, HostShareKind::Stream);
    assert_eq!(s_mc.stream_proto, Some(StreamProto::TcpUdp));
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
    assert_eq!(s_orphan.host_device_name, unprofiled_srv.pk.to_hex()[..12]);
    assert!(!s_orphan.hosted_by_this_device);
    assert_eq!(s_orphan.upstream_target, None);

    // Unified PO Box envelopes: human DMs/shouts include body_text; custom app envelopes are metadata-only.
    assert_eq!(pen.pobox_envelopes.len(), 4);
    assert_eq!(pen.pobox_envelopes[0].lane, EnvelopeLane::Direct);
    assert_eq!(pen.pobox_envelopes[0].app, "dm");
    assert_eq!(pen.pobox_envelopes[0].sender_handle, "bob");
    assert_eq!(pen.pobox_envelopes[0].body_text.as_deref(), Some("hello direct"));
    assert!(!pen.pobox_envelopes[0].pinned);

    assert_eq!(pen.pobox_envelopes[1].lane, EnvelopeLane::Shout);
    assert_eq!(pen.pobox_envelopes[1].app, "shout");
    assert_eq!(pen.pobox_envelopes[1].sender_handle, &unknown_pk_hex[..12]);
    assert_eq!(pen.pobox_envelopes[1].shout_seq, Some(4));
    assert_eq!(pen.pobox_envelopes[1].body_text.as_deref(), Some("hello shout"));
    assert!(!pen.pobox_envelopes[1].pinned);

    assert_eq!(pen.pobox_envelopes[2].lane, EnvelopeLane::Shout);
    assert_eq!(pen.pobox_envelopes[2].app, "shout");
    assert_eq!(pen.pobox_envelopes[2].sender_handle, "alice");
    assert_eq!(pen.pobox_envelopes[2].shout_seq, Some(5));
    assert_eq!(pen.pobox_envelopes[2].body_text.as_deref(), Some("pinned notice"));
    assert!(pen.pobox_envelopes[2].pinned);

    assert_eq!(pen.pobox_envelopes[3].lane, EnvelopeLane::Direct);
    assert_eq!(pen.pobox_envelopes[3].app, "ci-bot/v1");
    assert_eq!(pen.pobox_envelopes[3].msg_id_hex, "ee".repeat(16));
    assert_eq!(pen.pobox_envelopes[3].sender_handle, "bob");
    assert_eq!(pen.pobox_envelopes[3].sender_pubkey_hex, bob_pk_hex);
    assert_eq!(pen.pobox_envelopes[3].sent_at_unix, now - 10);
    assert_eq!(pen.pobox_envelopes[3].size_bytes, app_sentinel.len() as u64);
    assert_eq!(
        pen.pobox_envelopes[3].body_text, None,
        "non-dm/shout app envelope MUST remain strictly metadata-only in snapshot"
    );

    // Serialize round-trip & secret hygiene check: NO secret/key/raw-blob bytes leaked!
    let json = serde_json::to_string(&snap).unwrap();
    for forbidden in [
        "RAW-APP-ENVELOPE-BYTES-DO-NOT-READ",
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
    owner_vault
        .delete_owner_secret(&OwnerKeySlot::OwnerSigningKey(group_id))
        .unwrap();
    let non_owner_snap = super::snapshots::build_admin_dashboard_snapshot(&mut store, &proxy_ports);
    assert!(!non_owner_snap.pens[0].local_is_owner);
    assert_eq!(non_owner_snap.pens[0].self_revokes_since_gmk_rotation, 0);
}

#[test]
fn admin_dashboard_snapshot_surfaces_pending_delete_timestamp_and_clears_active_grants() {
    use crate::state::PenLifecycleStatus;

    let tmp = TempStateDir::new("snap-del");
    let mut store = ClientStore::open(tmp.path().to_path_buf()).unwrap();
    let state = sample_genesis_state();
    let host_pk = *state.active_devices().keys().next().unwrap();

    let mut rec = active_record_from_state(
        &state,
        "myfarm",
        "pens.example",
        host_pk,
        "https://registry.example.net",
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
            .all(|m| m.active_cert_grant_expires_at_unix.is_none())
    );
}

#[tokio::test]
async fn g2_non_host_daemon_pen_endpoint_binds_with_empty_alpns() {
    hogman_net::ensure_crypto_provider();
    let tmp = TempStateDir::new("nonhost-alpns");
    let state_dir = tmp.path().to_path_buf();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_hot_keychain(&state_dir).unwrap();
    let master_seed = load_or_init_master_seed(&keychain).unwrap();
    let (state, _) =
        seed_local_daemon_pen(&mut store, &keychain, &master_seed, "myfarm", None, false);
    let gid = state.group_id();

    let mut cfg = test_daemon_cfg(state_dir.clone(), Duration::from_secs(30));
    cfg.sync_interval = super::DaemonConfig::new(state_dir).sync_interval;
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
}

#[test]
fn daemon_evaluate_local_state_transition_wipes_gmk_under_exclusive_state_lock() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use hogman_dag::{
        DeletePenOp, LogOp, PROTOCOL_VERSION, SetDeviceHostOp, SigAlg, UnsignedLogEntry,
    };

    use crate::state::{HotKeySlot, HotKeychainStore, PenLifecycleStatus};

    #[derive(Debug)]
    struct LockAssertingKeychain {
        inner: HotKeychain,
        state_dir: PathBuf,
        expected_gmk_slot_id: String,
        saw_gmk_delete: AtomicBool,
        lock_held_during_gmk_delete: AtomicBool,
    }

    impl HotKeychainStore for LockAssertingKeychain {
        fn store_hot_secret(
            &self,
            slot: &HotKeySlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.inner.store_hot_secret(slot, policy, secret)
        }

        fn load_hot_secret(
            &self,
            slot: &HotKeySlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.inner.load_hot_secret(slot)
        }

        fn delete_hot_secret(&self, slot: &HotKeySlot) -> crate::Result<()> {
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
            self.inner.delete_hot_secret(slot)
        }
    }

    let make_case = |label: &str| {
        let tmp = TempStateDir::new(&format!("eval-lock-{label}"));
        let dir_path = tmp.path().to_path_buf();
        let mut store = ClientStore::open(dir_path.clone()).unwrap();
        let inner_kc = open_hot_keychain(&dir_path).unwrap();
        let (dag, _member, rec) =
            seed_member_revocation_pen(&mut store, &inner_kc, None, "lockpen", false);
        let spy = LockAssertingKeychain {
            inner: inner_kc,
            state_dir: dir_path,
            expected_gmk_slot_id: HotKeySlot::PenGmk(dag.group_id).slot_id(),
            saw_gmk_delete: AtomicBool::new(false),
            lock_held_during_gmk_delete: AtomicBool::new(false),
        };
        (tmp, store, spy, rec, dag)
    };

    // Case 1: Equivocation freeze wipes GMK strictly under exclusive `.state.lock`.
    {
        let (_tmp, mut store, spy, rec, mut dag) = make_case("frozen");
        let conflicting_seq2 = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: dag.group_id,
            seq: 2,
            prev_hash: dag.genesis_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: dag.owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: rec.device_pubkey,
                is_host: true,
            }),
        }
        .sign(&dag.owner_sk)
        .unwrap();
        let _ = dag.state.observe_conflicting_entry(&conflicting_seq2).unwrap();
        assert!(dag.state.is_frozen());

        let out = super::revocation::evaluate_local_state_transition(
            &mut store, &spy, &rec, &dag.state, true,
        )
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
    }

    // Case 2: Self-revocation wipes GMK strictly under exclusive `.state.lock`.
    {
        let (_tmp, mut store, spy, rec, mut dag) = make_case("revoked");
        dag.revoke_device(rec.device_pubkey);

        let out = super::revocation::evaluate_local_state_transition(
            &mut store, &spy, &rec, &dag.state, true,
        )
        .expect("evaluate_local_state_transition revoked");
        assert!(out.revoked && out.layer0_revocation_confirmed);
        assert!(spy.saw_gmk_delete.load(Ordering::Acquire));
        assert!(
            spy.lock_held_during_gmk_delete.load(Ordering::Acquire),
            "GMK deletion on Quarantined transition MUST execute while exclusive .state.lock is held"
        );
        assert!(store.get_pen(&rec.group_id).unwrap().is_quarantined());
    }

    // Case 3: PendingDelete wipes GMK strictly under exclusive `.state.lock`.
    {
        let (_tmp, mut store, spy, rec, mut dag) = make_case("pending-delete");
        let pd = dag.sign_owner_op(
            None,
            LogOp::DeletePen(DeletePenOp {
                requested_at_unix: 1_700_000_000,
            }),
        );
        dag.state.apply_entry(pd, None).unwrap();

        let out = super::revocation::evaluate_local_state_transition(
            &mut store, &spy, &rec, &dag.state, true,
        )
        .expect("evaluate_local_state_transition pending_delete");
        assert!(out.pending_delete && out.layer0_revocation_confirmed);
        assert!(spy.saw_gmk_delete.load(Ordering::Acquire));
        assert!(
            spy.lock_held_during_gmk_delete.load(Ordering::Acquire),
            "GMK deletion on PendingDelete transition MUST execute while exclusive .state.lock is held"
        );
        assert!(store.get_pen(&rec.group_id).unwrap().is_pending_delete());
    }
}

#[test]
fn post_commit_delete_failure_still_commits_non_active_and_startup_sync_sweeps_gmk() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use hogman_dag::{
        DeletePenOp, LogOp, PROTOCOL_VERSION, SetDeviceHostOp, SigAlg, UnsignedLogEntry,
    };

    use crate::ops::{FetchedPenSync, apply_pen_sync_result, prepare_pen_sync};
    use crate::state::{HotKeySlot, HotKeychainStore, PenLifecycleStatus};

    #[derive(Debug)]
    struct FaultInjectingKeychain {
        inner: HotKeychain,
        state_dir: PathBuf,
        fail_slot_ids: Mutex<Vec<String>>,
        delete_calls: AtomicUsize,
        all_deletes_held_lock: AtomicBool,
    }

    impl FaultInjectingKeychain {
        fn new(inner: HotKeychain, state_dir: PathBuf) -> Self {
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

    impl HotKeychainStore for FaultInjectingKeychain {
        fn store_hot_secret(
            &self,
            slot: &HotKeySlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.inner.store_hot_secret(slot, policy, secret)
        }

        fn load_hot_secret(
            &self,
            slot: &HotKeySlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.inner.load_hot_secret(slot)
        }

        fn delete_hot_secret(&self, slot: &HotKeySlot) -> crate::Result<()> {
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
            self.inner.delete_hot_secret(slot)
        }
    }

    let tmp = TempStateDir::new("gmk-sweep");
    let dir_path = tmp.path().to_path_buf();

    let mut store = ClientStore::open(dir_path.clone()).unwrap();
    let inner_kc = open_hot_keychain(&dir_path).unwrap();
    let master_seed = load_or_init_master_seed(&inner_kc).unwrap();

    let (active_dag, _, active_rec) =
        seed_member_revocation_pen(&mut store, &inner_kc, Some(&master_seed), "activepen", true);
    let (mut frozen_dag, _, frozen_rec) =
        seed_member_revocation_pen(&mut store, &inner_kc, Some(&master_seed), "frozenpen", true);
    let (mut revoked_dag, _, revoked_rec) =
        seed_member_revocation_pen(&mut store, &inner_kc, Some(&master_seed), "revokedpen", true);
    let (mut pd_dag, _, pd_rec) =
        seed_member_revocation_pen(&mut store, &inner_kc, Some(&master_seed), "pdpen", true);
    let active_gmk = active_dag.gmk.clone();
    let frozen_gmk = frozen_dag.gmk.clone();
    let revoked_gmk = revoked_dag.gmk.clone();
    let pd_gmk = pd_dag.gmk.clone();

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
        HotKeySlot::PenGmk(frozen_rec.group_id).slot_id(),
        HotKeySlot::PenGmk(revoked_rec.group_id).slot_id(),
        HotKeySlot::PenGmk(pd_rec.group_id).slot_id(),
    ]);

    // 1. Fault-inject `delete_secret` failure during `evaluate_local_state_transition` -> Frozen.
    let conflicting_seq2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: frozen_dag.group_id,
        seq: 2,
        prev_hash: frozen_dag.genesis_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: frozen_dag.owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: frozen_rec.device_pubkey,
            is_host: true,
        }),
    }
    .sign(&frozen_dag.owner_sk)
    .unwrap();
    let _ = frozen_dag
        .state
        .observe_conflicting_entry(&conflicting_seq2)
        .unwrap();
    let frozen_err = super::revocation::evaluate_local_state_transition(
        &mut store,
        &fault_kc,
        &frozen_rec,
        &frozen_dag.state,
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
    revoked_dag.revoke_device(revoked_rec.device_pubkey);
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
    store_pen_gmk(&inner_kc, frozen_rec.group_id, &frozen_gmk).unwrap();

    let revoked_err = apply_pen_sync_result(
        &mut store,
        &fault_kc,
        None,
        &prepared_revoked,
        FetchedPenSync::Revoked {
            state: Box::new(revoked_dag.state),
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
    let pd_entry = pd_dag.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    );
    pd_dag.state.apply_entry(pd_entry, None).unwrap();
    let pd_err = super::revocation::evaluate_local_state_transition(
        &mut store, &fault_kc, &pd_rec, &pd_dag.state, true,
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
    store_pen_gmk(&inner_kc, frozen_rec.group_id, &frozen_gmk).unwrap();
    store_pen_gmk(&inner_kc, revoked_rec.group_id, &revoked_gmk).unwrap();
    store_pen_gmk(&inner_kc, pd_rec.group_id, &pd_gmk).unwrap();
    fault_kc.set_fail_slots(vec![HotKeySlot::PenGmk(frozen_rec.group_id).slot_id()]);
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
}

#[tokio::test]
async fn run035_sse_healthy_fallback_sync_interval_policy_and_watcher_state() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use axum::Router;
    use axum::response::sse::{Event, Sse};
    use axum::routing::get;
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex as TokioMutex, Notify, mpsc};

    use super::reconcile::effective_fallback_sync_interval;
    use super::sync_loop::{PenSseWatchParams, spawn_pen_sse_watcher_with_health};
    use super::{
        DEFAULT_DAEMON_SYNC_INTERVAL, DEFAULT_SHARES_WATCH_INTERVAL,
        DEFAULT_SSE_HEALTHY_SYNC_INTERVAL,
    };

    // 1. Default idle-hygiene constants (`RUN-035`).
    assert_eq!(DEFAULT_SHARES_WATCH_INTERVAL, Duration::from_secs(5));
    assert_eq!(DEFAULT_DAEMON_SYNC_INTERVAL, Duration::from_secs(30));
    assert_eq!(DEFAULT_SSE_HEALTHY_SYNC_INTERVAL, Duration::from_secs(300));

    // 2. Fallback sync interval policy:
    //    - Default 30s config + SSE healthy -> 300s (5 minutes)
    //    - Default 30s config + SSE unhealthy -> immediately drops to 30s
    //    - Any non-default override (tests / custom config) -> honored verbatim (200ms floor).
    assert_eq!(
        effective_fallback_sync_interval(DEFAULT_DAEMON_SYNC_INTERVAL, true),
        Duration::from_secs(300)
    );
    assert_eq!(
        effective_fallback_sync_interval(DEFAULT_DAEMON_SYNC_INTERVAL, false),
        Duration::from_secs(30)
    );
    assert_eq!(
        effective_fallback_sync_interval(Duration::from_millis(500), true),
        Duration::from_millis(500)
    );
    assert_eq!(
        effective_fallback_sync_interval(Duration::from_millis(500), false),
        Duration::from_millis(500)
    );
    assert_eq!(
        effective_fallback_sync_interval(Duration::from_secs(60), true),
        Duration::from_secs(60)
    );
    assert_eq!(
        effective_fallback_sync_interval(Duration::from_millis(50), false),
        Duration::from_millis(200)
    );

    // 3. Live SSE watcher flips `sse_healthy` true on verified 200 OK stream and false on close.
    type SseTx = mpsc::Sender<Result<Event, std::convert::Infallible>>;
    let stream_tx_slot: Arc<TokioMutex<Option<SseTx>>> = Arc::new(TokioMutex::new(None));
    let connected_notify = Arc::new(Notify::new());
    let slot_for_srv = Arc::clone(&stream_tx_slot);
    let conn_for_srv = Arc::clone(&connected_notify);
    let app = Router::new().route(
        "/v2/pens/{gid}/watch",
        get(move || {
            let slot = Arc::clone(&slot_for_srv);
            let conn = Arc::clone(&conn_for_srv);
            async move {
                let (tx, rx) = mpsc::channel::<Result<Event, std::convert::Infallible>>(4);
                let _ = tx.send(Ok(Event::default().comment("keepalive"))).await;
                *slot.lock().await = Some(tx);
                conn.notify_one();
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                });
                Sse::new(stream)
            }
        }),
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_cancel_c = srv_cancel.clone();
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { srv_cancel_c.cancelled().await })
            .await;
    });

    let sse_healthy = Arc::new(AtomicBool::new(false));
    let sse_state_notify = Arc::new(Notify::new());
    let cancel = CancellationToken::new();
    let watcher = spawn_pen_sse_watcher_with_health(
        PenSseWatchParams {
            group_id: hogman_dag::GroupId([9u8; 32]),
            registry_url: Url::parse(&format!("http://{addr}")).unwrap(),
            proxy: None,
            sk_transport: Ed25519SecretKey::generate().unwrap(),
            head_seq: Arc::new(AtomicU64::new(1)),
            sync_notify: Arc::new(Notify::new()),
            allow_insecure_http: true,
            initial_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(30),
            cancel: cancel.clone(),
        },
        Arc::clone(&sse_healthy),
        Arc::clone(&sse_state_notify),
    );

    tokio::time::timeout(Duration::from_secs(3), async {
        while !sse_healthy.load(Ordering::Acquire) {
            sse_state_notify.notified().await;
        }
    })
    .await
    .expect("SSE watcher must set sse_healthy=true on verified 200 OK SSE stream");

    // Close the server-side SSE stream -> watcher must immediately flip sse_healthy back to false!
    tokio::time::timeout(Duration::from_secs(3), connected_notify.notified())
        .await
        .ok();
    drop(stream_tx_slot.lock().await.take());

    tokio::time::timeout(Duration::from_secs(3), async {
        while sse_healthy.load(Ordering::Acquire) {
            sse_state_notify.notified().await;
        }
    })
    .await
    .expect("SSE watcher must set sse_healthy=false immediately when stream closes");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), watcher).await;
    srv_cancel.cancel();
    let _ = srv_task.await;
}
