//! Cross-layer daemon + ops unit tests relocated from `ops/phase_b1_tests.rs` and
//! `ops/sync/tests.rs` during `#244` Phase 3A (`hogman-client-ops` extraction).

#![allow(dead_code, unused_imports)]

//! Regression tests for `G5` lazy `sk_owner` loading across the Layer-0 sync pipeline.

use std::path::PathBuf;

use url::Url;

use hogman_dag::test_support::{DagFixture, TempStateDir};
use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey, GroupId, HostShareKind, MemberProfile,
    derive_pen_transport_key,
};

use crate::mock_registry::MockRegistry;
use crate::ops::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, load_or_init_master_seed, store_device_hybrid_kem,
    store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk, sync_pen_once, unix_now_secs,
};
use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{ClientStore, PenClientRecord, open_hot_keychain, open_owner_vault};

struct LivePenFixture {
    root: TempStateDir,
    reg_url: Url,
    registry: MockRegistry,
    dag: DagFixture,
    group_id: GroupId,
    owner_dir: PathBuf,
    owner_sk: Ed25519SecretKey,
}

impl LivePenFixture {
    async fn setup_with_slug(slug: &str, initial_device_is_host: bool) -> Self {
        hogman_net::ensure_crypto_provider();
        let root = TempStateDir::new("hm-dops");
        let owner_dir = root.child("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&owner_dir).unwrap();
        let owner = open_owner_vault(&owner_dir).unwrap();
        let seed = load_or_init_master_seed(&hot).unwrap();

        let dag = DagFixture::new_pen_with_builder(
            slug,
            initial_device_is_host,
            true,
            |gid| derive_pen_transport_key(&seed, gid),
            |dir, _, _, dev_pk| {
                dir.pen_name = "My Farm".to_owned();
                dir.members.insert(
                    *dev_pk,
                    MemberProfile {
                        handle: "owner".to_owned(),
                        device_name: "owner-box".to_owned(),
                        member_id: None,
                    },
                );
            },
        );
        let group_id = dag.group_id;
        store_owner_secret_key(&owner, group_id, &dag.owner_sk).unwrap();
        store_owner_kem_keypair(&owner, group_id, dag.owner_kem.as_ref().unwrap()).unwrap();
        store_device_hybrid_kem(&hot, group_id, &dag.initial_device_kem).unwrap();
        store_pen_gmk(&hot, group_id, &dag.gmk).unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&dag.owner_sk, dag.genesis_entry(), &[], None)
            .await
            .unwrap();

        let rec = PenClientRecord::new_active(
            group_id,
            dag.genesis_hash(),
            slug.to_owned(),
            "pens.example".to_owned(),
            dag.initial_device_pk,
            dag.owner_pk,
            dag.rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            dag.state.head_hash(),
            reg_url.clone(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(dag.directory.clone()),
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&dag.state).unwrap();

        let owner_sk = dag.owner_sk.clone();
        Self {
            root,
            reg_url,
            registry,
            dag,
            group_id,
            owner_dir,
            owner_sk,
        }
    }

    async fn setup(initial_device_is_host: bool) -> Self {
        Self::setup_with_slug("myfarm", initial_device_is_host).await
    }

    async fn enroll_device(
        &mut self,
        name: &str,
        handle: &str,
        device_name: &str,
        is_server: bool,
    ) -> (PathBuf, Ed25519PublicKey) {
        let dev_dir = self.root.child(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let dev_hot = open_hot_keychain(&dev_dir).unwrap();
        let dev_owner = open_owner_vault(&dev_dir).unwrap();
        let dev_seed = load_or_init_master_seed(&dev_hot).unwrap();
        let dev_sk = derive_pen_transport_key(&dev_seed, &self.group_id);

        let added = self.dag.add_device_with_key(dev_sk, is_server);
        store_device_hybrid_kem(&dev_hot, self.group_id, &added.kem).unwrap();

        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(&self.owner_sk, &self.group_id, &added.entry, None, &[])
            .await
            .unwrap();

        if is_server {
            let (_, grant) = self
                .dag
                .issue_grant(added.pk, AUTO_SERVER_CERT_GRANT_TTL_DAYS * 86_400);
            client
                .append_entry(&self.owner_sk, &self.group_id, &grant, None, &[])
                .await
                .unwrap();
        }

        self.dag.directory.members.insert(
            added.pk,
            MemberProfile {
                handle: handle.to_owned(),
                device_name: device_name.to_owned(),
                member_id: None,
            },
        );
        let signed_dir = self.dag.signed_directory();
        client
            .put_directory(
                &self.group_id,
                &self.owner_sk,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();

        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        owner_store.save_pen_authority_log(&self.dag.state).unwrap();
        owner_store
            .mutate_pen_atomic(&self.group_id, |r| {
                r.record_verified_authority_head(&self.dag.state);
                r.directory = Some(self.dag.directory.clone());
                r.directory_seq = self.dag.directory_seq;
                Ok(())
            })
            .unwrap();

        let mut dev_store = ClientStore::open(dev_dir.clone()).unwrap();
        let mut dev_rec = PenClientRecord::new_joined_pin(
            self.group_id,
            self.dag.genesis_hash(),
            self.dag.owner_pk,
            added.pk,
        );
        dev_rec.registry_url = self.reg_url.clone();
        dev_rec.pen_slug = self.dag.pen_slug.clone();
        dev_rec.pen_apex = "pens.example".to_owned();
        dev_store.upsert_pen(dev_rec).unwrap();

        sync_pen_once(
            &mut dev_store,
            &dev_hot,
            &dev_owner,
            &self.dag.pen_slug,
            None,
            false,
            true,
        )
        .await
        .unwrap();

        (dev_dir, added.pk)
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
    }
}

#[tokio::test]
async fn pr3_stream_signed_host_shares_merge_collision_cc10_and_rt4_isolation() {
    use axum::http::StatusCode;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr};

    use crate::daemon::build_native_host_snapshot;
    use crate::ops::{
        LocalStreamSpec, PublishHostShareRequest, PublishHostStreamRequest, PublishShareTarget,
        default_streams_file_path, list_effective_shares, publish_host_share,
        publish_host_stream_service, remove_host_share, remove_host_stream_service,
        resolve_effective_stream_services,
    };

    let mut fx = LivePenFixture::setup(true).await;

    let (host_dir, host_pk) = fx.enroll_device("stream-host", "alice", "host-box", true).await;
    let (member_dir, member_pk) = fx
        .enroll_device("stream-client", "bob", "bob-box", false)
        .await;

    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let host_kc = open_hot_keychain(&host_dir).unwrap();
    let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
    let member_hot = open_hot_keychain(&member_dir).unwrap();
    let member_owner = open_owner_vault(&member_dir).unwrap();
    let pen_target = crate::ops::parse_pen_target("myfarm").unwrap();

    // 1. Publish Web share `webapp` into shares.json + SignedHostShares.
    let web1 = publish_host_share(
        &mut host_store,
        &host_kc,
        PublishHostShareRequest {
            pen_target: pen_target.clone(),
            slug: "webapp".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8080".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect("publish webapp");
    assert_eq!(web1.shares_seq, 1);

    // 2. Persist stream `tickets` -> publishes HostShareKind::Stream = 4 WITHOUT wiping `webapp`!
    let mut ticket_spec = LocalStreamSpec::tcp(
        "tickets",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 18090)),
        hogman_hostd::config::LocalAllowedPeers::Explicit(vec![member_pk.to_hex()]),
    );
    ticket_spec.http_identity = true;
    ticket_spec.direct_only = false;

    let st1 = publish_host_stream_service(
        &mut host_store,
        &host_kc,
        PublishHostStreamRequest {
            pen_target: pen_target.clone(),
            spec: ticket_spec.clone(),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("publish persistent stream tickets");
    assert_eq!(st1.shares_seq, 2);
    assert!(st1.registry_synced);
    assert!(default_streams_file_path(&host_dir, &fx.group_id).exists());

    // 3. Publish second Web share `docs` -> preserves `tickets` stream in SignedHostShares!
    let web2 = publish_host_share(
        &mut host_store,
        &host_kc,
        PublishHostShareRequest {
            pen_target: pen_target.clone(),
            slug: "docs".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8081".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect("publish docs");
    assert_eq!(web2.shares_seq, 3);

    // 4. Slug collisions fail closed in BOTH directions (`listen` vs `shares.json`,
    //    and `hogman share` vs `streams.json`)!
    let collide_stream = publish_host_stream_service(
        &mut host_store,
        &host_kc,
        PublishHostStreamRequest {
            pen_target: pen_target.clone(),
            spec: LocalStreamSpec::tcp(
                "webapp",
                SocketAddr::from((Ipv4Addr::LOCALHOST, 18091)),
                hogman_hostd::config::LocalAllowedPeers::Explicit(vec![member_pk.to_hex()]),
            ),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("stream slug colliding with shares.json must fail closed");
    assert!(
        collide_stream.to_string().contains("collides"),
        "err={collide_stream:#}"
    );

    let collide_share = publish_host_share(
        &mut host_store,
        &host_kc,
        PublishHostShareRequest {
            pen_target: pen_target.clone(),
            slug: "tickets".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8082".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect_err("share slug colliding with streams.json must fail closed");
    assert!(
        collide_share.to_string().contains("collides"),
        "err={collide_share:#}"
    );

    // 5. CC-10 crash safety: failed registry PUT leaves `streams.json`, `local_host_shares_seq`,
    //    and `cached_host_shares` completely untouched!
    let streams_bytes_before =
        std::fs::read(default_streams_file_path(&host_dir, &fx.group_id)).unwrap();
    fx.registry.set_put_host_shares_status(Some((
        StatusCode::INTERNAL_SERVER_ERROR,
        "simulated put_host_shares outage".to_owned(),
    )));
    assert!(
        publish_host_stream_service(
            &mut host_store,
            &host_kc,
            PublishHostStreamRequest {
                pen_target: pen_target.clone(),
                spec: LocalStreamSpec::tcp(
                    "metrics",
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 18092)),
                    hogman_hostd::config::LocalAllowedPeers::Explicit(vec![member_pk.to_hex()]),
                ),
                offline: false,
                allow_insecure_http: true,
            },
        )
        .await
        .is_err(),
        "failed PUT must fail closed"
    );
    fx.registry.set_put_host_shares_status(None);
    assert_eq!(
        std::fs::read(default_streams_file_path(&host_dir, &fx.group_id)).unwrap(),
        streams_bytes_before,
        "CC-10: failed PUT must NOT mutate streams.json"
    );
    host_store.reload().unwrap();
    assert_eq!(
        host_store.get_pen(&fx.group_id).unwrap().local_host_shares_seq,
        3,
        "CC-10: failed PUT must NOT bump local_host_shares_seq"
    );

    // 6. Member syncs -> discovers `tickets` ONLY in `resolve_effective_stream_services`,
    //    and ONLY `docs` + `webapp` in `list_effective_shares`, `pinned_share_hosts`, and
    //    browser extension `NativeHostSnapshot` (`RT-4`)!
    sync_pen_once(
        &mut member_store,
        &member_hot,
        &member_owner,
        "myfarm",
        None,
        false,
        true,
    )
    .await
    .expect("member sync");
    let member_rec = member_store.get_pen(&fx.group_id).unwrap().clone();
    let member_state = member_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();

    let web_shares = list_effective_shares(&mut member_store, "myfarm").unwrap();
    let web_slugs: Vec<&str> = web_shares.iter().map(|s| s.share_slug.as_str()).collect();
    assert_eq!(web_slugs, vec!["docs", "webapp"]);
    assert!(!member_rec.pinned_share_hosts.contains_key("tickets"));

    let discovered_streams = resolve_effective_stream_services(&member_state, &member_rec);
    assert_eq!(discovered_streams.len(), 1);
    assert_eq!(discovered_streams[0].slug, "tickets");
    assert_eq!(discovered_streams[0].host_peer_id, host_pk);
    assert!(discovered_streams[0].http_identity);
    assert!(discovered_streams[0].allow_relay);
    assert!(!discovered_streams[0].local_owned);

    // Check raw cached HostShareEntry exposes zero backend/allowlist/display fields.
    let cached_stream = member_rec
        .cached_host_shares
        .get(&host_pk)
        .unwrap()
        .iter()
        .find(|e| e.slug == "tickets")
        .unwrap();
    assert_eq!(cached_stream.kind, HostShareKind::Stream);
    assert_eq!(cached_stream.display_name, None);
    assert_eq!(cached_stream.stream_proto, None);
    assert_eq!(cached_stream.default_port, Some(18090));
    assert!(cached_stream.stream_http_identity);
    assert!(cached_stream.stream_allow_relay);

    // NativeHostSnapshot (browser extension) strictly excludes Stream!
    let native_snap =
        build_native_host_snapshot(&member_store, &HashMap::from([(fx.group_id, 44444u16)]));
    assert_eq!(native_snap.pens[0].share_count, 2);
    assert!(native_snap.pens[0].shares.iter().all(|s| s.name != "tickets"));

    // 7. Removing `tickets` unlinks `streams.json` and republishes SignedHostShares preserving
    //    `docs` and `webapp`; then removing all remaining shares publishes empty `[]` cleanly!
    let rem_st = remove_host_stream_service(
        &mut host_store,
        &host_kc,
        &pen_target,
        "tickets",
        false,
        true,
    )
    .await
    .expect("remove tickets stream");
    assert_eq!(rem_st.shares_seq, 4);
    assert!(!default_streams_file_path(&host_dir, &fx.group_id).exists());

    sync_pen_once(
        &mut member_store,
        &member_hot,
        &member_owner,
        "myfarm",
        None,
        false,
        true,
    )
    .await
    .expect("member sync after stream removal");
    let member_rec2 = member_store.get_pen(&fx.group_id).unwrap().clone();
    let member_state2 = member_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(resolve_effective_stream_services(&member_state2, &member_rec2).is_empty());
    assert_eq!(
        list_effective_shares(&mut member_store, "myfarm")
            .unwrap()
            .len(),
        2
    );

    // Remove both Web shares, add & remove stream again so empty `[]` republish path is verified.
    remove_host_share(&mut host_store, &host_kc, &pen_target, "webapp", None, false, true)
        .await
        .unwrap();
    remove_host_share(&mut host_store, &host_kc, &pen_target, "docs", None, false, true)
        .await
        .unwrap();
    publish_host_stream_service(
        &mut host_store,
        &host_kc,
        PublishHostStreamRequest {
            pen_target: pen_target.clone(),
            spec: ticket_spec,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .unwrap();
    let rem_empty = remove_host_stream_service(
        &mut host_store,
        &host_kc,
        &pen_target,
        "tickets",
        false,
        true,
    )
    .await
    .unwrap();
    assert!(rem_empty.registry_synced);
    assert!(
        host_store
            .get_pen(&fx.group_id)
            .unwrap()
            .cached_host_shares
            .get(&host_pk)
            .unwrap()
            .is_empty()
    );

    fx.shutdown().await;
}


#[tokio::test]
async fn gmk_rotation_daemon_auto_republishes_and_is_idempotent_across_ticks() {
    use std::time::Duration;

    use hogman_dag::{HostShareKind, StreamProto};
    use hogman_hostd::config::{
        LocalAllowedPeers, LocalShareKind, LocalShareSpec, LocalSharesFile, LocalStreamSpec,
        LocalStreamsFile,
    };

    use crate::daemon::{AutoRepublishTiming, DaemonConfig, DaemonRuntime};
    use crate::ops::{
        default_shares_file_path, default_streams_file_path, resolve_effective_connect_services,
        resolve_effective_pen_shares, save_local_shares_file, sync_pen_once, unix_now_secs,
    };

    let mut fx = LivePenFixture::setup_with_slug("g5pen", false).await;
    let now = unix_now_secs();
    let owner_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // Enroll Host B (real on-disk HotKeychain, ZERO owner key), Victim C, and Peer D.
    let (host_b_dir, _host_b_pk) = fx.enroll_device("daemon_host_b", "bob", "bob-srv", true).await;
    let (_, victim_pk) = fx
        .enroll_device("daemon_victim_c", "carol", "carol-phone", false)
        .await;
    let (peer_d_dir, peer_d_pk) = fx
        .enroll_device("daemon_peer_d", "dave", "dave-laptop", false)
        .await;

    let mut host_b_store = ClientStore::open(host_b_dir.clone()).unwrap();
    let host_b_hot = open_hot_keychain(&host_b_dir).unwrap();
    let host_b_owner = open_owner_vault(&host_b_dir).unwrap();
    let mut peer_d_store = ClientStore::open(peer_d_dir.clone()).unwrap();
    let peer_d_hot = open_hot_keychain(&peer_d_dir).unwrap();
    let peer_d_owner = open_owner_vault(&peer_d_dir).unwrap();

    // Populate Host B's local `shares.json` + `streams.json` and pre-publish epoch 1.
    let shares_file = LocalSharesFile::new(
        Some("g5pen".to_owned()),
        vec![LocalShareSpec {
            slug: "dash".to_owned(),
            fqdn: Some("dash--g5pen.pens.example".to_owned()),
            kind: LocalShareKind::Web,
            upstream_url: Some("http://127.0.0.1:8081".to_owned()),
            tls_pin: None,
            root_dir: None,
            direct_only: false,
        }],
    );
    save_local_shares_file(
        &default_shares_file_path(&host_b_dir, &fx.group_id),
        &shares_file,
    )
    .unwrap();
    let streams_file = LocalStreamsFile::new(vec![LocalStreamSpec {
        service: "rpc".to_owned(),
        proto: StreamProto::Tcp,
        target_addr: Some("127.0.0.1:19090".parse().unwrap()),
        target_unix: None,
        allowed_peers: LocalAllowedPeers::Explicit(vec![peer_d_pk.to_hex()]),
        http_identity: false,
        direct_only: true,
        peer_identity_key: None,
    }]);
    streams_file
        .save_to_file(&default_streams_file_path(&host_b_dir, &fx.group_id))
        .unwrap();

    // Initial epoch-1 publish so epoch-1 baseline is clean before starting DaemonRuntime.
    let _ = sync_pen_once(
        &mut host_b_store,
        &host_b_hot,
        &host_b_owner,
        "g5pen",
        None,
        false,
        true,
    )
    .await
    .unwrap();
    let baseline_puts = fx.registry.put_host_shares_attempts(fx.group_id);
    assert_eq!(baseline_puts, 1);

    // Start live DaemonRuntime on Host B with zero jitter & 200ms sync interval.
    let mut dcfg = DaemonConfig::new(host_b_dir.clone());
    dcfg.allow_insecure_http = true;
    dcfg.allow_relay_disabled = true;
    dcfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    dcfg.sync_interval = Duration::from_millis(200);
    dcfg.auto_republish_timing = AutoRepublishTiming::zero_for_test();
    let runtime = DaemonRuntime::start(dcfg).await.expect("start host B daemon");

    // Confirm daemon startup at unchanged epoch 1 emits ZERO extra PUTs.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fx.registry.put_host_shares_attempts(fx.group_id),
        baseline_puts,
        "daemon at unchanged (gmk_epoch=1, content_hash) must emit 0 extra PUTs"
    );

    // Kick Victim C -> rotates GMK 1 -> 2 (clears registry epoch-1 host_shares).
    let revoke_entry = fx.dag.revoke_device(victim_pk);
    let wraps2: Vec<WrapUpload> = fx
        .dag
        .last_wraps
        .iter()
        .map(|(pk, w)| WrapUpload::from_wrapped_gmk(1, 2, pk, w).unwrap())
        .collect();
    owner_client
        .append_entry(&fx.owner_sk, &fx.group_id, &revoke_entry, None, &wraps2)
        .await
        .unwrap();

    // Wait up to 5s for Host B's live daemon to detect epoch 2 and auto-republish.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while fx.registry.count_host_shares(fx.group_id) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemon failed to auto-republish host shares after GMK rotation"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        fx.registry.put_host_shares_attempts(fx.group_id),
        baseline_puts + 1,
        "daemon must emit exactly 1 PUT for epoch 2"
    );

    // Wait across multiple subsequent sync ticks (600ms > 2 * 200ms) -> ZERO additional PUTs!
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        fx.registry.put_host_shares_attempts(fx.group_id),
        baseline_puts + 1,
        "subsequent daemon sync ticks at same (gmk_epoch, content_hash) must emit 0 additional PUTs"
    );

    // Peer D syncs and discovers BOTH `dash` (Web) and `rpc` (Stream) automatically!
    sync_pen_once(
        &mut peer_d_store,
        &peer_d_hot,
        &peer_d_owner,
        "g5pen",
        None,
        false,
        true,
    )
        .await
        .unwrap();
    let d_state = peer_d_store
        .load_pen_authority_log_readonly(&fx.group_id)
        .unwrap()
        .unwrap();
    let d_rec = peer_d_store.get_pen(&fx.group_id).unwrap();
    let shares = resolve_effective_pen_shares(&d_state, d_rec, now);
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].share_slug, "dash");
    assert_eq!(shares[0].kind, HostShareKind::Web);
    let listeners = resolve_effective_connect_services(&d_state, d_rec);
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].slug, "rpc");

    runtime.shutdown().await;
    fx.shutdown().await;
}

