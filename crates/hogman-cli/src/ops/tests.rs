use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, ShareDefinition, SigAlg, SignedDirectorySnapshot, SubPenId,
    UnsignedLogEntry, WrapAlg, compute_key_commit, derive_pen_transport_key, encrypt_directory,
    sign_device_pop, wrap_gmk,
};
use hogman_registry::api::{PublicApiState, build_public_router};
use hogman_registry::relay_sync::RelaySyncService;
use hogman_registry::store::{RegistryStore, StoreConfig};

use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, InMemoryKeychain, KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord,
};

use super::directory::load_or_hydrate_directory;
use super::{
    InitHostdConfigRequest, add_share, decrypt_latest_directory, init_hostd_config, kick_device,
    list_shares, load_or_init_master_seed, load_pen_gmk, store_device_hybrid_kem, store_pen_gmk,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        hogman_net::ensure_crypto_provider();
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random suffix");
        let dir = std::env::temp_dir().join(format!("hm-ops-{tag}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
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

struct PenFixture {
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    sk_host_transport: Ed25519SecretKey,
    gmk: Gmk,
    state: AuthorityState,
}

fn build_active_host_pen_fixture(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    registry_url: Url,
) -> PenFixture {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&sk_owner.public_key(), WrapAlg::X25519MlKem768)
            .unwrap();
    let master_seed = load_or_init_master_seed(keychain).unwrap();
    let sk_host_transport = derive_pen_transport_key(&master_seed, &group_id);
    let dev_pk = sk_host_transport.public_key();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let dev_pop = sign_device_pop(&sk_host_transport, &group_id, &dev_ek).unwrap();

    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_pk).unwrap();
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
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        dev_pk,
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "host-box".to_owned(),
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
            initial_device_pubkey: dev_pk,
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

    let state = AuthorityState::from_genesis(genesis).unwrap();
    let rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "myfarm".to_owned(),
        "pens.example".to_owned(),
        dev_pk,
        sk_owner.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        state.head_seq(),
        state.head_hash(),
        registry_url,
        Vec::new(),
        Some(dir),
    );

    keychain
        .store_secret(
            &KeychainSlot::owner_key(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_owner.as_bytes(),
        )
        .unwrap();
    store_device_hybrid_kem(keychain, group_id, &dev_kem).unwrap();
    store_pen_gmk(keychain, group_id, &gmk).unwrap();
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    PenFixture {
        group_id,
        sk_owner,
        sk_host_transport,
        gmk,
        state,
    }
}

#[test]
fn init_hostd_config_rejects_identical_and_normalized_out_and_key_paths() {
    let work = TempDirGuard::new("hostd-same");
    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let _fix = build_active_host_pen_fixture(
        &mut store,
        &keychain,
        Url::parse("https://registry.example.net").unwrap(),
    );

    let out_dir = work.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let same_path = out_dir.join("hostd.out");

    // 1. Exact identical paths fail closed before writing anything.
    let err = init_hostd_config(
        &mut store,
        &keychain,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: same_path.clone(),
            key_out_path: same_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: false,
            force: false,
        },
    )
    .expect_err("identical --out and --key-out must fail closed");
    assert!(
        err.to_string().contains("must not refer to the same path"),
        "unexpected error: {err}"
    );
    assert!(!same_path.exists());

    // 2. Lexically equivalent paths (dir/hostd.out vs dir/./hostd.out) also fail closed.
    let equiv_path = out_dir.join(".").join("hostd.out");
    let err_equiv = init_hostd_config(
        &mut store,
        &keychain,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: same_path.clone(),
            key_out_path: equiv_path,
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: false,
            force: false,
        },
    )
    .expect_err("normalized identical --out and --key-out must fail closed");
    assert!(err_equiv.to_string().contains("must not refer to the same path"));
    assert!(!same_path.exists());

    // 3. Distinct valid paths succeed with strict 0600 permissions on Unix.
    let cfg_path = out_dir.join("hostd.json");
    let key_path = out_dir.join("hostd.key");
    let outcome = init_hostd_config(
        &mut store,
        &keychain,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: cfg_path.clone(),
            key_out_path: key_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: false,
            force: false,
        },
    )
    .expect("distinct valid paths should succeed");
    assert!(outcome.host_active_verified);
    assert!(cfg_path.is_file());
    assert!(key_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[cfg(unix)]
#[test]
fn init_hostd_config_rejects_existing_symlinks_and_leaves_targets_untouched() {
    use std::os::unix::fs::symlink;

    let work = TempDirGuard::new("hostd-symlink");
    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let _fix = build_active_host_pen_fixture(
        &mut store,
        &keychain,
        Url::parse("https://registry.example.net").unwrap(),
    );

    let out_dir = work.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let sentinel = work.path().join("sentinel.txt");
    std::fs::write(&sentinel, b"untouched-sentinel").unwrap();

    // 1. Existing symlink at --key-out fails closed; sentinel untouched & --out not created.
    let key_symlink = out_dir.join("key-link");
    symlink(&sentinel, &key_symlink).unwrap();
    let cfg_fresh = out_dir.join("hostd-a.json");
    let err_key = init_hostd_config(
        &mut store,
        &keychain,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: cfg_fresh.clone(),
            key_out_path: key_symlink.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: false,
            force: false,
        },
    )
    .expect_err("symlink --key-out must fail closed");
    assert!(err_key.to_string().contains("symlink"), "got: {err_key}");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched-sentinel");
    assert!(std::fs::symlink_metadata(&key_symlink).unwrap().file_type().is_symlink());
    assert!(!cfg_fresh.exists());

    // 2. Existing symlink at --out fails closed; sentinel untouched & --key-out not created.
    let cfg_symlink = out_dir.join("cfg-link");
    symlink(&sentinel, &cfg_symlink).unwrap();
    let key_fresh = out_dir.join("hostd-b.key");
    let err_cfg = init_hostd_config(
        &mut store,
        &keychain,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: cfg_symlink.clone(),
            key_out_path: key_fresh.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: false,
            force: false,
        },
    )
    .expect_err("symlink --out must fail closed");
    assert!(err_cfg.to_string().contains("symlink"), "got: {err_cfg}");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched-sentinel");
    assert!(std::fs::symlink_metadata(&cfg_symlink).unwrap().file_type().is_symlink());
    assert!(!key_fresh.exists());

    // 3. Symlinked parent directory also fails closed without writing into the real target dir.
    let real_parent = work.path().join("real-parent");
    std::fs::create_dir_all(&real_parent).unwrap();
    let parent_symlink = work.path().join("parent-link");
    symlink(&real_parent, &parent_symlink).unwrap();
    let err_parent = init_hostd_config(
        &mut store,
        &keychain,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: out_dir.join("hostd-c.json"),
            key_out_path: parent_symlink.join("hostd-c.key"),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: false,
            force: false,
        },
    )
    .expect_err("symlink parent directory must fail closed");
    assert!(err_parent.to_string().contains("symlink"), "got: {err_parent}");
    assert!(!real_parent.join("hostd-c.key").exists());
}

#[tokio::test]
async fn load_or_hydrate_directory_rejects_directory_seq_rollback() {
    let work = TempDirGuard::new("dir-rollback");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let registry_url = Url::parse(&format!("http://{addr}")).unwrap();

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let fix = build_active_host_pen_fixture(&mut store, &keychain, registry_url.clone());

    // Prepare two valid signed directories: dir_seq=1 (older) and dir_seq=3 (newer).
    let mut snap_v1 = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    snap_v1.shares.insert(
        "old--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "old".to_owned(),
            display_name: "Old".to_owned(),
            subpen_id: None,
            host_pubkey: fix.sk_host_transport.public_key(),
            grant_id: None,
        },
    );
    let cbor_v1 = SignedDirectorySnapshot::sign(
        &fix.sk_owner,
        fix.group_id,
        1,
        1,
        1,
        &fix.gmk,
        &snap_v1,
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();

    let mut snap_v3 = snap_v1.clone();
    snap_v3.shares.insert(
        "fresh--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "fresh".to_owned(),
            display_name: "Fresh".to_owned(),
            subpen_id: None,
            host_pubkey: fix.sk_host_transport.public_key(),
            grant_id: None,
        },
    );
    let cbor_v3 = SignedDirectorySnapshot::sign(
        &fix.sk_owner,
        fix.group_id,
        1,
        1,
        3,
        &fix.gmk,
        &snap_v3,
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();

    let serve_seq = Arc::new(AtomicU64::new(1));
    let serve_seq_srv = Arc::clone(&serve_seq);
    let cancel = CancellationToken::new();
    let cancel_srv = cancel.clone();
    let srv_task = tokio::spawn(async move {
        loop {
            let mut tcp = tokio::select! {
                biased;
                _ = cancel_srv.cancelled() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let body = if serve_seq_srv.load(Ordering::SeqCst) == 1 {
                cbor_v1.clone()
            } else {
                cbor_v3.clone()
            };
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let _ = tcp.read(&mut req_buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tcp.write_all(head.as_bytes()).await;
                let _ = tcp.write_all(&body).await;
                let _ = tcp.flush().await;
            });
        }
    });

    // Pin local directory_seq = 2 in (owner_epoch=1, gmk_epoch=1) and clear local cached directory.
    let mut rec = store.get_pen(&fix.group_id).unwrap().clone();
    rec.directory = None;
    rec.directory_seq = 2;
    store.upsert_pen(rec).unwrap();

    let client = RegistryClient::new(registry_url, true).unwrap();

    // Registry serving dir_seq=1 < pinned directory_seq=2 MUST fail closed!
    let err = load_or_hydrate_directory(
        &store,
        &keychain,
        &fix.state,
        Some(&client),
        &fix.sk_owner,
    )
    .await
    .err()
    .expect("dir_seq=1 < pinned 2 must fail closed");
    assert!(
        err.to_string().contains("directory rollback detected"),
        "expected rollback error, got: {err}"
    );

    // Registry serving dir_seq=3 >= pinned 2 succeeds and reports hydrated dir_seq=3!
    serve_seq.store(3, Ordering::SeqCst);
    let hydrated = load_or_hydrate_directory(
        &store,
        &keychain,
        &fix.state,
        Some(&client),
        &fix.sk_owner,
    )
    .await
    .expect("dir_seq=3 >= pinned 2 should hydrate cleanly");
    assert_eq!(hydrated.dir_seq, 3);
    assert!(hydrated.snapshot.shares.contains_key("fresh--myfarm"));

    cancel.cancel();
    let _ = srv_task.await;
}

#[tokio::test]
async fn kick_device_preserves_published_directory_shares_when_local_directory_cleared() {
    let work = TempDirGuard::new("kick-preserve");
    hogman_registry::ensure_crypto_provider();
    let reg_store = Arc::new(
        RegistryStore::open(
            &work.path().join("registry.sqlite"),
            StoreConfig::new(vec!["https://relay.example.net".to_owned()]).unwrap(),
        )
        .unwrap(),
    );
    let relay_sync = Arc::new(RelaySyncService::new(reg_store.clone(), Vec::new(), None));
    let app = build_public_router(PublicApiState::new(reg_store, relay_sync));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let registry_url = Url::parse(&format!("http://{addr}")).unwrap();
    let cancel = CancellationToken::new();
    let cancel_srv = cancel.clone();
    let reg_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { cancel_srv.cancelled().await })
        .await;
    });

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let mut fix = build_active_host_pen_fixture(&mut store, &keychain, registry_url.clone());

    let client = RegistryClient::new(registry_url, true).unwrap();
    let genesis_entry = fix.state.entry(1).unwrap().clone();
    client
        .create_pen(&fix.sk_owner, &genesis_entry, &[])
        .await
        .unwrap();

    // Enroll a second member device (seq=2) so we can kick it.
    let member_sk = Ed25519SecretKey::generate().unwrap();
    let member_pk = member_sk.public_key();
    let member_kem = HybridKemKeyPair::generate().unwrap();
    let member_ek = member_kem.public_key().unwrap();
    let member_pop = sign_device_pop(&member_sk, &fix.group_id, &member_ek).unwrap();
    let member_wrap = wrap_gmk(&fix.gmk, &member_ek, &fix.group_id, 1, 1, &member_pk).unwrap();
    let add_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fix.group_id,
        seq: 2,
        prev_hash: fix.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fix.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(member_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: member_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: member_ek,
            device_pop: member_pop,
            is_host: false,
            device_wrap: member_wrap,
        })),
    }
    .sign(&fix.sk_owner)
    .unwrap();
    fix.state.apply_entry(add_entry.clone(), None).unwrap();
    client
        .append_entry(&fix.sk_owner, &fix.group_id, &add_entry, None, &[])
        .await
        .unwrap();
    store.save_pen_authority_log(&fix.state).unwrap();

    // Publish a share via add_share (executes PUT /v2/pens/{group_id}/directory).
    let added = add_share(
        &mut store,
        &keychain,
        "myfarm",
        "app",
        &fix.sk_host_transport.public_key().to_hex(),
        Some("Farm App".to_owned()),
        None,
        None,
        false,
        true,
    )
    .await
    .expect("add_share online");
    assert!(added.registry_synced);
    assert_eq!(added.dir_seq, 1);

    // Simulate stale/cleared local directory cache BEFORE kick_device.
    let mut rec = store.get_pen(&fix.group_id).unwrap().clone();
    rec.directory = None;
    store.upsert_pen(rec).unwrap();
    assert!(list_shares(&store, "myfarm").unwrap().is_empty());

    // Kick the member device; kick_device MUST hydrate GET /directory before rotating GMK!
    let kicked = kick_device(&mut store, &keychain, "myfarm", &member_pk.to_hex(), true)
        .await
        .expect("kick_device");
    assert!(kicked.gmk_rotated);
    assert_eq!(kicked.gmk_epoch, 2);

    // Verify local record AND the inline RevokeDeviceOp directory (under rotated new GMK)
    // BOTH preserve the published "app" share!
    let listed = list_shares(&store, "myfarm").unwrap();
    assert_eq!(listed.len(), 1, "published share must survive kick_device");
    assert_eq!(listed[0].share_slug, "app");
    assert_eq!(listed[0].fqdn, "app--myfarm.pens.example");

    let post_state = store
        .load_pen_authority_log(&fix.group_id)
        .unwrap()
        .expect("post-kick authority log");
    let new_gmk = load_pen_gmk(&keychain, fix.group_id)
        .unwrap()
        .expect("rotated GMK in keychain");
    let inline_dir =
        decrypt_latest_directory(&post_state, &new_gmk).expect("decrypt inline RevokeDevice dir");
    assert!(
        inline_dir.shares.contains_key("app--myfarm"),
        "RevokeDeviceOp embedded directory must preserve published shares"
    );
    assert!(!inline_dir.members.contains_key(&member_pk));

    cancel.cancel();
    let _ = reg_task.await;
}

#[test]
fn list_shares_omits_malicious_share_key_with_invalid_share_slug() {
    let work = TempDirGuard::new("list-shares-malicious");
    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let fix = build_active_host_pen_fixture(
        &mut store,
        &keychain,
        Url::parse("https://registry.example.net").unwrap(),
    );

    let host_pk = fix.sk_host_transport.public_key();
    let mut rec = store.get_pen(&fix.group_id).unwrap().clone();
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
    // Malicious key with invalid share_slug MUST be dropped, never falling back to share_key!
    shares.insert(
        "evil.com/phish?x=".to_owned(),
        ShareDefinition {
            share_slug: "invalid/slug".to_owned(),
            display_name: "Phish".to_owned(),
            subpen_id: None,
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    // Share referencing a missing Sub-Pen profile MUST also be dropped.
    shares.insert(
        "ghost--missing--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "ghost".to_owned(),
            display_name: "Ghost".to_owned(),
            subpen_id: Some(SubPenId::generate().unwrap()),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    // Share whose stored map key does not match the rebuilt canonical ShareLabel MUST be skipped.
    shares.insert(
        "mismatch--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "other".to_owned(),
            display_name: "Mismatched Key".to_owned(),
            subpen_id: None,
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    rec.directory = Some(DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        shares,
        ..Default::default()
    });
    store.upsert_pen(rec).unwrap();

    let listed = list_shares(&store, "myfarm").unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].share_slug, "app");
    assert_eq!(listed[0].fqdn, "app--myfarm.pens.example");
    assert!(!listed.iter().any(|s| s.fqdn.contains("evil.com") || s.url.contains("evil.com")));
    assert!(!listed.iter().any(|s| s.share_key == "mismatch--myfarm"));
}

#[tokio::test]
async fn b_l1_add_share_rejects_control_and_bidi_display_names() {
    let work = TempDirGuard::new("bl1-add-share");
    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let fix = build_active_host_pen_fixture(
        &mut store,
        &keychain,
        Url::parse("https://registry.example.net").unwrap(),
    );
    let host_hex = fix.sk_host_transport.public_key().to_hex();

    for bad in [
        "Bad\x1b[31mName".to_owned(),
        "Bad\u{202e}BiDi".to_owned(),
        "Bad\nNewline".to_owned(),
        "x".repeat(65),
    ] {
        let err = add_share(
            &mut store,
            &keychain,
            "myfarm",
            "app",
            &host_hex,
            Some(bad.clone()),
            None,
            None,
            true,
            false,
        )
        .await
        .expect_err("poisoned display_name must be rejected");
        assert!(
            err.to_string().contains("display_name"),
            "unexpected error for {bad:?}: {err}"
        );
    }
}

#[tokio::test]
async fn b_l2_load_or_hydrate_directory_fails_closed_on_404_and_filters_revoked_hosts_on_prev_epoch() {
    let work = TempDirGuard::new("bl2-dir-404");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let registry_url = Url::parse(&format!("http://{addr}")).unwrap();

    // Mock server always returning 404 Not Found for GET /directory.
    let cancel = CancellationToken::new();
    let cancel_srv = cancel.clone();
    let srv_task = tokio::spawn(async move {
        loop {
            let mut tcp = tokio::select! {
                biased;
                _ = cancel_srv.cancelled() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let _ = tcp.read(&mut req_buf).await;
                let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.flush().await;
            });
        }
    });

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let fix = build_active_host_pen_fixture(&mut store, &keychain, registry_url.clone());
    let client = RegistryClient::new(registry_url, true).unwrap();

    // Case 1: GET /directory returns 404, local rec.directory is None, rec.directory_seq == 2
    // in the current epoch -> MUST fail closed (never roll back to Genesis or empty snapshot).
    let mut rec = store.get_pen(&fix.group_id).unwrap().clone();
    rec.directory = None;
    rec.directory_seq = 2;
    store.upsert_pen(rec).unwrap();

    let err = load_or_hydrate_directory(
        &store,
        &keychain,
        &fix.state,
        Some(&client),
        &fix.sk_owner,
    )
    .await
    .err()
    .expect("404 with missing local directory and directory_seq > 0 must fail closed");
    assert!(
        err.to_string()
            .contains("directory unavailable; refusing to overwrite existing directory"),
        "unexpected error: {err}"
    );

    // Case 2: Falling back to previous-epoch local rec.directory MUST filter out shares whose
    // host_pubkey is not active in Layer-0 AuthorityState!
    let inactive_host_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let active_host_pk = fix.sk_host_transport.public_key();
    let mut prev_dir = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    prev_dir.shares.insert(
        "alive--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "alive".to_owned(),
            display_name: "Alive Share".to_owned(),
            subpen_id: None,
            host_pubkey: active_host_pk,
            grant_id: None,
        },
    );
    prev_dir.shares.insert(
        "revoked--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "revoked".to_owned(),
            display_name: "Revoked Host Share".to_owned(),
            subpen_id: None,
            host_pubkey: inactive_host_pk,
            grant_id: None,
        },
    );

    // Simulate previous-epoch local cache (rec.gmk_epoch=0 != state.gmk_epoch=1) and
    // offline fallback with missing GMK so we exercise the previous-epoch local fallback path.
    let mut rec_prev = store.get_pen(&fix.group_id).unwrap().clone();
    rec_prev.gmk_epoch = 0;
    rec_prev.directory_seq = 0;
    rec_prev.directory = Some(prev_dir);
    store.upsert_pen(rec_prev).unwrap();

    let empty_kc = InMemoryKeychain::new();
    let hydrated = load_or_hydrate_directory(&store, &empty_kc, &fix.state, None, &fix.sk_owner)
        .await
        .expect("previous-epoch local directory fallback should succeed");
    assert!(hydrated.snapshot.shares.contains_key("alive--myfarm"));
    assert!(
        !hydrated.snapshot.shares.contains_key("revoked--myfarm"),
        "previous-epoch directory fallback MUST filter out shares hosted by inactive/revoked hosts"
    );

    // Case 3: Missing local directory + undecryptable/unavailable inline directory when Layer-0
    // log has inline directories -> MUST fail closed instead of returning empty DirectorySnapshot!
    let mut rec_none = store.get_pen(&fix.group_id).unwrap().clone();
    rec_none.gmk_epoch = 1;
    rec_none.directory_seq = 0;
    rec_none.directory = None;
    store.upsert_pen(rec_none).unwrap();

    let err_inline = load_or_hydrate_directory(&store, &empty_kc, &fix.state, None, &fix.sk_owner)
        .await
        .err()
        .expect("missing directory with Layer-0 inline directory present must fail closed");
    assert!(
        err_inline
            .to_string()
            .contains("directory unavailable; refusing to overwrite existing directory"),
        "unexpected error: {err_inline}"
    );

    cancel.cancel();
    let _ = srv_task.await;
}
