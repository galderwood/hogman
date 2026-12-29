use std::collections::BTreeMap;
use std::net::Ipv4Addr;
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
    PROTOCOL_VERSION, ShareDefinition, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
    compute_key_commit, derive_pen_transport_key, encrypt_directory, sign_device_pop, wrap_gmk,
};

use crate::mock_registry::MockRegistry;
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
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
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
    assert!(
        err_equiv
            .to_string()
            .contains("must not refer to the same path")
    );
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
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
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
    assert!(
        std::fs::symlink_metadata(&key_symlink)
            .unwrap()
            .file_type()
            .is_symlink()
    );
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
    assert!(
        std::fs::symlink_metadata(&cfg_symlink)
            .unwrap()
            .file_type()
            .is_symlink()
    );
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
    assert!(
        err_parent.to_string().contains("symlink"),
        "got: {err_parent}"
    );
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
            host_pubkey: fix.sk_host_transport.public_key(),
            grant_id: None,
        },
    );
    let cbor_v1 =
        SignedDirectorySnapshot::sign(&fix.sk_owner, fix.group_id, 1, 1, 1, &fix.gmk, &snap_v1)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();

    let mut snap_v3 = snap_v1.clone();
    snap_v3.shares.insert(
        "fresh--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "fresh".to_owned(),
            display_name: "Fresh".to_owned(),
            host_pubkey: fix.sk_host_transport.public_key(),
            grant_id: None,
        },
    );
    let cbor_v3 =
        SignedDirectorySnapshot::sign(&fix.sk_owner, fix.group_id, 1, 1, 3, &fix.gmk, &snap_v3)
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
    let err =
        load_or_hydrate_directory(&store, &keychain, &fix.state, Some(&client), &fix.sk_owner)
            .await
            .expect_err("dir_seq=1 < pinned 2 must fail closed");
    assert!(
        err.to_string().contains("directory rollback detected"),
        "expected rollback error, got: {err}"
    );

    // Registry serving dir_seq=3 >= pinned 2 succeeds and reports hydrated dir_seq=3!
    serve_seq.store(3, Ordering::SeqCst);
    let hydrated =
        load_or_hydrate_directory(&store, &keychain, &fix.state, Some(&client), &fix.sk_owner)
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
    let registry = MockRegistry::start().await;
    let registry_url = registry.public_url().clone();

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let mut fix = build_active_host_pen_fixture(&mut store, &keychain, registry_url.clone());

    let client = RegistryClient::new(registry_url, true).unwrap();
    let genesis_entry = fix.state.entry(1).unwrap().clone();
    client
        .create_pen(&fix.sk_owner, &genesis_entry, &[], None)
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
    let inline_dir = decrypt_latest_directory(&post_state, &new_gmk)
        .expect("decrypt inline RevokeDevice dir")
        .expect("inline RevokeDevice dir present");
    assert!(
        inline_dir.shares.contains_key("app--myfarm"),
        "RevokeDeviceOp embedded directory must preserve published shares"
    );
    assert!(!inline_dir.members.contains_key(&member_pk));

    registry.shutdown().await;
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
    assert!(
        !listed
            .iter()
            .any(|s| s.fqdn.contains("evil.com") || s.url.contains("evil.com"))
    );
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
async fn b_l2_load_or_hydrate_directory_fails_closed_on_404_and_filters_revoked_hosts_on_prev_epoch()
 {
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
                let resp =
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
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

    let err =
        load_or_hydrate_directory(&store, &keychain, &fix.state, Some(&client), &fix.sk_owner)
            .await
            .expect_err("404 with missing local directory and directory_seq > 0 must fail closed");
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
            host_pubkey: active_host_pk,
            grant_id: None,
        },
    );
    prev_dir.shares.insert(
        "revoked--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "revoked".to_owned(),
            display_name: "Revoked Host Share".to_owned(),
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
        .expect_err("missing directory with Layer-0 inline directory present must fail closed");
    assert!(
        err_inline
            .to_string()
            .contains("directory unavailable; refusing to overwrite existing directory"),
        "unexpected error: {err_inline}"
    );

    cancel.cancel();
    let _ = srv_task.await;
}

#[tokio::test]
async fn l4_rogue_registry_cannot_override_owner_signed_relay_urls_or_inject_pinned_hint() {
    use super::{publish_directory, sync_pen_once};

    let work = TempDirGuard::new("l4-rogue-relay");
    // Rogue registry advertises an attacker-controlled relay URL in unsigned metadata!
    let rogue_registry =
        MockRegistry::start_with_relays(vec!["https://evil-relay.example".to_owned()]).await;
    let rogue_url = rogue_registry.public_url().clone();

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let fix = build_active_host_pen_fixture(&mut store, &keychain, rogue_url.clone());

    // Register Genesis on the rogue registry so sync can fetch entries & directory.
    let client = RegistryClient::new(rogue_url, true).unwrap();
    let genesis = fix.state.entry(1).unwrap().clone();
    client
        .create_pen(&fix.sk_owner, &genesis, &[], None)
        .await
        .expect("register genesis");

    // Owner pins authoritative HTTPS relay URLs in PenClientRecord & publishes owner-signed DirectorySnapshot.
    let r1 = Url::parse("https://relay-a.hogman.example").unwrap();
    let r2 = Url::parse("https://relay-b.hogman.example").unwrap();
    store
        .mutate_pen_atomic(&fix.group_id, |rec| {
            rec.allowed_relay_urls = vec![r1.clone(), r2.clone()];
            rec.owner_signed_relay_urls = vec![r1.clone(), r2.clone()];
            Ok(())
        })
        .unwrap();

    let mut snap = store
        .get_pen(&fix.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    snap.allowed_relay_urls = vec![
        "https://relay-a.hogman.example".to_owned(),
        "https://relay-b.hogman.example".to_owned(),
    ];
    publish_directory(&mut store, &keychain, "myfarm", snap, false, true)
        .await
        .expect("publish owner-signed directory with allowed_relay_urls");

    // Sync against the rogue registry returning `allowed_relay_urls = ["https://evil-relay.example"]`
    // and `pinned_relay_url = "https://evil-relay.example"` -> MUST IGNORE unsigned rogue relay!
    let outcome = sync_pen_once(&mut store, &keychain, "myfarm", None, false, true)
        .await
        .expect("sync succeeds while ignoring rogue unsigned relays");
    assert_eq!(
        outcome.allowed_relay_urls,
        vec![
            "https://relay-a.hogman.example".to_owned(),
            "https://relay-b.hogman.example".to_owned(),
        ],
        "SyncPenOutcome MUST report owner-signed relays, never rogue unsigned registry relays"
    );
    let saved = store.get_pen(&fix.group_id).unwrap();
    assert_eq!(saved.allowed_relay_urls, vec![r1.clone(), r2.clone()]);
    assert_eq!(saved.owner_signed_relay_urls, vec![r1, r2]);
    assert!(
        !saved
            .allowed_relay_urls
            .iter()
            .any(|u| u.as_str().contains("evil-relay.example")),
        "rogue registry relay URL MUST NEVER enter PenClientRecord.allowed_relay_urls"
    );

    // Also verify prioritizing a registry `pinned_relay_url` ONLY when it is ALREADY inside
    // the owner-signed relay set!
    let mut relays_for_hint = vec![
        Url::parse("https://relay-a.hogman.example").unwrap(),
        Url::parse("https://relay-b.hogman.example").unwrap(),
    ];
    super::apply_pinned_relay_hint(&mut relays_for_hint, "https://evil-relay.example");
    assert_eq!(
        relays_for_hint[0].as_str().trim_end_matches('/'),
        "https://relay-a.hogman.example",
        "untrusted pinned_relay_url hint outside owner-signed set must be ignored"
    );
    super::apply_pinned_relay_hint(&mut relays_for_hint, "https://relay-b.hogman.example");
    assert_eq!(
        relays_for_hint[0].as_str().trim_end_matches('/'),
        "https://relay-b.hogman.example",
        "pinned_relay_url hint inside owner-signed set should be prioritized"
    );
}

#[tokio::test]
async fn r3_ops2_and_m1_init_signs_pen_slug_binding_freshness_and_writes_and_refreshes_hostd_config()
 {
    use clap::Parser;
    use hogman_dag::{RotateOwnerOp, sign_acme_owner_rotate};

    use crate::cli::{Cli, run_cli};
    use crate::state::open_device_keychains;

    use super::{
        refresh_hostd_config_pen_slug_binding, sign_rotate_owner_cutover_artifacts,
        sign_rotate_recovery_freshness, unix_now_secs,
    };

    let work = TempDirGuard::new("r3-ops2-m1");
    let state_dir = work.path().join("state");
    let hostd_cfg_path = work.path().join("hostd.json");
    let hostd_key_path = work.path().join("hostd.key");

    // 1. `hogman init` signs PenSlugBinding (R3-ops-2), embeds allowed_relay_urls (L4),
    //    and mints a 90-day recovery-signed FreshnessAttestation (M1)!
    let cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "init",
        "--pen",
        "myfarm",
        "--handle",
        "alice",
        "--device-name",
        "alice-srv",
        "--relay",
        "https://relay-owner.hogman.example",
        "--server",
        "--offline",
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(cli).await.expect("hogman init --offline succeeds");

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let rec = store.find_by_slug("myfarm").unwrap().clone();
    let state = store
        .load_pen_authority_log(&rec.group_id)
        .unwrap()
        .expect("authority log saved on init");

    // Verify R3-ops-2 PenSlugBinding on record AND inside DirectorySnapshot (both cached and Genesis inline).
    let binding = rec
        .pen_slug_binding
        .as_ref()
        .expect("hogman init must sign and store PenSlugBinding");
    assert_eq!(binding.group_id, rec.group_id);
    assert_eq!(binding.owner_epoch, 1);
    assert_eq!(binding.pen_slug, "myfarm");
    state
        .verify_pen_slug_binding(binding)
        .expect("init PenSlugBinding must verify against Layer-0 AuthorityState");

    let dir = rec.directory.as_ref().expect("directory present");
    assert_eq!(dir.pen_slug_binding.as_ref(), Some(binding));
    assert_eq!(
        dir.allowed_relay_urls,
        vec!["https://relay-owner.hogman.example".to_owned()]
    );
    assert_eq!(
        rec.owner_signed_relay_urls,
        vec![Url::parse("https://relay-owner.hogman.example").unwrap()]
    );
    assert!(rec.prefix_chain_hash.is_some());

    // Verify M1 FreshnessAttestation minted on init.
    let att = rec
        .freshness_attestation
        .as_ref()
        .expect("hogman init must mint and store FreshnessAttestation");
    assert_eq!(att.group_id, rec.group_id);
    assert_eq!(att.owner_epoch, 1);
    assert_eq!(att.recovery_epoch, 1);
    assert_eq!(att.head_seq, 1);
    state
        .verify_freshness_attestation(att, unix_now_secs())
        .expect("init FreshnessAttestation must verify against Layer-0 AuthorityState");

    // 2. `init_hostd_config` embeds verified `pen_slug_binding` into `hostd.json` and parses cleanly
    //    under `hogman_hostd::HostdConfig`!
    init_hostd_config(
        &mut store,
        &keychain,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: hostd_cfg_path.clone(),
            key_out_path: hostd_key_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: false,
            force: false,
        },
    )
    .expect("init_hostd_config succeeds");

    let cfg_bytes = std::fs::read(&hostd_cfg_path).unwrap();
    let parsed_hostd: hogman_hostd::config::HostdConfig = serde_json::from_slice(&cfg_bytes)
        .expect("hostd.json with pen_slug_binding must parse cleanly as hogman_hostd::HostdConfig");
    assert_eq!(parsed_hostd.pen_slug_binding.as_ref(), Some(binding));

    // 3. Simulate RotateOwner (owner_epoch 1 -> 2) with sign_rotate_owner_cutover_artifacts +
    //    refresh_hostd_config_pen_slug_binding and verify hostd.json updates cleanly to epoch 2!
    let owner1 = Ed25519SecretKey::generate().unwrap();
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let (gid_r, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let dev = Ed25519SecretKey::generate().unwrap();
    let kem = HybridKemKeyPair::generate().unwrap();
    let ek = kem.public_key().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    let genesis_r = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid_r,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner1.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: ek.clone(),
            initial_device_pop: sign_device_pop(&dev, &gid_r, &ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk1, &ek, &gid_r, 1, 1, &dev.public_key()).unwrap(),
            recovery_wrap: wrap_gmk(&gmk1, &rb.ek_recovery, &gid_r, 1, 1, &rb.pk_recovery).unwrap(),
            key_commit: compute_key_commit(&gid_r, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &gid_r,
                1,
                1,
                1,
                &owner1.public_key(),
                &DirectorySnapshot {
                    pen_name: "Rot Pen".to_owned(),
                    pen_slug: "rotpen".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                gid_r,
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
    .sign(&owner1)
    .unwrap();
    let mut rot_state = AuthorityState::from_genesis(genesis_r).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid_r,
        seq: 2,
        prev_hash: rot_state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rb.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&gid_r, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rb.ek_recovery, &gid_r, 2, 2, &rb.pk_recovery).unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &gid_r,
                2,
                2,
                2,
                &owner2.public_key(),
                &DirectorySnapshot {
                    pen_name: "Rot Pen".to_owned(),
                    pen_slug: "rotpen".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rb.sk_recovery,
                &gid_r,
                2,
                &owner2.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rb.sk_recovery,
                gid_r,
                2,
                1,
                1,
                *rot_state.head_hash().as_bytes(),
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
    .sign(&rb.sk_recovery)
    .unwrap();
    rot_state.apply_entry(rot_entry, None).unwrap();

    let now = unix_now_secs();
    let (att2, binding2) =
        sign_rotate_owner_cutover_artifacts(&rb.sk_recovery, &owner2, &rot_state, "rotpen", now)
            .expect("rotate-owner cutover artifacts must sign and self-verify");
    assert_eq!(att2.owner_epoch, 2);
    assert_eq!(binding2.owner_epoch, 2);
    let att_rec = sign_rotate_recovery_freshness(&rb.sk_recovery, &rot_state, now)
        .expect("rotate-recovery freshness helper must verify");
    assert_eq!(att_rec.owner_epoch, 2);

    // Verify refresh_hostd_config_pen_slug_binding updates hostd.json cleanly for matching group_id
    // and never downgrades owner_epoch.
    let rot_cfg_path = work.path().join("rot-hostd.json");
    let binding1 = hogman_dag::sign_pen_slug_binding(&owner1, gid_r, 1, "rotpen").unwrap();
    std::fs::write(
        &rot_cfg_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "group_id": gid_r.to_hex(),
            "pen_slug_binding": binding1,
        }))
        .unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // CC-10: hostd.json with unsafe mode (0644) MUST fail closed before setting 0600!
        std::fs::set_permissions(&rot_cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            refresh_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, &binding2).is_err(),
            "0644 hostd.json must be rejected fail-closed"
        );
        std::fs::set_permissions(&rot_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(
        refresh_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, &binding2).unwrap(),
        "newer epoch pen_slug_binding must update hostd.json"
    );
    let updated_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rot_cfg_path).unwrap()).unwrap();
    assert_eq!(updated_json["pen_slug_binding"]["owner_epoch"], 2);
    assert!(
        !refresh_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, &binding1).unwrap(),
        "older epoch pen_slug_binding must NOT downgrade hostd.json"
    );

    // C5: strip_stale_hostd_config_pen_slug_binding strips stale epoch-1 binding when
    // owner_epoch advances without a current-epoch binding, while leaving current-epoch
    // or other-pen configs untouched.
    use super::strip_stale_hostd_config_pen_slug_binding;
    assert!(
        !strip_stale_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, 2).unwrap(),
        "current epoch-2 pen_slug_binding must NOT be stripped"
    );
    assert!(
        strip_stale_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, 3).unwrap(),
        "stale epoch-2 pen_slug_binding MUST be stripped when active_owner_epoch=3"
    );
    let stripped_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rot_cfg_path).unwrap()).unwrap();
    assert!(
        stripped_json.get("pen_slug_binding").is_none(),
        "pen_slug_binding key must be removed cleanly from hostd.json"
    );
    assert!(
        !strip_stale_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, 3).unwrap(),
        "second strip call when already absent returns Ok(false)"
    );
}

#[tokio::test]
async fn b3_b4_no_relay_laundering_strict_validation_and_set_relays_lifecycle() {
    use super::{collect_directory_relay_urls, set_pen_relays, sync_pen_once};
    use crate::cli::{Cli, run_cli};
    use crate::state::open_device_keychains;
    use clap::Parser;

    // 1. B4 (D-56): collect_directory_relay_urls strictly rejects >8, invalid URLs, and duplicates.
    let nine_relays: Vec<Url> = (1..=9)
        .map(|i| Url::parse(&format!("https://relay-{i}.hogman.example")).unwrap())
        .collect();
    let too_many_err = collect_directory_relay_urls(&nine_relays)
        .expect_err("more than 8 relay URLs must fail closed (zero silent truncation)");
    assert!(
        too_many_err.to_string().contains("maximum"),
        "{too_many_err}"
    );

    let invalid_http = vec![Url::parse("http://127.0.0.1:3340").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_http).is_err(),
        "plaintext/IP relay URL must fail closed (zero silent drop)"
    );
    let invalid_ip_https = vec![Url::parse("https://127.0.0.1:3340").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_ip_https).is_err(),
        "raw IP https relay URL must fail closed"
    );
    let invalid_query = vec![Url::parse("https://relay.hogman.example/?foo=bar").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_query).is_err(),
        "relay URL with query string must fail closed"
    );
    let dup_case_slash = vec![
        Url::parse("https://relay-a.hogman.example/").unwrap(),
        Url::parse("https://RELAY-A.hogman.example").unwrap(),
    ];
    let dup_err = collect_directory_relay_urls(&dup_case_slash)
        .expect_err("case/trailing-slash duplicate relay URLs must fail closed");
    assert!(dup_err.to_string().contains("duplicate"), "{dup_err}");

    let eight_relays: Vec<Url> = (1..=8)
        .map(|i| Url::parse(&format!("https://relay-{i}.hogman.example/")).unwrap())
        .collect();
    let collected = collect_directory_relay_urls(&eight_relays).expect("8 valid relays pass");
    assert_eq!(collected.len(), 8);
    assert_eq!(collected[0], "https://relay-1.hogman.example");

    // 2. B3: Default `hogman init` (no --relay) against a registry advertising an unsigned relay
    //    followed by directory publishes (`add_share`, `publish_directory`, `kick_device`) MUST
    //    keep `DirectorySnapshot.allowed_relay_urls == []` and NEVER launder unsigned registry relays!
    let work = TempDirGuard::new("b3-b4-relays");
    let state_dir = work.path().join("state");
    let mock_reg =
        MockRegistry::start_with_relays(vec!["https://unsigned-registry-relay.example".to_owned()])
            .await;
    let reg_url = mock_reg.public_url().clone();

    let init_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "cleanfarm",
        "--handle",
        "alice",
        "--device-name",
        "alice-srv",
        "--registry",
        reg_url.as_str(),
        "--server",
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(init_cli)
        .await
        .expect("default init without --relay succeeds");

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let rec = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(
        rec.owner_signed_relay_urls.is_empty(),
        "default init without --relay must NOT populate owner_signed_relay_urls"
    );
    assert_eq!(
        rec.allowed_relay_urls,
        vec![Url::parse("https://unsigned-registry-relay.example").unwrap()],
        "unsigned registry relay stays active/advisory only"
    );
    assert!(
        rec.directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty(),
        "Genesis directory must NOT embed unsigned registry relays"
    );

    // Subsequent directory publish (`add_share`) MUST publish `allowed_relay_urls == []` (zero laundering!).
    add_share(
        &mut store,
        &keychain,
        "cleanfarm",
        "docs",
        &rec.device_pubkey.to_hex(),
        Some("Docs".to_owned()),
        None,
        false,
        true,
    )
    .await
    .expect("add_share succeeds");
    let rec_after_share = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(
        rec_after_share.owner_signed_relay_urls.is_empty(),
        "add_share must NOT launder unsigned registry relay into owner_signed_relay_urls"
    );
    assert!(
        rec_after_share
            .directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty(),
        "DirectorySnapshot published by add_share must have allowed_relay_urls == []"
    );

    // 3. `hogman pen set-relays` validates, signs, and publishes explicit HTTPS relays, and rejects >8 or invalid URLs!
    assert!(
        set_pen_relays(
            &mut store,
            &keychain,
            "cleanfarm",
            &nine_relays,
            false,
            true
        )
        .await
        .is_err(),
        "set_pen_relays with >8 relays must return explicit error"
    );
    assert!(
        set_pen_relays(
            &mut store,
            &keychain,
            "cleanfarm",
            &invalid_http,
            false,
            true
        )
        .await
        .is_err(),
        "set_pen_relays with invalid http relay must return explicit error"
    );

    let set_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "pen",
        "set-relays",
        "cleanfarm",
        "--relay",
        "https://relay-one.hogman.example/",
        "--relay",
        "https://relay-two.hogman.example",
    ])
    .unwrap();
    run_cli(set_cli)
        .await
        .expect("hogman pen set-relays succeeds");

    store.reload().unwrap();
    let rec_signed = store.find_by_slug("cleanfarm").unwrap().clone();
    assert_eq!(
        rec_signed.owner_signed_relay_urls,
        vec![
            Url::parse("https://relay-one.hogman.example").unwrap(),
            Url::parse("https://relay-two.hogman.example").unwrap(),
        ]
    );
    assert_eq!(
        rec_signed.directory.as_ref().unwrap().allowed_relay_urls,
        vec![
            "https://relay-one.hogman.example".to_owned(),
            "https://relay-two.hogman.example".to_owned(),
        ]
    );

    // `hogman pen relays` succeeds cleanly (human and JSON).
    let show_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "pen",
        "relays",
        "cleanfarm",
        "--json",
    ])
    .unwrap();
    run_cli(show_cli)
        .await
        .expect("hogman pen relays --json succeeds");

    // Syncing ignores the unsigned registry relay while owner-signed relays are set.
    let sync_signed = sync_pen_once(&mut store, &keychain, "cleanfarm", None, false, true)
        .await
        .expect("sync with owner-signed relays succeeds");
    assert_eq!(
        sync_signed.allowed_relay_urls,
        vec![
            "https://relay-one.hogman.example".to_owned(),
            "https://relay-two.hogman.example".to_owned(),
        ]
    );

    // `hogman pen set-relays --clear` clears owner_signed_relay_urls and publishes [].
    let clear_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "pen",
        "set-relays",
        "cleanfarm",
        "--clear",
    ])
    .unwrap();
    run_cli(clear_cli)
        .await
        .expect("hogman pen set-relays --clear succeeds");
    store.reload().unwrap();
    let rec_cleared = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(rec_cleared.owner_signed_relay_urls.is_empty());
    assert!(
        rec_cleared
            .directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty()
    );
}

#[tokio::test]
async fn cutover_4487_clear_relays_after_owner_epoch_change_clears_retired_pins_on_sync() {
    use hogman_dag::{
        AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
        RotateOwnerOp, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
        compute_key_commit, derive_pen_transport_key, encrypt_directory, sign_acme_owner_rotate,
        sign_device_pop, sign_epoch_freshness_attestation, sign_genesis_freshness_attestation,
        sign_pen_slug_binding, wrap_gmk,
    };

    use super::{
        load_or_init_master_seed, set_pen_relays, store_device_hybrid_kem, store_pen_gmk,
        sync_pen_once, unix_now_secs,
    };
    use crate::registry_client::WrapUpload;
    use crate::state::{KeySyncPolicy, KeychainSlot, KeychainStore, open_device_keychains};

    let work = TempDirGuard::new("cutover-4487-epoch-clear");
    let owner_dir = work.path().join("owner");
    let client_a_dir = work.path().join("client-clear");
    let client_b_dir = work.path().join("client-replace");
    let registry =
        MockRegistry::start_with_relays(vec!["https://fallback-relay.hogman.example".to_owned()])
            .await;
    let reg_url = registry.public_url().clone();
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();

    let owner1 = Ed25519SecretKey::generate().unwrap();
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let now = unix_now_secs();

    // Provision founding client device A (will sync across epoch 1 -> 2 when epoch-2 owner runs --clear).
    let kc_a = open_device_keychains(&client_a_dir).unwrap();
    let seed_a = load_or_init_master_seed(&kc_a).unwrap();
    let sk_a = derive_pen_transport_key(&seed_a, &gid);
    let kem_a = HybridKemKeyPair::generate().unwrap();
    let ek_a = kem_a.public_key().unwrap();
    store_device_hybrid_kem(&kc_a, gid, &kem_a).unwrap();

    let gmk1 = Gmk::generate().unwrap();
    let epoch1_relays = vec![Url::parse("https://epoch1-relay.hogman.example").unwrap()];
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner1.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: sk_a.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: ek_a.clone(),
            initial_device_pop: sign_device_pop(&sk_a, &gid, &ek_a).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(&gmk1, &ek_a, &gid, 1, 1, &sk_a.public_key()).unwrap(),
            recovery_wrap: wrap_gmk(&gmk1, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery).unwrap(),
            key_commit: compute_key_commit(&gid, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &gid,
                1,
                1,
                1,
                &owner1.public_key(),
                &DirectorySnapshot {
                    pen_name: "Clear Epoch Pen".to_owned(),
                    pen_slug: "clearpen".to_owned(),
                    pen_slug_binding: Some(
                        sign_pen_slug_binding(&owner1, gid, 1, "clearpen").unwrap(),
                    ),
                    allowed_relay_urls: vec!["https://epoch1-relay.hogman.example".to_owned()],
                    ..Default::default()
                },
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                gid,
                now - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&owner1)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    reg_client
        .create_pen(&owner1, &genesis, &[], None)
        .await
        .expect("register genesis");

    // Epoch-1 owner explicitly sets relays R at dir_seq=1.
    let ep1_dir = SignedDirectorySnapshot::sign(
        &owner1,
        gid,
        1,
        1,
        1,
        &gmk1,
        &DirectorySnapshot {
            pen_name: "Clear Epoch Pen".to_owned(),
            pen_slug: "clearpen".to_owned(),
            pen_slug_binding: Some(sign_pen_slug_binding(&owner1, gid, 1, "clearpen").unwrap()),
            allowed_relay_urls: vec!["https://epoch1-relay.hogman.example".to_owned()],
            ..Default::default()
        },
    )
    .unwrap();
    reg_client
        .put_directory(&gid, &owner1, &ep1_dir.to_canonical_cbor().unwrap())
        .await
        .expect("put epoch-1 signed directory");

    // Persist client A synced at epoch 1 with owner_signed_relay_urls = [epoch1-relay].
    let mut store_a = ClientStore::open(client_a_dir.clone()).unwrap();
    let mut rec_a = PenClientRecord::new_active(
        gid,
        state.genesis_hash(),
        "clearpen".to_owned(),
        "p.hogpen.network".to_owned(),
        sk_a.public_key(),
        owner1.public_key(),
        rb.pk_recovery,
        1,
        1,
        1,
        1,
        state.head_hash(),
        reg_url.clone(),
        epoch1_relays.clone(),
        None,
    );
    rec_a.owner_signed_relay_urls = epoch1_relays.clone();
    rec_a.directory_seq = 1;
    store_a.upsert_pen(rec_a).unwrap();

    // RotateOwner (epoch 1 -> epoch 2) with gmk2 and wrap for client A.
    let gmk2 = Gmk::generate().unwrap();
    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rb.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&gid, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rb.ek_recovery, &gid, 2, 2, &rb.pk_recovery).unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &gid,
                2,
                2,
                2,
                &owner2.public_key(),
                &DirectorySnapshot {
                    pen_name: "Clear Epoch Pen".to_owned(),
                    pen_slug: "clearpen".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(&rb.sk_recovery, &gid, 2, &owner2.public_key()),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rb.sk_recovery,
                gid,
                2,
                1,
                1,
                *state.head_hash().as_bytes(),
                now - 30,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rb.sk_recovery)
    .unwrap();
    state.apply_entry(rot_entry.clone(), None).unwrap();
    let wrap_a_ep2 = wrap_gmk(&gmk2, &ek_a, &gid, 2, 2, &sk_a.public_key()).unwrap();
    reg_client
        .append_entry(
            &rb.sk_recovery,
            &gid,
            &rot_entry,
            None,
            &[WrapUpload::from_wrapped_gmk(2, 2, &sk_a.public_key(), &wrap_a_ep2).unwrap()],
        )
        .await
        .expect("append RotateOwner(2)");

    // Epoch-2 owner runs `set_pen_relays(..., &[], ...)` (`--clear`), publishing `[]` at epoch 2 dir_seq=1.
    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&owner_dir).unwrap();
    owner_kc
        .store_secret(
            &KeychainSlot::owner_key(gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            owner2.as_bytes(),
        )
        .unwrap();
    store_pen_gmk(&owner_kc, gid, &gmk2).unwrap();
    let mut owner_rec = PenClientRecord::new_active(
        gid,
        state.genesis_hash(),
        "clearpen".to_owned(),
        "p.hogpen.network".to_owned(),
        sk_a.public_key(),
        owner1.public_key(),
        rb.pk_recovery,
        2,
        1,
        2,
        2,
        state.head_hash(),
        reg_url.clone(),
        epoch1_relays.clone(),
        None,
    );
    owner_rec.pk_owner = owner2.public_key();
    owner_rec.owner_signed_relay_urls = epoch1_relays.clone();
    owner_store.upsert_pen(owner_rec).unwrap();
    owner_store.save_pen_authority_log(&state).unwrap();

    let clear_out = set_pen_relays(&mut owner_store, &owner_kc, "clearpen", &[], false, true)
        .await
        .expect("epoch-2 owner --clear publishes empty relay list");
    assert_eq!(clear_out.owner_epoch, 2);
    assert_eq!(clear_out.dir_seq, 1);
    assert!(clear_out.owner_signed_relay_urls.is_empty());

    // Client A (still on epoch 1 with retired owner_signed_relay_urls = R) syncs directly across
    // epoch 1 -> epoch 2 and MUST clear owner_signed_relay_urls cleanly and adopt fallback relays!
    let synced_a = sync_pen_once(&mut store_a, &kc_a, "clearpen", None, false, true)
        .await
        .expect("client syncing across epoch 1 -> 2 succeeds");
    assert_eq!(synced_a.owner_epoch, 2);
    assert_eq!(synced_a.directory_seq, 1);
    assert_eq!(
        synced_a.allowed_relay_urls,
        vec!["https://fallback-relay.hogman.example".to_owned()]
    );
    let rec_a_after = store_a.get_pen(&gid).unwrap();
    assert!(
        rec_a_after.owner_signed_relay_urls.is_empty(),
        "epoch-2 owner --clear MUST clear retired epoch-1 owner_signed_relay_urls on epoch 1 -> 2 sync"
    );
    assert_eq!(
        rec_a_after.allowed_relay_urls,
        vec![Url::parse("https://fallback-relay.hogman.example").unwrap()]
    );

    // Also verify replacing with non-empty epoch-2 relays on an epoch 1 -> 2 jump.
    let epoch2_relays = vec![Url::parse("https://epoch2-relay.hogman.example").unwrap()];
    set_pen_relays(
        &mut owner_store,
        &owner_kc,
        "clearpen",
        &epoch2_relays,
        false,
        true,
    )
    .await
    .expect("epoch-2 owner publishes new relays");

    // Seed client B on epoch 1 sharing client A's enrolled keys, then sync directly to epoch 2.
    let mut store_b = ClientStore::open(client_b_dir.clone()).unwrap();
    let mut rec_b = PenClientRecord::new_active(
        gid,
        state.genesis_hash(),
        "clearpen".to_owned(),
        "p.hogpen.network".to_owned(),
        sk_a.public_key(),
        owner1.public_key(),
        rb.pk_recovery,
        1,
        1,
        1,
        1,
        genesis.entry_hash().unwrap(),
        reg_url,
        epoch1_relays.clone(),
        None,
    );
    rec_b.owner_signed_relay_urls = epoch1_relays;
    rec_b.directory_seq = 1;
    store_b.upsert_pen(rec_b).unwrap();

    let synced_b = sync_pen_once(&mut store_b, &kc_a, "clearpen", None, false, true)
        .await
        .expect("client B syncing epoch 1 -> 2 replaces retired relays with epoch-2 relays");
    assert_eq!(
        synced_b.allowed_relay_urls,
        vec!["https://epoch2-relay.hogman.example".to_owned()]
    );
    assert_eq!(
        store_b.get_pen(&gid).unwrap().owner_signed_relay_urls,
        epoch2_relays
    );

    registry.shutdown().await;
}

#[test]
fn hostd_default_acme_ns1_helpers_distinguish_prod_https_and_http_registries() {
    use super::{
        DEFAULT_ACME_NS1_URL, default_acme_ns1_for_auto_init, default_acme_ns1_for_init_config,
    };

    let default_reg = Url::parse(crate::cli::DEFAULT_REGISTRY_URL).unwrap();
    let custom_https = Url::parse("https://registry.custom.example").unwrap();
    let local_http = Url::parse("http://127.0.0.1:8080").unwrap();
    let want_acme = format!("{DEFAULT_ACME_NS1_URL}/");

    // `hogman hostd init-config`: defaults to channel ACME for any HTTPS registry unless
    // `--allow-insecure-http` is active or registry is `http://`.
    assert_eq!(
        default_acme_ns1_for_init_config(&default_reg, false)
            .as_ref()
            .map(Url::as_str),
        Some(want_acme.as_str())
    );
    assert_eq!(
        default_acme_ns1_for_init_config(&custom_https, false)
            .as_ref()
            .map(Url::as_str),
        Some(want_acme.as_str())
    );
    assert_eq!(default_acme_ns1_for_init_config(&default_reg, true), None);
    assert_eq!(default_acme_ns1_for_init_config(&local_http, true), None);
    assert_eq!(default_acme_ns1_for_init_config(&local_http, false), None);

    // Auto-init during server approval sync: uses default ACME ONLY for the build's default registry.
    assert_eq!(
        default_acme_ns1_for_auto_init(&default_reg, false),
        Some(Url::parse(DEFAULT_ACME_NS1_URL).unwrap())
    );
    assert_eq!(default_acme_ns1_for_auto_init(&custom_https, false), None);
    assert_eq!(default_acme_ns1_for_auto_init(&default_reg, true), None);
    assert_eq!(default_acme_ns1_for_auto_init(&local_http, true), None);
}

#[tokio::test]
async fn server_approval_sync_auto_initializes_hostd_config_once_for_hosts_only() {
    use crate::cli::{Cli, run_cli};
    use crate::mock_registry::MockRegistry;
    use crate::ops::{
        load_or_init_master_seed, load_owner_secret_key, load_verified_pen_gmk,
        store_device_hybrid_kem, sync_pen_once,
    };
    use crate::registry_client::RegistryClient;
    use crate::state::open_device_keychains;
    use clap::Parser;
    use hogman_dag::{
        AddDeviceOp, CanonicalCbor, GrantId, HybridKemKeyPair, IssueCertGrantOp, LogOp,
        MemberProfile, PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry,
        derive_pen_transport_key, sign_acme_root_grant, sign_device_pop, wrap_gmk,
    };

    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-auto-init-hostd-{}", hex::encode(rnd)));
    let owner_dir = work.join("owner");
    let server_dir = work.join("server");
    let client_dir = work.join("client");

    // 1. Owner initializes a pen.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            owner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "init",
            "--pen",
            "autohost",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("owner init succeeds");

    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&owner_dir).unwrap();

    // 2. Enroll a SERVER (`is_host=true`) and a PERSONAL client device directly via Layer-0 `AddDevice`.
    let mut enroll_direct =
        async |dir: &std::path::Path, handle: &str, device_name: &str, is_host: bool| {
            std::fs::create_dir_all(dir).unwrap();
            let owner_rec = owner_store.find_by_slug("autohost").unwrap().clone();
            let sk_owner = load_owner_secret_key(&owner_kc, owner_rec.group_id).unwrap();
            let mut state = owner_store
                .load_pen_authority_log(&owner_rec.group_id)
                .unwrap()
                .unwrap();
            let gmk = load_verified_pen_gmk(&owner_kc, &state).unwrap();
            let kc = open_device_keychains(dir).unwrap();
            let seed = load_or_init_master_seed(&kc).unwrap();
            let sk_dev = derive_pen_transport_key(&seed, &owner_rec.group_id);
            let kem = HybridKemKeyPair::generate().unwrap();
            store_device_hybrid_kem(&kc, owner_rec.group_id, &kem).unwrap();
            let ek = kem.public_key().unwrap();
            let pop = sign_device_pop(&sk_dev, &owner_rec.group_id, &ek).unwrap();
            let wrap = wrap_gmk(
                &gmk,
                &ek,
                &owner_rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &sk_dev.public_key(),
            )
            .unwrap();
            let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
            let add = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: owner_rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(hogman_dag::WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk_dev.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek,
                    device_pop: pop,
                    is_host,
                    device_wrap: wrap,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(add.clone(), None).unwrap();
            reg_client
                .append_entry(&sk_owner, &owner_rec.group_id, &add, None, &[])
                .await
                .unwrap();
            if is_host {
                let grant_id = GrantId::generate().unwrap();
                let expires_at_unix = super::unix_now_secs() + 90 * 86_400;
                let ns1_grant_sig = sign_acme_root_grant(
                    &sk_owner,
                    &owner_rec.group_id,
                    state.owner_epoch(),
                    &grant_id,
                    &sk_dev.public_key(),
                    expires_at_unix,
                );
                let grant = UnsignedLogEntry {
                    protocol_version: PROTOCOL_VERSION,
                    group_id: owner_rec.group_id,
                    seq: state.head_seq() + 1,
                    prev_hash: state.head_hash(),
                    owner_epoch: state.owner_epoch(),
                    recovery_epoch: state.recovery_epoch(),
                    author: sk_owner.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: None,
                    op: LogOp::IssueCertGrant(IssueCertGrantOp {
                        grant_id,
                        host_pubkey: sk_dev.public_key(),
                        expires_at_unix,
                        ns1_grant_sig,
                    }),
                }
                .sign(&sk_owner)
                .unwrap();
                state.apply_entry(grant.clone(), None).unwrap();
                reg_client
                    .append_entry(&sk_owner, &owner_rec.group_id, &grant, None, &[])
                    .await
                    .unwrap();
            }
            let mut dir_snap = owner_rec.directory.clone().unwrap();
            let member_id = if dir_snap.uses_phase_b_identity() {
                let norm = hogman_dag::normalize_member_handle(handle).ok();
                dir_snap
                    .members
                    .values()
                    .find_map(|p| {
                        (norm.is_some()
                            && hogman_dag::normalize_member_handle(&p.handle).ok() == norm)
                            .then_some(p.member_id)
                            .flatten()
                    })
                    .or_else(|| Some(crate::ops::generate_unique_member_id(&dir_snap).unwrap()))
            } else {
                None
            };
            dir_snap.members.insert(
                sk_dev.public_key(),
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: device_name.to_owned(),
                    member_id,
                },
            );
            let dir_seq = owner_rec.directory_seq + 1;
            let signed_dir = SignedDirectorySnapshot::sign(
                &sk_owner,
                owner_rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                dir_seq,
                &gmk,
                &dir_snap,
            )
            .unwrap();
            reg_client
                .put_directory(
                    &owner_rec.group_id,
                    &sk_owner,
                    &signed_dir.to_canonical_cbor().unwrap(),
                )
                .await
                .unwrap();
            let mut st = ClientStore::open(dir.to_path_buf()).unwrap();
            let mut pin = crate::state::PenClientRecord::new_joined_pin(
                owner_rec.group_id,
                owner_rec.genesis_hash,
                sk_owner.public_key(),
                sk_dev.public_key(),
            );
            pin.registry_url = reg_url.clone();
            pin.pen_slug = "autohost".to_owned();
            pin.pen_apex = owner_rec.pen_apex.clone();
            pin.is_host = is_host;
            st.upsert_pen(pin).unwrap();
            // Update owner_store cache for subsequent enrollments.
            owner_store.save_pen_authority_log(&state).unwrap();
            owner_store
                .mutate_pen_atomic(&owner_rec.group_id, |r| {
                    r.record_verified_authority_head(&state);
                    r.directory = Some(dir_snap);
                    r.directory_seq = dir_seq;
                    Ok(())
                })
                .unwrap();
        };
    enroll_direct(&server_dir, "nas", "nas-srv", true).await;
    enroll_direct(&client_dir, "bob", "bob-dev", false).await;

    // 3. Personal client sync MUST NOT auto-create hostd.json or hostd.key.
    let mut cli_store = ClientStore::open(client_dir.clone()).unwrap();
    let cli_kc = open_device_keychains(&client_dir).unwrap();
    let cli_out = sync_pen_once(&mut cli_store, &cli_kc, "autohost", None, false, true)
        .await
        .expect("client sync succeeds");
    assert!(cli_out.gmk_unwrap_ok);
    assert!(!client_dir.join("hostd.json").exists());
    assert!(!client_dir.join("hostd.key").exists());

    // 4. Server sync after approval MUST NOT auto-create plaintext workstation hostd.json or
    //    hostd.key (unified daemon embeds hosting per-pen from memory without writing hostd.key).
    let mut srv_store = ClientStore::open(server_dir.clone()).unwrap();
    let srv_kc = open_device_keychains(&server_dir).unwrap();
    let srv_out = sync_pen_once(&mut srv_store, &srv_kc, "autohost", None, false, true)
        .await
        .expect("server sync succeeds");
    assert!(srv_out.gmk_unwrap_ok);
    assert!(!server_dir.join("hostd.json").exists());
    assert!(!server_dir.join("hostd.key").exists());
    assert!(
        srv_store.find_by_slug("autohost").unwrap().is_host,
        "server record must still reflect verified is_host=true"
    );
    assert!(
        srv_store
            .find_by_slug("autohost")
            .unwrap()
            .hostd_config_path
            .is_none()
    );

    // 5. Subsequent server sync also keeps workstation free of hostd.json/hostd.key.
    let _srv_out2 = sync_pen_once(&mut srv_store, &srv_kc, "autohost", None, false, true)
        .await
        .expect("second server sync succeeds");
    assert!(!server_dir.join("hostd.json").exists());
    assert!(!server_dir.join("hostd.key").exists());

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn cli1_sync_authority_state_from_registry_persists_log_alongside_client_state_pins() {
    use super::sync_authority_state_from_registry;

    let work = TempDirGuard::new("cli1-sync-persists-log");
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let keychain = InMemoryKeychain::new();
    let fix = build_active_host_pen_fixture(&mut store, &keychain, reg_url.clone());

    // Push Genesis (seq=1) to registry and persist local state at seq=1.
    let client = RegistryClient::new(reg_url.clone(), true).unwrap();
    let genesis = fix.state.entry(1).unwrap().clone();
    client
        .create_pen(&fix.sk_owner, &genesis, &[], None)
        .await
        .expect("create pen on mock registry");
    store
        .save_pen_authority_log(&fix.state)
        .expect("save seq=1 log");
    assert_eq!(
        store
            .load_pen_authority_log_readonly(&fix.group_id)
            .unwrap()
            .unwrap()
            .head_seq(),
        1
    );

    // Append seq=2 (AddDevice for Bob) directly on the registry so local store is behind at seq=1.
    let bob_sk = Ed25519SecretKey::generate().unwrap();
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    let bob_ek = bob_kem.public_key().unwrap();
    let bob_wrap = wrap_gmk(&fix.gmk, &bob_ek, &fix.group_id, 1, 1, &bob_sk.public_key()).unwrap();
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fix.group_id,
        seq: 2,
        prev_hash: fix.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fix.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(hogman_dag::AddDeviceOp {
            device_pubkey: bob_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek,
            device_pop: sign_device_pop(&bob_sk, &fix.group_id, &bob_kem.public_key().unwrap())
                .unwrap(),
            is_host: false,
            device_wrap: bob_wrap,
        })),
    }
    .sign(&fix.sk_owner)
    .unwrap();
    client
        .append_entry(&fix.sk_owner, &fix.group_id, &add_bob, None, &[])
        .await
        .expect("append seq=2 AddDevice");

    // Calling sync_authority_state_from_registry advances from seq=1 -> seq=2 AND MUST persist
    // logs/<group_id>.json atomically alongside client_state.json pins!
    let (synced_state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &fix.sk_owner, &fix.group_id)
            .await
            .expect("sync_authority_state_from_registry advances to seq=2");
    assert_eq!(synced_state.head_seq(), 2);
    assert_eq!(store.get_pen(&fix.group_id).unwrap().head_seq, 2);

    // Subsequent load_pen_authority_log AND load_pen_authority_log_readonly MUST succeed with
    // head_seq == 2 (never self-bricking with a rollback error!).
    let loaded_rw = store
        .load_pen_authority_log(&fix.group_id)
        .expect("load_pen_authority_log must succeed after sync_authority_state_from_registry")
        .expect("authority log must exist on disk");
    assert_eq!(loaded_rw.head_seq(), 2);
    let loaded_ro = store
        .load_pen_authority_log_readonly(&fix.group_id)
        .expect("load_pen_authority_log_readonly must succeed")
        .expect("authority log must exist on disk");
    assert_eq!(loaded_ro.head_seq(), 2);

    // Freshly reopened ClientStore from disk must also see head_seq == 2 cleanly.
    let reopened = ClientStore::open(work.path().join("state")).unwrap();
    let reopened_ro = reopened
        .load_pen_authority_log_readonly(&fix.group_id)
        .expect("reopened readonly load must succeed")
        .expect("authority log present");
    assert_eq!(reopened_ro.head_seq(), 2);

    registry.shutdown().await;
}

struct ShareAssignE2eFixture {
    _work: TempDirGuard,
    registry: MockRegistry,
    reg_url: Url,
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    owner_store: ClientStore,
    owner_kc: InMemoryKeychain,
    client_store: ClientStore,
    client_kc: InMemoryKeychain,
    state: AuthorityState,
    dir: DirectorySnapshot,
    gmk: Gmk,
    now: i64,
}

impl ShareAssignE2eFixture {
    async fn setup(tag: &str) -> Self {
        let work = TempDirGuard::new(tag);
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();
        let mut owner_store = ClientStore::open(work.path().join("owner")).unwrap();
        let owner_kc = InMemoryKeychain::new();
        let mut fix = build_active_host_pen_fixture(&mut owner_store, &owner_kc, reg_url.clone());

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        let genesis = fix.state.entry(1).unwrap().clone();
        client
            .create_pen(&fix.sk_owner, &genesis, &[], None)
            .await
            .expect("create pen on mock registry");
        owner_store.save_pen_authority_log(&fix.state).unwrap();

        let dir = owner_store
            .get_pen(&fix.group_id)
            .unwrap()
            .directory
            .clone()
            .unwrap();
        let now = crate::ops::unix_now_secs();

        // Enroll a non-Owner member client device that syncs from the registry.
        let mut client_store = ClientStore::open(work.path().join("client")).unwrap();
        let client_kc = InMemoryKeychain::new();
        let client_seed = load_or_init_master_seed(&client_kc).unwrap();
        let client_sk = derive_pen_transport_key(&client_seed, &fix.group_id);
        let client_pk = client_sk.public_key();
        let client_kem = HybridKemKeyPair::generate().unwrap();
        let client_ek = client_kem.public_key().unwrap();
        store_device_hybrid_kem(&client_kc, fix.group_id, &client_kem).unwrap();
        let client_wrap = wrap_gmk(&fix.gmk, &client_ek, &fix.group_id, 1, 1, &client_pk).unwrap();
        let add_client = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fix.group_id,
            seq: fix.state.head_seq() + 1,
            prev_hash: fix.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fix.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: client_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: client_ek,
                device_pop: sign_device_pop(
                    &client_sk,
                    &fix.group_id,
                    &client_kem.public_key().unwrap(),
                )
                .unwrap(),
                is_host: false,
                device_wrap: client_wrap,
            })),
        }
        .sign(&fix.sk_owner)
        .unwrap();
        fix.state.apply_entry(add_client.clone(), None).unwrap();
        client
            .append_entry(&fix.sk_owner, &fix.group_id, &add_client, None, &[])
            .await
            .unwrap();

        let mut dir = dir;
        dir.members.insert(
            client_pk,
            MemberProfile {
                handle: "viewer".to_owned(),
                device_name: "viewer-laptop".to_owned(),
                member_id: None,
            },
        );

        let mut client_rec = PenClientRecord::new_joined_pin(
            fix.group_id,
            fix.state.genesis_hash(),
            fix.sk_owner.public_key(),
            client_pk,
        );
        client_rec.registry_url = reg_url.clone();
        client_store.upsert_pen(client_rec).unwrap();

        Self {
            _work: work,
            registry,
            reg_url,
            group_id: fix.group_id,
            sk_owner: fix.sk_owner,
            owner_store,
            owner_kc,
            client_store,
            client_kc,
            state: fix.state,
            dir,
            gmk: fix.gmk,
            now,
        }
    }

    async fn enroll_device(
        &mut self,
        handle: &str,
        device_name: &str,
        is_host: bool,
        with_cert_grant: bool,
    ) -> Ed25519SecretKey {
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kem = HybridKemKeyPair::generate().unwrap();
        let ek = kem.public_key().unwrap();
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &pk,
        )
        .unwrap();
        let add = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek.clone(),
                device_pop: sign_device_pop(&sk, &self.group_id, &ek).unwrap(),
                is_host,
                device_wrap: wrap,
            })),
        }
        .sign(&self.sk_owner)
        .unwrap();
        self.state.apply_entry(add.clone(), None).unwrap();
        client
            .append_entry(&self.sk_owner, &self.group_id, &add, None, &[])
            .await
            .unwrap();

        if with_cert_grant {
            let grant_id = hogman_dag::GrantId::generate().unwrap();
            let exp = self.now + 90 * 86_400;
            let grant = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: self.state.head_seq() + 1,
                prev_hash: self.state.head_hash(),
                owner_epoch: self.state.owner_epoch(),
                recovery_epoch: self.state.recovery_epoch(),
                author: self.sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(hogman_dag::IssueCertGrantOp {
                    grant_id,
                    host_pubkey: pk,
                    expires_at_unix: exp,
                    ns1_grant_sig: hogman_dag::sign_acme_root_grant(
                        &self.sk_owner,
                        &self.group_id,
                        self.state.owner_epoch(),
                        &grant_id,
                        &pk,
                        exp,
                    ),
                }),
            }
            .sign(&self.sk_owner)
            .unwrap();
            self.state.apply_entry(grant.clone(), None).unwrap();
            client
                .append_entry(&self.sk_owner, &self.group_id, &grant, None, &[])
                .await
                .unwrap();
        }

        self.dir.members.insert(
            pk,
            MemberProfile {
                handle: handle.to_owned(),
                device_name: device_name.to_owned(),
                member_id: None,
            },
        );
        self.owner_store
            .save_pen_authority_log(&self.state)
            .unwrap();
        sk
    }

    async fn publish_current_directory(&mut self) {
        super::publish_directory(
            &mut self.owner_store,
            &self.owner_kc,
            "myfarm",
            self.dir.clone(),
            false,
            true,
        )
        .await
        .expect("publish current directory");
    }

    async fn advertise_host_share(
        &self,
        host_sk: &Ed25519SecretKey,
        gmk: &Gmk,
        gmk_epoch: u64,
        shares_seq: u64,
        slug: &str,
    ) {
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let signed = hogman_dag::encrypt_and_sign_host_shares(
            gmk,
            host_sk,
            &hogman_dag::HostSharesPayload {
                group_id: self.group_id,
                host_pubkey: host_sk.public_key(),
                gmk_epoch,
                shares_seq,
                shares: vec![hogman_dag::HostShareEntry {
                    slug: slug.to_owned(),
                    kind: hogman_dag::HostShareKind::Web,
                    display_name: Some(slug.to_owned()),
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                }],
            },
        )
        .unwrap();
        client
            .put_host_shares(host_sk, &self.group_id, &signed)
            .await
            .unwrap();
    }

    async fn sync_client(&mut self) -> anyhow::Result<super::SyncPenOutcome> {
        super::sync_pen_once(
            &mut self.client_store,
            &self.client_kc,
            &self.group_id.to_hex(),
            None,
            false,
            true,
        )
        .await
    }
}

#[tokio::test]
async fn i155_revoked_host_orphans_pin_owner_assign_rebinds_and_non_assigned_host_ignored() {
    let mut fx = ShareAssignE2eFixture::setup("i155-orphan-assign").await;

    // Enroll Host A, Host C (lower AddDevice seq than B!), and Host B — all active servers with grants.
    let host_a = fx.enroll_device("alice", "host-a-box", true, true).await;
    let host_c = fx.enroll_device("carol", "host-c-box", true, true).await;
    let host_b = fx.enroll_device("bob", "host-b-box", true, true).await;
    fx.publish_current_directory().await;

    // 1. Host A advertises `plex` in gmk_epoch=1 -> client syncs and TOFU-pins `plex` -> Host A.
    fx.advertise_host_share(&host_a, &fx.gmk, 1, 1, "plex")
        .await;
    fx.sync_client().await.unwrap();
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap().clone();
        let st = fx
            .client_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            rec.pinned_share_hosts.get("plex"),
            Some(&host_a.public_key())
        );
        assert!(rec.orphaned_share_slugs.is_empty());
        let routes = super::resolve_effective_pen_shares(&st, &rec, fx.now);
        let r = routes.iter().find(|r| r.share_slug == "plex").unwrap();
        assert_eq!(r.host_pubkey, host_a.public_key());
    }

    // Revoke Host A (`RevokeDevice` rotates gmk_epoch 1 -> 2), then active Host B advertises `plex`!
    let kicked = kick_device(
        &mut fx.owner_store,
        &fx.owner_kc,
        "myfarm",
        &host_a.public_key().to_hex(),
        true,
    )
    .await
    .unwrap();
    assert_eq!(kicked.gmk_epoch, 2);
    let gmk2 = load_pen_gmk(&fx.owner_kc, fx.group_id).unwrap().unwrap();
    fx.advertise_host_share(&host_b, &gmk2, 2, 1, "plex").await;

    // Client syncs -> `plex` MUST remain unresolved and marked orphaned (NOT hijacked by Host B!).
    fx.sync_client().await.unwrap();
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap().clone();
        let st = fx
            .client_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        assert!(
            rec.orphaned_share_slugs.contains("plex"),
            "revoked Host A's slug must be marked orphaned"
        );
        assert!(
            !rec.pinned_share_hosts.contains_key("plex"),
            "orphaned slug must not be pinned to Host B via TOFU"
        );
        let routes = super::resolve_effective_pen_shares(&st, &rec, fx.now);
        assert!(
            routes.iter().all(|r| r.share_slug != "plex"),
            "orphaned slug must remain unresolved before Owner assignment"
        );
    }

    // 2. Owner runs `share assign` binding `plex` -> Host B (resolving by device name `host-b-box`).
    let assigned = super::assign_share(
        &mut fx.owner_store,
        &fx.owner_kc,
        "myfarm",
        "plex",
        "host-b-box",
        Some("Family Plex".to_owned()),
        false,
        true,
    )
    .await
    .expect("Owner share assign must succeed");
    assert_eq!(assigned.host_pubkey, host_b.public_key());
    assert!(assigned.registry_synced);
    assert!(assigned.has_active_cert_grant);

    // Client syncs -> `plex` leaves `orphaned_share_slugs`, pins to Host B, and resolves to Host B!
    fx.sync_client().await.unwrap();
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap().clone();
        let st = fx
            .client_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        assert!(!rec.orphaned_share_slugs.contains("plex"));
        assert_eq!(
            rec.pinned_share_hosts.get("plex"),
            Some(&host_b.public_key())
        );
        let routes = super::resolve_effective_pen_shares(&st, &rec, fx.now);
        let r = routes
            .iter()
            .find(|r| r.share_slug == "plex")
            .expect("Owner-assigned plex must resolve");
        assert_eq!(r.host_pubkey, host_b.public_key());
        assert!(r.from_owner_directory);
        assert_eq!(r.display_name, "Family Plex");
    }

    // 3. Active non-assigned Host C (even with lower AddDevice seq!) advertises `plex` -> ignored!
    fx.advertise_host_share(&host_c, &gmk2, 2, 1, "plex").await;
    fx.sync_client().await.unwrap();
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap().clone();
        let st = fx
            .client_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            rec.pinned_share_hosts.get("plex"),
            Some(&host_b.public_key())
        );
        let routes = super::resolve_effective_pen_shares(&st, &rec, fx.now);
        let r = routes
            .iter()
            .find(|r| r.share_slug == "plex")
            .expect("plex must still route strictly to Host B");
        assert_eq!(r.host_pubkey, host_b.public_key());
        assert_ne!(r.host_pubkey, host_c.public_key());
    }

    fx.registry.shutdown().await;
}

#[tokio::test]
async fn i155_non_owner_and_stale_epoch_assignments_rejected_without_changing_pins() {
    let mut fx = ShareAssignE2eFixture::setup("i155-reject-forged").await;

    let host_a = fx.enroll_device("alice", "host-a-box", true, true).await;
    let host_b = fx.enroll_device("bob", "host-b-box", true, true).await;
    let host_c = fx.enroll_device("carol", "host-c-box", true, true).await;
    fx.publish_current_directory().await;

    // Pin `plex` to Host A, then revoke Host A so `plex` becomes orphaned at (owner_epoch=1, gmk_epoch=2).
    fx.advertise_host_share(&host_a, &fx.gmk, 1, 1, "plex")
        .await;
    fx.sync_client().await.unwrap();

    kick_device(
        &mut fx.owner_store,
        &fx.owner_kc,
        "myfarm",
        &host_a.public_key().to_hex(),
        true,
    )
    .await
    .unwrap();
    let gmk2 = load_pen_gmk(&fx.owner_kc, fx.group_id).unwrap().unwrap();
    fx.sync_client().await.unwrap();
    assert!(
        fx.client_store
            .get_pen(&fx.group_id)
            .unwrap()
            .orphaned_share_slugs
            .contains("plex")
    );

    // 4a. Non-Owner device calling `assign_share` (missing sk_owner AND wrong sk_owner) -> rejected!
    let err_no_owner = super::assign_share(
        &mut fx.client_store,
        &fx.client_kc,
        "myfarm",
        "plex",
        "host-b-box",
        None,
        false,
        true,
    )
    .await
    .expect_err("non-Owner without sk_owner must be rejected");
    assert!(
        err_no_owner.to_string().contains("owner key"),
        "unexpected error: {err_no_owner}"
    );

    let fake_owner_kc = InMemoryKeychain::new();
    super::store_owner_secret_key(&fake_owner_kc, fx.group_id, &host_c).unwrap();
    store_pen_gmk(&fake_owner_kc, fx.group_id, &gmk2).unwrap();
    let err_wrong_owner = super::assign_share(
        &mut fx.client_store,
        &fake_owner_kc,
        "myfarm",
        "plex",
        "host-b-box",
        None,
        true,
        true,
    )
    .await
    .expect_err("non-Owner forged sk_owner must be rejected");
    assert!(
        err_wrong_owner.to_string().contains("owner-only"),
        "unexpected error: {err_wrong_owner}"
    );

    // Helper directory assigning `plex` -> Host C.
    let mut forged_dir = fx.dir.clone();
    forged_dir.members.remove(&host_a.public_key());
    forged_dir.shares.insert(
        "plex--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "plex".to_owned(),
            display_name: "Hijacked Plex".to_owned(),
            host_pubkey: host_c.public_key(),
            grant_id: None,
        },
    );

    // 4b. Rogue registry serves SignedDirectorySnapshot signed by non-Owner (`host_c`) -> rejected!
    let non_owner_signed =
        SignedDirectorySnapshot::sign(&host_c, fx.group_id, 1, 2, 1, &gmk2, &forged_dir).unwrap();
    fx.registry.set_faults(crate::mock_registry::MockFaults {
        directory_raw_body: Some(non_owner_signed.to_canonical_cbor().unwrap()),
        ..Default::default()
    });
    let err_sync_non_owner = fx
        .sync_client()
        .await
        .expect_err("client sync must reject non-Owner SignedDirectorySnapshot");
    assert!(
        !err_sync_non_owner.to_string().is_empty(),
        "must fail closed"
    );
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap();
        assert!(rec.orphaned_share_slugs.contains("plex"));
        assert!(!rec.pinned_share_hosts.contains_key("plex"));
    }

    // 4c. Rogue registry serves real Owner-signed snapshot at STALE gmk_epoch=1 (current=2) -> rejected!
    let stale_gmk_signed =
        SignedDirectorySnapshot::sign(&fx.sk_owner, fx.group_id, 1, 1, 9, &fx.gmk, &forged_dir)
            .unwrap();
    fx.registry.set_faults(crate::mock_registry::MockFaults {
        directory_raw_body: Some(stale_gmk_signed.to_canonical_cbor().unwrap()),
        ..Default::default()
    });
    let err_sync_stale_gmk = fx
        .sync_client()
        .await
        .expect_err("client sync must reject stale gmk_epoch SignedDirectorySnapshot");
    assert!(
        err_sync_stale_gmk.to_string().contains("gmk_epoch"),
        "unexpected error: {err_sync_stale_gmk}"
    );
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap();
        assert!(rec.orphaned_share_slugs.contains("plex"));
        assert!(!rec.pinned_share_hosts.contains_key("plex"));
    }

    // 4d. Rogue registry serves real Owner-signed snapshot at STALE owner_epoch=0 (current=1) -> rejected!
    let stale_owner_ep_signed =
        SignedDirectorySnapshot::sign(&fx.sk_owner, fx.group_id, 0, 2, 9, &gmk2, &forged_dir)
            .unwrap();
    fx.registry.set_faults(crate::mock_registry::MockFaults {
        directory_raw_body: Some(stale_owner_ep_signed.to_canonical_cbor().unwrap()),
        ..Default::default()
    });
    let err_sync_stale_owner = fx
        .sync_client()
        .await
        .expect_err("client sync must reject stale owner_epoch SignedDirectorySnapshot");
    assert!(
        err_sync_stale_owner.to_string().contains("owner_epoch"),
        "unexpected error: {err_sync_stale_owner}"
    );
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap();
        assert!(rec.orphaned_share_slugs.contains("plex"));
        assert!(!rec.pinned_share_hosts.contains_key("plex"));
    }

    // Clear fault, perform valid Owner assign -> Host B, then confirm forged snapshot ALSO cannot
    // overwrite an existing valid Owner assignment!
    fx.registry.set_faults(Default::default());
    super::assign_share(
        &mut fx.owner_store,
        &fx.owner_kc,
        "myfarm",
        "plex",
        &host_b.public_key().to_hex(),
        None,
        false,
        true,
    )
    .await
    .unwrap();
    fx.sync_client().await.unwrap();
    assert_eq!(
        fx.client_store
            .get_pen(&fx.group_id)
            .unwrap()
            .pinned_share_hosts
            .get("plex"),
        Some(&host_b.public_key())
    );

    fx.registry.set_faults(crate::mock_registry::MockFaults {
        directory_raw_body: Some(non_owner_signed.to_canonical_cbor().unwrap()),
        ..Default::default()
    });
    let _ = fx
        .sync_client()
        .await
        .expect_err("forged non-Owner directory must not overwrite valid Host B pin");
    assert_eq!(
        fx.client_store
            .get_pen(&fx.group_id)
            .unwrap()
            .pinned_share_hosts
            .get("plex"),
        Some(&host_b.public_key())
    );

    fx.registry.shutdown().await;
}

#[tokio::test]
async fn i155_active_host_pin_survives_gmk_rotation_while_kicked_host_pin_becomes_orphaned() {
    let mut fx = ShareAssignE2eFixture::setup("i155-gmk-survive").await;

    let host_a = fx.enroll_device("alice", "host-a-box", true, true).await;
    let host_b = fx.enroll_device("bob", "host-b-box", true, true).await;
    let host_c = fx.enroll_device("carol", "host-c-box", true, true).await;
    let unrelated = fx.enroll_device("dave", "dave-laptop", false, false).await;
    fx.publish_current_directory().await;

    // Host A advertises `plex`, Host B advertises `wiki` in gmk_epoch=1.
    fx.advertise_host_share(&host_a, &fx.gmk, 1, 1, "plex")
        .await;
    fx.advertise_host_share(&host_b, &fx.gmk, 1, 1, "wiki")
        .await;
    fx.sync_client().await.unwrap();
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap();
        assert_eq!(
            rec.pinned_share_hosts.get("plex"),
            Some(&host_a.public_key())
        );
        assert_eq!(
            rec.pinned_share_hosts.get("wiki"),
            Some(&host_b.public_key())
        );
        assert!(rec.orphaned_share_slugs.is_empty());
    }

    // 1. Kick UNRELATED device (`dave-laptop`) -> GMK rotates 1 -> 2.
    //    Opportunistic Host C advertises `plex` in gmk_epoch=2 BEFORE Host A republishes!
    let k1 = kick_device(
        &mut fx.owner_store,
        &fx.owner_kc,
        "myfarm",
        &unrelated.public_key().to_hex(),
        true,
    )
    .await
    .unwrap();
    assert_eq!(k1.gmk_epoch, 2);
    let gmk2 = load_pen_gmk(&fx.owner_kc, fx.group_id).unwrap().unwrap();
    fx.advertise_host_share(&host_c, &gmk2, 2, 1, "plex").await;

    fx.sync_client().await.unwrap();
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap().clone();
        let st = fx
            .client_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            rec.pinned_share_hosts.get("plex"),
            Some(&host_a.public_key()),
            "pin to still-active Host A MUST survive GMK rotation"
        );
        assert_eq!(
            rec.pinned_share_hosts.get("wiki"),
            Some(&host_b.public_key()),
            "pin to still-active Host B MUST survive GMK rotation"
        );
        assert!(rec.orphaned_share_slugs.is_empty());
        let routes = super::resolve_effective_pen_shares(&st, &rec, fx.now);
        assert!(
            routes.iter().all(|r| r.share_slug != "plex"),
            "Host C MUST NOT hijack Host A's pinned slug across GMK rotation"
        );
    }

    // 2. Now kick Host A -> GMK rotates 2 -> 3.
    //    Host B (still active) republishes `wiki`; Host C advertises `plex`.
    let k2 = kick_device(
        &mut fx.owner_store,
        &fx.owner_kc,
        "myfarm",
        &host_a.public_key().to_hex(),
        true,
    )
    .await
    .unwrap();
    assert_eq!(k2.gmk_epoch, 3);
    let gmk3 = load_pen_gmk(&fx.owner_kc, fx.group_id).unwrap().unwrap();
    fx.advertise_host_share(&host_b, &gmk3, 3, 1, "wiki").await;
    fx.advertise_host_share(&host_c, &gmk3, 3, 1, "plex").await;

    fx.sync_client().await.unwrap();
    {
        let rec = fx.client_store.get_pen(&fx.group_id).unwrap().clone();
        let st = fx
            .client_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            rec.pinned_share_hosts.get("wiki"),
            Some(&host_b.public_key()),
            "pin to still-active Host B MUST survive kicking Host A"
        );
        assert!(!rec.orphaned_share_slugs.contains("wiki"));
        assert!(
            !rec.pinned_share_hosts.contains_key("plex"),
            "pin to kicked Host A must be removed"
        );
        assert!(
            rec.orphaned_share_slugs.contains("plex"),
            "slug of kicked Host A must become orphaned"
        );

        let routes = super::resolve_effective_pen_shares(&st, &rec, fx.now);
        let wiki = routes
            .iter()
            .find(|r| r.share_slug == "wiki")
            .expect("wiki must still resolve to Host B");
        assert_eq!(wiki.host_pubkey, host_b.public_key());
        assert!(
            routes.iter().all(|r| r.share_slug != "plex"),
            "orphaned plex must remain unresolved despite Host C advertising it"
        );
    }

    fx.registry.shutdown().await;
}

#[tokio::test]
async fn decrypt_latest_directory_surfaces_canonical_cbor_upgrade_error_and_preserves_aead_fallback() {
    use ciborium::Value;
    use hogman_dag::cbor::{
        CborMapBuilder, cbor_bytes, cbor_text, encode_canonical_value_int_keys_owned,
    };
    use hogman_dag::{
        EncryptedDirectory, RotateOwnerOp, compute_key_commit, encrypt_directory_bytes,
        sign_acme_owner_rotate, sign_epoch_freshness_attestation,
        sign_genesis_freshness_attestation,
    };

    let now = crate::ops::unix_now_secs();
    let sk_owner_v1 = Ed25519SecretKey::generate().unwrap();
    let sk_owner_v2 = Ed25519SecretKey::generate().unwrap();
    let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner_v1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let sk_dev = Ed25519SecretKey::generate().unwrap();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let dev_pop = sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap();

    let gmk1 = Gmk::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let dev_wrap1 = wrap_gmk(&gmk1, &dev_ek, &group_id, 1, 1, &sk_dev.public_key()).unwrap();
    let rec_wrap1 = wrap_gmk(&gmk1, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery).unwrap();

    let mut dir_v1 = DirectorySnapshot {
        pen_name: "Test Pen".to_owned(),
        pen_slug: "testpen".to_owned(),
        ..Default::default()
    };
    dir_v1.members.insert(
        sk_dev.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: None,
        },
    );
    let enc_dir_v1 =
        encrypt_directory(&gmk1, &group_id, 1, 1, 1, &sk_owner_v1.public_key(), &dir_v1).unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner_v1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(dev_wrap1.wrap_alg),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: sk_owner_v1.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: sk_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek.clone(),
            initial_device_pop: dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: dev_wrap1,
            recovery_wrap: rec_wrap1,
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
            directory: enc_dir_v1,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                group_id,
                now - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner_v1)
    .unwrap();
    let base_state = AuthorityState::from_genesis(genesis).unwrap();

    // Helper: build a RotateOwner entry (author = pk_recovery, alt_author = pk_owner_v2) carrying
    // `enc_dir_v2` encrypted with AAD author = `pk_owner_v2` (NOT `pk_recovery`!).
    let build_rotated_state = |enc_dir_v2: EncryptedDirectory| {
        let mut st = base_state.clone();
        let rec_wrap2 = wrap_gmk(&gmk2, &rb.ek_recovery, &group_id, 2, 2, &rb.pk_recovery).unwrap();
        let rot = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: st.head_hash(),
            owner_epoch: 2,
            recovery_epoch: 1,
            author: rb.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(rec_wrap2.wrap_alg),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: 2,
                pk_owner_new: sk_owner_v2.public_key(),
                pk_owner_new_alg: SigAlg::Ed25519,
                revoked_device_pubkeys: std::collections::BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
                recovery_wrap: rec_wrap2,
                directory: enc_dir_v2,
                ns1_rotate_sig: sign_acme_owner_rotate(
                    &rb.sk_recovery,
                    &group_id,
                    2,
                    &sk_owner_v2.public_key(),
                ),
                freshness_attestation: sign_epoch_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    2,
                    1,
                    1,
                    *st.head_hash().as_bytes(),
                    now - 30,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&rb.sk_recovery)
        .unwrap();
        st.apply_entry(rot, None).unwrap();
        st
    };

    // 1. AEAD failure (DagError::Crypto) under primary author (`pk_recovery`) MUST fall back
    //    cleanly to `alt_author` (`pk_owner_v2`) and return `Ok(Some(dir_v2))`!
    let mut dir_v2 = dir_v1.clone();
    dir_v2.pen_name = "Rotated Pen".to_owned();
    let enc_alt_valid =
        encrypt_directory(&gmk2, &group_id, 2, 2, 2, &sk_owner_v2.public_key(), &dir_v2).unwrap();
    let st_valid = build_rotated_state(enc_alt_valid);
    let decrypted = decrypt_latest_directory(&st_valid, &gmk2)
        .expect("AEAD mismatch on primary author must fall back cleanly to alt_author")
        .expect("alt_author directory must decrypt");
    assert_eq!(decrypted, dir_v2);

    // 2. CanonicalCbor failure (unknown future key 99) after valid AEAD decryption under
    //    `alt_author` MUST propagate as `NEWER_FORMAT_UPGRADE_MSG` instead of returning `Ok(None)`!
    let mut future_map = CborMapBuilder::new();
    future_map
        .insert(0, cbor_text("Future Pen"))
        .insert(1, cbor_text("testpen"))
        .insert(2, Value::Array(vec![]))
        .insert(4, Value::Array(vec![]))
        .insert(99, cbor_bytes(b"future-field".as_slice()));
    let future_cbor = encode_canonical_value_int_keys_owned(future_map.build()).unwrap();
    let enc_alt_future = encrypt_directory_bytes(
        &gmk2,
        &group_id,
        2,
        2,
        2,
        &sk_owner_v2.public_key(),
        &future_cbor,
    )
    .unwrap();
    let st_future = build_rotated_state(enc_alt_future);
    let err = decrypt_latest_directory(&st_future, &gmk2)
        .expect_err("CanonicalCbor decode failure must NOT be swallowed as Ok(None)");
    assert!(
        err.to_string().contains(super::sync::NEWER_FORMAT_UPGRADE_MSG),
        "expected upgrade hint in error, got: {err:#}"
    );

    // 3. Wrong GMK (pure AEAD failure under BOTH primary and alt_author) still returns `Ok(None)`.
    let wrong_gmk = Gmk::generate().unwrap();
    assert!(
        decrypt_latest_directory(&st_valid, &wrong_gmk)
            .expect("pure AEAD mismatch must not masquerade as upgrade error")
            .is_none()
    );

    // 4. Out-of-log SignedDirectorySnapshot with future CBOR key 99 surfaces `NEWER_FORMAT_UPGRADE_MSG`
    //    through `load_or_hydrate_directory`.
    let dir_dir = TempDirGuard::new("dir-hydrate-upgrade");
    let registry = MockRegistry::start().await;
    let registry_url = registry.public_url().clone();
    let mut store = ClientStore::open(dir_dir.path().to_path_buf()).unwrap();
    let kc = crate::state::open_device_keychains(dir_dir.path()).unwrap();
    let fix = build_active_host_pen_fixture(&mut store, &kc, registry_url.clone());
    let client = RegistryClient::new(registry_url, true).unwrap();
    client
        .create_pen(&fix.sk_owner, fix.state.entry(1).unwrap(), &[], None)
        .await
        .unwrap();

    let enc_out_of_log_future = encrypt_directory_bytes(
        &fix.gmk,
        &fix.group_id,
        1,
        1,
        2,
        &fix.sk_owner.public_key(),
        &future_cbor,
    )
    .unwrap();
    let body = hogman_dag::DirectorySnapshotBody {
        group_id: fix.group_id,
        owner_epoch: 1,
        gmk_epoch: 1,
        dir_seq: 2,
        author: fix.sk_owner.public_key(),
        directory: enc_out_of_log_future,
    };
    let body_cbor = body.to_canonical_cbor().unwrap();
    let mut msg = Vec::with_capacity(
        hogman_dag::DIRECTORY_SNAPSHOT_SIGNING_CONTEXT.len() + body_cbor.len(),
    );
    msg.extend_from_slice(hogman_dag::DIRECTORY_SNAPSHOT_SIGNING_CONTEXT);
    msg.extend_from_slice(&body_cbor);
    let signed_future = SignedDirectorySnapshot {
        body,
        signature: fix.sk_owner.sign(&msg),
    };
    client
        .put_directory(
            &fix.group_id,
            &fix.sk_owner,
            &signed_future.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    let local_state = store
        .load_pen_authority_log(&fix.group_id)
        .unwrap()
        .unwrap();
    let hydrate_err = super::load_or_hydrate_directory(
        &store,
        &kc,
        &local_state,
        Some(&client),
        &fix.sk_owner,
    )
    .await
    .expect_err("load_or_hydrate_directory must fail closed on unknown future CBOR key");
    assert!(
        hydrate_err
            .to_string()
            .contains(super::sync::NEWER_FORMAT_UPGRADE_MSG),
        "expected upgrade hint from load_or_hydrate_directory, got: {hydrate_err:#}"
    );

    registry.shutdown().await;
}
