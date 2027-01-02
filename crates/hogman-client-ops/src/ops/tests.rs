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
    ClientStore, HotKeychainStore, KeySyncPolicy, OwnerKeySlot, OwnerKeyVaultStore, PenClientRecord,
};
use hogman_test_support::{InMemoryHotKeychain, InMemoryOwnerVault};

use super::directory::load_or_hydrate_directory;
use super::{
    add_share, decrypt_latest_directory, kick_device, list_shares, load_or_init_master_seed,
    load_pen_gmk, store_device_hybrid_kem, store_pen_gmk,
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
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    registry_url: Url,
) -> PenFixture {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let master_seed = load_or_init_master_seed(hot).unwrap();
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

    owner
        .store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_owner.as_bytes(),
        )
        .unwrap();
    store_device_hybrid_kem(hot, group_id, &dev_kem).unwrap();
    store_pen_gmk(hot, group_id, &gmk).unwrap();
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

#[tokio::test]
async fn load_or_hydrate_directory_rejects_directory_seq_rollback() {
    let work = TempDirGuard::new("dir-rollback");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let registry_url = Url::parse(&format!("http://{addr}")).unwrap();

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let fix = build_active_host_pen_fixture(&mut store, &hot, &owner, registry_url.clone());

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
        load_or_hydrate_directory(&store, &hot, &fix.state, Some(&client), &fix.sk_owner)
            .await
            .expect_err("dir_seq=1 < pinned 2 must fail closed");
    assert!(
        err.to_string().contains("directory rollback detected"),
        "expected rollback error, got: {err}"
    );

    // Registry serving dir_seq=3 >= pinned 2 succeeds and reports hydrated dir_seq=3!
    serve_seq.store(3, Ordering::SeqCst);
    let hydrated =
        load_or_hydrate_directory(&store, &hot, &fix.state, Some(&client), &fix.sk_owner)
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
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let mut fix = build_active_host_pen_fixture(&mut store, &hot, &owner, registry_url.clone());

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
        &hot,
        &owner,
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
    let kicked = kick_device(&mut store, &hot, &owner, "myfarm", &member_pk.to_hex(), true)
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
    let new_gmk = load_pen_gmk(&hot, fix.group_id)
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
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let fix = build_active_host_pen_fixture(
        &mut store,
        &hot,
        &owner,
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
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let fix = build_active_host_pen_fixture(
        &mut store,
        &hot,
        &owner,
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
            &hot,
            &owner,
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
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let fix = build_active_host_pen_fixture(&mut store, &hot, &owner, registry_url.clone());
    let client = RegistryClient::new(registry_url, true).unwrap();

    // Case 1: GET /directory returns 404, local rec.directory is None, rec.directory_seq == 2
    // in the current epoch -> MUST fail closed (never roll back to Genesis or empty snapshot).
    let mut rec = store.get_pen(&fix.group_id).unwrap().clone();
    rec.directory = None;
    rec.directory_seq = 2;
    store.upsert_pen(rec).unwrap();

    let err =
        load_or_hydrate_directory(&store, &hot, &fix.state, Some(&client), &fix.sk_owner)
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

    let empty_kc = InMemoryHotKeychain::new();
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
    use super::{publish_directory, sync_pen_once_core};

    let work = TempDirGuard::new("l4-rogue-relay");
    // Rogue registry advertises an attacker-controlled relay URL in unsigned metadata!
    let rogue_registry =
        MockRegistry::start_with_relays(vec!["https://evil-relay.example".to_owned()]).await;
    let rogue_url = rogue_registry.public_url().clone();

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let fix = build_active_host_pen_fixture(&mut store, &hot, &owner, rogue_url.clone());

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
    publish_directory(&mut store, &hot, &owner, "myfarm", snap, false, true)
        .await
        .expect("publish owner-signed directory with allowed_relay_urls");

    // Sync against the rogue registry returning `allowed_relay_urls = ["https://evil-relay.example"]`
    // and `pinned_relay_url = "https://evil-relay.example"` -> MUST IGNORE unsigned rogue relay!
    let outcome = sync_pen_once_core(&mut store, &hot, &owner, "myfarm", None, false, true)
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
        sync_pen_once_core, unix_now_secs,
    };
    use crate::registry_client::WrapUpload;
    use crate::state::{
        KeySyncPolicy, OwnerKeySlot, OwnerKeyVaultStore, open_hot_keychain, open_owner_vault,
    };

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
    let hot_a = open_hot_keychain(&client_a_dir).unwrap();
    let owner_a = open_owner_vault(&client_a_dir).unwrap();
    let seed_a = load_or_init_master_seed(&hot_a).unwrap();
    let sk_a = derive_pen_transport_key(&seed_a, &gid);
    let kem_a = HybridKemKeyPair::generate().unwrap();
    let ek_a = kem_a.public_key().unwrap();
    store_device_hybrid_kem(&hot_a, gid, &kem_a).unwrap();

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
    let owner_hot = open_hot_keychain(&owner_dir).unwrap();
    let owner_vault = open_owner_vault(&owner_dir).unwrap();
    owner_vault
        .store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            owner2.as_bytes(),
        )
        .unwrap();
    store_pen_gmk(&owner_hot, gid, &gmk2).unwrap();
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

    let clear_out = set_pen_relays(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "clearpen",
        &[],
        false,
        true,
    )
    .await
    .expect("epoch-2 owner --clear publishes empty relay list");
    assert_eq!(clear_out.owner_epoch, 2);
    assert_eq!(clear_out.dir_seq, 1);
    assert!(clear_out.owner_signed_relay_urls.is_empty());

    // Client A (still on epoch 1 with retired owner_signed_relay_urls = R) syncs directly across
    // epoch 1 -> epoch 2 and MUST clear owner_signed_relay_urls cleanly and adopt fallback relays!
    let synced_a = sync_pen_once_core(&mut store_a, &hot_a, &owner_a, "clearpen", None, false, true)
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
        &owner_hot,
        &owner_vault,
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

    let synced_b = sync_pen_once_core(&mut store_b, &hot_a, &owner_a, "clearpen", None, false, true)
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
    use super::{DEFAULT_ACME_NS1_URL, default_acme_ns1_for_auto_init, is_default_prod_registry};

    let default_reg = Url::parse(crate::dev_guard::DEFAULT_REGISTRY_URL).unwrap();
    let custom_https = Url::parse("https://registry.custom.example").unwrap();
    let local_http = Url::parse("http://127.0.0.1:8080").unwrap();

    assert!(is_default_prod_registry(&default_reg));
    assert!(!is_default_prod_registry(&custom_https));
    assert!(!is_default_prod_registry(&local_http));

    // Auto-init during embedded hosting: uses default ACME ONLY for the build's default registry.
    assert_eq!(
        default_acme_ns1_for_auto_init(&default_reg, false),
        Some(Url::parse(DEFAULT_ACME_NS1_URL).unwrap())
    );
    assert_eq!(default_acme_ns1_for_auto_init(&custom_https, false), None);
    assert_eq!(default_acme_ns1_for_auto_init(&default_reg, true), None);
    assert_eq!(default_acme_ns1_for_auto_init(&local_http, true), None);
}


#[tokio::test]
async fn cli1_sync_authority_state_from_registry_persists_log_alongside_client_state_pins() {
    use super::sync_authority_state_from_registry;

    let work = TempDirGuard::new("cli1-sync-persists-log");
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    let mut store = ClientStore::open(work.path().join("state")).unwrap();
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let fix = build_active_host_pen_fixture(&mut store, &hot, &owner, reg_url.clone());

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
    owner_hot: InMemoryHotKeychain,
    owner_vault: InMemoryOwnerVault,
    client_store: ClientStore,
    client_hot: InMemoryHotKeychain,
    client_vault: InMemoryOwnerVault,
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
        let owner_hot = InMemoryHotKeychain::new();
        let owner_vault = InMemoryOwnerVault::new();
        let mut fix = build_active_host_pen_fixture(
            &mut owner_store,
            &owner_hot,
            &owner_vault,
            reg_url.clone(),
        );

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
        let client_hot = InMemoryHotKeychain::new();
        let client_vault = InMemoryOwnerVault::new();
        let client_seed = load_or_init_master_seed(&client_hot).unwrap();
        let client_sk = derive_pen_transport_key(&client_seed, &fix.group_id);
        let client_pk = client_sk.public_key();
        let client_kem = HybridKemKeyPair::generate().unwrap();
        let client_ek = client_kem.public_key().unwrap();
        store_device_hybrid_kem(&client_hot, fix.group_id, &client_kem).unwrap();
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
            owner_hot,
            owner_vault,
            client_store,
            client_hot,
            client_vault,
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
            &self.owner_hot,
            &self.owner_vault,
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
                    stream_proto: None,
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
        super::sync_pen_once_core(
            &mut self.client_store,
            &self.client_hot,
            &self.client_vault,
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
        &fx.owner_hot,
        &fx.owner_vault,
        "myfarm",
        &host_a.public_key().to_hex(),
        true,
    )
    .await
    .unwrap();
    assert_eq!(kicked.gmk_epoch, 2);
    let gmk2 = load_pen_gmk(&fx.owner_hot, fx.group_id).unwrap().unwrap();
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
        &fx.owner_hot,
        &fx.owner_vault,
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
        &fx.owner_hot,
        &fx.owner_vault,
        "myfarm",
        &host_a.public_key().to_hex(),
        true,
    )
    .await
    .unwrap();
    let gmk2 = load_pen_gmk(&fx.owner_hot, fx.group_id).unwrap().unwrap();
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
        &fx.client_hot,
        &fx.client_vault,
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

    let fake_owner_hot = InMemoryHotKeychain::new();
    let fake_owner_vault = InMemoryOwnerVault::new();
    super::store_owner_secret_key(&fake_owner_vault, fx.group_id, &host_c).unwrap();
    store_pen_gmk(&fake_owner_hot, fx.group_id, &gmk2).unwrap();
    let err_wrong_owner = super::assign_share(
        &mut fx.client_store,
        &fake_owner_hot,
        &fake_owner_vault,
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
        &fx.owner_hot,
        &fx.owner_vault,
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
        &fx.owner_hot,
        &fx.owner_vault,
        "myfarm",
        &unrelated.public_key().to_hex(),
        true,
    )
    .await
    .unwrap();
    assert_eq!(k1.gmk_epoch, 2);
    let gmk2 = load_pen_gmk(&fx.owner_hot, fx.group_id).unwrap().unwrap();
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
        &fx.owner_hot,
        &fx.owner_vault,
        "myfarm",
        &host_a.public_key().to_hex(),
        true,
    )
    .await
    .unwrap();
    assert_eq!(k2.gmk_epoch, 3);
    let gmk3 = load_pen_gmk(&fx.owner_hot, fx.group_id).unwrap().unwrap();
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
    let hot = crate::state::open_hot_keychain(dir_dir.path()).unwrap();
    let owner = crate::state::open_owner_vault(dir_dir.path()).unwrap();
    let fix = build_active_host_pen_fixture(&mut store, &hot, &owner, registry_url.clone());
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
        &hot,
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

#[test]
fn i177_wipe_pen_local_state_never_follows_symlinks_or_junctions_in_pens_and_pobox() {
    let work = TempDirGuard::new("i177-pen-wipe-symlink");
    let state_dir = work.path().join("state");
    let outside_dir = work.path().join("outside-canary");
    std::fs::create_dir_all(&outside_dir).expect("create outside dir");

    let mut store = ClientStore::open(state_dir.clone()).expect("open client store");
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let fix = build_active_host_pen_fixture(
        &mut store,
        &hot,
        &owner,
        Url::parse("https://registry.example.net").unwrap(),
    );
    let rec = store
        .get_pen(&fix.group_id)
        .expect("pen record exists")
        .clone();
    let gid_hex = fix.group_id.to_hex();

    let pen_dir = state_dir.join("pens").join(&gid_hex);
    let pen_nested = pen_dir.join("nested");
    let pobox_dir = state_dir.join("pobox").join(&gid_hex);
    let pobox_nested = pobox_dir.join("doors");
    std::fs::create_dir_all(&pen_nested).expect("create pens/<gid>/nested");
    std::fs::create_dir_all(&pobox_nested).expect("create pobox/<gid>/doors");

    // Regular sibling files inside pens/<gid>/ and pobox/<gid>/ MUST be wiped & removed.
    let pen_regular = pen_dir.join("shares.json");
    let pen_nested_regular = pen_nested.join("cache.bin");
    let pobox_regular = pobox_dir.join("inbox.json");
    let pobox_nested_regular = pobox_nested.join("door.json");
    std::fs::write(&pen_regular, b"sensitive-pen-share-config").expect("write pen regular");
    std::fs::write(&pen_nested_regular, b"sensitive-nested-pen-cache")
        .expect("write pen nested regular");
    std::fs::write(&pobox_regular, b"sensitive-pobox-inbox").expect("write pobox regular");
    std::fs::write(&pobox_nested_regular, b"sensitive-pobox-door")
        .expect("write pobox nested regular");

    // Outside canary targets that MUST remain completely untouched with identical bytes.
    let canary_pen_bytes = b"CANARY-OUTSIDE-PEN-TARGET-DO-NOT-WIPE-0123456789";
    let canary_pobox_bytes = b"CANARY-OUTSIDE-POBOX-TARGET-DO-NOT-WIPE-9876543210";
    let outside_pen_dir = outside_dir.join("pen-target-dir");
    let outside_pobox_dir = outside_dir.join("pobox-target-dir");
    std::fs::create_dir_all(&outside_pen_dir).expect("create outside pen target dir");
    std::fs::create_dir_all(&outside_pobox_dir).expect("create outside pobox target dir");
    let outside_pen_dir_file = outside_pen_dir.join("secret.txt");
    let outside_pobox_dir_file = outside_pobox_dir.join("secret.txt");
    std::fs::write(&outside_pen_dir_file, canary_pen_bytes).expect("write outside pen dir canary");
    std::fs::write(&outside_pobox_dir_file, canary_pobox_bytes)
        .expect("write outside pobox dir canary");

    #[cfg(unix)]
    let (outside_pen_file, outside_pobox_file) = {
        let outside_pen_file = outside_dir.join("outside-pen-file.txt");
        let outside_pobox_file = outside_dir.join("outside-pobox-file.txt");
        std::fs::write(&outside_pen_file, canary_pen_bytes).expect("write outside pen file canary");
        std::fs::write(&outside_pobox_file, canary_pobox_bytes)
            .expect("write outside pobox file canary");

        std::os::unix::fs::symlink(&outside_pen_file, pen_dir.join("escape-file-link"))
            .expect("create file symlink in pens/<gid>");
        std::os::unix::fs::symlink(&outside_pen_dir, pen_dir.join("escape-dir-link"))
            .expect("create dir symlink in pens/<gid>");
        std::os::unix::fs::symlink(&outside_pobox_file, pobox_dir.join("escape-file-link"))
            .expect("create file symlink in pobox/<gid>");
        std::os::unix::fs::symlink(&outside_pobox_dir, pobox_dir.join("escape-dir-link"))
            .expect("create dir symlink in pobox/<gid>");

        (outside_pen_file, outside_pobox_file)
    };

    #[cfg(windows)]
    let (pen_junction, pobox_junction) = {
        let pen_junction = pen_dir.join("escape-dir-junction");
        let pobox_junction = pobox_dir.join("escape-dir-junction");
        for (link, target) in [
            (&pen_junction, &outside_pen_dir),
            (&pobox_junction, &outside_pobox_dir),
        ] {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &target.to_string_lossy(),
                ])
                .output()
                .expect("run cmd /C mklink /J");
            assert!(
                status.status.success(),
                "mklink /J failed: {}",
                String::from_utf8_lossy(&status.stderr)
            );
        }
        (pen_junction, pobox_junction)
    };

    let report = super::wipe_pen_local_state_core(&mut store, &hot, &owner, &rec, false, true)
        .expect("wipe_pen_local_state_core succeeds without following symlinks/junctions");
    assert_eq!(report.group_id, fix.group_id);
    assert_eq!(report.remaining_pens, 0);

    // Regular sibling files inside BOTH pens/<gid>/ and pobox/<gid>/ MUST be wiped & removed.
    assert!(
        !pen_regular.exists(),
        "regular sibling file in pens/<gid>/ must be wiped and removed"
    );
    assert!(
        !pen_nested_regular.exists(),
        "nested regular sibling file in pens/<gid>/nested/ must be wiped and removed"
    );
    assert!(
        !pobox_regular.exists(),
        "regular sibling file in pobox/<gid>/ must be wiped and removed"
    );
    assert!(
        !pobox_nested_regular.exists(),
        "nested regular sibling file in pobox/<gid>/doors/ must be wiped and removed"
    );

    // Outside targets pointed to by symlinks / NTFS junctions MUST remain intact with identical bytes!
    assert_eq!(
        std::fs::read(&outside_pen_dir_file).expect("outside pen dir canary must remain readable"),
        canary_pen_bytes,
        "wipe_pen_local_state_core must NEVER follow directory symlink/junction in pens/<gid>/ to outside target"
    );
    assert_eq!(
        std::fs::read(&outside_pobox_dir_file)
            .expect("outside pobox dir canary must remain readable"),
        canary_pobox_bytes,
        "wipe_pen_local_state_core must NEVER follow directory symlink/junction in pobox/<gid>/ to outside target"
    );

    #[cfg(unix)]
    {
        assert_eq!(
            std::fs::read(&outside_pen_file)
                .expect("outside pen file canary must remain readable"),
            canary_pen_bytes,
            "wipe_pen_local_state_core must NEVER follow file symlink in pens/<gid>/ to outside target"
        );
        assert_eq!(
            std::fs::read(&outside_pobox_file)
                .expect("outside pobox file canary must remain readable"),
            canary_pobox_bytes,
            "wipe_pen_local_state_core must NEVER follow file symlink in pobox/<gid>/ to outside target"
        );
    }

    #[cfg(windows)]
    {
        // Clean up junctions explicitly before TempDirGuard drops.
        let _ = std::fs::remove_dir(&pen_junction);
        let _ = std::fs::remove_dir(&pobox_junction);
    }
}

/// Helper for D-137 migration tests: seeds a `MockRegistry` with an active owner-hosted pen
/// whose owner host holds a single legacy finite `CertGrant` (`expires_at_unix`), plus an
/// optional second active host whose grant was explicitly revoked (0 active grants).
async fn setup_legacy_finite_grant_pen(
    tag: &str,
    finite_expires_at_unix: i64,
    include_grantless_second_host: bool,
) -> (
    TempDirGuard,
    MockRegistry,
    ClientStore,
    InMemoryHotKeychain,
    InMemoryOwnerVault,
    PenFixture,
    hogman_dag::GrantId,
    Option<hogman_dag::Ed25519PublicKey>,
) {
    let dir = TempDirGuard::new(tag);
    let mock = MockRegistry::start().await;
    let mut store = ClientStore::open(dir.path().to_path_buf()).unwrap();
    let hot = InMemoryHotKeychain::new();
    let owner = InMemoryOwnerVault::new();
    let mut fx = build_active_host_pen_fixture(&mut store, &hot, &owner, mock.public_url().clone());

    let client = RegistryClient::new(mock.public_url().clone(), true).unwrap();
    let genesis_entry = fx.state.entry(1).unwrap().clone();
    client
        .create_pen(&fx.sk_owner, &genesis_entry, &[], None)
        .await
        .unwrap();

    let host_pk = fx.sk_host_transport.public_key();
    let legacy_grant_id = hogman_dag::GrantId::generate().unwrap();
    let ns1_grant_sig = hogman_dag::sign_acme_root_grant(
        &fx.sk_owner,
        &fx.group_id,
        fx.state.owner_epoch(),
        &legacy_grant_id,
        &host_pk,
        finite_expires_at_unix,
    );
    let legacy_grant_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: fx.state.owner_epoch(),
        recovery_epoch: fx.state.recovery_epoch(),
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(hogman_dag::IssueCertGrantOp {
            grant_id: legacy_grant_id,
            host_pubkey: host_pk,
            expires_at_unix: finite_expires_at_unix,
            ns1_grant_sig,
        }),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    fx.state.apply_entry(legacy_grant_entry.clone(), None).unwrap();
    client
        .append_entry(&fx.sk_owner, &fx.group_id, &legacy_grant_entry, None, &[])
        .await
        .unwrap();

    let mut second_host_pk = None;
    if include_grantless_second_host {
        let host2_sk = Ed25519SecretKey::generate().unwrap();
        let host2_pk = host2_sk.public_key();
        let host2_kem = HybridKemKeyPair::generate().unwrap();
        let host2_ek = host2_kem.public_key().unwrap();
        let host2_pop = sign_device_pop(&host2_sk, &fx.group_id, &host2_ek).unwrap();
        let host2_wrap = wrap_gmk(
            &fx.gmk,
            &host2_ek,
            &fx.group_id,
            fx.state.owner_epoch(),
            fx.state.gmk_epoch(),
            &host2_pk,
        )
        .unwrap();
        let add_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: fx.state.owner_epoch(),
            recovery_epoch: fx.state.recovery_epoch(),
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(host2_wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: host2_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: host2_ek,
                device_pop: host2_pop,
                is_host: true,
                device_wrap: host2_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(add_entry.clone(), None).unwrap();
        client
            .append_entry(&fx.sk_owner, &fx.group_id, &add_entry, None, &[])
            .await
            .unwrap();
        second_host_pk = Some(host2_pk);
    }

    store
        .mutate_pen_with_locked_post_commit(
            &fx.group_id,
            Some(&fx.state),
            |rec| {
                rec.record_verified_authority_head(&fx.state);
                Ok(())
            },
            |_, _| Ok(()),
        )
        .unwrap();

    (
        dir,
        mock,
        store,
        hot,
        owner,
        fx,
        legacy_grant_id,
        second_host_pk,
    )
}

#[tokio::test]
async fn d137_legacy_finite_grant_migration_happy_path_issue_only_and_idempotent() {
    let now = super::unix_now_secs();
    let finite_exp = now + 90 * 86_400;
    let (_dir, mock, mut store, hot, owner, fx, legacy_grant_id, grantless_host_pk) =
        setup_legacy_finite_grant_pen("d137-happy", finite_exp, true).await;
    let host_pk = fx.sk_host_transport.public_key();
    let host_hex = host_pk.to_hex();
    let grantless_pk = grantless_host_pk.unwrap();

    let pre_state = mock.authority_state(fx.group_id).unwrap();
    let pre_head_seq = pre_state.head_seq();
    assert_eq!(
        super::hosts_needing_legacy_cert_grant_migration(&pre_state),
        vec![host_pk],
        "only active host with finite grant and no sentinel grant should be targeted"
    );

    // 1. First owner write (`add_share`) triggers issue-only one-shot sentinel grant migration.
    add_share(
        &mut store,
        &hot,
        &owner,
        "myfarm",
        "photos",
        &host_hex,
        Some("Photos".to_owned()),
        None,
        false,
        true,
    )
    .await
    .expect("first owner write succeeds");

    let after_first = mock.authority_state(fx.group_id).unwrap();
    assert_eq!(
        after_first.head_seq(),
        pre_head_seq + 1,
        "exactly one sentinel IssueCertGrant entry must be emitted"
    );
    let host_grants: Vec<_> = after_first
        .effective_active_grants()
        .filter(|(_, g)| g.host_pubkey == host_pk)
        .collect();
    assert_eq!(
        host_grants.len(),
        2,
        "host must retain legacy finite grant AND gain new sentinel grant"
    );
    assert!(
        after_first.active_grants().contains_key(&legacy_grant_id),
        "legacy finite grant MUST NEVER be revoked during migration"
    );
    assert_eq!(
        after_first
            .active_grants()
            .get(&legacy_grant_id)
            .unwrap()
            .expires_at_unix,
        finite_exp
    );
    assert!(
        host_grants
            .iter()
            .any(|(gid, g)| **gid != legacy_grant_id
                && g.expires_at_unix == hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX),
        "newly minted sentinel grant must carry CERT_GRANT_NO_EXPIRY_UNIX"
    );
    assert_eq!(
        after_first
            .effective_active_grants()
            .filter(|(_, g)| g.host_pubkey == grantless_pk)
            .count(),
        0,
        "active host with zero active grants must NOT be granted by legacy migration"
    );
    assert!(
        super::hosts_needing_legacy_cert_grant_migration(&after_first).is_empty(),
        "no hosts should remain eligible after sentinel grant migration"
    );

    // 2. Second owner write MUST emit 0 additional entries (strict idempotency).
    add_share(
        &mut store,
        &hot,
        &owner,
        "myfarm",
        "docs",
        &host_hex,
        Some("Docs".to_owned()),
        None,
        false,
        true,
    )
    .await
    .expect("second owner write succeeds");

    let after_second = mock.authority_state(fx.group_id).unwrap();
    assert_eq!(
        after_second.head_seq(),
        after_first.head_seq(),
        "subsequent owner write must emit 0 additional grants once sentinel grant is present"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn d137_legacy_finite_grant_migration_registry_rejection_nonfatal_and_retries() {
    let now = super::unix_now_secs();
    let finite_exp = now + 90 * 86_400;
    let (_dir, mock, mut store, hot, owner, fx, legacy_grant_id, _) =
        setup_legacy_finite_grant_pen("d137-reject-retry", finite_exp, false).await;
    let host_pk = fx.sk_host_transport.public_key();
    let host_hex = host_pk.to_hex();
    let pre_head_seq = mock.authority_state(fx.group_id).unwrap().head_seq();

    // 1. Simulate unupgraded registry rejecting CERT_GRANT_NO_EXPIRY_UNIX (> now + 90d).
    mock.set_reject_sentinel_cert_grants(true);

    // Primary owner write MUST still succeed cleanly!
    add_share(
        &mut store,
        &hot,
        &owner,
        "myfarm",
        "photos",
        &host_hex,
        Some("Photos".to_owned()),
        None,
        false,
        true,
    )
    .await
    .expect("primary owner write must remain non-fatal when registry rejects sentinel grant");

    let after_rejected = mock.authority_state(fx.group_id).unwrap();
    assert_eq!(
        after_rejected.head_seq(),
        pre_head_seq,
        "rejected sentinel grant must not advance registry head_seq"
    );
    assert!(
        after_rejected.active_grants().contains_key(&legacy_grant_id),
        "legacy finite grant must remain active and unrevoked after rejection"
    );
    assert_eq!(
        super::hosts_needing_legacy_cert_grant_migration(&after_rejected),
        vec![host_pk],
        "host must remain eligible for automatic retry on next owner write"
    );

    // 2. Registry upgrades and now accepts sentinel grants -> next owner write retries automatically!
    mock.set_reject_sentinel_cert_grants(false);

    let _opened = super::pobox_door::open_pobox_door(
        &mut store,
        &hot,
        &owner,
        "myfarm",
        600,
        Some(5),
        false,
        true,
    )
    .await
    .expect("next owner write (open JoinPen door) succeeds and retries migration");

    let after_retry = mock.authority_state(fx.group_id).unwrap();
    assert_eq!(
        after_retry.head_seq(),
        pre_head_seq + 1,
        "automatic retry on next owner write must emit the sentinel grant"
    );
    assert!(
        after_retry.active_grants().contains_key(&legacy_grant_id),
        "legacy finite grant must still remain unrevoked"
    );
    assert!(
        after_retry
            .effective_active_grants()
            .any(|(gid, g)| *gid != legacy_grant_id
                && g.host_pubkey == host_pk
                && g.expires_at_unix == hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX),
        "retried migration must stamp CERT_GRANT_NO_EXPIRY_UNIX"
    );
    assert!(super::hosts_needing_legacy_cert_grant_migration(&after_retry).is_empty());

    mock.shutdown().await;
}

#[tokio::test]
async fn d137_legacy_finite_grant_migration_v0214_v0218_expiry_filter_selects_sentinel() {
    let now = super::unix_now_secs();
    // Legacy finite grant ALREADY expired at `now` (`expires_at_unix <= now`), as experienced
    // by pinned v0.2.14-v0.2.18 hostd/resolvers once Day 90 passes.
    let expired_legacy_exp = now - 3_600;
    let (_dir, mock, mut store, hot, owner, fx, legacy_grant_id, _) =
        setup_legacy_finite_grant_pen("d137-compat-select", expired_legacy_exp, false).await;
    let host_pk = fx.sk_host_transport.public_key();
    let host_hex = host_pk.to_hex();

    add_share(
        &mut store,
        &hot,
        &owner,
        "myfarm",
        "wiki",
        &host_hex,
        Some("Wiki".to_owned()),
        None,
        false,
        true,
    )
    .await
    .expect("owner write succeeds and migrates expired finite grant");

    let state = mock.authority_state(fx.group_id).unwrap();
    let active_for_host: Vec<_> = state
        .effective_active_grants()
        .filter(|(_, g)| g.host_pubkey == host_pk)
        .collect();
    assert_eq!(
        active_for_host.len(),
        2,
        "both expired legacy grant and newly minted sentinel grant must be present"
    );
    let (sentinel_grant_id, _) = active_for_host
        .iter()
        .find(|(gid, _)| **gid != legacy_grant_id)
        .copied()
        .expect("sentinel grant must be present");

    // Simulate v0.2.14-v0.2.18 hostd/resolver grant selection:
    // filter `expires_at_unix > now` and pick the grant with the largest `expires_at_unix`.
    let select_legacy_compat_grant = |eval_now: i64| {
        state
            .effective_active_grants()
            .filter(|(_, g)| g.host_pubkey == host_pk && g.expires_at_unix > eval_now)
            .max_by_key(|(_, g)| g.expires_at_unix)
    };

    // Case A: at `now` (legacy grant expired: `expired_legacy_exp <= now`), selects sentinel grant!
    let (selected_at_now_id, selected_at_now) = select_legacy_compat_grant(now)
        .expect("v0.2.14-v0.2.18 filter must find sentinel grant when legacy grant is expired");
    assert_eq!(selected_at_now_id, sentinel_grant_id);
    assert_eq!(
        selected_at_now.expires_at_unix,
        hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX
    );

    // Case B: even BEFORE legacy grant expiry (`eval_now < expired_legacy_exp`), max-expiry
    // selection STILL prefers the sentinel grant over the shorter finite grant!
    let (selected_before_exp_id, selected_before_exp) =
        select_legacy_compat_grant(expired_legacy_exp - 86_400)
            .expect("max-expiry selection must select sentinel grant");
    assert_eq!(selected_before_exp_id, sentinel_grant_id);
    assert_eq!(
        selected_before_exp.expires_at_unix,
        hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX
    );

    mock.shutdown().await;
}
