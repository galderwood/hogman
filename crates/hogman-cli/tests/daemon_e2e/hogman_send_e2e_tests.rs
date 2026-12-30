//! End-to-end integration tests for the graduated `hogman-send` leaf crate running over
//! Core Primitives #3 (single-use direct-only ephemeral `ALPN_STREAM`) and #4 (signed E2EE
//! `hogman.send` app messages via PO Box) across two real non-host `DaemonRuntime` instances
//! and a real `MockRegistry`:
//! 1. Sender-listens pull-only file & folder transfer between two non-host (`is_host = false`)
//!    peers: receiver keeps `active_alpns == []` throughout, sender advertises `ALPN_STREAM`
//!    strictly during the offer window and returns to `active_alpns == []` after transfer,
//!    received files are BLAKE3-verified & committed non-clobbering (and stamped with macOS
//!    `com.apple.quarantine` on macOS), and accepted offer blobs are immediately wiped &
//!    replay-tombstoned in `agent_results/`.
//! 2. Explicit receiver `decline_and_wipe_offer`: sends signed `decline` app message to sender,
//!    immediately terminates sender's waiting `run_sender_session` & clears sender's `ALPN_STREAM`,
//!    and wipes + replay-tombstones the offer blob on receiver.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio_util::sync::CancellationToken;
use url::Url;

use hogman_client_core::ipc_transport::default_ipc_socket_path;
use hogman_client_core::registry_client::RegistryClient;
use hogman_client_core::state::{
    ClientStore, HotKeySlot, HotKeychainStore, KeySyncPolicy, PenClientRecord, open_hot_keychain,
};
use hogman_client_ops::ops::{store_device_hybrid_kem, store_pen_gmk};
use hogman_daemon::daemon::{DaemonConfig, DaemonRuntime};
use hogman_dag::{
    ALPN_STREAM, AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId,
    HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg,
    compute_key_commit, derive_pen_transport_key, encrypt_directory, sign_device_pop,
    sign_genesis_freshness_attestation, wrap_gmk,
};
use hogman_send::{
    ReceiverAcceptParams, SenderSessionParams, decline_and_wipe_offer,
    load_and_prune_pending_offers, prepare_send_source, run_receiver_accept, run_sender_session,
    unix_now_secs,
};
use hogman_test_support::mock_registry::MockRegistry;

struct SendE2eTempRoot(PathBuf);

impl SendE2eTempRoot {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-send-e2e-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp root");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for SendE2eTempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct PeerNode {
    state_dir: PathBuf,
    ipc_path: PathBuf,
    pk: Ed25519PublicKey,
}

struct TwoPeerSendMesh {
    root: SendE2eTempRoot,
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    state: AuthorityState,
    registry_url: Url,
    alice: PeerNode,
    bob: PeerNode,
}

impl TwoPeerSendMesh {
    fn new(label: &str, registry_url: Url) -> Self {
        hogman_net::ensure_crypto_provider();
        let root = SendE2eTempRoot::new(label);

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let owner_pk = sk_owner.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();

        let mk_peer = |name: &str| -> (PathBuf, PathBuf, Ed25519SecretKey, HybridKemKeyPair) {
            let state_dir = root.path().join(name);
            std::fs::create_dir_all(&state_dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let kc = open_hot_keychain(&state_dir).unwrap();
            let mut seed = [0u8; 32];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut seed)
                .unwrap();
            kc.store_hot_secret(
                &HotKeySlot::DeviceTransportMasterSeed,
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                &seed,
            )
            .unwrap();
            let sk = derive_pen_transport_key(&seed, &group_id);
            let kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
            store_device_hybrid_kem(&kc, group_id, &kp).unwrap();
            let ipc_path = default_ipc_socket_path(&state_dir);
            (state_dir, ipc_path, sk, kp)
        };

        let (alice_dir, alice_ipc, alice_sk, alice_kp) = mk_peer("alice");
        let (bob_dir, bob_ipc, bob_sk, bob_kp) = mk_peer("bob");

        let alice_pk = alice_sk.public_key();
        let bob_pk = bob_sk.public_key();
        let alice_ek = alice_kp.public_key().unwrap();
        let bob_ek = bob_kp.public_key().unwrap();

        let gmk = Gmk::generate().unwrap();
        let mut dir = DirectorySnapshot {
            pen_name: "Send Leaf E2E".to_owned(),
            pen_slug: "sendleaf".to_owned(),
            ..Default::default()
        };
        dir.members = BTreeMap::from([
            (
                alice_pk,
                MemberProfile {
                    handle: "alice".to_owned(),
                    device_name: "laptop".to_owned(),
                    member_id: Some([0x11u8; 16]),
                },
            ),
            (
                bob_pk,
                MemberProfile {
                    handle: "bob".to_owned(),
                    device_name: "desktop".to_owned(),
                    member_id: Some([0x22u8; 16]),
                },
            ),
        ]);

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: alice_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: alice_ek.clone(),
                initial_device_pop: sign_device_pop(&alice_sk, &group_id, &alice_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(&gmk, &alice_ek, &group_id, 1, 1, &alice_pk).unwrap(),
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
                directory: encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &dir).unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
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
        let add_bob = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: bob_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: bob_ek.clone(),
                device_pop: sign_device_pop(&bob_sk, &group_id, &bob_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk, &bob_ek, &group_id, 1, 1, &bob_pk).unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_bob, None).unwrap();

        for (state_dir, pk) in [(&alice_dir, alice_pk), (&bob_dir, bob_pk)] {
            let kc = open_hot_keychain(state_dir).unwrap();
            store_pen_gmk(&kc, group_id, &gmk).unwrap();
            let mut store = ClientStore::open(state_dir.clone()).unwrap();
            let rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "sendleaf".to_owned(),
                "p.example".to_owned(),
                pk,
                owner_pk,
                rec_bundle.pk_recovery,
                state.owner_epoch(),
                state.recovery_epoch(),
                state.gmk_epoch(),
                state.head_seq(),
                state.head_hash(),
                registry_url.clone(),
                Vec::new(),
                Some(dir.clone()),
            );
            store.upsert_pen(rec).unwrap();
            store.save_pen_authority_log(&state).unwrap();
        }

        Self {
            root,
            group_id,
            sk_owner,
            state,
            registry_url,
            alice: PeerNode {
                state_dir: alice_dir,
                ipc_path: alice_ipc,
                pk: alice_pk,
            },
            bob: PeerNode {
                state_dir: bob_dir,
                ipc_path: bob_ipc,
                pk: bob_pk,
            },
        }
    }

    async fn seed_registry(&self) {
        let client = RegistryClient::new(self.registry_url.clone(), true).unwrap();
        client
            .create_pen(&self.sk_owner, self.state.entry(1).unwrap(), &[], None)
            .await
            .expect("create pen on mock registry");
        client
            .append_entry(
                &self.sk_owner,
                &self.group_id,
                self.state.entry(2).unwrap(),
                None,
                &[],
            )
            .await
            .expect("append bob to mock registry");
    }

    async fn start_daemon(&self, node: &PeerNode) -> DaemonRuntime {
        let mut cfg = DaemonConfig::new(node.state_dir.clone());
        cfg.ipc_socket_path = Some(node.ipc_path.clone());
        cfg.allow_insecure_http = true;
        cfg.allow_relay_disabled = true;
        cfg.sync_interval = Duration::from_secs(1);
        cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
        DaemonRuntime::start(cfg).await.expect("start daemon")
    }
}

async fn wait_for_offer(
    state_dir: &Path,
    gid: &GroupId,
    timeout: Duration,
) -> hogman_send::PendingOfferRecord {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let offers = load_and_prune_pending_offers(state_dir, Some(gid), unix_now_secs())
            .expect("load_and_prune_pending_offers");
        if let Some(first) = offers.into_iter().next() {
            return first;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for hogman.send offer in receiver agent_results/"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_alpns_eq(daemon: &DaemonRuntime, gid: &GroupId, expected: &[&[u8]]) -> bool {
    let want: Vec<Vec<u8>> = expected.iter().map(|a| a.to_vec()).collect();
    for _ in 0..80 {
        if daemon.pen_endpoint_alpns(gid).await.as_deref() == Some(want.as_slice()) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

#[tokio::test]
async fn hogman_send_leaf_crate_e2e_file_folder_and_decline_over_real_non_host_daemons() {
    let mock_reg = MockRegistry::start().await;
    let mesh = TwoPeerSendMesh::new("leaf", mock_reg.public_url().clone());
    mesh.seed_registry().await;

    let alice_d = mesh.start_daemon(&mesh.alice).await;
    let bob_d = mesh.start_daemon(&mesh.bob).await;

    let alice_addrs = alice_d
        .pen_local_addr(&mesh.group_id)
        .await
        .unwrap()
        .direct_addrs;
    bob_d
        .set_host_direct_addrs(mesh.group_id, mesh.alice.pk, alice_addrs)
        .await;

    // 0. Idle non-host devices advertise ZERO ALPNs on BOTH sides.
    assert!(wait_alpns_eq(&alice_d, &mesh.group_id, &[]).await);
    assert!(wait_alpns_eq(&bob_d, &mesh.group_id, &[]).await);

    let src_dir = mesh.root.path().join("src");
    let dl_dir = mesh.root.path().join("downloads");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&dl_dir).unwrap();

    // 1. Single-file pull-only transfer (300 KiB > 1 chunk).
    let file_path = src_dir.join("notes.bin");
    let payload: Vec<u8> = (0..(300 * 1024usize))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    std::fs::write(&file_path, &payload).unwrap();

    let prepared_file = prepare_send_source(&file_path).expect("preflight file");
    let sender_task = tokio::spawn({
        let state_dir = mesh.alice.state_dir.clone();
        let ipc_path = mesh.alice.ipc_path.clone();
        let group_id = mesh.group_id;
        let recip = mesh.bob.pk;
        async move {
            run_sender_session(
                SenderSessionParams {
                    state_dir,
                    ipc_path,
                    group_id,
                    recipient_peer_id: recip,
                    target_label: "@bob/desktop".to_owned(),
                    prepared: prepared_file,
                    timeout_secs: 30,
                },
                None,
                CancellationToken::new(),
            )
            .await
        }
    });

    // Wait for signed `hogman.send` offer to sync into Bob's `agent_results/`.
    let file_offer = wait_for_offer(&mesh.bob.state_dir, &mesh.group_id, Duration::from_secs(10)).await;
    assert_eq!(file_offer.offer.root_name, "notes.bin");
    assert_eq!(file_offer.offer.total_bytes, payload.len() as u64);

    // Sender has ALPN_STREAM open while waiting; receiver STILL has ZERO open inbound ALPNs!
    assert!(wait_alpns_eq(&alice_d, &mesh.group_id, &[ALPN_STREAM]).await);
    assert_eq!(
        bob_d.pen_endpoint_alpns(&mesh.group_id).await.unwrap(),
        Vec::<Vec<u8>>::new(),
        "pull-only receiver MUST NEVER open inbound QUIC ALPNs"
    );

    let recv_outcome = run_receiver_accept(
        ReceiverAcceptParams {
            state_dir: mesh.bob.state_dir.clone(),
            ipc_path: mesh.bob.ipc_path.clone(),
            offer_record: file_offer,
            dest_dir: dl_dir.clone(),
            sender_label: "@alice/laptop".to_owned(),
        },
        None,
        CancellationToken::new(),
    )
    .await
    .expect("receiver accept file");
    let send_outcome = sender_task
        .await
        .expect("sender task join")
        .expect("sender session ok");

    assert_eq!(recv_outcome.files_verified, 1);
    assert_eq!(recv_outcome.bytes_verified, payload.len() as u64);
    assert_eq!(send_outcome.files_verified, 1);
    assert_eq!(send_outcome.bytes_verified, payload.len() as u64);
    assert_eq!(std::fs::read(&recv_outcome.saved_path).unwrap(), payload);

    // Accepted offer MUST be immediately wiped from Bob's `agent_results/`.
    assert!(
        load_and_prune_pending_offers(&mesh.bob.state_dir, Some(&mesh.group_id), unix_now_secs())
            .unwrap()
            .is_empty(),
        "accepted offer must be immediately wiped & tombstoned"
    );
    // Both non-host peers MUST be back at `active_alpns == []`!
    assert!(wait_alpns_eq(&alice_d, &mesh.group_id, &[]).await);
    assert!(wait_alpns_eq(&bob_d, &mesh.group_id, &[]).await);

    // 2. Folder transfer (including nested file, empty dir, and auto-skipped .DS_Store).
    let folder_path = src_dir.join("bundle");
    std::fs::create_dir_all(folder_path.join("sub")).unwrap();
    std::fs::create_dir_all(folder_path.join("empty_dir")).unwrap();
    std::fs::write(folder_path.join(".DS_Store"), b"junk").unwrap();
    std::fs::write(folder_path.join("sub/hello.txt"), b"folder-payload-ok").unwrap();

    let prepared_folder = prepare_send_source(&folder_path).expect("preflight folder");
    assert_eq!(prepared_folder.skipped_macos_metadata, 1);
    let folder_sender = tokio::spawn({
        let state_dir = mesh.alice.state_dir.clone();
        let ipc_path = mesh.alice.ipc_path.clone();
        let group_id = mesh.group_id;
        let recip = mesh.bob.pk;
        async move {
            run_sender_session(
                SenderSessionParams {
                    state_dir,
                    ipc_path,
                    group_id,
                    recipient_peer_id: recip,
                    target_label: "@bob/desktop".to_owned(),
                    prepared: prepared_folder,
                    timeout_secs: 30,
                },
                None,
                CancellationToken::new(),
            )
            .await
        }
    });

    let folder_offer =
        wait_for_offer(&mesh.bob.state_dir, &mesh.group_id, Duration::from_secs(10)).await;
    let folder_recv = run_receiver_accept(
        ReceiverAcceptParams {
            state_dir: mesh.bob.state_dir.clone(),
            ipc_path: mesh.bob.ipc_path.clone(),
            offer_record: folder_offer,
            dest_dir: dl_dir.clone(),
            sender_label: "@alice/laptop".to_owned(),
        },
        None,
        CancellationToken::new(),
    )
    .await
    .expect("receiver accept folder");
    folder_sender.await.unwrap().expect("sender folder ok");
    assert_eq!(
        std::fs::read(folder_recv.saved_path.join("sub/hello.txt")).unwrap(),
        b"folder-payload-ok"
    );
    assert!(folder_recv.saved_path.join("empty_dir").is_dir());
    assert!(!folder_recv.saved_path.join(".DS_Store").exists());

    // 3. Explicit decline: Bob declines via `decline_and_wipe_offer` -> Alice terminates promptly
    //    with declined error, Alice's ALPN_STREAM drops to `[]`, and Bob's inbox is wiped!
    let prepared_decline = prepare_send_source(&file_path).expect("preflight decline file");
    let decline_sender = tokio::spawn({
        let state_dir = mesh.alice.state_dir.clone();
        let ipc_path = mesh.alice.ipc_path.clone();
        let group_id = mesh.group_id;
        let recip = mesh.bob.pk;
        async move {
            run_sender_session(
                SenderSessionParams {
                    state_dir,
                    ipc_path,
                    group_id,
                    recipient_peer_id: recip,
                    target_label: "@bob/desktop".to_owned(),
                    prepared: prepared_decline,
                    timeout_secs: 30,
                },
                None,
                CancellationToken::new(),
            )
            .await
        }
    });

    let decl_offer =
        wait_for_offer(&mesh.bob.state_dir, &mesh.group_id, Duration::from_secs(10)).await;
    decline_and_wipe_offer(
        &mesh.bob.state_dir,
        &mesh.bob.ipc_path,
        &decl_offer,
        "user_declined",
    )
    .await
    .expect("decline_and_wipe_offer");

    let decl_err = tokio::time::timeout(Duration::from_secs(10), decline_sender)
        .await
        .expect("sender must wake promptly on signed decline app message")
        .expect("sender join")
        .expect_err("sender session must return error on recipient decline");
    assert!(
        decl_err.to_string().contains("declined"),
        "expected declined error on sender, got: {decl_err}"
    );
    assert!(
        load_and_prune_pending_offers(&mesh.bob.state_dir, Some(&mesh.group_id), unix_now_secs())
            .unwrap()
            .is_empty(),
        "declined offer must be wiped from receiver agent_results/"
    );
    assert!(wait_alpns_eq(&alice_d, &mesh.group_id, &[]).await);
    assert!(wait_alpns_eq(&bob_d, &mesh.group_id, &[]).await);

    alice_d.shutdown().await;
    bob_d.shutdown().await;
    mock_reg.shutdown().await;
}
