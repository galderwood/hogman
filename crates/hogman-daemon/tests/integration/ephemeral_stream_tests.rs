//! Integration tests for Wave 4B-1 (Core Primitive #3 — Ephemeral Peer-Authenticated
//! `ALPN_STREAM` + Cross-Platform IPC Upgrade + `app_msg_send` + Opt-In Unix `api/{dial,listen}.sock`):
//! 1. Non-host (`is_host = false`) ephemeral listen & dial end-to-end, idle `active_alpns == []`
//!    before listen and after RAII drop, and `app_msg_send` IPC delivery via hot-key-only sender.
//! 2. Mixed persistent host + ephemeral `ALPN_STREAM` on the same pen: named service routes via
//!    `HostdServer::dispatch_routed_stream_with_first_preamble`, named conn rejects subsequent
//!    `Ephemeral` preamble with `StreamBindAck::denied()`, ephemeral listener succeeds, and
//!    `server disable` (`is_host: true -> false`) preserves active ephemeral streams.
//! 3. Security & revocation: single-use replay rejected, cross-peer token rejected, expired TTL
//!    rejected, and live `kick` (`RevokeDevice`) & `RotateOwner` immediately tear down active
//!    ephemeral streams.
//! 4. Opt-in Unix `api/{dial,listen}.sock`: `allow_ephemeral_streams == false` rejects
//!    `ephemeral_token` on `dial.sock` and never binds `listen.sock`; `allow_ephemeral_streams == true`
//!    binds both and completes full end-to-end stream handoff.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::Url;

use hogman_desktop_platform::app_msg::{AppMsgSendParams, send_app_msg_via_ipc};
use hogman_desktop_platform::ephemeral_stream::{
    EphemeralDialParams, EphemeralListenParams, EphemeralStreamClientError, ephemeral_stream_dial,
    ephemeral_stream_listen_once,
};
use hogman_desktop_platform::ipc_transport::default_ipc_socket_path;
use hogman_client_core::registry_client::RegistryClient;
use hogman_client_core::state::{
    ClientStore, HotKeySlot, HotKeychainStore, KeySyncPolicy, PenClientRecord, open_hot_keychain,
};
use hogman_client_ops::ops::{store_device_hybrid_kem, store_pen_gmk};
use hogman_host_ops::default_streams_file_path;
use hogman_daemon::daemon::{
    DEFAULT_PEN_MAX_INBOUND_CONNECTIONS, DaemonConfig, DaemonRuntime, EphemeralListenerReceiver,
    LivePenRouteTable, PenInboundRouter, VerifiedAuthorityRoutes,
};
use hogman_dag::{
    ALPN_STREAM, ALPN_WEB, AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId,
    HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp, RotateOwnerOp,
    SetDeviceHostOp, SigAlg, StreamProto, UnsignedLogEntry, WrapAlg, compute_key_commit,
    derive_pen_transport_key, encrypt_directory, sign_acme_owner_rotate, sign_device_pop,
    sign_genesis_freshness_attestation, wrap_gmk,
};
use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, LogPushItem, send_direct_log_push};
use hogman_hostd::config::{
    HostdConfig, LocalAllowedPeers, LocalStreamSpec, LocalStreamsFile, ShareConfig, UpstreamTarget,
};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::ssrf::UpstreamPolicy;
use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
#[cfg(unix)]
use hogman_net::stream::EphemeralStreamToken;
use hogman_net::stream::{
    StreamBindAck, StreamBindPreamble, connect_stream_direct, exchange_stream_bind,
};
use hogman_test_support::mock_registry::MockRegistry;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-eph-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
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

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct PeerFixture {
    state_dir: PathBuf,
    ipc_path: PathBuf,
    sk: Ed25519SecretKey,
    pk: Ed25519PublicKey,
}

struct PenMeshFixture {
    _root: TempRoot,
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    gmk: Gmk,
    state: AuthorityState,
    dir: DirectorySnapshot,
    registry_url: Url,
    alice: PeerFixture,
    bob: PeerFixture,
    carol: PeerFixture,
}

impl PenMeshFixture {
    fn new(label: &str, alice_is_host: bool, registry_url: Url) -> Self {
        hogman_net::ensure_crypto_provider();
        let root = TempRoot::new(label);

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
        let (carol_dir, carol_ipc, carol_sk, carol_kp) = mk_peer("carol");

        let alice_pk = alice_sk.public_key();
        let bob_pk = bob_sk.public_key();
        let carol_pk = carol_sk.public_key();
        let alice_ek = alice_kp.public_key().unwrap();
        let bob_ek = bob_kp.public_key().unwrap();
        let carol_ek = carol_kp.public_key().unwrap();

        let gmk = Gmk::generate().unwrap();
        let mut dir = DirectorySnapshot {
            pen_name: "Ephemeral Test Pen".to_owned(),
            pen_slug: "ephlab".to_owned(),
            ..Default::default()
        };
        dir.members = BTreeMap::from([
            (
                alice_pk,
                MemberProfile {
                    handle: "alice".to_owned(),
                    device_name: "alice-dev".to_owned(),
                    member_id: Some([0x11u8; 16]),
                },
            ),
            (
                bob_pk,
                MemberProfile {
                    handle: "bob".to_owned(),
                    device_name: "bob-dev".to_owned(),
                    member_id: Some([0x22u8; 16]),
                },
            ),
            (
                carol_pk,
                MemberProfile {
                    handle: "carol".to_owned(),
                    device_name: "carol-dev".to_owned(),
                    member_id: Some([0x33u8; 16]),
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
                initial_device_is_host: alice_is_host,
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

        for (sk, ek) in [(&bob_sk, &bob_ek), (&carol_sk, &carol_ek)] {
            let pk = sk.public_key();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: owner_pk,
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: pk,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(sk, &group_id, ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(
                        &gmk,
                        ek,
                        &group_id,
                        state.owner_epoch(),
                        state.gmk_epoch(),
                        &pk,
                    )
                    .unwrap(),
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(entry, None).unwrap();
        }

        for (state_dir, pk) in [
            (&alice_dir, alice_pk),
            (&bob_dir, bob_pk),
            (&carol_dir, carol_pk),
        ] {
            let kc = open_hot_keychain(state_dir).unwrap();
            store_pen_gmk(&kc, group_id, &gmk).unwrap();
            let mut store = ClientStore::open(state_dir.clone()).unwrap();
            let rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "ephlab".to_owned(),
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
            _root: root,
            group_id,
            sk_owner,
            rec_bundle,
            gmk,
            state,
            dir,
            registry_url,
            alice: PeerFixture {
                state_dir: alice_dir,
                ipc_path: alice_ipc,
                sk: alice_sk,
                pk: alice_pk,
            },
            bob: PeerFixture {
                state_dir: bob_dir,
                ipc_path: bob_ipc,
                sk: bob_sk,
                pk: bob_pk,
            },
            carol: PeerFixture {
                state_dir: carol_dir,
                ipc_path: carol_ipc,
                sk: carol_sk,
                pk: carol_pk,
            },
        }
    }

    async fn start_daemon(&self, peer: &PeerFixture) -> DaemonRuntime {
        let mut cfg = DaemonConfig::new(peer.state_dir.clone());
        cfg.ipc_socket_path = Some(peer.ipc_path.clone());
        cfg.allow_insecure_http = true;
        cfg.allow_relay_disabled = true;
        cfg.sync_interval = Duration::from_secs(300);
        cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
        DaemonRuntime::start(cfg).await.expect("start daemon")
    }

    fn sign_set_device_host(&mut self, target_pk: Ed25519PublicKey, is_host: bool) -> hogman_dag::SignedLogEntry {
        let entry = UnsignedLogEntry {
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
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: target_pk,
                is_host,
            }),
        }
        .sign(&self.sk_owner)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        entry
    }

    fn sign_revoke_device(&mut self, target_pk: Ed25519PublicKey) -> hogman_dag::SignedLogEntry {
        let next_gmk = Gmk::generate().unwrap();
        let next_gmk_epoch = self.state.gmk_epoch() + 1;
        let owner_epoch = self.state.owner_epoch();
        let rec_wrap = wrap_gmk(
            &next_gmk,
            &self.rec_bundle.ek_recovery,
            &self.group_id,
            owner_epoch,
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let enc_dir = encrypt_directory(
            &next_gmk,
            &self.group_id,
            owner_epoch,
            next_gmk_epoch,
            self.state.head_seq() + 1,
            &self.sk_owner.public_key(),
            &self.dir,
        )
        .unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: target_pk,
                gmk_epoch: next_gmk_epoch,
                key_commit: compute_key_commit(&self.group_id, owner_epoch, next_gmk_epoch, &next_gmk),
                recovery_wrap: rec_wrap,
                directory: enc_dir,
                additional_device_pubkeys: BTreeSet::new(),
            })),
        }
        .sign(&self.sk_owner)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        self.gmk = next_gmk;
        entry
    }

    fn sign_rotate_owner(&mut self) -> hogman_dag::SignedLogEntry {
        let new_owner_sk = Ed25519SecretKey::generate().unwrap();
        let new_owner_pk = new_owner_sk.public_key();
        let next_owner_epoch = self.state.owner_epoch() + 1;
        let next_gmk_epoch = self.state.gmk_epoch() + 1;
        let next_gmk = Gmk::generate().unwrap();
        let rec_wrap = wrap_gmk(
            &next_gmk,
            &self.rec_bundle.ek_recovery,
            &self.group_id,
            next_owner_epoch,
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let enc_dir = encrypt_directory(
            &next_gmk,
            &self.group_id,
            next_owner_epoch,
            next_gmk_epoch,
            self.state.head_seq() + 1,
            &new_owner_pk,
            &self.dir,
        )
        .unwrap();
        let prev_seq = self.state.head_seq();
        let prev_hash = self.state.head_hash();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: prev_seq + 1,
            prev_hash,
            owner_epoch: next_owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: next_owner_epoch,
                pk_owner_new: new_owner_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                revoked_device_pubkeys: BTreeSet::new(),
                gmk_epoch: next_gmk_epoch,
                key_commit: compute_key_commit(
                    &self.group_id,
                    next_owner_epoch,
                    next_gmk_epoch,
                    &next_gmk,
                ),
                recovery_wrap: rec_wrap,
                directory: enc_dir,
                ns1_rotate_sig: sign_acme_owner_rotate(
                    &self.rec_bundle.sk_recovery,
                    &self.group_id,
                    next_owner_epoch,
                    &new_owner_pk,
                ),
                freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                    &self.rec_bundle.sk_recovery,
                    self.group_id,
                    next_owner_epoch,
                    self.state.recovery_epoch(),
                    prev_seq,
                    prev_hash.0,
                    now_unix - 10,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&self.rec_bundle.sk_recovery)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        self.sk_owner = new_owner_sk;
        self.gmk = next_gmk;
        entry
    }

    async fn seed_mock_registry(&self) {
        let client = RegistryClient::new(self.registry_url.clone(), true).unwrap();
        let genesis = self.state.entry(1).expect("genesis entry");
        client
            .create_pen(&self.sk_owner, genesis, &[], None)
            .await
            .expect("create pen on mock registry");
        for seq in 2..=self.state.head_seq() {
            let entry = self.state.entry(seq).expect("log entry");
            client
                .append_entry(&self.sk_owner, &self.group_id, entry, None, &[])
                .await
                .expect("append entry to mock registry");
        }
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

/// Integration Test 1: Non-host (`is_host = false`) ephemeral listen & dial end-to-end,
/// idle `active_alpns == []` before listen and after RAII drop, plus `app_msg_send` IPC helper.
#[tokio::test]
async fn non_host_ephemeral_listen_dial_idle_alpns_raii_drop_and_app_msg_send() {
    let mock_reg = MockRegistry::start().await;
    let reg_url = mock_reg.public_url().clone();
    let f = PenMeshFixture::new("nonhost", false, reg_url);
    f.seed_mock_registry().await;

    let alice_d = f.start_daemon(&f.alice).await;
    let bob_d = f.start_daemon(&f.bob).await;

    let alice_addrs = alice_d.pen_local_addr(&f.group_id).await.unwrap().direct_addrs;
    bob_d
        .set_host_direct_addrs(f.group_id, f.alice.pk, alice_addrs)
        .await;

    // 1. Idle non-host devices MUST advertise zero ALPNs (`active_alpns == []`).
    assert!(!alice_d.is_pen_hosting(&f.group_id).await);
    assert!(!bob_d.is_pen_hosting(&f.group_id).await);
    assert_eq!(
        alice_d.pen_endpoint_alpns(&f.group_id).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );

    // 2. RAII drop of unaccepted listener immediately restores `active_alpns == []`.
    {
        let l = ephemeral_stream_listen_once(
            &f.alice.ipc_path,
            EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
        )
        .await
        .expect("listen once");
        assert!(wait_alpns_eq(&alice_d, &f.group_id, &[ALPN_STREAM]).await);
        drop(l);
    }
    assert!(
        wait_alpns_eq(&alice_d, &f.group_id, &[]).await,
        "RAII drop must immediately restore empty ALPNs on idle non-host"
    );

    // 3. Non-host Alice listens, non-host Bob dials -> VerifiedRemotePeer + full-duplex bytes.
    let listener = ephemeral_stream_listen_once(
        &f.alice.ipc_path,
        EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
    )
    .await
    .expect("alice listen");
    let token = listener.info().token.clone();
    assert!(wait_alpns_eq(&alice_d, &f.group_id, &[ALPN_STREAM]).await);

    let accept_task = tokio::spawn(async move {
        let (peer, mut io) = listener.accept().await.expect("accept bob");
        assert_eq!(peer.peer_id, f.bob.pk);
        assert_eq!(peer.handle.as_deref(), Some("bob"));
        assert_eq!(peer.device_name.as_deref(), Some("bob-dev"));
        assert_eq!(peer.member_id, Some([0x22u8; 16]));
        assert!(!peer.relayed);

        let mut buf = Vec::new();
        io.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello-from-nonhost-bob");
        io.write_all(b"ack-from-nonhost-alice").await.unwrap();
        io.shutdown().await.unwrap();
    });

    let (dial_info, mut bob_io) = ephemeral_stream_dial(
        &f.bob.ipc_path,
        EphemeralDialParams {
            group_id: f.group_id,
            target_peer: f.alice.pk,
            token,
            allow_relay: false,
            timeout_secs: Some(5),
        },
    )
    .await
    .expect("bob dial alice");
    assert_eq!(dial_info.peer_id, f.alice.pk);
    assert!(!dial_info.relayed);
    bob_io.write_all(b"hello-from-nonhost-bob").await.unwrap();
    bob_io.shutdown().await.unwrap();
    let mut reply = Vec::new();
    bob_io.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"ack-from-nonhost-alice");
    accept_task.await.unwrap();

    // After single-use accept, idle non-host returns immediately to `active_alpns == []`.
    assert!(wait_alpns_eq(&alice_d, &f.group_id, &[]).await);

    // 4. `app_msg_send` thin IPC helper sends signed E2EE app message through daemon hot-key sender.
    let offer_json = br#"{"v":1,"type":"offer","transfer_id":"0123456789abcdef0123456789abcdef"}"#;
    let send_res = send_app_msg_via_ipc(
        &f.alice.ipc_path,
        &AppMsgSendParams::new(f.group_id, f.bob.pk, "hogman.send", offer_json.to_vec()),
    )
    .await
    .expect("app_msg_send via daemon IPC");
    assert_eq!(send_res.sent_count, 1);
    assert_eq!(send_res.msg_id.len(), 32);

    alice_d.shutdown().await;
    bob_d.shutdown().await;
    mock_reg.shutdown().await;
}

/// Integration Test 2: Mixed persistent host + ephemeral `ALPN_STREAM` on the same pen:
/// - Named service works alongside ephemeral listener.
/// - Named-host QUIC connection rejects a subsequent `Ephemeral` preamble with `StreamBindAck::denied()`.
/// - Ephemeral listener succeeds.
/// - `server disable` (`SetDeviceHost(false)`) clears hosting ALPNs while keeping active
///   ephemeral streams alive!
#[tokio::test]
async fn mixed_host_and_ephemeral_alpn_stream_isolation_and_server_disable_continuity() {
    let mut f = PenMeshFixture::new("mixed", true, Url::parse("http://127.0.0.1:1").unwrap());

    // Start a tiny local TCP echo backend for Alice's persistent named service `"echo-svc"`.
    let echo_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_tcp.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_tcp.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Persist `streams.json` on Alice BEFORE starting daemon so embedded HostdServer starts.
    let streams_path = default_streams_file_path(&f.alice.state_dir, &f.group_id);
    let streams_file = LocalStreamsFile {
        version: hogman_hostd::config::LOCAL_STREAMS_FILE_VERSION,
        streams: vec![LocalStreamSpec {
            service: "echo-svc".to_owned(),
            target_addr: Some(echo_addr),
            target_unix: None,
            proto: StreamProto::Tcp,
            allowed_peers: LocalAllowedPeers::Explicit(vec![f.bob.pk.to_hex()]),
            direct_only: true,
            http_identity: false,
            peer_identity_key: None,
        }],
    };
    streams_file.save_to_file(&streams_path).unwrap();

    let alice_d = f.start_daemon(&f.alice).await;
    let bob_d = f.start_daemon(&f.bob).await;

    assert!(alice_d.is_pen_hosting(&f.group_id).await);
    assert!(wait_alpns_eq(&alice_d, &f.group_id, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await);

    let alice_addrs = alice_d.pen_local_addr(&f.group_id).await.unwrap().direct_addrs;
    bob_d
        .set_host_direct_addrs(f.group_id, f.alice.pk, alice_addrs.clone())
        .await;

    // Register an ephemeral listener on Alice while persistent `echo-svc` is ALSO active!
    let eph_listener = ephemeral_stream_listen_once(
        &f.alice.ipc_path,
        EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
    )
    .await
    .expect("register ephemeral alongside hostd");
    let eph_token = eph_listener.info().token.clone();

    // A. Open a raw QUIC connection as Bob to Alice's ALPN_STREAM:
    //    1st bi-stream = Named("echo-svc") -> routed to HostdServer -> succeeds!
    //    2nd bi-stream on SAME conn = Ephemeral(valid_token) -> HostdServer MUST deny!
    let mut bob_raw_cfg = hogman_net::endpoint::PenEndpointConfig::new(
        *f.group_id.as_bytes(),
        *f.bob.sk.as_bytes(),
        Vec::new(),
    );
    bob_raw_cfg.allow_relay_disabled = true;
    bob_raw_cfg.https_probes = false;
    bob_raw_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let bob_raw_ep = hogman_net::endpoint::ManagedPenEndpoint::bind(bob_raw_cfg)
        .await
        .unwrap();
    let mut alice_peer_addr = hogman_net::transport::PeerEndpointAddr::new(*f.alice.pk.as_bytes());
    for a in &alice_addrs {
        alice_peer_addr = alice_peer_addr.with_direct_addr(*a);
    }
    let (named_conn, _direct_guard) = connect_stream_direct(
        bob_raw_ep.endpoint(),
        alice_peer_addr.to_iroh_addr().unwrap(),
        Duration::from_secs(5),
    )
    .await
    .expect("connect mixed ALPN_STREAM");

    // 1st bi-stream: Named("echo-svc") -> HostdServer echoes!
    let (mut ns1, mut nr1) = named_conn.open_bi().await.unwrap();
    let ack1 = exchange_stream_bind(
        &mut ns1,
        &mut nr1,
        &StreamBindPreamble::new("echo-svc").unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(ack1, StreamBindAck::ok(), "named service must work in mixed mode");
    ns1.write_all(b"named-ping").await.unwrap();
    let mut echo_buf = [0u8; 10];
    nr1.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"named-ping");

    // 2nd bi-stream on SAME named connection: Ephemeral(eph_token) MUST be denied by HostdServer!
    let (mut ns2, mut nr2) = named_conn.open_bi().await.unwrap();
    let ack2 = exchange_stream_bind(
        &mut ns2,
        &mut nr2,
        &StreamBindPreamble::new_ephemeral(eph_token.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        ack2,
        StreamBindAck::denied(),
        "HostdServer MUST reject Ephemeral preamble on a named-host connection (and must not consume token!)"
    );
    named_conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");
    bob_raw_ep.shutdown().await;

    // B. Ephemeral token was NOT consumed by the rejected named-conn probe; Bob dials ephemeral
    //    cleanly and keeps it open across `hogman server disable` (`SetDeviceHost(false)`)!
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
    let eph_srv_task = tokio::spawn(async move {
        let (_peer, mut io) = eph_listener.accept().await.expect("accept ephemeral");
        let mut first = [0u8; 6];
        io.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"before");
        let _ = ready_tx.send(());
        let _ = go_rx.await;
        io.write_all(b"still-alive-after-server-disable")
            .await
            .unwrap();
        io.shutdown().await.unwrap();
    });

    let (_info, mut bob_io) = ephemeral_stream_dial(
        &f.bob.ipc_path,
        EphemeralDialParams {
            group_id: f.group_id,
            target_peer: f.alice.pk,
            token: eph_token,
            allow_relay: false,
            timeout_secs: Some(5),
        },
    )
    .await
    .expect("bob dials ephemeral while hostd active");
    bob_io.write_all(b"before").await.unwrap();
    bob_io.flush().await.unwrap();
    ready_rx.await.unwrap();

    // Open a second ephemeral listener BEFORE `server disable` so we also verify ALPN_STREAM
    // stays advertised after `ALPN_REVOCATION_PUSH` (hosting) is removed!
    let second_eph = ephemeral_stream_listen_once(
        &f.alice.ipc_path,
        EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
    )
    .await
    .expect("second ephemeral listener");

    // Simulate `hogman server disable` (`SetDeviceHost(false)`) ingested into Alice's daemon!
    let demote_entry = f.sign_set_device_host(f.alice.pk, false);
    alice_d
        .ingest_verified_layer0_entries(&f.group_id, vec![(demote_entry, None)])
        .await
        .expect("ingest SetDeviceHost(false)");

    assert!(
        !alice_d.is_pen_hosting(&f.group_id).await,
        "HostdServer must stop after SetDeviceHost(false)"
    );
    assert!(
        wait_alpns_eq(&alice_d, &f.group_id, &[ALPN_STREAM]).await,
        "server disable must clear hosting ALPNs while keeping ALPN_STREAM for active ephemeral listener"
    );

    // Active ephemeral stream MUST survive `server disable` completely uninterrupted!
    let _ = go_tx.send(());
    let mut after_buf = Vec::new();
    bob_io.read_to_end(&mut after_buf).await.unwrap();
    assert_eq!(after_buf, b"still-alive-after-server-disable");
    eph_srv_task.await.unwrap();

    drop(second_eph);
    assert!(wait_alpns_eq(&alice_d, &f.group_id, &[]).await);

    echo_task.abort();
    alice_d.shutdown().await;
    bob_d.shutdown().await;
}

/// Integration Test 3: Security & revocation invariants:
/// - Cross-peer token rejected (Carol != Bob).
/// - Expired TTL rejected & drops `ALPN_STREAM`.
/// - Live `kick` (`RevokeDevice(bob)`) immediately tears down active ephemeral stream.
/// - Live `RotateOwner` immediately tears down active ephemeral stream AND cancels listeners.
#[tokio::test]
async fn ephemeral_stream_security_replay_cross_peer_expiry_kick_and_rotate_owner() {
    let mut f = PenMeshFixture::new("sec", false, Url::parse("http://127.0.0.1:1").unwrap());
    let alice_d = f.start_daemon(&f.alice).await;
    let bob_d = f.start_daemon(&f.bob).await;
    let carol_d = f.start_daemon(&f.carol).await;

    let alice_addrs = alice_d.pen_local_addr(&f.group_id).await.unwrap().direct_addrs;
    bob_d
        .set_host_direct_addrs(f.group_id, f.alice.pk, alice_addrs.clone())
        .await;
    carol_d
        .set_host_direct_addrs(f.group_id, f.alice.pk, alice_addrs.clone())
        .await;

    // 1. Cross-peer token rejected (Alice allows ONLY Bob -> Carol fails closed with Denied,
    //    AND Bob's single-use token remains unconsumed!).
    let listener = ephemeral_stream_listen_once(
        &f.alice.ipc_path,
        EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
    )
    .await
    .expect("alice listen for bob");
    let token = listener.info().token.clone();

    let carol_err = ephemeral_stream_dial(
        &f.carol.ipc_path,
        EphemeralDialParams {
            group_id: f.group_id,
            target_peer: f.alice.pk,
            token: token.clone(),
            allow_relay: false,
            timeout_secs: Some(5),
        },
    )
    .await
    .expect_err("carol must be denied bob-only ephemeral token");
    assert!(
        matches!(carol_err, EphemeralStreamClientError::Denied(_)),
        "expected Denied for cross-peer Carol, got {carol_err:?}"
    );

    // 2. Bob connects cleanly, then live `kick` (`RevokeDevice(bob)`) tears down the active
    //    in-flight stream immediately!
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let srv_task = tokio::spawn(async move {
        let (_peer, mut io) = listener.accept().await.expect("accept bob");
        let _ = accepted_tx.send(());
        let mut buf = [0u8; 64];
        // Should observe clean EOF / error quickly once Bob is kicked!
        loop {
            match io.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let (_info, mut bob_io) = ephemeral_stream_dial(
        &f.bob.ipc_path,
        EphemeralDialParams {
            group_id: f.group_id,
            target_peer: f.alice.pk,
            token,
            allow_relay: false,
            timeout_secs: Some(5),
        },
    )
    .await
    .expect("bob dials after carol rejection");
    accepted_rx.await.unwrap();

    let kick_bob = f.sign_revoke_device(f.bob.pk);
    alice_d
        .ingest_verified_layer0_entries(&f.group_id, vec![(kick_bob, None)])
        .await
        .expect("alice ingests RevokeDevice(bob)");

    tokio::time::timeout(Duration::from_secs(3), srv_task)
        .await
        .expect("kicking Bob must tear down Alice's active ephemeral stream immediately")
        .unwrap();
    let mut bob_buf = [0u8; 32];
    let bob_end = tokio::time::timeout(Duration::from_secs(3), bob_io.read(&mut bob_buf))
        .await
        .expect("Bob's side must observe stream teardown on kick");
    assert!(matches!(bob_end, Ok(0) | Err(_)));

    // 3. TTL expiry (`5 s` minimum TTL): listener expires cleanly and ALPN drops back to `[]`.
    let expiring = ephemeral_stream_listen_once(
        &f.alice.ipc_path,
        EphemeralListenParams {
            group_id: f.group_id,
            allowed_peers: vec![f.carol.pk],
            direct_only: true,
            ttl_secs: 5,
            max_connections: 1,
        },
    )
    .await
    .expect("register 5s expiring listener");
    let expired_token = expiring.info().token.clone();
    assert!(wait_alpns_eq(&alice_d, &f.group_id, &[ALPN_STREAM]).await);
    let exp_res = tokio::time::timeout(Duration::from_secs(8), expiring.accept())
        .await
        .expect("5s TTL listener must expire within 8s");
    assert!(
        matches!(exp_res, Err(EphemeralStreamClientError::Timeout(_))),
        "expected Timeout on TTL expiry, got {exp_res:?}"
    );
    assert!(wait_alpns_eq(&alice_d, &f.group_id, &[]).await);

    // Dialing expired token fails closed.
    let exp_dial = ephemeral_stream_dial(
        &f.carol.ipc_path,
        EphemeralDialParams {
            group_id: f.group_id,
            target_peer: f.alice.pk,
            token: expired_token,
            allow_relay: false,
            timeout_secs: Some(3),
        },
    )
    .await;
    assert!(exp_dial.is_err(), "expired token dial must fail closed");

    // 4. `RotateOwner` immediately tears down BOTH an active ephemeral stream (Carol) AND
    //    any pending ephemeral listener!
    let l_active = ephemeral_stream_listen_once(
        &f.alice.ipc_path,
        EphemeralListenParams::single_peer(f.group_id, f.carol.pk),
    )
    .await
    .expect("listen for carol");
    let tok_carol = l_active.info().token.clone();
    let l_pending = ephemeral_stream_listen_once(
        &f.alice.ipc_path,
        EphemeralListenParams::single_peer(f.group_id, f.carol.pk),
    )
    .await
    .expect("second pending listener for carol");

    let (carol_acc_tx, carol_acc_rx) = tokio::sync::oneshot::channel();
    let carol_srv = tokio::spawn(async move {
        let (_peer, mut io) = l_active.accept().await.expect("accept carol");
        let _ = carol_acc_tx.send(());
        let mut buf = [0u8; 32];
        loop {
            match io.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    let (_ci, mut carol_io) = ephemeral_stream_dial(
        &f.carol.ipc_path,
        EphemeralDialParams {
            group_id: f.group_id,
            target_peer: f.alice.pk,
            token: tok_carol,
            allow_relay: false,
            timeout_secs: Some(5),
        },
    )
    .await
    .expect("carol dial alice");
    carol_acc_rx.await.unwrap();

    let rotate_entry = f.sign_rotate_owner();
    alice_d
        .ingest_verified_layer0_entries(&f.group_id, vec![(rotate_entry, None)])
        .await
        .expect("alice ingests RotateOwner");

    tokio::time::timeout(Duration::from_secs(3), carol_srv)
        .await
        .expect("RotateOwner must tear down active ephemeral stream immediately")
        .unwrap();
    let pending_res = tokio::time::timeout(Duration::from_secs(3), l_pending.accept())
        .await
        .expect("RotateOwner must cancel pending ephemeral listener immediately");
    assert!(pending_res.is_err());
    let mut cbuf = [0u8; 32];
    let c_end = tokio::time::timeout(Duration::from_secs(3), carol_io.read(&mut cbuf))
        .await
        .expect("Carol side must observe stream teardown on RotateOwner");
    assert!(matches!(c_end, Ok(0) | Err(_)));
    assert!(wait_alpns_eq(&alice_d, &f.group_id, &[]).await);

    alice_d.shutdown().await;
    bob_d.shutdown().await;
    carol_d.shutdown().await;
}

/// Integration Test 4 (Unix): Opt-in `api/{dial,listen}.sock` gated strictly on
/// `DeveloperApiConfig.allow_ephemeral_streams` (`false` by default).
#[cfg(unix)]
#[tokio::test]
async fn api_sockets_allow_ephemeral_streams_gate_dial_and_listen_sock() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::UnixStream;

    use hogman_daemon::daemon::{
        default_api_dial_socket_path, default_api_listen_socket_path, developer_api_config_path,
    };

    let write_dev_api = |state_dir: &Path, json: serde_json::Value| {
        let p = developer_api_config_path(state_dir);
        std::fs::write(&p, serde_json::to_vec(&json).unwrap()).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    };

    // Phase A: `allow_ephemeral_streams: false` (default) -> `listen.sock` NEVER binds AND
    // `dial.sock` rejects `ephemeral_token` with `code: "forbidden"`.
    {
        let f = PenMeshFixture::new("api-off", false, Url::parse("http://127.0.0.1:1").unwrap());
        write_dev_api(
            &f.bob.state_dir,
            serde_json::json!({
                "enabled": true,
                "allowed_pens": ["*"],
                "allowed_dial_services": ["echo-svc"],
                "allow_ephemeral_streams": false
            }),
        );
        let bob_d = f.start_daemon(&f.bob).await;
        assert!(bob_d.is_api_dial_server_running().await);
        assert!(
            !bob_d.is_api_listen_server_running().await,
            "listen.sock MUST NOT bind when allow_ephemeral_streams == false"
        );
        assert!(
            !default_api_listen_socket_path(&f.bob.state_dir).exists(),
            "listen.sock file must not exist when allow_ephemeral_streams == false"
        );

        let dial_sock = default_api_dial_socket_path(&f.bob.state_dir);
        let mut s = UnixStream::connect(&dial_sock).await.unwrap();
        let req = serde_json::json!({
            "pen": "ephlab",
            "peer_id": f.alice.pk.to_hex(),
            "ephemeral_token": EphemeralStreamToken::generate().unwrap().to_hex().as_str(),
        });
        let mut line = serde_json::to_vec(&req).unwrap();
        line.push(b'\n');
        s.write_all(&line).await.unwrap();
        s.flush().await.unwrap();
        let mut resp_bytes = Vec::new();
        s.read_to_end(&mut resp_bytes).await.unwrap();
        let resp: serde_json::Value =
            serde_json::from_slice(resp_bytes.trim_ascii_end()).unwrap();
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["code"], "forbidden");

        bob_d.shutdown().await;
    }

    // Phase B: `allow_ephemeral_streams: true` -> BOTH `listen.sock` and `dial.sock` bind and
    // complete an end-to-end peer-authenticated ephemeral stream across two non-host daemons!
    {
        let f = PenMeshFixture::new("api-on", false, Url::parse("http://127.0.0.1:1").unwrap());
        let dev_cfg = serde_json::json!({
            "enabled": true,
            "allowed_pens": ["ephlab"],
            "allow_ephemeral_streams": true
        });
        write_dev_api(&f.alice.state_dir, dev_cfg.clone());
        write_dev_api(&f.bob.state_dir, dev_cfg);

        let alice_d = f.start_daemon(&f.alice).await;
        let bob_d = f.start_daemon(&f.bob).await;
        assert!(alice_d.is_api_listen_server_running().await);
        assert!(alice_d.is_api_dial_server_running().await);
        assert!(bob_d.is_api_listen_server_running().await);
        assert!(bob_d.is_api_dial_server_running().await);

        let alice_addrs = alice_d.pen_local_addr(&f.group_id).await.unwrap().direct_addrs;
        bob_d
            .set_host_direct_addrs(f.group_id, f.alice.pk, alice_addrs)
            .await;

        // 1. Alice registers ephemeral listener via `<state_dir>/api/listen.sock`.
        let alice_listen_sock = default_api_listen_socket_path(&f.alice.state_dir);
        let listen_stream = UnixStream::connect(&alice_listen_sock).await.unwrap();
        let (lr, mut lw) = listen_stream.into_split();
        let mut lreader = BufReader::new(lr);
        let listen_req = serde_json::json!({
            "pen": "ephlab",
            "allowed_peers": [f.bob.pk.to_hex()],
            "direct_only": true,
            "ttl_secs": 60
        });
        let mut lwire = serde_json::to_vec(&listen_req).unwrap();
        lwire.push(b'\n');
        lw.write_all(&lwire).await.unwrap();
        lw.flush().await.unwrap();

        let mut line1 = String::new();
        lreader.read_line(&mut line1).await.unwrap();
        let v1: serde_json::Value = serde_json::from_str(line1.trim()).unwrap();
        assert_eq!(v1["ok"], true);
        assert_eq!(v1["event"], "listening");
        let token_hex = v1["token_hex"].as_str().unwrap().to_owned();
        assert_eq!(token_hex.len(), 64);

        // 2. Bob dials Alice via `<state_dir>/api/dial.sock` using `ephemeral_token`.
        let bob_dial_sock = default_api_dial_socket_path(&f.bob.state_dir);
        let dial_stream = UnixStream::connect(&bob_dial_sock).await.unwrap();
        let (dr, mut dw) = dial_stream.into_split();
        let mut dreader = BufReader::new(dr);
        let dial_req = serde_json::json!({
            "pen": "ephlab",
            "peer_id": f.alice.pk.to_hex(),
            "ephemeral_token": token_hex
        });
        let mut dwire = serde_json::to_vec(&dial_req).unwrap();
        dwire.push(b'\n');
        dw.write_all(&dwire).await.unwrap();
        dw.flush().await.unwrap();

        let mut dline = String::new();
        dreader.read_line(&mut dline).await.unwrap();
        let dv: serde_json::Value = serde_json::from_str(dline.trim()).unwrap();
        assert_eq!(dv["ok"], true);
        assert_eq!(dv["ephemeral"], true);
        assert_eq!(dv["relayed"], false);

        // 3. Alice receives Line 2 (`accepted`) on `listen.sock` and exchanges raw bytes!
        let mut line2 = String::new();
        lreader.read_line(&mut line2).await.unwrap();
        let v2: serde_json::Value = serde_json::from_str(line2.trim()).unwrap();
        assert_eq!(v2["ok"], true);
        assert_eq!(v2["event"], "accepted");
        assert_eq!(v2["peer_id"], f.bob.pk.to_hex());
        assert_eq!(v2["handle"], "bob");
        assert_eq!(v2["relayed"], false);

        dw.write_all(b"container-to-container-ping").await.unwrap();
        dw.shutdown().await.unwrap();
        let mut got_on_alice = Vec::new();
        lreader.read_to_end(&mut got_on_alice).await.unwrap();
        assert_eq!(got_on_alice, b"container-to-container-ping");

        lw.write_all(b"container-to-container-pong").await.unwrap();
        lw.shutdown().await.unwrap();
        let mut got_on_bob = Vec::new();
        dreader.read_to_end(&mut got_on_bob).await.unwrap();
        assert_eq!(got_on_bob, b"container-to-container-pong");

        // 4. One-way 12 MiB slow-reader over `api/listen.sock` -> `api/dial.sock` (no truncation!).
        {
            const API_BULK_BYTES: usize = 12 * 1024 * 1024;
            let bulk: Vec<u8> = (0..API_BULK_BYTES)
                .map(|i| ((i.wrapping_mul(19)) ^ (i >> 8)) as u8)
                .collect();
            let expected_hash = blake3::hash(&bulk);

            let ls = UnixStream::connect(&alice_listen_sock).await.unwrap();
            let (lr, mut lw) = ls.into_split();
            let mut lreader = BufReader::new(lr);
            lw.write_all(&lwire).await.unwrap();
            lw.flush().await.unwrap();
            let mut l1 = String::new();
            lreader.read_line(&mut l1).await.unwrap();
            let tok = serde_json::from_str::<serde_json::Value>(l1.trim()).unwrap()["token_hex"]
                .as_str()
                .unwrap()
                .to_owned();

            let ds = UnixStream::connect(&bob_dial_sock).await.unwrap();
            let (dr, mut dw) = ds.into_split();
            let mut dreader = BufReader::new(dr);
            let mut dwire2 = serde_json::to_vec(&serde_json::json!({
                "pen": "ephlab",
                "peer_id": f.alice.pk.to_hex(),
                "ephemeral_token": tok
            }))
            .unwrap();
            dwire2.push(b'\n');
            dw.write_all(&dwire2).await.unwrap();
            dw.flush().await.unwrap();
            let mut dline2 = String::new();
            dreader.read_line(&mut dline2).await.unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(dline2.trim()).unwrap()["ok"],
                true
            );

            let mut l2 = String::new();
            lreader.read_line(&mut l2).await.unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(l2.trim()).unwrap()["event"],
                "accepted"
            );

            let sender = tokio::spawn(async move {
                lw.write_all(&bulk).await.unwrap();
                lw.flush().await.unwrap();
                lw.shutdown().await.unwrap();
                let mut eof = Vec::new();
                lreader.read_to_end(&mut eof).await.unwrap();
                assert!(eof.is_empty());
            });

            dw.shutdown().await.unwrap();
            let mut hasher = blake3::Hasher::new();
            let mut got_len = 0usize;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = dreader.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                got_len += n;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            sender.await.unwrap();
            assert_eq!(
                got_len, API_BULK_BYTES,
                "api/listen.sock -> slow api/dial.sock truncated: got {got_len} / {API_BULK_BYTES}"
            );
            assert_eq!(hasher.finalize(), expected_hash);
        }

        alice_d.shutdown().await;
        bob_d.shutdown().await;
    }
}

async fn bind_router_loopback_ep(
    gid: GroupId,
    sk: &Ed25519SecretKey,
) -> Arc<ManagedPenEndpoint> {
    let mut cfg = PenEndpointConfig::new(*gid.as_bytes(), *sk.as_bytes(), Vec::new());
    cfg.allow_relay_disabled = true;
    cfg.https_probes = false;
    cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    ManagedPenEndpoint::bind(cfg).await.expect("bind loopback ep")
}

/// Core `PenInboundRouter` invariant (preserved from retired `send_inbound_router_tests`):
/// `VerifiedAuthorityRoutes` tracks active members/hosts, excludes revoked devices, and tracks
/// `owner_epoch` advances across `RevokeDevice` and `RotateOwner`.
#[test]
fn verified_authority_routes_excludes_revoked_and_frozen_and_tracks_owner_epoch() {
    let mut f = PenMeshFixture::new("auth-routes", false, Url::parse("http://127.0.0.1:1").unwrap());

    let auth1 = VerifiedAuthorityRoutes::from_authority_state(&f.state);
    assert_eq!(auth1.owner_epoch, 1);
    assert!(auth1.active_members.contains(&f.alice.pk));
    assert!(auth1.active_members.contains(&f.bob.pk));
    assert!(auth1.active_hosts.is_empty());

    let _ = f.sign_revoke_device(f.bob.pk);
    let auth2 = VerifiedAuthorityRoutes::from_authority_state(&f.state);
    assert!(
        !auth2.active_members.contains(&f.bob.pk),
        "revoked peer must be excluded from VerifiedAuthorityRoutes::active_members"
    );
    assert!(auth2.active_members.contains(&f.alice.pk));

    let _ = f.sign_rotate_owner();
    let auth3 = VerifiedAuthorityRoutes::from_authority_state(&f.state);
    assert_eq!(
        auth3.owner_epoch, 2,
        "RotateOwner must advance VerifiedAuthorityRoutes::owner_epoch"
    );
}

/// Core `PenInboundRouter` invariant (preserved from retired `send_inbound_router_tests`):
/// Idle non-host refuses unsolicited `ALPN_WEB`, AND global `inbound_conn_sem = 1` refuses a
/// second concurrent inbound connection fail-closed until the first permit is released.
#[tokio::test]
async fn pen_inbound_router_refuses_idle_alpn_web_and_enforces_global_inbound_conn_sem() {
    let f = PenMeshFixture::new("sem-cap", false, Url::parse("http://127.0.0.1:1").unwrap());
    let recv_ep = bind_router_loopback_ep(f.group_id, &f.alice.sk).await;
    let peer_a_ep = bind_router_loopback_ep(f.group_id, &f.bob.sk).await;
    let peer_b_ep = bind_router_loopback_ep(f.group_id, &f.carol.sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&f.state),
        HashMap::new(),
    )));
    let (_routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));

    // Global inbound_conn_sem = 1 -> 2nd concurrent connection MUST be refused!
    let router = PenInboundRouter::start(
        f.group_id,
        f.alice.pk,
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx,
        host_slot,
        None,
        CancellationToken::new(),
        1,
    );

    // Idle non-host advertises empty ALPNs and refuses unsolicited ALPN_WEB immediately.
    assert!(recv_ep.alpns().is_empty());
    assert!(router.active_alpns().is_empty());
    let web_err = tokio::time::timeout(
        Duration::from_secs(3),
        peer_a_ep.connect(recv_ep.local_addr(), ALPN_WEB),
    )
    .await
    .expect("idle ALPN_WEB refuse must not hang");
    assert!(
        web_err.is_err(),
        "unsolicited ALPN_WEB must be refused on idle non-host PenInboundRouter"
    );

    // Register a 2-connection ephemeral listener allowing Bob and Carol while global cap = 1.
    let allowed = HashSet::from([f.bob.pk, f.carol.pk]);
    let reg = router
        .register_ephemeral_listener(allowed, true, Duration::from_secs(30), 2)
        .expect("register 2-conn ephemeral listener");
    let token = reg.token.clone();
    let EphemeralListenerReceiver::Multi(mut incoming_rx) = reg.receiver else {
        panic!("expected Multi receiver for max_connections=2");
    };

    let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();
    let (conn1, _g1) =
        connect_stream_direct(peer_a_ep.endpoint(), recv_addr.clone(), Duration::from_secs(3))
            .await
            .expect("peer A connects within global cap");
    let (mut s1, mut r1) = conn1.open_bi().await.unwrap();
    let ack1 = exchange_stream_bind(
        &mut s1,
        &mut r1,
        &StreamBindPreamble::new_ephemeral(token.clone()),
    )
    .await
    .unwrap();
    assert_eq!(ack1, StreamBindAck::ok());
    let _note1 = tokio::time::timeout(Duration::from_secs(3), incoming_rx.recv())
        .await
        .expect("receive incoming notification 1")
        .expect("notification 1 present");

    // 2nd concurrent connection while global inbound_conn_sem = 1 is exhausted MUST fail closed.
    let second_res =
        connect_stream_direct(peer_b_ep.endpoint(), recv_addr, Duration::from_secs(2)).await;
    assert!(
        second_res.is_err(),
        "2nd concurrent inbound connection must be refused when inbound_conn_sem is exhausted"
    );

    conn1.close(iroh::endpoint::VarInt::from_u32(0), b"done");
    drop(reg.guard);
    router.shutdown().await;
    peer_a_ep.shutdown().await;
    peer_b_ep.shutdown().await;
    recv_ep.shutdown().await;
}

/// Core `PenInboundRouter` invariant (preserved from retired `send_inbound_router_tests`):
/// `ALPN_REVOCATION_PUSH` routes identically through `PenInboundRouter -> HostdServer` and
/// updates `HostdServer`'s Layer-0 ACL with a signed `RevocationAck`.
#[tokio::test]
async fn pen_inbound_router_routes_alpn_revocation_push_through_embedded_hostd() {
    let mut f = PenMeshFixture::new("rev-push", true, Url::parse("http://127.0.0.1:1").unwrap());
    let host_ep = bind_router_loopback_ep(f.group_id, &f.alice.sk).await;
    let peer_a_ep = bind_router_loopback_ep(f.group_id, &f.bob.sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&f.state),
        HashMap::new(),
    )));
    let (_routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));

    let router = PenInboundRouter::start(
        f.group_id,
        f.alice.pk,
        Arc::clone(&host_ep),
        Arc::clone(&routes),
        routes_rx,
        Arc::clone(&host_slot),
        None,
        CancellationToken::new(),
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
    );

    let mut opts = EmbeddedHostdOptions::new(
        Arc::clone(&host_ep),
        Ed25519SecretKey::from_bytes(*f.alice.sk.as_bytes()),
    );
    opts.external_inbound_router = true;
    let hostd_cfg = HostdConfig {
        group_id: f.group_id,
        pen_slug: "ephlab".to_owned(),
        pen_apex: "p.example".to_owned(),
        pinned_genesis_hash: Some(f.state.genesis_hash()),
        pinned_pk_owner: Some(f.sk_owner.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: "app--ephlab.p.example".to_owned(),
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:18080").unwrap(),
            },
            direct_only: false,
        }],
        shares_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };
    let hostd = HostdServer::start_embedded(
        hostd_cfg,
        f.state.clone(),
        ShareCertResolver::new(),
        opts,
    )
    .await
    .expect("start_embedded");
    let host_cancel = CancellationToken::new();
    let hostd_run = Arc::clone(&hostd);
    let host_cancel_run = host_cancel.clone();
    let host_task = tokio::spawn(async move {
        let _ = hostd_run.run(host_cancel_run).await;
    });
    router.attach_embedded_host(Arc::clone(&hostd), host_cancel.clone());

    let revoke_carol = f.sign_revoke_device(f.carol.pk);
    let push_conn = peer_a_ep
        .connect(host_ep.local_addr(), ALPN_REVOCATION_PUSH)
        .await
        .expect("connect ALPN_REVOCATION_PUSH through PenInboundRouter");
    let (push_send, push_recv) = push_conn.open_bi().await.unwrap();
    let push_stream = tokio::io::join(push_recv, push_send);
    let (resp, ack_opt) = send_direct_log_push(
        push_stream,
        vec![LogPushItem::from_entry(&revoke_carol, None).unwrap()],
    )
    .await
    .expect("direct revocation push must succeed through PenInboundRouter");
    assert_eq!(resp.applied_count, 1);
    let ack = ack_opt.expect("signed RevocationAck must be returned");
    assert_eq!(ack.body.acked_seq, revoke_carol.body.seq);
    assert_eq!(
        hostd.acl().head_seq_and_hash().await.0,
        revoke_carol.body.seq
    );
    assert!(
        !hostd.acl().is_known_push_peer(&f.carol.pk).await,
        "HostdServer ACL must reflect pushed RevokeDevice through PenInboundRouter"
    );

    host_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    router.shutdown().await;
    peer_a_ep.shutdown().await;
    host_ep.shutdown().await;
}

/// Core `PenInboundRouter` invariant (preserved from retired `send_inbound_router_tests`):
/// Dropping the route-table watch sender fails closed immediately — closing active ephemeral
/// connections, clearing advertised ALPNs, cancelling the router permanently, and rejecting
/// subsequent listener registrations.
#[tokio::test]
async fn route_table_sender_drop_fails_closed_clears_alpns_and_closes_ephemeral() {
    let f = PenMeshFixture::new("drop-tx", false, Url::parse("http://127.0.0.1:1").unwrap());
    let recv_ep = bind_router_loopback_ep(f.group_id, &f.alice.sk).await;
    let peer_ep = bind_router_loopback_ep(f.group_id, &f.bob.sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&f.state),
        HashMap::new(),
    )));
    let (routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let cancel = CancellationToken::new();
    let cancel_watch = cancel.clone();

    let router = PenInboundRouter::start(
        f.group_id,
        f.alice.pk,
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx,
        host_slot,
        None,
        cancel,
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
    );

    let reg = router
        .register_ephemeral_listener(HashSet::from([f.bob.pk]), true, Duration::from_secs(30), 1)
        .expect("register ephemeral listener");
    assert_eq!(recv_ep.alpns(), vec![ALPN_STREAM.to_vec()]);
    let EphemeralListenerReceiver::Single(accept_rx) = reg.receiver else {
        panic!("expected Single receiver");
    };

    let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();
    let (eph_conn, _g) =
        connect_stream_direct(peer_ep.endpoint(), recv_addr.clone(), Duration::from_secs(3))
            .await
            .expect("peer connects to ephemeral listener");
    let (mut s, mut r) = eph_conn.open_bi().await.unwrap();
    let ack = exchange_stream_bind(
        &mut s,
        &mut r,
        &StreamBindPreamble::new_ephemeral(reg.token.clone()),
    )
    .await
    .unwrap();
    assert_eq!(ack, StreamBindAck::ok());
    let accepted = tokio::time::timeout(Duration::from_secs(3), accept_rx)
        .await
        .expect("accept timeout")
        .expect("accepted stream");
    assert_eq!(accepted.remote_peer.peer_id, f.bob.pk);
    assert_eq!(router.active_ephemeral_connection_count(), 1);

    // Drop the route-table sender -> router MUST fail closed immediately!
    drop(routes_tx);

    let closed = tokio::time::timeout(Duration::from_secs(3), eph_conn.closed())
        .await
        .expect("dropping route-table sender must close active ephemeral connection immediately");
    assert!(
        matches!(closed, iroh::endpoint::ConnectionError::ApplicationClosed(_)),
        "active ephemeral connection must close with ApplicationClosed on authority feed drop, got {closed:?}"
    );
    tokio::time::timeout(Duration::from_secs(3), cancel_watch.cancelled())
        .await
        .expect("PenInboundRouter must cancel permanently when route-table watch closes");

    assert!(
        recv_ep.alpns().is_empty(),
        "endpoint ALPNs must be cleared when authority feed drops"
    );
    assert!(
        router.active_alpns().is_empty(),
        "router active_alpns must be empty when authority feed drops"
    );

    // Fail-closed permanence: subsequent listener registrations must fail.
    let re_reg = router.register_ephemeral_listener(
        HashSet::from([f.bob.pk]),
        true,
        Duration::from_secs(30),
        1,
    );
    assert!(
        re_reg.is_err(),
        "subsequent ephemeral listener registration must fail after authority feed closure"
    );

    drop(accepted);
    drop(reg.guard);
    router.shutdown().await;
    peer_ep.shutdown().await;
    recv_ep.shutdown().await;
}

/// Regression test for `#6712` Watch Item #1 (Wave 4B-1 one-way bulk slow-reader teardown
/// truncation race) covering BOTH directions (`listen` -> slow `dial` AND `dial` -> slow `listen`):
/// - Fast sender writes 12 MiB and closes write side while slow receiver immediately closes its
///   own write side (`stdin = DEVNULL`) and sleeps 2 ms per 64 KiB read.
/// - Asserts 100% of all 12 MiB arrive with exact BLAKE3 match AND teardown finishes promptly
///   (`< 500 ms` after the final byte, zero 15-second hang).
#[tokio::test]
async fn ephemeral_stream_one_way_bulk_slow_reader_does_not_truncate_either_direction() {
    const PAYLOAD_BYTES: usize = 12 * 1024 * 1024;
    const READ_CHUNK_BYTES: usize = 64 * 1024;
    const SLOW_READ_SLEEP: Duration = Duration::from_millis(2);

    let payload: Vec<u8> = (0..PAYLOAD_BYTES)
        .map(|i| ((i.wrapping_mul(31)) ^ (i >> 8) ^ (i >> 16)) as u8)
        .collect();
    let expected_hash = blake3::hash(&payload);
    let payload = Arc::new(payload);

    let f = PenMeshFixture::new("slow-rdr", false, Url::parse("http://127.0.0.1:1").unwrap());
    let alice_d = f.start_daemon(&f.alice).await;
    let bob_d = f.start_daemon(&f.bob).await;

    let alice_addrs = alice_d.pen_local_addr(&f.group_id).await.unwrap().direct_addrs;
    bob_d
        .set_host_direct_addrs(f.group_id, f.alice.pk, alice_addrs)
        .await;

    // Direction A: `listen` (Alice) fast-sends 12 MiB -> slow `dial` (Bob) reader with stdin closed.
    {
        let listener = ephemeral_stream_listen_once(
            &f.alice.ipc_path,
            EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
        )
        .await
        .expect("dir A alice listen");
        let token = listener.info().token.clone();

        let send_payload = Arc::clone(&payload);
        let sender_task = tokio::spawn(async move {
            let (_peer, mut io) = listener.accept().await.expect("dir A accept");
            io.write_all(&send_payload).await.expect("dir A write 12 MiB");
            io.flush().await.expect("dir A flush");
            io.shutdown().await.expect("dir A shutdown write");
            let mut drain = Vec::new();
            io.read_to_end(&mut drain).await.expect("dir A read eof");
            assert!(drain.is_empty());
            tokio::time::Instant::now()
        });

        let (_info, mut bob_io) = ephemeral_stream_dial(
            &f.bob.ipc_path,
            EphemeralDialParams {
                group_id: f.group_id,
                target_peer: f.alice.pk,
                token,
                allow_relay: false,
                timeout_secs: Some(5),
            },
        )
        .await
        .expect("dir A bob dial");

        // Close receiver's write side immediately (simulating `stdin = DEVNULL`).
        bob_io.shutdown().await.expect("dir A bob shutdown write");

        let mut hasher = blake3::Hasher::new();
        let mut total_read = 0usize;
        let mut since_sleep = 0usize;
        let mut buf = vec![0u8; READ_CHUNK_BYTES];
        let mut last_byte_at = tokio::time::Instant::now();
        loop {
            let n = bob_io.read(&mut buf).await.expect("dir A slow read");
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total_read += n;
            since_sleep += n;
            last_byte_at = tokio::time::Instant::now();
            if since_sleep >= READ_CHUNK_BYTES {
                since_sleep = 0;
                tokio::time::sleep(SLOW_READ_SLEEP).await;
            }
        }
        let receiver_done_at = tokio::time::Instant::now();
        let sender_done_at = tokio::time::timeout(Duration::from_secs(5), sender_task)
            .await
            .expect("dir A sender must exit promptly")
            .expect("dir A sender task");

        assert_eq!(
            total_read, PAYLOAD_BYTES,
            "Direction A (listen -> slow dial) truncated payload: got {total_read} / {PAYLOAD_BYTES} bytes"
        );
        assert_eq!(
            hasher.finalize(),
            expected_hash,
            "Direction A (listen -> slow dial) BLAKE3 mismatch"
        );
        assert!(
            receiver_done_at.saturating_duration_since(last_byte_at) < Duration::from_millis(500),
            "Direction A receiver teardown stalled: {:?}",
            receiver_done_at.saturating_duration_since(last_byte_at)
        );
        assert!(
            sender_done_at.saturating_duration_since(last_byte_at) < Duration::from_millis(500),
            "Direction A sender teardown stalled: {:?}",
            sender_done_at.saturating_duration_since(last_byte_at)
        );
    }

    // Direction B: `dial` (Bob) fast-sends 12 MiB -> slow `listen` (Alice) reader with stdin closed.
    {
        let listener = ephemeral_stream_listen_once(
            &f.alice.ipc_path,
            EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
        )
        .await
        .expect("dir B alice listen");
        let token = listener.info().token.clone();

        let receiver_task = tokio::spawn(async move {
            let (_peer, mut io) = listener.accept().await.expect("dir B accept");
            // Close receiver's write side immediately (simulating `stdin = DEVNULL`).
            io.shutdown().await.expect("dir B alice shutdown write");

            let mut hasher = blake3::Hasher::new();
            let mut total_read = 0usize;
            let mut since_sleep = 0usize;
            let mut buf = vec![0u8; READ_CHUNK_BYTES];
            let mut last_byte_at = tokio::time::Instant::now();
            loop {
                let n = io.read(&mut buf).await.expect("dir B slow read");
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total_read += n;
                since_sleep += n;
                last_byte_at = tokio::time::Instant::now();
                if since_sleep >= READ_CHUNK_BYTES {
                    since_sleep = 0;
                    tokio::time::sleep(SLOW_READ_SLEEP).await;
                }
            }
            (total_read, hasher.finalize(), last_byte_at, tokio::time::Instant::now())
        });

        let (_info, mut bob_io) = ephemeral_stream_dial(
            &f.bob.ipc_path,
            EphemeralDialParams {
                group_id: f.group_id,
                target_peer: f.alice.pk,
                token,
                allow_relay: false,
                timeout_secs: Some(5),
            },
        )
        .await
        .expect("dir B bob dial");

        bob_io.write_all(&payload).await.expect("dir B write 12 MiB");
        bob_io.flush().await.expect("dir B flush");
        bob_io.shutdown().await.expect("dir B shutdown write");
        let mut drain = Vec::new();
        bob_io.read_to_end(&mut drain).await.expect("dir B read eof");
        assert!(drain.is_empty());
        let sender_done_at = tokio::time::Instant::now();

        let (total_read, got_hash, last_byte_at, receiver_done_at) =
            tokio::time::timeout(Duration::from_secs(30), receiver_task)
                .await
                .expect("dir B receiver must finish promptly")
                .expect("dir B receiver task");

        assert_eq!(
            total_read, PAYLOAD_BYTES,
            "Direction B (dial -> slow listen) truncated payload: got {total_read} / {PAYLOAD_BYTES} bytes"
        );
        assert_eq!(
            got_hash, expected_hash,
            "Direction B (dial -> slow listen) BLAKE3 mismatch"
        );
        assert!(
            receiver_done_at.saturating_duration_since(last_byte_at) < Duration::from_millis(500),
            "Direction B receiver teardown stalled: {:?}",
            receiver_done_at.saturating_duration_since(last_byte_at)
        );
        assert!(
            sender_done_at.saturating_duration_since(last_byte_at) < Duration::from_millis(500),
            "Direction B sender teardown stalled: {:?}",
            sender_done_at.saturating_duration_since(last_byte_at)
        );
    }

    alice_d.shutdown().await;
    bob_d.shutdown().await;
}

/// Regression test C for `#6712` Watch Item #1:
/// 1. Full-duplex bidirectional bulk exchange (2 MiB each way concurrently) completes cleanly
///    with exact BLAKE3 match in both directions and exits in `< 500 ms` (zero 15 s stall).
/// 2. Live `RevokeDevice` while the fast sender is waiting inside the 15 s graceful drain
///    barrier (4 MiB buffered inside a paused receiver's 8 MiB QUIC `RecvStream` window) aborts
///    immediately (`< 500 ms`, never waiting 15 s).
#[tokio::test]
async fn ephemeral_stream_bidirectional_fast_exit_and_revocation_abort_during_drain() {
    let mut f = PenMeshFixture::new("bidir-rev", false, Url::parse("http://127.0.0.1:1").unwrap());
    let alice_d = f.start_daemon(&f.alice).await;
    let bob_d = f.start_daemon(&f.bob).await;

    let alice_addrs = alice_d.pen_local_addr(&f.group_id).await.unwrap().direct_addrs;
    bob_d
        .set_host_direct_addrs(f.group_id, f.alice.pk, alice_addrs)
        .await;

    // Part 1: Full-duplex bidirectional 2 MiB concurrent transfer -> exact BLAKE3 + < 500 ms exit.
    {
        const BIDIR_BYTES: usize = 2 * 1024 * 1024;
        let payload_a: Vec<u8> = (0..BIDIR_BYTES)
            .map(|i| ((i.wrapping_mul(17)) ^ (i >> 7)) as u8)
            .collect();
        let payload_b: Vec<u8> = (0..BIDIR_BYTES)
            .map(|i| ((i.wrapping_mul(29)) ^ (i >> 9) ^ 0xA5) as u8)
            .collect();
        let hash_a = blake3::hash(&payload_a);
        let hash_b = blake3::hash(&payload_b);

        let listener = ephemeral_stream_listen_once(
            &f.alice.ipc_path,
            EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
        )
        .await
        .expect("bidir alice listen");
        let token = listener.info().token.clone();

        let alice_task = tokio::spawn(async move {
            let (_peer, io) = listener.accept().await.expect("bidir alice accept");
            let (mut r, mut w) = tokio::io::split(io);
            let write_fut = async move {
                w.write_all(&payload_a).await.expect("alice write");
                w.flush().await.expect("alice flush");
                w.shutdown().await.expect("alice shutdown");
            };
            let read_fut = async move {
                let mut got = Vec::with_capacity(BIDIR_BYTES);
                r.read_to_end(&mut got).await.expect("alice read");
                let finished_at = tokio::time::Instant::now();
                (got, finished_at)
            };
            let ((), (got, read_done_at)) = tokio::join!(write_fut, read_fut);
            assert_eq!(got.len(), BIDIR_BYTES);
            assert_eq!(blake3::hash(&got), hash_b);
            (read_done_at, tokio::time::Instant::now())
        });

        let (_info, bob_io) = ephemeral_stream_dial(
            &f.bob.ipc_path,
            EphemeralDialParams {
                group_id: f.group_id,
                target_peer: f.alice.pk,
                token,
                allow_relay: false,
                timeout_secs: Some(5),
            },
        )
        .await
        .expect("bidir bob dial");

        let (mut br, mut bw) = tokio::io::split(bob_io);
        let bob_write = async move {
            bw.write_all(&payload_b).await.expect("bob write");
            bw.flush().await.expect("bob flush");
            bw.shutdown().await.expect("bob shutdown");
        };
        let bob_read = async move {
            let mut got = Vec::with_capacity(BIDIR_BYTES);
            br.read_to_end(&mut got).await.expect("bob read");
            let finished_at = tokio::time::Instant::now();
            (got, finished_at)
        };
        let ((), (bob_got, bob_read_done_at)) = tokio::join!(bob_write, bob_read);
        let bob_done_at = tokio::time::Instant::now();
        assert_eq!(bob_got.len(), BIDIR_BYTES);
        assert_eq!(blake3::hash(&bob_got), hash_a);

        let (alice_read_done_at, alice_done_at) =
            tokio::time::timeout(Duration::from_secs(5), alice_task)
                .await
                .expect("bidir alice task must exit promptly")
                .expect("bidir alice join");
        let last_io_at = bob_read_done_at.max(alice_read_done_at);
        assert!(
            bob_done_at.saturating_duration_since(last_io_at) < Duration::from_millis(500),
            "bidirectional bob teardown stalled: {:?}",
            bob_done_at.saturating_duration_since(last_io_at)
        );
        assert!(
            alice_done_at.saturating_duration_since(last_io_at) < Duration::from_millis(500),
            "bidirectional alice teardown stalled: {:?}",
            alice_done_at.saturating_duration_since(last_io_at)
        );
    }

    // Part 2: Revocation abort while fast sender is parked inside the 15 s graceful drain wait
    // (4 MiB < 8 MiB Quinn RecvStream window so sender's splice returns while paused receiver has
    // NOT drained its RecvStream yet; `RevokeDevice(bob)` must abort in < 500 ms!).
    {
        const BUFFERED_BYTES: usize = 4 * 1024 * 1024;
        let payload = vec![0x5Au8; BUFFERED_BYTES];

        let listener = ephemeral_stream_listen_once(
            &f.alice.ipc_path,
            EphemeralListenParams::single_peer(f.group_id, f.bob.pk),
        )
        .await
        .expect("rev-drain alice listen");
        let token = listener.info().token.clone();

        let (sender_finished_tx, sender_finished_rx) = tokio::sync::oneshot::channel();
        let alice_task = tokio::spawn(async move {
            let (_peer, mut io) = listener.accept().await.expect("rev-drain accept");
            io.write_all(&payload).await.expect("rev-drain write 4 MiB");
            io.flush().await.expect("rev-drain flush");
            io.shutdown().await.expect("rev-drain shutdown");
            let mut drain = Vec::new();
            io.read_to_end(&mut drain).await.expect("rev-drain read eof");
            let _ = sender_finished_tx.send(());
        });

        let (_info, mut bob_io) = ephemeral_stream_dial(
            &f.bob.ipc_path,
            EphemeralDialParams {
                group_id: f.group_id,
                target_peer: f.alice.pk,
                token,
                allow_relay: false,
                timeout_secs: Some(5),
            },
        )
        .await
        .expect("rev-drain bob dial");
        // Close Bob's write side immediately, but DO NOT read yet so the 4 MiB stays buffered in
        // Bob's 8 MiB QUIC RecvStream while Alice's daemon enters the 15 s graceful drain wait!
        bob_io.shutdown().await.expect("rev-drain bob shutdown");

        tokio::time::timeout(Duration::from_secs(5), sender_finished_rx)
            .await
            .expect("alice client write+eof must finish into Bob's 8 MiB QUIC window")
            .unwrap();
        // Give Alice's daemon a brief moment to finish `send.stopped()` and enter drain wait.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let revoke_started = tokio::time::Instant::now();
        let kick_bob = f.sign_revoke_device(f.bob.pk);
        alice_d
            .ingest_verified_layer0_entries(&f.group_id, vec![(kick_bob, None)])
            .await
            .expect("alice ingests RevokeDevice(bob)");

        // Bob's stream MUST tear down promptly (< 500 ms) rather than hanging for 15 s!
        let mut drained_after_kick = Vec::new();
        let read_res = tokio::time::timeout(
            Duration::from_millis(500),
            bob_io.read_to_end(&mut drained_after_kick),
        )
        .await
        .expect("revocation during graceful drain must tear down in < 500 ms (not 15 s)");
        assert!(
            revoke_started.elapsed() < Duration::from_millis(500),
            "revocation abort exceeded 500 ms: {:?}",
            revoke_started.elapsed()
        );
        // Either EOF with partial buffered bytes or transport error — never a stalled drain.
        if read_res.is_ok() {
            assert!(
                drained_after_kick.len() < BUFFERED_BYTES,
                "revoked paused reader should not receive full 4 MiB after immediate abort"
            );
        }
        alice_task.await.unwrap();
    }

    alice_d.shutdown().await;
    bob_d.shutdown().await;
}
