//! Integration tests for PR 1 (`PenInboundRouter` + `ALPN_SEND` direct-only inbound routing):
//! - Non-host default OFF: advertises `alpns = []` and calls `incoming.refuse()` on unsolicited
//!   `ALPN_SEND` and `ALPN_WEB` before TLS/PQ/handler.
//! - Non-host send enabled: advertises ONLY `[ALPN_SEND]`, accepts an authorized Layer-0 active
//!   pen member (`is_host = false` on BOTH sides!), refuses hosting ALPNs (`ALPN_WEB`/`ALPN_GAME`/
//!   `ALPN_STREAM`/`ALPN_REVOCATION_PUSH`), and rejects unknown/revoked peers before handler.
//! - Ephemeral foreground receive refcount (`acquire_ephemeral_receive`): advertises `ALPN_SEND`
//!   while guards are held and immediately drops back to `[]` when the last guard drops.
//! - `HostdServer` equivalence & `hogman server disable` (`is_host: true -> false`):
//!   `PenInboundRouter` coexists with embedded `HostdServer` (`external_inbound_router = true`),
//!   enforces global `inbound_conn_sem` + per-peer caps + `ALPN_REVOCATION_PUSH`, and removing
//!   hosting (`is_host: true -> false`) strips hosting ALPNs WITHOUT stopping `PenInboundRouter`
//!   or killing an active `ALPN_SEND` connection.
//! - `kick` (`RevokeDevice`) and `RotateOwner` immediately terminate active `ALPN_SEND`
//!   connections with `SEND_CLOSE_CODE_REVOKED` and fire `on_peer_revoked` / `on_owner_rotated`.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;

use hogman_cli::daemon::{
    DEFAULT_PEN_MAX_INBOUND_CONNECTIONS, InboundSendContext, LivePenRouteTable,
    MAX_CONCURRENT_SEND_CONNS_PER_PEER, PenInboundRouter, SendConnectionHandler,
    VerifiedAuthorityRoutes, is_send_peer_authorized_in_state,
};
use hogman_dag::{
    ALPN_GAME, ALPN_SEND, ALPN_STREAM, ALPN_WEB, AddDeviceOp, AuthorityState, DirectorySnapshot,
    Ed25519PublicKey, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GroupId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, RevokeDeviceOp, RotateOwnerOp,
    SetDeviceHostOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
    sign_acme_owner_rotate, sign_device_pop, wrap_gmk,
};
use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, LogPushItem, send_direct_log_push};
use hogman_hostd::config::{HostdConfig, SetCookieGuardMode, ShareConfig, ShareScope, UpstreamTarget};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::sidecar::CaBundleConfig;
use hogman_hostd::ssrf::{IdentityHeaderConfig, UpstreamPolicy};
use hogman_hostd::stream_host::StreamHostRegistry;
use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
use hogman_net::NetError;
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::send::{
    DeclineReason, OfferDecision, SEND_CHUNK_BYTES, SEND_CLOSE_CODE_REVOKED, SEND_WIRE_VERSION,
    TransferKind, TransferOffer, connect_send_direct_with_budget, promote_send_receive_window,
};
use hogman_net::stream::{StreamBindAck, StreamBindPreamble, connect_stream_direct, exchange_stream_bind};
use hogman_net::transport::{PeerConnection, PenTransport};

struct TestPen {
    gid: GroupId,
    genesis_hash: EntryHash,
    owner_sk: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    gmk: Gmk,
    host_sk: Ed25519SecretKey,
    state: AuthorityState,
}

impl TestPen {
    fn new(initial_is_host: bool) -> Self {
        hogman_net::ensure_crypto_provider();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (gid, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();

        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let host_kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kp.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &gid, &host_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&gid, 1, 1, &gmk);
        let host_wrap = wrap_gmk(&gmk, &host_ek, &gid, 1, 1, &host_pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &gid,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &gmk,
            &gid,
            1,
            1,
            1,
            &owner_pk,
            &DirectorySnapshot::default(),
        )
        .unwrap();

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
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
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek,
                initial_device_pop: host_pop,
                initial_device_is_host: initial_is_host,
                initial_device_wrap: host_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let genesis_hash = genesis.entry_hash().unwrap();
        let state = AuthorityState::from_genesis(genesis).unwrap();
        Self {
            gid,
            genesis_hash,
            owner_sk,
            rec_bundle,
            gmk,
            host_sk,
            state,
        }
    }

    fn add_device(&mut self, is_host: bool) -> Ed25519SecretKey {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let ek = kp.public_key().unwrap();
        let pop = sign_device_pop(&sk, &self.gid, &ek).unwrap();
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.gid,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &pk,
        )
        .unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.gid,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        }
        .sign(&self.owner_sk)
        .unwrap();
        self.state.apply_entry(entry, None).unwrap();
        sk
    }

    fn revoke_device(&mut self, target_pk: Ed25519PublicKey) -> hogman_dag::SignedLogEntry {
        let next_gmk = Gmk::generate().unwrap();
        let next_gmk_epoch = self.state.gmk_epoch() + 1;
        let owner_epoch = self.state.owner_epoch();
        let rec_wrap = wrap_gmk(
            &next_gmk,
            &self.rec_bundle.ek_recovery,
            &self.gid,
            owner_epoch,
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &next_gmk,
            &self.gid,
            owner_epoch,
            next_gmk_epoch,
            self.state.head_seq() + 1,
            &self.owner_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.gid,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: target_pk,
                gmk_epoch: next_gmk_epoch,
                key_commit: compute_key_commit(&self.gid, owner_epoch, next_gmk_epoch, &next_gmk),
                recovery_wrap: rec_wrap,
                directory: dir,
                additional_device_pubkeys: BTreeSet::new(),
            })),
        }
        .sign(&self.owner_sk)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        self.gmk = next_gmk;
        entry
    }

    fn set_device_host(&mut self, target_pk: Ed25519PublicKey, is_host: bool) -> hogman_dag::SignedLogEntry {
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.gid,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: target_pk,
                is_host,
            }),
        }
        .sign(&self.owner_sk)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        entry
    }

    fn rotate_owner(&mut self, revoked_devices: BTreeSet<Ed25519PublicKey>) -> hogman_dag::SignedLogEntry {
        let new_owner_sk = Ed25519SecretKey::generate().unwrap();
        let new_owner_pk = new_owner_sk.public_key();
        let new_owner_epoch = self.state.owner_epoch() + 1;
        let next_gmk = Gmk::generate().unwrap();
        let next_gmk_epoch = self.state.gmk_epoch() + 1;
        let rec_wrap = wrap_gmk(
            &next_gmk,
            &self.rec_bundle.ek_recovery,
            &self.gid,
            new_owner_epoch,
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &next_gmk,
            &self.gid,
            new_owner_epoch,
            next_gmk_epoch,
            self.state.head_seq() + 1,
            &new_owner_pk,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let prev_seq = self.state.head_seq();
        let prev_hash = self.state.head_hash();
        let rot_seq = prev_seq + 1;
        let ns1_rotate_sig = sign_acme_owner_rotate(
            &self.rec_bundle.sk_recovery,
            &self.gid,
            new_owner_epoch,
            &new_owner_pk,
        );
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.gid,
            seq: rot_seq,
            prev_hash,
            owner_epoch: new_owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch,
                pk_owner_new: new_owner_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                revoked_device_pubkeys: revoked_devices,
                gmk_epoch: next_gmk_epoch,
                key_commit: compute_key_commit(
                    &self.gid,
                    new_owner_epoch,
                    next_gmk_epoch,
                    &next_gmk,
                ),
                recovery_wrap: rec_wrap,
                directory: dir,
                ns1_rotate_sig,
                freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                    &self.rec_bundle.sk_recovery,
                    self.gid,
                    new_owner_epoch,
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
        self.owner_sk = new_owner_sk;
        self.gmk = next_gmk;
        entry
    }
}

async fn bind_loopback_ep(gid: GroupId, sk: &Ed25519SecretKey) -> Arc<ManagedPenEndpoint> {
    let mut cfg = PenEndpointConfig::new(*gid.as_bytes(), *sk.as_bytes(), Vec::new());
    cfg.allow_relay_disabled = true;
    cfg.https_probes = false;
    cfg.alpns = Vec::new();
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    ManagedPenEndpoint::bind(cfg).await.expect("bind loopback ep")
}

#[derive(Debug)]
struct RecordingSendHandler {
    accepted_count: AtomicUsize,
    accepted_peers: Mutex<Vec<Ed25519PublicKey>>,
    revoked_peers: Mutex<Vec<Ed25519PublicKey>>,
    rotated_epochs: Mutex<Vec<u64>>,
    pen_unavailable_count: AtomicUsize,
    hold_open: bool,
    connected_tx: Mutex<Option<mpsc::UnboundedSender<Ed25519PublicKey>>>,
    release_notify: Arc<Notify>,
}

impl RecordingSendHandler {
    fn new(hold_open: bool) -> (Arc<Self>, mpsc::UnboundedReceiver<Ed25519PublicKey>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let h = Arc::new(Self {
            accepted_count: AtomicUsize::new(0),
            accepted_peers: Mutex::new(Vec::new()),
            revoked_peers: Mutex::new(Vec::new()),
            rotated_epochs: Mutex::new(Vec::new()),
            pen_unavailable_count: AtomicUsize::new(0),
            hold_open,
            connected_tx: Mutex::new(Some(tx)),
            release_notify: Arc::new(Notify::new()),
        });
        (h, rx)
    }

    fn release_all(&self) {
        self.release_notify.notify_waiters();
    }
}

impl SendConnectionHandler for RecordingSendHandler {
    fn handle_send_connection(
        self: Arc<Self>,
        ctx: InboundSendContext,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let _direct_guard = ctx.direct_guard;
            self.accepted_count.fetch_add(1, Ordering::SeqCst);
            self.accepted_peers.lock().unwrap().push(ctx.peer_pubkey);
            if let Some(ref tx) = *self.connected_tx.lock().unwrap() {
                let _ = tx.send(ctx.peer_pubkey);
            }

            if !self.hold_open {
                // Echo back OfferDecision::Accept on first bi-stream, then wait briefly for close.
                if let Ok(Ok((mut send, mut recv))) = tokio::time::timeout(
                    Duration::from_secs(3),
                    ctx.conn.inner().accept_bi(),
                )
                .await
                {
                    let decision = match TransferOffer::read_from(&mut recv).await {
                        Ok(_) => OfferDecision::Accept,
                        Err(_) => OfferDecision::Decline {
                            reason: DeclineReason::InvalidOffer,
                        },
                    };
                    let _ = decision.write_to(&mut send).await;
                    let _ = send.finish();
                    let _ = tokio::time::timeout(Duration::from_secs(2), ctx.conn.inner().closed())
                        .await;
                }
                return;
            }

            // Hold-open mode: echo lines on the control bi-stream until cancelled or released!
            let accept_res = tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => return,
                _ = self.release_notify.notified() => return,
                res = ctx.conn.inner().accept_bi() => res,
            };
            if let Ok((mut send, mut recv)) = accept_res {
                let mut buf = [0u8; 64];
                loop {
                    let read_res = tokio::select! {
                        biased;
                        _ = ctx.cancel.cancelled() => break,
                        _ = self.release_notify.notified() => break,
                        res = recv.read(&mut buf) => res,
                    };
                    match read_res {
                        Ok(Some(n)) if n > 0 => {
                            if send.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => {}
                    _ = self.release_notify.notified() => {}
                }
            }
        })
    }

    fn on_peer_revoked(&self, _group_id: GroupId, peer_pubkey: Ed25519PublicKey) {
        self.revoked_peers.lock().unwrap().push(peer_pubkey);
    }

    fn on_owner_rotated(&self, _group_id: GroupId, new_owner_epoch: u64) {
        self.rotated_epochs.lock().unwrap().push(new_owner_epoch);
    }

    fn on_pen_unavailable(&self, _group_id: GroupId) {
        self.pen_unavailable_count.fetch_add(1, Ordering::SeqCst);
    }
}

fn push_state_to_routes(
    routes: &Arc<RwLock<LivePenRouteTable>>,
    routes_version: &watch::Sender<u64>,
    state: &AuthorityState,
) {
    let auth = VerifiedAuthorityRoutes::from_authority_state(state);
    routes
        .write()
        .unwrap()
        .update(Vec::new(), Vec::new(), auth);
    routes_version.send_modify(|v| *v = v.wrapping_add(1));
}

fn sample_offer() -> TransferOffer {
    TransferOffer {
        version: SEND_WIRE_VERSION,
        transfer_id: [0x77u8; 16],
        kind: TransferKind::File,
        root_name: "notes.txt".to_owned(),
        file_count: 1,
        empty_dir_count: 0,
        total_bytes: 128,
        chunk_size: SEND_CHUNK_BYTES as u32,
        manifest_bytes: 96,
        manifest_blake3: [0xAAu8; 32],
    }
}

#[test]
fn is_send_peer_authorized_in_state_enforces_layer0_invariants_without_is_host() {
    let mut pen = TestPen::new(false); // local device has is_host = false!
    let peer_sk = pen.add_device(false); // peer also has is_host = false!
    let outsider_sk = Ed25519SecretKey::generate().unwrap();
    let local_pk = pen.host_sk.public_key();
    let peer_pk = peer_sk.public_key();

    assert!(is_send_peer_authorized_in_state(
        &pen.state, &local_pk, &peer_pk
    ));
    assert!(
        !is_send_peer_authorized_in_state(&pen.state, &local_pk, &local_pk),
        "self-dial must be rejected"
    );
    assert!(
        !is_send_peer_authorized_in_state(&pen.state, &local_pk, &outsider_sk.public_key()),
        "outsider must be rejected"
    );

    let _ = pen.revoke_device(peer_pk);
    assert!(
        !is_send_peer_authorized_in_state(&pen.state, &local_pk, &peer_pk),
        "revoked peer must be rejected"
    );
}

#[tokio::test]
async fn non_host_default_off_advertises_empty_alpns_and_refuses_unsolicited_send_and_web() {
    let mut pen = TestPen::new(false);
    let peer_sk = pen.add_device(false);

    let recv_ep = bind_loopback_ep(pen.gid, &pen.host_sk).await;
    let peer_ep = bind_loopback_ep(pen.gid, &peer_sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&pen.state),
        HashMap::new(),
    )));
    let (_routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let (handler, _conn_rx) = RecordingSendHandler::new(false);
    let cancel = CancellationToken::new();

    let router = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx,
        host_slot,
        None,
        cancel,
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
        Arc::clone(&handler) as Arc<dyn SendConnectionHandler>,
    );

    // Strictly OFF by default: ZERO ALPNs advertised!
    assert!(
        recv_ep.alpns().is_empty(),
        "default non-host endpoint MUST advertise empty alpns"
    );
    assert!(router.active_alpns().is_empty());
    assert!(!router.is_send_enabled());

    let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();

    // Unsolicited ALPN_SEND hits incoming.refuse() -> NetError::SendDisabledByPeer
    let err = connect_send_direct_with_budget(
        peer_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .expect_err("unsolicited ALPN_SEND must be refused when send is OFF");
    assert!(
        matches!(err, NetError::SendDisabledByPeer),
        "expected SendDisabledByPeer on refused ALPN_SEND, got {err:?}"
    );

    // Unsolicited ALPN_WEB also refused!
    let web_err = tokio::time::timeout(
        Duration::from_secs(3),
        peer_ep.connect(recv_ep.local_addr(), ALPN_WEB),
    )
    .await
    .expect("ALPN_WEB refuse must not hang");
    assert!(web_err.is_err(), "unsolicited ALPN_WEB must be refused");

    assert_eq!(
        handler.accepted_count.load(Ordering::SeqCst),
        0,
        "SendConnectionHandler must NEVER be invoked when send is disabled"
    );

    router.shutdown().await;
    peer_ep.shutdown().await;
    recv_ep.shutdown().await;
}

#[tokio::test]
async fn non_host_send_enabled_accepts_non_host_peer_refuses_hosting_alpns_and_rejects_unauthorized() {
    let mut pen = TestPen::new(false); // Receiver is NOT a host!
    let active_peer_sk = pen.add_device(false); // Sender is ALSO NOT a host!
    let revoked_peer_sk = pen.add_device(false);
    let _ = pen.revoke_device(revoked_peer_sk.public_key());
    let outsider_sk = Ed25519SecretKey::generate().unwrap();

    let recv_ep = bind_loopback_ep(pen.gid, &pen.host_sk).await;
    let active_ep = bind_loopback_ep(pen.gid, &active_peer_sk).await;
    let revoked_ep = bind_loopback_ep(pen.gid, &revoked_peer_sk).await;
    let outsider_ep = bind_loopback_ep(pen.gid, &outsider_sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&pen.state),
        HashMap::new(),
    )));
    let (_routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let (handler, _conn_rx) = RecordingSendHandler::new(false);
    let cancel = CancellationToken::new();

    let router = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx,
        host_slot,
        None,
        cancel,
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
        Arc::clone(&handler) as Arc<dyn SendConnectionHandler>,
    );

    // Enable persistent send -> advertises ONLY [ALPN_SEND]
    router.set_send_persistent_enabled(true).unwrap();
    assert_eq!(recv_ep.alpns(), vec![ALPN_SEND.to_vec()]);
    assert!(router.is_send_enabled());

    let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();

    // 1. Authorized non-host pen member connects over direct-only ALPN_SEND and completes offer exchange!
    let (cli_conn, _cli_guard) = connect_send_direct_with_budget(
        active_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .expect("authorized non-host member must connect over ALPN_SEND");
    let (mut send, mut recv) = cli_conn.inner().open_bi().await.expect("open_bi");
    sample_offer().write_to(&mut send).await.unwrap();
    let decision = OfferDecision::read_from(&mut recv).await.unwrap();
    assert_eq!(decision, OfferDecision::Accept);
    cli_conn.close(0, b"done");

    assert_eq!(handler.accepted_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        *handler.accepted_peers.lock().unwrap(),
        vec![active_peer_sk.public_key()]
    );

    // 2. Hosting ALPNs (ALPN_WEB, ALPN_GAME, ALPN_STREAM, ALPN_REVOCATION_PUSH) MUST all be refused!
    for hosting_alpn in [ALPN_WEB, ALPN_GAME, ALPN_STREAM, ALPN_REVOCATION_PUSH] {
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            active_ep.connect(recv_ep.local_addr(), hosting_alpn),
        )
        .await
        .expect("hosting ALPN dial must not hang");
        assert!(
            res.is_err(),
            "hosting ALPN {} must be refused when hosting is off",
            String::from_utf8_lossy(hosting_alpn)
        );
    }

    // 3. Unauthorized unknown peer & revoked peer are rejected BEFORE invoking SendConnectionHandler!
    for (label, bad_ep) in [("outsider", &outsider_ep), ("revoked", &revoked_ep)] {
        if let Ok((bad_conn, _g)) = connect_send_direct_with_budget(
            bad_ep.endpoint(),
            recv_addr.clone(),
            Duration::from_secs(3),
        )
        .await
        {
            // Router closes post-handshake with SEND_CLOSE_CODE_REVOKED before handler runs.
            let closed_err = tokio::time::timeout(Duration::from_secs(3), bad_conn.inner().closed())
                .await
                .unwrap_or_else(|_| panic!("{label} peer connection must be closed immediately"));
            assert!(
                matches!(
                    closed_err,
                    iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                        if c.error_code == iroh::endpoint::VarInt::from_u32(SEND_CLOSE_CODE_REVOKED)
                ),
                "{label} peer must be closed with SEND_CLOSE_CODE_REVOKED, got {closed_err:?}"
            );
        }
    }
    assert_eq!(
        handler.accepted_count.load(Ordering::SeqCst),
        1,
        "neither outsider nor revoked peer may ever reach SendConnectionHandler"
    );

    router.shutdown().await;
    active_ep.shutdown().await;
    revoked_ep.shutdown().await;
    outsider_ep.shutdown().await;
    recv_ep.shutdown().await;
}

#[tokio::test]
async fn ephemeral_receive_guard_refcount_advertises_and_clears_alpn_send_immediately() {
    let mut pen = TestPen::new(false);
    let peer_sk = pen.add_device(false);

    let recv_ep = bind_loopback_ep(pen.gid, &pen.host_sk).await;
    let peer_ep = bind_loopback_ep(pen.gid, &peer_sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&pen.state),
        HashMap::new(),
    )));
    let (_routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let (handler, _conn_rx) = RecordingSendHandler::new(false);
    let cancel = CancellationToken::new();

    let router = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx,
        host_slot,
        None,
        cancel,
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
        Arc::clone(&handler) as Arc<dyn SendConnectionHandler>,
    );

    assert!(recv_ep.alpns().is_empty());

    // Acquire guard 1 -> ALPN_SEND immediately advertised!
    let g1 = router.acquire_ephemeral_receive();
    assert_eq!(recv_ep.alpns(), vec![ALPN_SEND.to_vec()]);
    assert!(router.is_send_enabled());

    // Nested guard 2 -> dropping g1 keeps ALPN_SEND advertised while g2 is alive!
    let g2 = router.acquire_ephemeral_receive();
    drop(g1);
    assert_eq!(recv_ep.alpns(), vec![ALPN_SEND.to_vec()]);

    // Connection works while g2 is held.
    let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();
    let (conn, _g) = connect_send_direct_with_budget(
        peer_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .expect("ephemeral receive must accept authorized ALPN_SEND");
    let (mut send, mut recv) = conn.inner().open_bi().await.unwrap();
    sample_offer().write_to(&mut send).await.unwrap();
    assert_eq!(OfferDecision::read_from(&mut recv).await.unwrap(), OfferDecision::Accept);
    conn.close(0, b"done");

    // Dropping final guard g2 IMMEDIATELY clears endpoint.alpns() back to []!
    drop(g2);
    assert!(
        recv_ep.alpns().is_empty(),
        "dropping last EphemeralReceiveGuard must immediately clear ALPN_SEND back to []"
    );
    assert!(!router.is_send_enabled());

    // Subsequent ALPN_SEND dial is refused immediately!
    let err = connect_send_direct_with_budget(peer_ep.endpoint(), recv_addr, Duration::from_secs(3))
        .await
        .expect_err("ALPN_SEND after guard drop must be refused");
    assert!(matches!(err, NetError::SendDisabledByPeer));

    router.shutdown().await;
    peer_ep.shutdown().await;
    recv_ep.shutdown().await;
}

#[tokio::test]
async fn server_disable_removes_hosting_alpns_without_killing_active_send_connection() {
    let mut pen = TestPen::new(true); // Initially an active host!
    let peer_sk = pen.add_device(false);

    let host_ep = bind_loopback_ep(pen.gid, &pen.host_sk).await;
    let peer_ep = bind_loopback_ep(pen.gid, &peer_sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&pen.state),
        HashMap::new(),
    )));
    let (routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let (handler, mut connected_rx) = RecordingSendHandler::new(true);
    let router_cancel = CancellationToken::new();

    let router = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&host_ep),
        Arc::clone(&routes),
        routes_rx,
        Arc::clone(&host_slot),
        None,
        router_cancel,
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
        Arc::clone(&handler) as Arc<dyn SendConnectionHandler>,
    );
    router.set_send_persistent_enabled(true).unwrap();
    assert_eq!(host_ep.alpns(), vec![ALPN_SEND.to_vec()]);

    // Start a real loopback TCP echo backend for an ALPN_STREAM listener on embedded HostdServer!
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_cancel = CancellationToken::new();
    let tcp_cancel_bg = tcp_cancel.clone();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = tcp_cancel_bg.cancelled() => break,
                res = tcp_listener.accept() => res,
            };
            let Ok((mut sock, _)) = accepted else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // Attach embedded HostdServer in `external_inbound_router = true` mode with BOTH web share + stream listener!
    let stream_registry = StreamHostRegistry::new();
    let _ephemeral_stream = stream_registry
        .register(
            hogman_hostd::stream_host::StreamServiceSpec::new(
                "echo-svc",
                hogman_hostd::stream_host::StreamTarget::LoopbackTcp(tcp_addr),
                std::collections::HashSet::from([peer_sk.public_key()]),
            ),
            &hogman_hostd::ssrf::DialGuard::default(),
        )
        .expect("register ephemeral stream");

    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&host_ep));
    opts.host_secret_key = Some(Ed25519SecretKey::from_bytes(*pen.host_sk.as_bytes()));
    opts.stream_registry = Some(Arc::clone(&stream_registry));
    opts.external_inbound_router = true;

    let hostd_cfg = HostdConfig {
        group_id: pen.gid,
        pen_apex: "p.hogman-test.jp.net".to_owned(),
        host_secret_key_hex: String::new(),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(pen.genesis_hash),
        pinned_pk_owner: Some(pen.owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: "app--mypen.p.hogman-test.jp.net".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: url::Url::parse(&format!("http://{tcp_addr}")).unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }],
        config_path: None,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };

    let hostd = HostdServer::start_embedded(
        hostd_cfg,
        pen.state.clone(),
        ShareCertResolver::new(),
        opts,
    )
    .await
    .expect("start_embedded with external_inbound_router");
    let host_cancel = CancellationToken::new();
    let hostd_run = Arc::clone(&hostd);
    let host_cancel_run = host_cancel.clone();
    let host_task = tokio::spawn(async move {
        let _ = hostd_run.run(host_cancel_run).await;
    });
    router.attach_embedded_host(Arc::clone(&hostd), host_cancel.clone());

    // Live ALPN union must contain BOTH hosting ALPNs AND ALPN_SEND!
    let union_alpns = host_ep.alpns();
    for expected in [ALPN_WEB, ALPN_GAME, ALPN_STREAM, ALPN_REVOCATION_PUSH, ALPN_SEND] {
        assert!(
            union_alpns.iter().any(|a| a.as_slice() == expected),
            "union must contain {}",
            String::from_utf8_lossy(expected)
        );
    }

    // 1. Verify ALPN_STREAM routes cleanly through PenInboundRouter -> HostdServer!
    let host_addr = host_ep.local_addr().to_iroh_addr().unwrap();
    let (stream_conn, _sg) =
        connect_stream_direct(peer_ep.endpoint(), host_addr.clone(), Duration::from_secs(3))
            .await
            .expect("ALPN_STREAM through PenInboundRouter");
    let (mut s_send, mut s_recv) = stream_conn.open_bi().await.unwrap();
    let ack = exchange_stream_bind(
        &mut s_send,
        &mut s_recv,
        &StreamBindPreamble::new("echo-svc").unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(ack, StreamBindAck::ok());
    s_send.write_all(b"ping-stream").await.unwrap();
    let mut s_buf = [0u8; 11];
    s_recv.read_exact(&mut s_buf).await.unwrap();
    assert_eq!(&s_buf, b"ping-stream");
    stream_conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");

    // 2. Open and hold an active ALPN_SEND connection concurrently!
    let (send_conn, _send_guard) =
        connect_send_direct_with_budget(peer_ep.endpoint(), host_addr.clone(), Duration::from_secs(3))
            .await
            .expect("active ALPN_SEND while hosting");
    let (mut send_tx, mut send_rx) = send_conn.inner().open_bi().await.unwrap();
    let connected_pk = tokio::time::timeout(Duration::from_secs(3), connected_rx.recv())
        .await
        .expect("handler signal")
        .unwrap();
    assert_eq!(connected_pk, peer_sk.public_key());

    send_tx.write_all(b"before").await.unwrap();
    let mut echo1 = [0u8; 6];
    send_rx.read_exact(&mut echo1).await.unwrap();
    assert_eq!(&echo1, b"before");

    // 3. Simulate `hogman server disable` (`is_host: true -> false`): push demotion to HostdServer
    //    AND detach embedded host from PenInboundRouter (matching `hosting.rs` reconcile!).
    let _ = pen.set_device_host(pen.host_sk.public_key(), false);
    hostd
        .acl()
        .replace_verified_authority_state(pen.state.clone(), std::collections::BTreeMap::new())
        .await
        .unwrap();
    push_state_to_routes(&routes, &routes_tx, &pen.state);
    host_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    router.clear_embedded_host();

    // Hosting ALPNs MUST be gone, while ALPN_SEND stays advertised!
    assert_eq!(
        host_ep.alpns(),
        vec![ALPN_SEND.to_vec()],
        "hogman server disable must strip hosting ALPNs while keeping ALPN_SEND"
    );

    // The active ALPN_SEND connection MUST SURVIVE host demotion uninterrupted!
    send_tx.write_all(b"after!").await.unwrap();
    let mut echo2 = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(3), send_rx.read_exact(&mut echo2))
        .await
        .expect("active ALPN_SEND must stay alive after server disable")
        .expect("read after server disable");
    assert_eq!(&echo2, b"after!");

    // New hosting connections (ALPN_WEB / ALPN_STREAM) MUST now be refused!
    assert!(
        tokio::time::timeout(
            Duration::from_secs(3),
            peer_ep.connect(host_ep.local_addr(), ALPN_WEB)
        )
        .await
        .expect("web connect timeout")
        .is_err(),
        "ALPN_WEB must be refused after server disable"
    );

    handler.release_all();
    send_conn.close(0, b"done");
    tcp_cancel.cancel();
    router.shutdown().await;
    peer_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn kick_revoke_device_and_rotate_owner_terminate_active_send_and_fire_hooks() {
    let mut pen = TestPen::new(false);
    let peer_a_sk = pen.add_device(false);
    let peer_b_sk = pen.add_device(false);
    let peer_a_pk = peer_a_sk.public_key();
    let _peer_b_pk = peer_b_sk.public_key();

    let recv_ep = bind_loopback_ep(pen.gid, &pen.host_sk).await;
    let peer_a_ep = bind_loopback_ep(pen.gid, &peer_a_sk).await;
    let peer_b_ep = bind_loopback_ep(pen.gid, &peer_b_sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&pen.state),
        HashMap::new(),
    )));
    let (routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let (handler, mut connected_rx) = RecordingSendHandler::new(true);
    let cancel = CancellationToken::new();

    let router = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx,
        host_slot,
        None,
        cancel,
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
        Arc::clone(&handler) as Arc<dyn SendConnectionHandler>,
    );
    router.set_send_persistent_enabled(true).unwrap();

    let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();

    // Connect BOTH peer A and peer B concurrently over direct-only ALPN_SEND.
    let (conn_a, _ga) = connect_send_direct_with_budget(
        peer_a_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let (mut a_tx, mut a_rx) = conn_a.inner().open_bi().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), connected_rx.recv())
        .await
        .unwrap();
    a_tx.write_all(b"hi-a").await.unwrap();
    let mut a_buf = [0u8; 4];
    a_rx.read_exact(&mut a_buf).await.unwrap();
    assert_eq!(&a_buf, b"hi-a");

    let (conn_b, _gb) = connect_send_direct_with_budget(
        peer_b_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let (mut b_tx, mut b_rx) = conn_b.inner().open_bi().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), connected_rx.recv())
        .await
        .unwrap();
    b_tx.write_all(b"hi-b").await.unwrap();
    let mut b_buf = [0u8; 4];
    b_rx.read_exact(&mut b_buf).await.unwrap();
    assert_eq!(&b_buf, b"hi-b");

    assert_eq!(router.active_send_connection_count(), 2);

    // 1. Kick (`RevokeDevice`) peer A -> peer A's connection MUST close immediately with
    //    SEND_CLOSE_CODE_REVOKED and `on_peer_revoked(peer_a_pk)` MUST fire, while peer B stays alive!
    let _ = pen.revoke_device(peer_a_pk);
    push_state_to_routes(&routes, &routes_tx, &pen.state);

    let a_closed = tokio::time::timeout(Duration::from_secs(3), conn_a.inner().closed())
        .await
        .expect("revoked peer A connection must terminate immediately");
    assert!(
        matches!(
            a_closed,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                if c.error_code == iroh::endpoint::VarInt::from_u32(SEND_CLOSE_CODE_REVOKED)
        ),
        "peer A must close with SEND_CLOSE_CODE_REVOKED, got {a_closed:?}"
    );
    assert!(
        handler.revoked_peers.lock().unwrap().contains(&peer_a_pk),
        "on_peer_revoked hook must fire for kicked peer A"
    );

    // Peer B MUST remain unaffected!
    b_tx.write_all(b"ok-b").await.unwrap();
    b_rx.read_exact(&mut b_buf).await.unwrap();
    assert_eq!(&b_buf, b"ok-b");

    // 2. RotateOwner (`owner_epoch: 1 -> 2`) -> peer B's active ALPN_SEND connection MUST
    //    terminate immediately with SEND_CLOSE_CODE_REVOKED and `on_owner_rotated(2)` MUST fire!
    let _ = pen.rotate_owner(BTreeSet::new());
    push_state_to_routes(&routes, &routes_tx, &pen.state);

    let b_closed = tokio::time::timeout(Duration::from_secs(3), conn_b.inner().closed())
        .await
        .expect("RotateOwner must terminate active ALPN_SEND connection immediately");
    assert!(
        matches!(
            b_closed,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                if c.error_code == iroh::endpoint::VarInt::from_u32(SEND_CLOSE_CODE_REVOKED)
        ),
        "RotateOwner must close active ALPN_SEND with SEND_CLOSE_CODE_REVOKED, got {b_closed:?}"
    );
    assert_eq!(
        *handler.rotated_epochs.lock().unwrap(),
        vec![2],
        "on_owner_rotated hook must fire with new owner_epoch 2"
    );

    handler.release_all();
    router.shutdown().await;
    peer_a_ep.shutdown().await;
    peer_b_ep.shutdown().await;
    recv_ep.shutdown().await;
}

#[tokio::test]
async fn global_inbound_semaphore_and_per_peer_send_cap_enforced_fail_closed() {
    let mut pen = TestPen::new(false);
    let peer_a_sk = pen.add_device(false);
    let peer_b_sk = pen.add_device(false);

    let recv_ep = bind_loopback_ep(pen.gid, &pen.host_sk).await;
    let peer_a_ep = bind_loopback_ep(pen.gid, &peer_a_sk).await;
    let peer_b_ep = bind_loopback_ep(pen.gid, &peer_b_sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&pen.state),
        HashMap::new(),
    )));
    let (_routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let (handler, mut connected_rx) = RecordingSendHandler::new(true);
    let cancel = CancellationToken::new();

    // Part 1: global inbound_conn_sem = 1 -> 2nd concurrent connection MUST be refused!
    let router = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx,
        host_slot,
        None,
        cancel,
        1,
        Arc::clone(&handler) as Arc<dyn SendConnectionHandler>,
    );
    router.set_send_persistent_enabled(true).unwrap();

    let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();
    let (conn1, _g1) = connect_send_direct_with_budget(
        peer_a_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), connected_rx.recv())
        .await
        .unwrap();
    assert_eq!(router.available_inbound_connection_permits(), 0);

    // 2nd connection while permit is exhausted hits incoming.refuse() -> SendDisabledByPeer
    let second_res = connect_send_direct_with_budget(
        peer_b_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await;
    assert!(
        second_res.is_err(),
        "2nd inbound connection must be refused when inbound_conn_sem is exhausted"
    );
    assert_eq!(handler.accepted_count.load(Ordering::SeqCst), 1);

    handler.release_all();
    conn1.close(0, b"done");
    router.shutdown().await;

    // Part 2: Per-peer ALPN_SEND cap (`MAX_CONCURRENT_SEND_CONNS_PER_PEER = 4`).
    let (_routes_tx2, routes_rx2) = watch::channel(0u64);
    let (handler2, mut connected_rx2) = RecordingSendHandler::new(true);
    let router2 = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx2,
        Arc::new(ArcSwap::from_pointee(None)),
        None,
        CancellationToken::new(),
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
        Arc::clone(&handler2) as Arc<dyn SendConnectionHandler>,
    );
    router2.set_send_persistent_enabled(true).unwrap();

    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_SEND_CONNS_PER_PEER {
        let (c, g) = connect_send_direct_with_budget(
            peer_a_ep.endpoint(),
            recv_addr.clone(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), connected_rx2.recv())
            .await
            .unwrap();
        held.push((c, g));
    }
    assert_eq!(
        handler2.accepted_count.load(Ordering::SeqCst),
        MAX_CONCURRENT_SEND_CONNS_PER_PEER
    );

    // The 5th connection from the SAME peer must be closed before reaching handler!
    if let Ok((excess, _eg)) = connect_send_direct_with_budget(
        peer_a_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    {
        let _ = tokio::time::timeout(Duration::from_secs(3), excess.inner().closed())
            .await
            .expect("excess per-peer ALPN_SEND connection must be closed");
    }
    assert_eq!(
        handler2.accepted_count.load(Ordering::SeqCst),
        MAX_CONCURRENT_SEND_CONNS_PER_PEER,
        "excess per-peer ALPN_SEND connection must never invoke handler"
    );

    // Meanwhile a DIFFERENT peer (peer B) still succeeds!
    let (b_conn, _bg) =
        connect_send_direct_with_budget(peer_b_ep.endpoint(), recv_addr, Duration::from_secs(3))
            .await
            .expect("different peer must not be blocked by peer A's cap");
    let _ = tokio::time::timeout(Duration::from_secs(3), connected_rx2.recv())
        .await
        .unwrap();
    assert_eq!(
        handler2.accepted_count.load(Ordering::SeqCst),
        MAX_CONCURRENT_SEND_CONNS_PER_PEER + 1
    );

    handler2.release_all();
    b_conn.close(0, b"done");
    for (c, _) in held {
        c.close(0, b"done");
    }
    router2.shutdown().await;
    peer_a_ep.shutdown().await;
    peer_b_ep.shutdown().await;
    recv_ep.shutdown().await;
}

#[test]
fn verified_authority_routes_excludes_revoked_and_frozen_and_tracks_owner_epoch() {
    let mut pen = TestPen::new(false);
    let peer_sk = pen.add_device(false);
    let peer_pk = peer_sk.public_key();

    let auth1 = VerifiedAuthorityRoutes::from_authority_state(&pen.state);
    assert_eq!(auth1.owner_epoch, 1);
    assert!(auth1.active_members.contains(&pen.host_sk.public_key()));
    assert!(auth1.active_members.contains(&peer_pk));
    assert!(auth1.active_hosts.is_empty());

    let _ = pen.revoke_device(peer_pk);
    let auth2 = VerifiedAuthorityRoutes::from_authority_state(&pen.state);
    assert!(!auth2.active_members.contains(&peer_pk));
    assert!(auth2.active_members.contains(&pen.host_sk.public_key()));

    let _ = pen.rotate_owner(BTreeSet::new());
    let auth3 = VerifiedAuthorityRoutes::from_authority_state(&pen.state);
    assert_eq!(auth3.owner_epoch, 2);
}

#[derive(Debug)]
struct WindowGateSendHandler {
    promote_rx: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    drained_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl SendConnectionHandler for WindowGateSendHandler {
    fn handle_send_connection(
        self: Arc<Self>,
        ctx: InboundSendContext,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let _direct_guard = ctx.direct_guard;
            let Ok((_send, mut recv)) = ctx.conn.inner().accept_bi().await else {
                return;
            };
            let promote_rx = self.promote_rx.lock().unwrap().take();
            if let Some(rx) = promote_rx {
                let _ = rx.await;
            }
            promote_send_receive_window(ctx.conn.inner());
            let mut drained = vec![0u8; 512 * 1024];
            recv.read_exact(&mut drained)
                .await
                .expect("drain 512 KiB post-promotion through PenInboundRouter");
            if let Some(tx) = self.drained_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), ctx.conn.inner().closed()).await;
        })
    }
}

#[tokio::test]
async fn pen_inbound_router_enforces_256kib_send_clamp_and_routes_alpn_revocation_push() {
    let mut pen = TestPen::new(true);
    let peer_a_sk = pen.add_device(false);
    let peer_b_sk = pen.add_device(false);

    let host_ep = bind_loopback_ep(pen.gid, &pen.host_sk).await;
    let peer_a_ep = bind_loopback_ep(pen.gid, &peer_a_sk).await;
    let peer_b_ep = bind_loopback_ep(pen.gid, &peer_b_sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&pen.state),
        HashMap::new(),
    )));
    let (_routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let (promote_tx, promote_rx) = tokio::sync::oneshot::channel();
    let (drained_tx, drained_rx) = tokio::sync::oneshot::channel();
    let handler = Arc::new(WindowGateSendHandler {
        promote_rx: Mutex::new(Some(promote_rx)),
        drained_tx: Mutex::new(Some(drained_tx)),
    });

    let router = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&host_ep),
        Arc::clone(&routes),
        routes_rx,
        Arc::clone(&host_slot),
        None,
        CancellationToken::new(),
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
        handler as Arc<dyn SendConnectionHandler>,
    );
    router.set_send_persistent_enabled(true).unwrap();

    // Attach embedded HostdServer with a share so ALPN_REVOCATION_PUSH is also active!
    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&host_ep));
    opts.host_secret_key = Some(Ed25519SecretKey::from_bytes(*pen.host_sk.as_bytes()));
    opts.external_inbound_router = true;
    let hostd_cfg = HostdConfig {
        group_id: pen.gid,
        pen_apex: "p.hogman-test.jp.net".to_owned(),
        host_secret_key_hex: String::new(),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(pen.genesis_hash),
        pinned_pk_owner: Some(pen.owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: "app--mypen.p.hogman-test.jp.net".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: url::Url::parse("http://127.0.0.1:18080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }],
        config_path: None,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };
    let hostd = HostdServer::start_embedded(
        hostd_cfg,
        pen.state.clone(),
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

    // 1. Verify ALPN_SEND stays clamped at 256 KiB through PenInboundRouter until promoted to 16 MiB!
    let host_addr = host_ep.local_addr().to_iroh_addr().unwrap();
    let (send_conn, _sg) =
        connect_send_direct_with_budget(peer_a_ep.endpoint(), host_addr, Duration::from_secs(3))
            .await
            .expect("connect ALPN_SEND through PenInboundRouter");
    let (mut send_tx, _send_rx) = send_conn.inner().open_bi().await.unwrap();
    let payload = vec![0xCDu8; 512 * 1024];
    {
        let write_fut = send_tx.write_all(&payload);
        tokio::pin!(write_fut);
        assert!(
            tokio::time::timeout(Duration::from_millis(250), &mut write_fut)
                .await
                .is_err(),
            "512 KiB burst MUST stall at <= 256 KiB fail-closed window through PenInboundRouter before promote_send_receive_window"
        );
        promote_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), &mut write_fut)
            .await
            .expect("512 KiB write must unblock after promotion")
            .expect("write_all ok");
    }
    send_tx.finish().unwrap();
    tokio::time::timeout(Duration::from_secs(3), drained_rx)
        .await
        .expect("drained timeout")
        .unwrap();
    send_conn.close(0, b"done");

    // 2. Verify ALPN_REVOCATION_PUSH routes identically through PenInboundRouter -> HostdServer!
    let revoke_b = pen.revoke_device(peer_b_sk.public_key());
    let push_conn = peer_a_ep
        .connect(host_ep.local_addr(), ALPN_REVOCATION_PUSH)
        .await
        .expect("connect ALPN_REVOCATION_PUSH through PenInboundRouter");
    let (push_send, push_recv) = push_conn.open_bi().await.unwrap();
    let push_stream = tokio::io::join(push_recv, push_send);
    let (resp, ack_opt) = send_direct_log_push(
        push_stream,
        vec![LogPushItem::from_entry(&revoke_b, None).unwrap()],
    )
    .await
    .expect("direct revocation push must succeed through PenInboundRouter");
    assert_eq!(resp.applied_count, 1);
    let ack = ack_opt.expect("signed RevocationAck must be returned");
    assert_eq!(ack.body.acked_seq, revoke_b.body.seq);
    assert_eq!(hostd.acl().head_seq_and_hash().await.0, revoke_b.body.seq);
    assert!(
        !hostd.acl().is_known_push_peer(&peer_b_sk.public_key()).await,
        "HostdServer ACL must reflect pushed RevokeDevice through PenInboundRouter"
    );

    host_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    router.shutdown().await;
    peer_a_ep.shutdown().await;
    peer_b_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn route_table_sender_drop_fails_closed_clears_alpns_closes_send_and_fires_hook() {
    let mut pen = TestPen::new(false);
    let peer_sk = pen.add_device(false);

    let recv_ep = bind_loopback_ep(pen.gid, &pen.host_sk).await;
    let peer_ep = bind_loopback_ep(pen.gid, &peer_sk).await;

    let routes = Arc::new(RwLock::new(LivePenRouteTable::new(
        Vec::new(),
        Vec::new(),
        VerifiedAuthorityRoutes::from_authority_state(&pen.state),
        HashMap::new(),
    )));
    let (routes_tx, routes_rx) = watch::channel(0u64);
    let host_slot = Arc::new(ArcSwap::from_pointee(None));
    let (handler, mut connected_rx) = RecordingSendHandler::new(true);
    let cancel = CancellationToken::new();
    let cancel_watch = cancel.clone();

    let router = PenInboundRouter::start(
        pen.gid,
        pen.host_sk.public_key(),
        Arc::clone(&recv_ep),
        Arc::clone(&routes),
        routes_rx,
        host_slot,
        None,
        cancel,
        DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
        Arc::clone(&handler) as Arc<dyn SendConnectionHandler>,
    );
    router.set_send_persistent_enabled(true).unwrap();
    assert_eq!(recv_ep.alpns(), vec![ALPN_SEND.to_vec()]);
    assert!(router.is_send_enabled());

    let recv_addr = recv_ep.local_addr().to_iroh_addr().unwrap();

    // Establish a live ALPN_SEND connection and prove traffic flows before dropping routes_tx.
    let (send_conn, _send_guard) = connect_send_direct_with_budget(
        peer_ep.endpoint(),
        recv_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .expect("active ALPN_SEND connection before authority feed drop");
    let (mut tx, mut rx) = send_conn.inner().open_bi().await.unwrap();
    let connected_pk = tokio::time::timeout(Duration::from_secs(3), connected_rx.recv())
        .await
        .expect("handler signal")
        .unwrap();
    assert_eq!(connected_pk, peer_sk.public_key());
    tx.write_all(b"live").await.unwrap();
    let mut echo = [0u8; 4];
    rx.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"live");
    assert_eq!(router.active_send_connection_count(), 1);
    assert_eq!(handler.pen_unavailable_count.load(Ordering::SeqCst), 0);

    // Drop the route-table sender -> routes_version_rx.changed() returns Err.
    // The router MUST fail closed immediately rather than serving with a frozen ACL snapshot.
    drop(routes_tx);

    let closed = tokio::time::timeout(Duration::from_secs(3), send_conn.inner().closed())
        .await
        .expect("dropping route-table sender must close active ALPN_SEND immediately");
    assert!(
        matches!(
            closed,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                if c.error_code == iroh::endpoint::VarInt::from_u32(SEND_CLOSE_CODE_REVOKED)
        ),
        "active ALPN_SEND must close with SEND_CLOSE_CODE_REVOKED, got {closed:?}"
    );

    // Wait for router cancellation (happens-after mark_pen_unavailable + on_pen_unavailable).
    tokio::time::timeout(Duration::from_secs(3), cancel_watch.cancelled())
        .await
        .expect("PenInboundRouter must cancel and exit when route-table watch closes");

    assert!(
        recv_ep.alpns().is_empty(),
        "endpoint ALPNs must be cleared to empty when authority feed drops"
    );
    assert!(
        router.active_alpns().is_empty(),
        "router active_alpns must be empty when authority feed drops"
    );
    assert!(
        !router.is_send_enabled(),
        "router must mark send disabled when authority feed drops"
    );
    assert_eq!(
        handler.pen_unavailable_count.load(Ordering::SeqCst),
        1,
        "on_pen_unavailable hook must fire when authority feed drops"
    );

    // Fail-closed permanence: subsequent opt-in calls cannot re-advertise ALPN_SEND.
    let _ = router.set_send_persistent_enabled(true);
    let _ephemeral = router.acquire_ephemeral_receive();
    assert!(
        recv_ep.alpns().is_empty(),
        "subsequent send opt-in must not re-advertise ALPNs after authority feed closure"
    );
    assert!(!router.is_send_enabled());

    // Subsequent ALPN_SEND dial must fail.
    let redial = connect_send_direct_with_budget(
        peer_ep.endpoint(),
        recv_addr,
        Duration::from_millis(500),
    )
    .await;
    assert!(
        redial.is_err(),
        "new ALPN_SEND connections must not succeed after authority feed closure"
    );

    handler.release_all();
    router.shutdown().await;
    peer_ep.shutdown().await;
    recv_ep.shutdown().await;
}
