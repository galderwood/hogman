use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex, OnceLock};
use std::thread;
use std::time::Duration;

use hogman_dag::{
    AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
    RevokeDeviceOp, SigAlg, SignedLogEntry, UnsignedLogEntry, WrapAlg, compute_key_commit,
    encrypt_directory, sign_device_pop, wrap_gmk,
};
use hogman_net::endpoint::{RevocationAction, RevocationVerifier};
use url::Url;

use super::sync::MobileRevocationVerifier;
use super::*;
use crate::MobileError;

struct TestLayer0Pen {
    pen_id: GroupId,
    sk_owner: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    mobile_sk: Ed25519SecretKey,
    gmk: Gmk,
    state: AuthorityState,
}

impl TestLayer0Pen {
    fn create() -> Self {
        let sk_owner = Ed25519SecretKey::generate().expect("sk_owner");
        let pk_owner = sk_owner.public_key();
        let (pen_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&pk_owner, WrapAlg::X25519MlKem768)
                .expect("recovery bundle");

        let init_sk = Ed25519SecretKey::generate().expect("init_sk");
        let init_pk = init_sk.public_key();
        let init_kem = HybridKemKeyPair::generate().expect("init_kem");
        let init_ek = init_kem.public_key().expect("init_ek");
        let init_pop = sign_device_pop(&init_sk, &pen_id, &init_ek).expect("init_pop");

        let gmk = Gmk::generate().expect("gmk");
        let key_commit = compute_key_commit(&pen_id, 1, 1, &gmk);
        let init_wrap = wrap_gmk(&gmk, &init_ek, &pen_id, 1, 1, &init_pk).expect("init_wrap");
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &pen_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .expect("rec_wrap");
        let dir = encrypt_directory(
            &gmk,
            &pen_id,
            1,
            1,
            1,
            &pk_owner,
            &DirectorySnapshot::default(),
        )
        .expect("dir");

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: pen_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: pk_owner,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: init_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: init_ek,
                initial_device_pop: init_pop,
                initial_device_is_host: false,
                initial_device_wrap: init_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(&sk_owner)
        .expect("sign genesis");

        let mut state = AuthorityState::from_genesis(genesis).expect("from_genesis");

        // Add the mobile device as an active member (seq = 2).
        let mobile_sk = Ed25519SecretKey::generate().expect("mobile_sk");
        let mobile_pk = mobile_sk.public_key();
        let mobile_kem = HybridKemKeyPair::generate().expect("mobile_kem");
        let mobile_ek = mobile_kem.public_key().expect("mobile_ek");
        let mobile_pop = sign_device_pop(&mobile_sk, &pen_id, &mobile_ek).expect("mobile_pop");
        let mobile_wrap =
            wrap_gmk(&gmk, &mobile_ek, &pen_id, 1, 1, &mobile_pk).expect("mobile_wrap");
        let add_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: pen_id,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: pk_owner,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: mobile_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: mobile_ek,
                device_pop: mobile_pop,
                is_host: false,
                device_wrap: mobile_wrap,
            })),
        }
        .sign(&sk_owner)
        .expect("sign add_device");
        state.apply_entry(add_entry, None).expect("apply add_device");

        Self {
            pen_id,
            sk_owner,
            rec_bundle,
            mobile_sk,
            gmk,
            state,
        }
    }

    fn scope_config(&self, pen_slug: &str) -> ScopeStartConfig {
        ScopeStartConfig {
            scope_id: None,
            pen_id: self.pen_id,
            pen_slug: pen_slug.to_owned(),
            subpen_id: None,
            subpen_slug: None,
            pen_apex: "pens.example".to_owned(),
            transport_secret_key_hex: hex::encode(self.mobile_sk.as_bytes()),
            pk_recovery: self.rec_bundle.pk_recovery,
            gmk_hex: Some(hex::encode(self.gmk.as_bytes())),
            allowed_relay_urls: Vec::new(),
            relay_quic_port: None,
            preferred_port: 0,
            share_routes: Vec::new(),
            allow_relay_disabled: true,
        }
    }

    fn sign_revoke_mobile(&self) -> SignedLogEntry {
        let new_gmk = Gmk::generate().expect("new_gmk");
        let next_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
        let owner_epoch = self.state.owner_epoch();
        let next_seq = self.state.head_seq() + 1;
        let pk_owner = self.sk_owner.public_key();
        let kc = compute_key_commit(&self.pen_id, owner_epoch, next_gmk_epoch, &new_gmk);
        let rec_wrap = wrap_gmk(
            &new_gmk,
            &self.rec_bundle.ek_recovery,
            &self.pen_id,
            owner_epoch,
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .expect("rec_wrap");
        let dir = encrypt_directory(
            &new_gmk,
            &self.pen_id,
            next_seq,
            owner_epoch,
            next_gmk_epoch,
            &pk_owner,
            &DirectorySnapshot::default(),
        )
        .expect("dir");

        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.pen_id,
            seq: next_seq,
            prev_hash: self.state.head_hash(),
            owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: pk_owner,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: self.mobile_sk.public_key(),
                gmk_epoch: next_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
            })),
        }
        .sign(&self.sk_owner)
        .expect("sign revoke_device")
    }
}

fn test_scope_config(pen_id: GroupId, pen_slug: &str) -> ScopeStartConfig {
    let sk = Ed25519SecretKey::generate().expect("sk");
    let rec = Ed25519SecretKey::generate().expect("rec");
    let gmk = Gmk::generate().expect("gmk");
    ScopeStartConfig {
        scope_id: None,
        pen_id,
        pen_slug: pen_slug.to_owned(),
        subpen_id: None,
        subpen_slug: None,
        pen_apex: "pens.example".to_owned(),
        transport_secret_key_hex: hex::encode(sk.as_bytes()),
        pk_recovery: rec.public_key(),
        gmk_hex: Some(hex::encode(gmk.as_bytes())),
        allowed_relay_urls: Vec::new(),
        relay_quic_port: None,
        preferred_port: 0,
        share_routes: Vec::new(),
        allow_relay_disabled: true,
    }
}

struct ReentrantBgListener {
    runtime: Arc<OnceLock<Arc<MobileRuntime>>>,
    ran_outside_tokio: Arc<AtomicBool>,
    reentrant_stop_ok: Arc<AtomicBool>,
    done: Arc<(StdMutex<bool>, Condvar)>,
}

impl fmt::Debug for ReentrantBgListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReentrantBgListener").finish_non_exhaustive()
    }
}

impl MobileEventListener for ReentrantBgListener {
    fn on_event(&self, event: &MobileEvent) {
        if let MobileEvent::ScopeQuarantined { scope_id, .. } = event
            && scope_id == "alpha"
        {
            // Must execute on the dedicated non-Tokio dispatcher thread.
            let outside_tokio = tokio::runtime::Handle::try_current().is_err();
            self.ran_outside_tokio
                .store(outside_tokio, Ordering::SeqCst);

            if let Some(rt) = self.runtime.get() {
                // Blocking FFI-style call from inside a background revocation callback
                // MUST NOT panic with "Cannot start a runtime from within a runtime".
                let stopped = rt.stop_scope("beta").is_ok();
                self.reentrant_stop_ok.store(stopped, Ordering::SeqCst);
            }

            let (lock, cv) = &*self.done;
            let mut finished = lock.lock().expect("lock");
            *finished = true;
            cv.notify_all();
        }
    }
}

#[test]
fn background_revocation_verifier_dispatches_outside_tokio_and_allows_reentrant_calls() {
    let runtime = Arc::new(MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt"));
    let pen_a_dag = TestLayer0Pen::create();
    let pen_a = pen_a_dag.pen_id;
    let pen_b = GroupId::generate().expect("pen b");

    runtime
        .start_scope(pen_a_dag.scope_config("alpha"))
        .expect("start alpha");
    runtime
        .set_pen_authority_state(pen_a, pen_a_dag.state.clone())
        .expect("set pen_a authority state");
    runtime
        .start_scope(test_scope_config(pen_b, "beta"))
        .expect("start beta");

    let rt_slot = Arc::new(OnceLock::new());
    rt_slot.set(Arc::clone(&runtime)).expect("set rt");
    let ran_outside_tokio = Arc::new(AtomicBool::new(false));
    let reentrant_stop_ok = Arc::new(AtomicBool::new(false));
    let done = Arc::new((StdMutex::new(false), Condvar::new()));

    runtime.register_event_listener(Some(Arc::new(ReentrantBgListener {
        runtime: Arc::clone(&rt_slot),
        ran_outside_tokio: Arc::clone(&ran_outside_tokio),
        reentrant_stop_ok: Arc::clone(&reentrant_stop_ok),
        done: Arc::clone(&done),
    })));

    // First: a bare relay Access::Deny while this device is STILL active in Layer-0
    // MUST return KeepRunning and leave GMK + pen intact (no cloud kill-switch!).
    let verifier = MobileRevocationVerifier {
        runtime: Arc::downgrade(&runtime.inner),
    };
    let handle = runtime.runtime_handle().expect("handle").clone();
    let relay = Url::parse("https://relay.example.invalid").expect("url");
    let relay_clone = relay.clone();
    let bare_action = runtime.rt.as_ref().expect("rt").block_on(async move {
        handle
            .spawn(async move {
                verifier
                    .verify_revocation(*pen_a.as_bytes(), relay_clone, "bare-relay-deny".into())
                    .await
            })
            .await
            .expect("verifier task")
    });
    assert_eq!(bare_action, RevocationAction::KeepRunning);
    let snap_mid = runtime.preserved_identity(&pen_a).expect("pen_a identity");
    assert!(!snap_mid.pen_quarantined);
    assert!(snap_mid.has_gmk_in_memory);

    // Apply a real Layer-0 RevokeDevice entry for this mobile device.
    let revoke_entry = pen_a_dag.sign_revoke_mobile();
    let update = runtime
        .apply_pen_authority_entry(pen_a, revoke_entry, None)
        .expect("apply revoke_device");
    assert!(update.self_revoked);

    // Now invoke MobileRevocationVerifier from inside the runtime's own Tokio worker pool,
    // mirroring `hogman-net`'s background relay revocation monitor.
    let verifier = MobileRevocationVerifier {
        runtime: Arc::downgrade(&runtime.inner),
    };
    let handle = runtime.runtime_handle().expect("handle").clone();
    let action = runtime.rt.as_ref().expect("rt").block_on(async move {
        handle
            .spawn(async move {
                verifier
                    .verify_revocation(*pen_a.as_bytes(), relay, "remote-kick".into())
                    .await
            })
            .await
            .expect("verifier task")
    });
    assert_eq!(action, RevocationAction::ShutdownEndpoint);

    let (lock, cv) = &*done;
    let finished = lock.lock().expect("lock");
    let (finished, timeout) = cv
        .wait_timeout_while(finished, Duration::from_secs(5), |f| !*f)
        .expect("condvar");
    assert!(!timeout.timed_out(), "background revocation callback timed out");
    assert!(*finished);

    assert!(
        ran_outside_tokio.load(Ordering::SeqCst),
        "background revocation callback must execute on a non-Tokio dispatcher thread"
    );
    assert!(
        reentrant_stop_ok.load(Ordering::SeqCst),
        "re-entrant blocking stop_scope inside background callback must succeed without panic"
    );
    assert!(matches!(
        runtime.get_scope_port("beta"),
        Err(MobileError::ScopeNotFound(_))
    ));

    // Break Arc cycle inside listener before dropping runtime.
    runtime.register_event_listener(None);
}

#[test]
fn start_scope_bind_failure_deactivates_endpoint_without_leaking() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    let pen_id = GroupId::generate().expect("pen id");

    // Occupy a loopback port so BlindConnectProxy::bind fails.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind occupied");
    let occupied_port = occupied.local_addr().expect("addr").port();

    let mut cfg = test_scope_config(pen_id, "leakcheck");
    cfg.preferred_port = occupied_port;

    let err = runtime
        .start_scope(cfg)
        .expect_err("occupied port must fail bind");
    assert!(matches!(err, MobileError::BindFailed { .. }));
    assert!(
        runtime.endpoint_manager().get_active(pen_id.as_bytes()).is_none(),
        "failed start_scope must not leak an active pen endpoint"
    );
    drop(occupied);
}

struct SlowBgListener {
    entered: Arc<(StdMutex<bool>, Condvar)>,
    exited: Arc<AtomicBool>,
}

impl fmt::Debug for SlowBgListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlowBgListener").finish_non_exhaustive()
    }
}

impl MobileEventListener for SlowBgListener {
    fn on_event(&self, event: &MobileEvent) {
        if matches!(event, MobileEvent::ScopeQuarantined { .. }) {
            {
                let (lock, cv) = &*self.entered;
                let mut flag = lock.lock().expect("lock");
                *flag = true;
                cv.notify_all();
            }
            thread::sleep(Duration::from_millis(80));
            self.exited.store(true, Ordering::SeqCst);
        }
    }
}

#[test]
fn mobile_runtime_drop_drains_in_flight_background_callback() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    let pen_dag = TestLayer0Pen::create();
    let pen_id = pen_dag.pen_id;
    runtime
        .start_scope(pen_dag.scope_config("dropdrain"))
        .expect("start scope");
    runtime
        .set_pen_authority_state(pen_id, pen_dag.state.clone())
        .expect("set authority state");
    runtime
        .apply_pen_authority_entry(pen_id, pen_dag.sign_revoke_mobile(), None)
        .expect("apply revoke_device");

    let entered = Arc::new((StdMutex::new(false), Condvar::new()));
    let exited = Arc::new(AtomicBool::new(false));
    runtime.register_event_listener(Some(Arc::new(SlowBgListener {
        entered: Arc::clone(&entered),
        exited: Arc::clone(&exited),
    })));

    // Trigger a verified background revocation event onto the dedicated dispatcher thread.
    let verifier = MobileRevocationVerifier {
        runtime: Arc::downgrade(&runtime.inner),
    };
    let handle = runtime.runtime_handle().expect("handle").clone();
    let relay = Url::parse("https://relay.example.invalid").expect("url");
    let action = runtime.rt.as_ref().expect("rt").block_on(async move {
        handle
            .spawn(async move {
                verifier
                    .verify_revocation(*pen_id.as_bytes(), relay, "bg-drop-test".into())
                    .await
            })
            .await
            .expect("verifier")
    });
    assert_eq!(action, RevocationAction::ShutdownEndpoint);

    // Wait until the dispatcher thread is actively inside `SlowBgListener::on_event`.
    {
        let (lock, cv) = &*entered;
        let guard = lock.lock().expect("lock");
        let (_g, timeout) = cv
            .wait_timeout_while(guard, Duration::from_secs(5), |f| !*f)
            .expect("wait");
        assert!(!timeout.timed_out());
    }
    assert!(!exited.load(Ordering::SeqCst));

    // Dropping MobileRuntime MUST block until the in-flight background callback exits.
    drop(runtime);
    assert!(
        exited.load(Ordering::SeqCst),
        "MobileRuntime::drop returned before in-flight background callback completed"
    );
}
