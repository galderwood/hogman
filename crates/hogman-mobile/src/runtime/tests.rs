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
    genesis_entry: SignedLogEntry,
    add_mobile_entry: SignedLogEntry,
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
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    pen_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .expect("genesis freshness"),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .expect("sign genesis");

        let mut state = AuthorityState::from_genesis(genesis.clone()).expect("from_genesis");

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
        state
            .apply_entry(add_entry.clone(), None)
            .expect("apply add_device");

        Self {
            pen_id,
            sk_owner,
            rec_bundle,
            mobile_sk,
            gmk,
            genesis_entry: genesis,
            add_mobile_entry: add_entry,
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
                additional_device_pubkeys: std::collections::BTreeSet::new(),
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
        f.debug_struct("ReentrantBgListener")
            .finish_non_exhaustive()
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
    assert!(
        !timeout.timed_out(),
        "background revocation callback timed out"
    );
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
        runtime
            .endpoint_manager()
            .get_active(pen_id.as_bytes())
            .is_none(),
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

#[test]
fn i127_m2_absent_device_is_not_revoked_and_preserves_gmk_until_revoked_or_frozen() {
    let runtime = Arc::new(MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt"));
    let pen = TestLayer0Pen::create();
    let pen_id = pen.pen_id;

    // Build a Genesis-only AuthorityState (seq = 1) where `mobile_sk` is NOT yet in
    // `active_devices()`, NOT in `revoked_pubkeys()`, and the pen is NOT frozen.
    let genesis_entry = pen.genesis_entry.clone();
    let genesis_only_state =
        AuthorityState::from_genesis(genesis_entry).expect("genesis-only state");
    assert!(
        !genesis_only_state
            .active_devices()
            .contains_key(&pen.mobile_sk.public_key())
    );
    assert!(
        !genesis_only_state
            .revoked_pubkeys()
            .contains(&pen.mobile_sk.public_key())
    );
    assert!(!genesis_only_state.is_frozen());

    runtime
        .start_scope(pen.scope_config("absentpen"))
        .expect("start scope");

    // M2: Installing Genesis-only state where device is merely absent MUST NOT report self_revoked.
    let outcome = runtime
        .set_pen_authority_state(pen_id, genesis_only_state.clone())
        .expect("set genesis-only authority state");
    assert!(
        !outcome.self_revoked,
        "M2: device absent from active_devices (not revoked, not frozen) MUST NOT mark self_revoked"
    );

    // M2: Relay Access::Deny while device is absent MUST return KeepRunning and preserve GMK!
    let verifier = MobileRevocationVerifier {
        runtime: Arc::downgrade(&runtime.inner),
    };
    let handle = runtime.runtime_handle().expect("handle").clone();
    let relay = Url::parse("https://relay.example.invalid").expect("url");
    let relay_clone = relay.clone();
    let action = runtime.rt.as_ref().expect("rt").block_on(async move {
        handle
            .spawn(async move {
                verifier
                    .verify_revocation(*pen_id.as_bytes(), relay_clone, "absent-deny".into())
                    .await
            })
            .await
            .expect("verifier task")
    });
    assert_eq!(
        action,
        RevocationAction::KeepRunning,
        "M2: absent device + relay Access::Deny MUST return KeepRunning"
    );
    let snap = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(
        !snap.pen_quarantined,
        "M2: absent device MUST NOT quarantine pen"
    );
    assert!(
        snap.has_gmk_in_memory,
        "M2: absent device MUST preserve GMK in RAM"
    );
    assert!(
        snap.endpoint_active,
        "M2: absent device MUST keep endpoint active"
    );

    // Now advance to seq 2 (AddDevice) and seq 3 (RevokeDevice) -> MUST wipe GMK and ShutdownEndpoint!
    let add_entry = pen.add_mobile_entry.clone();
    let add_out = runtime
        .apply_pen_authority_entry(pen_id, add_entry, None)
        .expect("apply AddDevice");
    assert!(!add_out.self_revoked);

    let revoke_entry = pen.sign_revoke_mobile();
    let rev_out = runtime
        .apply_pen_authority_entry(pen_id, revoke_entry, None)
        .expect("apply RevokeDevice");
    assert!(rev_out.self_revoked);

    let verifier = MobileRevocationVerifier {
        runtime: Arc::downgrade(&runtime.inner),
    };
    let handle = runtime.runtime_handle().expect("handle").clone();
    let action_after = runtime.rt.as_ref().expect("rt").block_on(async move {
        handle
            .spawn(async move {
                verifier
                    .verify_revocation(*pen_id.as_bytes(), relay, "revoked-deny".into())
                    .await
            })
            .await
            .expect("verifier task")
    });
    assert_eq!(action_after, RevocationAction::ShutdownEndpoint);
    let snap_after = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(snap_after.pen_quarantined);
    assert!(!snap_after.has_gmk_in_memory);
}

#[test]
fn i127_verify_monotonic_replacement_rejects_forks_and_unlinked_same_epoch_compaction() {
    use hogman_dag::{CheckpointBlob, EmitCheckpointOp};

    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    let pen = TestLayer0Pen::create();
    let pen_id = pen.pen_id;
    let genesis = pen.genesis_entry.clone();
    let genesis_hash = genesis.entry_hash().expect("genesis hash");
    let genesis_pk_owner = pen.sk_owner.public_key();

    runtime
        .start_scope(pen.scope_config("forkcheck"))
        .expect("start scope");
    runtime
        .set_pen_authority_state(pen_id, pen.state.clone())
        .expect("install seq 2 state");

    let add_peer = |st: &AuthorityState| -> SignedLogEntry {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kem = HybridKemKeyPair::generate().unwrap();
        let ek = kem.public_key().unwrap();
        let pop = sign_device_pop(&sk, &pen_id, &ek).unwrap();
        let wrap = wrap_gmk(
            &pen.gmk,
            &ek,
            &pen_id,
            st.owner_epoch(),
            st.gmk_epoch(),
            &pk,
        )
        .unwrap();
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: pen_id,
            seq: st.head_seq() + 1,
            prev_hash: st.head_hash(),
            owner_epoch: st.owner_epoch(),
            recovery_epoch: st.recovery_epoch(),
            author: genesis_pk_owner,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: false,
                device_wrap: wrap,
            })),
        }
        .sign(&pen.sk_owner)
        .unwrap()
    };

    let emit_cp = |st: &AuthorityState| -> (SignedLogEntry, CheckpointBlob) {
        let blob = st.build_checkpoint_blob().unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: pen_id,
            seq: st.head_seq() + 1,
            prev_hash: st.head_hash(),
            owner_epoch: st.owner_epoch(),
            recovery_epoch: st.recovery_epoch(),
            author: genesis_pk_owner,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        }
        .sign(&pen.sk_owner)
        .unwrap();
        (entry, blob)
    };

    // 1. Fork diverging at seq 2 and extending to seq 3 (candidate.head_seq > existing.head_seq):
    //    MUST be rejected because candidate.entry_hash(2) != existing.head_hash()!
    let mut forked = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let f2 = add_peer(&forked);
    forked.apply_entry(f2, None).unwrap();
    let f3 = add_peer(&forked);
    forked.apply_entry(f3, None).unwrap();
    assert_eq!(forked.head_seq(), 3);
    assert!(
        runtime.set_pen_authority_state(pen_id, forked).is_err(),
        "fork with candidate.head_seq > existing.head_seq MUST be rejected"
    );

    // 2. Forked checkpoint at seq 3 (cp.seq == existing.head_seq + 1, wrong prev_hash) -> REJECTED!
    let mut forked_seq2 = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let f2b = add_peer(&forked_seq2);
    forked_seq2.apply_entry(f2b, None).unwrap();
    let (forked_cp3, forked_blob3) = emit_cp(&forked_seq2);
    let cold_forked_cp3 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&forked_cp3),
        Some(&forked_blob3),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        runtime
            .set_pen_authority_state(pen_id, cold_forked_cp3)
            .is_err(),
        "compacted checkpoint at seq 3 with forked prev_hash MUST be rejected"
    );

    // 3. Unlinked same-epoch compacted jump (cp at seq 4, skipping seq 2..3 with prev_checkpoint_seq == None) -> REJECTED!
    let mut legit_skip = pen.state.clone();
    let l3 = add_peer(&legit_skip);
    legit_skip.apply_entry(l3, None).unwrap();
    let (cp4_unlinked, blob4_unlinked) = emit_cp(&legit_skip);
    let cold_cp4_unlinked = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp4_unlinked),
        Some(&blob4_unlinked),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        runtime
            .set_pen_authority_state(pen_id, cold_cp4_unlinked)
            .is_err(),
        "unlinked same-epoch compacted jump (cp.seq >= existing.head_seq + 2) MUST be rejected"
    );

    // 4. Legitimate checkpoint at seq 3 (cp.seq == existing.head_seq + 1) -> ACCEPTED!
    let (cp3, blob3) = emit_cp(&pen.state);
    let cold_cp3 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp3),
        Some(&blob3),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    runtime
        .set_pen_authority_state(pen_id, cold_cp3)
        .expect("direct checkpoint at existing.head_seq + 1 must be accepted");

    // 5. Legitimate chained checkpoint at seq 5 (prev_checkpoint_seq == Some(3)) -> ACCEPTED!
    let mut after_cp3 = pen.state.clone();
    after_cp3.apply_entry(cp3, Some(blob3)).unwrap();
    let e4 = add_peer(&after_cp3);
    after_cp3.apply_entry(e4, None).unwrap();
    let (cp5, blob5) = emit_cp(&after_cp3);
    let cold_cp5 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp5),
        Some(&blob5),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    runtime
        .set_pen_authority_state(pen_id, cold_cp5)
        .expect("chained checkpoint matching prev_checkpoint_hash must be accepted");
}

struct PermissiveAlgTestVerifier;
impl hogman_dag::EntryVerifier for PermissiveAlgTestVerifier {
    fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> hogman_dag::Result<EntryHash> {
        let hash = entry.body.entry_hash()?;
        entry
            .body
            .author
            .verify_strict(hash.as_bytes(), &entry.signature)?;
        Ok(hash)
    }
    fn check_sig_alg_supported(&self, _sig_alg: SigAlg) -> hogman_dag::Result<()> {
        Ok(())
    }
    fn check_wrap_alg_supported(&self, _wrap_alg: WrapAlg) -> hogman_dag::Result<()> {
        Ok(())
    }
}

#[test]
fn security_preaudit_h2_rejects_forged_prev_checkpoint_and_same_epoch_revocation_or_alg_floor_drops()
 {
    use hogman_dag::{
        CertGrantScope, CheckpointBlob, EmitCheckpointOp, GrantId, IssueCertGrantOp,
        RaiseAlgFloorOp, RevokeGrantOp, sign_acme_root_grant,
    };

    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    let mut pen = TestLayer0Pen::create();
    let pen_id = pen.pen_id;
    let genesis = pen.genesis_entry.clone();
    let genesis_hash = genesis.entry_hash().expect("genesis hash");
    let genesis_pk_owner = pen.sk_owner.public_key();

    runtime
        .start_scope(pen.scope_config("preaudit-h2"))
        .expect("start scope");

    let emit_cp_for_blob = |st: &AuthorityState, blob: &CheckpointBlob| -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: pen_id,
            seq: blob.seq,
            prev_hash: blob.prev_hash,
            owner_epoch: st.owner_epoch(),
            recovery_epoch: st.recovery_epoch(),
            author: genesis_pk_owner,
            co_signer: None,
            sig_alg: st.min_sig_alg(),
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        }
        .sign(&pen.sk_owner)
        .unwrap()
    };

    // Add a host device (seq 3), issue & revoke a CertGrant (seq 4..5), then revoke a device (seq 6).
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let host_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let add_host = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: genesis_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: host_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: host_ek.clone(),
            device_pop: sign_device_pop(&host_sk, &pen_id, &host_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(&pen.gmk, &host_ek, &pen_id, 1, 1, &host_pk).unwrap(),
        })),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(add_host, None).unwrap();

    let grant_id = GrantId([0x77; 16]);
    let expires_at_unix = 1_900_000_000i64;
    let issue_grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: genesis_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix,
            ns1_grant_sig: sign_acme_root_grant(
                &pen.sk_owner,
                &pen_id,
                1,
                &grant_id,
                &host_pk,
                expires_at_unix,
            ),
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(issue_grant, None).unwrap();

    let revoke_grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: genesis_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(revoke_grant, None).unwrap();

    let gmk2 = Gmk::generate().unwrap();
    let revoke_host = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: genesis_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: host_pk,
            gmk_epoch: 2,
            key_commit: compute_key_commit(&pen_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &pen.rec_bundle.ek_recovery,
                &pen_id,
                1,
                2,
                &pen.rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &pen_id,
                pen.state.head_seq() + 1,
                1,
                2,
                &genesis_pk_owner,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            additional_device_pubkeys: std::collections::BTreeSet::new(),
        })),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(revoke_host, None).unwrap();
    assert_eq!(pen.state.head_seq(), 6);
    assert_eq!(pen.state.last_checkpoint_seq(), None);
    assert!(pen.state.revoked_pubkeys().contains(&host_pk));
    assert!(pen.state.revoked_grants().contains(&grant_id));

    runtime
        .set_pen_authority_state(pen_id, pen.state.clone())
        .expect("install non-checkpoint state at seq 6");

    // 1. Forged CheckpointBlob claiming prev_checkpoint_seq == Some(existing.head_seq())
    //    against a NON-checkpoint state MUST BE REJECTED!
    let mut forged_prev_cp_blob = pen.state.build_checkpoint_blob().unwrap();
    forged_prev_cp_blob.seq = 8;
    forged_prev_cp_blob.prev_hash = EntryHash([0xCC; 32]);
    forged_prev_cp_blob.prev_checkpoint_seq = Some(pen.state.head_seq());
    forged_prev_cp_blob.prev_checkpoint_hash = Some(pen.state.head_hash());
    let forged_prev_cp_entry = emit_cp_for_blob(&pen.state, &forged_prev_cp_blob);
    let cold_forged_prev_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&forged_prev_cp_entry),
        Some(&forged_prev_cp_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        runtime
            .set_pen_authority_state(pen_id, cold_forged_prev_cp)
            .is_err(),
        "forged prev_checkpoint_seq pointing at non-checkpoint head MUST be rejected"
    );

    // 2. Forged same-epoch ColdStartSpine checkpoint at existing.head_seq() + 1 that DROPS
    //    a revoked device MUST BE REJECTED!
    let mut drop_dev_blob = pen.state.build_checkpoint_blob().unwrap();
    drop_dev_blob.revoked_pubkeys.remove(&host_pk);
    let drop_dev_entry = emit_cp_for_blob(&pen.state, &drop_dev_blob);
    let cold_drop_dev = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&drop_dev_entry),
        Some(&drop_dev_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        runtime
            .set_pen_authority_state(pen_id, cold_drop_dev)
            .is_err(),
        "forged +1 checkpoint dropping a revoked device MUST be rejected"
    );
    assert!(
        runtime
            .apply_pen_authority_batch(
                pen_id,
                AuthoritySyncBatch::ColdStartSpine {
                    genesis: Box::new(genesis.clone()),
                    spine_entries: Vec::new(),
                    latest_checkpoint_entry: Box::new(drop_dev_entry),
                    latest_checkpoint_blob: Box::new(drop_dev_blob),
                    tail_entries: Vec::new(),
                },
            )
            .is_err(),
        "ColdStartSpine +1 checkpoint dropping a revoked device MUST be rejected"
    );

    // 3. Forged same-epoch ColdStartSpine checkpoint at existing.head_seq() + 1 that DROPS
    //    a revoked CertGrant MUST BE REJECTED!
    let mut drop_grant_blob = pen.state.build_checkpoint_blob().unwrap();
    drop_grant_blob.revoked_grants.remove(&grant_id);
    let drop_grant_entry = emit_cp_for_blob(&pen.state, &drop_grant_blob);
    let cold_drop_grant = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&drop_grant_entry),
        Some(&drop_grant_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        runtime
            .set_pen_authority_state(pen_id, cold_drop_grant)
            .is_err(),
        "forged +1 checkpoint dropping a revoked CertGrant MUST be rejected"
    );
    assert!(
        runtime
            .apply_pen_authority_batch(
                pen_id,
                AuthoritySyncBatch::ColdStartSpine {
                    genesis: Box::new(genesis.clone()),
                    spine_entries: Vec::new(),
                    latest_checkpoint_entry: Box::new(drop_grant_entry),
                    latest_checkpoint_blob: Box::new(drop_grant_blob),
                    tail_entries: Vec::new(),
                },
            )
            .is_err(),
        "ColdStartSpine +1 checkpoint dropping a revoked CertGrant MUST be rejected"
    );

    // 4. Forged same-epoch ColdStartSpine checkpoint at existing.head_seq() + 1 that tampers
    //    with active_devices (while preserving prev_hash, prefix_chain_hash, revocations) MUST
    //    BE REJECTED via exact build_checkpoint_blob equality!
    let mut tamper_active_blob = pen.state.build_checkpoint_blob().unwrap();
    tamper_active_blob
        .active_devices
        .remove(&pen.mobile_sk.public_key());
    let tamper_active_entry = emit_cp_for_blob(&pen.state, &tamper_active_blob);
    let cold_tamper_active = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&tamper_active_entry),
        Some(&tamper_active_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        runtime
            .set_pen_authority_state(pen_id, cold_tamper_active)
            .is_err(),
        "forged +1 checkpoint mutating active_devices MUST be rejected"
    );

    // 5. Forged same-epoch ColdStartSpine checkpoint at existing.head_seq() + 1 that LOWERS
    //    min_sig_alg or min_wrap_alg MUST BE REJECTED!
    let (alg_pen_id, alg_rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &genesis_pk_owner,
        WrapAlg::ReservedHybridTier2,
    )
    .unwrap();
    let alg_init_sk = Ed25519SecretKey::generate().unwrap();
    let alg_init_pk = alg_init_sk.public_key();
    let mut alg_init_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    alg_init_ek.wrap_alg = WrapAlg::ReservedHybridTier2;
    let alg_init_pop = sign_device_pop(&alg_init_sk, &alg_pen_id, &alg_init_ek).unwrap();
    let alg_gmk = Gmk::generate().unwrap();
    let mut alg_init_wrap =
        wrap_gmk(&alg_gmk, &alg_init_ek, &alg_pen_id, 1, 1, &alg_init_pk).unwrap();
    alg_init_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let mut alg_rec_wrap = wrap_gmk(
        &alg_gmk,
        &alg_rec_bundle.ek_recovery,
        &alg_pen_id,
        1,
        1,
        &alg_rec_bundle.pk_recovery,
    )
    .unwrap();
    alg_rec_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let upgraded_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_pen_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: genesis_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: Some(WrapAlg::ReservedHybridTier2),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: genesis_pk_owner,
            owner_key_alg: SigAlg::HybridEd25519MlDsa65,
            pk_recovery: alg_rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::HybridEd25519MlDsa65,
            ek_recovery: alg_rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: alg_rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: alg_init_pk,
            initial_device_key_alg: SigAlg::HybridEd25519MlDsa65,
            initial_device_ek: alg_init_ek,
            initial_device_pop: alg_init_pop,
            initial_device_is_host: false,
            initial_device_wrap: alg_init_wrap,
            recovery_wrap: alg_rec_wrap,
            key_commit: compute_key_commit(&alg_pen_id, 1, 1, &alg_gmk),
            directory: encrypt_directory(
                &alg_gmk,
                &alg_pen_id,
                1,
                1,
                1,
                &genesis_pk_owner,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &alg_rec_bundle.sk_recovery,
                alg_pen_id,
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
    .sign(&pen.sk_owner)
    .unwrap();
    let upgraded_gen_hash = upgraded_genesis.entry_hash().unwrap();
    let mut upgraded_state = AuthorityState::from_genesis_with_verifier(
        upgraded_genesis.clone(),
        &PermissiveAlgTestVerifier,
    )
    .unwrap();
    let raise_op = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_pen_id,
        seq: 2,
        prev_hash: upgraded_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: genesis_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier2,
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    upgraded_state
        .apply_entry_with_verifier(raise_op, None, &PermissiveAlgTestVerifier)
        .unwrap();
    assert_eq!(upgraded_state.min_sig_alg(), SigAlg::HybridEd25519MlDsa65);
    assert_eq!(upgraded_state.min_wrap_alg(), WrapAlg::ReservedHybridTier2);

    let rt_alg = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt_alg");
    let mut alg_scope = pen.scope_config("preaudit-h2-alg");
    alg_scope.pen_id = alg_pen_id;
    alg_scope.transport_secret_key_hex = hex::encode(alg_init_sk.as_bytes());
    alg_scope.pk_recovery = alg_rec_bundle.pk_recovery;
    alg_scope.gmk_hex = Some(hex::encode(alg_gmk.as_bytes()));
    rt_alg.start_scope(alg_scope).expect("start scope");
    rt_alg
        .set_pen_authority_state(alg_pen_id, upgraded_state.clone())
        .expect("install upgraded alg-floor state");

    // 5a. Lower min_sig_alg back to Ed25519.
    let mut lower_sig_blob = upgraded_state.build_checkpoint_blob().unwrap();
    lower_sig_blob.min_sig_alg = SigAlg::Ed25519;
    let lower_sig_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_pen_id,
        seq: lower_sig_blob.seq,
        prev_hash: lower_sig_blob.prev_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: genesis_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: lower_sig_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    let cold_lower_sig = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        std::slice::from_ref(&upgraded_genesis),
        Some(&lower_sig_entry),
        Some(&lower_sig_blob),
        &upgraded_gen_hash,
        &genesis_pk_owner,
        1,
        &[],
        &PermissiveAlgTestVerifier,
    )
    .unwrap();
    assert!(
        rt_alg
            .set_pen_authority_state(alg_pen_id, cold_lower_sig)
            .is_err(),
        "forged +1 checkpoint lowering min_sig_alg MUST be rejected"
    );

    // 5b. Lower min_wrap_alg back to X25519MlKem768.
    let mut lower_wrap_blob = upgraded_state.build_checkpoint_blob().unwrap();
    lower_wrap_blob.min_wrap_alg = WrapAlg::X25519MlKem768;
    let lower_wrap_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_pen_id,
        seq: lower_wrap_blob.seq,
        prev_hash: lower_wrap_blob.prev_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: genesis_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: lower_wrap_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    let cold_lower_wrap = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        std::slice::from_ref(&upgraded_genesis),
        Some(&lower_wrap_entry),
        Some(&lower_wrap_blob),
        &upgraded_gen_hash,
        &genesis_pk_owner,
        1,
        &[],
        &PermissiveAlgTestVerifier,
    )
    .unwrap();
    assert!(
        rt_alg
            .set_pen_authority_state(alg_pen_id, cold_lower_wrap)
            .is_err(),
        "forged +1 checkpoint lowering min_wrap_alg MUST be rejected"
    );
}

#[test]
fn c3_persisted_head_pin_survives_full_runtime_restart_and_blocks_rollback_and_forks() {
    use hogman_dag::{EmitCheckpointOp, RaiseAlgFloorOp};

    let pen = TestLayer0Pen::create();
    let pre_revoke_state = pen.state.clone();
    let pre_revoke_entries = vec![
        (pen.genesis_entry.clone(), None),
        (pen.add_mobile_entry.clone(), None),
    ];

    // seq 3: RevokeDevice(mobile) on honest chain.
    let revoke_entry = pen.sign_revoke_mobile();
    let mut post_revoke_state = pre_revoke_state.clone();
    post_revoke_state
        .apply_entry(revoke_entry.clone(), None)
        .expect("apply revoke");

    // Runtime #1 observes seq 3 and persists ONLY PenGenesisPin across restart.
    let rt1 = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt1");
    rt1.set_pen_authority_state(pen.pen_id, post_revoke_state.clone())
        .expect("install post-revoke state");
    let pin_before_restart = rt1.pen_genesis_pin(&pen.pen_id).expect("pin populated");
    assert_eq!(pin_before_restart.head_seq, 3);
    assert_eq!(
        pin_before_restart.head_hash,
        Some(post_revoke_state.head_hash().0)
    );
    assert_eq!(pin_before_restart.max_attestation_owner_epoch, 1);
    assert_eq!(pin_before_restart.max_attestation_recovery_epoch, 1);
    assert!(
        pin_before_restart
            .revoked_pubkeys
            .contains(&pen.mobile_sk.public_key())
    );

    // Serialize -> deserialize pin to simulate disk persistence across app restart.
    let pin_json = serde_json::to_string(&pin_before_restart).expect("serialize pin");
    drop(rt1);
    let restored_pin: PenGenesisPin =
        serde_json::from_str(&pin_json).expect("deserialize persisted pin");
    assert_eq!(restored_pin, pin_before_restart);

    // Runtime #2 starts EMPTY (no in-memory AuthorityState), initialized ONLY with restored_pin!
    let rt2 = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt2");
    rt2.set_pen_genesis_pin(pen.pen_id, restored_pin)
        .expect("restore persisted pin");
    assert!(rt2.pen_authority_state(&pen.pen_id).is_none());

    // 1. Relay serving older pre-revoke spine (seq 2 < pinned seq 3) MUST be REJECTED!
    assert!(
        rt2.apply_pen_authority_batch(pen.pen_id, AuthoritySyncBatch::Entries(pre_revoke_entries),)
            .is_err(),
        "older same-epoch spine before RevokeDevice MUST be rejected after restart"
    );
    assert!(
        rt2.set_pen_authority_state(pen.pen_id, pre_revoke_state.clone())
            .is_err(),
        "set_pen_authority_state with pre-revoke state MUST be rejected after restart"
    );

    // 2. Relay serving a forked same-epoch seq 3 (different head_hash) MUST be REJECTED!
    let fork_dev_sk = Ed25519SecretKey::generate().unwrap();
    let fork_dev_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let fork_dev_pop = sign_device_pop(&fork_dev_sk, &pen.pen_id, &fork_dev_ek).unwrap();
    let fork_dev_wrap = wrap_gmk(
        &pen.gmk,
        &fork_dev_ek,
        &pen.pen_id,
        1,
        1,
        &fork_dev_sk.public_key(),
    )
    .unwrap();
    let fork_seq3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.pen_id,
        seq: 3,
        prev_hash: pre_revoke_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: fork_dev_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: fork_dev_ek,
            device_pop: fork_dev_pop,
            is_host: false,
            device_wrap: fork_dev_wrap,
        })),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    assert!(
        rt2.apply_pen_authority_batch(
            pen.pen_id,
            AuthoritySyncBatch::Entries(vec![
                (pen.genesis_entry.clone(), None),
                (pen.add_mobile_entry.clone(), None),
                (fork_seq3, None),
            ]),
        )
        .is_err(),
        "intra-epoch fork at pinned head_seq 3 MUST be rejected after restart"
    );

    // 3. Relay serving an unlinked same-epoch compacted jump (cp at seq 5, skipping seq 4) MUST be REJECTED!
    let mut extended = post_revoke_state.clone();
    let extra_sk = Ed25519SecretKey::generate().unwrap();
    let extra_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let extra_pop = sign_device_pop(&extra_sk, &pen.pen_id, &extra_ek).unwrap();
    let extra_wrap = wrap_gmk(
        &pen.gmk,
        &extra_ek,
        &pen.pen_id,
        1,
        extended.gmk_epoch(),
        &extra_sk.public_key(),
    )
    .unwrap();
    let seq4 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.pen_id,
        seq: 4,
        prev_hash: extended.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: extra_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: extra_ek,
            device_pop: extra_pop,
            is_host: false,
            device_wrap: extra_wrap,
        })),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    extended.apply_entry(seq4.clone(), None).unwrap();
    let cp5_blob = extended.build_checkpoint_blob().unwrap();
    let cp5_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.pen_id,
        seq: 5,
        prev_hash: extended.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp5_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    assert!(
        rt2.apply_pen_authority_batch(
            pen.pen_id,
            AuthoritySyncBatch::ColdStartSpine {
                genesis: Box::new(pen.genesis_entry.clone()),
                spine_entries: Vec::new(),
                latest_checkpoint_entry: Box::new(cp5_entry),
                latest_checkpoint_blob: Box::new(cp5_blob),
                tail_entries: Vec::new(),
            },
        )
        .is_err(),
        "unlinked compacted checkpoint jump past pinned head_seq 3 MUST be rejected after restart"
    );

    // 4. Genuine full chain through seq 4 SUCCEEDS and advances persisted head_seq -> 4!
    let outcome = rt2
        .apply_pen_authority_batch(
            pen.pen_id,
            AuthoritySyncBatch::Entries(vec![
                (pen.genesis_entry.clone(), None),
                (pen.add_mobile_entry.clone(), None),
                (revoke_entry, None),
                (seq4, None),
            ]),
        )
        .expect("genuine advancing chain MUST succeed after restart");
    assert_eq!(outcome.head_seq, 4);
    assert_eq!(rt2.pen_genesis_pin(&pen.pen_id).unwrap().head_seq, 4);

    // 5. RaiseAlgFloor rollback across restart MUST also be rejected!
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let pk_owner = sk_owner.public_key();
    let (alg_pen_id, alg_rec) =
        GeneratedRecoveryBundle::generate_for_genesis(&pk_owner, WrapAlg::ReservedHybridTier2)
            .unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let mut dev_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    dev_ek.wrap_alg = WrapAlg::ReservedHybridTier2;
    let dev_pop = sign_device_pop(&dev_sk, &alg_pen_id, &dev_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let mut dev_wrap = wrap_gmk(&gmk, &dev_ek, &alg_pen_id, 1, 1, &dev_sk.public_key()).unwrap();
    dev_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let mut rec_wrap = wrap_gmk(
        &gmk,
        &alg_rec.ek_recovery,
        &alg_pen_id,
        1,
        1,
        &alg_rec.pk_recovery,
    )
    .unwrap();
    rec_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let alg_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_pen_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pk_owner,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: Some(WrapAlg::ReservedHybridTier2),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner,
            owner_key_alg: SigAlg::HybridEd25519MlDsa65,
            pk_recovery: alg_rec.pk_recovery,
            recovery_key_alg: SigAlg::HybridEd25519MlDsa65,
            ek_recovery: alg_rec.ek_recovery.clone(),
            enc_dk_recovery: alg_rec.enc_dk_recovery.clone(),
            initial_device_pubkey: dev_sk.public_key(),
            initial_device_key_alg: SigAlg::HybridEd25519MlDsa65,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit: compute_key_commit(&alg_pen_id, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &alg_pen_id,
                1,
                1,
                1,
                &pk_owner,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &alg_rec.sk_recovery,
                alg_pen_id,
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
    let pre_floor_state =
        AuthorityState::from_genesis_with_verifier(alg_genesis.clone(), &PermissiveAlgTestVerifier)
            .unwrap();
    let mut post_floor_state = pre_floor_state.clone();
    let raise_op = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_pen_id,
        seq: 2,
        prev_hash: post_floor_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pk_owner,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier2,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    post_floor_state
        .apply_entry_with_verifier(raise_op, None, &PermissiveAlgTestVerifier)
        .unwrap();

    let rt_a = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt_a");
    rt_a.set_pen_authority_state(alg_pen_id, post_floor_state)
        .expect("install raised floor state");
    let alg_pin = rt_a.pen_genesis_pin(&alg_pen_id).unwrap();
    assert_eq!(alg_pin.min_sig_alg, Some(SigAlg::HybridEd25519MlDsa65));
    assert_eq!(alg_pin.min_wrap_alg, Some(WrapAlg::ReservedHybridTier2));
    drop(rt_a);

    let rt_b = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt_b");
    rt_b.set_pen_genesis_pin(alg_pen_id, alg_pin).unwrap();
    assert!(
        rt_b.set_pen_authority_state(alg_pen_id, pre_floor_state)
            .is_err(),
        "pre-RaiseAlgFloor state MUST be rejected after restart"
    );
}

#[test]
fn b1_b2_mobile_advances_attestation_high_water_mark_and_rejects_old_epoch_replay() {
    use hogman_dag::{
        RotateOwnerOp, RotateRecoveryKeyOp, sign_acme_owner_rotate, sign_acme_recovery_rotate,
        sign_epoch_freshness_attestation,
    };
    use std::collections::BTreeSet;

    let pen = TestLayer0Pen::create();
    let ep1_state = pen.state.clone();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60;

    // RotateOwner (1 -> 2)
    let mut state = pen.state.clone();
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&pen.pen_id, 2, 2, &gmk2);
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        &pen.rec_bundle.ek_recovery,
        &pen.pen_id,
        2,
        2,
        &pen.rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &pen.pen_id,
        2,
        2,
        state.head_seq() + 1,
        &pen.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let rot_own = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.pen_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: pen.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: state.head_seq(),
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec_wrap2,
            directory: dir2,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &pen.rec_bundle.sk_recovery,
                &pen.pen_id,
                2,
                &owner2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &pen.rec_bundle.sk_recovery,
                pen.pen_id,
                2,
                1,
                state.head_seq(),
                *state.head_hash().as_bytes(),
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&pen.rec_bundle.sk_recovery)
    .unwrap();
    state.apply_entry(rot_own, None).unwrap();

    // RotateRecoveryKey (1 -> 2)
    let rec2 = GeneratedRecoveryBundle::generate(&pen.pen_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let kc3 = compute_key_commit(&pen.pen_id, 2, 3, &gmk3);
    let rec_wrap3 = wrap_gmk(
        &gmk3,
        &rec2.ek_recovery,
        &pen.pen_id,
        2,
        3,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir3 = encrypt_directory(
        &gmk3,
        &pen.pen_id,
        2,
        3,
        state.head_seq() + 1,
        &owner2_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let (owner_sig, old_rec_sig) = sign_acme_recovery_rotate(
        &owner2_sk,
        &pen.rec_bundle.sk_recovery,
        &pen.pen_id,
        2,
        2,
        &rec2.pk_recovery,
    );
    let rot_rec = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.pen_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 2,
        author: owner2_sk.public_key(),
        co_signer: Some(pen.rec_bundle.pk_recovery),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
            new_recovery_epoch: 2,
            pk_recovery_new: rec2.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: rec2.ek_recovery.clone(),
            enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
            gmk_epoch: 3,
            key_commit: kc3,
            recovery_wrap: rec_wrap3,
            directory: dir3,
            ns1_recovery_rotate_owner_sig: owner_sig,
            ns1_recovery_rotate_old_sig: old_rec_sig,
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                pen.pen_id,
                2,
                2,
                state.head_seq(),
                *state.head_hash().as_bytes(),
                now_unix,
            )
            .unwrap(),
        })),
    }
    .co_sign(&owner2_sk, &pen.rec_bundle.sk_recovery)
    .unwrap();
    state.apply_entry(rot_rec, None).unwrap();

    let rt = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    rt.set_pen_authority_state(pen.pen_id, state).unwrap();
    let pin = rt.pen_genesis_pin(&pen.pen_id).unwrap();
    assert_eq!(pin.min_owner_epoch, 2);
    assert_eq!(pin.max_attestation_owner_epoch, 2);
    assert_eq!(pin.max_attestation_recovery_epoch, 2);
    drop(rt);

    // Restart with persisted high-water mark pin: replaying epoch-1 state MUST fail closed!
    let rt2 = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt2");
    rt2.set_pen_genesis_pin(pen.pen_id, pin.clone()).unwrap();
    assert!(
        rt2.set_pen_authority_state(pen.pen_id, ep1_state.clone())
            .is_err(),
        "replaying epoch-1 attestation/state against epoch-2 persisted high-water mark MUST fail closed"
    );
    // Even if min_owner_epoch were artificially 1 while max_attestation_owner_epoch == 2,
    // verify_state MUST still reject epoch-1 attestation!
    let mut att_only_pin =
        PenGenesisPin::new(ep1_state.genesis_hash(), ep1_state.genesis_pk_owner(), 1).unwrap();
    att_only_pin.max_attestation_owner_epoch = 2;
    assert!(
        att_only_pin.verify_state(pen.pen_id, &ep1_state).is_err(),
        "persisted max_attestation_owner_epoch high-water mark MUST reject epoch-1 attestation"
    );
}

#[test]
fn lower_owner_and_device_below_min_sig_alg_return_confirmed_revoked() {
    use super::sync::{
        Layer0RevocationVerdict, evaluate_layer0_revocation, evaluate_layer0_revocation_parts,
    };
    use hogman_dag::RaiseAlgFloorOp;

    // Owner whose owner_key_alg < min_sig_alg MUST return ConfirmedRevoked, NEVER NotInActiveLog!
    let owner_verdict = evaluate_layer0_revocation_parts(
        false,
        false,
        None,
        true,
        SigAlg::Ed25519,
        SigAlg::HybridEd25519MlDsa65,
    );
    assert!(
        matches!(owner_verdict, Layer0RevocationVerdict::ConfirmedRevoked(_)),
        "owner key below min_sig_alg MUST return ConfirmedRevoked, got {owner_verdict:?}"
    );
    assert_ne!(owner_verdict, Layer0RevocationVerdict::NotInActiveLog);

    // Owner meeting min_sig_alg remains StillActive.
    assert_eq!(
        evaluate_layer0_revocation_parts(
            false,
            false,
            None,
            true,
            SigAlg::HybridEd25519MlDsa65,
            SigAlg::HybridEd25519MlDsa65,
        ),
        Layer0RevocationVerdict::StillActive
    );

    // Real AuthorityState: active Ed25519 device after RaiseAlgFloor returns ConfirmedRevoked!
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let pk_owner = sk_owner.public_key();
    let (pen_id, rec) =
        GeneratedRecoveryBundle::generate_for_genesis(&pk_owner, WrapAlg::ReservedHybridTier2)
            .unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let mut dev_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    dev_ek.wrap_alg = WrapAlg::ReservedHybridTier2;
    let dev_pop = sign_device_pop(&dev_sk, &pen_id, &dev_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let mut dev_wrap = wrap_gmk(&gmk, &dev_ek, &pen_id, 1, 1, &dev_sk.public_key()).unwrap();
    dev_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let mut rec_wrap = wrap_gmk(&gmk, &rec.ek_recovery, &pen_id, 1, 1, &rec.pk_recovery).unwrap();
    rec_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pk_owner,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: Some(WrapAlg::ReservedHybridTier2),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner,
            owner_key_alg: SigAlg::HybridEd25519MlDsa65,
            pk_recovery: rec.pk_recovery,
            recovery_key_alg: SigAlg::HybridEd25519MlDsa65,
            ek_recovery: rec.ek_recovery.clone(),
            enc_dk_recovery: rec.enc_dk_recovery.clone(),
            initial_device_pubkey: dev_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit: compute_key_commit(&pen_id, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &pen_id,
                1,
                1,
                1,
                &pk_owner,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec.sk_recovery,
                pen_id,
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
    let mut state =
        AuthorityState::from_genesis_with_verifier(genesis, &PermissiveAlgTestVerifier).unwrap();
    let raise = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: pk_owner,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier2,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state
        .apply_entry_with_verifier(raise, None, &PermissiveAlgTestVerifier)
        .unwrap();

    assert!(matches!(
        evaluate_layer0_revocation(&state, &dev_sk.public_key()),
        Layer0RevocationVerdict::ConfirmedRevoked(_)
    ));
    assert_eq!(
        evaluate_layer0_revocation(&state, &pk_owner),
        Layer0RevocationVerdict::StillActive
    );
}

fn sign_delete_pen_entry(pen: &TestLayer0Pen, state: &AuthorityState) -> SignedLogEntry {
    UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.pen_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(hogman_dag::DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    }
    .sign(&pen.sk_owner)
    .expect("sign DeletePen")
}

fn sign_cancel_delete_entry(
    pen: &TestLayer0Pen,
    state: &AuthorityState,
    delete_seq: u64,
) -> SignedLogEntry {
    UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.pen_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CancelDelete(hogman_dag::CancelDeleteOp { delete_seq }),
    }
    .sign(&pen.sk_owner)
    .expect("sign CancelDelete")
}

#[derive(Debug)]
struct StaticEntriesSyncer {
    entries: StdMutex<Vec<(SignedLogEntry, Option<CheckpointBlob>)>>,
}

impl AuthorityLogSyncer for StaticEntriesSyncer {
    fn fetch_authority_updates(
        &self,
        _pen_id: GroupId,
        _known_head_seq: u64,
        _relay_url: Url,
    ) -> hogman_net::transport::BoxFuture<'_, crate::Result<AuthoritySyncBatch>> {
        let entries = self.entries.lock().expect("syncer lock").clone();
        Box::pin(async move { Ok(AuthoritySyncBatch::Entries(entries)) })
    }
}

#[derive(Debug)]
struct RecordingEventListener {
    events: Arc<StdMutex<Vec<MobileEvent>>>,
}

impl MobileEventListener for RecordingEventListener {
    fn on_event(&self, event: &MobileEvent) {
        self.events.lock().expect("events lock").push(event.clone());
    }
}

fn invoke_verifier(rt: &MobileRuntime, pen_id: GroupId, reason: &str) -> RevocationAction {
    let verifier = MobileRevocationVerifier {
        runtime: Arc::downgrade(&rt.inner),
    };
    let handle = rt.runtime_handle().expect("handle").clone();
    let relay = Url::parse("https://relay.example.invalid").expect("url");
    let reason = reason.to_owned();
    rt.rt.as_ref().expect("rt").block_on(async move {
        handle
            .spawn(async move {
                verifier
                    .verify_revocation(*pen_id.as_bytes(), relay, reason)
                    .await
            })
            .await
            .expect("verifier task")
    })
}

#[test]
fn delete_pen_is_reversible_and_cancel_delete_resumes_without_quarantine_or_gmk_wipe() {
    use super::sync::{Layer0RevocationVerdict, evaluate_layer0_revocation};

    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    let events = Arc::new(StdMutex::new(Vec::new()));
    runtime.register_event_listener(Some(Arc::new(RecordingEventListener {
        events: Arc::clone(&events),
    })));

    let pen = TestLayer0Pen::create();
    let pen_id = pen.pen_id;
    let (_scope, initial_port) = runtime
        .start_scope(pen.scope_config("alpha"))
        .expect("start alpha");
    runtime
        .set_pen_authority_state(pen_id, pen.state.clone())
        .expect("set initial authority state");

    // Apply DeletePen.
    let mut after_delete = pen.state.clone();
    let delete_entry = sign_delete_pen_entry(&pen, &after_delete);
    let delete_seq = delete_entry.body.seq;
    after_delete
        .apply_entry(delete_entry.clone(), None)
        .expect("apply DeletePen locally");

    assert!(matches!(
        evaluate_layer0_revocation(&after_delete, &pen.mobile_sk.public_key()),
        Layer0RevocationVerdict::PendingDelete(_)
    ));

    let outcome = runtime
        .apply_pen_authority_entry(pen_id, delete_entry, None)
        .expect("apply DeletePen on runtime");
    assert!(outcome.is_pending_delete);
    assert!(!outcome.is_frozen);
    assert!(!outcome.self_revoked);

    // GMK preserved, NOT quarantined, scope port & new start_scope refused.
    let snap = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(!snap.pen_quarantined);
    assert!(snap.has_gmk_in_memory);
    assert!(matches!(
        runtime.get_scope_port("alpha"),
        Err(MobileError::Quarantined(_))
    ));
    let mut beta_cfg = pen.scope_config("alpha");
    beta_cfg.scope_id = Some("alpha-2".to_owned());
    assert!(matches!(
        runtime.start_scope(beta_cfg.clone()),
        Err(MobileError::Quarantined(_))
    ));

    // verify_relay_revocation during pending_delete shuts down endpoint WITHOUT quarantining or zeroizing GMK.
    assert_eq!(
        invoke_verifier(&runtime, pen_id, "pending-delete"),
        RevocationAction::ShutdownEndpoint
    );
    let snap_suspended = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(!snap_suspended.pen_quarantined);
    assert!(snap_suspended.has_gmk_in_memory);
    assert!(!snap_suspended.endpoint_active);
    assert!(
        !events
            .lock()
            .expect("events")
            .iter()
            .any(|e| matches!(e, MobileEvent::ScopeQuarantined { .. })),
        "DeletePen must NOT emit permanent ScopeQuarantined / WebView purge event"
    );

    // on_foreground during pending_delete must NOT rebind the suspended scope.
    let fg_while_deleted = runtime.on_foreground().expect("on_foreground");
    assert!(fg_while_deleted.scopes.is_empty());

    // Wire authority_syncer returning CancelDelete; verify_relay_revocation must still consult it!
    let cancel_entry = sign_cancel_delete_entry(&pen, &after_delete, delete_seq);
    runtime.set_authority_syncer(Some(Arc::new(StaticEntriesSyncer {
        entries: StdMutex::new(vec![(cancel_entry, None)]),
    })));
    assert_eq!(
        invoke_verifier(&runtime, pen_id, "check-cancel"),
        RevocationAction::KeepRunning
    );

    let state_after_cancel = runtime.pen_authority_state(&pen_id).expect("state");
    assert!(!state_after_cancel.is_pending_delete());
    assert!(!state_after_cancel.is_frozen());
    let snap_resumed = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(!snap_resumed.pen_quarantined);
    assert!(snap_resumed.has_gmk_in_memory);

    // Scope port and new start_scope both succeed cleanly after CancelDelete!
    assert_eq!(runtime.get_scope_port("alpha").expect("port"), initial_port);
    let fg_resumed = runtime.on_foreground().expect("on_foreground after cancel");
    assert_eq!(fg_resumed.scopes.len(), 1);
    assert!(
        fg_resumed.network_change_notified_pens >= 1,
        "on_foreground after CancelDelete must reactivate and notify the pen endpoint"
    );
    let snap_resumed = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(!snap_resumed.pen_quarantined);
    assert!(snap_resumed.has_gmk_in_memory);
    assert!(
        snap_resumed.endpoint_active,
        "on_foreground after CancelDelete must reactivate endpoint before starting new scopes"
    );
    runtime
        .start_scope(beta_cfg)
        .expect("start alpha-2 after cancel");
}

#[test]
fn delete_pen_then_rotate_owner_clears_pending_delete_and_preserves_gmk() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    let pen = TestLayer0Pen::create();
    let pen_id = pen.pen_id;
    runtime
        .start_scope(pen.scope_config("alpha"))
        .expect("start alpha");
    runtime
        .set_pen_authority_state(pen_id, pen.state.clone())
        .expect("set initial state");

    let mut after_delete = pen.state.clone();
    let delete_entry = sign_delete_pen_entry(&pen, &after_delete);
    after_delete
        .apply_entry(delete_entry.clone(), None)
        .expect("apply DeletePen");
    let del_outcome = runtime
        .apply_pen_authority_entry(pen_id, delete_entry, None)
        .expect("runtime DeletePen");
    assert!(del_outcome.is_pending_delete);
    assert!(!del_outcome.self_revoked);

    // RotateOwner -> epoch 2 clears pending_delete.
    let owner2_sk = Ed25519SecretKey::generate().expect("owner2");
    let gmk2 = Gmk::generate().expect("gmk2");
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60;
    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: pen.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(hogman_dag::RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: pen.state.head_seq(),
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&pen_id, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &pen.rec_bundle.ek_recovery,
                &pen_id,
                2,
                2,
                &pen.rec_bundle.pk_recovery,
            )
            .expect("rec wrap"),
            directory: encrypt_directory(
                &gmk2,
                &pen_id,
                2,
                2,
                2,
                &owner2_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .expect("dir"),
            ns1_rotate_sig: hogman_dag::sign_acme_owner_rotate(
                &pen.rec_bundle.sk_recovery,
                &pen_id,
                2,
                &owner2_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &pen.rec_bundle.sk_recovery,
                pen_id,
                2,
                1,
                pen.state.head_seq(),
                *pen.state.head_hash().as_bytes(),
                now_unix,
            )
            .expect("freshness"),
            owner_ek_hash: None,
        })),
    }
    .sign(&pen.rec_bundle.sk_recovery)
    .expect("sign RotateOwner");

    let rot_outcome = runtime
        .apply_pen_authority_entry(pen_id, rot_entry, None)
        .expect("apply RotateOwner");
    assert!(!rot_outcome.is_pending_delete);
    assert!(!rot_outcome.is_frozen);
    assert!(!rot_outcome.self_revoked);
    assert_eq!(rot_outcome.owner_epoch, 2);

    let snap = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(!snap.pen_quarantined);
    assert!(snap.has_gmk_in_memory);

    let mut scope2 = pen.scope_config("alpha");
    scope2.scope_id = Some("alpha-rotated".to_owned());
    runtime
        .start_scope(scope2)
        .expect("start scope after RotateOwner");
}

#[test]
fn same_head_seq_equivocation_freeze_during_pending_delete_installs_and_quarantines() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    let pen = TestLayer0Pen::create();
    let pen_id = pen.pen_id;
    runtime
        .start_scope(pen.scope_config("alpha"))
        .expect("start alpha");
    runtime
        .set_pen_authority_state(pen_id, pen.state.clone())
        .expect("set initial state");

    let mut pending_state = pen.state.clone();
    let delete_entry = sign_delete_pen_entry(&pen, &pending_state);
    pending_state
        .apply_entry(delete_entry.clone(), None)
        .expect("apply DeletePen");
    let del_outcome = runtime
        .apply_pen_authority_entry(pen_id, delete_entry, None)
        .expect("runtime DeletePen");
    assert!(del_outcome.is_pending_delete);
    assert!(!del_outcome.is_frozen);

    // Construct a conflicting owner-signed entry at the exact same seq as DeletePen.
    let mut frozen_state = pending_state.clone();
    let conflicting_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: pending_state.head_seq(),
        prev_hash: pen.state.head_hash(),
        owner_epoch: pending_state.owner_epoch(),
        recovery_epoch: pending_state.recovery_epoch(),
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(hogman_dag::DeletePenOp {
            requested_at_unix: 1_700_000_999,
        }),
    }
    .sign(&pen.sk_owner)
    .expect("sign conflicting entry");
    let eq_res = frozen_state
        .observe_conflicting_entry(&conflicting_entry)
        .expect("observe equivocation");
    assert!(matches!(
        eq_res,
        hogman_dag::EquivocationOutcome::Frozen { .. }
    ));
    assert!(frozen_state.is_frozen());
    assert_eq!(frozen_state.head_seq(), pending_state.head_seq());

    // Same-head_seq freeze MUST NOT be dropped while pending_delete!
    let freeze_outcome = runtime
        .set_pen_authority_state(pen_id, frozen_state)
        .expect("install frozen state at same head_seq");
    assert!(freeze_outcome.is_frozen);
    assert!(freeze_outcome.self_revoked);
    assert!(
        runtime
            .pen_authority_state(&pen_id)
            .expect("state")
            .is_frozen()
    );

    // Now verify_relay_revocation MUST permanently quarantine & zeroize GMK.
    assert_eq!(
        invoke_verifier(&runtime, pen_id, "equivocation"),
        RevocationAction::ShutdownEndpoint
    );
    let snap = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(snap.pen_quarantined);
    assert!(!snap.has_gmk_in_memory);
}

#[test]
fn self_revoke_device_permanently_quarantines_and_zeroizes_gmk() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
    let events = Arc::new(StdMutex::new(Vec::new()));
    runtime.register_event_listener(Some(Arc::new(RecordingEventListener {
        events: Arc::clone(&events),
    })));

    let pen = TestLayer0Pen::create();
    let pen_id = pen.pen_id;
    runtime
        .start_scope(pen.scope_config("alpha"))
        .expect("start alpha");
    runtime
        .set_pen_authority_state(pen_id, pen.state.clone())
        .expect("set initial state");

    let self_revoke = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: pen.mobile_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(hogman_dag::SelfRevokeDeviceOp {
            device_pubkey: pen.mobile_sk.public_key(),
        }),
    }
    .sign(&pen.mobile_sk)
    .expect("sign SelfRevokeDevice");

    let outcome = runtime
        .apply_pen_authority_entry(pen_id, self_revoke, None)
        .expect("apply SelfRevokeDevice");
    assert!(outcome.self_revoked);
    assert!(!outcome.is_pending_delete);
    assert!(!outcome.is_frozen);

    assert_eq!(
        invoke_verifier(&runtime, pen_id, "self-revoke"),
        RevocationAction::ShutdownEndpoint
    );
    let snap = runtime.preserved_identity(&pen_id).expect("identity");
    assert!(snap.pen_quarantined);
    assert!(!snap.has_gmk_in_memory);
    let mut deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if events.lock().expect("events").iter().any(|e| {
            matches!(
                e,
                MobileEvent::ScopeQuarantined {
                    purge_webview_data: true,
                    ..
                }
            )
        }) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "SelfRevokeDevice must emit ScopeQuarantined with purge_webview_data=true"
        );
        std::thread::sleep(Duration::from_millis(10));
        let _ = &mut deadline;
    }
}
