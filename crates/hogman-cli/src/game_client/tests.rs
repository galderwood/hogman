use super::*;

#[test]
fn udp_reply_lock_prevents_hijack_while_active_and_re_verifies_after_idle_timeout() {
    let idle = Duration::from_secs(30);
    let mut lock = UdpReplyLock::new(None, idle);
    let client_a = SocketAddr::from((Ipv4Addr::LOCALHOST, 40001));
    let hijacker_b = SocketAddr::from((Ipv4Addr::LOCALHOST, 40002));
    let t0 = Instant::now();

    assert_eq!(
        lock.check_sender(client_a, t0),
        UdpLockCheck::RequiresUidVerification
    );
    assert_eq!(lock.reply_target(), None);

    lock.commit_verified_sender(client_a, t0);
    assert_eq!(lock.reply_target(), Some(client_a));
    assert_eq!(
        lock.check_sender(client_a, t0 + Duration::from_secs(5)),
        UdpLockCheck::AcceptLocked
    );

    assert_eq!(
        lock.check_sender(hijacker_b, t0 + Duration::from_secs(10)),
        UdpLockCheck::DropLocked { locked: client_a }
    );
    assert_eq!(lock.reply_target(), Some(client_a));

    assert_eq!(lock.active_reply_addr(t0 + Duration::from_secs(36)), None);
    assert_eq!(lock.reply_target(), None);
    assert_eq!(
        lock.check_sender(hijacker_b, t0 + Duration::from_secs(36)),
        UdpLockCheck::RequiresUidVerification
    );
    assert_eq!(lock.active_reply_addr(t0 + Duration::from_secs(36)), None);

    let mut explicit_lock = UdpReplyLock::new(Some(client_a), idle);
    assert_eq!(
        explicit_lock.active_reply_addr(t0),
        None,
        "unverified explicit client_addr must not receive server->client replies"
    );
    assert_eq!(
        explicit_lock.check_sender(hijacker_b, t0 + Duration::from_secs(120)),
        UdpLockCheck::DropLocked { locked: client_a }
    );
    assert_eq!(
        explicit_lock.check_sender(client_a, t0),
        UdpLockCheck::RequiresUidVerification
    );
    explicit_lock.commit_verified_sender(client_a, t0);
    assert_eq!(
        explicit_lock.active_reply_addr(t0 + Duration::from_secs(5)),
        Some(client_a)
    );
    assert_eq!(
        explicit_lock.active_reply_addr(t0 + Duration::from_secs(35)),
        None
    );
    assert_eq!(explicit_lock.reply_target(), None);
}

#[tokio::test]
async fn negative_uid_cache_throttles_repeated_unverified_udp_flood_and_bounds_entries() {
    use std::sync::atomic::AtomicUsize;

    let reply_lock = RwLock::new(UdpReplyLock::new(None, Duration::from_secs(30)));
    let mut neg_cache = UdpNegativeUidCache::new(
        UDP_UID_NEGATIVE_CACHE_TTL,
        UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
    );
    let attacker = SocketAddr::from((Ipv4Addr::LOCALHOST, 55555));
    let verifier_calls = Arc::new(AtomicUsize::new(0));
    let t0 = Instant::now();

    for i in 0..50u64 {
        let calls = Arc::clone(&verifier_calls);
        let res = authorize_udp_sender_with_verifier(
            &reply_lock,
            &mut neg_cache,
            attacker,
            t0 + Duration::from_millis(i * 10),
            move |_| async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("UID mismatch".to_owned())
            },
        )
        .await;
        assert!(res.is_err());
    }
    assert_eq!(
        verifier_calls.load(Ordering::SeqCst),
        1,
        "negative UID cache MUST prevent repeated sysctl/UID checks during 5s TTL"
    );
    assert_eq!(reply_lock.write().await.active_reply_addr(t0), None);

    let calls = Arc::clone(&verifier_calls);
    assert!(
        authorize_udp_sender_with_verifier(
            &reply_lock,
            &mut neg_cache,
            attacker,
            t0 + Duration::from_secs(6),
            move |_| async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("UID mismatch".to_owned())
            },
        )
        .await
        .is_err()
    );
    assert_eq!(verifier_calls.load(Ordering::SeqCst), 2);

    for port in 20_000u16..20_400u16 {
        let src = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        neg_cache.record_failure(src, t0 + Duration::from_secs(7));
    }
    assert!(
        neg_cache.len() <= UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES,
        "negative UID cache size {} exceeded cap {}",
        neg_cache.len(),
        UDP_UID_NEGATIVE_CACHE_MAX_ENTRIES
    );
}

#[test]
fn c4_verify_game_host_active_rejects_personal_device_and_revoked_server() {
    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
        RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_device_pop, wrap_gmk,
    };

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&sk_owner.public_key(), WrapAlg::X25519MlKem768)
            .unwrap();
    let gmk1 = Gmk::generate().unwrap();

    // Genesis device: SERVER (is_host = true).
    let srv_sk = Ed25519SecretKey::generate().unwrap();
    let srv_kem = HybridKemKeyPair::generate().unwrap();
    let srv_ek = srv_kem.public_key().unwrap();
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
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: srv_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: srv_ek.clone(),
            initial_device_pop: sign_device_pop(&srv_sk, &group_id, &srv_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk1, &srv_ek, &group_id, 1, 1, &srv_sk.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(
                &gmk1,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &group_id,
                1,
                1,
                1,
                &sk_owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    // Add a PERSONAL DEVICE (is_host = false).
    let laptop_sk = Ed25519SecretKey::generate().unwrap();
    let laptop_kem = HybridKemKeyPair::generate().unwrap();
    let laptop_ek = laptop_kem.public_key().unwrap();
    let add_laptop = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: laptop_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: laptop_ek.clone(),
            device_pop: sign_device_pop(&laptop_sk, &group_id, &laptop_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk1, &laptop_ek, &group_id, 1, 1, &laptop_sk.public_key())
                .unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add_laptop, None).unwrap();

    // Active SERVER passes; active PERSONAL DEVICE and unknown peer fail closed!
    verify_game_host_active(&state, &srv_sk.public_key()).expect("active server allowed");
    let err_personal = verify_game_host_active(&state, &laptop_sk.public_key())
        .expect_err("personal device (is_host=false) MUST fail closed for ALPN_GAME");
    assert!(err_personal.to_string().contains("not an active server"));
    let unknown_pk = Ed25519SecretKey::generate().unwrap().public_key();
    assert!(verify_game_host_active(&state, &unknown_pk).is_err());

    // Revoke the server -> MUST now fail closed!
    let gmk2 = Gmk::generate().unwrap();
    let revoke_srv = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: srv_sk.public_key(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                2,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                1,
                2,
                3,
                &sk_owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(revoke_srv, None).unwrap();

    assert!(
        verify_game_host_active(&state, &srv_sk.public_key()).is_err(),
        "revoked server MUST fail closed for ALPN_GAME"
    );
}
