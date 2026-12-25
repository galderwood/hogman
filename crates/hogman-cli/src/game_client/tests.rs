use std::net::Ipv4Addr;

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
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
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
            additional_device_pubkeys: std::collections::BTreeSet::new(),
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

#[tokio::test]
async fn l3_game_client_tunnel_tears_down_promptly_when_host_activity_flips_false_and_refuses_reconnect()
 {
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use hogman_dag::{
        AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
    };
    use hogman_net::endpoint::PenEndpointConfig;
    use hogman_net::game::enforce_server_direct_only;
    use hogman_net::transport::PenTransport;

    hogman_net::ensure_crypto_provider();

    // Build a verified AuthorityState where the host endpoint pubkey is an active SERVER.
    let host_seed = [0x33u8; 32];
    let srv_sk = Ed25519SecretKey::from_bytes(host_seed);
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let gmk1 = Gmk::generate().unwrap();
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
    let authority_state = AuthorityState::from_genesis(genesis).unwrap();

    let pen_id = *group_id.as_bytes();
    let mut host_cfg = PenEndpointConfig::new(pen_id, host_seed, Vec::new());
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let host_ep = ManagedPenEndpoint::bind(host_cfg)
        .await
        .expect("bind host endpoint");

    let mut client_cfg = PenEndpointConfig::new(pen_id, [0x44u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let client_ep = ManagedPenEndpoint::bind(client_cfg)
        .await
        .expect("bind client endpoint");

    let host_addr = host_ep.local_addr();
    let host_conn_closed = Arc::new(tokio::sync::Notify::new());
    let host_conn_closed_tx = Arc::clone(&host_conn_closed);
    let host_ep_clone = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let incoming = host_ep_clone.endpoint().accept().await.expect("incoming");
        let conn = incoming.await.expect("accept conn");
        enforce_server_direct_only(&conn)
            .await
            .expect("host direct-only barrier");
        {
            let (mut ack_send, mut bind_recv) = conn.accept_bi().await.expect("bind stream");
            let bind = hogman_net::preamble::GameBindPreamble::read_from(&mut bind_recv)
                .await
                .expect("read HGMG bind preamble");
            assert_eq!(bind.share_fqdn, "valheim--myfarm.pens.example");
            ack_send
                .write_all(&[hogman_net::preamble::GameBindStatus::Authorized.as_byte()])
                .await
                .expect("write bind ack");
            ack_send.finish().expect("finish bind ack");
        }

        // Echo one TCP stream while host is active.
        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let mut buf = [0u8; 4];
            if recv.read_exact(&mut buf).await.is_ok() {
                let _ = send.write_all(&buf).await;
                let _ = send.finish();
            }
        }

        conn.closed().await;
        host_conn_closed_tx.notify_one();
    });

    let host_active = Arc::new(AtomicBool::new(true));
    let checker_flag = Arc::clone(&host_active);
    let monitor = LiveHostActivityMonitor {
        check_host_active: Arc::new(move || Ok(checker_flag.load(Ordering::SeqCst))),
        check_interval: Duration::from_millis(25),
    };

    let tunnel = GameClientTunnel::start_verified(
        client_ep.clone(),
        GameTunnelConfig {
            share_fqdn: "valheim--myfarm.pens.example".to_owned(),
            host_addr: host_addr.clone(),
            protocol: GameProtocol::TcpAndUdp,
            local_tcp_port: 0,
            local_udp_port: 0,
            advisory_default_port: None,
            auto_reconnect: true,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        },
        &authority_state,
        Some(monitor.clone()),
    )
    .await
    .expect("verified game tunnel starts while host is active");

    // 1. Traffic flows cleanly while host_active == true.
    let tcp_addr = tunnel.local_tcp_addr().expect("tcp addr");
    {
        let mut s = TcpStream::connect(tcp_addr)
            .await
            .expect("connect local tcp");
        s.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
    }
    assert!(!tunnel.is_closed());

    // 2. Simulate live host demotion (is_host: true -> false) / kick!
    host_active.store(false, Ordering::SeqCst);

    // Tunnel MUST tear itself down promptly, close the QUIC connection, and NOT reconnect!
    tokio::time::timeout(Duration::from_secs(2), tunnel.closed())
        .await
        .expect("L3: GameClientTunnel MUST tear down promptly when host becomes inactive");
    assert!(tunnel.is_closed());
    assert_eq!(
        tunnel.stats().direct_reconnects,
        0,
        "L3: inactive host MUST NEVER trigger a direct reconnect"
    );
    tokio::time::timeout(Duration::from_secs(2), host_conn_closed.notified())
        .await
        .expect("L3: underlying iroh QUIC connection MUST close when host becomes inactive");

    // Pre-reconnect / redial live check MUST fail closed immediately!
    assert!(
        check_live_host_activity(&monitor).await.is_err(),
        "live host-activity check must fail closed while host is inactive"
    );
    let redial_err = GameClientTunnel::start_verified(
        client_ep.clone(),
        GameTunnelConfig {
            share_fqdn: "valheim--myfarm.pens.example".to_owned(),
            host_addr,
            protocol: GameProtocol::Tcp,
            local_tcp_port: 0,
            local_udp_port: 0,
            advisory_default_port: None,
            auto_reconnect: true,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        },
        &authority_state,
        Some(monitor),
    )
    .await
    .expect_err("L3: start_verified MUST refuse reconnect/redial when live monitor is false");
    assert!(
        redial_err
            .to_string()
            .contains("no longer an active server"),
        "unexpected redial error: {redial_err}"
    );

    tunnel.shutdown().await;
    let _ = host_task.await;
    client_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn advisory_game_port_fallback_handles_addr_in_use_and_permission_denied() {
    use std::io::ErrorKind;

    assert!(is_advisory_bind_fallback_error(ErrorKind::AddrInUse));
    assert!(is_advisory_bind_fallback_error(ErrorKind::PermissionDenied));
    assert!(!is_advisory_bind_fallback_error(
        ErrorKind::AddrNotAvailable
    ));
    assert!(!is_advisory_bind_fallback_error(ErrorKind::InvalidInput));

    // Occupy a loopback TCP port and verify advisory bind falls back cleanly to ephemeral,
    // while explicit port propagates AddrInUse.
    let occupied_tcp = bind_exclusive_loopback(0).unwrap();
    let busy_tcp = occupied_tcp.local_addr().unwrap().port();
    let fallback_tcp = bind_loopback_tcp_with_advisory(0, Some(busy_tcp)).unwrap();
    assert_ne!(fallback_tcp.local_addr().unwrap().port(), busy_tcp);
    assert_eq!(
        bind_loopback_tcp_with_advisory(busy_tcp, None)
            .unwrap_err()
            .kind(),
        ErrorKind::AddrInUse
    );
    drop(fallback_tcp);
    drop(occupied_tcp);

    // Occupy a loopback UDP port and verify advisory bind falls back cleanly to ephemeral.
    let occupied_udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let busy_udp = occupied_udp.local_addr().unwrap().port();
    let fallback_udp = bind_loopback_udp_with_advisory(0, Some(busy_udp))
        .await
        .unwrap();
    assert_ne!(fallback_udp.local_addr().unwrap().port(), busy_udp);
    drop(fallback_udp);
    drop(occupied_udp);
}

#[tokio::test]
async fn game_client_tunnel_on_bound_fast_cancel_and_drop_aborts_tasks() {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    use hogman_dag::{
        AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
    };
    use hogman_net::endpoint::PenEndpointConfig;
    use hogman_net::game::enforce_server_direct_only;
    use hogman_net::transport::PenTransport;

    hogman_net::ensure_crypto_provider();

    let host_seed = [0x71u8; 32];
    let srv_sk = Ed25519SecretKey::from_bytes(host_seed);
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let gmk1 = Gmk::generate().unwrap();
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
    let authority_state = AuthorityState::from_genesis(genesis).unwrap();

    let pen_id = *group_id.as_bytes();
    let mut host_cfg = PenEndpointConfig::new(pen_id, host_seed, Vec::new());
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let host_ep = ManagedPenEndpoint::bind(host_cfg).await.unwrap();

    let mut client_cfg = PenEndpointConfig::new(pen_id, [0x72u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

    let host_bg = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let incoming = host_bg.endpoint().accept().await.expect("incoming");
        let conn = incoming.await.expect("accept conn");
        enforce_server_direct_only(&conn).await.unwrap();
        let (mut ack_send, mut bind_recv) = conn.accept_bi().await.unwrap();
        let _ = hogman_net::preamble::GameBindPreamble::read_from(&mut bind_recv)
            .await
            .unwrap();
        ack_send
            .write_all(&[hogman_net::preamble::GameBindStatus::Authorized.as_byte()])
            .await
            .unwrap();
        ack_send.finish().unwrap();
        conn.closed().await;
    });

    // Monitor whose second invocation blocks for 10 seconds to prove supervisor cancellation
    // races `check_live_host_activity` and `Drop` aborts all tasks immediately.
    let first_call = Arc::new(AtomicBool::new(true));
    let slow_entered = Arc::new(tokio::sync::Notify::new());
    let slow_entered_tx = Arc::clone(&slow_entered);
    let monitor = LiveHostActivityMonitor {
        check_host_active: Arc::new(move || {
            if first_call.swap(false, AtomicOrdering::SeqCst) {
                return Ok(true);
            }
            slow_entered_tx.notify_one();
            std::thread::sleep(Duration::from_secs(10));
            Ok(true)
        }),
        check_interval: Duration::from_millis(20),
    };

    let mut bound_tcp = None;
    let mut bound_udp = None;
    let tunnel = GameClientTunnel::start_verified_with_on_bound(
        client_ep.clone(),
        GameTunnelConfig {
            share_fqdn: "mc--myfarm.pens.example".to_owned(),
            host_addr: host_ep.local_addr(),
            protocol: GameProtocol::TcpAndUdp,
            local_tcp_port: 0,
            local_udp_port: 0,
            advisory_default_port: None,
            auto_reconnect: true,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        },
        &authority_state,
        Some(monitor),
        |tcp, udp| {
            bound_tcp = tcp;
            bound_udp = udp;
        },
    )
    .await
    .expect("start_verified_with_on_bound");

    assert_eq!(bound_tcp, tunnel.local_tcp_addr());
    assert_eq!(bound_udp, tunnel.local_udp_addr());
    let tcp_port = bound_tcp.expect("tcp addr").port();
    let udp_port = bound_udp.expect("udp addr").port();

    // Wait until supervisor enters the slow 10s host-activity check.
    tokio::time::timeout(Duration::from_secs(2), slow_entered.notified())
        .await
        .expect("supervisor entered slow host check");

    // Dropping `tunnel` without calling `.shutdown().await` MUST cancel and abort all tasks
    // promptly so the local TCP & UDP sockets are released well under 2 seconds!
    let drop_start = Instant::now();
    drop(tunnel);

    // Yield briefly for aborted tasks to drop their sockets and re-bind both ports.
    let mut rebind_ok = false;
    for _ in 0..40 {
        if bind_exclusive_loopback(tcp_port).is_ok()
            && bind_exclusive_loopback_udp(udp_port).is_ok()
        {
            rebind_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        rebind_ok,
        "dropping GameClientTunnel must abort forwarder tasks and release local TCP/UDP ports promptly"
    );
    assert!(
        drop_start.elapsed() < Duration::from_secs(2),
        "GameClientTunnel drop cleanup took too long: {:?}",
        drop_start.elapsed()
    );

    host_task.abort();
    client_ep.shutdown().await;
    host_ep.shutdown().await;
}
