use std::fs;
#[cfg(unix)]
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use tokio_util::sync::CancellationToken;

use super::*;
use crate::HostdError;

#[test]
fn validates_unix_socket_paths_and_loopback_targets() {
    assert!(validate_unix_socket_path("/run/hogman-in/app.sock").is_ok());
    assert!(validate_unix_socket_path("@abstract").is_err());
    assert!(validate_unix_socket_path("relative/app.sock").is_err());
    assert!(validate_unix_socket_path("/run/hogman-in/../app.sock").is_err());
    assert!(validate_unix_socket_path("/run/hogman-in/").is_err());
    assert!(validate_unix_socket_path("/run/hogman\0.sock").is_err());

    assert!(validate_loopback_tcp_target("127.0.0.1:8080").is_ok());
    assert!(validate_loopback_tcp_target("[::1]:8080").is_ok());
    assert!(validate_loopback_tcp_target("0.0.0.0:8080").is_err());
    assert!(validate_loopback_tcp_target("192.168.1.10:8080").is_err());
    assert!(validate_loopback_tcp_target("localhost:8080").is_err());
    assert!(validate_loopback_tcp_target("127.0.0.1:0").is_err());
}

#[test]
fn peer_cred_policy_checks_uid_and_shared_gid() {
    let strict = UnixPeerCredPolicy::sealed_default();
    assert_eq!(UnixPeerCredPolicy::default(), strict);
    assert!(strict.validate().is_ok());
    assert!(strict.check(SIDECAR_UID, SIDECAR_GID).is_ok());
    assert!(strict.check(1000, SIDECAR_GID).is_err());

    let shared = UnixPeerCredPolicy::shared_gid(Some(SIDECAR_UID), 999);
    assert!(shared.validate().is_ok());
    assert!(shared.check(SIDECAR_UID, 65532).is_ok());
    assert!(shared.check(1000, 999).is_ok());
    assert!(shared.check(1000, 1000).is_err());

    // B-H2: explicit (None, None) MUST fail closed!
    let empty = UnixPeerCredPolicy {
        expected_uid: None,
        allowed_gid: None,
    };
    assert!(matches!(empty.validate(), Err(HostdError::Forbidden(_))));
    assert!(matches!(
        empty.check(SIDECAR_UID, SIDECAR_GID),
        Err(HostdError::Forbidden(_))
    ));
    assert!(matches!(
        BridgeConfig::new(
            "/run/hogman-in/app.sock",
            "127.0.0.1:8080",
            UnixSocketAccessMode::PrivateOwnerOnly,
            empty,
            16,
        ),
        Err(HostdError::Forbidden(_))
    ));
}

#[cfg(unix)]
#[test]
fn unix_socket_verification_rejects_group_writable_parent_and_world_accessible_socket() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let base = PathBuf::from("/tmp").join(format!(
        "hgb-perm-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let sock_dir = base.join("sock");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let sock_path = sock_dir.join("app.sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();

    // B-H7: 0770 group-writable parent dir rejected in BOTH PrivateOwnerOnly and SharedGid!
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(
        verify_unix_socket_parent_nofollow(&sock_dir, UnixSocketAccessMode::PrivateOwnerOnly)
            .is_err()
    );
    assert!(
        verify_unix_socket_parent_nofollow(
            &sock_dir,
            UnixSocketAccessMode::SharedGid { gid: 1000 }
        )
        .is_err()
    );

    // SharedGid parent dir max is 0750: 0755 must be rejected, 0750 accepted.
    // PrivateOwnerOnly parent dir MUST reject BOTH 0755 and 0750 (`(perm & 0o077) != 0`).
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        verify_unix_socket_parent_nofollow(&sock_dir, UnixSocketAccessMode::PrivateOwnerOnly)
            .is_err(),
        "PrivateOwnerOnly must reject 0755 parent directory"
    );
    assert!(
        verify_unix_socket_parent_nofollow(
            &sock_dir,
            UnixSocketAccessMode::SharedGid { gid: 1000 }
        )
        .is_err()
    );
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(
        verify_unix_socket_parent_nofollow(&sock_dir, UnixSocketAccessMode::PrivateOwnerOnly)
            .is_err(),
        "PrivateOwnerOnly must reject 0750 parent directory"
    );
    assert!(
        verify_unix_socket_parent_nofollow(
            &sock_dir,
            UnixSocketAccessMode::SharedGid { gid: 1000 }
        )
        .is_ok()
    );

    // Mismatched expected UID policy must fail parent/socket verification fail-closed.
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
    let current_uid = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&sock_dir).unwrap().uid()
    };
    assert!(
        verify_unix_socket_nofollow_for_policy(
            &sock_path,
            UnixSocketAccessMode::PrivateOwnerOnly,
            &UnixPeerCredPolicy::exact_uid(current_uid.wrapping_add(1)),
        )
        .is_err(),
        "mismatched expected UID policy must fail parent/socket verification"
    );
    assert!(
        verify_unix_socket_nofollow_for_policy(
            &sock_path,
            UnixSocketAccessMode::PrivateOwnerOnly,
            &UnixPeerCredPolicy::exact_uid(current_uid),
        )
        .is_ok()
    );
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o750)).unwrap();

    // B-H7: 0666 world-accessible socket rejected in BOTH modes!
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::PrivateOwnerOnly).is_err()
    );
    assert!(
        verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::SharedGid { gid: 1000 })
            .is_err()
    );

    // 0660 socket: rejected in PrivateOwnerOnly, allowed in SharedGid with 0750 parent.
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(
        verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::PrivateOwnerOnly).is_err()
    );
    assert!(
        verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::SharedGid { gid: 1000 })
            .is_ok()
    );

    // 0700 parent + 0600 socket: allowed in PrivateOwnerOnly.
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::PrivateOwnerOnly).is_ok()
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn ca_bundle_precedence_and_staleness_detection() {
    let base = std::env::temp_dir().join(format!(
        "hogman-hostd-ca-test-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&base).unwrap();

    let key_pair = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["ca.example".to_owned()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key_pair).unwrap();
    let pem = cert.pem();

    let baked_path = base.join("baked.crt");
    let ts_path = base.join("baked.timestamp");
    let mount_path = base.join("mount.crt");
    let env_path = base.join("env.crt");
    fs::write(&baked_path, &pem).unwrap();
    fs::write(&mount_path, &pem).unwrap();
    fs::write(&env_path, &pem).unwrap();

    let now_unix = 1_800_000_000u64;
    // 400 days old -> stale!
    let stale_ts = now_unix - (400 * 24 * 60 * 60);
    fs::write(&ts_path, stale_ts.to_string()).unwrap();

    let cfg = CaBundleConfig {
        host_ca_mount_path: Some(mount_path.clone()),
        baked_ca_path: baked_path.clone(),
        baked_ca_timestamp_path: ts_path.clone(),
    };

    // 1. SSL_CERT_FILE (explicit override or env) wins over mount and baked.
    let r1 = load_ca_bundle_with_env(&cfg, Some(&env_path), None, now_unix).unwrap();
    assert_eq!(r1.source, CaBundleSource::SslCertFileEnv(env_path.clone()));
    assert!(r1.baked_bundle_stale);
    assert_eq!(r1.baked_bundle_age_days, Some(400));

    let r1_env = load_ca_bundle_with_env(&cfg, None, Some(&env_path), now_unix).unwrap();
    assert_eq!(r1_env.source, CaBundleSource::SslCertFileEnv(env_path));
    assert!(r1_env.baked_bundle_stale);

    // 2. Host CA mount wins over baked when SSL_CERT_FILE unset (deterministic even on Ubuntu GHA).
    let r2 = load_ca_bundle_with_env(&cfg, None, None, now_unix).unwrap();
    assert_eq!(r2.source, CaBundleSource::HostCaMount(mount_path));
    assert!(r2.baked_bundle_stale);

    // 3. Baked bundle used when mount absent, fresh timestamp -> not stale.
    fs::write(&ts_path, (now_unix - 10 * 24 * 60 * 60).to_string()).unwrap();
    let cfg_baked_only = CaBundleConfig {
        host_ca_mount_path: None,
        baked_ca_path: baked_path.clone(),
        baked_ca_timestamp_path: ts_path,
    };
    let r3 = load_ca_bundle_with_env(&cfg_baked_only, None, None, now_unix).unwrap();
    assert_eq!(r3.source, CaBundleSource::BakedBundle(baked_path));
    assert!(!r3.baked_bundle_stale);
    assert_eq!(r3.baked_bundle_age_days, Some(10));

    // 4. Fallback to webpki-roots when no CA bundle file exists.
    let cfg_none = CaBundleConfig {
        host_ca_mount_path: None,
        baked_ca_path: base.join("missing.crt"),
        baked_ca_timestamp_path: base.join("missing.ts"),
    };
    let r4 = load_ca_bundle_with_env(&cfg_none, None, None, now_unix).unwrap();
    assert_eq!(r4.source, CaBundleSource::WebpkiRootsOnly);
    assert!(!r4.baked_bundle_stale);

    // 5. Read-only symlink (like /etc/ssl/certs/ca-certificates.crt) is allowed, while
    //    group/world-writable or oversized (> 1 MiB) bundles fail closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let link_ca = base.join("ca-link.crt");
        let ro_target = base.join("ro-target.crt");
        fs::write(&ro_target, &pem).unwrap();
        fs::set_permissions(&ro_target, fs::Permissions::from_mode(0o444)).unwrap();
        std::os::unix::fs::symlink(&ro_target, &link_ca).unwrap();
        let r_link = load_ca_bundle_with_env(&cfg_none, Some(&link_ca), None, now_unix)
            .expect("read-only symlink CA bundle must be permitted");
        assert_eq!(r_link.source, CaBundleSource::SslCertFileEnv(link_ca));

        let writable_ca = base.join("world-writable.crt");
        fs::write(&writable_ca, &pem).unwrap();
        fs::set_permissions(&writable_ca, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            load_ca_bundle_with_env(&cfg_none, Some(&writable_ca), None, now_unix).is_err(),
            "world-writable CA bundle must fail closed"
        );
        fs::set_permissions(&writable_ca, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(
            load_ca_bundle_with_env(&cfg_none, Some(&writable_ca), None, now_unix).is_err(),
            "group-writable CA bundle must fail closed"
        );
        let _ = fs::set_permissions(&ro_target, fs::Permissions::from_mode(0o600));
    }

    let oversized_ca = base.join("oversized.crt");
    let mut big = pem.into_bytes();
    big.resize((ca_bundle::MAX_CA_BUNDLE_FILE_BYTES as usize) + 64, b'\n');
    fs::write(&oversized_ca, &big).unwrap();
    assert!(
        load_ca_bundle_with_env(&cfg_none, Some(&oversized_ca), None, now_unix).is_err(),
        "oversized (> 1 MiB) CA bundle must fail closed"
    );

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[tokio::test]
async fn bridge_forbids_symlinks_and_forwards_loopback_with_peercred() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let base = PathBuf::from("/tmp").join(format!(
        "hgb-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let sock_dir = base.join("sock");
    fs::create_dir_all(&sock_dir).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Start loopback echo app (accept multiple connections because the
    // client-side wrong-UID probe connects before closing locally).
    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_addr = app_listener.local_addr().unwrap();
    let app_cancel = CancellationToken::new();
    let app_cancel_task = app_cancel.clone();
    let app_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = app_cancel_task.cancelled() => break,
                res = app_listener.accept() => {
                    let Ok((mut s, _)) = res else { break };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = s.read(&mut buf).await
                            && n > 0
                        {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    });
                }
            }
        }
    });

    let sock_path = sock_dir.join("app.sock");
    // Detect current process UID via a quick self-owned dir metadata check.
    let current_uid = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&sock_dir).unwrap().uid()
    };

    let cfg = BridgeConfig::new(
        sock_path.to_str().unwrap(),
        &app_addr.to_string(),
        UnixSocketAccessMode::PrivateOwnerOnly,
        UnixPeerCredPolicy::exact_uid(current_uid),
        16,
    )
    .unwrap();

    let cancel = CancellationToken::new();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let bridge_task = tokio::spawn(run_bridge(cfg, cancel.clone(), Some(ready_tx)));
    ready_rx.await.unwrap();

    // Symlink pointing to the real socket must be rejected!
    let symlink_path = sock_dir.join("evil-link.sock");
    std::os::unix::fs::symlink(&sock_path, &symlink_path).unwrap();
    assert!(
        connect_verified_unix_socket(
            &symlink_path,
            UnixSocketAccessMode::PrivateOwnerOnly,
            &UnixPeerCredPolicy::exact_uid(current_uid),
        )
        .await
        .is_err()
    );

    // Wrong expected UID must fail SO_PEERCRED check!
    assert!(
        connect_verified_unix_socket(
            &sock_path,
            UnixSocketAccessMode::PrivateOwnerOnly,
            &UnixPeerCredPolicy::exact_uid(current_uid.wrapping_add(1)),
        )
        .await
        .is_err()
    );

    // Valid UID connects and bridges data to loopback app!
    let mut client = connect_verified_unix_socket(
        &sock_path,
        UnixSocketAccessMode::PrivateOwnerOnly,
        &UnixPeerCredPolicy::exact_uid(current_uid),
    )
    .await
    .unwrap();
    client.write_all(b"ping-bridge").await.unwrap();
    let mut reply = [0u8; 11];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping-bridge");

    cancel.cancel();
    app_cancel.cancel();
    let _ = bridge_task.await;
    let _ = app_task.await;
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn reverse_bridge_config_rejects_forbidden_peer_uids_and_non_loopback_tcp() {
    for bad_uid in [0u32, 65534, u32::MAX] {
        assert!(
            validate_reverse_bridge_peer_uid(bad_uid).is_err(),
            "peer_uid {bad_uid} must be rejected fail-closed"
        );
        assert!(
            ReverseBridgeConfig::new("127.0.0.1:11434", "/run/hogman-out/a/s.sock", bad_uid, 64)
                .is_err()
        );
    }

    // Non-loopback or port 0 listen_tcp rejected; relative/abstract forward_unix rejected.
    assert!(
        ReverseBridgeConfig::new("0.0.0.0:11434", "/run/hogman-out/a/s.sock", 1000, 64).is_err()
    );
    assert!(
        ReverseBridgeConfig::new("127.0.0.1:0", "/run/hogman-out/a/s.sock", 1000, 64).is_err()
    );
    assert!(ReverseBridgeConfig::new("127.0.0.1:11434", "@abstract", 1000, 64).is_err());
    assert!(ReverseBridgeConfig::new("127.0.0.1:11434", "relative.sock", 1000, 64).is_err());

    let ok =
        ReverseBridgeConfig::new("127.0.0.1:11434", "/run/hogman-out/a/s.sock", 1000, 0).unwrap();
    assert_eq!(ok.peer_uid, 1000);
    assert_eq!(ok.max_conns, DEFAULT_BRIDGE_MAX_CONNS);
}

#[cfg(unix)]
#[tokio::test]
async fn reverse_bridge_forwards_loopback_tcp_to_verified_unix_socket_and_rejects_symlink() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixListener};

    let base = PathBuf::from("/tmp").join(format!(
        "hgb-rev-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let sock_dir = base.join("out");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let sock_path = sock_dir.join("ollama.sock");
    let unix_listener = UnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
    let current_uid = fs::metadata(&sock_dir).unwrap().uid();

    // Skip forbidden sentinel UIDs only if the test runner itself runs as UID 0/65534.
    if validate_reverse_bridge_peer_uid(current_uid).is_err() {
        let _ = fs::remove_dir_all(&base);
        return;
    }

    let backend_cancel = CancellationToken::new();
    let backend_cancel_c = backend_cancel.clone();
    let backend_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = backend_cancel_c.cancelled() => break,
                accepted = unix_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = stream.read(&mut buf).await
                            && n > 0
                        {
                            let _ = stream.write_all(&buf[..n]).await;
                            let _ = stream.shutdown().await;
                        }
                    });
                }
            }
        }
    });

    // Pick a free loopback TCP port for ReverseBridgeConfig (which rejects port 0 fail-closed).
    let probe_ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let free_addr = probe_ln.local_addr().unwrap();
    drop(probe_ln);

    let cfg = ReverseBridgeConfig::new(
        &free_addr.to_string(),
        sock_path.to_str().unwrap(),
        current_uid,
        16,
    )
    .unwrap();
    let cancel = CancellationToken::new();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let bridge_task = tokio::spawn(run_reverse_bridge(cfg, cancel.clone(), Some(ready_tx)));
    let bound_addr = ready_rx.await.unwrap();
    assert_eq!(bound_addr, free_addr);

    // Valid loopback TCP client is bridged to the verified 0600 UDS!
    let mut tcp = TcpStream::connect(bound_addr).await.unwrap();
    tcp.write_all(b"reverse-echo").await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tcp.read_to_end(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reverse-echo");

    // A second reverse bridge pointing at a symlink to `sock_path` MUST refuse forwarding!
    let symlink_path = sock_dir.join("evil-link.sock");
    std::os::unix::fs::symlink(&sock_path, &symlink_path).unwrap();
    let probe_ln2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let free_addr2 = probe_ln2.local_addr().unwrap();
    drop(probe_ln2);
    let bad_cfg = ReverseBridgeConfig::new(
        &free_addr2.to_string(),
        symlink_path.to_str().unwrap(),
        current_uid,
        16,
    )
    .unwrap();
    let bad_cancel = CancellationToken::new();
    let (bad_ready_tx, bad_ready_rx) = tokio::sync::oneshot::channel();
    let bad_bridge = tokio::spawn(run_reverse_bridge(
        bad_cfg,
        bad_cancel.clone(),
        Some(bad_ready_tx),
    ));
    let bad_addr = bad_ready_rx.await.unwrap();

    let mut bad_tcp = TcpStream::connect(bad_addr).await.unwrap();
    let _ = bad_tcp.write_all(b"should-not-echo").await;
    let mut bad_reply = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        bad_tcp.read_to_end(&mut bad_reply),
    )
    .await
    .expect("symlinked UDS target must close TCP connection immediately");
    assert!(
        bad_reply.is_empty(),
        "reverse bridge MUST NEVER forward through a symlinked UDS"
    );

    bad_cancel.cancel();
    cancel.cancel();
    backend_cancel.cancel();
    let _ = bad_bridge.await;
    let _ = bridge_task.await;
    let _ = backend_task.await;
    let _ = fs::remove_dir_all(&base);
}
