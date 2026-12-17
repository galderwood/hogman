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
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        verify_unix_socket_parent_nofollow(
            &sock_dir,
            UnixSocketAccessMode::SharedGid { gid: 1000 }
        )
        .is_err()
    );
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(
        verify_unix_socket_parent_nofollow(
            &sock_dir,
            UnixSocketAccessMode::SharedGid { gid: 1000 }
        )
        .is_ok()
    );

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
