use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};

use super::headers::strip_hop_by_hop_headers;
use super::websocket::{
    compute_websocket_accept, is_valid_websocket_key, is_websocket_upgrade_request,
    validate_websocket_upgrade_response,
};
use super::*;
use crate::config::SetCookieGuardMode;

#[test]
fn triple_lock_enforces_exact_4_way_equality_and_header_rules() {
    let fqdn = "app--mypen.pens.example";

    // 1. Happy path HTTP/1.1
    let req_ok = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, fqdn)
        .body(())
        .unwrap();
    assert_eq!(verify_triple_lock(&req_ok, fqdn, fqdn), Ok(fqdn.to_owned()));

    // 2. HTTP/1.1 with explicit :443 port allowed
    let req_443 = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, "APP--MYPEN.PENS.EXAMPLE:443")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_443, fqdn, fqdn),
        Ok(fqdn.to_owned())
    );

    // 3. SNI != Host -> 421 Misdirected Request
    let req_bad_host = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, "other--mypen.pens.example")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_bad_host, fqdn, fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 4. stream_target != SNI -> 421 Misdirected Request
    assert_eq!(
        verify_triple_lock(&req_ok, "other--mypen.pens.example", fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 5. HTTP/2 :authority != Host -> 421 Misdirected Request
    let req_h2_mismatch = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://app--mypen.pens.example/hello")
        .header(header::HOST, "other--mypen.pens.example")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_h2_mismatch, fqdn, fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 6. HTTP/2 happy path (with matching Host and without Host)
    let req_h2_ok = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://app--mypen.pens.example/hello")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_h2_ok, fqdn, fqdn),
        Ok(fqdn.to_owned())
    );

    // 7. Duplicate Host header -> 400 Bad Request
    let req_dup_host = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, fqdn)
        .header(header::HOST, fqdn)
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_dup_host, fqdn, fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    // 8. Missing Host header in HTTP/1.1 -> 400 Bad Request
    let req_no_host = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_no_host, fqdn, fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::BAD_REQUEST
    );
}

#[test]
fn set_cookie_guard_blocks_wider_domains_and_preserves_exact_and_host_only() {
    let fqdn = "app--mypen.pens.example";
    let mut headers = http::HeaderMap::new();
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("sid=abc; HttpOnly; Secure; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("exact=1; Domain=app--mypen.pens.example; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("toss_dot=bad; Domain=.pens.example; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("toss_apex=bad; Domain=pens.example; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("toss_sibling=bad; Domain=other--mypen.pens.example"),
    );
    headers.append(
        HeaderName::from_static("set-cookie2"),
        HeaderValue::from_static("legacy=1"),
    );

    let stripped = enforce_set_cookie_guard(&mut headers, fqdn, SetCookieGuardMode::Strip).unwrap();
    assert_eq!(stripped, 3);
    assert!(headers.get("set-cookie2").is_none());

    let remaining: Vec<&str> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(remaining.len(), 2);
    assert!(remaining[0].starts_with("sid=abc"));
    assert!(remaining[1].starts_with("exact=1"));
}

#[test]
fn response_hardening_sets_oac_and_strips_hsts_subdomains_and_preload() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains; preload"),
    );
    harden_response_headers(&mut headers);

    assert_eq!(headers.get("origin-agent-cluster").unwrap(), "?1");
    let hsts = headers
        .get(header::STRICT_TRANSPORT_SECURITY)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(hsts, "max-age=31536000");
    assert!(!hsts.to_ascii_lowercase().contains("includesubdomains"));
    assert!(!hsts.to_ascii_lowercase().contains("preload"));
}

#[test]
fn websocket_upgrade_validation_rejects_h2c_smuggling_and_verifies_rfc6455_accept() {
    // RFC 6455 Section 1.3 canonical test vector.
    let rfc_key = "dGhlIHNhbXBsZSBub25jZQ==";
    assert!(is_valid_websocket_key(rfc_key));
    assert_eq!(
        compute_websocket_accept(rfc_key),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    // Reject malformed keys (wrong length, non-base64, non-zero pad bits, missing padding).
    assert!(!is_valid_websocket_key(""));
    assert!(!is_valid_websocket_key("short=="));
    assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZQ="));
    assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZR==")); // 'R' has non-zero low nibble
    assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25j*Q=="));

    // Valid RFC 6455 WebSocket upgrade request passes.
    let valid_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws")
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_KEY, rfc_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(())
        .unwrap();
    assert!(is_websocket_upgrade_request(&valid_req));

    // Smuggling attempt: Upgrade: websocket + Upgrade: h2c + HTTP2-Settings MUST be rejected!
    let dual_upgrade_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws")
        .header(header::CONNECTION, "Upgrade, HTTP2-Settings")
        .header(header::UPGRADE, "websocket")
        .header(header::UPGRADE, "h2c")
        .header("http2-settings", "AAMAAABkAARAAAAAAAIAAAAA")
        .header(header::SEC_WEBSOCKET_KEY, rfc_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(())
        .unwrap();
    assert!(!is_websocket_upgrade_request(&dual_upgrade_req));

    // Comma-list Upgrade: websocket, h2c MUST be rejected!
    let comma_upgrade_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws")
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket, h2c")
        .header(header::SEC_WEBSOCKET_KEY, rfc_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(())
        .unwrap();
    assert!(!is_websocket_upgrade_request(&comma_upgrade_req));

    // Missing or wrong Sec-WebSocket-Version MUST be rejected!
    let bad_ver_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws")
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_KEY, rfc_key)
        .header(header::SEC_WEBSOCKET_VERSION, "8")
        .body(())
        .unwrap();
    assert!(!is_websocket_upgrade_request(&bad_ver_req));

    // strip_hop_by_hop_headers unconditionally strips Connection/Upgrade/HTTP2-Settings and
    // dynamic Connection tokens; when preserve_upgrade=true it inserts ONLY canonical headers.
    let mut hdrs = http::HeaderMap::new();
    hdrs.insert(
        header::CONNECTION,
        HeaderValue::from_static("Upgrade, X-Hogman-Peer-Id"),
    );
    hdrs.append(header::UPGRADE, HeaderValue::from_static("websocket"));
    hdrs.append(header::UPGRADE, HeaderValue::from_static("h2c"));
    hdrs.insert(
        HeaderName::from_static("http2-settings"),
        HeaderValue::from_static("AAMAAABkAARAAAAAAAIAAAAA"),
    );
    hdrs.insert(
        HeaderName::from_static("x-hogman-peer-id"),
        HeaderValue::from_static("spoofed"),
    );

    let mut stripped_plain = hdrs.clone();
    strip_hop_by_hop_headers(&mut stripped_plain, false);
    assert!(stripped_plain.get(header::CONNECTION).is_none());
    assert!(stripped_plain.get(header::UPGRADE).is_none());
    assert!(stripped_plain.get("http2-settings").is_none());
    assert!(stripped_plain.get("x-hogman-peer-id").is_none());

    let mut stripped_ws = hdrs;
    strip_hop_by_hop_headers(&mut stripped_ws, true);
    assert_eq!(stripped_ws.get_all(header::CONNECTION).iter().count(), 1);
    assert_eq!(stripped_ws.get(header::CONNECTION).unwrap(), "Upgrade");
    assert_eq!(stripped_ws.get_all(header::UPGRADE).iter().count(), 1);
    assert_eq!(stripped_ws.get(header::UPGRADE).unwrap(), "websocket");
    assert!(stripped_ws.get("http2-settings").is_none());
    assert!(stripped_ws.get("x-hogman-peer-id").is_none());

    // Validate 101 Switching Protocols response checks.
    let expected_accept = compute_websocket_accept(rfc_key);
    let good_101 = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_ACCEPT, &expected_accept)
        .body(())
        .unwrap();
    assert!(validate_websocket_upgrade_response(
        &good_101,
        &expected_accept
    ));

    let h2c_101 = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "h2c")
        .header(header::SEC_WEBSOCKET_ACCEPT, &expected_accept)
        .body(())
        .unwrap();
    assert!(!validate_websocket_upgrade_response(
        &h2c_101,
        &expected_accept
    ));

    let wrong_accept_101 = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_ACCEPT, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .body(())
        .unwrap();
    assert!(!validate_websocket_upgrade_response(
        &wrong_accept_101,
        &expected_accept
    ));
}

fn make_unit_proxy_acl() -> std::sync::Arc<crate::acl::AclController> {
    use hogman_dag::{
        AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_sk.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec.ek_recovery.clone(),
            enc_dk_recovery: rec.enc_dk_recovery.clone(),
            initial_device_pubkey: host_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &group_id,
                1,
                1,
                1,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec.sk_recovery,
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
    .sign(&owner_sk)
    .unwrap();
    let state = AuthorityState::from_genesis(genesis).unwrap();
    crate::acl::AclController::new(state, host_pk, Some(host_sk)).unwrap()
}

#[test]
fn peer_semaphores_prune_back_to_zero_across_50_peers_and_h2_limit_is_wired() {
    use hogman_dag::Ed25519PublicKey;

    hogman_net::ensure_crypto_provider();
    let acl = make_unit_proxy_acl();
    let resolver = ShareCertResolver::new();

    // Zero H2 max_concurrent_streams fails closed.
    let bad_cfg = HttpProxyConfig {
        max_h2_concurrent_streams: 0,
        ..HttpProxyConfig::default()
    };
    assert!(
        HttpProxyServer::new(
            std::sync::Arc::clone(&acl),
            std::sync::Arc::clone(&resolver),
            bad_cfg,
            rustls::RootCertStore::empty(),
        )
        .is_err()
    );

    let cfg = HttpProxyConfig {
        max_streams_per_peer: 2,
        max_h2_concurrent_streams: 64,
        ..HttpProxyConfig::default()
    };
    let proxy = HttpProxyServer::new(acl, resolver, cfg, rustls::RootCertStore::empty()).unwrap();
    assert_eq!(proxy.max_h2_concurrent_streams(), 64);
    assert_eq!(proxy.tracked_peer_semaphore_count(), 0);

    let mut held_permits = Vec::new();
    for i in 0u8..50 {
        let peer = Ed25519PublicKey([i.wrapping_add(1); 32]);
        let p1 = proxy
            .acquire_peer_permit(peer)
            .expect("first permit must succeed");
        let p2 = proxy
            .acquire_peer_permit(peer)
            .expect("second permit must succeed");
        // Exceeding per-peer cap fails cleanly without leaking or corrupting tracking.
        assert!(proxy.acquire_peer_permit(peer).is_err());
        held_permits.push((p1, p2));
    }
    assert_eq!(proxy.tracked_peer_semaphore_count(), 50);

    // Dropping one permit per peer still keeps every peer tracked.
    let mut second_half = Vec::new();
    for (p1, p2) in held_permits {
        drop(p1);
        second_half.push(p2);
    }
    assert_eq!(proxy.tracked_peer_semaphore_count(), 50);

    // Dropping remaining permits prunes every idle peer entry back to 0.
    drop(second_half);
    assert_eq!(
        proxy.tracked_peer_semaphore_count(),
        0,
        "peer_semaphores must shrink back to 0 once all streams finish"
    );
}

#[test]
fn register_share_rejects_unix_socket_inside_forbidden_prefix() {
    use crate::config::{ShareConfig, ShareScope, UpstreamTarget};
    use crate::sidecar::{UnixPeerCredPolicy, UnixSocketAccessMode};
    use crate::ssrf::{DialGuard, IdentityHeaderConfig};

    hogman_net::ensure_crypto_provider();
    let acl = make_unit_proxy_acl();
    let resolver = ShareCertResolver::new();
    let state_dir = std::env::temp_dir().join(format!("hogman-proxy-state-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&state_dir);

    let cfg = HttpProxyConfig {
        dial_guard: DialGuard::new().with_forbidden_unix_prefixes(vec![state_dir.clone()]),
        ..HttpProxyConfig::default()
    };
    let proxy = HttpProxyServer::new(acl, resolver, cfg, rustls::RootCertStore::empty()).unwrap();

    let evil_share = ShareConfig {
        fqdn: "sock--mypen.pens.example".to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::UnixSocket {
            path: state_dir.join("daemon.sock"),
            upstream_host: None,
            access_mode: UnixSocketAccessMode::PrivateOwnerOnly,
            peer_cred_policy: UnixPeerCredPolicy::sealed_default(),
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    assert!(matches!(
        proxy.register_share(&evil_share),
        Err(crate::HostdError::Ssrf(_))
    ));
    assert_eq!(proxy.route_count(), 0);

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn peer_stream_permit_concurrent_acquire_and_drop_never_leaks_semaphore() {
    use hogman_dag::Ed25519PublicKey;

    hogman_net::ensure_crypto_provider();
    let acl = make_unit_proxy_acl();
    let resolver = ShareCertResolver::new();
    let cfg = HttpProxyConfig {
        max_streams_per_peer: 4,
        ..HttpProxyConfig::default()
    };
    let proxy = HttpProxyServer::new(acl, resolver, cfg, rustls::RootCertStore::empty()).unwrap();
    let peer = Ed25519PublicKey([0x5A; 32]);

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let proxy = std::sync::Arc::clone(&proxy);
            scope.spawn(move || {
                for _ in 0..2_000 {
                    if let Ok(permit) = proxy.acquire_peer_permit(peer) {
                        std::thread::yield_now();
                        drop(permit);
                    }
                }
            });
        }
    });

    assert_eq!(
        proxy.tracked_peer_semaphore_count(),
        0,
        "concurrent PeerStreamPermit acquire/drop must never leak semaphore entries"
    );
}

#[cfg(unix)]
#[test]
fn upstream_ca_pem_rejects_symlinks_and_world_writable_files() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!(
        "hm-proxy-ca-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let key_pair = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["upstream.example".to_owned()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let pem = params.self_signed(&key_pair).unwrap().pem();

    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, &pem).unwrap();
    std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let default_roots = std::sync::Arc::new(rustls::RootCertStore::empty());
    assert!(
        super::tls::build_upstream_tls_connector(Some(&ca_path), None, &default_roots).is_ok(),
        "valid private upstream_ca_pem must succeed"
    );

    // Symlink must fail closed via O_NOFOLLOW.
    let link_path = dir.join("ca-link.pem");
    std::os::unix::fs::symlink(&ca_path, &link_path).unwrap();
    assert!(
        super::tls::build_upstream_tls_connector(Some(&link_path), None, &default_roots).is_err(),
        "symlink upstream_ca_pem must fail closed"
    );

    // World-writable PEM file must fail closed.
    std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        super::tls::build_upstream_tls_connector(Some(&ca_path), None, &default_roots).is_err(),
        "world-writable upstream_ca_pem must fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn make_unit_proxy_acl_with_peer() -> (
    std::sync::Arc<crate::acl::AclController>,
    hogman_dag::Ed25519PublicKey,
) {
    use hogman_dag::{
        AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_sk.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec.ek_recovery.clone(),
            enc_dk_recovery: rec.enc_dk_recovery.clone(),
            initial_device_pubkey: host_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &group_id,
                1,
                1,
                1,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec.sk_recovery,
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
    .sign(&owner_sk)
    .unwrap();
    let state = AuthorityState::from_genesis(genesis).unwrap();
    (
        crate::acl::AclController::new(state, host_pk, Some(host_sk)).unwrap(),
        host_pk,
    )
}

fn install_unit_share_cert(
    resolver: &ShareCertResolver,
    fqdn: &str,
) -> rustls_pki_types::CertificateDer<'static> {
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![fqdn.to_owned()]).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_der = cert.der().clone();
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der).unwrap();
    let certified_key =
        std::sync::Arc::new(rustls::sign::CertifiedKey::new(vec![cert_der.clone()], signing_key));
    resolver.insert_cert(fqdn, certified_key);
    cert_der
}

fn unit_client_tls_connector(
    cert_der: rustls_pki_types::CertificateDer<'static>,
    alpns: &[&[u8]],
) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpns.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
}

struct NeverReadyBody;

impl hyper::body::Body for NeverReadyBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>>
    {
        std::task::Poll::Pending
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(10 * 1024 * 1024)
    }
}

struct RecordingResetHook {
    code: std::sync::atomic::AtomicU32,
}

impl RecordingResetHook {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            code: std::sync::atomic::AtomicU32::new(0),
        })
    }

    fn code(&self) -> u32 {
        self.code.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl StreamResetHook for RecordingResetHook {
    fn on_reset(&self, error_code: u32) {
        self.code
            .store(error_code, std::sync::atomic::Ordering::Release);
    }
}

async fn spawn_counting_http_upstream(
    body_text: &'static str,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    tokio_util::sync::CancellationToken,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_srv = std::sync::Arc::clone(&hits);
    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_srv = cancel.clone();

    tokio::spawn(async move {
        loop {
            let (mut sock, _) = tokio::select! {
                _ = cancel_srv.cancelled() => break,
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            let hits_req = std::sync::Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                hits_req.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_text.len(),
                    body_text
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, hits, cancel)
}

async fn spawn_paused_chunked_upstream(
    release_chunk2: std::sync::Arc<tokio::sync::Notify>,
) -> (std::net::SocketAddr, tokio_util::sync::CancellationToken) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_srv = cancel.clone();

    tokio::spawn(async move {
        loop {
            let (mut sock, _) = tokio::select! {
                _ = cancel_srv.cancelled() => break,
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            let release = std::sync::Arc::clone(&release_chunk2);
            let cancel_conn = cancel_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nchunk1\r\n";
                if sock.write_all(head).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
                tokio::select! {
                    _ = cancel_conn.cancelled() => return,
                    _ = release.notified() => {}
                }
                let _ = sock.write_all(b"6\r\nchunk2\r\n0\r\n\r\n").await;
                let _ = sock.flush().await;
            });
        }
    });
    (addr, cancel)
}

async fn spawn_ws_echo_upstream() -> (std::net::SocketAddr, tokio_util::sync::CancellationToken) {
    use futures_util::{SinkExt, StreamExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_srv = cancel.clone();

    tokio::spawn(async move {
        loop {
            let (tcp, _) = tokio::select! {
                _ = cancel_srv.cancelled() => break,
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            tokio::spawn(async move {
                let Ok((_req, mut ws)) = tokio_websockets::ServerBuilder::new().accept(tcp).await
                else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if let Some(txt) = msg.as_text() {
                        if ws
                            .send(tokio_websockets::Message::text(format!("echo:{txt}")))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    } else if msg.is_close() {
                        break;
                    }
                }
            });
        }
    });
    (addr, cancel)
}

#[tokio::test]
async fn direct_only_unknown_path_returns_503_h1_and_h2_without_reading_body_or_consuming_permit() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use hogman_net::game::WEB_DIRECT_ONLY_STOP_CODE;
    use http_body_util::BodyExt;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rustls_pki_types::ServerName;
    use tokio_util::sync::CancellationToken;

    use super::path_ctx::WebStreamPathContext;
    use crate::acl::HOSTD_CLOSE_CODE_REVOKED;
    use crate::config::{ShareConfig, ShareScope, UpstreamTarget};
    use crate::ssrf::IdentityHeaderConfig;

    hogman_net::ensure_crypto_provider();
    let (acl, peer_pk) = make_unit_proxy_acl_with_peer();
    let resolver = ShareCertResolver::new();
    let fqdn = "direct--mypen.pens.example";
    let cert_der = install_unit_share_cert(&resolver, fqdn);
    let (up_addr, up_hits, up_cancel) = spawn_counting_http_upstream("upstream-ok").await;

    let cfg = HttpProxyConfig {
        max_requests_per_share: 1,
        ..HttpProxyConfig::default()
    };
    let proxy = HttpProxyServer::new(acl, resolver, cfg, rustls::RootCertStore::empty()).unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(up_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: true,
            forwarded_headers: true,
        })
        .unwrap();

    // Part A: HTTP/1.1 via `WebStreamPathContext::Unknown` with unread 10 MiB POST body
    //         (NeverReadyBody never yields bytes -> server MUST NOT read body!).
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let stream_cancel = CancellationToken::new();
        let cancellable =
            CancellableStream::new(server_s, stream_cancel.clone(), HOSTD_CLOSE_CODE_REVOKED);
        let recv_stop = cancellable.recv_stop_handle();
        let recv_stop_code = cancellable.recv_stop_code_slot();
        let reset_code_slot = cancellable.reset_code_slot();

        let p = Arc::clone(&proxy);
        let srv_task = tokio::spawn(async move {
            p.handle_tls_stream_with_path_context_for_test(
                peer_pk,
                fqdn.to_owned(),
                cancellable,
                stream_cancel,
                WebStreamPathContext::Unknown,
                Some(recv_stop),
                reset_code_slot,
            )
            .await
        });

        let tls = unit_client_tls_connector(cert_der.clone(), &[b"http/1.1"])
            .connect(ServerName::try_from(fqdn.to_owned()).unwrap(), client_s)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let _conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .version(Version::HTTP_11)
            .uri("/upload")
            .header(header::HOST, fqdn)
            .header(header::CONTENT_LENGTH, (10 * 1024 * 1024).to_string())
            .body(NeverReadyBody)
            .unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(2), sender.send_request(req))
            .await
            .expect("HTTP/1.1 503 must arrive immediately without reading request body")
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "5");
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            resp.headers().get(header::CONNECTION).unwrap(),
            "close",
            "HTTP/1.1 direct_only 503 MUST include Connection: close"
        );
        assert_eq!(resp.headers().get("origin-agent-cluster").unwrap(), "?1");
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'none'; sandbox"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let body_str = std::str::from_utf8(&body).unwrap();
        assert_eq!(body_str, DIRECT_ONLY_503_BODY);
        assert!(!body_str.contains("hogman.toml"));
        assert!(!body_str.contains("127.0.0.1"));
        assert!(!body_str.contains("meta"));

        assert_eq!(
            recv_stop_code.load(Ordering::Acquire),
            WEB_DIRECT_ONLY_STOP_CODE,
            "HTTP/1.1 direct_only 503 MUST trigger non-closing recv.stop(WEB_DIRECT_ONLY_STOP_CODE)"
        );
        assert_eq!(up_hits.load(Ordering::SeqCst), 0);
        assert_eq!(proxy.route_concurrency_available_for_test(fqdn), Some(1));
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    // Part B: HTTP/1.1 directly via public `handle_tls_stream` also fails closed with 503.
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let p = Arc::clone(&proxy);
        let srv_task = tokio::spawn(async move {
            p.handle_tls_stream(peer_pk, fqdn.to_owned(), server_s, CancellationToken::new())
                .await
        });
        let tls = unit_client_tls_connector(cert_der.clone(), &[b"http/1.1"])
            .connect(ServerName::try_from(fqdn.to_owned()).unwrap(), client_s)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let _conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .version(Version::HTTP_11)
            .uri("/")
            .header(header::HOST, fqdn)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    // Part C: HTTP/2 via `WebStreamPathContext::Unknown` with unread 10 MiB POST body:
    //         returns 503 with NO `Connection` header (RFC 9113 §8.2.2) and NO recv.stop!
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let stream_cancel = CancellationToken::new();
        let cancellable =
            CancellableStream::new(server_s, stream_cancel.clone(), HOSTD_CLOSE_CODE_REVOKED);
        let recv_stop = cancellable.recv_stop_handle();
        let recv_stop_code = cancellable.recv_stop_code_slot();
        let reset_code_slot = cancellable.reset_code_slot();

        let p = Arc::clone(&proxy);
        let srv_task = tokio::spawn(async move {
            p.handle_tls_stream_with_path_context_for_test(
                peer_pk,
                fqdn.to_owned(),
                cancellable,
                stream_cancel,
                WebStreamPathContext::Unknown,
                Some(recv_stop),
                reset_code_slot,
            )
            .await
        });

        let tls = unit_client_tls_connector(cert_der, &[b"h2"])
            .connect(ServerName::try_from(fqdn.to_owned()).unwrap(), client_s)
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        let _conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .version(Version::HTTP_2)
            .uri(format!("https://{fqdn}/upload"))
            .header(header::CONTENT_LENGTH, (10 * 1024 * 1024).to_string())
            .body(NeverReadyBody)
            .unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(2), sender.send_request(req))
            .await
            .expect("HTTP/2 503 must arrive immediately without reading request body")
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers().get(header::CONNECTION).is_none(),
            "HTTP/2 503 MUST NOT emit Connection header (RFC 9113 §8.2.2)"
        );
        assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "5");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(std::str::from_utf8(&body).unwrap(), DIRECT_ONLY_503_BODY);
        assert_eq!(
            recv_stop_code.load(Ordering::Acquire),
            0,
            "HTTP/2 503 uses h2 RST_STREAM instead of QUIC recv.stop"
        );
        assert_eq!(up_hits.load(Ordering::SeqCst), 0);
        assert_eq!(proxy.route_concurrency_available_for_test(fqdn), Some(1));
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    up_cancel.cancel();
}

#[tokio::test]
async fn direct_only_relayed_wait_does_not_starve_permit_and_always_direct_succeeds() {
    use std::sync::Arc;
    use std::time::Duration;

    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;
    use rustls_pki_types::ServerName;
    use tokio::io::AsyncWriteExt;
    use tokio_util::sync::CancellationToken;

    use super::path_ctx::{WebConnectionPathContext, WebStreamPathContext};
    use crate::acl::HOSTD_CLOSE_CODE_REVOKED;
    use crate::config::{ShareConfig, ShareScope, UpstreamTarget};
    use crate::ssrf::IdentityHeaderConfig;

    hogman_net::ensure_crypto_provider();
    let (acl, peer_pk) = make_unit_proxy_acl_with_peer();
    let resolver = ShareCertResolver::new();
    let fqdn = "direct--mypen.pens.example";
    let cert_der = install_unit_share_cert(&resolver, fqdn);
    let (up_addr, _up_hits, up_cancel) = spawn_counting_http_upstream("direct-ok").await;

    // Only 1 concurrency permit on this share!
    let cfg = HttpProxyConfig {
        max_requests_per_share: 1,
        ..HttpProxyConfig::default()
    };
    let proxy = HttpProxyServer::new_with_direct_timeout_for_test(
        acl,
        resolver,
        cfg,
        rustls::RootCertStore::empty(),
        Duration::from_millis(350),
    )
    .unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(up_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: true,
            forwarded_headers: true,
        })
        .unwrap();

    // 1. Start a relayed client waiting inside the 350 ms direct_only barrier.
    let (relayed_ctx, _ctrl) = WebConnectionPathContext::new_simulated(false);
    let (client_r, server_r) = tokio::io::duplex(64 * 1024);
    let p_r = Arc::clone(&proxy);
    let srv_r = tokio::spawn(async move {
        p_r.handle_tls_stream_with_path_context_for_test(
            peer_pk,
            fqdn.to_owned(),
            server_r,
            CancellationToken::new(),
            WebStreamPathContext::Iroh(relayed_ctx),
            None,
            Arc::new(std::sync::atomic::AtomicU32::new(HOSTD_CLOSE_CODE_REVOKED)),
        )
        .await
    });
    let tls_r = unit_client_tls_connector(cert_der.clone(), &[b"http/1.1"])
        .connect(ServerName::try_from(fqdn.to_owned()).unwrap(), client_r)
        .await
        .unwrap();
    let (mut sender_r, conn_r) = hyper::client::conn::http1::handshake(TokioIo::new(tls_r))
        .await
        .unwrap();
    let _conn_r_task = tokio::spawn(async move {
        let _ = conn_r.await;
    });
    let req_r = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/")
        .header(header::HOST, fqdn)
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let relayed_resp_task = tokio::spawn(async move { sender_r.send_request(req_r).await });

    // Wait 60 ms so relayed request is definitely blocked inside step 5 (direct_only barrier).
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        proxy.route_concurrency_available_for_test(fqdn),
        Some(1),
        "relayed waiter MUST NOT hold route.concurrency permit during direct_only barrier"
    );

    // 2. While relayed request is still waiting, an AlwaysDirect duplex self-dial succeeds 200 OK!
    let (mut client_d, server_d) = tokio::io::duplex(64 * 1024);
    let p_d = Arc::clone(&proxy);
    let srv_d = tokio::spawn(async move {
        p_d.handle_self_dial_duplex_web_stream(peer_pk, server_d, CancellationToken::new())
            .await
    });
    WebStreamPreamble::new(fqdn)
        .write_to(&mut client_d)
        .await
        .unwrap();
    client_d.flush().await.unwrap();
    let tls_d = unit_client_tls_connector(cert_der, &[b"http/1.1"])
        .connect(ServerName::try_from(fqdn.to_owned()).unwrap(), client_d)
        .await
        .unwrap();
    let (mut sender_d, conn_d) = hyper::client::conn::http1::handshake(TokioIo::new(tls_d))
        .await
        .unwrap();
    let _conn_d_task = tokio::spawn(async move {
        let _ = conn_d.await;
    });
    let req_d = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/")
        .header(header::HOST, fqdn)
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp_d = tokio::time::timeout(Duration::from_millis(200), sender_d.send_request(req_d))
        .await
        .expect("AlwaysDirect request must not be starved by relayed barrier waiter")
        .unwrap();
    assert_eq!(resp_d.status(), StatusCode::OK);
    let body_d = resp_d.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body_d.as_ref(), b"direct-ok");

    // 3. Relayed waiter finishes with 503 Service Unavailable once its barrier times out.
    let resp_r = tokio::time::timeout(Duration::from_secs(2), relayed_resp_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(resp_r.status(), StatusCode::SERVICE_UNAVAILABLE);

    drop(sender_d);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_d).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_r).await;
    up_cancel.cancel();
}

#[tokio::test]
async fn direct_to_relay_cut_severs_active_http_stream_and_wss_without_closing_sibling_route() {
    use std::sync::Arc;
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;
    use rustls_pki_types::ServerName;
    use tokio_util::sync::CancellationToken;

    use super::path_ctx::{WebConnectionPathContext, WebStreamPathContext};
    use crate::acl::{HOSTD_CLOSE_CODE_DIRECT_LOST, HOSTD_CLOSE_CODE_REVOKED};
    use crate::config::{ShareConfig, ShareScope, UpstreamTarget};
    use crate::ssrf::IdentityHeaderConfig;

    hogman_net::ensure_crypto_provider();
    let (acl, peer_pk) = make_unit_proxy_acl_with_peer();
    let resolver = ShareCertResolver::new();
    let direct_http_fqdn = "dhttp--mypen.pens.example";
    let direct_ws_fqdn = "dws--mypen.pens.example";
    let sibling_fqdn = "sib--mypen.pens.example";

    let cert_dhttp = install_unit_share_cert(&resolver, direct_http_fqdn);
    let cert_dws = install_unit_share_cert(&resolver, direct_ws_fqdn);
    let cert_sib = install_unit_share_cert(&resolver, sibling_fqdn);

    let release_direct = Arc::new(tokio::sync::Notify::new());
    let release_sibling = Arc::new(tokio::sync::Notify::new());
    let (direct_up, direct_up_cancel) =
        spawn_paused_chunked_upstream(Arc::clone(&release_direct)).await;
    let (sib_up, sib_up_cancel) = spawn_paused_chunked_upstream(Arc::clone(&release_sibling)).await;
    let (ws_up, ws_up_cancel) = spawn_ws_echo_upstream().await;

    let proxy = HttpProxyServer::new(
        acl,
        resolver,
        HttpProxyConfig::default(),
        rustls::RootCertStore::empty(),
    )
    .unwrap();
    proxy
        .replace_shares(&[
            ShareConfig {
                fqdn: direct_http_fqdn.to_owned(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: loopback_http_url(direct_up),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: true,
                forwarded_headers: true,
            },
            ShareConfig {
                fqdn: direct_ws_fqdn.to_owned(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: loopback_http_url(ws_up),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: true,
                forwarded_headers: true,
            },
            ShareConfig {
                fqdn: sibling_fqdn.to_owned(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: loopback_http_url(sib_up),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: true,
            },
        ])
        .unwrap();

    // ONE shared per-connection path context starting Direct!
    let (shared_path_ctx, path_ctrl) = WebConnectionPathContext::new_simulated(true);

    // Stream A: active streaming HTTP response on `direct_only = true` route.
    let (client_a, server_a) = tokio::io::duplex(64 * 1024);
    let cancel_a = CancellationToken::new();
    let hook_a = RecordingResetHook::new();
    let stream_a = CancellableStream::new(server_a, cancel_a.clone(), HOSTD_CLOSE_CODE_REVOKED)
        .with_reset_hook(Arc::clone(&hook_a) as Arc<dyn StreamResetHook>);
    let slot_a = stream_a.reset_code_slot();
    let p_a = Arc::clone(&proxy);
    let ctx_a = Arc::clone(&shared_path_ctx);
    let srv_a = tokio::spawn(async move {
        p_a.handle_tls_stream_with_path_context_for_test(
            peer_pk,
            direct_http_fqdn.to_owned(),
            stream_a,
            cancel_a,
            WebStreamPathContext::Iroh(ctx_a),
            None,
            slot_a,
        )
        .await
    });
    let tls_a = unit_client_tls_connector(cert_dhttp.clone(), &[b"http/1.1"])
        .connect(
            ServerName::try_from(direct_http_fqdn.to_owned()).unwrap(),
            client_a,
        )
        .await
        .unwrap();
    let (mut sender_a, conn_a) = hyper::client::conn::http1::handshake(TokioIo::new(tls_a))
        .await
        .unwrap();
    let _conn_a_task = tokio::spawn(async move {
        let _ = conn_a.await;
    });
    let resp_a = sender_a
        .send_request(
            Request::builder()
                .uri("/stream")
                .header(header::HOST, direct_http_fqdn)
                .body(Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_a.status(), StatusCode::OK);
    let mut body_a = resp_a.into_body();
    let first_a = body_a.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(first_a.as_ref(), b"chunk1");

    // Stream B: active upgraded `wss://` session on `direct_only = true` route.
    let (client_b, server_b) = tokio::io::duplex(64 * 1024);
    let cancel_b = CancellationToken::new();
    let hook_b = RecordingResetHook::new();
    let stream_b = CancellableStream::new(server_b, cancel_b.clone(), HOSTD_CLOSE_CODE_REVOKED)
        .with_reset_hook(Arc::clone(&hook_b) as Arc<dyn StreamResetHook>);
    let slot_b = stream_b.reset_code_slot();
    let p_b = Arc::clone(&proxy);
    let ctx_b = Arc::clone(&shared_path_ctx);
    let srv_b = tokio::spawn(async move {
        p_b.handle_tls_stream_with_path_context_for_test(
            peer_pk,
            direct_ws_fqdn.to_owned(),
            stream_b,
            cancel_b,
            WebStreamPathContext::Iroh(ctx_b),
            None,
            slot_b,
        )
        .await
    });
    let tls_b = unit_client_tls_connector(cert_dws, &[b"http/1.1"])
        .connect(
            ServerName::try_from(direct_ws_fqdn.to_owned()).unwrap(),
            client_b,
        )
        .await
        .unwrap();
    let (mut ws_b, ws_resp_b) = tokio_websockets::ClientBuilder::new()
        .uri(&format!("wss://{direct_ws_fqdn}/ws"))
        .unwrap()
        .connect_on(tls_b)
        .await
        .unwrap();
    assert_eq!(ws_resp_b.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws_b.send(tokio_websockets::Message::text("ping"))
        .await
        .unwrap();
    let ws_echo = ws_b.next().await.unwrap().unwrap();
    assert_eq!(ws_echo.as_text(), Some("echo:ping"));

    // Stream C: active streaming HTTP response on sibling `direct_only = false` route
    //           sharing the EXACT same `WebConnectionPathContext`!
    let (client_c, server_c) = tokio::io::duplex(64 * 1024);
    let cancel_c = CancellationToken::new();
    let p_c = Arc::clone(&proxy);
    let ctx_c = Arc::clone(&shared_path_ctx);
    let srv_c = tokio::spawn(async move {
        p_c.handle_tls_stream_with_path_context_for_test(
            peer_pk,
            sibling_fqdn.to_owned(),
            server_c,
            cancel_c,
            WebStreamPathContext::Iroh(ctx_c),
            None,
            Arc::new(std::sync::atomic::AtomicU32::new(HOSTD_CLOSE_CODE_REVOKED)),
        )
        .await
    });
    let tls_c = unit_client_tls_connector(cert_sib, &[b"http/1.1"])
        .connect(
            ServerName::try_from(sibling_fqdn.to_owned()).unwrap(),
            client_c,
        )
        .await
        .unwrap();
    let (mut sender_c, conn_c) = hyper::client::conn::http1::handshake(TokioIo::new(tls_c))
        .await
        .unwrap();
    let _conn_c_task = tokio::spawn(async move {
        let _ = conn_c.await;
    });
    let resp_c = sender_c
        .send_request(
            Request::builder()
                .uri("/stream")
                .header(header::HOST, sibling_fqdn)
                .body(Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_c.status(), StatusCode::OK);
    let mut body_c = resp_c.into_body();
    let first_c = body_c.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(first_c.as_ref(), b"chunk1");

    // TRIGGER Direct -> Relay!
    path_ctrl.set_relayed();

    // Stream A (direct_only HTTP streaming) MUST die immediately with HOSTD_CLOSE_CODE_DIRECT_LOST!
    let next_a = tokio::time::timeout(Duration::from_secs(1), body_a.frame())
        .await
        .expect("direct_only HTTP stream must terminate immediately on Direct -> Relay");
    assert!(
        next_a.is_none() || next_a.unwrap().is_err(),
        "direct_only HTTP stream must abort mid-body on Direct -> Relay"
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), srv_a).await;
    assert_eq!(hook_a.code(), HOSTD_CLOSE_CODE_DIRECT_LOST);

    // Stream B (direct_only upgraded wss://) MUST die immediately with HOSTD_CLOSE_CODE_DIRECT_LOST!
    let ws_closed = tokio::time::timeout(Duration::from_secs(1), async {
        let _ = ws_b.send(tokio_websockets::Message::text("after-cut")).await;
        loop {
            match ws_b.next().await {
                None | Some(Err(_)) => break true,
                Some(Ok(m)) if m.is_close() => break true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .expect("direct_only wss:// bridge must abort immediately on Direct -> Relay");
    assert!(ws_closed);
    let _ = tokio::time::timeout(Duration::from_secs(1), srv_b).await;
    assert_eq!(hook_b.code(), HOSTD_CLOSE_CODE_DIRECT_LOST);

    // Stream C (sibling direct_only = false route) MUST stay completely unaffected and receive chunk2!
    release_sibling.notify_waiters();
    let second_c = tokio::time::timeout(Duration::from_secs(1), body_c.frame())
        .await
        .expect("sibling direct_only=false stream must remain open")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(second_c.as_ref(), b"chunk2");
    drop(sender_a);
    drop(sender_c);
    let _ = tokio::time::timeout(Duration::from_secs(1), srv_c).await;

    // Recovery: when path transitions back to Direct, a fresh stream on `direct_only = true`
    // succeeds cleanly without reviving the old cancelled streams!
    path_ctrl.set_direct();
    {
        let (client_rec, server_rec) = tokio::io::duplex(64 * 1024);
        let p_rec = Arc::clone(&proxy);
        let ctx_rec = Arc::clone(&shared_path_ctx);
        let srv_rec = tokio::spawn(async move {
            p_rec
                .handle_tls_stream_with_path_context_for_test(
                    peer_pk,
                    direct_http_fqdn.to_owned(),
                    server_rec,
                    CancellationToken::new(),
                    WebStreamPathContext::Iroh(ctx_rec),
                    None,
                    Arc::new(std::sync::atomic::AtomicU32::new(HOSTD_CLOSE_CODE_REVOKED)),
                )
                .await
        });
        let tls_rec = unit_client_tls_connector(cert_dhttp, &[b"http/1.1"])
            .connect(
                ServerName::try_from(direct_http_fqdn.to_owned()).unwrap(),
                client_rec,
            )
            .await
            .unwrap();
        let (mut sender_rec, conn_rec) = hyper::client::conn::http1::handshake(TokioIo::new(tls_rec))
            .await
            .unwrap();
        let _conn_rec_task = tokio::spawn(async move {
            let _ = conn_rec.await;
        });
        let resp_rec = sender_rec
            .send_request(
                Request::builder()
                    .uri("/recovered")
                    .header(header::HOST, direct_http_fqdn)
                    .body(Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_rec.status(), StatusCode::OK);
        let mut body_rec = resp_rec.into_body();
        let c1 = body_rec.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(c1.as_ref(), b"chunk1");
        release_direct.notify_waiters();
        let c2 = body_rec.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(c2.as_ref(), b"chunk2");
        drop(sender_rec);
        let _ = tokio::time::timeout(Duration::from_secs(1), srv_rec).await;
    }

    tokio::time::timeout(Duration::from_secs(1), async {
        while proxy.active_bridge_tasks() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("active_bridge_tasks must drain back to 0");

    direct_up_cancel.cancel();
    sib_up_cancel.cancel();
    ws_up_cancel.cancel();
}

#[tokio::test]
async fn share_route_key_noop_reload_carries_over_route_cancel_and_invalidation_cuts_sessions() {
    use std::sync::Arc;
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;
    use rustls_pki_types::ServerName;
    use tokio_util::sync::CancellationToken;

    use crate::config::{ShareConfig, ShareScope, UpstreamTarget};
    use crate::ssrf::IdentityHeaderConfig;

    hogman_net::ensure_crypto_provider();
    let (acl, peer_pk) = make_unit_proxy_acl_with_peer();
    let resolver = ShareCertResolver::new();
    let http_fqdn = "app--mypen.pens.example";
    let ws_fqdn = "chat--mypen.pens.example";
    let cert_http = install_unit_share_cert(&resolver, http_fqdn);
    let cert_ws = install_unit_share_cert(&resolver, ws_fqdn);

    let release_http = Arc::new(tokio::sync::Notify::new());
    let (http_up, http_up_cancel) = spawn_paused_chunked_upstream(Arc::clone(&release_http)).await;
    let (ws_up, ws_up_cancel) = spawn_ws_echo_upstream().await;

    let proxy = HttpProxyServer::new(
        acl,
        resolver,
        HttpProxyConfig::default(),
        rustls::RootCertStore::empty(),
    )
    .unwrap();

    let http_cfg = ShareConfig {
        fqdn: http_fqdn.to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: loopback_http_url(http_up),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    let ws_cfg = ShareConfig {
        fqdn: ws_fqdn.to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: loopback_http_url(ws_up),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    proxy
        .replace_shares(&[http_cfg.clone(), ws_cfg.clone()])
        .unwrap();

    let orig_http_cancel = proxy.route_cancel_token_for_test(http_fqdn).unwrap();
    let orig_ws_cancel = proxy.route_cancel_token_for_test(ws_fqdn).unwrap();

    // 1. Open active HTTP streaming session AND active upgraded wss:// session.
    let (client_h, server_h) = tokio::io::duplex(64 * 1024);
    let p_h = Arc::clone(&proxy);
    let srv_h = tokio::spawn(async move {
        p_h.handle_tls_stream(
            peer_pk,
            http_fqdn.to_owned(),
            server_h,
            CancellationToken::new(),
        )
        .await
    });
    let tls_h = unit_client_tls_connector(cert_http, &[b"http/1.1"])
        .connect(ServerName::try_from(http_fqdn.to_owned()).unwrap(), client_h)
        .await
        .unwrap();
    let (mut sender_h, conn_h) = hyper::client::conn::http1::handshake(TokioIo::new(tls_h))
        .await
        .unwrap();
    let _conn_h_task = tokio::spawn(async move {
        let _ = conn_h.await;
    });
    let resp_h = sender_h
        .send_request(
            Request::builder()
                .uri("/stream")
                .header(header::HOST, http_fqdn)
                .body(Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_h.status(), StatusCode::OK);
    let mut body_h = resp_h.into_body();
    assert_eq!(
        body_h.frame().await.unwrap().unwrap().into_data().unwrap().as_ref(),
        b"chunk1"
    );

    let (client_w, server_w) = tokio::io::duplex(64 * 1024);
    let p_w = Arc::clone(&proxy);
    let srv_w = tokio::spawn(async move {
        p_w.handle_tls_stream(
            peer_pk,
            ws_fqdn.to_owned(),
            server_w,
            CancellationToken::new(),
        )
        .await
    });
    let tls_w = unit_client_tls_connector(cert_ws, &[b"http/1.1"])
        .connect(ServerName::try_from(ws_fqdn.to_owned()).unwrap(), client_w)
        .await
        .unwrap();
    let (mut ws, up_resp) = tokio_websockets::ClientBuilder::new()
        .uri(&format!("wss://{ws_fqdn}/ws"))
        .unwrap()
        .connect_on(tls_w)
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws.send(tokio_websockets::Message::text("before-noop"))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap().as_text(),
        Some("echo:before-noop")
    );

    // 2. Run a NO-OP reload with identical ShareConfig: route_cancel MUST be carried over
    //    (NOT cancelled, NOT orphaned) and active WS session stays alive!
    proxy
        .replace_shares(&[http_cfg.clone(), ws_cfg.clone()])
        .unwrap();
    assert!(!orig_http_cancel.is_cancelled());
    assert!(!orig_ws_cancel.is_cancelled());
    ws.send(tokio_websockets::Message::text("after-noop"))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap().as_text(),
        Some("echo:after-noop")
    );

    // 3. Remove `http_fqdn` AND flip `ws_fqdn` `direct_only: false -> true`:
    //    BOTH active sessions MUST terminate immediately (proving route_cancel was preserved
    //    across the no-op reload and fired on removal / ShareRouteKey change!).
    let mut ws_direct_only = ws_cfg.clone();
    ws_direct_only.direct_only = true;
    proxy.replace_shares(&[ws_direct_only]).unwrap();

    assert!(orig_http_cancel.is_cancelled());
    assert!(orig_ws_cancel.is_cancelled());

    let next_h = tokio::time::timeout(Duration::from_secs(1), body_h.frame())
        .await
        .expect("HTTP streaming session must die immediately on route removal after no-op reload");
    assert!(next_h.is_none() || next_h.unwrap().is_err());

    let ws_died = tokio::time::timeout(Duration::from_secs(1), async {
        let _ = ws.send(tokio_websockets::Message::text("after-flip")).await;
        loop {
            match ws.next().await {
                None | Some(Err(_)) => break true,
                Some(Ok(m)) if m.is_close() => break true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .expect("wss:// session must die immediately on direct_only: false -> true after no-op reload");
    assert!(ws_died);

    drop(sender_h);
    let _ = tokio::time::timeout(Duration::from_secs(1), srv_h).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), srv_w).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while proxy.active_bridge_tasks() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("active_bridge_tasks must drain back to 0");

    http_up_cancel.cancel();
    ws_up_cancel.cancel();
}

#[cfg(unix)]
#[tokio::test]
async fn folder_recreate_at_same_path_invalidates_route_key_replaces_dir_and_cancels_old_route() {
    use std::sync::Arc;
    use std::time::Duration;

    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;
    use rustls_pki_types::ServerName;
    use tokio_util::sync::CancellationToken;

    use crate::config::{ShareConfig, ShareScope, UpstreamTarget};
    use crate::ssrf::IdentityHeaderConfig;

    hogman_net::ensure_crypto_provider();
    let base = std::env::temp_dir().join(format!(
        "hm-folder-ino-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let folder_path = base.join("shared");
    let backup_path = base.join("shared-old");
    std::fs::create_dir_all(&folder_path).unwrap();
    std::fs::write(folder_path.join("hello.txt"), b"version-1").unwrap();

    let (acl, peer_pk) = make_unit_proxy_acl_with_peer();
    let resolver = ShareCertResolver::new();
    let fqdn = "docs--mypen.pens.example";
    let cert_der = install_unit_share_cert(&resolver, fqdn);

    let proxy = HttpProxyServer::new(
        acl,
        resolver,
        HttpProxyConfig::default(),
        rustls::RootCertStore::empty(),
    )
    .unwrap();

    let folder_cfg = ShareConfig {
        fqdn: fqdn.to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::StaticFolder {
            root_dir: folder_path.clone(),
            allow_directory_listing: true,
            download_only: false,
            trusted_site: false,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    proxy.replace_shares(std::slice::from_ref(&folder_cfg)).unwrap();
    let orig_cancel = proxy.route_cancel_token_for_test(fqdn).unwrap();

    let fetch_hello = |proxy: Arc<HttpProxyServer>,
                       cert_der: rustls_pki_types::CertificateDer<'static>| async move {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            proxy
                .handle_tls_stream(peer_pk, fqdn.to_owned(), server_s, CancellationToken::new())
                .await
        });
        let tls = unit_client_tls_connector(cert_der, &[b"http/1.1"])
            .connect(ServerName::try_from(fqdn.to_owned()).unwrap(), client_s)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let _conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .uri("/hello.txt")
                    .header(header::HOST, fqdn)
                    .body(Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(1), srv_task).await;
        String::from_utf8(body.to_vec()).unwrap()
    };

    assert_eq!(
        fetch_hello(Arc::clone(&proxy), cert_der.clone()).await,
        "version-1"
    );

    // No-op reload while directory inode is unchanged MUST preserve route_cancel!
    proxy.replace_shares(std::slice::from_ref(&folder_cfg)).unwrap();
    assert!(
        !orig_cancel.is_cancelled(),
        "no-op reload with identical folder (dev, ino) must preserve route_cancel"
    );

    // Move old dir aside (keeping its inode allocated so the OS cannot recycle it) and recreate
    // a brand new directory at the EXACT same `folder_path` with new contents!
    std::fs::rename(&folder_path, &backup_path).unwrap();
    std::fs::create_dir(&folder_path).unwrap();
    std::fs::write(folder_path.join("hello.txt"), b"version-2").unwrap();

    // Reload with identical ShareConfig -> new `(dev, ino)` MUST invalidate ShareRouteKey,
    // cancel old `route_cancel`, and swap in a fresh `ConfinedFolderServer` serving "version-2"!
    proxy.replace_shares(&[folder_cfg]).unwrap();
    assert!(
        orig_cancel.is_cancelled(),
        "recreating folder at same path must cancel old route_cancel via (dev, ino) mismatch"
    );
    assert_eq!(fetch_hello(Arc::clone(&proxy), cert_der).await, "version-2");

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn share_route_key_ca_pem_rotation_invalidates_route_cancel() {
    use std::os::unix::fs::PermissionsExt;

    use crate::config::{ShareConfig, ShareScope, UpstreamTarget};
    use crate::ssrf::IdentityHeaderConfig;

    hogman_net::ensure_crypto_provider();
    let dir = std::env::temp_dir().join(format!(
        "hm-ca-rot-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let gen_ca_pem = |cn: &str| {
        let kp = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&kp).unwrap().pem()
    };

    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, gen_ca_pem("ca-v1.example")).unwrap();
    std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let acl = make_unit_proxy_acl();
    let resolver = ShareCertResolver::new();
    let proxy = HttpProxyServer::new(
        acl,
        resolver,
        HttpProxyConfig::default(),
        rustls::RootCertStore::empty(),
    )
    .unwrap();

    let fqdn = "tlsapp--mypen.pens.example";
    let cfg = ShareConfig {
        fqdn: fqdn.to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Https {
            url: url::Url::parse("https://127.0.0.1:8443").unwrap(),
            upstream_host: None,
            upstream_ca_pem: Some(ca_path.clone()),
            upstream_cert_sha256: None,
            upstream_server_name: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    proxy.replace_shares(std::slice::from_ref(&cfg)).unwrap();
    let orig_cancel = proxy.route_cancel_token_for_test(fqdn).unwrap();

    // No-op reload with unchanged CA PEM preserves route_cancel.
    proxy.replace_shares(std::slice::from_ref(&cfg)).unwrap();
    assert!(!orig_cancel.is_cancelled());

    // Overwrite CA PEM on disk with a new CA cert -> BLAKE3 hash mismatch cancels old route_cancel!
    std::fs::write(&ca_path, gen_ca_pem("ca-v2.example")).unwrap();
    std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    proxy.replace_shares(&[cfg]).unwrap();
    assert!(
        orig_cancel.is_cancelled(),
        "rotating upstream_ca_pem bytes on disk must invalidate ShareRouteKey and cancel route_cancel"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn share_route_key_forwarded_headers_toggle_invalidates_route_cancel() {
    use crate::config::{ShareConfig, ShareScope, UpstreamTarget};
    use crate::ssrf::IdentityHeaderConfig;

    hogman_net::ensure_crypto_provider();
    let acl = make_unit_proxy_acl();
    let resolver = ShareCertResolver::new();
    let proxy = HttpProxyServer::new(
        acl,
        resolver,
        HttpProxyConfig::default(),
        rustls::RootCertStore::empty(),
    )
    .unwrap();

    let fqdn = "app--mypen.pens.example";
    let mut cfg = ShareConfig {
        fqdn: fqdn.to_owned(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: url::Url::parse("http://127.0.0.1:8080").unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    };
    proxy.replace_shares(std::slice::from_ref(&cfg)).unwrap();
    let orig_cancel = proxy.route_cancel_token_for_test(fqdn).unwrap();

    // No-op reload preserves route_cancel.
    proxy.replace_shares(std::slice::from_ref(&cfg)).unwrap();
    assert!(!orig_cancel.is_cancelled());

    // Live toggle forwarded_headers: true -> false invalidates ShareRouteKey and cancels route_cancel.
    cfg.forwarded_headers = false;
    proxy.replace_shares(&[cfg]).unwrap();
    assert!(
        orig_cancel.is_cancelled(),
        "toggling forwarded_headers must invalidate ShareRouteKey and cancel route_cancel"
    );
}
