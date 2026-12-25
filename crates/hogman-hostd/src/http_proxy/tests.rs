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
