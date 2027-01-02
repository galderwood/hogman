use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls_pki_types::CertificateDer;
use tokio::net::TcpListener;
use url::Url;

use super::managed::resolve_revocation_action;
use super::*;
use crate::transport::{BoxFuture, PenId};
use crate::{NetError, PreflightError, ensure_crypto_provider};

#[test]
fn pen_endpoint_config_debug_masks_secrets() {
    let mut cfg = PenEndpointConfig::new(
        [1u8; 32],
        [0xAA; 32],
        vec![Url::parse("https://relay-1.example.com").unwrap()],
    );
    cfg.proxy_url =
        Some(Url::parse("https://alice:topsecretpw@proxy.example.com:8443").unwrap());
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("170, 170"));
    assert!(dbg.contains("<redacted>"));
    assert!(
        dbg.contains("https://***@proxy.example.com:8443"),
        "expected redacted proxy_url in Debug: {dbg}"
    );
    assert!(
        !dbg.contains("alice") && !dbg.contains("topsecretpw"),
        "PenEndpointConfig Debug leaked proxy credentials: {dbg}"
    );
}

#[tokio::test]
async fn lazy_manager_activates_reconciles_relays_and_deactivates() {
    ensure_crypto_provider();
    let mgr = PenEndpointManager::new();
    let pen_id = [9u8; 32];
    assert!(mgr.get_active(&pen_id).is_none());

    let r1 = Url::parse("https://relay-1.example.com").unwrap();
    let r2 = Url::parse("https://relay-2.example.com").unwrap();
    let mut cfg = PenEndpointConfig::new(pen_id, [7u8; 32], vec![r1.clone()]);
    cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let ep = mgr.activate_pen(cfg).await.expect("activate pen");
    assert_eq!(ep.allowed_relay_urls(), vec![r1.clone()]);
    assert_eq!(mgr.active_pen_ids(), vec![pen_id]);

    // Reconcile strictly to r2 only (Free pen relay pin enforcement)
    mgr.sync_pen_relays(&pen_id, vec![r2.clone()])
        .await
        .expect("sync relays");
    assert_eq!(ep.allowed_relay_urls(), vec![r2]);

    // Empty relay set must be rejected
    assert!(mgr.sync_pen_relays(&pen_id, Vec::new()).await.is_err());

    assert!(mgr.deactivate_pen(&pen_id).await);
    assert!(mgr.get_active(&pen_id).is_none());
}

#[tokio::test]
async fn preflight_ping_detects_ok_407_and_unknown_issuer() {
    ensure_crypto_provider();

    // 1. Self-signed HTTPS server serving /ping -> UnknownIssuer when not trusted, 200 OK when pinned!
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der =
        rustls_pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
    let server_tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap(),
    );
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let svc = service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    });
                    let _ = server_http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });

    let relay_url = Url::parse(&format!("https://localhost:{}", https_addr.port())).unwrap();

    // Untrusted root -> TlsUnknownIssuer
    let err = preflight_relay_ping(
        &relay_url,
        None,
        &CaRootMode::Embedded {
            extra_roots: Vec::new(),
        },
        Duration::from_secs(5),
    )
    .await
    .expect_err("must detect unknown issuer");
    assert!(
        matches!(err, PreflightError::TlsUnknownIssuer { .. }),
        "expected TlsUnknownIssuer, got {err:?}"
    );

    // Trusted root -> 200 OK (and loopback target bypasses configured proxy!)
    let report = preflight_relay_ping(
        &relay_url,
        None,
        &CaRootMode::CustomRootsOnly(vec![cert_der.clone()]),
        Duration::from_secs(5),
    )
    .await
    .expect("preflight with pinned root should pass");
    assert_eq!(report.status, 200);
    assert!(!report.via_proxy);

    // 2. Mock proxy returning 407 Proxy Authentication Required (for non-loopback target)
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = proxy_listener.accept().await {
            let svc = service_fn(|_req: Request<Incoming>| async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                        .header(header::PROXY_AUTHENTICATE, "Negotiate")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            });
            let _ = server_http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        }
    });

    let proxy_url = Url::parse(&format!("http://user:supersecret@{proxy_addr}")).unwrap();
    // Loopback relay target MUST bypass proxy (connecting directly -> 200 OK, via_proxy == false).
    let loopback_report = preflight_relay_ping(
        &relay_url,
        Some(&proxy_url),
        &CaRootMode::CustomRootsOnly(vec![cert_der]),
        Duration::from_secs(5),
    )
    .await
    .expect("loopback relay target must bypass proxy");
    assert_eq!(loopback_report.status, 200);
    assert!(!loopback_report.via_proxy);

    let remote_relay_url = Url::parse("https://relay.example.invalid:443").unwrap();
    let err = preflight_relay_ping(
        &remote_relay_url,
        Some(&proxy_url),
        &CaRootMode::Embedded {
            extra_roots: Vec::new(),
        },
        Duration::from_secs(5),
    )
    .await
    .expect_err("must detect 407");
    match &err {
        PreflightError::ProxyAuthRequired {
            authenticate_headers,
            ..
        } => {
            assert_eq!(authenticate_headers, &vec!["Negotiate".to_string()]);
        }
        other => panic!("expected ProxyAuthRequired, got {other:?}"),
    }
    assert!(
        !err.to_string().contains("supersecret"),
        "preflight error leaked proxy password!"
    );
}

#[tokio::test]
async fn preflight_rejects_https_and_socks_proxies_without_connecting_or_leaking_credentials() {
    ensure_crypto_provider();

    let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let connected_bg = Arc::clone(&connected);
    let accept_task = tokio::spawn(async move {
        if trap_listener.accept().await.is_ok() {
            connected_bg.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let remote_https_relay = Url::parse("https://relay.example.invalid:443").unwrap();
    let remote_http_relay = Url::parse("http://relay.example.invalid:80").unwrap();

    // Unsupported SOCKS schemes and remote credentialed plaintext http:// proxies MUST fail
    // closed without ever opening a TCP connection or leaking credentials.
    for proxy_raw in [
        format!("socks5://user:secret@{trap_addr}"),
        format!("socks5h://user:secret@{trap_addr}"),
        "http://user:secret@proxy.example.invalid:8080".to_owned(),
    ] {
        let proxy_url = Url::parse(&proxy_raw).unwrap();
        for relay in [&remote_https_relay, &remote_http_relay] {
            let err = preflight_relay_ping(
                relay,
                Some(&proxy_url),
                &CaRootMode::Embedded {
                    extra_roots: Vec::new(),
                },
                Duration::from_secs(2),
            )
            .await
            .expect_err("SOCKS or remote credentialed HTTP proxy preflight must fail closed");
            assert!(
                matches!(err, PreflightError::InvalidUrl(_)),
                "expected InvalidUrl for {proxy_raw}, got {err:?}"
            );
            assert!(
                !err.to_string().contains("secret") && !err.to_string().contains("user"),
                "preflight error leaked proxy credentials: {err}"
            );
        }
    }

    // Give the background listener a brief moment to prove zero TCP connections arrived.
    tokio::time::sleep(Duration::from_millis(25)).await;
    accept_task.abort();
    assert!(
        !connected.load(std::sync::atomic::Ordering::SeqCst),
        "preflight MUST NEVER connect to or send Proxy-Authorization to a rejected proxy"
    );
}

#[derive(Debug)]
struct FixedRevocationVerifier(RevocationAction);

impl RevocationVerifier for FixedRevocationVerifier {
    fn verify_revocation(
        &self,
        _pen_id: PenId,
        _relay_url: Url,
        _reason: String,
    ) -> BoxFuture<'_, RevocationAction> {
        let action = self.0;
        Box::pin(async move { action })
    }
}

#[tokio::test]
async fn swinherd_4322_2_none_revocation_verifier_keeps_endpoint_running() {
    let pen_id = [0x42u8; 32];
    let relay = Url::parse("https://relay-1.example.com").unwrap();

    // Without an explicit Layer-0 RevocationVerifier, relay Access::Deny MUST NOT kill-switch.
    let action =
        resolve_revocation_action(None, pen_id, relay.clone(), "capacity full".to_string()).await;
    assert_eq!(action, RevocationAction::KeepRunning);

    // With an explicit verifier confirming Layer-0 revocation, endpoint shuts down.
    let confirm = FixedRevocationVerifier(RevocationAction::ShutdownEndpoint);
    let action = resolve_revocation_action(
        Some(&confirm),
        pen_id,
        relay.clone(),
        "revoked in Layer-0".to_string(),
    )
    .await;
    assert_eq!(action, RevocationAction::ShutdownEndpoint);

    // With an explicit verifier reporting non-revocation, endpoint keeps running.
    let keep = FixedRevocationVerifier(RevocationAction::KeepRunning);
    let action =
        resolve_revocation_action(Some(&keep), pen_id, relay, "transient".to_string()).await;
    assert_eq!(action, RevocationAction::KeepRunning);
}

#[tokio::test]
async fn swinherd_4322_12_plaintext_http_relay_urls_refused_by_default() {
    ensure_crypto_provider();
    let mgr = PenEndpointManager::new();
    let pen_id = [0x77u8; 32];
    let http_relay = Url::parse("http://127.0.0.1:8080").unwrap();
    let https_relay = Url::parse("https://relay-1.example.com").unwrap();

    // Default config (`allow_insecure_http = false`) rejects http:// on bind/activate.
    let mut cfg = PenEndpointConfig::new(pen_id, [3u8; 32], vec![http_relay.clone()]);
    assert!(!cfg.allow_insecure_http);
    cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let err = mgr
        .activate_pen(cfg)
        .await
        .expect_err("http:// relay URL must be rejected by default");
    assert!(matches!(err, NetError::RelayPolicy(_)), "got {err:?}");

    // Binding with https:// succeeds, and sync_allowed_relays STILL rejects http://.
    let mut https_cfg = PenEndpointConfig::new(pen_id, [3u8; 32], vec![https_relay.clone()]);
    https_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    https_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let ep = mgr.activate_pen(https_cfg).await.expect("bind https relay");
    let sync_err = ep
        .sync_allowed_relays(vec![http_relay.clone()])
        .await
        .expect_err("sync_allowed_relays must reject http:// by default");
    assert!(matches!(sync_err, NetError::RelayPolicy(_)));
    assert_eq!(ep.allowed_relay_urls(), vec![https_relay]);
    mgr.deactivate_pen(&pen_id).await;

    // Explicit opt-in (`allow_insecure_http = true`) permits http:// on bind and sync.
    let mut opt_in_cfg = PenEndpointConfig::new(pen_id, [4u8; 32], vec![http_relay.clone()]);
    opt_in_cfg.allow_insecure_http = true;
    opt_in_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    opt_in_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let ep2 = mgr
        .activate_pen(opt_in_cfg)
        .await
        .expect("allow_insecure_http opt-in should succeed");
    assert_eq!(ep2.allowed_relay_urls(), vec![http_relay]);
    let http_relay2 = Url::parse("http://127.0.0.1:8081").unwrap();
    ep2.sync_allowed_relays(vec![http_relay2.clone()])
        .await
        .expect("sync with allow_insecure_http opt-in should succeed");
    assert_eq!(ep2.allowed_relay_urls(), vec![http_relay2]);
    mgr.deactivate_pen(&pen_id).await;
}

#[tokio::test]
async fn cli3_concurrent_duplicate_activate_returns_single_endpoint_and_clean_shutdown() {
    ensure_crypto_provider();
    let mgr = Arc::new(PenEndpointManager::new());
    let pen_id = [0xA1u8; 32];
    let relay = Url::parse("https://relay-1.example.com").unwrap();

    let make_cfg = || {
        let mut cfg = PenEndpointConfig::new(pen_id, [0x11u8; 32], vec![relay.clone()]);
        cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        cfg
    };

    let barrier = Arc::new(tokio::sync::Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let mgr = Arc::clone(&mgr);
        let barrier = Arc::clone(&barrier);
        let cfg = make_cfg();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            mgr.activate_pen(cfg).await.expect("activate pen")
        }));
    }

    let mut eps = Vec::with_capacity(4);
    for h in handles {
        eps.push(h.await.expect("join activate task"));
    }
    for ep in &eps[1..] {
        assert!(
            Arc::ptr_eq(&eps[0], ep),
            "concurrent duplicate activate_pen calls must return the same single endpoint"
        );
    }
    assert_eq!(mgr.active_pen_ids(), vec![pen_id]);

    assert!(mgr.deactivate_pen(&pen_id).await);
    assert!(mgr.get_active(&pen_id).is_none());
    assert!(mgr.active_pen_ids().is_empty());
    assert!(
        eps[0].endpoint().is_closed(),
        "deactivated endpoint must be closed"
    );
    assert_eq!(
        mgr.pen_lock_count(),
        0,
        "per-pen lock map must have zero leaked entries after quiescence"
    );
}

#[tokio::test]
async fn cli3_concurrent_activate_and_deactivate_never_leaks_endpoints() {
    ensure_crypto_provider();
    let mgr = Arc::new(PenEndpointManager::new());
    let pen_id = [0xB2u8; 32];
    let relay = Url::parse("https://relay-1.example.com").unwrap();

    let make_cfg = || {
        let mut cfg = PenEndpointConfig::new(pen_id, [0x22u8; 32], vec![relay.clone()]);
        cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        cfg
    };

    // Case 1 (post-teardown leak): pause `activate_pen #1` mid-bind, then start `deactivate_pen`.
    // `deactivate_pen` MUST wait for `activate_pen #1` (not return early while bind is in flight)
    // and then shut it down so `get_active(&pen_id) == None` and `ep1.is_closed()`.
    {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let mgr1 = Arc::clone(&mgr);
        let cfg1 = make_cfg();
        let t_act1 = tokio::spawn(async move {
            mgr1.activate_pen_paused(cfg1, entered_tx, release_rx)
                .await
                .expect("activate 1")
        });
        entered_rx.await.expect("activate 1 entered bind window");

        let mgr_deact = Arc::clone(&mgr);
        let mut t_deact = tokio::spawn(async move { mgr_deact.deactivate_pen(&pen_id).await });
        // While `activate 1` is still mid-bind, `deactivate_pen` MUST remain parked on the
        // per-pen lock (never slipping past while `bind_internal` is in flight!).
        tokio::select! {
            biased;
            res = &mut t_deact => {
                panic!("deactivate_pen returned early while activate_pen was mid-bind: {res:?}");
            }
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }

        let _ = release_tx.send(());
        let ep1 = t_act1.await.expect("join activate 1");
        let deactivated = t_deact.await.expect("join deactivate");
        assert!(deactivated, "deactivate_pen must deactivate ep1 after bind");
        assert!(
            mgr.get_active(&pen_id).is_none(),
            "get_active must be None after concurrent deactivate_pen (no post-teardown leak)"
        );
        assert!(
            ep1.endpoint().is_closed(),
            "ep1 must be closed after serialized deactivate_pen"
        );
        assert_eq!(mgr.pen_lock_count(), 0);
    }

    // Case 2 (duplicate same-EndpointId displacement leak): pause `activate 1` mid-bind, then
    // queue BOTH `deactivate_pen` AND `activate 2` while `activate 1` is paused.
    // All three must serialize cleanly; after final `deactivate_pen`, BOTH `ep1` and `ep2` must
    // be closed, `get_active == None`, and zero lock entries remain.
    {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let mgr1 = Arc::clone(&mgr);
        let cfg1 = make_cfg();
        let t_act1 = tokio::spawn(async move {
            mgr1.activate_pen_paused(cfg1, entered_tx, release_rx)
                .await
                .expect("activate 1")
        });
        entered_rx.await.expect("activate 1 entered bind window");

        let mgr_deact = Arc::clone(&mgr);
        let t_deact = tokio::spawn(async move { mgr_deact.deactivate_pen(&pen_id).await });
        tokio::task::yield_now().await;

        let mgr_act2 = Arc::clone(&mgr);
        let cfg2 = make_cfg();
        let t_act2 =
            tokio::spawn(async move { mgr_act2.activate_pen(cfg2).await.expect("activate 2") });
        tokio::task::yield_now().await;

        let _ = release_tx.send(());
        let ep1 = t_act1.await.expect("join activate 1");
        let _ = t_deact.await.expect("join deactivate");
        let ep2 = t_act2.await.expect("join activate 2");

        let _ = mgr.deactivate_pen(&pen_id).await;
        assert!(
            mgr.get_active(&pen_id).is_none(),
            "get_active must be None after final deactivate_pen"
        );
        assert!(mgr.active_pen_ids().is_empty());
        assert!(
            ep1.endpoint().is_closed(),
            "first activated endpoint must be closed (no displaced leak)"
        );
        assert!(
            ep2.endpoint().is_closed(),
            "second activated endpoint must be closed (no displaced leak)"
        );
        assert_eq!(mgr.pen_lock_count(), 0);
    }
}

#[tokio::test]
async fn set_alpns_hot_swaps_inbound_acceptance_without_closing_endpoint() {
    use crate::ALPN_WEB;

    let pen_id = [0x61; 32];
    let mut host_cfg = PenEndpointConfig::new(pen_id, [0x62; 32], Vec::new());
    host_cfg.allow_relay_disabled = true;
    host_cfg.https_probes = false;
    host_cfg.alpns = Vec::new();
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let mut client_cfg = PenEndpointConfig::new(pen_id, [0x63; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.https_probes = false;
    client_cfg.alpns = vec![ALPN_WEB.to_vec()];
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let mgr = PenEndpointManager::new();
    let host_ep = mgr.activate_pen(host_cfg).await.expect("bind host");
    let client_ep = ManagedPenEndpoint::bind(client_cfg)
        .await
        .expect("bind client");
    let orig_peer_id = host_ep.local_peer_id();
    assert!(host_ep.alpns().is_empty());

    // 1. With alpns = [], inbound ALPN_WEB handshakes fail immediately at TLS/ALPN negotiation
    //    (RFC 9001 0x0178 no_application_protocol) when processed by accept().
    let reject_accept_1 = {
        let ep = Arc::clone(&host_ep);
        tokio::spawn(async move { ep.accept().await })
    };
    let err = tokio::time::timeout(
        Duration::from_secs(3),
        client_ep.connect(host_ep.local_addr(), ALPN_WEB),
    )
    .await
    .expect("empty-alpn connect must not hang")
    .expect_err("inbound ALPN_WEB must be rejected when host alpns is empty");
    assert!(matches!(err, NetError::Connection(_)));
    let server_reject_1 = tokio::time::timeout(Duration::from_secs(3), reject_accept_1)
        .await
        .expect("reject_accept_1 timeout")
        .expect("reject_accept_1 join")
        .expect("accept should yield rejected handshake");
    assert!(
        server_reject_1.is_err(),
        "server side must reject ALPN_WEB when alpns is empty"
    );

    // 2. Live set_pen_alpns enables inbound ALPN_WEB without rebinding or changing PeerId.
    mgr.set_pen_alpns(&pen_id, vec![ALPN_WEB.to_vec()])
        .expect("set_pen_alpns enable");
    assert_eq!(host_ep.local_peer_id(), orig_peer_id);
    assert_eq!(host_ep.alpns(), vec![ALPN_WEB.to_vec()]);

    let accept_task = {
        let ep = Arc::clone(&host_ep);
        tokio::spawn(async move { ep.accept().await })
    };
    let client_conn = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep.connect(host_ep.local_addr(), ALPN_WEB),
    )
    .await
    .expect("connect timeout")
    .expect("connect should succeed once ALPN_WEB enabled");
    let server_conn = tokio::time::timeout(Duration::from_secs(5), accept_task)
        .await
        .expect("accept timeout")
        .expect("accept task join")
        .expect("accept Some")
        .expect("accept Ok");
    assert_eq!(server_conn.alpn(), ALPN_WEB);
    client_conn.close(0, b"done");
    server_conn.close(0, b"done");

    // 3. Clearing ALPNs back to [] rejects new inbound handshakes while keeping outbound alive!
    host_ep.set_alpns(Vec::new()).expect("clear alpns");
    assert!(host_ep.alpns().is_empty());
    assert!(!host_ep.endpoint().is_closed());

    let reject_accept_2 = {
        let ep = Arc::clone(&host_ep);
        tokio::spawn(async move { ep.accept().await })
    };
    let rejected = tokio::time::timeout(
        Duration::from_secs(3),
        client_ep.connect(host_ep.local_addr(), ALPN_WEB),
    )
    .await
    .expect("post-clear connect must not hang");
    assert!(
        rejected.is_err(),
        "new inbound ALPN_WEB must fail after clearing alpns"
    );
    let server_reject_2 = tokio::time::timeout(Duration::from_secs(3), reject_accept_2)
        .await
        .expect("reject_accept_2 timeout")
        .expect("reject_accept_2 join")
        .expect("accept should yield rejected handshake");
    assert!(
        server_reject_2.is_err(),
        "server side must reject ALPN_WEB after clearing alpns"
    );

    // Outbound connect from host_ep -> client_ep still works on the exact same endpoint!
    let client_accept = {
        let ep = Arc::clone(&client_ep);
        tokio::spawn(async move { ep.accept().await })
    };
    let out_conn = tokio::time::timeout(
        Duration::from_secs(5),
        host_ep.connect(client_ep.local_addr(), ALPN_WEB),
    )
    .await
    .expect("outbound connect timeout")
    .expect("outbound connect must keep working after clearing inbound alpns");
    let _in_conn = tokio::time::timeout(Duration::from_secs(5), client_accept)
        .await
        .expect("client accept timeout")
        .expect("client accept join")
        .expect("client accept Some")
        .expect("client accept Ok");
    out_conn.close(0, b"done");

    // 4. Calling set_alpns on a closed endpoint fails closed with NetError::Closed.
    mgr.deactivate_pen(&pen_id).await;
    assert!(matches!(
        host_ep.set_alpns(vec![ALPN_WEB.to_vec()]),
        Err(NetError::Closed)
    ));
    assert!(matches!(
        mgr.set_pen_alpns(&pen_id, vec![ALPN_WEB.to_vec()]),
        Err(NetError::Closed)
    ));
    client_ep.shutdown().await;
}

#[tokio::test]
async fn shutdown_all_closed_fence_rejects_post_shutdown_activate_pen() {
    ensure_crypto_provider();
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<PenEndpointConfig>();

    let mgr = Arc::new(PenEndpointManager::new());
    let pen_a = [0xC1u8; 32];
    let pen_b = [0xC2u8; 32];
    let make_cfg = |pen_id: PenId, seed: u8| {
        let mut cfg = PenEndpointConfig::new(pen_id, [seed; 32], Vec::new());
        cfg.allow_relay_disabled = true;
        cfg.https_probes = false;
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        cfg
    };

    let ep_a = mgr
        .activate_pen(make_cfg(pen_a, 1))
        .await
        .expect("activate A");
    assert_eq!(mgr.active_pen_ids(), vec![pen_a]);

    // Pause an in-flight activation for pen_b, then trigger shutdown_all concurrently.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let mgr_bg = Arc::clone(&mgr);
    let act_b = tokio::spawn(async move {
        mgr_bg
            .activate_pen_paused(make_cfg(pen_b, 2), entered_tx, release_rx)
            .await
    });
    entered_rx.await.expect("pen_b entered paused window");

    let mgr_shut = Arc::clone(&mgr);
    let shut_task = tokio::spawn(async move {
        mgr_shut.shutdown_all().await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = release_tx.send(());

    let act_b_res = act_b.await.expect("join act_b");
    shut_task.await.expect("join shutdown_all");

    assert!(
        matches!(act_b_res, Err(NetError::Closed)),
        "in-flight activation resumed after shutdown_all must fail closed with NetError::Closed, got {act_b_res:?}"
    );
    assert!(ep_a.endpoint().is_closed());
    assert!(mgr.active_pen_ids().is_empty());

    // Any fresh post-shutdown activation must also be rejected with NetError::Closed.
    let post_err = mgr
        .activate_pen(make_cfg([0xC3u8; 32], 3))
        .await
        .expect_err("post-shutdown activate_pen must return NetError::Closed");
    assert!(matches!(post_err, NetError::Closed), "got {post_err:?}");
    assert!(mgr.active_pen_ids().is_empty());
}

#[tokio::test]
async fn alpn_stream_udp_to_tcp_transition_does_not_fail_with_0rtt_transport_param_mismatch() {
    use crate::ALPN_STREAM;
    use crate::stream::{
        connect_stream_direct, connect_stream_udp_direct, server_stream_transport_config,
    };

    ensure_crypto_provider();

    let pen_id = [0xD1; 32];
    let mut host_cfg = PenEndpointConfig::new(pen_id, [0xD2; 32], Vec::new());
    host_cfg.allow_relay_disabled = true;
    host_cfg.https_probes = false;
    host_cfg.alpns = vec![ALPN_STREAM.to_vec()];
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let mut client_cfg = PenEndpointConfig::new(pen_id, [0xD3; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.https_probes = false;
    client_cfg.alpns = Vec::new();
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let host_ep = ManagedPenEndpoint::bind(host_cfg)
        .await
        .expect("bind host endpoint");
    let client_ep = ManagedPenEndpoint::bind(client_cfg)
        .await
        .expect("bind persistent client endpoint");

    let udp_server_cfg = Arc::new(
        host_ep
            .endpoint()
            .create_server_config_builder(vec![ALPN_STREAM.to_vec()])
            .set_transport_config(server_stream_transport_config(false, true))
            .build(),
    );
    let tcp_only_server_cfg = Arc::new(
        host_ep
            .endpoint()
            .create_server_config_builder(vec![ALPN_STREAM.to_vec()])
            .set_transport_config(server_stream_transport_config(false, false))
            .build(),
    );

    let host_addr = host_ep
        .local_addr()
        .to_iroh_addr()
        .expect("host iroh addr");

    let server_ep = Arc::clone(&host_ep);
    let server_task = tokio::spawn(async move {
        // Phase 1: host advertises UDP-capable ALPN_STREAM (max_datagram_frame_size > 0).
        let incoming1 = server_ep
            .endpoint()
            .accept()
            .await
            .expect("phase 1 incoming");
        let conn1 = incoming1
            .accept_with(udp_server_cfg)
            .expect("phase 1 accept_with")
            .await
            .expect("phase 1 server handshake");
        let (mut send1, mut recv1) = conn1.accept_bi().await.expect("phase 1 accept_bi");
        let req1 = recv1.read_to_end(64).await.expect("phase 1 read");
        assert_eq!(req1, b"phase1-udp");
        send1.write_all(b"ack-udp").await.expect("phase 1 write");
        send1.finish().expect("phase 1 finish");
        let _ = conn1.closed().await;

        // Phase 2: host removes its last UDP listener and switches ALPN_STREAM to TCP-only
        // (datagram_receive_buffer_size(None), omitting max_datagram_frame_size).
        let incoming2 = server_ep
            .endpoint()
            .accept()
            .await
            .expect("phase 2 incoming");
        let conn2 = incoming2
            .accept_with(tcp_only_server_cfg)
            .expect("phase 2 accept_with")
            .await
            .expect("phase 2 server handshake");
        let (mut send2, mut recv2) = conn2.accept_bi().await.expect("phase 2 accept_bi");
        let req2 = recv2.read_to_end(64).await.expect("phase 2 read");
        assert_eq!(req2, b"phase2-tcp");
        send2.write_all(b"ack-tcp").await.expect("phase 2 write");
        send2.finish().expect("phase 2 finish");
        let _ = conn2.closed().await;
    });

    // Phase 1 client connect: UDP-capable ALPN_STREAM on the persistent ManagedPenEndpoint.
    let (conn1, _guard1) =
        connect_stream_udp_direct(client_ep.endpoint(), host_addr.clone(), Duration::from_secs(5))
            .await
            .expect("phase 1 UDP ALPN_STREAM connect must succeed");
    assert!(
        conn1.max_datagram_size().is_some(),
        "phase 1 UDP server config must advertise datagram support"
    );
    {
        let (mut send1, mut recv1) = conn1.open_bi().await.expect("phase 1 open_bi");
        send1.write_all(b"phase1-udp").await.expect("phase 1 write");
        send1.finish().expect("phase 1 finish");
        let resp1 = recv1.read_to_end(64).await.expect("phase 1 read");
        assert_eq!(resp1, b"ack-udp");
    }
    conn1.close(0u32.into(), b"phase1-done");

    // Phase 2 client connect: same persistent ManagedPenEndpoint connects to the same peer on
    // ALPN_STREAM after the host transitions to TCP-only (datagram_receive_buffer_size(None)).
    // Without `.max_tls_tickets(0)`, iroh caches a TLS 1.3 0-RTT ticket remembering
    // `max_datagram_frame_size > 0` and noq-proto aborts with
    // `0-RTT accepted with incompatible transport parameters`.
    let (conn2, _guard2) =
        connect_stream_direct(client_ep.endpoint(), host_addr, Duration::from_secs(5))
            .await
            .expect("phase 2 TCP-only ALPN_STREAM connect must succeed after UDP->TCP transition");
    assert!(
        conn2.max_datagram_size().is_none(),
        "phase 2 TCP-only server config must preserve datagram_receive_buffer_size(None)"
    );
    {
        let (mut send2, mut recv2) = conn2.open_bi().await.expect("phase 2 open_bi");
        send2.write_all(b"phase2-tcp").await.expect("phase 2 write");
        send2.finish().expect("phase 2 finish");
        let resp2 = recv2.read_to_end(64).await.expect("phase 2 read");
        assert_eq!(resp2, b"ack-tcp");
    }
    conn2.close(0u32.into(), b"phase2-done");

    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timed out")
        .expect("server task join");

    client_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn t50_managed_endpoint_rejects_invalid_proxy_url_without_leaking_credentials() {
    ensure_crypto_provider();
    let relay = Url::parse("https://relay.example.invalid:443").unwrap();

    for bad_proxy in [
        "socks5://alice:supersecret@127.0.0.1:1080",
        "http://alice:supersecret@proxy.example.invalid:8080",
        "https://alice:supersecret@proxy.example.invalid:8443/?q=1",
        "ftp://alice:supersecret@proxy.example.invalid:21",
    ] {
        let mut cfg = PenEndpointConfig::new([0x50; 32], [0x51; 32], vec![relay.clone()]);
        cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        cfg.proxy_url = Some(Url::parse(bad_proxy).unwrap());

        let err = ManagedPenEndpoint::bind(cfg)
            .await
            .expect_err(&format!("invalid proxy {bad_proxy} must fail closed"));
        assert!(
            matches!(err, NetError::RelayPolicy(_)),
            "expected NetError::RelayPolicy for {bad_proxy}, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            !msg.contains("alice") && !msg.contains("supersecret"),
            "RelayPolicy error leaked credentials: {msg}"
        );
    }
}

#[tokio::test]
async fn t50_managed_endpoint_wires_proxy_url_to_iroh_and_bypasses_for_loopback_relays() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    ensure_crypto_provider();

    // 1. Capturing HTTP CONNECT proxy for non-loopback relay target.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<String>();
    let seen_tx = Arc::new(tokio::sync::Mutex::new(Some(seen_tx)));
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = proxy_listener.accept().await {
            let tx_slot = Arc::clone(&seen_tx);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some(tx) = tx_slot.lock().await.take() {
                        let _ = tx.send(head);
                    }
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    let mut cfg = PenEndpointConfig::new(
        [0x52; 32],
        [0x53; 32],
        vec![Url::parse("https://relay-proxy-test.example.invalid:443").unwrap()],
    );
    cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.relay_quic_port = None;
    cfg.proxy_url = Some(Url::parse(&format!("http://{proxy_addr}")).unwrap());

    let ep = ManagedPenEndpoint::bind(cfg)
        .await
        .expect("bind endpoint with corporate proxy");

    let first_req = tokio::time::timeout(Duration::from_secs(5), seen_rx)
        .await
        .expect("iroh endpoint must dial configured corporate proxy for non-loopback relay")
        .expect("proxy task delivered captured request");
    assert!(
        first_req.contains("CONNECT relay-proxy-test.example.invalid:443"),
        "expected HTTP CONNECT for relay host via iroh proxy_url, got: {first_req:?}"
    );
    ep.shutdown().await;
    proxy_task.abort();

    // 2. Loopback relay MUST bypass corporate proxy (zero hits on trap proxy).
    let trap_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_proxy_addr = trap_proxy.local_addr().unwrap();
    let trap_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let trap_hits_bg = Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        while trap_proxy.accept().await.is_ok() {
            trap_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let loopback_relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let loopback_relay_addr = loopback_relay.local_addr().unwrap();
    let relay_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let relay_hits_bg = Arc::clone(&relay_hits);
    let relay_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = loopback_relay.accept().await {
            relay_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let mut loopback_cfg = PenEndpointConfig::new(
        [0x54; 32],
        [0x55; 32],
        vec![Url::parse(&format!("http://{loopback_relay_addr}")).unwrap()],
    );
    loopback_cfg.allow_insecure_http = true;
    loopback_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    loopback_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    loopback_cfg.relay_quic_port = None;
    loopback_cfg.proxy_url = Some(Url::parse(&format!("http://{trap_proxy_addr}")).unwrap());

    let loopback_ep = ManagedPenEndpoint::bind(loopback_cfg)
        .await
        .expect("bind endpoint with loopback relay + proxy");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        trap_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "loopback relay MUST bypass corporate proxy"
    );
    loopback_ep.shutdown().await;
    trap_task.abort();
    relay_task.abort();
}

#[tokio::test]
async fn t50_preflight_https_tls_to_proxy_200_407_unknown_issuer_and_remote_http_creds_rejected() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    ensure_crypto_provider();

    // 1. Mock HTTPS relay serving `/ping` -> 200 OK with self-signed cert for `relay.example.invalid`.
    let relay_cert =
        rcgen::generate_simple_self_signed(vec!["relay.example.invalid".to_string()]).unwrap();
    let relay_cert_der = CertificateDer::from(relay_cert.cert.der().to_vec());
    let relay_key_der =
        rustls_pki_types::PrivateKeyDer::try_from(relay_cert.signing_key.serialize_der()).unwrap();
    let relay_tls_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![relay_cert_der.clone()], relay_key_der)
        .unwrap(),
    );
    let relay_acceptor = tokio_rustls::TlsAcceptor::from(relay_tls_cfg);
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_task = tokio::spawn(async move {
        while let Ok((stream, _)) = relay_listener.accept().await {
            let acceptor = relay_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let status = if req.uri().path() == "/ping" {
                            StatusCode::OK
                        } else {
                            StatusCode::NOT_FOUND
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    });
                    let _ = server_http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });

    // 2. Mock HTTPS TLS-to-proxy CONNECT server on `127.0.0.1:0` requiring Basic auth inside TLS.
    let proxy_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let proxy_cert_der = CertificateDer::from(proxy_cert.cert.der().to_vec());
    let proxy_key_der =
        rustls_pki_types::PrivateKeyDer::try_from(proxy_cert.signing_key.serialize_der()).unwrap();
    let proxy_tls_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![proxy_cert_der.clone()], proxy_key_der)
        .unwrap(),
    );
    let proxy_acceptor = tokio_rustls::TlsAcceptor::from(proxy_tls_cfg);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    // "corpuser:t50secret" base64 = "Y29ycHVzZXI6dDUwc2VjcmV0"
    let expected_auth = "Basic Y29ycHVzZXI6dDUwc2VjcmV0";
    let saw_valid_auth = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_valid_auth_bg = Arc::clone(&saw_valid_auth);

    let proxy_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = proxy_listener.accept().await {
            let acceptor = proxy_acceptor.clone();
            let saw_auth = Arc::clone(&saw_valid_auth_bg);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&req_buf);
                let has_expected_auth = head.lines().any(|line| {
                    line.to_ascii_lowercase().starts_with("proxy-authorization:")
                        && line.contains(expected_auth)
                });
                if !has_expected_auth {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                    return;
                }
                saw_auth.store(true, std::sync::atomic::Ordering::SeqCst);
                let Ok(mut upstream) = tokio::net::TcpStream::connect(relay_addr).await else {
                    return;
                };
                let _ = tls
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
            });
        }
    });

    let remote_relay = Url::parse("https://relay.example.invalid:443").unwrap();
    let valid_https_proxy =
        Url::parse(&format!("https://corpuser:t50secret@{proxy_addr}")).unwrap();
    let wrong_creds_https_proxy =
        Url::parse(&format!("https://corpuser:wrongpass@{proxy_addr}")).unwrap();

    // Case A: Untrusted outer proxy CA -> TlsUnknownIssuer (without leaking creds).
    let err_untrusted = preflight_relay_ping(
        &remote_relay,
        Some(&valid_https_proxy),
        &CaRootMode::Embedded {
            extra_roots: Vec::new(),
        },
        Duration::from_secs(5),
    )
    .await
    .expect_err("untrusted https proxy cert must return TlsUnknownIssuer");
    assert!(
        matches!(err_untrusted, PreflightError::TlsUnknownIssuer { .. }),
        "expected TlsUnknownIssuer, got {err_untrusted:?}"
    );
    assert!(
        !err_untrusted.to_string().contains("corpuser")
            && !err_untrusted.to_string().contains("t50secret"),
        "TlsUnknownIssuer leaked credentials: {err_untrusted}"
    );

    // Case B: Trusted outer proxy CA + wrong credentials -> 407 ProxyAuthRequired (inside TLS).
    let err_407 = preflight_relay_ping(
        &remote_relay,
        Some(&wrong_creds_https_proxy),
        &CaRootMode::CustomRootsOnly(vec![proxy_cert_der.clone(), relay_cert_der.clone()]),
        Duration::from_secs(5),
    )
    .await
    .expect_err("wrong creds must return 407");
    assert!(
        matches!(err_407, PreflightError::ProxyAuthRequired { .. }),
        "expected ProxyAuthRequired, got {err_407:?}"
    );
    assert!(
        !err_407.to_string().contains("corpuser") && !err_407.to_string().contains("wrongpass"),
        "407 error leaked credentials: {err_407}"
    );

    // Case C: Trusted outer proxy CA + trusted inner relay CA + valid creds -> 200 OK, via_proxy == true!
    let report = preflight_relay_ping(
        &remote_relay,
        Some(&valid_https_proxy),
        &CaRootMode::CustomRootsOnly(vec![proxy_cert_der, relay_cert_der]),
        Duration::from_secs(5),
    )
    .await
    .expect("TLS-to-proxy https:// preflight must succeed");
    assert_eq!(report.status, 200);
    assert!(report.via_proxy);
    assert!(
        saw_valid_auth.load(std::sync::atomic::Ordering::SeqCst),
        "https:// proxy must have received Basic Proxy-Authorization strictly inside TLS"
    );

    // Case D: Remote plaintext http:// proxy with credentials -> rejected before TCP dial!
    let remote_http_creds =
        Url::parse("http://corpuser:t50secret@proxy.example.invalid:8080").unwrap();
    let err_remote_http = preflight_relay_ping(
        &remote_relay,
        Some(&remote_http_creds),
        &CaRootMode::Embedded {
            extra_roots: Vec::new(),
        },
        Duration::from_secs(2),
    )
    .await
    .expect_err("remote http:// proxy with credentials must be rejected");
    assert!(
        matches!(err_remote_http, PreflightError::InvalidUrl(_)),
        "expected InvalidUrl, got {err_remote_http:?}"
    );
    assert!(
        !err_remote_http.to_string().contains("corpuser")
            && !err_remote_http.to_string().contains("t50secret"),
        "error leaked credentials: {err_remote_http}"
    );

    proxy_task.abort();
    relay_task.abort();
}
