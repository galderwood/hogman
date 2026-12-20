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
fn pen_endpoint_config_debug_masks_secrets_and_proxy_credentials() {
    let mut cfg = PenEndpointConfig::new(
        [1u8; 32],
        [0xAA; 32],
        vec![Url::parse("https://relay-1.example.com").unwrap()],
    );
    cfg.proxy_url = Some(Url::parse("http://hogman:deadbeefsecret@127.0.0.1:41234").unwrap());
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("deadbeefsecret"));
    assert!(!dbg.contains("170, 170"));
    assert!(dbg.contains("<redacted>"));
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

    for proxy_raw in [
        format!("https://user:secret@{trap_addr}"),
        format!("socks5://user:secret@{trap_addr}"),
        format!("socks5h://user:secret@{trap_addr}"),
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
            .expect_err("HTTPS/SOCKS proxy preflight must fail closed");
            assert!(
                matches!(err, PreflightError::InvalidUrl(_)),
                "expected InvalidUrl for {proxy_raw}, got {err:?}"
            );
            assert!(
                !err.to_string().contains("secret"),
                "preflight error leaked proxy password: {err}"
            );
        }
    }

    // Give the background listener a brief moment to prove zero TCP connections arrived.
    tokio::time::sleep(Duration::from_millis(25)).await;
    accept_task.abort();
    assert!(
        !connected.load(std::sync::atomic::Ordering::SeqCst),
        "preflight MUST NEVER connect to or send Proxy-Authorization to an https:// or socks*:// proxy"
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
