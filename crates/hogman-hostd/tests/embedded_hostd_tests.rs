//! End-to-end and adversarial regression tests for embedded `hogman-hostd` mode:
//! - G1: In-process `tokio::io::duplex` self-dial through full single-SAN TLS 1.3 +
//!   RFC 9113 Triple-Lock + `AclController` + `Set-Cookie` guard + header sanitization.
//! - G2 / G5: `HostdServer::start_embedded` sharing a live `ManagedPenEndpoint` with
//!   ALPN hot-swap, zero `SIGHUP`/`pid_file`/`registry_watch`, and leaving the shared
//!   endpoint alive when embedded hosting stops or fails closed.
//! - G4: Dynamic cross-pen loopback pivot refusal for both `HttpProxyServer` and
//!   `GameHostServer` (`forbidden_self_ports` updated live after share registration)
//!   plus Unix `<state_dir>` guard.
//! - G6: Single-writer `replace_verified_authority_state`, `on_external_authority_entries`
//!   forwarding, and immediate `fail_closed_unverified_state`.
//! - G7: Global inbound connection cap, HTTP/2 `max_concurrent_streams` wiring,
//!   `peer_semaphores` idle pruning, and dedicated bounded inbound Tokio runtime.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hogman_acme::build_certified_key;
use hogman_dag::{
    ALPN_GAME, ALPN_WEB, AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot,
    Ed25519PublicKey, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GroupId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SelfRevokeDeviceOp, SigAlg, SignedLogEntry,
    UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
};
use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, AclController};
use hogman_hostd::config::{
    GameProtocol, HostdConfig, SetCookieGuardMode, ShareConfig, ShareScope, UpstreamTarget,
    is_denied_game_port,
};
use hogman_hostd::game_host::{GameHostServer, send_game_bind_control};
use hogman_hostd::http_proxy::{
    HttpProxyConfig, HttpProxyServer, ShareCertResolver, WebStreamPreamble, loopback_http_url,
};
use hogman_hostd::sidecar::{CaBundleConfig, UnixPeerCredPolicy, UnixSocketAccessMode};
use hogman_hostd::ssrf::{DialGuard, IdentityHeaderConfig, UpstreamPolicy};
use hogman_hostd::{EmbeddedHostdOptions, HostdError, HostdServer};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::{PeerConnection, PenTransport};
use http::header::{self, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const PEN_APEX: &str = "pens.example";

struct EmbeddedTestPen {
    group_id: GroupId,
    owner_sk: Ed25519SecretKey,
    host_sk: Ed25519SecretKey,
    host_pk: Ed25519PublicKey,
    peer_sk: Ed25519SecretKey,
    peer_pk: Ed25519PublicKey,
    peer2_sk: Ed25519SecretKey,
    peer2_pk: Ed25519PublicKey,
    state: AuthorityState,
}

impl EmbeddedTestPen {
    fn new() -> Self {
        hogman_net::ensure_crypto_provider();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();

        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let host_kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kp.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &gmk,
            &group_id,
            1,
            1,
            1,
            &owner_pk,
            &DirectorySnapshot::default(),
        )
        .unwrap();

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek,
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: host_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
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

        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let peer_sk = Ed25519SecretKey::generate().unwrap();
        let peer_pk = peer_sk.public_key();
        let peer2_sk = Ed25519SecretKey::generate().unwrap();
        let peer2_pk = peer2_sk.public_key();

        for sk in [&peer_sk, &peer2_sk] {
            let pk = sk.public_key();
            let kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
            let ek = kp.public_key().unwrap();
            let pop = sign_device_pop(sk, &group_id, &ek).unwrap();
            let wrap = wrap_gmk(&gmk, &ek, &group_id, 1, 1, &pk).unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: owner_pk,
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
            .sign(&owner_sk)
            .unwrap();
            state.apply_entry(entry, None).unwrap();
        }

        Self {
            group_id,
            owner_sk,
            host_sk,
            host_pk,
            peer_sk,
            peer_pk,
            peer2_sk,
            peer2_pk,
            state,
        }
    }

    fn sign_self_revoke(&self, state: &AuthorityState, sk: &Ed25519SecretKey) -> SignedLogEntry {
        let pk = sk.public_key();
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp { device_pubkey: pk }),
        }
        .sign(sk)
        .unwrap()
    }

    fn pinned_acl(&self) -> Arc<AclController> {
        AclController::with_pin_and_persistence(
            self.state.clone(),
            self.host_pk,
            Some(self.host_sk.clone()),
            self.state.genesis_hash(),
            self.state.genesis_pk_owner(),
            self.state.owner_epoch(),
            None,
        )
        .unwrap()
    }

    fn hostd_config(&self, shares: Vec<ShareConfig>) -> HostdConfig {
        HostdConfig {
            group_id: self.group_id,
            pen_apex: PEN_APEX.to_owned(),
            host_secret_key_hex: hex::encode(self.host_sk.as_bytes()),
            host_secret_key_file: None,
            pinned_genesis_hash: Some(self.state.genesis_hash()),
            pinned_pk_owner: Some(self.owner_sk.public_key()),
            min_owner_epoch: self.state.owner_epoch(),
            allowed_relay_urls: Vec::new(),
            allow_relay_disabled: true,
            allow_insecure_http: true,
            bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            authority_log_path: None,
            acme_storage_dir: None,
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            registry_watch: None,
            ca_bundle: CaBundleConfig::default(),
            sealed_sidecar: false,
            upstream_policy: UpstreamPolicy::default(),
            shares,
            config_path: None,
            shares_file: None,
            streams_file: None,
            pid_file: None,
            cert_status_file: None,
            max_streams_per_peer: 16,
            max_requests_per_share: 16,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 5_000,
        }
    }
}

fn generate_single_san_cert(fqdn: &str) -> (Arc<CertifiedKey>, CertificateDer<'static>) {
    let cert_key = rcgen::generate_simple_self_signed(vec![fqdn.to_owned()]).unwrap();
    let cert_pem = cert_key.cert.pem();
    let key_pem = cert_key.signing_key.serialize_pem();
    let certified = build_certified_key(&cert_pem, &key_pem).unwrap();
    let cert_der = cert_key.cert.der().clone();
    (certified, cert_der)
}

fn client_tls_connector(cert_der: CertificateDer<'static>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn spawn_counting_http_backend(
    hits: Arc<AtomicUsize>,
    seen_hogman_hdr: Option<Arc<Mutex<Option<String>>>>,
) -> (SocketAddr, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = task_cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((tcp, _)) = accepted else { break };
            let hits = Arc::clone(&hits);
            let seen_hdr = seen_hogman_hdr.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let seen_hdr = seen_hdr.clone();
                    async move {
                        hits.fetch_add(1, Ordering::AcqRel);
                        if let Some(slot) = seen_hdr {
                            let val = req
                                .headers()
                                .get("x-hogman-peer-id")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            *slot.lock().await = val;
                        }
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(
                                    header::STRICT_TRANSPORT_SECURITY,
                                    "max-age=31536000; includeSubDomains; preload",
                                )
                                .body(Full::new(bytes::Bytes::from_static(b"backend-ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    (addr, cancel)
}

async fn send_duplex_http1_request(
    mut client_side: tokio::io::DuplexStream,
    fqdn: &str,
    cert_der: CertificateDer<'static>,
    gossip_cbor: Vec<Vec<u8>>,
    spoof_hogman_hdr: bool,
) -> std::result::Result<(StatusCode, http::HeaderMap, String), String> {
    let mut preamble = WebStreamPreamble::new(fqdn);
    preamble.gossip_entries_cbor = gossip_cbor;
    preamble
        .write_to(&mut client_side)
        .await
        .map_err(|e| format!("preamble write: {e}"))?;
    client_side
        .flush()
        .await
        .map_err(|e| format!("preamble flush: {e}"))?;

    let connector = client_tls_connector(cert_der);
    let server_name = ServerName::try_from(fqdn.to_owned()).unwrap();
    let tls_stream = connector
        .connect(server_name, client_side)
        .await
        .map_err(|e| format!("tls connect: {e}"))?;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .map_err(|e| format!("h1 handshake: {e}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_builder = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, fqdn);
    if spoof_hogman_hdr {
        req_builder = req_builder
            .header(
                HeaderName::from_static("x-hogman-peer-id"),
                HeaderValue::from_static("spoofed-attacker"),
            )
            .header(
                HeaderName::from_static("x-hogman-handle"),
                HeaderValue::from_static("spoofed-root"),
            )
            .header(
                HeaderName::from_static("x-hogman-member-id"),
                HeaderValue::from_static("deadbeefdeadbeefdeadbeefdeadbeef"),
            );
    }
    let req = req_builder.body(Empty::<bytes::Bytes>::new()).unwrap();
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("send_request: {e}"))?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("read body: {e}"))?
        .to_bytes();
    conn_task.abort();
    Ok((status, headers, String::from_utf8_lossy(&body).into_owned()))
}

#[tokio::test]
async fn g4_dynamic_cross_pen_loopback_pivot_refused_for_http_and_unix_shares() {
    let pen = EmbeddedTestPen::new();
    let acl = pen.pinned_acl();
    let fqdn = "pivot--pena.pens.example";

    let hits = Arc::new(AtomicUsize::new(0));
    let (backend_addr, backend_cancel) = spawn_counting_http_backend(Arc::clone(&hits), None).await;
    let pivot_port = backend_addr.port();

    let base = std::env::temp_dir().join(format!("hogman-g4-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let state_dir = base.join("state");
    let app_dir = base.join("app");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&app_dir).unwrap();

    let dial_guard = DialGuard::new().with_forbidden_unix_prefixes(vec![state_dir.clone()]);
    let cert_resolver = ShareCertResolver::new();
    let (certified, cert_der) = generate_single_san_cert(fqdn);
    cert_resolver.insert_cert(fqdn, certified);

    let proxy = HttpProxyServer::new(
        Arc::clone(&acl),
        Arc::clone(&cert_resolver),
        HttpProxyConfig {
            dial_guard: dial_guard.clone(),
            ..HttpProxyConfig::default()
        },
        RootCertStore::empty(),
    )
    .unwrap();

    // 1. Register Web share targeting 127.0.0.1:<pivot_port> BEFORE adding pivot_port to DialGuard.
    proxy
        .register_share(&ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(backend_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // Before pivot_port is added to forbidden_self_ports, request reaches backend (200 OK).
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let p = Arc::clone(&proxy);
        let peer_pk = pen.peer_pk;
        let srv_task = tokio::spawn(async move {
            p.handle_duplex_web_stream(peer_pk, server_s, CancellationToken::new())
                .await
        });
        let (status, _hdrs, body) =
            send_duplex_http1_request(client_s, fqdn, cert_der.clone(), Vec::new(), false)
                .await
                .expect("initial request before dynamic port ban must succeed");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "backend-ok");
        assert_eq!(hits.load(Ordering::Acquire), 1);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    // 2. Dynamically add pivot_port to dial_guard (simulating Pen B BlindConnectProxy binding it).
    dial_guard.add_forbidden_port(pivot_port);

    // Subsequent HTTP request MUST be refused with 403 SSRF and NEVER hit the listener!
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let p = Arc::clone(&proxy);
        let peer_pk = pen.peer_pk;
        let srv_task = tokio::spawn(async move {
            p.handle_duplex_web_stream(peer_pk, server_s, CancellationToken::new())
                .await
        });
        let (status, _hdrs, body) =
            send_duplex_http1_request(client_s, fqdn, cert_der.clone(), Vec::new(), false)
                .await
                .expect("proxy must return structured 403 SSRF response");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            body.contains("SSRF"),
            "expected SSRF refusal body, got {body:?}"
        );
        assert_eq!(
            hits.load(Ordering::Acquire),
            1,
            "dynamically forbidden loopback port MUST never be dialed"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    // 3. UnixSocket target inside <state_dir>/daemon.sock rejected at registration AND
    //    a symlink created AFTER registration pointing into <state_dir> rejected at dial time!
    let sock_fqdn = "sock--pena.pens.example";
    let (sock_cert, _sock_cert_der) = generate_single_san_cert(sock_fqdn);
    cert_resolver.insert_cert(sock_fqdn, sock_cert);

    assert!(matches!(
        proxy.register_share(&ShareConfig {
            fqdn: sock_fqdn.to_owned(),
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
        }),
        Err(HostdError::Ssrf(_))
    ));

    #[cfg(unix)]
    {
        let swapped_sock = app_dir.join("later-swapped.sock");
        proxy
            .register_share(&ShareConfig {
                fqdn: sock_fqdn.to_owned(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::UnixSocket {
                    path: swapped_sock.clone(),
                    upstream_host: None,
                    access_mode: UnixSocketAccessMode::PrivateOwnerOnly,
                    peer_cred_policy: UnixPeerCredPolicy::sealed_default(),
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: true,
            })
            .expect("non-state Unix path registers cleanly before symlink swap");

        // Plant a symlink pointing into <state_dir>/daemon.sock AFTER share registration.
        std::os::unix::fs::symlink(state_dir.join("daemon.sock"), &swapped_sock).unwrap();

        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let p = Arc::clone(&proxy);
        let peer_pk = pen.peer_pk;
        let srv_task = tokio::spawn(async move {
            p.handle_duplex_web_stream(peer_pk, server_s, CancellationToken::new())
                .await
        });
        let (status, _hdrs, body) =
            send_duplex_http1_request(client_s, sock_fqdn, _sock_cert_der, Vec::new(), false)
                .await
                .expect("dial-time Unix prefix guard must return 403 SSRF");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("SSRF"), "got {body:?}");
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    backend_cancel.cancel();
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn g4_dynamic_cross_pen_loopback_pivot_refused_for_game_host_tcp() {
    let pen = EmbeddedTestPen::new();
    let acl = pen.pinned_acl();
    let game_fqdn = "mc--pena.pens.example";

    // Bind a local loopback TCP listener on a valid non-D92 unprivileged game port.
    let mut held_listeners = Vec::new();
    let tcp_listener = loop {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        if !is_denied_game_port(port) {
            break l;
        }
        held_listeners.push(l);
    };
    drop(held_listeners);
    let game_target = tcp_listener.local_addr().unwrap();
    let pivot_port = game_target.port();

    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let cancel_tcp = CancellationToken::new();
    let tcp_cancel_task = cancel_tcp.clone();
    let accepted_clone = Arc::clone(&accepted_conns);
    tokio::spawn(async move {
        loop {
            let res = tokio::select! {
                biased;
                _ = tcp_cancel_task.cancelled() => break,
                r = tcp_listener.accept() => r,
            };
            let Ok((mut sock, _)) = res else { break };
            accepted_clone.fetch_add(1, Ordering::AcqRel);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let dial_guard = DialGuard::new();
    let game_host = GameHostServer::new_with_dial_guard(
        Arc::clone(&acl),
        UpstreamPolicy::default(),
        dial_guard.clone(),
    );

    // Register game share BEFORE pivot_port is added to forbidden_self_ports.
    game_host
        .register_share(&ShareConfig {
            fqdn: game_fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Game {
                protocol: GameProtocol::Tcp,
                target: game_target,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // Bind loopback server & client ManagedPenEndpoints.
    let mut srv_ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.host_sk.as_bytes(),
        Vec::new(),
    );
    srv_ep_cfg.allow_relay_disabled = true;
    srv_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    srv_ep_cfg.alpns = vec![ALPN_GAME.to_vec()];
    let srv_ep = ManagedPenEndpoint::bind(srv_ep_cfg).await.unwrap();

    let mut cli_ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.peer_sk.as_bytes(),
        Vec::new(),
    );
    cli_ep_cfg.allow_relay_disabled = true;
    cli_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    cli_ep_cfg.alpns = vec![ALPN_GAME.to_vec()];
    let cli_ep = ManagedPenEndpoint::bind(cli_ep_cfg).await.unwrap();

    // Part A: Dynamically forbid pivot_port BEFORE connection -> run_game_bridge refuses with Ssrf!
    dial_guard.add_forbidden_port(pivot_port);
    {
        let srv_ep_c = Arc::clone(&srv_ep);
        let gh = Arc::clone(&game_host);
        let srv_task = tokio::spawn(async move {
            let conn = srv_ep_c.accept().await.unwrap().unwrap();
            gh.handle_connection(conn).await
        });

        let cli_conn = cli_ep
            .connect(srv_ep.local_addr(), ALPN_GAME)
            .await
            .unwrap();
        let bind_err = send_game_bind_control(&cli_conn, game_fqdn)
            .await
            .expect_err("bind must fail closed when game target loopback port is forbidden");
        let _ = bind_err;
        let srv_res = tokio::time::timeout(Duration::from_secs(5), srv_task)
            .await
            .expect("game host task must finish")
            .unwrap();
        assert!(
            matches!(srv_res, Err(HostdError::Ssrf(_))),
            "expected HostdError::Ssrf when game loopback port is dynamically forbidden, got {srv_res:?}"
        );
        assert_eq!(
            accepted_conns.load(Ordering::Acquire),
            0,
            "forbidden loopback TCP port must never be dialed by GameHostServer"
        );
        cli_conn.close(0, b"done");
    }

    // Part B: Mid-session dynamic pivot: connect while allowed, prove TCP works, THEN forbid
    // pivot_port dynamically and verify the next TCP stream on the SAME connection is refused!
    dial_guard.remove_forbidden_port(pivot_port);
    {
        let srv_ep_c = Arc::clone(&srv_ep);
        let gh = Arc::clone(&game_host);
        let srv_task = tokio::spawn(async move {
            let conn = srv_ep_c.accept().await.unwrap().unwrap();
            gh.handle_connection(conn).await
        });

        let cli_conn = cli_ep
            .connect(srv_ep.local_addr(), ALPN_GAME)
            .await
            .unwrap();
        send_game_bind_control(&cli_conn, game_fqdn).await.unwrap();

        // First TCP stream succeeds while allowed.
        let (mut s1, mut r1) = cli_conn.open_bi().await.unwrap();
        s1.write_all(b"ping").await.unwrap();
        s1.finish().unwrap();
        let mut echo = [0u8; 4];
        r1.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        assert_eq!(accepted_conns.load(Ordering::Acquire), 1);

        // Dynamically forbid pivot_port while the game connection is open.
        dial_guard.add_forbidden_port(pivot_port);

        // Second TCP stream MUST be reset/refused before TcpStream::connect!
        let (mut s2, mut r2) = cli_conn.open_bi().await.unwrap();
        let _ = s2.write_all(b"pivot").await;
        let _ = s2.finish();
        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_secs(2), r2.read(&mut buf))
            .await
            .expect("refused TCP stream must not hang");
        assert!(
            !matches!(read_res, Ok(n) if n > 0),
            "dynamically forbidden game TCP stream must not receive backend bytes, got {read_res:?}"
        );
        assert_eq!(
            accepted_conns.load(Ordering::Acquire),
            1,
            "bridge_tcp_streams must not connect after port enters forbidden_self_ports"
        );

        cli_conn.close(0, b"done");
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    cancel_tcp.cancel();
    cli_ep.shutdown().await;
    srv_ep.shutdown().await;
}

#[tokio::test]
async fn g1_g2_g6_g7_embedded_hostd_end_to_end_self_dial_fail_closed_and_keep_endpoint_alive() {
    let pen = EmbeddedTestPen::new();
    let fqdn = "app--embedpen.pens.example";

    let hits = Arc::new(AtomicUsize::new(0));
    let seen_hogman_hdr = Arc::new(Mutex::new(None));
    let (backend_addr, backend_cancel) =
        spawn_counting_http_backend(Arc::clone(&hits), Some(Arc::clone(&seen_hogman_hdr))).await;

    // 1. Bind shared ManagedPenEndpoint with alpns = [] (client-only initial state).
    let mut ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.host_sk.as_bytes(),
        Vec::new(),
    );
    ep_cfg.allow_relay_disabled = true;
    ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    ep_cfg.alpns = Vec::new();
    let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();
    assert!(endpoint.alpns().is_empty());

    // 2. Build a dedicated bounded 2-thread Tokio runtime for inbound hosting isolation.
    let inbound_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("test-embedded-inbound")
        .enable_all()
        .build()
        .unwrap();

    let cert_resolver = ShareCertResolver::new();
    let (certified, cert_der) = generate_single_san_cert(fqdn);
    cert_resolver.insert_cert(fqdn, certified);

    let captured_external_entries: Arc<std::sync::Mutex<Vec<SignedLogEntry>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_external_entries);

    let dial_guard = DialGuard::new();
    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&endpoint));
    opts.dial_guard = dial_guard.clone();
    opts.inbound_runtime = Some(inbound_rt.handle().clone());
    opts.max_inbound_connections = 1;
    opts.max_h2_concurrent_streams = 64;
    opts.on_external_authority_entries = Some(Arc::new(move |entries| {
        captured_clone.lock().unwrap().extend(entries);
    }));

    // 3. Start embedded HostdServer and verify ALPNs hot-swapped live on shared endpoint.
    let config = pen.hostd_config(Vec::new());
    let server = HostdServer::start_embedded(
        config.clone(),
        pen.state.clone(),
        Arc::clone(&cert_resolver),
        opts,
    )
    .await
    .expect("HostdServer::start_embedded must succeed");

    assert!(server.is_embedded());
    assert!(server.acl().authority_log_path().is_none());
    assert!(server.pid_file_path().is_none());
    assert_eq!(server.available_inbound_connection_permits(), 1);
    assert_eq!(server.http_proxy().max_h2_concurrent_streams(), 64);
    assert!(
        endpoint.alpns().is_empty(),
        "0 shares and 0 stream listeners must leave endpoint ALPNs empty"
    );

    // Atomically install share route via set_shares_from_configs -> enables hosting ALPNs.
    let share_count = server
        .set_shares_from_configs(vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(backend_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig { enabled: true },
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }])
        .unwrap();
    assert_eq!(share_count, 1);
    assert_eq!(
        endpoint.alpns(),
        vec![
            ALPN_WEB.to_vec(),
            ALPN_GAME.to_vec(),
            ALPN_REVOCATION_PUSH.to_vec(),
        ]
    );

    let run_cancel = CancellationToken::new();
    let run_server = Arc::clone(&server);
    let run_cancel_child = run_cancel.clone();
    let run_handle = tokio::spawn(async move { run_server.run(run_cancel_child).await });

    // 4. G1 Self-dial via tokio::io::duplex + WebStreamPreamble + TLS + HTTP/1.1:
    //    - Host self-dial (`handle_self_dial_web_stream`, unconditionally deriving local host_pk)
    //      gets 200 OK with hardened headers & authenticated host identity header.
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let srv_task = server.handle_self_dial_web_stream(server_s, CancellationToken::new());
        let (status, headers, body) =
            send_duplex_http1_request(client_s, fqdn, cert_der.clone(), Vec::new(), true)
                .await
                .expect("authorized self-dial must succeed");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "backend-ok");
        assert_eq!(headers.get("origin-agent-cluster").unwrap(), "?1");
        let hsts = headers
            .get(header::STRICT_TRANSPORT_SECURITY)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(hsts, "max-age=31536000");
        assert_eq!(
            seen_hogman_hdr.lock().await.as_deref(),
            Some(hex::encode(pen.host_pk.as_bytes()).as_str()),
            "spoofed x-hogman-peer-id must be stripped and replaced with verified local host peer ID"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
        assert_eq!(server.http_proxy().tracked_peer_semaphore_count(), 0);
    }

    //    - Unknown/unauthorized peer is refused immediately with HostdError::Forbidden.
    {
        let stranger_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let proxy = Arc::clone(server.http_proxy());
        let srv_task = server.inbound_runtime_handle().spawn(async move {
            proxy
                .handle_duplex_web_stream(stranger_pk, server_s, CancellationToken::new())
                .await
        });
        let client_res =
            send_duplex_http1_request(client_s, fqdn, cert_der.clone(), Vec::new(), false).await;
        assert!(client_res.is_err(), "unknown peer must be refused");
        let srv_res = tokio::time::timeout(Duration::from_secs(2), srv_task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(srv_res, Err(HostdError::Forbidden(_))));
    }

    //    - Peer gossip entry in WebStreamPreamble revoking peer2 is ingested AND forwarded
    //      to on_external_authority_entries, and peer2 is subsequently refused!
    let mut updated_state = pen.state.clone();
    let revoke_peer2 = pen.sign_self_revoke(&updated_state, &pen.peer2_sk);
    let revoke_peer2_cbor = revoke_peer2.to_canonical_cbor().unwrap();
    updated_state
        .apply_entry(revoke_peer2.clone(), None)
        .unwrap();
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let srv_task = server.handle_self_dial_web_stream(server_s, CancellationToken::new());
        let (status, _hdrs, _body) = send_duplex_http1_request(
            client_s,
            fqdn,
            cert_der.clone(),
            vec![revoke_peer2_cbor],
            false,
        )
        .await
        .expect("authorized self-dial carrying valid gossip must succeed");
        assert_eq!(status, StatusCode::OK);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
        assert_eq!(captured_external_entries.lock().unwrap().len(), 1);
        assert_eq!(
            captured_external_entries.lock().unwrap()[0].body.seq,
            revoke_peer2.body.seq
        );

        // peer2 is now revoked and refused!
        let (client_s2, server_s2) = tokio::io::duplex(64 * 1024);
        let proxy2 = Arc::clone(server.http_proxy());
        let peer2_pk = pen.peer2_pk;
        let srv_task2 = server.inbound_runtime_handle().spawn(async move {
            proxy2
                .handle_duplex_web_stream(peer2_pk, server_s2, CancellationToken::new())
                .await
        });
        assert!(
            send_duplex_http1_request(client_s2, fqdn, cert_der.clone(), Vec::new(), false)
                .await
                .is_err()
        );
        let srv_res2 = tokio::time::timeout(Duration::from_secs(2), srv_task2)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(srv_res2, Err(HostdError::Forbidden(_))));
    }

    // 5. G7 Global inbound QUIC connection cap (max_inbound_connections = 1):
    //    Hold 1 live ALPN_WEB QUIC connection -> 2nd concurrent connection is refused!
    {
        let mut cli1_cfg = PenEndpointConfig::new(
            *pen.group_id.as_bytes(),
            *pen.peer_sk.as_bytes(),
            Vec::new(),
        );
        cli1_cfg.allow_relay_disabled = true;
        cli1_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        cli1_cfg.alpns = vec![ALPN_WEB.to_vec()];
        let cli1 = ManagedPenEndpoint::bind(cli1_cfg).await.unwrap();

        let mut cli2_cfg = PenEndpointConfig::new(
            *pen.group_id.as_bytes(),
            *pen.peer_sk.as_bytes(),
            Vec::new(),
        );
        cli2_cfg.allow_relay_disabled = true;
        cli2_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        cli2_cfg.alpns = vec![ALPN_WEB.to_vec()];
        let cli2 = ManagedPenEndpoint::bind(cli2_cfg).await.unwrap();

        let conn1 = cli1
            .connect(endpoint.local_addr(), ALPN_WEB)
            .await
            .expect("first inbound QUIC connection must succeed");
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.available_inbound_connection_permits() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("inbound connection permit should be consumed");

        // Second connection while cap (1) is exhausted must be refused by incoming.refuse().
        let conn2_res = tokio::time::timeout(
            Duration::from_secs(3),
            cli2.connect(endpoint.local_addr(), ALPN_WEB),
        )
        .await
        .expect("refused second connection must fail promptly");
        assert!(
            conn2_res.is_err(),
            "second inbound QUIC connection must be refused while max_inbound_connections=1 is held"
        );

        // Closing conn1 frees the permit cleanly.
        conn1.close(0, b"done");
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.available_inbound_connection_permits() != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("inbound connection permit must return once conn1 closes");

        cli1.shutdown().await;
        cli2.shutdown().await;
    }

    // 6. G6 replace_verified_authority_state revoking peer_pk: peer_pk is refused, host_pk works.
    let revoke_peer = pen.sign_self_revoke(&updated_state, &pen.peer_sk);
    updated_state.apply_entry(revoke_peer, None).unwrap();
    server
        .acl()
        .replace_verified_authority_state(updated_state.clone(), BTreeMap::new())
        .await
        .expect("replace_verified_authority_state must succeed");
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let proxy = Arc::clone(server.http_proxy());
        let peer_pk = pen.peer_pk;
        let srv_task = server.inbound_runtime_handle().spawn(async move {
            proxy
                .handle_duplex_web_stream(peer_pk, server_s, CancellationToken::new())
                .await
        });
        assert!(
            send_duplex_http1_request(client_s, fqdn, cert_der.clone(), Vec::new(), false)
                .await
                .is_err()
        );
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), srv_task)
                .await
                .unwrap()
                .unwrap(),
            Err(HostdError::Forbidden(_))
        ));
    }

    // 7. G6 fail_closed_unverified_state: clears in-memory certs, sets unverified_fail_closed
    //    (without setting self_revoked), refuses self-dial, exits run(), clears endpoint.alpns(),
    //    and keeps shared endpoint alive!
    server
        .acl()
        .fail_closed_unverified_state("test corrupt state");
    assert!(server.acl().is_unverified_fail_closed());
    assert!(!server.acl().is_self_revoked());
    assert!(server.http_proxy().cert_resolver().is_empty());
    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let srv_task = server.handle_self_dial_web_stream(server_s, CancellationToken::new());
        assert!(
            send_duplex_http1_request(client_s, fqdn, cert_der.clone(), Vec::new(), false)
                .await
                .is_err()
        );
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), srv_task)
                .await
                .unwrap()
                .unwrap(),
            Err(HostdError::Forbidden(_))
        ));
    }

    tokio::time::timeout(Duration::from_secs(5), run_handle)
        .await
        .expect("embedded run() must exit promptly after fail_closed_unverified_state")
        .unwrap()
        .unwrap();
    assert!(
        endpoint.alpns().is_empty(),
        "embedded run() exit must clear endpoint ALPNs"
    );
    assert!(
        !endpoint.endpoint().is_closed(),
        "shared ManagedPenEndpoint MUST remain alive after embedded host stops"
    );

    // 8. Re-start a fresh embedded HostdServer on the EXACT SAME surviving endpoint, serve a
    //    request, then stop via cancel -> verify ALPNs cleared and endpoint STILL stays alive!
    let cert_resolver_2 = ShareCertResolver::new();
    let (certified_2, cert_der_2) = generate_single_san_cert(fqdn);
    cert_resolver_2.insert_cert(fqdn, certified_2);

    let mut opts2 = EmbeddedHostdOptions::new(Arc::clone(&endpoint));
    opts2.dial_guard = dial_guard;
    opts2.inbound_runtime = Some(inbound_rt.handle().clone());

    let server2 =
        HostdServer::start_embedded(config, updated_state, Arc::clone(&cert_resolver_2), opts2)
            .await
            .expect("second embedded HostdServer must start on surviving shared endpoint");
    assert!(
        endpoint.alpns().is_empty(),
        "0 shares and 0 stream listeners must leave endpoint ALPNs empty on restart"
    );
    server2
        .set_shares_from_configs(vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(backend_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }])
        .unwrap();
    assert_eq!(
        endpoint.alpns(),
        vec![
            ALPN_WEB.to_vec(),
            ALPN_GAME.to_vec(),
            ALPN_REVOCATION_PUSH.to_vec(),
        ]
    );

    let cancel2 = CancellationToken::new();
    let srv2_run = Arc::clone(&server2);
    let cancel2_child = cancel2.clone();
    let run_handle2 = tokio::spawn(async move { srv2_run.run(cancel2_child).await });

    {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let srv_task = server2.handle_self_dial_web_stream(server_s, CancellationToken::new());
        let (status, _hdrs, body) =
            send_duplex_http1_request(client_s, fqdn, cert_der_2, Vec::new(), false)
                .await
                .expect("host self-dial on restarted embedded server must succeed");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "backend-ok");
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    cancel2.cancel();
    tokio::time::timeout(Duration::from_secs(5), run_handle2)
        .await
        .expect("embedded run() must exit promptly on cancel")
        .unwrap()
        .unwrap();
    assert!(endpoint.alpns().is_empty());
    assert!(!endpoint.endpoint().is_closed());
    assert!(cert_resolver_2.is_empty());

    backend_cancel.cancel();
    endpoint.shutdown().await;
    tokio::task::spawn_blocking(move || drop(inbound_rt))
        .await
        .unwrap();
}

#[tokio::test]
async fn start_embedded_fails_closed_on_wrong_endpoint_peer_id_without_mutating_alpns() {
    let pen = EmbeddedTestPen::new();

    // Bind an endpoint with peer_sk instead of host_sk -> local_peer_id mismatch!
    let mut wrong_ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.peer_sk.as_bytes(),
        Vec::new(),
    );
    wrong_ep_cfg.allow_relay_disabled = true;
    wrong_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    wrong_ep_cfg.alpns = Vec::new();
    let wrong_ep = ManagedPenEndpoint::bind(wrong_ep_cfg).await.unwrap();

    let res = HostdServer::start_embedded(
        pen.hostd_config(Vec::new()),
        pen.state.clone(),
        ShareCertResolver::new(),
        EmbeddedHostdOptions::new(Arc::clone(&wrong_ep)),
    )
    .await;
    assert!(
        matches!(res, Err(HostdError::Config(_))),
        "mismatched endpoint peer_id must fail closed"
    );
    assert!(
        wrong_ep.alpns().is_empty(),
        "failed start_embedded must leave endpoint ALPNs untouched"
    );
    wrong_ep.shutdown().await;
}

#[derive(Debug, Default)]
struct RecordingCloser {
    closed: AtomicUsize,
}

impl hogman_hostd::acl::ConnectionCloser for RecordingCloser {
    fn close_connection(&self, _error_code: u32, _reason: &[u8]) {
        self.closed.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test]
async fn embedded_stop_marks_acl_stopped_clears_routes_rejects_racing_auth_and_preserves_disk_certs()
 {
    let pen = EmbeddedTestPen::new();
    let web_fqdn = "web--stoptest.pens.example";
    let game_fqdn = "game--stoptest.pens.example";

    let acme_dir =
        std::env::temp_dir().join(format!("hogman-embed-stop-acme-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&acme_dir);
    let storage = hogman_acme::AcmeStorage::open(&acme_dir).unwrap();
    let cert_key = rcgen::generate_simple_self_signed(vec![web_fqdn.to_owned()]).unwrap();
    let cert_pem = cert_key.cert.pem();
    let key_pem = cert_key.signing_key.serialize_pem();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    storage
        .save_cert(&hogman_acme::StoredCertificate {
            cert_pem,
            key_pem,
            meta: hogman_acme::CertMetadata {
                fqdn: web_fqdn.to_owned(),
                provider: hogman_acme::AcmeProvider::LetsEncrypt,
                ca_directory_url: "https://acme.example/directory".to_owned(),
                account_id: "acct-test".to_owned(),
                ari_cert_id: None,
                not_before_unix: now_unix - 3600,
                not_after_unix: now_unix + 86_400 * 30,
                issued_at_unix: now_unix - 3600,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_explanation_url: None,
            },
        })
        .unwrap();
    assert!(
        storage.load_cert(web_fqdn).unwrap().is_some(),
        "cached cert must exist on disk before test"
    );

    let mut ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.host_sk.as_bytes(),
        Vec::new(),
    );
    ep_cfg.allow_relay_disabled = true;
    ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    ep_cfg.alpns = Vec::new();
    let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

    let cert_resolver = ShareCertResolver::new();
    let (certified, _cert_der) = generate_single_san_cert(web_fqdn);
    cert_resolver.insert_cert(web_fqdn, certified);

    let mut config = pen.hostd_config(Vec::new());
    config.acme_storage_dir = Some(acme_dir.clone());

    let server = HostdServer::start_embedded(
        config.clone(),
        pen.state.clone(),
        Arc::clone(&cert_resolver),
        EmbeddedHostdOptions::new(Arc::clone(&endpoint)),
    )
    .await
    .unwrap();

    // Pick a valid non-D92 unprivileged game port for the game share.
    let mut game_port = 25565u16;
    while is_denied_game_port(game_port) {
        game_port += 1;
    }
    let count = server
        .set_shares_from_configs(vec![
            ShareConfig {
                fqdn: web_fqdn.to_owned(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: loopback_http_url(SocketAddr::from(([127, 0, 0, 1], 18080))),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: true,
            },
            ShareConfig {
                fqdn: game_fqdn.to_owned(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Game {
                    protocol: GameProtocol::Tcp,
                    target: SocketAddr::from(([127, 0, 0, 1], game_port)),
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: true,
            },
        ])
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(server.http_proxy().route_count(), 1);
    assert_eq!(server.game_host().share_count(), 1);

    let cancel = CancellationToken::new();
    let srv_run = Arc::clone(&server);
    let cancel_child = cancel.clone();
    let run_handle = tokio::spawn(async move { srv_run.run(cancel_child).await });

    // Gracefully stop embedded HostdServer via cancel.
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), run_handle)
        .await
        .expect("embedded run() must exit promptly on cancel")
        .unwrap()
        .unwrap();

    assert!(server.acl().is_stopped(), "acl must be marked stopped");
    assert!(
        !server.acl().is_self_revoked(),
        "graceful embedded stop must NOT set self_revoked"
    );
    assert_eq!(server.game_host().share_count(), 0);
    assert_eq!(server.http_proxy().route_count(), 0);
    assert!(server.http_proxy().cert_resolver().is_empty());
    assert!(endpoint.alpns().is_empty());
    assert!(!endpoint.endpoint().is_closed());

    // Racing connection auth and self-dial stream MUST be rejected immediately!
    let closer = Arc::new(RecordingCloser::default());
    let conn_res = server
        .acl()
        .register_and_authorize_connection(
            pen.peer_pk,
            Arc::clone(&closer) as Arc<dyn hogman_hostd::acl::ConnectionCloser>,
        )
        .await;
    assert!(matches!(conn_res, Err(HostdError::Forbidden(_))));
    assert_eq!(closer.closed.load(Ordering::Acquire), 1);

    let (mut client_s, server_s) = tokio::io::duplex(4096);
    let mut preamble = WebStreamPreamble::new(web_fqdn);
    preamble.gossip_entries_cbor = Vec::new();
    preamble.write_to(&mut client_s).await.unwrap();
    client_s.flush().await.unwrap();
    let self_dial_res = tokio::time::timeout(
        Duration::from_secs(2),
        server.handle_self_dial_web_stream(server_s, CancellationToken::new()),
    )
    .await
    .expect("racing self-dial after stop must reject promptly")
    .unwrap();
    assert!(matches!(self_dial_res, Err(HostdError::Forbidden(_))));

    // Disk ACME cert MUST remain intact after graceful embedded stop.
    assert!(
        storage.load_cert(web_fqdn).unwrap().is_some(),
        "graceful embedded stop must preserve cached ACME disk certs"
    );

    // Also verify fail_closed_unverified_state preserves cached ACME disk certs (LE quota)!
    let cert_resolver_2 = ShareCertResolver::new();
    let (certified_2, _) = generate_single_san_cert(web_fqdn);
    cert_resolver_2.insert_cert(web_fqdn, certified_2);
    let server2 = HostdServer::start_embedded(
        config,
        pen.state.clone(),
        Arc::clone(&cert_resolver_2),
        EmbeddedHostdOptions::new(Arc::clone(&endpoint)),
    )
    .await
    .unwrap();
    let run_handle2 = {
        let srv2 = Arc::clone(&server2);
        tokio::spawn(async move { srv2.run(CancellationToken::new()).await })
    };
    server2
        .acl()
        .fail_closed_unverified_state("transient unverified snapshot");
    tokio::time::timeout(Duration::from_secs(5), run_handle2)
        .await
        .expect("embedded run() must exit after fail_closed_unverified_state")
        .unwrap()
        .unwrap();
    assert!(server2.acl().is_unverified_fail_closed());
    assert!(!server2.acl().is_self_revoked());
    assert!(cert_resolver_2.is_empty());
    assert!(
        storage.load_cert(web_fqdn).unwrap().is_some(),
        "unverified fail-closed must NOT wipe ACME disk certs"
    );

    endpoint.shutdown().await;
    let _ = std::fs::remove_dir_all(&acme_dir);
}

#[tokio::test]
async fn duplex_stream_cancel_aborts_stalled_tls_and_idle_http1_promptly_with_zero_leaks() {
    let pen = EmbeddedTestPen::new();
    let fqdn = "cancel--pena.pens.example";

    let hits = Arc::new(AtomicUsize::new(0));
    let (backend_addr, backend_cancel) = spawn_counting_http_backend(Arc::clone(&hits), None).await;

    let cert_resolver = ShareCertResolver::new();
    let (certified, cert_der) = generate_single_san_cert(fqdn);
    cert_resolver.insert_cert(fqdn, certified);

    let proxy = HttpProxyServer::new(
        pen.pinned_acl(),
        Arc::clone(&cert_resolver),
        HttpProxyConfig::default(),
        RootCertStore::empty(),
    )
    .unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(backend_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // Part A: Stalled mid-TLS handshake (preamble sent, no ClientHello, client duplex kept open).
    {
        let (mut client_s, server_s) = tokio::io::duplex(16 * 1024);
        let stream_cancel = CancellationToken::new();
        let p = Arc::clone(&proxy);
        let peer_pk = pen.peer_pk;
        let srv_cancel = stream_cancel.clone();
        let srv_task = tokio::spawn(async move {
            p.handle_duplex_web_stream(peer_pk, server_s, srv_cancel)
                .await
        });

        WebStreamPreamble::new(fqdn)
            .write_to(&mut client_s)
            .await
            .unwrap();
        client_s.flush().await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while proxy.active_bridge_tasks() != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server must enter TLS handshake and spawn bridge task");
        assert_eq!(proxy.tracked_peer_semaphore_count(), 1);

        let started = std::time::Instant::now();
        stream_cancel.cancel();
        let res = tokio::time::timeout(Duration::from_millis(500), srv_task)
            .await
            .expect("cancelling stream_cancel must abort stalled TLS handshake in < 500ms")
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(res.is_err());

        tokio::time::timeout(Duration::from_millis(500), async {
            while proxy.active_bridge_tasks() != 0 || proxy.tracked_peer_semaphore_count() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("bridge tasks and peer semaphores must drain back to 0");
        drop(client_s);
    }

    // Part B: Idle keep-alive HTTP/1.1 connection (client stays open without closing duplex).
    {
        let (mut client_s, server_s) = tokio::io::duplex(64 * 1024);
        let stream_cancel = CancellationToken::new();
        let p = Arc::clone(&proxy);
        let peer_pk = pen.peer_pk;
        let srv_cancel = stream_cancel.clone();
        let srv_task = tokio::spawn(async move {
            p.handle_duplex_web_stream(peer_pk, server_s, srv_cancel)
                .await
        });

        WebStreamPreamble::new(fqdn)
            .write_to(&mut client_s)
            .await
            .unwrap();
        client_s.flush().await.unwrap();

        let tls_stream = client_tls_connector(cert_der)
            .connect(ServerName::try_from(fqdn.to_owned()).unwrap(), client_s)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .unwrap();
        let _client_conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .version(Version::HTTP_11)
            .uri("/ping")
            .header(header::HOST, fqdn)
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();

        // Keep `sender` and `_client_conn_task` alive (idle HTTP/1.1 keep-alive connection).
        assert_eq!(proxy.active_bridge_tasks(), 1);
        assert_eq!(proxy.tracked_peer_semaphore_count(), 1);

        let started = std::time::Instant::now();
        stream_cancel.cancel();
        let res = tokio::time::timeout(Duration::from_millis(500), srv_task)
            .await
            .expect("cancelling stream_cancel must abort idle HTTP/1.1 connection in < 500ms")
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(res.is_ok());

        tokio::time::timeout(Duration::from_millis(500), async {
            while proxy.active_bridge_tasks() != 0 || proxy.tracked_peer_semaphore_count() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("bridge tasks and peer semaphores must drain back to 0");
        drop(sender);
    }

    backend_cancel.cancel();
}

// ============================================================================
// B2 (S1): Crate-boundary enforcement — `hogman-hostd` MUST NEVER depend
// (directly or transitively) on `hogman-cli` or any client store / keychain
// crate, preserving strict sidecar / server isolation.
// ============================================================================

#[test]
fn s1_crate_boundary_hogman_hostd_never_depends_on_client_store_or_keychain() {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::path::Path;

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    // 1. Parse workspace `Cargo.lock` directly (offline, zero subprocesses) to build the exact
    //    transitive dependency graph of `hogman-hostd`.
    let lock_path = workspace_root.join("Cargo.lock");
    let lock_text = std::fs::read_to_string(&lock_path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", lock_path.display()));

    #[derive(Default)]
    struct LockPkg {
        has_source: bool,
        deps: Vec<String>,
    }

    let mut packages: BTreeMap<String, LockPkg> = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut cur_pkg = LockPkg::default();
    let mut in_deps_array = false;

    let flush =
        |packages: &mut BTreeMap<String, LockPkg>, name: &mut Option<String>, pkg: &mut LockPkg| {
            if let Some(pkg_name) = name.take() {
                let entry = packages.entry(pkg_name).or_default();
                entry.has_source |= pkg.has_source;
                entry.deps.append(&mut pkg.deps);
                *pkg = LockPkg::default();
            }
        };

    for raw_line in lock_text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            flush(&mut packages, &mut cur_name, &mut cur_pkg);
            in_deps_array = false;
            continue;
        }
        if in_deps_array {
            if line == "]" {
                in_deps_array = false;
                continue;
            }
            if let Some(stripped) = line.strip_prefix('"')
                && let Some(end) = stripped.find('"')
            {
                let dep_spec = &stripped[..end];
                if let Some(dep_name) = dep_spec.split_whitespace().next() {
                    cur_pkg.deps.push(dep_name.to_owned());
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"")
            && let Some(end) = rest.find('"')
        {
            cur_name = Some(rest[..end].to_owned());
        } else if line.starts_with("source = ") {
            cur_pkg.has_source = true;
        } else if line.starts_with("dependencies = [") {
            if line.ends_with(']') {
                // Single-line array (e.g. `dependencies = ["foo"]`).
                for part in line.split('"').skip(1).step_by(2) {
                    if let Some(dep_name) = part.split_whitespace().next() {
                        cur_pkg.deps.push(dep_name.to_owned());
                    }
                }
            } else {
                in_deps_array = true;
            }
        }
    }
    flush(&mut packages, &mut cur_name, &mut cur_pkg);

    assert!(
        packages.contains_key("hogman-hostd"),
        "Cargo.lock must contain hogman-hostd"
    );

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    visited.insert("hogman-hostd".to_owned());
    queue.push_back("hogman-hostd".to_owned());
    while let Some(pkg_name) = queue.pop_front() {
        if let Some(pkg) = packages.get(&pkg_name) {
            for dep in &pkg.deps {
                if visited.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    assert!(
        visited.len() > 10,
        "sanity check: expected non-trivial transitive closure for hogman-hostd, got {}",
        visited.len()
    );

    // 2. Strict workspace-crate allowlist: `hogman-hostd` may ONLY depend on these local crates
    //    (blocks `hogman-cli`, `hogman-mobile`, `hogman-darwin-proc`, `hogman-win-proc`, and any
    //    future client store or keychain workspace crate). `netwatch` is a local path patch of
    //    crates.io `netwatch 0.20.3` (`crates/patches/netwatch`, `PERF-001`).
    let allowed_workspace_crates: BTreeSet<&str> = [
        "hogman-hostd",
        "hogman-dag",
        "hogman-net",
        "hogman-acme",
        "netwatch",
    ]
    .into_iter()
    .collect();
    for pkg_name in &visited {
        let is_workspace_pkg = packages.get(pkg_name).is_some_and(|p| !p.has_source)
            || pkg_name.starts_with("hogman-");
        if is_workspace_pkg {
            assert!(
                allowed_workspace_crates.contains(pkg_name.as_str()),
                "S1 crate-boundary violation: hogman-hostd transitively depends on disallowed workspace crate '{pkg_name}'"
            );
        }
    }

    // 3. Explicit forbidden external crate denylist for OS keychains, client UI, and client stores.
    let forbidden_external_crates = [
        "hogman-cli",
        "hogman-mobile",
        "hogman-darwin-proc",
        "hogman-win-proc",
        "hogman-win-keychain",
        "hogman-darwin-keychain",
        "argon2",
        "keyring",
        "secret-service",
        "oo7",
        "libsecret",
        "zbus",
        "windows-credentials",
        "ratatui",
        "crossterm",
        "rusqlite",
        "redb",
        "sled",
        // Declarative `hogman.toml` lives strictly in `hogman-cli` (never `hogman-hostd`).
        // (`toml_edit`/`toml_parser`/`toml_datetime` exist only as compile-time proc-macro
        // deps of `iroh-relay`'s `num_enum_derive -> proc-macro-crate`.)
        "toml",
        "toml_writer",
        "serde_spanned",
    ];
    for forbidden in forbidden_external_crates {
        assert!(
            !visited.contains(forbidden),
            "S1 crate-boundary violation: hogman-hostd transitively pulls in forbidden crate '{forbidden}'"
        );
    }

    // 4. Direct Cargo.toml + production source audit: `hogman-hostd/src` must never reference
    //    `hogman_cli` or client-store / keychain types.
    let hostd_toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml"))
        .expect("read hogman-hostd Cargo.toml");
    assert!(
        !hostd_toml.contains("hogman-cli"),
        "hogman-hostd/Cargo.toml must never depend on hogman-cli"
    );

    let forbidden_src_tokens = [
        "hogman_cli",
        "ClientStore",
        "KeychainStore",
        "LocalFileKeychain",
        "DaemonRuntime",
        "BlindConnectProxy",
    ];
    let mut stack = vec![manifest_dir.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir src") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let src = std::fs::read_to_string(&path).expect("read rs");
                for (line_idx, raw_line) in src.lines().enumerate() {
                    let code_part = raw_line.split("//").next().unwrap_or("");
                    for token in forbidden_src_tokens {
                        assert!(
                            !code_part.contains(token),
                            "S1 source-boundary violation: {}:{} references forbidden client symbol '{token}'",
                            path.display(),
                            line_idx + 1
                        );
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn direct_only_true_over_hostd_self_dial_web_stream_returns_200_ok() {
    hogman_net::ensure_crypto_provider();
    let pen = EmbeddedTestPen::new();
    let fqdn = "directself--testpen.pens.example";
    let hits = Arc::new(AtomicUsize::new(0));
    let (backend_addr, backend_cancel) =
        spawn_counting_http_backend(Arc::clone(&hits), None).await;

    let mut ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.host_sk.as_bytes(),
        Vec::new(),
    );
    ep_cfg.allow_relay_disabled = true;
    ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

    let cert_resolver = ShareCertResolver::new();
    let (certified, cert_der) = generate_single_san_cert(fqdn);
    cert_resolver.insert_cert(fqdn, certified);

    let opts = EmbeddedHostdOptions::new(Arc::clone(&endpoint));
    let config = pen.hostd_config(Vec::new());
    let server = HostdServer::start_embedded(config, pen.state.clone(), cert_resolver, opts)
        .await
        .expect("HostdServer::start_embedded must succeed");

    server
        .set_shares_from_configs(vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(backend_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: true,
            forwarded_headers: true,
        }])
        .unwrap();

    let (client_s, server_s) = tokio::io::duplex(64 * 1024);
    let srv_task = server.handle_self_dial_web_stream(server_s, CancellationToken::new());
    let (status, _headers, body) =
        send_duplex_http1_request(client_s, fqdn, cert_der, Vec::new(), false)
            .await
            .expect("self-dial AlwaysDirect on direct_only=true share must return 200 OK");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "backend-ok");
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;

    backend_cancel.cancel();
    endpoint.shutdown().await;
}

#[tokio::test]
async fn embedded_hostd_injects_verified_handle_and_member_id_only_when_pushed_and_updates_live() {
    use hogman_hostd::acl::{PeerIdentityMap, PeerIdentityView};
    use tokio::sync::Mutex as TokioMutex;

    hogman_net::ensure_crypto_provider();
    let pen = EmbeddedTestPen::new();
    let fqdn = "idhdr--testpen.pens.example";

    // Spawn an echo backend that records incoming request headers.
    let captured_headers: Arc<TokioMutex<Vec<(String, String)>>> =
        Arc::new(TokioMutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_headers);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let backend_cancel = CancellationToken::new();
    let bc = backend_cancel.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = bc.cancelled() => break,
                r = listener.accept() => r,
            };
            let Ok((tcp, _)) = acc else { break };
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let cap = Arc::clone(&cap);
                    async move {
                        let pairs: Vec<(String, String)> = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (
                                    k.as_str().to_owned(),
                                    v.to_str().unwrap_or("<non-utf8>").to_owned(),
                                )
                            })
                            .collect();
                        *cap.lock().await = pairs;
                        Ok::<Response<Full<bytes::Bytes>>, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(bytes::Bytes::from_static(b"hdr-ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let mut ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.host_sk.as_bytes(),
        Vec::new(),
    );
    ep_cfg.allow_relay_disabled = true;
    ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

    let cert_resolver = ShareCertResolver::new();
    let (certified, cert_der) = generate_single_san_cert(fqdn);
    cert_resolver.insert_cert(fqdn, certified);

    // Start with empty initial_peer_identities (simulating pre-Phase-B pen or standalone hostd).
    let opts = EmbeddedHostdOptions::new(Arc::clone(&endpoint));
    let config = pen.hostd_config(Vec::new());
    let server = HostdServer::start_embedded(config, pen.state.clone(), cert_resolver, opts)
        .await
        .unwrap();
    server
        .set_shares_from_configs(vec![ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(backend_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig { enabled: true },
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }])
        .unwrap();

    // 1. Pre-Phase-B / empty PeerIdentityMap: spoofed X-Hogman-Handle/Member-Id MUST be stripped
    //    and omitted while X-Hogman-Peer-Id/Scope/Share are emitted.
    let send_with_spoof = |server: Arc<HostdServer>,
                           peer_pk: hogman_dag::Ed25519PublicKey,
                           cert_der: rustls::pki_types::CertificateDer<'static>| async move {
        let (client_s, server_s) = tokio::io::duplex(64 * 1024);
        let proxy = Arc::clone(server.http_proxy());
        let srv_task = tokio::spawn(async move {
            proxy
                .handle_duplex_web_stream(peer_pk, server_s, CancellationToken::new())
                .await
        });
        let (status, _hdrs, body) = send_duplex_http1_request(
            client_s,
            fqdn,
            cert_der,
            Vec::new(),
            true,
        )
        .await
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
        (status, body)
    };

    let (status, body) = send_with_spoof(Arc::clone(&server), pen.peer_pk, cert_der.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hdr-ok");
    {
        let hdrs = captured_headers.lock().await;
        assert!(hdrs.iter().any(|(k, v)| k == "x-hogman-peer-id" && v == &pen.peer_pk.to_hex()));
        assert!(hdrs.iter().any(|(k, v)| k == "x-hogman-scope" && v == "root"));
        assert!(hdrs.iter().any(|(k, v)| k == "x-hogman-share" && v == fqdn));
        assert!(
            !hdrs.iter().any(|(k, _)| k == "x-hogman-handle" || k == "x-hogman-member-id"),
            "pre-Phase-B / empty map MUST omit X-Hogman-Handle and X-Hogman-Member-Id: {hdrs:?}"
        );
    }

    // 2. Push verified Phase-B PeerIdentityMap -> both headers appear atomically!
    let mid_alice = [0xA1; 16];
    let mut map: PeerIdentityMap = std::collections::HashMap::new();
    map.insert(
        pen.peer_pk,
        PeerIdentityView {
            handle: "alice".to_owned(),
            member_id: mid_alice,
        },
    );
    server.acl().update_peer_identities(map).await;

    let (status, _) = send_with_spoof(Arc::clone(&server), pen.peer_pk, cert_der.clone()).await;
    assert_eq!(status, StatusCode::OK);
    {
        let hdrs = captured_headers.lock().await;
        assert!(hdrs.iter().any(|(k, v)| k == "x-hogman-handle" && v == "alice"));
        assert!(
            hdrs.iter()
                .any(|(k, v)| k == "x-hogman-member-id" && v == &hex::encode(mid_alice))
        );
    }

    // 3. Live member rename updates X-Hogman-Handle while X-Hogman-Member-Id stays constant!
    let mut renamed_map: PeerIdentityMap = std::collections::HashMap::new();
    renamed_map.insert(
        pen.peer_pk,
        PeerIdentityView {
            handle: "alicia".to_owned(),
            member_id: mid_alice,
        },
    );
    server.acl().update_peer_identities(renamed_map).await;

    let (status, _) = send_with_spoof(Arc::clone(&server), pen.peer_pk, cert_der.clone()).await;
    assert_eq!(status, StatusCode::OK);
    {
        let hdrs = captured_headers.lock().await;
        assert!(hdrs.iter().any(|(k, v)| k == "x-hogman-handle" && v == "alicia"));
        assert!(
            hdrs.iter()
                .any(|(k, v)| k == "x-hogman-member-id" && v == &hex::encode(mid_alice))
        );
    }

    backend_cancel.cancel();
    endpoint.shutdown().await;
}
