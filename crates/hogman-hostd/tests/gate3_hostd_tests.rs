//! Gate 3 loopback integration tests for `hogman-hostd` and 3-container sealed sidecar.
//!
//! Covers:
//! 1. Triple-Lock `421 Misdirected Request` on `SNI != Host`, `stream_target != SNI`,
//!    HTTP/2 `:authority != Host`, `400` on missing/duplicate `Host`, and happy-path
//!    `200 OK` (HTTP/1.1 + HTTP/2) over single-SAN TLS (`rustls` + `aws-lc-rs`).
//! 2. Pre-PSL upstream `Set-Cookie` wider-`Domain=` stripping (preserving host-only &
//!    exact-host cookies) AND `Reject` mode `502 Bad Gateway`, plus `Origin-Agent-Cluster: ?1`
//!    and HSTS `includeSubDomains`/`preload` stripping.
//! 3. Upstream SSRF / IMDS rejection (`169.254.169.254`, public IP by default) +
//!    unconditional `X-Hogman-*` / `X_Hogman_*` ingress stripping and opt-in verified
//!    identity header injection.
//! 4. Pre-ACL active `wss://` live teardown over real loopback `iroh` QUIC connections:
//!    - Direct Owner->`hostd` signed log push (`ALPN_REVOCATION_PUSH`) returns a valid
//!      signed `RevocationAck` receipt!
//!    - Root-Pen kick kills the Root-Pen `wss://` stream AND closes the entire
//!      `iroh::Connection` immediately!
//!    - Peer gossip ingestion in `WebStreamPreamble` automatically enforces kicks
//!      with zero cloud registry dependency!
//! 5. `cap-std 4.0.3` static folder confinement: blocks `.git/config`, `.env`, `..`,
//!    `:`, `\`, NUL, trailing `/`, symlinks escaping root or targeting dotfiles,
//!    planted Unix FIFO (immediate non-blocking reject without deadlock!), enforces
//!    `Content-Disposition: attachment` + sandbox CSP + `nosniff` + `X-Frame-Options: DENY`
//!    on `.html`/`.svg`/`.js`, allows single-range `206`, rejects multi-range amplification
//!    with `416`.
//! 6. Direct-Only `ALPN_GAME` server barrier (`enforce_server_direct_only` post-`incoming.await`
//!    and `watch_direct_only`), TCP bi-stream & 6-byte framed 4 KB UDP loopback bridge,
//!    and live kick termination.
//! 7. Persistent `hogman-registry` watch stream ingestion, signed `RevocationAck` POST,
//!    and zero cloud kill-switch offline operation.
//! 8. End-to-end 3-container sealed sidecar topology (`HttpProxyServer` -> `O_NOFOLLOW` &
//!    `SO_PEERCRED` Unix socket -> `hogman-bridge` -> loopback HTTP app).
//! 9. HTTPS upstream leaf SPKI SHA-256 pinning (matching pin passes, wrong pin fails closed)
//!    and `hyper 1.x` `wss://` upgrade permit-transfer enforcement (`max_streams_per_peer`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hogman_acme::build_certified_key;
use hogman_dag::{
    ALPN_WEB, AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId,
    HybridKemKeyPair, LogOp, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, SignedLogEntry,
    UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
};
use hogman_hostd::HostdServer;
use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, AclController, LogPushItem, send_direct_log_push};

fn test_pinned_acl(
    state: AuthorityState,
    host_pk: Ed25519PublicKey,
    host_sk: Option<Ed25519SecretKey>,
    authority_log_path: Option<PathBuf>,
) -> Arc<AclController> {
    let genesis_hash = state.genesis_hash();
    let genesis_pk_owner = state.genesis_pk_owner();
    let min_owner_epoch = state.owner_epoch().max(1);
    AclController::with_pin_and_persistence(
        state,
        host_pk,
        host_sk,
        genesis_hash,
        genesis_pk_owner,
        min_owner_epoch,
        authority_log_path,
    )
    .unwrap()
}
use hogman_hostd::config::{
    GameProtocol, HostdConfig, SetCookieGuardMode, ShareConfig, ShareScope, UpstreamTarget,
};
use hogman_hostd::folder::{ConfinedFolderServer, FOLDER_SANDBOX_CSP, STATIC_SITE_SANDBOX_CSP};
use hogman_hostd::game_host::send_game_bind_control;
use hogman_hostd::http_proxy::{
    HttpProxyConfig, HttpProxyServer, ShareCertResolver, WebStreamPreamble, loopback_http_url,
};
use hogman_hostd::sidecar::CaBundleConfig;
use hogman_hostd::ssrf::{IdentityHeaderConfig, UpstreamPolicy};
use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::game::{UdpFragmenter, UdpReassembler};
use hogman_net::transport::{PeerConnection, PenTransport};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use url::Url;

const PEN_APEX: &str = "pens.example";

/// Reusable cryptographic pen authority fixture using real Ed25519 + ML-KEM-768 + X25519.
struct TestPen {
    group_id: GroupId,
    owner_sk: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    host_sk: Ed25519SecretKey,
    host_pk: Ed25519PublicKey,
    peer_sk: Ed25519SecretKey,
    peer_pk: Ed25519PublicKey,
    peer2_sk: Ed25519SecretKey,
    gmk: Gmk,
    state: AuthorityState,
}

impl TestPen {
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

        let peer_sk = Ed25519SecretKey::generate().unwrap();
        let peer_pk = peer_sk.public_key();
        let peer2_sk = Ed25519SecretKey::generate().unwrap();

        let mut pen = Self {
            group_id,
            owner_sk,
            rec_bundle,
            host_sk,
            host_pk,
            peer_sk,
            peer_pk,
            peer2_sk,
            gmk,
            state,
        };

        // Add peer and peer2 to the pen.
        let e2 = pen.sign_add_device(&pen.peer_sk.clone(), false);
        pen.state.apply_entry(e2, None).unwrap();
        let e3 = pen.sign_add_device(&pen.peer2_sk.clone(), false);
        pen.state.apply_entry(e3, None).unwrap();

        pen
    }

    fn sign_owner_op(&self, wrap_alg: Option<WrapAlg>, op: LogOp) -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg,
            op,
        }
        .sign(&self.owner_sk)
        .unwrap()
    }

    fn sign_add_device(&self, dev_sk: &Ed25519SecretKey, is_host: bool) -> SignedLogEntry {
        let dev_pk = dev_sk.public_key();
        let kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let ek = kp.public_key().unwrap();
        let pop = sign_device_pop(dev_sk, &self.group_id, &ek).unwrap();
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &dev_pk,
        )
        .unwrap();
        self.sign_owner_op(
            Some(WrapAlg::X25519MlKem768),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        )
    }

    fn sign_root_kick(&mut self, peer: Ed25519PublicKey) -> SignedLogEntry {
        let new_gmk = Gmk::generate().unwrap();
        let next_gmk_epoch = self.state.gmk_epoch() + 1;
        let next_seq = self.state.head_seq() + 1;
        let key_commit = compute_key_commit(
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            &new_gmk,
        );
        let rec_wrap = wrap_gmk(
            &new_gmk,
            &self.rec_bundle.ek_recovery,
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            next_seq,
            &self.owner_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let entry = self.sign_owner_op(
            Some(WrapAlg::X25519MlKem768),
            LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: peer,
                gmk_epoch: next_gmk_epoch,
                key_commit,
                recovery_wrap: rec_wrap,
                directory: dir,
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        );
        self.gmk = new_gmk;
        self.state.apply_entry(entry.clone(), None).unwrap();
        entry
    }
}

/// Generates a single-SAN leaf certificate + matching root CA cert for loopback TLS tests.
struct TestCa {
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    ca_params: rcgen::CertificateParams,
    ca_key: rcgen::KeyPair,
}

impl TestCa {
    fn new() -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = params.self_signed(&ca_key).unwrap();
        let ca_cert_der = ca_cert.der().clone();
        let ca_cert_pem = ca_cert.pem();
        Self {
            ca_cert_der,
            ca_cert_pem,
            ca_params: params,
            ca_key,
        }
    }

    fn issue_single_san(&self, fqdn: &str) -> Arc<CertifiedKey> {
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![fqdn.to_owned()]).unwrap();
        let issuer = rcgen::Issuer::from_params(&self.ca_params, &self.ca_key);
        let leaf_cert = params.signed_by(&leaf_key, &issuer).unwrap();
        let chain_pem = format!("{}\n{}", leaf_cert.pem(), self.ca_cert_pem);
        build_certified_key(&chain_pem, &leaf_key.serialize_pem()).unwrap()
    }

    fn client_tls_connector(&self, alpns: Vec<Vec<u8>>) -> TlsConnector {
        let mut store = RootCertStore::empty();
        store.add(self.ca_cert_der.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(store)
            .with_no_client_auth();
        cfg.alpn_protocols = alpns;
        TlsConnector::from(Arc::new(cfg))
    }
}

/// Spawns a local HTTP/1.1 test upstream that echoes received headers as JSON and emits
/// configurable `Set-Cookie` and `Strict-Transport-Security` headers.
async fn spawn_echo_http_upstream(
    cookies: Vec<&'static str>,
    hsts: Option<&'static str>,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    CancellationToken,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_headers);
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = task_cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((tcp, _)) = accepted else {
                break;
            };
            let seen_conn = Arc::clone(&seen_clone);
            let cookies_conn = cookies.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen_req = Arc::clone(&seen_conn);
                    let cookies_req = cookies_conn.clone();
                    async move {
                        let mut map = BTreeMap::new();
                        for (k, v) in req.headers() {
                            if let Ok(s) = v.to_str() {
                                map.insert(k.as_str().to_owned(), s.to_owned());
                            }
                        }
                        seen_req.lock().await.push(map.clone());
                        let body = serde_json::to_vec(&map).unwrap();
                        let mut builder = Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json");
                        for c in &cookies_req {
                            builder = builder.header(header::SET_COOKIE, *c);
                        }
                        builder = builder.header("set-cookie2", "legacy=bad");
                        if let Some(h) = hsts {
                            builder = builder.header(header::STRICT_TRANSPORT_SECURITY, h);
                        }
                        Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                            builder.body(Full::new(Bytes::from(body))).unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    (addr, seen_headers, cancel)
}

/// Spawns a local WebSocket echo server speaking standard HTTP/1.1 `Upgrade: websocket`.
async fn spawn_ws_echo_upstream(tag: &'static str) -> (SocketAddr, CancellationToken) {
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
            let Ok((tcp, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let Ok((_req, mut ws)) = tokio_websockets::ServerBuilder::new().accept(tcp).await
                else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if let Some(txt) = msg.as_text() {
                        let reply = format!("{tag}:{txt}");
                        if ws
                            .send(tokio_websockets::Message::text(reply))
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

async fn send_http1_over_tls(
    proxy: &Arc<HttpProxyServer>,
    ca: &TestCa,
    peer_pk: Ed25519PublicKey,
    stream_target: &str,
    tls_sni: &str,
    req: Request<Empty<Bytes>>,
) -> Response<Bytes> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let proxy_clone = Arc::clone(proxy);
    let target_owned = stream_target.to_owned();
    let srv_cancel = CancellationToken::new();
    let server_task = tokio::spawn(async move {
        let _ = proxy_clone
            .handle_tls_stream(peer_pk, target_owned, server_io, srv_cancel)
            .await;
    });

    let connector = ca.client_tls_connector(vec![b"http/1.1".to_vec()]);
    let server_name = ServerName::try_from(tls_sni.to_owned()).unwrap();
    let tls_client = connector.connect(server_name, client_io).await.unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_client))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let collected = body.collect().await.unwrap().to_bytes();
    drop(sender);
    conn_task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    Response::from_parts(parts, collected)
}

async fn send_http2_over_tls(
    proxy: &Arc<HttpProxyServer>,
    ca: &TestCa,
    peer_pk: Ed25519PublicKey,
    stream_target: &str,
    tls_sni: &str,
    req: Request<Empty<Bytes>>,
) -> Response<Bytes> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let proxy_clone = Arc::clone(proxy);
    let target_owned = stream_target.to_owned();
    let srv_cancel = CancellationToken::new();
    let server_task = tokio::spawn(async move {
        let _ = proxy_clone
            .handle_tls_stream(peer_pk, target_owned, server_io, srv_cancel)
            .await;
    });

    let connector = ca.client_tls_connector(vec![b"h2".to_vec()]);
    let server_name = ServerName::try_from(tls_sni.to_owned()).unwrap();
    let tls_client = connector.connect(server_name, client_io).await.unwrap();

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_client))
            .await
            .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let collected = body.collect().await.unwrap().to_bytes();
    drop(sender);
    conn_task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    Response::from_parts(parts, collected)
}

#[tokio::test]
async fn gate3_triple_lock_set_cookie_guard_hsts_ssrf_and_identity_headers() {
    let pen = TestPen::new();
    let ca = TestCa::new();

    let app_fqdn = format!("app--mypen.{PEN_APEX}");
    let strict_fqdn = format!("strict--mypen.{PEN_APEX}");
    let imds_fqdn = format!("imds--mypen.{PEN_APEX}");
    let pub_fqdn = format!("pub--mypen.{PEN_APEX}");

    let (up_addr, seen_headers, up_cancel) = spawn_echo_http_upstream(
        vec![
            "sid=hostonly; HttpOnly; Secure; Path=/",
            "exact=ok; Domain=app--mypen.pens.example; Path=/",
            "toss_dot=evil; Domain=.pens.example; Path=/",
            "toss_apex=evil; Domain=pens.example; Path=/",
            "toss_other=evil; Domain=strict--mypen.pens.example; Path=/",
        ],
        Some("max-age=31536000; includeSubDomains; preload"),
    )
    .await;

    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&app_fqdn, ca.issue_single_san(&app_fqdn));
    resolver.insert_cert(&strict_fqdn, ca.issue_single_san(&strict_fqdn));
    resolver.insert_cert(&imds_fqdn, ca.issue_single_san(&imds_fqdn));
    resolver.insert_cert(&pub_fqdn, ca.issue_single_san(&pub_fqdn));

    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );
    let proxy = HttpProxyServer::new(
        Arc::clone(&acl),
        Arc::clone(&resolver),
        HttpProxyConfig::default(),
        RootCertStore::empty(),
    )
    .unwrap();

    proxy
        .register_share(&ShareConfig {
            fqdn: app_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(up_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig { enabled: true },
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    proxy
        .register_share(&ShareConfig {
            fqdn: strict_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(up_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig { enabled: false },
            set_cookie_guard: SetCookieGuardMode::Reject,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // Register SSRF targets directly on HttpProxyServer to verify runtime dial guard
    // blocks IMDS (169.254.169.254) and public IPs (93.184.216.34) even if bypassed at config!
    proxy
        .register_share(&ShareConfig {
            fqdn: imds_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://169.254.169.254/latest/meta-data/").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: pub_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://93.184.216.34/").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // 1. Happy path HTTP/1.1 + X-Hogman-* stripping + verified injection + Set-Cookie strip + HSTS + OAC
    let req_ok = Request::builder()
        .method(Method::GET)
        .uri("/hello")
        .version(Version::HTTP_11)
        .header(header::HOST, &app_fqdn)
        .header(
            HeaderName::from_bytes(b"x-hogman-peer-id").unwrap(),
            "forged-peer",
        )
        .header(HeaderName::from_bytes(b"x_hogman_admin").unwrap(), "true")
        .header("x-app-trace", "123")
        .body(Empty::new())
        .unwrap();
    let resp_ok = send_http1_over_tls(&proxy, &ca, pen.peer_pk, &app_fqdn, &app_fqdn, req_ok).await;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert_eq!(resp_ok.headers().get("origin-agent-cluster").unwrap(), "?1");
    assert!(resp_ok.headers().get("set-cookie2").is_none());

    let hsts = resp_ok
        .headers()
        .get(header::STRICT_TRANSPORT_SECURITY)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(hsts, "max-age=31536000");
    assert!(!hsts.to_ascii_lowercase().contains("includesubdomains"));
    assert!(!hsts.to_ascii_lowercase().contains("preload"));

    let cookies: Vec<&str> = resp_ok
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(
        cookies.len(),
        2,
        "only host-only and exact-host cookies must survive"
    );
    assert!(cookies[0].starts_with("sid=hostonly"));
    assert!(cookies[1].starts_with("exact=ok"));

    // Verify upstream received verified peer ID and ZERO spoofed X-Hogman-* / X_Hogman_* headers.
    let recorded = seen_headers.lock().await.last().cloned().unwrap();
    assert_eq!(
        recorded.get("x-hogman-peer-id").map(String::as_str),
        Some(hex::encode(pen.peer_pk.as_bytes()).as_str())
    );
    assert_eq!(
        recorded.get("x-hogman-scope").map(String::as_str),
        Some("root")
    );
    assert_eq!(
        recorded.get("x-hogman-share").map(String::as_str),
        Some(app_fqdn.as_str())
    );
    assert!(!recorded.contains_key("x_hogman_admin"));
    assert_eq!(recorded.get("x-app-trace").map(String::as_str), Some("123"));

    // 2. Reject mode on Set-Cookie wider Domain= -> 502 Bad Gateway
    let req_reject_cookie = Request::builder()
        .method(Method::GET)
        .uri("/strict")
        .version(Version::HTTP_11)
        .header(header::HOST, &strict_fqdn)
        .header(
            HeaderName::from_bytes(b"x-hogman-peer-id").unwrap(),
            "spoof",
        )
        .body(Empty::new())
        .unwrap();
    let resp_reject_cookie = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &strict_fqdn,
        &strict_fqdn,
        req_reject_cookie,
    )
    .await;
    assert_eq!(resp_reject_cookie.status(), StatusCode::BAD_GATEWAY);
    // And verify identity_headers=false stripped X-Hogman-Peer-Id cleanly before upstream!
    let strict_recorded = seen_headers.lock().await.last().cloned().unwrap();
    assert!(!strict_recorded.contains_key("x-hogman-peer-id"));

    // 3. Triple-Lock: SNI != Host -> 421 Misdirected Request
    let req_sni_mismatch = Request::builder()
        .method(Method::GET)
        .uri("/")
        .version(Version::HTTP_11)
        .header(header::HOST, &strict_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp_sni_mismatch = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &app_fqdn,
        &app_fqdn,
        req_sni_mismatch,
    )
    .await;
    assert_eq!(resp_sni_mismatch.status(), StatusCode::MISDIRECTED_REQUEST);

    // 4. Triple-Lock: stream_target != SNI -> 421 Misdirected Request
    let req_target_mismatch = Request::builder()
        .method(Method::GET)
        .uri("/")
        .version(Version::HTTP_11)
        .header(header::HOST, &app_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp_target_mismatch = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &strict_fqdn, // stream_target disagrees with SNI=app_fqdn!
        &app_fqdn,
        req_target_mismatch,
    )
    .await;
    assert_eq!(
        resp_target_mismatch.status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 5. Triple-Lock over HTTP/2: happy path 200 OK AND :authority != Host -> 421 Misdirected Request!
    let req_h2_ok = Request::builder()
        .method(Method::GET)
        .uri(format!("https://{app_fqdn}/h2-ok"))
        .version(Version::HTTP_2)
        .body(Empty::new())
        .unwrap();
    let resp_h2_ok =
        send_http2_over_tls(&proxy, &ca, pen.peer_pk, &app_fqdn, &app_fqdn, req_h2_ok).await;
    assert_eq!(resp_h2_ok.status(), StatusCode::OK);

    let req_h2_mismatch = Request::builder()
        .method(Method::GET)
        .uri(format!("https://{app_fqdn}/h2-bad"))
        .version(Version::HTTP_2)
        .header(header::HOST, &strict_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp_h2_mismatch = send_http2_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &app_fqdn,
        &app_fqdn,
        req_h2_mismatch,
    )
    .await;
    assert_eq!(resp_h2_mismatch.status(), StatusCode::MISDIRECTED_REQUEST);

    // 6. Runtime SSRF dial guard: IMDS (169.254.169.254) and public IP (93.184.216.34) -> 403!
    let req_imds = Request::builder()
        .method(Method::GET)
        .uri("/")
        .version(Version::HTTP_11)
        .header(header::HOST, &imds_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp_imds =
        send_http1_over_tls(&proxy, &ca, pen.peer_pk, &imds_fqdn, &imds_fqdn, req_imds).await;
    assert_eq!(resp_imds.status(), StatusCode::FORBIDDEN);

    let req_pub = Request::builder()
        .method(Method::GET)
        .uri("/")
        .version(Version::HTTP_11)
        .header(header::HOST, &pub_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp_pub =
        send_http1_over_tls(&proxy, &ca, pen.peer_pk, &pub_fqdn, &pub_fqdn, req_pub).await;
    assert_eq!(resp_pub.status(), StatusCode::FORBIDDEN);

    up_cancel.cancel();
}

#[tokio::test]
async fn gate3_pre_acl_live_wss_teardown_rootpen_and_direct_push_and_gossip() {
    let mut pen = TestPen::new();
    let ca = TestCa::new();

    let root_fqdn = format!("root--mypen.{PEN_APEX}");
    let app_fqdn = format!("secret--mypen.{PEN_APEX}");

    let (root_ws_addr, root_ws_cancel) = spawn_ws_echo_upstream("root").await;
    let (app_ws_addr, sub_ws_cancel) = spawn_ws_echo_upstream("ops").await;

    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&root_fqdn, ca.issue_single_san(&root_fqdn));
    resolver.insert_cert(&app_fqdn, ca.issue_single_san(&app_fqdn));

    let host_cfg = HostdConfig {
        group_id: pen.group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(pen.host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(pen.state.genesis_hash()),
        pinned_pk_owner: Some(pen.owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![
            ShareConfig {
                fqdn: root_fqdn.clone(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: loopback_http_url(root_ws_addr),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: true,
            },
            ShareConfig {
                fqdn: app_fqdn.clone(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: loopback_http_url(app_ws_addr),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: true,
            },
        ],
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    let host = HostdServer::start(host_cfg, pen.state.clone(), resolver)
        .await
        .unwrap();
    let host_cancel = CancellationToken::new();
    let host_runner = {
        let host = Arc::clone(&host);
        let c = host_cancel.clone();
        tokio::spawn(async move {
            let _ = host.run(c).await;
        })
    };

    // Bind peer1 and peer2 loopback iroh endpoints (direct loopback, zero relays needed).
    let mut peer1_ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.peer_sk.as_bytes(),
        Vec::new(),
    );
    peer1_ep_cfg.allow_relay_disabled = true;
    peer1_ep_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    peer1_ep_cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let peer1_ep = ManagedPenEndpoint::bind(peer1_ep_cfg).await.unwrap();

    let mut peer2_ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.peer2_sk.as_bytes(),
        Vec::new(),
    );
    peer2_ep_cfg.allow_relay_disabled = true;
    peer2_ep_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    peer2_ep_cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let peer2_ep = ManagedPenEndpoint::bind(peer2_ep_cfg).await.unwrap();

    let host_addr = host.local_addr();
    let peer1_conn = peer1_ep.connect(host_addr.clone(), ALPN_WEB).await.unwrap();

    // Open TWO simultaneous wss:// WebSockets over the SAME iroh::Connection:
    let mut ws_root = open_wss_over_iroh(&peer1_conn, &ca, &root_fqdn, Vec::new()).await;
    let mut ws_app = open_wss_over_iroh(&peer1_conn, &ca, &app_fqdn, Vec::new()).await;

    ws_root
        .send(tokio_websockets::Message::text("hello-root"))
        .await
        .unwrap();
    let r1 = ws_root.next().await.unwrap().unwrap();
    assert_eq!(r1.as_text(), Some("root:hello-root"));

    ws_app
        .send(tokio_websockets::Message::text("hello-ops"))
        .await
        .unwrap();
    let s1 = ws_app.next().await.unwrap().unwrap();
    assert_eq!(s1.as_text(), Some("ops:hello-ops"));

    // --- PHASE 1: Direct Owner->hostd LAN/QUIC Push (ALPN_REVOCATION_PUSH) with harmless op returns signed ack! ---
    let push_entry = pen.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(hogman_dag::CommitOwnerEkOp {
            owner_ek_hash: [0x12; 32],
        }),
    );
    pen.state.apply_entry(push_entry.clone(), None).unwrap();
    let push_conn = peer2_ep
        .connect(host_addr.clone(), ALPN_REVOCATION_PUSH)
        .await
        .unwrap();
    let (push_send, push_recv) = push_conn.open_bi().await.unwrap();
    let push_io = tokio::io::join(push_recv, push_send);
    let (push_resp, ack) = send_direct_log_push(
        push_io,
        vec![LogPushItem::from_entry(&push_entry, None).unwrap()],
    )
    .await
    .unwrap();
    assert_eq!(push_resp.applied_count, 1);
    let verified_ack = ack.expect("hostd must emit signed RevocationAck");
    verified_ack.verify().unwrap();
    assert_eq!(verified_ack.body.acked_seq, push_entry.body.seq);
    assert_eq!(verified_ack.body.host_pubkey, pen.host_pk);

    // --- PHASE 2: Root-Pen kick via automatic PEER GOSSIP (zero registry!) ---
    let root_kick_entry = pen.sign_root_kick(pen.peer_pk);
    let root_kick_cbor = root_kick_entry.to_canonical_cbor().unwrap();

    // peer2 connects to Root-Pen share carrying the newer signed RevokeDevice entry in gossip!
    let peer2_conn = peer2_ep.connect(host_addr.clone(), ALPN_WEB).await.unwrap();
    let mut ws_peer2 = open_wss_over_iroh(&peer2_conn, &ca, &root_fqdn, vec![root_kick_cbor]).await;
    ws_peer2
        .send(tokio_websockets::Message::text("peer2-alive"))
        .await
        .unwrap();
    let p2_msg = ws_peer2.next().await.unwrap().unwrap();
    assert_eq!(p2_msg.as_text(), Some("root:peer2-alive"));

    // peer1's Root-Pen wss:// stream MUST terminate AND its ENTIRE iroh::Connection MUST close!
    let root_closed = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = ws_root
            .send(tokio_websockets::Message::text("after-root-kick"))
            .await;
        loop {
            match ws_root.next().await {
                None => break true,
                Some(Err(_)) => break true,
                Some(Ok(m)) if m.is_close() => break true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .expect("Root-Pen wss:// must terminate within 2s on Root-Pen kick");
    assert!(root_closed);

    // Wait briefly for QUIC CONNECTION_CLOSE frame to arrive at peer1_conn.
    let conn_closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if peer1_conn.is_closed() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("peer1 entire iroh::Connection must close on Root-Pen kick");
    assert!(conn_closed);

    drop(ws_peer2);
    peer1_ep.shutdown().await;
    peer2_ep.shutdown().await;
    host_cancel.cancel();
    let _ = host_runner.await;
    root_ws_cancel.cancel();
    sub_ws_cancel.cancel();
}

async fn open_wss_over_iroh(
    conn: &hogman_net::transport::IrohPeerConnection,
    ca: &TestCa,
    fqdn: &str,
    gossip_entries_cbor: Vec<Vec<u8>>,
) -> tokio_websockets::WebSocketStream<
    tokio_rustls::client::TlsStream<
        tokio::io::Join<hogman_net::transport::NetRecvStream, hogman_net::transport::NetSendStream>,
    >,
> {
    let (mut send, recv) = conn.open_bi().await.unwrap();
    WebStreamPreamble {
        target_fqdn: fqdn.to_owned(),
        gossip_entries_cbor,
    }
    .write_to(&mut send)
    .await
    .unwrap();
    let bi_io = tokio::io::join(recv, send);
    let connector = ca.client_tls_connector(vec![b"http/1.1".to_vec()]);
    let sni = ServerName::try_from(fqdn.to_owned()).unwrap();
    let tls = connector.connect(sni, bi_io).await.unwrap();
    let uri = format!("wss://{fqdn}/ws");
    let (ws, resp) = tokio_websockets::ClientBuilder::new()
        .uri(&uri)
        .unwrap()
        .connect_on(tls)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws
}

#[tokio::test]
async fn gate3_static_folder_cap_std_confinement_fifo_dotfiles_csp_and_range() {
    let base = PathBuf::from("/tmp").join(format!(
        "hg-folder-gate3-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let root = base.join("shared");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();

    fs::write(root.join("hello.txt"), b"0123456789abcdef").unwrap();
    fs::write(
        root.join("index.html"),
        b"<html><script>alert(1)</script></html>",
    )
    .unwrap();
    fs::write(root.join("vector.svg"), b"<svg onload=alert(1)></svg>").unwrap();
    fs::write(root.join("app.js"), b"console.log(1);").unwrap();
    fs::write(root.join(".env"), b"SECRET=hunter2").unwrap();
    fs::write(
        root.join(".git/config"),
        b"[core]\nrepositoryformatversion = 0\n",
    )
    .unwrap();
    let outside_secret = base.join("outside.txt");
    fs::write(&outside_secret, b"TOP_SECRET_OUTSIDE").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join(".env"), root.join("link_abs_env")).unwrap();
        std::os::unix::fs::symlink(".env", root.join("link_rel_env")).unwrap();
        std::os::unix::fs::symlink(".git/config", root.join("link_git")).unwrap();
        std::os::unix::fs::symlink("../outside.txt", root.join("link_escape")).unwrap();
        std::os::unix::fs::symlink("hello.txt", root.join("link_ok")).unwrap();

        // Plant a real Unix FIFO (named pipe) inside the shared folder!
        let fifo_path = root.join("planted.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo should succeed on Unix");
        assert!(status.success(), "mkfifo failed");
    }

    let server = ConfinedFolderServer::open(&root, true).unwrap();
    let cancel = CancellationToken::new();
    let empty_headers = http::HeaderMap::new();

    // 1. Default static-site mode (`download_only = false`): regular file + baseline security headers
    let resp = server
        .serve_request(&Method::GET, "/hello.txt", &empty_headers, cancel.clone())
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(resp.headers().get("origin-agent-cluster").unwrap(), "?1");
    assert_eq!(
        resp.headers().get(header::REFERRER_POLICY).unwrap(),
        "same-origin"
    );
    assert!(
        resp.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .is_none()
    );
    assert!(resp.headers().get(header::SET_COOKIE).is_none());
    assert!(resp.headers().get(header::CONTENT_DISPOSITION).is_none());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"0123456789abcdef");

    // 1b. Static-site mode (`download_only = false`, `trusted_site = false`) serves `/` ->
    //     `index.html` and active web assets inline WITH opaque-origin `STATIC_SITE_SANDBOX_CSP`
    //     (strictly without `allow-same-origin`).
    for inline_path in ["/", "/index.html", "/vector.svg", "/app.js"] {
        let resp = server
            .serve_request(&Method::GET, inline_path, &empty_headers, cancel.clone())
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 for {inline_path}"
        );
        assert!(
            resp.headers().get(header::CONTENT_DISPOSITION).is_none(),
            "default static-site mode must serve {inline_path} inline"
        );
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .expect("default static-site active web asset must emit STATIC_SITE_SANDBOX_CSP")
            .to_str()
            .unwrap();
        assert_eq!(csp, STATIC_SITE_SANDBOX_CSP);
        assert!(
            !csp.contains("allow-same-origin"),
            "STATIC_SITE_SANDBOX_CSP must never include allow-same-origin"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(resp.headers().get("origin-agent-cluster").unwrap(), "?1");
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "same-origin"
        );
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
    }

    // 1c. Opt-in `trusted_site = true` drops the sandbox CSP while keeping baseline headers.
    let trusted_server = ConfinedFolderServer::open_with_options(
        &root,
        true,
        false,
        true,
        &hogman_hostd::config::TargetValidationPolicy::default(),
    )
    .unwrap();
    for trusted_path in ["/", "/index.html", "/vector.svg", "/app.js"] {
        let resp = trusted_server
            .serve_request(&Method::GET, trusted_path, &empty_headers, cancel.clone())
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::CONTENT_DISPOSITION).is_none());
        assert!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .is_none(),
            "trusted_site must omit sandbox CSP on {trusted_path}"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(resp.headers().get("origin-agent-cluster").unwrap(), "?1");
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "same-origin"
        );
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
    }

    // 2. Opt-in `download_only = true` mode: never auto-serves `index.html`, emits
    //    `Content-Disposition: attachment` on active web types + `FOLDER_SANDBOX_CSP`!
    let drop_server = ConfinedFolderServer::open_with_options(
        &root,
        true,
        true,
        false,
        &hogman_hostd::config::TargetValidationPolicy::default(),
    )
    .unwrap();
    let drop_root_resp = drop_server
        .serve_request(&Method::GET, "/", &empty_headers, cancel.clone())
        .await;
    assert_eq!(drop_root_resp.status(), StatusCode::OK);
    assert_eq!(
        drop_root_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        FOLDER_SANDBOX_CSP
    );
    let drop_root_body = String::from_utf8(
        drop_root_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        drop_root_body.contains("Index of /"),
        "download_only mode must render directory listing instead of auto-serving index.html"
    );

    for active_path in ["/index.html", "/vector.svg", "/app.js"] {
        let resp = drop_server
            .serve_request(&Method::GET, active_path, &empty_headers, cancel.clone())
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 for {active_path}"
        );
        let disp = resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .expect("download_only active web type must include Content-Disposition: attachment")
            .to_str()
            .unwrap();
        assert!(
            disp.starts_with("attachment;"),
            "got {disp:?} for {active_path}"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            FOLDER_SANDBOX_CSP
        );
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
    }

    // 3. Dotfiles (.git/config, .env) MUST be blocked!
    for dot in ["/.git/config", "/.env"] {
        let resp = server
            .serve_request(&Method::GET, dot, &empty_headers, cancel.clone())
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{dot} must be blocked"
        );
    }

    // 4. Pre-rejected characters & traversal: .., :, \, NUL, trailing /
    for bad in [
        "/../outside.txt",
        "/sub/../../outside.txt",
        "/hello.txt:Zone.Identifier",
        "/sub\\hello.txt",
        "/hello%00.txt",
        "/hello.txt/",
    ] {
        let resp = server
            .serve_request(&Method::GET, bad, &empty_headers, cancel.clone())
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "{bad} must be pre-rejected"
        );
    }

    // 5. Symlink defenses & planted FIFO non-blocking reject (must complete immediately!)
    #[cfg(unix)]
    {
        for blocked_link in [
            "/link_abs_env",
            "/link_rel_env",
            "/link_git",
            "/link_escape",
        ] {
            let resp = server
                .serve_request(&Method::GET, blocked_link, &empty_headers, cancel.clone())
                .await;
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "symlink {blocked_link} must be blocked"
            );
        }

        // Valid intra-folder symlink to non-dot regular file works.
        let ok_link = server
            .serve_request(&Method::GET, "/link_ok", &empty_headers, cancel.clone())
            .await;
        assert_eq!(ok_link.status(), StatusCode::OK);

        // Planted FIFO MUST reject immediately without blocking (timeout 500ms proves no deadlock!).
        let fifo_resp = tokio::time::timeout(
            Duration::from_millis(500),
            server.serve_request(
                &Method::GET,
                "/planted.fifo",
                &empty_headers,
                cancel.clone(),
            ),
        )
        .await
        .expect("planted Unix FIFO must NEVER block/deadlock!");
        assert_eq!(fifo_resp.status(), StatusCode::FORBIDDEN);
    }

    // 6. Single-range Range: -> 206 Partial Content; multi-range amplification -> 416!
    let mut range_ok_headers = http::HeaderMap::new();
    range_ok_headers.insert(header::RANGE, HeaderValue::from_static("bytes=2-6"));
    let r206 = server
        .serve_request(
            &Method::GET,
            "/hello.txt",
            &range_ok_headers,
            cancel.clone(),
        )
        .await;
    assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        r206.headers().get(header::CONTENT_RANGE).unwrap(),
        "bytes 2-6/16"
    );
    let slice = r206.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&slice[..], b"23456");

    let mut multi_range_headers = http::HeaderMap::new();
    multi_range_headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-1, 2-3"));
    let r416 = server
        .serve_request(
            &Method::GET,
            "/hello.txt",
            &multi_range_headers,
            cancel.clone(),
        )
        .await;
    assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn gate3_direct_only_game_host_tcp_and_6b_udp_bridge_and_acl_enforcement() {
    let mut pen = TestPen::new();

    // Local TCP game echo server + local UDP game echo server on the SAME loopback port!
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let game_cancel = CancellationToken::new();

    // Bind a UDP socket on the exact same port (or a dedicated loopback port for TcpUdp test).
    let udp_socket = match UdpSocket::bind(tcp_addr).await {
        Ok(u) => u,
        Err(_) => UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    };
    let udp_addr = udp_socket.local_addr().unwrap();
    let same_port = tcp_addr == udp_addr;

    let tcp_c = game_cancel.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = tcp_c.cancelled() => break,
                r = tcp_listener.accept() => r,
            };
            let Ok((mut s, _)) = acc else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_c = game_cancel.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let r = tokio::select! {
                biased;
                _ = udp_c.cancelled() => break,
                res = udp_socket.recv_from(&mut buf) => res,
            };
            if let Ok((n, from)) = r {
                let _ = udp_socket.send_to(&buf[..n], from).await;
            }
        }
    });

    let game_tcp_fqdn = format!("mine--mypen.{PEN_APEX}");
    let game_udp_fqdn = format!("valh--mypen.{PEN_APEX}");

    let mut shares = vec![ShareConfig {
        fqdn: game_tcp_fqdn.clone(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Game {
            protocol: if same_port {
                GameProtocol::TcpUdp
            } else {
                GameProtocol::Tcp
            },
            target: tcp_addr,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    }];
    shares.push(ShareConfig {
        fqdn: game_udp_fqdn.clone(),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Game {
            protocol: GameProtocol::Udp,
            target: udp_addr,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: true,
    });

    let host_cfg = HostdConfig {
        group_id: pen.group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(pen.host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(pen.state.genesis_hash()),
        pinned_pk_owner: Some(pen.owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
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
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    let host = HostdServer::start(host_cfg, pen.state.clone(), ShareCertResolver::new())
        .await
        .unwrap();
    let host_cancel = CancellationToken::new();
    let host_runner = {
        let host = Arc::clone(&host);
        let c = host_cancel.clone();
        tokio::spawn(async move {
            let _ = host.run(c).await;
        })
    };

    let mut peer1_ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.peer_sk.as_bytes(),
        Vec::new(),
    );
    peer1_ep_cfg.allow_relay_disabled = true;
    peer1_ep_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    peer1_ep_cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let peer1_ep = ManagedPenEndpoint::bind(peer1_ep_cfg).await.unwrap();

    let mut peer2_ep_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.peer2_sk.as_bytes(),
        Vec::new(),
    );
    peer2_ep_cfg.allow_relay_disabled = true;
    peer2_ep_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    peer2_ep_cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let peer2_ep = ManagedPenEndpoint::bind(peer2_ep_cfg).await.unwrap();

    let host_addr = host.local_addr();

    // 1. peer1 connects to Root-Pen TCP game share -> Direct-Path Barrier passes & TCP echoes!
    let tcp_conn = peer1_ep.connect_game(host_addr.clone()).await.unwrap();
    send_game_bind_control(&tcp_conn, &game_tcp_fqdn)
        .await
        .unwrap();
    let (mut g_send, mut g_recv) = tcp_conn.open_bi().await.unwrap();
    g_send.write_all(b"minecraft-chunk-packet").await.unwrap();
    let mut tcp_reply = [0u8; 22];
    g_recv.read_exact(&mut tcp_reply).await.unwrap();
    assert_eq!(&tcp_reply, b"minecraft-chunk-packet");

    // 2. peer1 connects to UDP game share -> 6-byte fragmented 4,000 B datagram round-trip!
    let udp_conn = peer1_ep.connect_game(host_addr.clone()).await.unwrap();
    send_game_bind_control(&udp_conn, &game_udp_fqdn)
        .await
        .unwrap();

    let big_payload: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
    let mds = udp_conn
        .max_datagram_size()
        .expect("QUIC datagrams enabled");
    let mut fragmenter = UdpFragmenter::new();
    let frames = fragmenter.fragment(&big_payload, mds).unwrap();
    assert!(
        frames.len() >= 4,
        "4000B UDP packet must span multiple 6B-headed fragments"
    );

    for f in frames {
        udp_conn.send_datagram(f).unwrap();
    }

    let mut reassembler = UdpReassembler::new();
    let echoed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let raw = udp_conn.read_datagram().await.unwrap();
            if let Some(full) = reassembler.push_now(raw).unwrap() {
                return full;
            }
        }
    })
    .await
    .expect("fragmented 4000B UDP datagram must echo back via hostd 6B bridge");
    assert_eq!(&echoed[..], &big_payload[..]);

    // 3. Live Root-Pen kick terminates peer1's TCP and UDP game connections immediately!
    let kick = pen.sign_root_kick(pen.peer_pk);
    host.acl().apply_log_entry(kick, None).await.unwrap();

    let udp_closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if udp_conn.is_closed() && tcp_conn.is_closed() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("ALPN_GAME connections must close immediately on Root-Pen kick");
    assert!(udp_closed);

    peer1_ep.shutdown().await;
    peer2_ep.shutdown().await;
    host_cancel.cancel();
    let _ = host_runner.await;
    game_cancel.cancel();
}

#[tokio::test]
async fn gate3_registry_watch_stream_revocation_and_ack_delivery() {
    use hogman_dag::RevocationAck;
    use hogman_hostd::acl::{AclScope, spawn_registry_watch_loop};
    use hogman_hostd::config::RegistryWatchConfig;

    let mut pen = TestPen::new();
    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );

    // Register an active Root-Pen session BEFORE revocation arrives via registry watch stream.
    let root_guard = acl
        .register_and_authorize(pen.peer_pk, AclScope::RootPen)
        .await
        .unwrap();

    let kick_entry = pen.sign_root_kick(pen.peer_pk);
    let watch_line = format!(
        "event: log_entry\ndata: {}\n\n",
        serde_json::to_string(&LogPushItem::from_entry(&kick_entry, None).unwrap()).unwrap()
    );

    let ack_slot: Arc<Mutex<Option<RevocationAck>>> = Arc::new(Mutex::new(None));
    let ack_slot_srv = Arc::clone(&ack_slot);
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel::<()>();
    let ack_notify = Arc::new(Mutex::new(Some(ack_tx)));

    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let reg_cancel = CancellationToken::new();
    let reg_c = reg_cancel.clone();

    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = reg_c.cancelled() => break,
                r = reg_listener.accept() => r,
            };
            let Ok((tcp, _)) = acc else {
                break;
            };
            let line = watch_line.clone();
            let ack_slot_conn = Arc::clone(&ack_slot_srv);
            let notify_conn = Arc::clone(&ack_notify);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let line = line.clone();
                    let ack_slot_req = Arc::clone(&ack_slot_conn);
                    let notify_req = Arc::clone(&notify_conn);
                    async move {
                        if req.method() == Method::GET && req.uri().path().ends_with("/watch") {
                            assert!(req.headers().contains_key("x-hogman-pubkey"));
                            assert!(req.headers().contains_key("x-hogman-signature"));
                            return Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(http::header::CONTENT_TYPE, "text/event-stream")
                                    .body(Full::new(Bytes::from(line)))
                                    .unwrap(),
                            );
                        }
                        if (req.method() == Method::PUT || req.method() == Method::POST)
                            && req.uri().path().ends_with("/revocation-ack")
                        {
                            assert!(req.headers().contains_key("x-hogman-pubkey"));
                            assert!(req.headers().contains_key("x-hogman-signature"));
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let ack = RevocationAck::from_canonical_cbor(&body).unwrap();
                            ack.verify().unwrap();
                            *ack_slot_req.lock().await = Some(ack);
                            if let Some(tx) = notify_req.lock().await.take() {
                                let _ = tx.send(());
                            }
                            return Ok(Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let watch_cancel = CancellationToken::new();
    let watch_handle = spawn_registry_watch_loop(
        Arc::clone(&acl),
        RegistryWatchConfig {
            registry_url: Url::parse(&format!("http://{reg_addr}")).unwrap(),
            initial_backoff_ms: 100,
            max_backoff_ms: 500,
            allow_insecure_http: true,
        },
        reqwest::Client::new(),
        watch_cancel.clone(),
    );

    // Root-Pen token MUST cancel immediately upon receiving the watch stream entry!
    tokio::time::timeout(Duration::from_secs(3), root_guard.token().cancelled())
        .await
        .expect("registry watch stream must cancel kicked Root-Pen session");

    // Signed RevocationAck MUST be posted back and verified!
    tokio::time::timeout(Duration::from_secs(3), ack_rx)
        .await
        .expect("hostd must post signed RevocationAck to registry")
        .unwrap();
    let received_ack = ack_slot.lock().await.clone().unwrap();
    assert_eq!(received_ack.body.acked_seq, kick_entry.body.seq);
    assert_eq!(received_ack.body.host_pubkey, pen.host_pk);

    // Zero cloud kill-switch: stopping the registry MUST preserve the local revocation of
    // pen.peer_pk while continuing to serve authorized peer2 locally offline!
    reg_cancel.cancel();
    assert!(
        acl.register_and_authorize(pen.peer_pk, AclScope::RootPen)
            .await
            .is_err(),
        "revoked peer must stay rejected locally while registry is offline"
    );
    let offline_guard = acl
        .register_and_authorize(pen.peer2_sk.public_key(), AclScope::RootPen)
        .await
        .expect("hostd must continue serving authorized peers locally while registry is offline");
    assert!(!offline_guard.is_cancelled());

    watch_cancel.cancel();
    let _ = watch_handle.await;
}

#[cfg(unix)]
#[tokio::test]
async fn gate3_sealed_sidecar_unix_bridge_end_to_end() {
    use hogman_hostd::sidecar::{
        BridgeConfig, UnixPeerCredPolicy, UnixSocketAccessMode, run_bridge,
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let pen = TestPen::new();
    let ca = TestCa::new();
    let app_fqdn = format!("sealed--mypen.{PEN_APEX}");

    let (up_addr, _seen, up_cancel) = spawn_echo_http_upstream(Vec::new(), None).await;

    let base = PathBuf::from("/tmp").join(format!(
        "hgs-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let sock_dir = base.join("in");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = fs::metadata(&sock_dir).unwrap().uid();
    let sock_path = sock_dir.join("app.sock");

    let bridge_cfg = BridgeConfig::new(
        sock_path.to_str().unwrap(),
        &up_addr.to_string(),
        UnixSocketAccessMode::PrivateOwnerOnly,
        UnixPeerCredPolicy::exact_uid(uid),
        16,
    )
    .unwrap();
    let bridge_cancel = CancellationToken::new();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let bridge_task = tokio::spawn(run_bridge(
        bridge_cfg,
        bridge_cancel.clone(),
        Some(ready_tx),
    ));
    ready_rx.await.unwrap();

    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&app_fqdn, ca.issue_single_san(&app_fqdn));
    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );
    let proxy = HttpProxyServer::new(
        acl,
        resolver,
        HttpProxyConfig::default(),
        RootCertStore::empty(),
    )
    .unwrap();

    proxy
        .register_share(&ShareConfig {
            fqdn: app_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::UnixSocket {
                path: sock_path.clone(),
                upstream_host: Some("sealed-internal.local".to_owned()),
                access_mode: UnixSocketAccessMode::PrivateOwnerOnly,
                peer_cred_policy: UnixPeerCredPolicy::exact_uid(uid),
            },
            identity_headers: IdentityHeaderConfig { enabled: true },
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    let req = Request::builder()
        .method(Method::GET)
        .uri("/sealed-check")
        .version(Version::HTTP_11)
        .header(header::HOST, &app_fqdn)
        .header(
            HeaderName::from_bytes(b"x-hogman-peer-id").unwrap(),
            "spoofed",
        )
        .body(Empty::new())
        .unwrap();
    let resp = send_http1_over_tls(&proxy, &ca, pen.peer_pk, &app_fqdn, &app_fqdn, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("origin-agent-cluster").unwrap(), "?1");
    let body_json: BTreeMap<String, String> = serde_json::from_slice(resp.body()).unwrap();
    assert_eq!(
        body_json.get("host").map(String::as_str),
        Some("sealed-internal.local")
    );
    assert_eq!(
        body_json.get("x-hogman-peer-id").map(String::as_str),
        Some(hex::encode(pen.peer_pk.as_bytes()).as_str())
    );

    bridge_cancel.cancel();
    let _ = bridge_task.await;
    up_cancel.cancel();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn gate3_https_upstream_spki_pin_and_wss_upgrade_permit_transfer() {
    use hogman_hostd::http_proxy::{build_tls_acceptor, spki_sha256_hex};

    let mut pen = TestPen::new();
    let ca = TestCa::new();

    // 1. Self-signed HTTPS upstream server on loopback with known leaf SPKI SHA-256 pin.
    let up_key = rcgen::KeyPair::generate().unwrap();
    let up_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let up_cert = up_params.self_signed(&up_key).unwrap();
    let good_pin = spki_sha256_hex(up_cert.der().as_ref()).unwrap();
    let bad_pin = "0".repeat(64);

    let up_resolver = ShareCertResolver::new();
    // Single-cert TLS server for self-signed upstream (IP SAN connect has no DNS SNI).
    let up_key_der = rustls_pki_types::PrivateKeyDer::try_from(up_key.serialize_der()).unwrap();
    let up_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![up_cert.der().clone()], up_key_der)
    .unwrap();
    let up_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(up_tls_cfg));
    let _ = build_tls_acceptor(up_resolver); // sanity check

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_cancel = CancellationToken::new();
    let up_c = up_cancel.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = up_c.cancelled() => break,
                r = up_listener.accept() => r,
            };
            let Ok((tcp, _)) = acc else {
                break;
            };
            let acceptor = up_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"pinned-https-ok")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let good_fqdn = format!("pinok--mypen.{PEN_APEX}");
    let bad_fqdn = format!("pinbad--mypen.{PEN_APEX}");
    let ws_fqdn = format!("wscap--ops--mypen.{PEN_APEX}");
    let (ws_addr, ws_cancel) = spawn_ws_echo_upstream("cap").await;

    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&good_fqdn, ca.issue_single_san(&good_fqdn));
    resolver.insert_cert(&bad_fqdn, ca.issue_single_san(&bad_fqdn));
    resolver.insert_cert(&ws_fqdn, ca.issue_single_san(&ws_fqdn));

    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );
    let proxy = HttpProxyServer::new(
        Arc::clone(&acl),
        resolver,
        HttpProxyConfig {
            max_streams_per_peer: 1, // Strict cap = 1 to verify wss:// upgrade holds the permit!
            ..HttpProxyConfig::default()
        },
        RootCertStore::empty(),
    )
    .unwrap();

    proxy
        .register_share(&ShareConfig {
            fqdn: good_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Https {
                url: Url::parse(&format!("https://{up_addr}")).unwrap(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: Some(good_pin),
                upstream_server_name: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    proxy
        .register_share(&ShareConfig {
            fqdn: bad_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Https {
                url: Url::parse(&format!("https://{up_addr}")).unwrap(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: Some(bad_pin),
                upstream_server_name: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    proxy
        .register_share(&ShareConfig {
            fqdn: ws_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(ws_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // Matching SPKI pin -> 200 OK
    let req_good = Request::builder()
        .method(Method::GET)
        .uri("/")
        .version(Version::HTTP_11)
        .header(header::HOST, &good_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp_good =
        send_http1_over_tls(&proxy, &ca, pen.peer_pk, &good_fqdn, &good_fqdn, req_good).await;
    assert_eq!(resp_good.status(), StatusCode::OK);
    assert_eq!(&resp_good.body()[..], b"pinned-https-ok");

    // Wrong SPKI pin -> fails closed with 502 Bad Gateway!
    let req_bad = Request::builder()
        .method(Method::GET)
        .uri("/")
        .version(Version::HTTP_11)
        .header(header::HOST, &bad_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp_bad =
        send_http1_over_tls(&proxy, &ca, pen.peer_pk, &bad_fqdn, &bad_fqdn, req_bad).await;
    assert_eq!(resp_bad.status(), StatusCode::BAD_GATEWAY);

    // 2. Verify hyper 1.x wss:// upgrade retains peer permit AFTER serve_connection() returns!
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let proxy_ws = Arc::clone(&proxy);
    let ws_fqdn_srv = ws_fqdn.clone();
    let srv_cancel = CancellationToken::new();
    let srv_cancel_task = srv_cancel.clone();
    tokio::spawn(async move {
        let _ = proxy_ws
            .handle_tls_stream(pen.peer_pk, ws_fqdn_srv, server_io, srv_cancel_task)
            .await;
    });

    let connector = ca.client_tls_connector(vec![b"http/1.1".to_vec()]);
    let tls_client = connector
        .connect(ServerName::try_from(ws_fqdn.clone()).unwrap(), client_io)
        .await
        .unwrap();
    let (mut ws, up_resp) = tokio_websockets::ClientBuilder::new()
        .uri(&format!("wss://{ws_fqdn}/ws"))
        .unwrap()
        .connect_on(tls_client)
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    // Exchange one frame so upgrade task is definitely running and serve_connection() has returned.
    ws.send(tokio_websockets::Message::text("hold-permit"))
        .await
        .unwrap();
    let msg = ws.next().await.unwrap().unwrap();
    assert_eq!(msg.as_text(), Some("cap:hold-permit"));

    // While WS is open, a 2nd concurrent stream from pen.peer_pk MUST fail per-peer cap = 1!
    let (_c2, s2) = tokio::io::duplex(4096);
    let second_res = proxy
        .handle_tls_stream(pen.peer_pk, good_fqdn.clone(), s2, CancellationToken::new())
        .await;
    assert!(
        second_res.is_err(),
        "upgraded wss:// task must retain per-peer concurrency permit"
    );

    // Close the first WS cleanly from the client -> copy_bidirectional exits and releases the
    // per-peer concurrency permit!
    let _ = ws.close().await;
    drop(ws);
    srv_cancel.cancel();

    // Give the cancelled upgrade task a brief moment to drop its Arc<OwnedSemaphorePermit>.
    let mut recovered = false;
    for _ in 0..20 {
        let req_after = Request::builder()
            .method(Method::GET)
            .uri("/")
            .version(Version::HTTP_11)
            .header(header::HOST, &good_fqdn)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let (c_after, s_after) = tokio::io::duplex(64 * 1024);
        let p_after = Arc::clone(&proxy);
        let f_after = good_fqdn.clone();
        let h = tokio::spawn(async move {
            p_after
                .handle_tls_stream(pen.peer_pk, f_after, s_after, CancellationToken::new())
                .await
        });
        let conn_res = ca
            .client_tls_connector(vec![b"http/1.1".to_vec()])
            .connect(ServerName::try_from(good_fqdn.clone()).unwrap(), c_after)
            .await;
        if let Ok(tls) = conn_res {
            let (mut snd, c) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            let ct = tokio::spawn(async move {
                let _ = c.await;
            });
            let r = snd.send_request(req_after).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            ct.abort();
            let _ = h.await;
            recovered = true;
            break;
        }
        let _ = h.await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recovered,
        "peer concurrency permit must be released after wss:// clean teardown"
    );

    // Open a second wss:// upgrade, then kick peer from pen -> WS tears down immediately AND
    // releases its permit so the next call fails with Forbidden (ACL revoked), NOT permit exhaustion!
    let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
    let proxy_ws2 = Arc::clone(&proxy);
    let ws_fqdn_srv2 = ws_fqdn.clone();
    let srv_cancel2 = CancellationToken::new();
    tokio::spawn(async move {
        let _ = proxy_ws2
            .handle_tls_stream(pen.peer_pk, ws_fqdn_srv2, server_io2, srv_cancel2)
            .await;
    });
    let tls_client2 = ca
        .client_tls_connector(vec![b"http/1.1".to_vec()])
        .connect(ServerName::try_from(ws_fqdn.clone()).unwrap(), client_io2)
        .await
        .unwrap();
    let (mut ws2, up_resp2) = tokio_websockets::ClientBuilder::new()
        .uri(&format!("wss://{ws_fqdn}/ws"))
        .unwrap()
        .connect_on(tls_client2)
        .await
        .unwrap();
    assert_eq!(up_resp2.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws2.send(tokio_websockets::Message::text("hold-permit-kick"))
        .await
        .unwrap();
    let msg2 = ws2.next().await.unwrap().unwrap();
    assert_eq!(msg2.as_text(), Some("cap:hold-permit-kick"));

    let kick = pen.sign_root_kick(pen.peer_pk);
    acl.apply_log_entry(kick, None).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(m)) = ws2.next().await {
            if m.is_close() {
                break;
            }
        }
    })
    .await;

    let mut saw_forbidden = false;
    for _ in 0..20 {
        let (_c_after, s_after) = tokio::io::duplex(4096);
        let res = proxy
            .handle_tls_stream(
                pen.peer_pk,
                good_fqdn.clone(),
                s_after,
                CancellationToken::new(),
            )
            .await;
        if matches!(res, Err(hogman_hostd::HostdError::Forbidden(_))) {
            saw_forbidden = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_forbidden,
        "peer concurrency permit must be released after wss:// kick teardown (expected Forbidden, not permit exhaustion)"
    );

    ws_cancel.cancel();
    up_cancel.cancel();
}

// ============================================================================
// Red Team B Regression Tests (B-H1, B-H3, B-H4, B-H5, B-H6)
// ============================================================================

#[tokio::test]
async fn regression_bh1_blocks_h2c_upgrade_smuggling_invalid_101_and_connection_stripping() {
    let pen = TestPen::new();
    let ca = TestCa::new();
    let rfc_ws_key = "dGhlIHNhbXBsZSBub25jZQ==";

    // 1. Echo upstream to inspect exact headers forwarded by hostd.
    let (echo_addr, seen_headers, echo_cancel) = spawn_echo_http_upstream(vec![], None).await;

    // 2. Rogue raw-TCP upstreams that return invalid 101 Switching Protocols responses:
    //    (a) 101 Upgrade: h2c
    //    (b) 101 Upgrade: websocket with wrong Sec-WebSocket-Accept
    let spawn_rogue_101_upstream = |raw_response: &'static str| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let entered_tunnel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let entered_clone = Arc::clone(&entered_tunnel);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut tcp, _)) = accepted else {
                    break;
                };
                let entered = Arc::clone(&entered_clone);
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let _ = tcp.read(&mut req_buf).await;
                    let _ = tcp.write_all(raw_response.as_bytes()).await;
                    let _ = tcp.flush().await;
                    // If the proxy foolishly entered copy_bidirectional, a post-101 payload
                    // from the client would arrive here.
                    let mut probe = [0u8; 16];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(200), tcp.read(&mut probe)).await
                        && n > 0
                    {
                        entered.store(true, std::sync::atomic::Ordering::Release);
                    }
                });
            }
        });
        (addr, entered_tunnel, cancel)
    };

    let (h2c_101_addr, h2c_entered, h2c_cancel) = spawn_rogue_101_upstream(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
    )
    .await;
    let (bad_accept_addr, bad_accept_entered, bad_accept_cancel) = spawn_rogue_101_upstream(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
    )
    .await;

    let echo_fqdn = format!("bh1echo--mypen.{PEN_APEX}");
    let h2c_fqdn = format!("bh1h2c--mypen.{PEN_APEX}");
    let badacc_fqdn = format!("bh1badacc--mypen.{PEN_APEX}");

    let resolver = ShareCertResolver::new();
    for fqdn in [&echo_fqdn, &h2c_fqdn, &badacc_fqdn] {
        resolver.insert_cert(fqdn, ca.issue_single_san(fqdn));
    }

    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );
    let proxy = HttpProxyServer::new(
        Arc::clone(&acl),
        resolver,
        HttpProxyConfig::default(),
        RootCertStore::empty(),
    )
    .unwrap();

    proxy
        .register_share(&ShareConfig {
            fqdn: echo_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(echo_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig { enabled: true },
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: h2c_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(h2c_101_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: badacc_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(bad_accept_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // (a) Upgrade: websocket + Upgrade: h2c + HTTP2-Settings MUST NOT be treated as WS upgrade
    //     and MUST NEVER forward Upgrade/HTTP2-Settings or enter copy_bidirectional!
    let smuggle_req = Request::builder()
        .method(Method::GET)
        .uri("/smuggle")
        .version(Version::HTTP_11)
        .header(header::HOST, &echo_fqdn)
        .header(header::CONNECTION, "Upgrade, HTTP2-Settings")
        .header(header::UPGRADE, "websocket")
        .header(header::UPGRADE, "h2c")
        .header("http2-settings", "AAMAAABkAARAAAAAAAIAAAAA")
        .header(header::SEC_WEBSOCKET_KEY, rfc_ws_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(Empty::new())
        .unwrap();
    let smuggle_resp = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &echo_fqdn,
        &echo_fqdn,
        smuggle_req,
    )
    .await;
    assert_eq!(smuggle_resp.status(), StatusCode::OK);
    let forwarded = seen_headers.lock().await.last().unwrap().clone();
    assert!(
        !forwarded.contains_key("upgrade"),
        "Upgrade header must be stripped on dual Upgrade: websocket + h2c"
    );
    assert!(
        !forwarded.contains_key("http2-settings"),
        "HTTP2-Settings must never reach upstream"
    );
    assert!(
        !forwarded.contains_key("connection"),
        "Connection header must be stripped on non-WS request"
    );

    // Even if a rogue upstream replies `101 Upgrade: h2c` to the smuggled request,
    // hostd returns 502 Bad Gateway and never enters copy_bidirectional!
    let smuggle_to_101 = Request::builder()
        .method(Method::GET)
        .uri("/smuggle")
        .version(Version::HTTP_11)
        .header(header::HOST, &h2c_fqdn)
        .header(header::CONNECTION, "Upgrade, HTTP2-Settings")
        .header(header::UPGRADE, "websocket")
        .header(header::UPGRADE, "h2c")
        .header("http2-settings", "AAMAAABkAARAAAAAAAIAAAAA")
        .header(header::SEC_WEBSOCKET_KEY, rfc_ws_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(Empty::new())
        .unwrap();
    let smuggle_101_resp = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &h2c_fqdn,
        &h2c_fqdn,
        smuggle_to_101,
    )
    .await;
    assert_eq!(smuggle_101_resp.status(), StatusCode::BAD_GATEWAY);
    assert!(!h2c_entered.load(std::sync::atomic::Ordering::Acquire));

    // (b1) Valid WS upgrade request against upstream replying `101 Upgrade: h2c` -> 502 Bad Gateway!
    let valid_ws_h2c_req = Request::builder()
        .method(Method::GET)
        .uri("/ws")
        .version(Version::HTTP_11)
        .header(header::HOST, &h2c_fqdn)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_KEY, rfc_ws_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(Empty::new())
        .unwrap();
    let resp_h2c_101 = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &h2c_fqdn,
        &h2c_fqdn,
        valid_ws_h2c_req,
    )
    .await;
    assert_eq!(resp_h2c_101.status(), StatusCode::BAD_GATEWAY);
    assert!(!h2c_entered.load(std::sync::atomic::Ordering::Acquire));

    // (b2) Valid WS upgrade request against upstream replying wrong Sec-WebSocket-Accept -> 502!
    let valid_ws_badacc_req = Request::builder()
        .method(Method::GET)
        .uri("/ws")
        .version(Version::HTTP_11)
        .header(header::HOST, &badacc_fqdn)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_KEY, rfc_ws_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(Empty::new())
        .unwrap();
    let resp_badacc_101 = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &badacc_fqdn,
        &badacc_fqdn,
        valid_ws_badacc_req,
    )
    .await;
    assert_eq!(resp_badacc_101.status(), StatusCode::BAD_GATEWAY);
    assert!(!bad_accept_entered.load(std::sync::atomic::Ordering::Acquire));

    // (c) `Connection: Upgrade, X-Hogman-Peer-Id` MUST NOT forward `X-Hogman-Peer-Id` inside
    //     `Connection:` to upstream, AND MUST still inject the verified `X-Hogman-Peer-Id`!
    let conn_strip_req = Request::builder()
        .method(Method::GET)
        .uri("/ws")
        .version(Version::HTTP_11)
        .header(header::HOST, &echo_fqdn)
        .header(header::CONNECTION, "Upgrade, X-Hogman-Peer-Id")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_KEY, rfc_ws_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header("x-hogman-peer-id", "attacker-spoof")
        .body(Empty::new())
        .unwrap();
    let conn_strip_resp = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &echo_fqdn,
        &echo_fqdn,
        conn_strip_req,
    )
    .await;
    assert_eq!(conn_strip_resp.status(), StatusCode::OK);
    let ws_forwarded = seen_headers.lock().await.last().unwrap().clone();
    assert_eq!(
        ws_forwarded.get("connection").map(String::as_str),
        Some("Upgrade"),
        "Connection header forwarded upstream must be canonical 'Upgrade' only, never listing X-Hogman-Peer-Id"
    );
    assert_eq!(
        ws_forwarded.get("upgrade").map(String::as_str),
        Some("websocket")
    );
    assert_eq!(
        ws_forwarded.get("x-hogman-peer-id").map(String::as_str),
        Some(hex::encode(pen.peer_pk.as_bytes()).as_str()),
        "verified X-Hogman-Peer-Id must remain intact after stripping Connection tokens"
    );

    echo_cancel.cancel();
    h2c_cancel.cancel();
    bad_accept_cancel.cancel();
}

#[tokio::test]
async fn regression_bh3_apply_log_entry_equivocation_kills_active_wss_and_batch_is_race_free() {
    use hogman_dag::DagError;
    use hogman_hostd::HostdError;
    use hogman_hostd::acl::{ConnectionCloser, HOSTD_CLOSE_CODE_FROZEN};

    #[derive(Debug, Default)]
    struct MockCloser {
        closed_code: std::sync::atomic::AtomicU32,
    }
    impl ConnectionCloser for MockCloser {
        fn close_connection(&self, error_code: u32, _reason: &[u8]) {
            self.closed_code
                .store(error_code, std::sync::atomic::Ordering::Release);
        }
    }

    let pen = TestPen::new();
    let ca = TestCa::new();
    let (ws_addr, ws_cancel) = spawn_ws_echo_upstream("equiv").await;
    let ws_fqdn = format!("equiv--ops--mypen.{PEN_APEX}");

    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&ws_fqdn, ca.issue_single_san(&ws_fqdn));

    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );
    let proxy = HttpProxyServer::new(
        Arc::clone(&acl),
        resolver,
        HttpProxyConfig::default(),
        RootCertStore::empty(),
    )
    .unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: ws_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(ws_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // Register a mock connection closer AND establish a live active wss:// session.
    let closer = Arc::new(MockCloser::default());
    let _conn_guard = acl
        .register_and_authorize_connection(
            pen.peer_pk,
            Arc::clone(&closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let proxy_ws = Arc::clone(&proxy);
    let ws_fqdn_srv = ws_fqdn.clone();
    let srv_cancel = CancellationToken::new();
    tokio::spawn(async move {
        let _ = proxy_ws
            .handle_tls_stream(pen.peer_pk, ws_fqdn_srv, server_io, srv_cancel)
            .await;
    });

    let tls_client = ca
        .client_tls_connector(vec![b"http/1.1".to_vec()])
        .connect(ServerName::try_from(ws_fqdn.clone()).unwrap(), client_io)
        .await
        .unwrap();
    let (mut ws, up_resp) = tokio_websockets::ClientBuilder::new()
        .uri(&format!("wss://{ws_fqdn}/ws"))
        .unwrap()
        .connect_on(tls_client)
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    ws.send(tokio_websockets::Message::text("before-equiv"))
        .await
        .unwrap();
    let msg = ws.next().await.unwrap().unwrap();
    assert_eq!(msg.as_text(), Some("equiv:before-equiv"));

    // Craft an active-epoch equivocation: conflicting entry signed by active pk_owner at seq 3!
    let seq2_hash = pen.state.entry_hash(2).unwrap();
    let conflicting_e3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: 3,
        prev_hash: seq2_hash,
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: pen.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CommitOwnerEk(hogman_dag::CommitOwnerEkOp {
            owner_ek_hash: [0xEE; 32],
        }),
    }
    .sign(&pen.owner_sk)
    .unwrap();

    // Direct call to `apply_log_entry` MUST freeze pen AND immediately terminate active sessions!
    let err = acl.apply_log_entry(conflicting_e3, None).await.unwrap_err();
    assert!(matches!(
        err,
        HostdError::Dag(DagError::Equivocation {
            owner_epoch: 1,
            seq: 3
        })
    ));
    assert!(acl.is_frozen().await);
    assert_eq!(
        closer
            .closed_code
            .load(std::sync::atomic::Ordering::Acquire),
        HOSTD_CLOSE_CODE_FROZEN,
        "active connection must be closed with HOSTD_CLOSE_CODE_FROZEN on equivocation"
    );

    // Active wss:// session MUST terminate immediately!
    let terminated = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(m)) = ws.next().await {
            if m.is_close() {
                break;
            }
        }
    })
    .await;
    assert!(
        terminated.is_ok(),
        "active wss:// session must be terminated immediately on apply_log_entry equivocation"
    );

    // Part 2: Concurrent `ingest_log_batch` race test — overlapping batches must never abort
    // valid trailing entries when an earlier entry is concurrently applied!
    let mut pen2 = TestPen::new();
    let acl2 = test_pinned_acl(
        pen2.state.clone(),
        pen2.host_pk,
        Some(pen2.host_sk.clone()),
        None,
    );
    let e4 = pen2.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(hogman_dag::CommitOwnerEkOp {
            owner_ek_hash: [0x11; 32],
        }),
    );
    pen2.state.apply_entry(e4.clone(), None).unwrap();
    let e5 = pen2.sign_root_kick(pen2.peer2_sk.public_key());

    let (r1, r2) = tokio::join!(
        acl2.ingest_log_batch(vec![(e4.clone(), None)]),
        acl2.ingest_log_batch(vec![(e4.clone(), None), (e5.clone(), None)]),
    );
    assert!(
        r1.is_ok(),
        "concurrent single-entry push must succeed: {r1:?}"
    );
    assert!(
        r2.is_ok(),
        "concurrent overlapping batch must skip duplicate e4 and still apply e5: {r2:?}"
    );
    assert_eq!(acl2.head_seq().await, 5);

    ws_cancel.cancel();
}

#[tokio::test]
async fn regression_bh4_revocation_push_timeout_bounded_incremental_read_and_semaphore_cap() {
    use hogman_hostd::acl::{
        MAX_CONCURRENT_REVOCATION_PUSHES, MAX_LOG_PUSH_FRAME_BYTES,
        handle_direct_log_push_stream_with_timeout, read_bounded_frame_into,
    };

    let pen = TestPen::new();
    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );

    // 1. Stalled 4 MiB length header: MUST time out promptly AND never allocate 4 MiB!
    let (mut client_a, mut server_a) = tokio::io::duplex(256);
    client_a
        .write_all(&(MAX_LOG_PUSH_FRAME_BYTES as u32).to_be_bytes())
        .await
        .unwrap();
    client_a.write_all(b"partial-16-bytes").await.unwrap();
    client_a.flush().await.unwrap();

    let mut buf = Vec::new();
    let start = std::time::Instant::now();
    let err = read_bounded_frame_into(
        &mut server_a,
        &mut buf,
        MAX_LOG_PUSH_FRAME_BYTES,
        Duration::from_millis(120),
    )
    .await
    .unwrap_err();
    let elapsed = start.elapsed();
    assert!(
        err.to_string().contains("timed out"),
        "expected read timeout error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "timeout took unexpectedly long: {elapsed:?}"
    );
    assert!(
        buf.capacity() <= 8192,
        "bounded incremental read must NEVER pre-allocate 4 MiB (capacity was {})",
        buf.capacity()
    );
    drop(client_a);

    // 2. Truncated 4 MiB length header (EOF after 8 bytes): rejected without 4 MiB alloc!
    let (mut client_b, mut server_b) = tokio::io::duplex(256);
    client_b
        .write_all(&(MAX_LOG_PUSH_FRAME_BYTES as u32).to_be_bytes())
        .await
        .unwrap();
    client_b.write_all(b"12345678").await.unwrap();
    drop(client_b);

    let mut buf_trunc = Vec::new();
    let trunc_err = read_bounded_frame_into(
        &mut server_b,
        &mut buf_trunc,
        MAX_LOG_PUSH_FRAME_BYTES,
        Duration::from_secs(2),
    )
    .await
    .unwrap_err();
    assert!(
        trunc_err.to_string().contains("truncated"),
        "expected truncated frame error, got: {trunc_err}"
    );
    assert!(
        buf_trunc.capacity() <= 8192,
        "truncated frame read must never allocate 4 MiB (capacity was {})",
        buf_trunc.capacity()
    );

    // 3. `handle_direct_log_push_stream_with_timeout` times out on stalled 4 MiB header!
    let (mut client_c, server_c) = tokio::io::duplex(256);
    client_c
        .write_all(&(MAX_LOG_PUSH_FRAME_BYTES as u32).to_be_bytes())
        .await
        .unwrap();
    let push_err =
        handle_direct_log_push_stream_with_timeout(&acl, server_c, Duration::from_millis(120))
            .await
            .unwrap_err();
    assert!(push_err.to_string().contains("timed out"));
    drop(client_c);

    // 4. Real HostdServer ALPN_REVOCATION_PUSH concurrency semaphore cap (16 permits):
    //    16 stalled pushes occupy all 16 permits; the 17th MUST be rejected immediately!
    assert_eq!(MAX_CONCURRENT_REVOCATION_PUSHES, 16);
    let host_cfg = HostdConfig {
        group_id: pen.group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(pen.host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(pen.state.genesis_hash()),
        pinned_pk_owner: Some(pen.owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: "app--pen.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:18080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }],
        max_streams_per_peer: 32,
        max_requests_per_share: 32,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };
    let hostd = HostdServer::start(host_cfg, pen.state.clone(), ShareCertResolver::new())
        .await
        .unwrap();
    let host_addr = hostd.local_addr();
    let host_cancel = CancellationToken::new();
    let host_run = Arc::clone(&hostd);
    let host_cancel_clone = host_cancel.clone();
    let host_task = tokio::spawn(async move {
        let _ = host_run.run(host_cancel_clone).await;
    });

    let mut attacker_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.peer_sk.as_bytes(),
        Vec::new(),
    );
    attacker_cfg.allow_relay_disabled = true;
    attacker_cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    attacker_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    let attacker_ep = ManagedPenEndpoint::bind(attacker_cfg).await.unwrap();

    // Open 16 concurrent stalled ALPN_REVOCATION_PUSH connections holding all 16 permits.
    let mut stalled = Vec::with_capacity(MAX_CONCURRENT_REVOCATION_PUSHES);
    for _ in 0..MAX_CONCURRENT_REVOCATION_PUSHES {
        let conn = attacker_ep
            .connect(host_addr.clone(), ALPN_REVOCATION_PUSH)
            .await
            .unwrap();
        let (mut send, recv) = conn.open_bi().await.unwrap();
        send.write_all(&(MAX_LOG_PUSH_FRAME_BYTES as u32).to_be_bytes())
            .await
            .unwrap();
        stalled.push((conn, send, recv));
    }

    // Give hostd accept loop a brief moment to acquire all 16 permits.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 17th connection MUST be closed promptly by the 16-permit semaphore guard!
    let excess_conn = attacker_ep
        .connect(host_addr.clone(), ALPN_REVOCATION_PUSH)
        .await
        .unwrap();
    let closed_fast =
        tokio::time::timeout(Duration::from_secs(2), excess_conn.inner().closed()).await;
    assert!(
        closed_fast.is_ok(),
        "17th concurrent ALPN_REVOCATION_PUSH connection must be rejected immediately"
    );

    drop(stalled);
    host_cancel.cancel();
    let _ = host_task.await;
    attacker_ep.shutdown().await;
}

#[tokio::test]
async fn regression_bh5_runtime_revocation_persisted_atomically_and_enforced_offline() {
    use hogman_hostd::acl::{
        AclScope, load_authority_state_from_file_with_pin, save_authority_state_to_file,
    };

    let mut pen = TestPen::new();
    let genesis_hash = pen.state.genesis_hash();
    let genesis_pk_owner = pen.owner_sk.public_key();
    let base = std::env::temp_dir().join(format!(
        "hogman-bh5-persist-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&base).unwrap();
    let log_path = base.join("authority.json");

    // Persist initial state (seq 3) to authority_log_path.
    save_authority_state_to_file(&log_path, &pen.state).unwrap();

    // Load into AclController wired with durable persistence path.
    let (initial_state, min_epoch) =
        load_authority_state_from_file_with_pin(&log_path, &genesis_hash, &genesis_pk_owner, 1)
            .unwrap();
    assert_eq!(min_epoch, 1);
    let acl = test_pinned_acl(
        initial_state,
        pen.host_pk,
        Some(pen.host_sk.clone()),
        Some(log_path.clone()),
    );

    // Peer is initially authorized.
    assert!(
        acl.register_and_authorize(pen.peer_pk, AclScope::RootPen)
            .await
            .is_ok()
    );

    // Apply a runtime Root-Pen kick via apply_log_entry!
    let kick_entry = pen.sign_root_kick(pen.peer_pk);
    let outcome = acl.apply_log_entry(kick_entry, None).await.unwrap();
    assert!(
        outcome.ack.is_some(),
        "RevocationAck must be emitted after persistence"
    );
    assert_eq!(outcome.seq, 4);

    // Verify file exists with strict 0600 permissions on Unix and zero leftover .tmp files!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "persisted authority log must be 0600 on Unix");
    }
    let leftover_tmps: Vec<_> = fs::read_dir(&base)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic rename must leave zero temp files behind"
    );

    // Simulate an OFFLINE restart: reload fresh AuthorityState + fresh AclController from disk!
    let (reloaded_state, _) =
        load_authority_state_from_file_with_pin(&log_path, &genesis_hash, &genesis_pk_owner, 1)
            .unwrap();
    assert_eq!(reloaded_state.head_seq(), 4);
    let reloaded_acl = test_pinned_acl(
        reloaded_state,
        pen.host_pk,
        Some(pen.host_sk.clone()),
        Some(log_path.clone()),
    );

    // Revoked peer MUST still be rejected offline after reload!
    let denied = reloaded_acl
        .register_and_authorize(pen.peer_pk, AclScope::RootPen)
        .await;
    assert!(
        denied.is_err(),
        "reloaded AclController must still reject peer kicked at runtime offline"
    );
    // Unrevoked peer2 MUST still be authorized!
    assert!(
        reloaded_acl
            .register_and_authorize(pen.peer2_sk.public_key(), AclScope::RootPen)
            .await
            .is_ok()
    );

    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn regression_bh6_streaming_permit_lifetime_ws_bridge_cleanup_and_abort_pruning() {
    use hogman_hostd::acl::AclScope;
    use tokio::sync::Semaphore;

    let pen = TestPen::new();
    let ca = TestCa::new();

    // 1. Streaming HTTP proxy body MUST hold `share_permit` until EOF (`max_requests_per_share = 1`).
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let stream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream_addr = stream_listener.local_addr().unwrap();
    let stream_up_cancel = CancellationToken::new();
    let stream_up_cancel_task = stream_up_cancel.clone();
    let release_rx_clone = Arc::clone(&release_rx);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stream_up_cancel_task.cancelled() => break,
                res = stream_listener.accept() => res,
            };
            let Ok((mut tcp, _)) = accepted else {
                break;
            };
            let rx_holder = Arc::clone(&release_rx_clone);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let _ = tcp.read(&mut req_buf).await;
                let maybe_rx = rx_holder.lock().await.take();
                if let Some(rx) = maybe_rx {
                    // Send headers + first chunk, then hold body open until released!
                    let _ = tcp
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n6\r\npart1-\r\n",
                        )
                        .await;
                    let _ = tcp.flush().await;
                    let _ = rx.await;
                    let _ = tcp.write_all(b"5\r\npart2\r\n0\r\n\r\n").await;
                    let _ = tcp.flush().await;
                } else {
                    let _ = tcp
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = tcp.flush().await;
                }
            });
        }
    });

    let stream_fqdn = format!("stream--mypen.{PEN_APEX}");
    let ws_fqdn = format!("wsclose--mypen.{PEN_APEX}");
    let (ws_addr, ws_cancel) = spawn_ws_echo_upstream("clean").await;

    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&stream_fqdn, ca.issue_single_san(&stream_fqdn));
    resolver.insert_cert(&ws_fqdn, ca.issue_single_san(&ws_fqdn));

    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );
    let proxy = HttpProxyServer::new(
        Arc::clone(&acl),
        resolver,
        HttpProxyConfig {
            max_requests_per_share: 1, // Strict cap = 1!
            max_streams_per_peer: 8,
            ..HttpProxyConfig::default()
        },
        RootCertStore::empty(),
    )
    .unwrap();

    proxy
        .register_share(&ShareConfig {
            fqdn: stream_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(stream_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: ws_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(ws_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    // Start streaming request 1 and read headers + first chunk (body still streaming!).
    let (c1, s1) = tokio::io::duplex(64 * 1024);
    let p1 = Arc::clone(&proxy);
    let f1 = stream_fqdn.clone();
    let srv1 = tokio::spawn(async move {
        let _ = p1
            .handle_tls_stream(pen.peer_pk, f1, s1, CancellationToken::new())
            .await;
    });
    let tls1 = ca
        .client_tls_connector(vec![b"http/1.1".to_vec()])
        .connect(ServerName::try_from(stream_fqdn.clone()).unwrap(), c1)
        .await
        .unwrap();
    let (mut snd1, conn1) = hyper::client::conn::http1::handshake(TokioIo::new(tls1))
        .await
        .unwrap();
    let conn1_task = tokio::spawn(async move {
        let _ = conn1.await;
    });

    let req1 = Request::builder()
        .method(Method::GET)
        .uri("/slow")
        .version(Version::HTTP_11)
        .header(header::HOST, &stream_fqdn)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let mut resp1 = snd1.send_request(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let first_frame = resp1.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(first_frame.into_data().unwrap().as_ref(), b"part1-");

    // While request 1 is STILL streaming its body, request 2 MUST get 503 Service Unavailable!
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("/second")
        .version(Version::HTTP_11)
        .header(header::HOST, &stream_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp2 =
        send_http1_over_tls(&proxy, &ca, pen.peer_pk, &stream_fqdn, &stream_fqdn, req2).await;
    assert_eq!(
        resp2.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "streaming HTTP proxy body must hold share_permit until EOF"
    );

    // Release EOF on request 1 and drain body -> share_permit is released!
    let _ = release_tx.send(());
    let rest = resp1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(rest.as_ref(), b"part2");
    drop(snd1);
    conn1_task.abort();
    let _ = srv1.await;

    // Request 3 now succeeds with 200 OK!
    let req3 = Request::builder()
        .method(Method::GET)
        .uri("/third")
        .version(Version::HTTP_11)
        .header(header::HOST, &stream_fqdn)
        .body(Empty::new())
        .unwrap();
    let resp3 =
        send_http1_over_tls(&proxy, &ca, pen.peer_pk, &stream_fqdn, &stream_fqdn, req3).await;
    assert_eq!(resp3.status(), StatusCode::OK);
    assert_eq!(resp3.body().as_ref(), b"ok");

    // 2. Streaming StaticFolder file MUST hold `share_permit` in unfold state until EOF!
    let folder_dir = std::env::temp_dir().join(format!(
        "hogman-bh6-folder-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&folder_dir).unwrap();
    let big_data = vec![b'Z'; 200 * 1024]; // > 3 x 64 KiB chunks
    fs::write(folder_dir.join("big.bin"), &big_data).unwrap();

    let folder_srv = ConfinedFolderServer::open(&folder_dir, false).unwrap();
    let folder_sem = Arc::new(Semaphore::new(1));
    let folder_permit = Arc::clone(&folder_sem).try_acquire_owned().unwrap();
    let mut folder_resp = folder_srv
        .serve_request_with_permit(
            &Method::GET,
            "/big.bin",
            &http::HeaderMap::new(),
            CancellationToken::new(),
            Some(folder_permit),
        )
        .await;
    assert_eq!(folder_resp.status(), StatusCode::OK);
    // Permit MUST still be held right after headers return AND after first 64 KiB chunk!
    assert_eq!(folder_sem.available_permits(), 0);
    let chunk1 = folder_resp.body_mut().frame().await.unwrap().unwrap();
    assert!(!chunk1.into_data().unwrap().is_empty());
    assert_eq!(
        folder_sem.available_permits(),
        0,
        "stream_bounded_file must hold share_permit until EOF"
    );
    // Drain to EOF and drop body -> permit released!
    let _remaining = folder_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        folder_sem.available_permits(),
        1,
        "stream_bounded_file must release share_permit at EOF"
    );
    let _ = fs::remove_dir_all(&folder_dir);

    // 3. Normal WS close MUST immediately cancel and exit `bridge_task` (zero leaked tasks)!
    let (ws_c, ws_s) = tokio::io::duplex(64 * 1024);
    let p_ws = Arc::clone(&proxy);
    let f_ws = ws_fqdn.clone();
    tokio::spawn(async move {
        let _ = p_ws
            .handle_tls_stream(pen.peer_pk, f_ws, ws_s, CancellationToken::new())
            .await;
    });
    let tls_ws = ca
        .client_tls_connector(vec![b"http/1.1".to_vec()])
        .connect(ServerName::try_from(ws_fqdn.clone()).unwrap(), ws_c)
        .await
        .unwrap();
    let (mut ws, up_resp) = tokio_websockets::ClientBuilder::new()
        .uri(&format!("wss://{ws_fqdn}/ws"))
        .unwrap()
        .connect_on(tls_ws)
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws.send(tokio_websockets::Message::text("hello"))
        .await
        .unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply.as_text(), Some("clean:hello"));
    assert_eq!(
        proxy.active_bridge_tasks(),
        1,
        "bridge_task must remain active while wss:// is open"
    );

    // Close WS normally and drop client stream.
    let _ = ws.close().await;
    drop(ws);

    let mut bridge_cleaned = false;
    for _ in 0..40 {
        if proxy.active_bridge_tasks() == 0 {
            bridge_cleaned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        bridge_cleaned,
        "normal wss:// close must immediately exit bridge_task (active={})",
        proxy.active_bridge_tasks()
    );

    // 4. `RegisteredSession::attach_abort` MUST prune finished handles!
    let guard = acl
        .register_and_authorize(pen.peer_pk, AclScope::RootPen)
        .await
        .unwrap();
    for _ in 0..25 {
        let h = tokio::spawn(async {});
        let abort = h.abort_handle();
        let _ = h.await;
        guard.attach_abort_handle(abort);
    }
    let live_task = tokio::spawn(async {
        std::future::pending::<()>().await;
    });
    guard.attach_abort_handle(live_task.abort_handle());
    assert_eq!(
        guard.active_abort_handle_count(),
        1,
        "attach_abort must prune finished handles before inserting new ones"
    );
    live_task.abort();

    ws_cancel.cancel();
    stream_up_cancel.cancel();
}

#[tokio::test]
async fn swinherd_4322_fake_pen_genesis_pin_and_swapped_spine_rejected() {
    use hogman_dag::{Ed25519SecretKey, EmitCheckpointOp};
    use hogman_hostd::acl::{load_authority_log_from_file_with_pin, save_authority_state_to_file};

    let pen = TestPen::new();
    let real_genesis_hash = pen.state.genesis_hash();
    let real_pk_owner = pen.owner_sk.public_key();

    // 1. Wave-1 deterministic group_id check rejects forging a Genesis with different root keys under pen.group_id!
    let fake_owner = Ed25519SecretKey::generate().unwrap();
    let fake_rec =
        GeneratedRecoveryBundle::generate(&pen.group_id, 1, WrapAlg::X25519MlKem768).unwrap();
    let fake_host_kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
    let fake_host_ek = fake_host_kp.public_key().unwrap();
    let fake_host_pop = sign_device_pop(&pen.host_sk, &pen.group_id, &fake_host_ek).unwrap();
    let fake_gmk = Gmk::generate().unwrap();
    let fake_kc = compute_key_commit(&pen.group_id, 1, 1, &fake_gmk);
    let fake_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fake_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: fake_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: fake_rec.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: fake_rec.ek_recovery.clone(),
            enc_dk_recovery: fake_rec.enc_dk_recovery.clone(),
            initial_device_pubkey: pen.host_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: fake_host_ek.clone(),
            initial_device_pop: fake_host_pop,
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(
                &fake_gmk,
                &fake_host_ek,
                &pen.group_id,
                1,
                1,
                &pen.host_pk,
            )
            .unwrap(),
            recovery_wrap: wrap_gmk(
                &fake_gmk,
                &fake_rec.ek_recovery,
                &pen.group_id,
                1,
                1,
                &fake_rec.pk_recovery,
            )
            .unwrap(),
            key_commit: fake_kc,
            directory: encrypt_directory(
                &fake_gmk,
                &pen.group_id,
                1,
                1,
                1,
                &fake_owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &fake_rec.sk_recovery,
                pen.group_id,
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
    .sign(&fake_owner)
    .unwrap();
    assert!(
        AuthorityState::from_genesis(fake_genesis).is_err(),
        "forged Genesis with mismatched root keys under pen.group_id MUST be rejected by deterministic group_id check"
    );

    // 2. Construct an alternate valid Genesis with the SAME (pk_owner, pk_recovery) -> same group_id
    //    but different GMK/host EK -> DIFFERENT genesis_hash!
    let alt_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: real_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: real_pk_owner,
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: pen.rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: pen.rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: pen.rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: pen.host_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: fake_host_ek.clone(),
            initial_device_pop: fake_host_pop,
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(
                &fake_gmk,
                &fake_host_ek,
                &pen.group_id,
                1,
                1,
                &pen.host_pk,
            )
            .unwrap(),
            recovery_wrap: wrap_gmk(
                &fake_gmk,
                &pen.rec_bundle.ek_recovery,
                &pen.group_id,
                1,
                1,
                &pen.rec_bundle.pk_recovery,
            )
            .unwrap(),
            key_commit: fake_kc,
            directory: encrypt_directory(
                &fake_gmk,
                &pen.group_id,
                1,
                1,
                1,
                &real_pk_owner,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &pen.rec_bundle.sk_recovery,
                pen.group_id,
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
    .sign(&pen.owner_sk)
    .unwrap();
    let mut fake_state = AuthorityState::from_genesis(alt_genesis).unwrap();
    assert_ne!(fake_state.genesis_hash(), real_genesis_hash);

    // 3. HostdServer::start rejects swapped Genesis when configured with real pin!
    let host_cfg = HostdConfig {
        group_id: pen.group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(pen.host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(real_genesis_hash),
        pinned_pk_owner: Some(real_pk_owner),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };
    assert!(
        HostdServer::start(
            host_cfg.clone(),
            fake_state.clone(),
            ShareCertResolver::new()
        )
        .await
        .is_err(),
        "HostdServer::start MUST fail closed when AuthorityState violates pinned (genesis_hash, pk_owner)"
    );

    // 3b. HostdServer::start also rejects serving an older owner_epoch < min_owner_epoch (#4324 #3)!
    let mut higher_epoch_cfg = host_cfg;
    higher_epoch_cfg.min_owner_epoch = 2;
    assert!(
        HostdServer::start(
            higher_epoch_cfg,
            pen.state.clone(),
            ShareCertResolver::new()
        )
        .await
        .is_err(),
        "HostdServer::start MUST fail closed when AuthorityState owner_epoch (1) < min_owner_epoch (2)"
    );

    // 4. Persisted cold-start compacted spine with swapped Genesis fails pin check!
    let fake_cp_blob = fake_state.build_checkpoint_blob().unwrap();
    let fake_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: 2,
        prev_hash: fake_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: real_pk_owner,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: fake_cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.owner_sk)
    .unwrap();
    fake_state.apply_entry(fake_cp, Some(fake_cp_blob)).unwrap();

    let log_path = std::env::temp_dir().join(format!(
        "hogman-hostd-fake-pin-{}.json",
        hex::encode(&pen.group_id.as_bytes()[..6])
    ));
    save_authority_state_to_file(&log_path, &fake_state).unwrap();
    assert!(
        load_authority_log_from_file_with_pin(&log_path, &real_genesis_hash, &real_pk_owner, 1)
            .is_err(),
        "swapped persisted spine MUST fail closed against expected Genesis pin"
    );
    let _ = fs::remove_file(&log_path);
}

#[tokio::test]
async fn swinherd_4322_sse_resync_and_seq_gap_refetch_evicts_kicked_device() {
    use hogman_dag::Ed25519Signature;
    use hogman_hostd::acl::{AclScope, canonical_request_auth_message, spawn_registry_watch_loop};
    use hogman_hostd::config::RegistryWatchConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Helper: cryptographically verify the 7-line Wave-2 request-proof signature + Host header.
    fn verify_7line_auth(
        req: &Request<Incoming>,
        expected_pk: &Ed25519PublicKey,
        expected_host: &str,
    ) {
        let host_hdr = req
            .headers()
            .get(header::HOST)
            .expect("Host header present")
            .to_str()
            .unwrap();
        assert_eq!(host_hdr, expected_host);
        let pk_hex = req
            .headers()
            .get("x-hogman-pubkey")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(pk_hex, expected_pk.to_hex());
        let ts: i64 = req
            .headers()
            .get("x-hogman-timestamp")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let nonce = req
            .headers()
            .get("x-hogman-nonce")
            .unwrap()
            .to_str()
            .unwrap();
        let sig_hex = req
            .headers()
            .get("x-hogman-signature")
            .unwrap()
            .to_str()
            .unwrap();
        let sig_bytes: [u8; 64] = hex::decode(sig_hex).unwrap().try_into().unwrap();
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let msg = canonical_request_auth_message(
            host_hdr,
            req.method().as_str(),
            path_and_query,
            ts,
            nonce,
            &[],
        );
        expected_pk
            .verify_strict(msg.as_bytes(), &Ed25519Signature(sig_bytes))
            .expect("7-line Ed25519 request-proof signature must verify strictly");
    }

    // --- Scenario A: SSE `event: resync` causes catch-up refetch of missed RevokeDevice ---
    {
        let mut pen = TestPen::new();
        let acl = test_pinned_acl(
            pen.state.clone(),
            pen.host_pk,
            Some(pen.host_sk.clone()),
            None,
        );
        let root_guard = acl
            .register_and_authorize(pen.peer_pk, AclScope::RootPen)
            .await
            .unwrap();

        // Owner commits RevokeDevice(peer_pk) while SSE lagged; registry sends `event: resync`.
        let revoke_entry = pen.sign_root_kick(pen.peer_pk);
        let entries_json = serde_json::json!({
            "entries": [{
                "seq": revoke_entry.body.seq,
                "entry_cbor_hex": hex::encode(revoke_entry.to_canonical_cbor().unwrap()),
            }]
        })
        .to_string();

        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = reg_listener.local_addr().unwrap();
        let expected_host = reg_addr.to_string();
        let host_pk = pen.host_pk;
        let refetch_hits = Arc::new(AtomicUsize::new(0));
        let refetch_hits_srv = Arc::clone(&refetch_hits);
        let reg_cancel = CancellationToken::new();
        let reg_c = reg_cancel.clone();

        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = reg_c.cancelled() => break,
                    r = reg_listener.accept() => r,
                };
                let Ok((tcp, _)) = acc else {
                    break;
                };
                let entries_json = entries_json.clone();
                let expected_host = expected_host.clone();
                let hits = Arc::clone(&refetch_hits_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let entries_json = entries_json.clone();
                        let expected_host = expected_host.clone();
                        let hits = Arc::clone(&hits);
                        async move {
                            if req.method() == Method::GET && req.uri().path().ends_with("/watch") {
                                verify_7line_auth(&req, &host_pk, &expected_host);
                                return Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/event-stream")
                                        .body(Full::new(Bytes::from(
                                            "event: resync\ndata: {\"reason\":\"lagged\"}\n\n",
                                        )))
                                        .unwrap(),
                                );
                            }
                            if req.method() == Method::GET && req.uri().path().ends_with("/entries")
                            {
                                verify_7line_auth(&req, &host_pk, &expected_host);
                                assert!(
                                    req.uri()
                                        .query()
                                        .is_some_and(|q| q.starts_with("since_seq=")),
                                    "/entries refetch must include since_seq query"
                                );
                                hits.fetch_add(1, Ordering::SeqCst);
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(entries_json)))
                                    .unwrap());
                            }
                            Ok(Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Full::new(Bytes::new()))
                                .unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        let watch_cancel = CancellationToken::new();
        let watch_handle = spawn_registry_watch_loop(
            Arc::clone(&acl),
            RegistryWatchConfig {
                registry_url: Url::parse(&format!("http://{reg_addr}")).unwrap(),
                initial_backoff_ms: 100,
                max_backoff_ms: 500,
                allow_insecure_http: true,
            },
            reqwest::Client::new(),
            watch_cancel.clone(),
        );

        tokio::time::timeout(Duration::from_secs(3), root_guard.token().cancelled())
            .await
            .expect("SSE event: resync MUST refetch missed RevokeDevice and evict kicked device");
        assert!(refetch_hits.load(Ordering::SeqCst) >= 1);

        watch_cancel.cancel();
        reg_cancel.cancel();
        let _ = watch_handle.await;
    }

    // --- Scenario B: Silent seq gap on SSE (skipping RevokeDevice at seq=N+1, delivering seq=N+2) ---
    {
        let mut pen = TestPen::new();
        let acl = test_pinned_acl(
            pen.state.clone(),
            pen.host_pk,
            Some(pen.host_sk.clone()),
            None,
        );
        let root_guard = acl
            .register_and_authorize(pen.peer_pk, AclScope::RootPen)
            .await
            .unwrap();

        // Commit seq N+1 = RevokeDevice(peer_pk) AND seq N+2 = AddDevice(extra_dev).
        let missed_revoke = pen.sign_root_kick(pen.peer_pk);
        let extra_sk = Ed25519SecretKey::generate().unwrap();
        let later_add = pen.sign_add_device(&extra_sk, false);
        pen.state.apply_entry(later_add.clone(), None).unwrap();

        // SSE stream SILENTLY SKIPS missed_revoke and delivers ONLY later_add (gap of +2)!
        let gap_sse = format!(
            "event: log_entry\ndata: {}\n\n",
            serde_json::to_string(&LogPushItem::from_entry(&later_add, None).unwrap()).unwrap()
        );
        let catchup_entries_json = serde_json::json!({
            "entries": [
                {
                    "seq": missed_revoke.body.seq,
                    "entry_cbor_hex": hex::encode(missed_revoke.to_canonical_cbor().unwrap()),
                },
                {
                    "seq": later_add.body.seq,
                    "entry_cbor_hex": hex::encode(later_add.to_canonical_cbor().unwrap()),
                }
            ]
        })
        .to_string();

        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = reg_listener.local_addr().unwrap();
        let expected_host = reg_addr.to_string();
        let host_pk = pen.host_pk;
        let refetch_hits = Arc::new(AtomicUsize::new(0));
        let refetch_hits_srv = Arc::clone(&refetch_hits);
        let reg_cancel = CancellationToken::new();
        let reg_c = reg_cancel.clone();

        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = reg_c.cancelled() => break,
                    r = reg_listener.accept() => r,
                };
                let Ok((tcp, _)) = acc else {
                    break;
                };
                let gap_sse = gap_sse.clone();
                let catchup_entries_json = catchup_entries_json.clone();
                let expected_host = expected_host.clone();
                let hits = Arc::clone(&refetch_hits_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let gap_sse = gap_sse.clone();
                        let catchup_entries_json = catchup_entries_json.clone();
                        let expected_host = expected_host.clone();
                        let hits = Arc::clone(&hits);
                        async move {
                            if req.method() == Method::GET && req.uri().path().ends_with("/watch") {
                                verify_7line_auth(&req, &host_pk, &expected_host);
                                return Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/event-stream")
                                        .body(Full::new(Bytes::from(gap_sse)))
                                        .unwrap(),
                                );
                            }
                            if req.method() == Method::GET && req.uri().path().ends_with("/entries")
                            {
                                verify_7line_auth(&req, &host_pk, &expected_host);
                                hits.fetch_add(1, Ordering::SeqCst);
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(catchup_entries_json)))
                                    .unwrap());
                            }
                            Ok(Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Full::new(Bytes::new()))
                                .unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        let watch_cancel = CancellationToken::new();
        let watch_handle = spawn_registry_watch_loop(
            Arc::clone(&acl),
            RegistryWatchConfig {
                registry_url: Url::parse(&format!("http://{reg_addr}")).unwrap(),
                initial_backoff_ms: 100,
                max_backoff_ms: 500,
                allow_insecure_http: true,
            },
            reqwest::Client::new(),
            watch_cancel.clone(),
        );

        tokio::time::timeout(Duration::from_secs(3), root_guard.token().cancelled())
            .await
            .expect("silent SSE seq gap MUST trigger refetch and evict kicked device");
        assert!(refetch_hits.load(Ordering::SeqCst) >= 1);
        assert_eq!(acl.head_seq().await, later_add.body.seq);

        watch_cancel.cancel();
        reg_cancel.cancel();
        let _ = watch_handle.await;
    }
}

#[tokio::test]
async fn swinherd_4322_proxy_strips_trusted_proxy_auth_headers_end_to_end() {
    let pen = TestPen::new();
    let ca = TestCa::new();
    let app_fqdn = format!("grafana--mypen.{PEN_APEX}");
    let (up_addr, seen_headers, up_cancel) = spawn_echo_http_upstream(Vec::new(), None).await;

    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );
    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&app_fqdn, ca.issue_single_san(&app_fqdn));
    let proxy = HttpProxyServer::new(
        acl,
        resolver,
        HttpProxyConfig::default(),
        RootCertStore::empty(),
    )
    .unwrap();
    proxy
        .register_share(&ShareConfig {
            fqdn: app_fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: loopback_http_url(up_addr),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig { enabled: false },
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        })
        .unwrap();

    let req = Request::builder()
        .method(Method::GET)
        .uri("/dashboard")
        .version(Version::HTTP_11)
        .header(header::HOST, &app_fqdn)
        .header("x-webauth-user", "admin")
        .header("x-forwarded-for", "127.0.0.1")
        .header("x-forwarded-user", "admin")
        .header("forwarded", "for=127.0.0.1;proto=https")
        .header("x-real-ip", "127.0.0.1")
        .header("remote-user", "root")
        .header("x-remote-user", "root")
        .header("x-legit-header", "preserved")
        .body(Empty::new())
        .unwrap();
    let resp = send_http1_over_tls(&proxy, &ca, pen.peer_pk, &app_fqdn, &app_fqdn, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let captured = seen_headers.lock().await.clone();
    let last = captured.last().expect("upstream received request");
    for forbidden in [
        "x-webauth-user",
        "x-forwarded-for",
        "x-forwarded-user",
        "forwarded",
        "x-real-ip",
        "remote-user",
        "x-remote-user",
    ] {
        assert!(
            !last.contains_key(forbidden),
            "trusted-proxy auth header '{forbidden}' MUST be stripped before reaching upstream"
        );
    }
    assert_eq!(
        last.get("x-legit-header").map(String::as_str),
        Some("preserved")
    );

    up_cancel.cancel();
}

#[tokio::test]
async fn swinherd_4322_unknown_peers_rejected_before_revocation_push_semaphore() {
    use hogman_hostd::acl::MAX_CONCURRENT_REVOCATION_PUSHES;

    let mut pen = TestPen::new();
    let host_cfg = HostdConfig {
        group_id: pen.group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(pen.host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(pen.state.genesis_hash()),
        pinned_pk_owner: Some(pen.owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: "app--pen.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:18080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }],
        max_streams_per_peer: 32,
        max_requests_per_share: 32,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };
    let hostd = HostdServer::start(host_cfg, pen.state.clone(), ShareCertResolver::new())
        .await
        .unwrap();
    let host_addr = hostd.local_addr();
    let host_cancel = CancellationToken::new();
    let host_run = Arc::clone(&hostd);
    let host_c = host_cancel.clone();
    let host_task = tokio::spawn(async move {
        let _ = host_run.run(host_c).await;
    });

    // 1. Direct permit-gate check: 32 distinct unknown peers are all rejected with Forbidden
    //    and ZERO semaphore slots are consumed!
    assert_eq!(
        hostd.available_revocation_push_permits(),
        MAX_CONCURRENT_REVOCATION_PUSHES
    );
    for _ in 0..32 {
        let unknown_pk = Ed25519SecretKey::generate().unwrap().public_key();
        assert!(
            hostd
                .try_acquire_revocation_push_permit(&unknown_pk)
                .await
                .is_err()
        );
    }
    assert_eq!(
        hostd.available_revocation_push_permits(),
        MAX_CONCURRENT_REVOCATION_PUSHES
    );

    // 2. Live QUIC check: 32 concurrent unknown peers dialing ALPN_REVOCATION_PUSH and
    //    stalling without writing cannot exhaust the 16-slot semaphore for a legitimate owner push!
    let mut rogue_eps = Vec::new();
    let mut rogue_conns = Vec::new();
    for _ in 0..32 {
        let rogue_sk = Ed25519SecretKey::generate().unwrap();
        let mut rogue_cfg =
            PenEndpointConfig::new(*pen.group_id.as_bytes(), *rogue_sk.as_bytes(), Vec::new());
        rogue_cfg.allow_relay_disabled = true;
        rogue_cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
        rogue_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        let ep = ManagedPenEndpoint::bind(rogue_cfg).await.unwrap();
        if let Ok(conn) = ep.connect(host_addr.clone(), ALPN_REVOCATION_PUSH).await {
            rogue_conns.push(conn);
        }
        rogue_eps.push(ep);
    }

    // Give hostd accept loop a brief moment to drop all 32 unknown peers.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        hostd.available_revocation_push_permits(),
        MAX_CONCURRENT_REVOCATION_PUSHES,
        "unknown ALPN_REVOCATION_PUSH peers MUST consume zero semaphore permits"
    );

    // Legitimate Owner pushes a real RevokeDevice over ALPN_REVOCATION_PUSH and gets a verified Ack!
    let mut owner_cfg = PenEndpointConfig::new(
        *pen.group_id.as_bytes(),
        *pen.owner_sk.as_bytes(),
        Vec::new(),
    );
    owner_cfg.allow_relay_disabled = true;
    owner_cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    owner_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    let owner_ep = ManagedPenEndpoint::bind(owner_cfg).await.unwrap();
    let owner_conn = owner_ep
        .connect(host_addr, ALPN_REVOCATION_PUSH)
        .await
        .expect("owner connects to ALPN_REVOCATION_PUSH");
    let (send, recv) = owner_conn.open_bi().await.unwrap();
    let stream = hogman_hostd::http_proxy::CancellableIrohBiStream::new(
        send,
        recv,
        CancellationToken::new(),
        0,
    );
    let kick_entry = pen.sign_root_kick(pen.peer_pk);
    let (resp, ack) = send_direct_log_push(
        stream,
        vec![LogPushItem::from_entry(&kick_entry, None).unwrap()],
    )
    .await
    .expect("legitimate owner revocation push MUST succeed despite 32 rogue peers");
    assert_eq!(resp.applied_count, 1);
    assert_eq!(resp.head_seq, kick_entry.body.seq);
    assert!(ack.is_some());

    drop(rogue_conns);
    for ep in rogue_eps {
        ep.shutdown().await;
    }
    owner_ep.shutdown().await;
    host_cancel.cancel();
    let _ = host_task.await;
}

#[tokio::test]
async fn hostd_start_refuses_personal_non_server_unknown_and_revoked_keys_fail_closed() {
    use hogman_hostd::HostdError;

    let mut pen = TestPen::new();
    let group_id = pen.group_id;
    let genesis_hash = pen.state.genesis_hash();
    let owner_pk = pen.owner_sk.public_key();

    let make_cfg = |sk: &Ed25519SecretKey| HostdConfig {
        group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(owner_pk),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    // 1. Personal (non-server, is_host=false) enrolled device MUST fail closed!
    assert!(pen.state.active_devices().contains_key(&pen.peer_pk));
    assert!(!pen.state.is_host_active(&pen.peer_pk));
    let personal_err = HostdServer::start(
        make_cfg(&pen.peer_sk),
        pen.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .expect_err("HostdServer::start MUST refuse personal (is_host=false) device key");
    assert!(
        matches!(personal_err, HostdError::Forbidden(_)),
        "expected Forbidden error for personal device, got: {personal_err}"
    );
    assert!(
        personal_err.to_string().contains("is_host=false")
            && personal_err.to_string().contains("hogman knock --server"),
        "error must explain server enrollment clearly: {personal_err}"
    );

    // 2. Unenrolled unknown device key MUST fail closed!
    let unknown_sk = Ed25519SecretKey::generate().unwrap();
    let unknown_err = HostdServer::start(
        make_cfg(&unknown_sk),
        pen.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .expect_err("HostdServer::start MUST refuse unknown unenrolled device key");
    assert!(matches!(unknown_err, HostdError::Forbidden(_)));

    // 3. Previously active server key that was revoked MUST fail closed!
    let host2_sk = Ed25519SecretKey::generate().unwrap();
    let add_host2 = pen.sign_add_device(&host2_sk, true);
    pen.state.apply_entry(add_host2, None).unwrap();
    assert!(pen.state.is_host_active(&host2_sk.public_key()));
    let _revoke_host2 = pen.sign_root_kick(host2_sk.public_key());
    assert!(!pen.state.is_host_active(&host2_sk.public_key()));

    let revoked_err = HostdServer::start(
        make_cfg(&host2_sk),
        pen.state.clone(),
        ShareCertResolver::new(),
    )
    .await
    .expect_err("HostdServer::start MUST refuse revoked server key");
    assert!(matches!(revoked_err, HostdError::Forbidden(_)));
}

#[tokio::test]
async fn hostd_live_revocation_and_rotate_owner_rollback_cancel_listeners_and_clear_certs() {
    use std::collections::BTreeSet;

    use hogman_dag::{RotateOwnerOp, sign_acme_owner_rotate};
    use hogman_hostd::acl::AclScope;

    let mut pen = TestPen::new();
    let ca = TestCa::new();
    let fqdn1 = format!("app1--mypen.{PEN_APEX}");
    let fqdn2 = format!("app2--mypen.{PEN_APEX}");

    // Enroll a second active server host2 at seq = head_seq + 1.
    let host2_sk = Ed25519SecretKey::generate().unwrap();
    let host2_pk = host2_sk.public_key();
    let add_host2 = pen.sign_add_device(&host2_sk, true);
    pen.state.apply_entry(add_host2, None).unwrap();
    assert!(pen.state.is_host_active(&host2_pk));

    let group_id = pen.group_id;
    let genesis_hash = pen.state.genesis_hash();
    let owner_pk = pen.owner_sk.public_key();
    let make_cfg = |sk: &Ed25519SecretKey| HostdConfig {
        group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(owner_pk),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    // --- Case A: Forward-only RotateOwner revokes host2 explicitly ---
    let resolver2 = ShareCertResolver::new();
    resolver2.insert_cert(&fqdn1, ca.issue_single_san(&fqdn1));
    resolver2.insert_cert(&fqdn2, ca.issue_single_san(&fqdn2));
    assert_eq!(resolver2.len(), 2);

    let hostd2 = HostdServer::start(
        make_cfg(&host2_sk),
        pen.state.clone(),
        Arc::clone(&resolver2),
    )
    .await
    .expect("active server host2 must start cleanly");
    let session_guard2 = hostd2
        .acl()
        .register_and_authorize(pen.peer_pk, AclScope::RootPen)
        .await
        .expect("authorized peer session before RotateOwner");
    let cancel2 = CancellationToken::new();
    let run2 = {
        let srv = Arc::clone(&hostd2);
        let c = cancel2.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let rec_secrets = pen.rec_bundle.phrase.derive_secrets();
    let rec_sk = rec_secrets.sk_recovery();
    let gmk2 = Gmk::generate().unwrap();
    let next_gmk_epoch = pen.state.gmk_epoch() + 1;
    let head_seq = pen.state.head_seq();
    let rotate_seq = head_seq + 1;
    let head_hash = pen.state.head_hash();
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: rotate_seq,
        prev_hash: head_hash,
        owner_epoch: 2,
        recovery_epoch: pen.state.recovery_epoch(),
        author: pen.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::from([host2_pk]),
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&pen.group_id, 2, next_gmk_epoch, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &pen.rec_bundle.ek_recovery,
                &pen.group_id,
                2,
                next_gmk_epoch,
                &pen.rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &pen.group_id,
                2,
                next_gmk_epoch,
                rotate_seq,
                &owner2_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                rec_sk,
                &pen.group_id,
                2,
                &owner2_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                rec_sk,
                pen.group_id,
                2,
                1,
                head_seq,
                *head_hash.as_bytes(),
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
    .sign(rec_sk)
    .unwrap();

    let outcome = hostd2
        .acl()
        .apply_log_entry(rotate_entry, None)
        .await
        .expect("valid forward-only RotateOwner must apply");
    assert!(
        outcome.self_revoked,
        "RotateOwner revoking host2 must mark self_revoked"
    );
    assert!(hostd2.acl().is_self_revoked());
    assert!(hostd2.acl().self_revoked_token().is_cancelled());
    assert!(
        session_guard2.token().is_cancelled(),
        "active peer sessions must be cancelled immediately on host rollback"
    );
    assert!(
        resolver2.is_empty(),
        "ShareCertResolver MUST be cleared atomically when host2 is rolled back"
    );
    tokio::time::timeout(Duration::from_secs(5), run2)
        .await
        .expect("HostdServer::run must stop listeners cleanly after RotateOwner rollback")
        .unwrap()
        .unwrap();

    // --- Case B: Live RevokeDevice against running host1 clears certs and shuts down ---
    let resolver1 = ShareCertResolver::new();
    resolver1.insert_cert(&fqdn1, ca.issue_single_san(&fqdn1));
    assert!(resolver1.has_cert(&fqdn1));

    let hostd1 = HostdServer::start(
        make_cfg(&pen.host_sk),
        pen.state.clone(),
        Arc::clone(&resolver1),
    )
    .await
    .expect("active server host1 must start cleanly");
    let cancel1 = CancellationToken::new();
    let run1 = {
        let srv = Arc::clone(&hostd1);
        let c = cancel1.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    let revoke_host1 = pen.sign_root_kick(pen.host_pk);
    let revoke_outcome = hostd1
        .acl()
        .apply_log_entry(revoke_host1, None)
        .await
        .expect("RevokeDevice on host1 must apply");
    assert!(revoke_outcome.self_revoked);
    assert!(
        resolver1.is_empty(),
        "ShareCertResolver MUST be cleared immediately on live host revocation"
    );
    tokio::time::timeout(Duration::from_secs(5), run1)
        .await
        .expect("HostdServer::run must exit cleanly when host1 is revoked")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn hostd_live_revocation_clears_acme_disk_certs_and_preserves_ca_accounts() {
    use hogman_acme::{AcmeProvider, AcmeStorage, CertMetadata, StoredCertificate};

    let mut pen = TestPen::new();
    let ca = TestCa::new();
    let fqdn1 = format!("diskcert1--mypen.{PEN_APEX}");
    let fqdn2 = format!("diskcert2--mypen.{PEN_APEX}");

    let mut rnd = [0u8; 6];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut rnd)
        .unwrap();
    let tmp_dir = std::env::temp_dir().join(format!("hogman-h2-disk-certs-{}", hex::encode(rnd)));
    let acme_dir = tmp_dir.join("acme-storage");
    let storage = AcmeStorage::open(&acme_dir).unwrap();

    // Populate disk certs under certs/, retry.json, and CA account files (account-le.json + accounts/).
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    for fqdn in [&fqdn1, &fqdn2] {
        let cert = StoredCertificate {
            cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n".to_owned(),
            meta: CertMetadata {
                fqdn: fqdn.clone(),
                provider: AcmeProvider::LetsEncrypt,
                ca_directory_url: "https://acme.example/directory".to_owned(),
                account_id: "acct-1".to_owned(),
                ari_cert_id: None,
                not_before_unix: now_unix - 3600,
                not_after_unix: now_unix + 86_400 * 60,
                issued_at_unix: now_unix - 3600,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_explanation_url: None,
            },
        };
        storage.save_cert(&cert).unwrap();
        let _ = storage.record_failure(fqdn, "transient", None);
    }
    let le_account_path = acme_dir.join("account-le.json");
    let accounts_dir = acme_dir.join("accounts");
    fs::create_dir_all(&accounts_dir).unwrap();
    let ca_key_path = accounts_dir.join("le-key.json");
    fs::write(&le_account_path, br#"{"provider":"le"}"#).unwrap();
    fs::write(&ca_key_path, br#"{"kty":"EC"}"#).unwrap();

    assert!(storage.load_cert(&fqdn1).unwrap().is_some());
    assert!(storage.load_cert(&fqdn2).unwrap().is_some());
    assert!(!storage.load_retry_state().unwrap().entries.is_empty());

    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&fqdn1, ca.issue_single_san(&fqdn1));
    resolver.insert_cert(&fqdn2, ca.issue_single_san(&fqdn2));

    // Configure acme_storage_dir WITHOUT an active config.acme worker: HostdServer::run
    // MUST STILL synchronously clear all disk certs on live revocation/demotion!
    let cfg = HostdConfig {
        group_id: pen.group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: hex::encode(pen.host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(pen.state.genesis_hash()),
        pinned_pk_owner: Some(pen.owner_sk.public_key()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: Some(acme_dir.clone()),
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    let hostd = HostdServer::start(cfg, pen.state.clone(), Arc::clone(&resolver))
        .await
        .expect("start hostd");
    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    let revoke_host = pen.sign_root_kick(pen.host_pk);
    let outcome = hostd
        .acl()
        .apply_log_entry(revoke_host, None)
        .await
        .expect("RevokeDevice must apply");
    assert!(outcome.self_revoked);

    // Wait for HostdServer::run to return; disk certs MUST already be cleared synchronously.
    tokio::time::timeout(Duration::from_secs(5), run_task)
        .await
        .expect("HostdServer::run must exit promptly on self-revocation")
        .unwrap()
        .unwrap();

    assert!(
        resolver.is_empty(),
        "in-memory ShareCertResolver must be empty on host revocation"
    );
    assert!(
        storage.load_cert(&fqdn1).unwrap().is_none()
            && !acme_dir.join("certs").join(&fqdn1).exists(),
        "H2: disk cert for {fqdn1} MUST be cleared by the time HostdServer::run exits"
    );
    assert!(
        storage.load_cert(&fqdn2).unwrap().is_none()
            && !acme_dir.join("certs").join(&fqdn2).exists(),
        "H2: disk cert for {fqdn2} MUST be cleared by the time HostdServer::run exits"
    );
    assert!(
        storage.load_retry_state().unwrap().entries.is_empty(),
        "H2: retry state entries must be cleared on host revocation"
    );
    assert!(
        le_account_path.exists() && ca_key_path.exists(),
        "H2: CA account keys MUST remain intact after clearing share certs"
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn hostd_set_device_host_false_tears_down_server_and_clears_disk_certs_without_revoke_grant()
{
    use hogman_acme::{AcmeProvider, AcmeStorage, CertMetadata, StoredCertificate};
    use hogman_dag::{GrantId, IssueCertGrantOp, SetDeviceHostOp, sign_acme_root_grant};
    use hogman_hostd::acl::AclScope;

    let mut pen = TestPen::new();
    let ca = TestCa::new();
    let fqdn = format!("demoteapp--mypen.{PEN_APEX}");

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let grant_id = GrantId([0xD1; 16]);
    let exp = now_unix + 86_400;
    let issue_grant = pen.sign_owner_op(
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: pen.host_pk,
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &pen.owner_sk,
                &pen.group_id,
                pen.state.owner_epoch(),
                &grant_id,
                &pen.host_pk,
                exp,
            ),
        }),
    );
    pen.state.apply_entry(issue_grant, None).unwrap();

    let mut rnd = [0u8; 6];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut rnd)
        .unwrap();
    let tmp_dir =
        std::env::temp_dir().join(format!("hogman-v022-set-device-host-{}", hex::encode(rnd)));
    let acme_dir = tmp_dir.join("acme-storage");
    let storage = AcmeStorage::open(&acme_dir).unwrap();
    storage
        .save_cert(&StoredCertificate {
            cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n".to_owned(),
            meta: CertMetadata {
                fqdn: fqdn.clone(),
                provider: AcmeProvider::LetsEncrypt,
                ca_directory_url: "https://acme.example/directory".to_owned(),
                account_id: "acct-1".to_owned(),
                ari_cert_id: None,
                not_before_unix: now_unix - 3600,
                not_after_unix: now_unix + 86_400 * 60,
                issued_at_unix: now_unix - 3600,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_explanation_url: None,
            },
        })
        .unwrap();
    assert!(storage.load_cert(&fqdn).unwrap().is_some());

    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&fqdn, ca.issue_single_san(&fqdn));
    assert_eq!(resolver.len(), 1);

    let group_id = pen.group_id;
    let host_sk_hex = hex::encode(pen.host_sk.as_bytes());
    let genesis_hash = pen.state.genesis_hash();
    let owner_pk = pen.owner_sk.public_key();
    let make_cfg = || HostdConfig {
        group_id,
        pen_apex: PEN_APEX.to_owned(),
        host_secret_key_hex: host_sk_hex.clone(),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(owner_pk),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: false,
        bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        authority_log_path: None,
        acme_storage_dir: Some(acme_dir.clone()),
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        config_path: None,
    };

    let hostd = HostdServer::start(make_cfg(), pen.state.clone(), Arc::clone(&resolver))
        .await
        .expect("start hostd");
    let session_guard = hostd
        .acl()
        .register_and_authorize(pen.peer_pk, AclScope::RootPen)
        .await
        .expect("authorized peer session before SetDeviceHost(false)");

    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Apply ONLY SetDeviceHost(host_pk, false) — NO separate RevokeGrant or RevokeDevice!
    let disable_host = pen.sign_owner_op(
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: pen.host_pk,
            is_host: false,
        }),
    );
    pen.state.apply_entry(disable_host.clone(), None).unwrap();

    let outcome = hostd
        .acl()
        .apply_log_entry(disable_host, None)
        .await
        .expect("SetDeviceHost(false) must apply cleanly");
    assert!(outcome.self_revoked);
    assert!(session_guard.token().is_cancelled());

    tokio::time::timeout(Duration::from_secs(5), run_task)
        .await
        .expect("HostdServer::run must tear down cleanly after SetDeviceHost(false)")
        .unwrap()
        .unwrap();

    assert!(resolver.is_empty(), "in-memory certs must be cleared");
    assert!(
        storage.load_cert(&fqdn).unwrap().is_none() && !acme_dir.join("certs").join(&fqdn).exists(),
        "ACME disk certs must be cleared when SetDeviceHost(false) tears down HostdServer"
    );

    // Restarting HostdServer with the demoted (is_host=false) device must fail closed!
    let restart_err = HostdServer::start(make_cfg(), pen.state.clone(), ShareCertResolver::new())
        .await
        .expect_err("HostdServer::start must refuse device disabled via SetDeviceHost(false)");
    assert!(matches!(
        restart_err,
        hogman_hostd::HostdError::Forbidden(_)
    ));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn trusted_forwarded_headers_h1_h2_wss_and_opt_out_end_to_end() {
    let pen = TestPen::new();
    let ca = TestCa::new();
    let app_fqdn = format!("app--mypen.{PEN_APEX}");
    let ws_fqdn = format!("chat--mypen.{PEN_APEX}");

    type CapturedHeaderLists = Arc<Mutex<Vec<Vec<(String, String)>>>>;

    // 1. Spawn a header-list capturing HTTP/1.1 upstream (preserving duplicate header names!).
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let seen_http: CapturedHeaderLists = Arc::new(Mutex::new(Vec::new()));
    let seen_http_bg = Arc::clone(&seen_http);
    let http_cancel = CancellationToken::new();
    let http_task_cancel = http_cancel.clone();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = http_task_cancel.cancelled() => break,
                res = http_listener.accept() => res,
            };
            let Ok((tcp, _)) = accepted else { break };
            let seen_conn = Arc::clone(&seen_http_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen_req = Arc::clone(&seen_conn);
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
                        seen_req.lock().await.push(pairs);
                        Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok")))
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

    // 2. Spawn a header-list capturing WebSocket upgrade upstream (preserving duplicates!).
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let seen_ws: CapturedHeaderLists = Arc::new(Mutex::new(Vec::new()));
    let seen_ws_bg = Arc::clone(&seen_ws);
    let ws_cancel = CancellationToken::new();
    let ws_task_cancel = ws_cancel.clone();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = ws_task_cancel.cancelled() => break,
                res = ws_listener.accept() => res,
            };
            let Ok((tcp, _)) = accepted else { break };
            let seen_conn = Arc::clone(&seen_ws_bg);
            tokio::spawn(async move {
                let Ok((req, mut ws)) = tokio_websockets::ServerBuilder::new().accept(tcp).await
                else {
                    return;
                };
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
                seen_conn.lock().await.push(pairs);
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

    let acl = test_pinned_acl(
        pen.state.clone(),
        pen.host_pk,
        Some(pen.host_sk.clone()),
        None,
    );
    let resolver = ShareCertResolver::new();
    resolver.insert_cert(&app_fqdn, ca.issue_single_san(&app_fqdn));
    resolver.insert_cert(&ws_fqdn, ca.issue_single_san(&ws_fqdn));
    let proxy = HttpProxyServer::new(
        acl,
        resolver,
        HttpProxyConfig::default(),
        RootCertStore::empty(),
    )
    .unwrap();

    let make_shares = |forwarded_headers: bool| {
        vec![
            ShareConfig {
                fqdn: app_fqdn.clone(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: loopback_http_url(http_addr),
                    upstream_host: Some("internal.local:8080".to_owned()),
                },
                identity_headers: IdentityHeaderConfig { enabled: false },
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers,
            },
            ShareConfig {
                fqdn: ws_fqdn.clone(),
                scope: ShareScope::RootPen,
                target: UpstreamTarget::Http {
                    url: loopback_http_url(ws_addr),
                    upstream_host: None,
                },
                identity_headers: IdentityHeaderConfig { enabled: false },
                set_cookie_guard: SetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers,
            },
        ]
    };

    let build_spoofed_http_req = |version: Version, uri: String, include_host: bool| {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .version(version)
            .header("x-forwarded-host", "evil-1.example")
            .header("x-forwarded-host", "evil-2.example")
            .header("x_forwarded_host", "evil-underscore")
            .header("x-forwarded-proto", "http")
            .header("forwarded", "host=evil.example;proto=http")
            .header("x-forwarded-for", "1.2.3.4")
            .header("x-real-ip", "1.2.3.4")
            .header("x-forwarded-port", "80")
            .header("x-legit", "preserved");
        if include_host {
            builder = builder.header(header::HOST, &app_fqdn);
        }
        builder.body(Empty::new()).unwrap()
    };

    let send_spoofed_wss = |proxy: Arc<HttpProxyServer>,
                            ca: &TestCa,
                            fqdn: String,
                            msg_text: &'static str| {
        let connector = ca.client_tls_connector(vec![b"http/1.1".to_vec()]);
        let peer_pk = pen.peer_pk;
        async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let fqdn_srv = fqdn.clone();
            let srv_task = tokio::spawn(async move {
                let _ = proxy
                    .handle_tls_stream(peer_pk, fqdn_srv, server_io, CancellationToken::new())
                    .await;
            });
            let tls = connector
                .connect(ServerName::try_from(fqdn.clone()).unwrap(), client_io)
                .await
                .unwrap();
            let (mut ws, up_resp) = tokio_websockets::ClientBuilder::new()
                .uri(&format!("wss://{fqdn}/ws"))
                .unwrap()
                .add_header(
                    header::HeaderName::from_static("x-forwarded-host"),
                    header::HeaderValue::from_static("evil.example"),
                )
                .unwrap()
                .add_header(
                    header::HeaderName::from_static("x-forwarded-proto"),
                    header::HeaderValue::from_static("http"),
                )
                .unwrap()
                .add_header(
                    header::HeaderName::from_static("forwarded"),
                    header::HeaderValue::from_static("host=evil.example;proto=http"),
                )
                .unwrap()
                .add_header(
                    header::HeaderName::from_static("x-forwarded-for"),
                    header::HeaderValue::from_static("1.2.3.4"),
                )
                .unwrap()
                .add_header(
                    header::HeaderName::from_static("x-real-ip"),
                    header::HeaderValue::from_static("1.2.3.4"),
                )
                .unwrap()
                .add_header(
                    header::HeaderName::from_static("x-forwarded-port"),
                    header::HeaderValue::from_static("80"),
                )
                .unwrap()
                .connect_on(tls)
                .await
                .unwrap();
            assert_eq!(up_resp.status(), StatusCode::SWITCHING_PROTOCOLS);
            ws.send(tokio_websockets::Message::text(msg_text))
                .await
                .unwrap();
            let reply = ws.next().await.unwrap().unwrap();
            assert_eq!(reply.as_text(), Some(format!("echo:{msg_text}").as_str()));
            let _ = ws.close().await;
            drop(ws);
            let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
        }
    };

    let assert_headers = |pairs: &[(String, String)],
                          expected_fqdn: Option<&str>,
                          label: &str| {
        let protos: Vec<&str> = pairs
            .iter()
            .filter(|(k, _)| k == "x-forwarded-proto")
            .map(|(_, v)| v.as_str())
            .collect();
        let hosts: Vec<&str> = pairs
            .iter()
            .filter(|(k, _)| k == "x-forwarded-host")
            .map(|(_, v)| v.as_str())
            .collect();

        if let Some(fqdn) = expected_fqdn {
            assert_eq!(
                protos,
                vec!["https"],
                "{label}: expected exact single x-forwarded-proto: https, got pairs={pairs:?}"
            );
            assert_eq!(
                hosts,
                vec![fqdn],
                "{label}: expected exact single x-forwarded-host: {fqdn}, got pairs={pairs:?}"
            );
        } else {
            assert!(
                protos.is_empty(),
                "{label}: expected zero x-forwarded-proto when opted out, got pairs={pairs:?}"
            );
            assert!(
                hosts.is_empty(),
                "{label}: expected zero x-forwarded-host when opted out, got pairs={pairs:?}"
            );
        }

        for forbidden in [
            "x_forwarded_host",
            "x_forwarded_proto",
            "x-forwarded-for",
            "x-real-ip",
            "x-forwarded-port",
            "forwarded",
        ] {
            assert!(
                !pairs.iter().any(|(k, _)| k == forbidden),
                "{label}: forbidden header '{forbidden}' MUST NOT reach upstream, got pairs={pairs:?}"
            );
        }
    };

    // --- Phase A: Default `forwarded_headers = true` across HTTP/1.1, HTTP/2, and wss:// ---
    proxy.replace_shares(&make_shares(true)).unwrap();

    // HTTP/1.1
    let r_h1 = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &app_fqdn,
        &app_fqdn,
        build_spoofed_http_req(Version::HTTP_11, "/h1".to_owned(), true),
    )
    .await;
    assert_eq!(r_h1.status(), StatusCode::OK);
    {
        let captured = seen_http.lock().await;
        let h1_pairs = captured.last().unwrap();
        assert_headers(h1_pairs, Some(&app_fqdn), "H1 enabled");
        assert!(
            h1_pairs
                .iter()
                .any(|(k, v)| k == "host" && v == "internal.local:8080"),
            "upstream Host must still honor upstream_host override: {h1_pairs:?}"
        );
        assert!(
            h1_pairs
                .iter()
                .any(|(k, v)| k == "x-legit" && v == "preserved")
        );
    }

    // HTTP/2
    let r_h2 = send_http2_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &app_fqdn,
        &app_fqdn,
        build_spoofed_http_req(Version::HTTP_2, format!("https://{app_fqdn}/h2"), false),
    )
    .await;
    assert_eq!(r_h2.status(), StatusCode::OK);
    {
        let captured = seen_http.lock().await;
        assert_headers(captured.last().unwrap(), Some(&app_fqdn), "H2 enabled");
    }

    // wss:// WebSocket upgrade
    send_spoofed_wss(Arc::clone(&proxy), &ca, ws_fqdn.clone(), "ws-enabled").await;
    {
        let captured = seen_ws.lock().await;
        assert_headers(captured.last().unwrap(), Some(&ws_fqdn), "WSS enabled");
    }

    // --- Phase B: Opt-out `forwarded_headers = false` across HTTP/1.1, HTTP/2, and wss:// ---
    proxy.replace_shares(&make_shares(false)).unwrap();

    let r_h1_off = send_http1_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &app_fqdn,
        &app_fqdn,
        build_spoofed_http_req(Version::HTTP_11, "/h1-off".to_owned(), true),
    )
    .await;
    assert_eq!(r_h1_off.status(), StatusCode::OK);
    {
        let captured = seen_http.lock().await;
        assert_headers(captured.last().unwrap(), None, "H1 opt-out");
    }

    let r_h2_off = send_http2_over_tls(
        &proxy,
        &ca,
        pen.peer_pk,
        &app_fqdn,
        &app_fqdn,
        build_spoofed_http_req(Version::HTTP_2, format!("https://{app_fqdn}/h2-off"), false),
    )
    .await;
    assert_eq!(r_h2_off.status(), StatusCode::OK);
    {
        let captured = seen_http.lock().await;
        assert_headers(captured.last().unwrap(), None, "H2 opt-out");
    }

    send_spoofed_wss(Arc::clone(&proxy), &ca, ws_fqdn.clone(), "ws-opt-out").await;
    {
        let captured = seen_ws.lock().await;
        assert_headers(captured.last().unwrap(), None, "WSS opt-out");
    }

    http_cancel.cancel();
    ws_cancel.cancel();
}
