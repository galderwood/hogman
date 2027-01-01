//! End-to-end integration tests for `ALPN_STREAM` foundation in `hogman-hostd`:
//! - Deterministic `recompute_endpoint_alpns` truth table and dynamic live updates inside
//!   `HostdServer::run` (including starting with 0 shares and >0 stream listeners).
//! - `StreamHostRegistry` validation (loopback TCP, D-92 sensitive ports + `--allow-sensitive-port`,
//!   `DialGuard` forbidden ports & system UDS prefixes, `0700` UDS parent dir enforcement,
//!   duplicate service fail-closed, RAII drop / unregister cancellation).
//! - Real loopback QUIC `ALPN_STREAM` TCP and Unix domain socket raw bidirectional forwarding
//!   (including clean half-close FIN propagation).
//! - Uniform `StreamBindAck::denied()` across unknown service, unauthorized peer, malformed/oversize
//!   `D-56` preambles, mixed `allow_relay` pooling, and dynamically forbidden `DialGuard` ports.
//! - Per-peer (`8`) and per-service (`32`) concurrent stream caps with clean permit release.
//! - Bidirectional idle timeout reset on read/write activity and teardown when idle.
//! - Direct-only (`allow_relay = false`) enforcement and `AclController` live revocation
//!   (`hogman kick` + Layer-0 gossip-in-preamble) immediate stream teardown.


use std::collections::HashSet;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hogman_dag::test_support::{DagFixture, TempStateDir};
use hogman_dag::{
    ALPN_STREAM, ALPN_WEB, AuthorityState, CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey,
    GroupId, SignedLogEntry,
};
use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, AllowedPeers};
use hogman_hostd::config::{HostdConfig, ShareConfig};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::ssrf::DialGuard;
use hogman_hostd::stream_host::{
    DEFAULT_STREAM_MAX_BODY_BYTES, DEFAULT_STREAM_MAX_CONCURRENT, DEFAULT_STREAM_MAX_PER_PEER,
    StreamHostRegistry, StreamServiceSpec, StreamTarget, validate_stream_service_spec,
};
use hogman_hostd::{
    EmbeddedHostdOptions, HostdError, HostdServer, compute_endpoint_alpns, recompute_endpoint_alpns,
};
use hogman_net::NetError;
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::stream::{
    MAX_STREAM_PREAMBLE_CBOR_BYTES, STREAM_BIND_MAGIC, StreamBindAck, StreamBindPreamble,
    connect_stream_direct, exchange_stream_bind,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::common::{base_hostd_config, bind_loopback_endpoint, web_share};

const TEST_APEX: &str = "p.hogman-stream-test.example";

struct TestPen {
    fx: DagFixture,
    group_id: GroupId,
    host_sk: Ed25519SecretKey,
    peer1_sk: Ed25519SecretKey,
    peer1_pk: Ed25519PublicKey,
    peer2_sk: Ed25519SecretKey,
    peer2_pk: Ed25519PublicKey,
    state: AuthorityState,
}

impl TestPen {
    fn new() -> Self {
        hogman_net::ensure_crypto_provider();
        let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
        let peer1 = fx.add_device(false);
        let peer2 = fx.add_device(false);
        let group_id = fx.group_id;
        let host_sk = fx.initial_device_sk.clone();
        let state = fx.state.clone();
        Self {
            fx,
            group_id,
            host_sk,
            peer1_sk: peer1.sk,
            peer1_pk: peer1.pk,
            peer2_sk: peer2.sk,
            peer2_pk: peer2.pk,
            state,
        }
    }

    fn sign_revoke_device(&self, victim: Ed25519PublicKey) -> SignedLogEntry {
        let (op, _new_gmk) = self
            .fx
            .build_revoke_device_op(victim, std::collections::BTreeSet::new());
        self.fx.sign_owner_op(
            Some(self.fx.state.ek_recovery().wrap_alg),
            hogman_dag::LogOp::RevokeDevice(Box::new(op)),
        )
    }

    fn embedded_hostd_config(&self) -> HostdConfig {
        let mut cfg = base_hostd_config(&self.state, TEST_APEX);
        cfg.allow_insecure_http = true;
        cfg.http_header_timeout_ms = 5_000;
        cfg
    }

    async fn bind_endpoint(&self, sk: &Ed25519SecretKey) -> Arc<ManagedPenEndpoint> {
        bind_loopback_endpoint(self.group_id, sk).await
    }

    async fn start_stream_host(
        &self,
        host_ep: &Arc<ManagedPenEndpoint>,
        dial_guard: DialGuard,
        registry: Arc<StreamHostRegistry>,
    ) -> Arc<HostdServer> {
        let mut opts = EmbeddedHostdOptions::new(
            Arc::clone(host_ep),
            Ed25519SecretKey::from_bytes(*self.host_sk.as_bytes()),
        );
        opts.dial_guard = dial_guard;
        opts.stream_registry = Some(registry);
        HostdServer::start_embedded(
            self.embedded_hostd_config(),
            self.state.clone(),
            ShareCertResolver::new(),
            opts,
        )
        .await
        .unwrap()
    }
}

fn dummy_web_share(port: u16) -> ShareConfig {
    web_share(
        &format!("app--mypen.{TEST_APEX}"),
        &format!("http://127.0.0.1:{port}"),
    )
}

async fn wait_until_alpns(ep: &ManagedPenEndpoint, expected: &[&[u8]]) {
    let want: Vec<Vec<u8>> = expected.iter().map(|a| a.to_vec()).collect();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if ep.alpns() == want {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for endpoint ALPNs {:?}, got {:?}",
            want.iter()
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect::<Vec<_>>(),
            ep.alpns()
                .iter()
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn recompute_endpoint_alpns_truth_table_and_dynamic_hostd_updates() {
    // 1. Pure truth table across all 4 (has_web_or_folder_shares, has_stream_listeners) combinations.
    assert_eq!(compute_endpoint_alpns(false, false), Vec::<Vec<u8>>::new());
    assert_eq!(
        compute_endpoint_alpns(true, false),
        vec![ALPN_WEB.to_vec(), ALPN_REVOCATION_PUSH.to_vec()]
    );
    assert_eq!(
        compute_endpoint_alpns(false, true),
        vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()]
    );
    assert_eq!(
        compute_endpoint_alpns(true, true),
        vec![
            ALPN_WEB.to_vec(),
            ALPN_STREAM.to_vec(),
            ALPN_REVOCATION_PUSH.to_vec(),
        ]
    );

    let pen = TestPen::new();
    let ep = pen.bind_endpoint(&pen.host_sk).await;

    // Direct recompute_endpoint_alpns helper test.
    recompute_endpoint_alpns(&ep, false, true).unwrap();
    assert_eq!(
        ep.alpns(),
        vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()]
    );
    recompute_endpoint_alpns(&ep, true, false).unwrap();
    assert_eq!(
        ep.alpns(),
        vec![ALPN_WEB.to_vec(), ALPN_REVOCATION_PUSH.to_vec()]
    );
    recompute_endpoint_alpns(&ep, false, false).unwrap();
    assert!(ep.alpns().is_empty());

    // 2. Dynamic transitions inside live HostdServer::run starting with 0 shares and 1 pre-registered listener!
    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let allowed = AllowedPeers::Explicit(HashSet::from([pen.peer1_pk]));
    let reg1 = registry
        .register(
            StreamServiceSpec::new(
                "pre-reg",
                StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 19001))),
                allowed.clone(),
            ),
            &dial_guard,
        )
        .unwrap();

    let server = pen
        .start_stream_host(&ep, dial_guard.clone(), Arc::clone(&registry))
        .await;

    // Starting with 0 shares + 1 stream listener -> [ALPN_STREAM, ALPN_REVOCATION_PUSH].
    assert_eq!(
        ep.alpns(),
        vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()]
    );

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    // Adding a web share transitions immediately to [ALPN_WEB, ALPN_STREAM, ALPN_REVOCATION_PUSH].
    server
        .set_shares_from_configs(vec![dummy_web_share(19002)])
        .unwrap();
    wait_until_alpns(&ep, &[ALPN_WEB, ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    // Dropping the last stream listener transitions dynamically to [ALPN_WEB, ALPN_REVOCATION_PUSH].
    drop(reg1);
    wait_until_alpns(&ep, &[ALPN_WEB, ALPN_REVOCATION_PUSH]).await;

    // Clearing all shares transitions to [].
    server.set_shares_from_configs(Vec::new()).unwrap();
    wait_until_alpns(&ep, &[]).await;

    // Registering a fresh listener while 0 shares exist brings back [ALPN_STREAM, ALPN_REVOCATION_PUSH].
    let reg2 = registry
        .register(
            StreamServiceSpec::new(
                "dyn-svc",
                StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 19003))),
                allowed,
            ),
            &dial_guard,
        )
        .unwrap();
    wait_until_alpns(&ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    assert!(reg2.cancel_token().is_cancelled());
    assert!(ep.alpns().is_empty());
    ep.shutdown().await;
}

#[test]
fn stream_host_registry_validation_duplicates_and_raii_lifecycle() {
    let peer = Ed25519SecretKey::generate().unwrap().public_key();
    let allowed = AllowedPeers::Explicit(HashSet::from([peer]));
    let dial_guard = DialGuard::new();
    dial_guard.add_forbidden_port(29999);
    let registry = StreamHostRegistry::new();

    // 1. Empty explicit allowlist rejected (default-deny).
    assert!(matches!(
        registry.register(
            StreamServiceSpec::new(
                "svc-empty",
                StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 18080))),
                AllowedPeers::Explicit(HashSet::new()),
            ),
            &dial_guard,
        ),
        Err(HostdError::Config(_))
    ));

    // 2. Non-loopback TCP rejected.
    assert!(matches!(
        registry.register(
            StreamServiceSpec::new(
                "svc-lan",
                StreamTarget::LoopbackAddr(SocketAddr::from(([192, 168, 1, 10], 18080))),
                allowed.clone(),
            ),
            &dial_guard,
        ),
        Err(HostdError::Ssrf(_))
    ));

    // 3. Port 0 ALWAYS rejected!
    let port_zero = StreamServiceSpec::new(
        "svc-zero",
        StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 0))),
        allowed.clone(),
    );
    assert!(matches!(
        registry.register(port_zero, &dial_guard),
        Err(HostdError::Config(_))
    ));

    // 4. Forbidden DialGuard self-port ALWAYS rejected!
    let self_port = StreamServiceSpec::new(
        "svc-self",
        StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 29999))),
        allowed.clone(),
    );
    assert!(matches!(
        registry.register(self_port, &dial_guard),
        Err(HostdError::Ssrf(_))
    ));

    // 5. Hard security invariant: sensitive/privileged ports ALWAYS forbid AllowedPeers::AllPenMembers,
    //    while AllowedPeers::Explicit permits them (gated by hogman apply E1 elevation).
    for sensitive_port in [22u16, 5432, 6379] {
        assert!(
            matches!(
                registry.register(
                    StreamServiceSpec::new(
                        "sens-all-deny",
                        StreamTarget::LoopbackAddr(SocketAddr::from((
                            [127, 0, 0, 1],
                            sensitive_port
                        ))),
                        AllowedPeers::AllPenMembers,
                    ),
                    &dial_guard,
                ),
                Err(HostdError::Config(_))
            ),
            "port {sensitive_port} must unconditionally forbid AllowedPeers::AllPenMembers"
        );

        let allowed_sens = StreamServiceSpec::new(
            format!("sens-ok-{sensitive_port}"),
            StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], sensitive_port))),
            allowed.clone(),
        );
        let _reg = registry
            .register(allowed_sens, &dial_guard)
            .expect("explicit allowlist must permit privileged/D-92 port");
    }

    // 6. Unix socket validation: rejects /tmp/*.sock, /var/run/docker.sock, and 0755 parent; accepts 0700 parent.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert!(
            registry
                .register(
                    StreamServiceSpec::new(
                        "tmp-sock",
                        StreamTarget::UnixSocket(PathBuf::from("/tmp/direct-unsafe.sock")),
                        allowed.clone(),
                    ),
                    &dial_guard,
                )
                .is_err(),
            "/tmp/*.sock must be rejected (non-0700 parent TOCTOU)"
        );
        assert!(
            registry
                .register(
                    StreamServiceSpec::new(
                        "docker-sock",
                        StreamTarget::UnixSocket(PathBuf::from("/var/run/docker.sock")),
                        allowed.clone(),
                    ),
                    &dial_guard,
                )
                .is_err(),
            "/var/run/docker.sock must be rejected"
        );

        let base = TempStateDir::new("st-uds-v");
        let bad_dir = base.child("wide");
        let good_dir = base.child("priv");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::create_dir_all(&good_dir).unwrap();
        std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&good_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            registry
                .register(
                    StreamServiceSpec::new(
                        "wide-dir",
                        StreamTarget::UnixSocket(bad_dir.join("app.sock")),
                        allowed.clone(),
                    ),
                    &dial_guard,
                )
                .is_err(),
            "0755 UDS parent directory must be rejected"
        );
        let uds_reg = registry
            .register(
                StreamServiceSpec::new(
                    "priv-uds",
                    StreamTarget::UnixSocket(good_dir.join("app.sock")),
                    allowed.clone(),
                ),
                &dial_guard,
            )
            .expect("0700 owner-only UDS parent must succeed");
        drop(uds_reg);
    }

    // 7. Duplicate registration fails closed; unregister cancels token; stale guard drop does NOT remove new registration.
    let reg_a = registry
        .register(
            StreamServiceSpec::new(
                "dup-svc",
                StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 18100))),
                allowed.clone(),
            ),
            &dial_guard,
        )
        .unwrap();
    let tok_a = reg_a.cancel_token();
    assert!(!tok_a.is_cancelled());
    assert_eq!(registry.len(), 1);

    assert!(matches!(
        registry.register(
            StreamServiceSpec::new(
                "dup-svc",
                StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 18101))),
                allowed.clone(),
            ),
            &dial_guard,
        ),
        Err(HostdError::Config(_))
    ));
    assert!(!tok_a.is_cancelled());

    // Manual unregister cancels tok_a immediately.
    assert!(registry.unregister("dup-svc"));
    assert!(tok_a.is_cancelled());
    assert!(registry.is_empty());

    // Re-registering the same name succeeds, and dropping the old reg_a guard leaves reg_b intact!
    let reg_b = registry
        .register(
            StreamServiceSpec::new(
                "dup-svc",
                StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 18102))),
                allowed,
            ),
            &dial_guard,
        )
        .unwrap();
    drop(reg_a);
    assert_eq!(registry.len(), 1);
    assert!(!reg_b.cancel_token().is_cancelled());
    drop(reg_b);
    assert!(registry.is_empty());
}

#[tokio::test]
async fn alpn_stream_e2e_tcp_uds_uniform_deny_caps_idle_and_revocation() {
    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;
    let peer2_ep = pen.bind_endpoint(&pen.peer2_sk).await;

    // 1. Start local loopback TCP echo server (supports clean half-close FIN -> writes trailer then closes).
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => {
                            let _ = sock.write_all(b":EOF").await;
                            let _ = sock.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });

    // 2. Start a second TCP hold-open server (never closes until client/host tears down) for cap/idle/kick tests.
    let hold_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_addr = hold_listener.local_addr().unwrap();
    let hold_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = hold_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    // 3. Start local owner-only UDS echo server inside a 0700 directory (Unix).
    #[cfg(unix)]
    let (_uds_base, uds_path, uds_task) = {
        use std::os::unix::fs::PermissionsExt;
        let base = TempStateDir::new("st-uds-e");
        let sock_dir = base.child("s");
        std::fs::create_dir_all(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("echo.sock");
        let uds_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = uds_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (base, sock_path, task)
    };

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let server = pen
        .start_stream_host(&host_ep, dial_guard.clone(), Arc::clone(&registry))
        .await;

    let host_cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = host_cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    // Register services:
    // - tcp-echo: peer1 only (direct_only = true)
    // - relay-svc: peer1 only (direct_only = false) -> tests mixed-policy rejection on same conn
    // - uds-echo: peer1 only (direct_only, UDS)
    // - cap-svc: peer1 & peer2 (default per-peer=8, custom total cap test)
    // - idle-svc: peer1 (short 250ms idle timeout)
    let _reg_tcp = registry
        .register(
            StreamServiceSpec::new(
                "tcp-echo",
                StreamTarget::LoopbackAddr(tcp_addr),
                AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
            ),
            &dial_guard,
        )
        .unwrap();

    let mut relay_spec = StreamServiceSpec::new(
        "relay-svc",
        StreamTarget::LoopbackAddr(tcp_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    );
    relay_spec.direct_only = false;
    let _reg_relay = registry.register(relay_spec, &dial_guard).unwrap();

    #[cfg(unix)]
    let _reg_uds = registry
        .register(
            StreamServiceSpec::new(
                "uds-echo",
                StreamTarget::UnixSocket(uds_path.clone()),
                AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
            ),
            &dial_guard,
        )
        .unwrap();

    // Default cap service (verifies defaults are 32 total / 8 per peer!)
    let default_cap_spec = StreamServiceSpec::new(
        "cap-default",
        StreamTarget::LoopbackAddr(hold_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk, pen.peer2_pk])),
    );
    assert_eq!(DEFAULT_STREAM_MAX_CONCURRENT, 32);
    assert_eq!(DEFAULT_STREAM_MAX_PER_PEER, 8);
    let _reg_cap_default = registry.register(default_cap_spec, &dial_guard).unwrap();

    // Total service cap test with 2 peers (max_concurrent = 10, max_per_peer = 8 -> peer1 takes 8, peer2 takes 2, peer2's 3rd fails!)
    let total_cap_spec = StreamServiceSpec::new(
        "cap-total",
        StreamTarget::LoopbackAddr(hold_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk, pen.peer2_pk])),
    )
    .with_concurrency_for_test(10, 8);
    let _reg_cap_total = registry.register(total_cap_spec, &dial_guard).unwrap();

    let idle_spec = StreamServiceSpec::new(
        "idle-svc",
        StreamTarget::LoopbackAddr(hold_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    )
    .with_idle_timeout_for_test(Duration::from_millis(250));
    let _reg_idle = registry.register(idle_spec, &dial_guard).unwrap();

    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    let host_addr = host_ep.local_addr().to_iroh_addr().unwrap();
    let (p1_conn, _p1_direct_guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        host_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .expect("peer1 direct connect");

    // --- A. End-to-end TCP forwarding with clean half-close FIN propagation ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("tcp-echo").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        send.write_all(b"ping-over-alpn-stream").await.unwrap();
        send.finish().unwrap();
        let reply = recv.read_to_end(1024).await.unwrap();
        assert_eq!(reply, b"ping-over-alpn-stream:EOF");
    }

    // --- B. Pooling allow_relay=true onto a direct_only connection AND vice versa are both denied ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("relay-svc").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::denied());
    }
    {
        let relayed_conn =
            hogman_net::stream::connect_stream_relayed(peer1_ep.endpoint(), host_addr.clone())
                .await
                .expect("connect_stream_relayed");
        // Bind allow_relay=true service first -> succeeds.
        let (mut s1, mut r1) = relayed_conn.open_bi().await.unwrap();
        let ack1 = exchange_stream_bind(
            &mut s1,
            &mut r1,
            &StreamBindPreamble::new("relay-svc").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack1, StreamBindAck::ok());
        // Attempting to bind allow_relay=false service on the same relayed session MUST deny!
        let (mut s2, mut r2) = relayed_conn.open_bi().await.unwrap();
        let ack2 = exchange_stream_bind(
            &mut s2,
            &mut r2,
            &StreamBindPreamble::new("tcp-echo").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack2, StreamBindAck::denied());
        let _ = s1.finish();
        relayed_conn.close(0u32.into(), b"done");
    }

    // --- C. End-to-end Unix domain socket forwarding ---
    #[cfg(unix)]
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("uds-echo").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        send.write_all(b"uds-secret-bytes").await.unwrap();
        let mut buf = [0u8; 16];
        recv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"uds-secret-bytes");
        send.finish().unwrap();
    }

    // --- D. Uniform wire denial across unknown service, unauthorized peer, oversize/malformed D-56 preambles ---
    let denied_wire = StreamBindAck::denied().to_wire_bytes().unwrap();

    // D1: Unknown service -> exact denied_wire bytes
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        StreamBindPreamble::new("no-such-svc")
            .unwrap()
            .write_to(&mut send)
            .await
            .unwrap();
        let raw_ack = recv.read_to_end(256).await.unwrap();
        assert_eq!(raw_ack, denied_wire);
    }

    // D2: Oversize (> 8192 B) preamble length prefix -> exact denied_wire bytes (D-56)
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let mut bad_hdr = Vec::new();
        bad_hdr.extend_from_slice(STREAM_BIND_MAGIC);
        bad_hdr.extend_from_slice(&((MAX_STREAM_PREAMBLE_CBOR_BYTES + 1) as u16).to_be_bytes());
        send.write_all(&bad_hdr).await.unwrap();
        let raw_ack = recv.read_to_end(256).await.unwrap();
        assert_eq!(raw_ack, denied_wire);
    }

    // D3: Malformed garbage CBOR -> exact denied_wire bytes
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let mut garbage = Vec::new();
        garbage.extend_from_slice(STREAM_BIND_MAGIC);
        garbage.extend_from_slice(&(3u16).to_be_bytes());
        garbage.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
        send.write_all(&garbage).await.unwrap();
        let raw_ack = recv.read_to_end(256).await.unwrap();
        assert_eq!(raw_ack, denied_wire);
    }

    // D4: Unauthorized pen member (peer2 not in tcp-echo allowed_peers) -> exact denied_wire bytes
    let (p2_conn, _p2_direct_guard) = connect_stream_direct(
        peer2_ep.endpoint(),
        host_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .expect("peer2 direct connect");
    {
        let (mut send, mut recv) = p2_conn.open_bi().await.unwrap();
        StreamBindPreamble::new("tcp-echo")
            .unwrap()
            .write_to(&mut send)
            .await
            .unwrap();
        let raw_ack = recv.read_to_end(256).await.unwrap();
        assert_eq!(raw_ack, denied_wire);
    }

    // D5: Dynamic DialGuard re-verification at dial time!
    // Add tcp_addr.port() to DialGuard AFTER tcp-echo was registered -> must now deny!
    dial_guard.add_forbidden_port(tcp_addr.port());
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("tcp-echo").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::denied());
    }
    dial_guard.remove_forbidden_port(tcp_addr.port());

    // --- E. Per-peer cap (8) & per-service total cap (10 across peer1 + peer2) + permit release ---
    {
        let mut p1_streams = Vec::new();
        for _ in 0..DEFAULT_STREAM_MAX_PER_PEER {
            let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
            let ack = exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("cap-total").unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(ack, StreamBindAck::ok());
            p1_streams.push((send, recv));
        }

        // Peer1's 9th concurrent stream hits per-peer cap (8) -> denied!
        {
            let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
            let ack = exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("cap-total").unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(ack, StreamBindAck::denied());
        }

        // Peer2 opens 2 more streams (total = 8 + 2 = 10 == max_concurrent_streams).
        let mut p2_streams = Vec::new();
        for _ in 0..2 {
            let (mut send, mut recv) = p2_conn.open_bi().await.unwrap();
            let ack = exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("cap-total").unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(ack, StreamBindAck::ok());
            p2_streams.push((send, recv));
        }

        // Peer2's 3rd stream hits per-service total cap (10) -> denied!
        {
            let (mut send, mut recv) = p2_conn.open_bi().await.unwrap();
            let ack = exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("cap-total").unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(ack, StreamBindAck::denied());
        }

        // Close all held streams and verify permits are released cleanly!
        for (mut s, _r) in p1_streams.into_iter().chain(p2_streams) {
            let _ = s.finish();
        }
        // Retry briefly while server splice tasks observe EOF and release permits.
        let mut reacquired = false;
        for _ in 0..30 {
            let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
            let ack = exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("cap-total").unwrap(),
            )
            .await
            .unwrap();
            if ack.is_ok() {
                let _ = send.finish();
                reacquired = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            reacquired,
            "stream permits must be released cleanly on exit"
        );
    }

    // --- F. Bidirectional idle timeout resets on traffic and closes promptly when idle ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("idle-svc").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        // Keep alive past 250ms by sending data every 120ms (3 x 120ms = 360ms > 250ms).
        for i in 0..3u8 {
            tokio::time::sleep(Duration::from_millis(120)).await;
            send.write_all(&[i]).await.unwrap();
            let mut b = [0u8; 1];
            recv.read_exact(&mut b).await.unwrap();
            assert_eq!(b[0], i);
        }

        // Now go idle -> server MUST tear down stream after ~250ms!
        let mut buf = [0u8; 16];
        let idle_res = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf))
            .await
            .expect("idle stream must close promptly");
        assert!(
            matches!(idle_res, Ok(None) | Err(_)),
            "expected idle stream termination, got {idle_res:?}"
        );
    }

    // --- G. AclController live revocation (hogman kick) tears down active stream immediately! ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("cap-default").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"alive").await.unwrap();
        let mut echo = [0u8; 5];
        recv.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"alive");

        // Apply RevokeDevice(peer1) to HostdServer's AclController.
        let revoke_p1 = pen.sign_revoke_device(pen.peer1_pk);
        server.acl().apply_log_entry(revoke_p1, None).await.unwrap();

        // Active stream and connection MUST terminate immediately!
        let mut buf = [0u8; 16];
        let kicked_res = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf))
            .await
            .expect("kicked peer stream must terminate immediately");
        assert!(
            kicked_res.is_err() || matches!(kicked_res, Ok(None)),
            "kicked peer stream must fail/close, got {kicked_res:?}"
        );
    }

    // --- H. Unreachable direct peer fails closed with HandshakeTimeout (not DirectPathRequired) ---
    {
        let unused_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = unused_udp.local_addr().unwrap();
        drop(unused_udp);
        let dead_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let dead_peer = hogman_net::transport::PeerEndpointAddr::new(*dead_pk.as_bytes())
            .with_direct_addr(dead_addr)
            .to_iroh_addr()
            .unwrap();
        let err = connect_stream_direct(peer2_ep.endpoint(), dead_peer, Duration::from_millis(250))
            .await
            .expect_err("unreachable direct peer must fail closed");
        assert!(
            matches!(err, NetError::HandshakeTimeout),
            "expected HandshakeTimeout, got {err:?}"
        );
    }

    host_cancel.cancel();
    run_handle.await.unwrap().unwrap();
    tcp_task.abort();
    hold_task.abort();
    #[cfg(unix)]
    uds_task.abort();
    p2_conn.close(0u32.into(), b"done");
    peer1_ep.shutdown().await;
    peer2_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn alpn_stream_preamble_gossip_revocation_enforced_before_bind_ack() {
    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let _tcp_task = tokio::spawn(async move {
        let _ = tcp_listener.accept().await;
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let _reg = registry
        .register(
            StreamServiceSpec::new(
                "gossip-svc",
                StreamTarget::LoopbackAddr(tcp_addr),
                AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
            ),
            &dial_guard,
        )
        .unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    // Peer1 connects while host does NOT yet know about RevokeDevice(peer1).
    let (p1_conn, _guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        host_ep.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    // Send signed RevokeDevice(peer1) inside StreamBindPreamble gossip!
    // Host must ingest gossip BEFORE ACL check, reject the bind, and advance head_seq.
    let revoke_cbor = pen
        .sign_revoke_device(pen.peer1_pk)
        .to_canonical_cbor()
        .unwrap();
    let preamble = StreamBindPreamble::with_gossip("gossip-svc", vec![revoke_cbor]).unwrap();
    let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
    preamble.write_to(&mut send).await.unwrap();

    let res = tokio::time::timeout(Duration::from_secs(2), StreamBindAck::read_from(&mut recv))
        .await
        .expect("host must reject promptly");
    assert!(
        matches!(res, Ok(ack) if !ack.is_ok()) || res.is_err(),
        "peer revoked by preamble gossip must NEVER receive StreamBindAck::ok(), got {res:?}"
    );
    assert_eq!(server.acl().head_seq().await, pen.state.head_seq() + 1);

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn alpn_stream_unregister_cancels_active_stream_and_clears_alpn() {
    // Also verify unregistering a service mid-stream cancels active streams immediately.
    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    let hold_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_addr = hold_listener.local_addr().unwrap();
    let hold_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = hold_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let reg = registry
        .register(
            StreamServiceSpec::new(
                "drop-svc",
                StreamTarget::LoopbackAddr(hold_addr),
                AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
            ),
            &dial_guard,
        )
        .unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    let (p1_conn, _guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        host_ep.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
    let ack = exchange_stream_bind(
        &mut send,
        &mut recv,
        &StreamBindPreamble::new("drop-svc").unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(ack, StreamBindAck::ok());
    send.write_all(b"hi").await.unwrap();
    let mut b = [0u8; 2];
    recv.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hi");

    // Dropping the registration cancels the live stream immediately AND removes ALPN_STREAM!
    drop(reg);
    let mut buf = [0u8; 16];
    let drop_res = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf))
        .await
        .expect("stream must terminate immediately on service unregister");
    assert!(
        matches!(drop_res, Ok(None) | Err(_)),
        "expected stream termination after unregister, got {drop_res:?}"
    );
    wait_until_alpns(&host_ep, &[]).await;

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    hold_task.abort();
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[test]
fn http_identity_validation_enforces_loopback_opt_in_and_bounds() {
    let peer = Ed25519SecretKey::generate().unwrap().public_key();
    let allowed = AllowedPeers::Explicit(HashSet::from([peer]));
    let dial_guard = DialGuard::new();

    // 1. Hard security invariant: http_identity = true FAILS CLOSED with AllowedPeers::AllPenMembers!
    let mut lb_all_fail = StreamServiceSpec::new(
        "id-tcp-all",
        StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 18080))),
        AllowedPeers::AllPenMembers,
    );
    lb_all_fail.http_identity = true;
    assert!(matches!(
        validate_stream_service_spec(&lb_all_fail, &dial_guard),
        Err(HostdError::Config(_))
    ));

    // 2. Loopback TCP with http_identity = true + AllowedPeers::Explicit succeeds (IPv4 & IPv6; gated by hogman apply E2).
    let mut lb_ok = StreamServiceSpec::new(
        "id-tcp",
        StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 18080))),
        allowed.clone(),
    );
    lb_ok.http_identity = true;
    assert!(validate_stream_service_spec(&lb_ok, &dial_guard).is_ok());

    let mut lb_v6 = StreamServiceSpec::new(
        "id-tcp6",
        StreamTarget::LoopbackAddr("[::1]:18080".parse().unwrap()),
        allowed.clone(),
    );
    lb_v6.http_identity = true;
    assert!(validate_stream_service_spec(&lb_v6, &dial_guard).is_ok());

    // 3. Unix socket inside 0700 parent succeeds with http_identity = true + Explicit, and fails closed with AllPenMembers!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let base = TempStateDir::new("id-uds-v");
        let priv_dir = base.child("priv");
        std::fs::create_dir_all(&priv_dir).unwrap();
        std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut uds_id = StreamServiceSpec::new(
            "id-uds",
            StreamTarget::UnixSocket(priv_dir.join("app.sock")),
            allowed.clone(),
        );
        uds_id.http_identity = true;
        assert!(validate_stream_service_spec(&uds_id, &dial_guard).is_ok());

        let mut uds_all = StreamServiceSpec::new(
            "id-uds-all",
            StreamTarget::UnixSocket(priv_dir.join("app.sock")),
            AllowedPeers::AllPenMembers,
        );
        uds_all.http_identity = true;
        assert!(matches!(
            validate_stream_service_spec(&uds_all, &dial_guard),
            Err(HostdError::Config(_))
        ));
    }

    // 4. Fixed internal defaults (32 concurrent / 8 per peer / 64 MiB body) and test override bounds.
    let base_tcp = || {
        StreamServiceSpec::new(
            "bounds-svc",
            StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 18080))),
            allowed.clone(),
        )
    };
    assert_eq!(DEFAULT_STREAM_MAX_BODY_BYTES, 64 * 1024 * 1024);

    assert!(matches!(
        validate_stream_service_spec(&base_tcp().with_concurrency_for_test(32, 0), &dial_guard),
        Err(HostdError::Config(_))
    ));
    assert!(matches!(
        validate_stream_service_spec(&base_tcp().with_concurrency_for_test(0, 8), &dial_guard),
        Err(HostdError::Config(_))
    ));
    assert!(matches!(
        validate_stream_service_spec(&base_tcp().with_concurrency_for_test(8, 9), &dial_guard),
        Err(HostdError::Config(_))
    ));
    assert!(matches!(
        validate_stream_service_spec(&base_tcp().with_max_body_bytes_for_test(0), &dial_guard),
        Err(HostdError::Config(_))
    ));
    assert!(validate_stream_service_spec(&base_tcp().with_max_body_bytes_for_test(1), &dial_guard).is_ok());
}

#[tokio::test]
async fn http_identity_rejects_malformed_and_smuggling_requests_before_upstream_dial() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&upstream_accepts);
    let upstream_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = upstream_listener.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let mut spec = StreamServiceSpec::new(
        "id-neg",
        StreamTarget::LoopbackAddr(upstream_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    );
    spec.http_identity = true;
    let _reg = registry.register(spec, &dial_guard).unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });
    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    let (p1_conn, _guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        host_ep.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    let attack_vectors: &[(&str, &[u8])] = &[
        (
            "CL+TE",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "TE+CL",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
        ),
        (
            "duplicate-identical-CL",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        ),
        (
            "duplicate-differing-CL",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
        ),
        (
            "comma-separated-CL",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5, 5\r\n\r\nhello",
        ),
        (
            "non-chunked-TE-gzip",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\n\r\n",
        ),
        (
            "compound-TE-gzip-chunked",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "duplicate-TE",
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "obs-fold-space",
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\r\n b\r\n\r\n",
        ),
        (
            "obs-fold-tab",
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\r\n\tb\r\n\r\n",
        ),
        (
            "invalid-control-byte",
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\x01b\r\n\r\n",
        ),
        (
            "invalid-del-byte",
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\x7fb\r\n\r\n",
        ),
        (
            "invalid-nul-byte",
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nX-Foo: a\x00b\r\n\r\n",
        ),
        ("bare-lf", b"GET /x HTTP/1.1\nHost: localhost\n\n"),
        (
            "CONNECT-method",
            b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
        ),
        (
            "Upgrade-header",
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        ),
        (
            "absolute-form-URI",
            b"GET http://evil.example/x HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        ),
        (
            "asterisk-form-OPTIONS",
            b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ),
    ];

    for (label, raw_req) in attack_vectors {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("id-neg").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok(), "{label}: bind ack must succeed");

        send.write_all(raw_req).await.unwrap();
        let _ = send.finish();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(8192))
            .await
            .unwrap_or_else(|_| panic!("{label}: timed out waiting for 400 response"))
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{label}: expected 400 Bad Request, got {resp_str:?}"
        );
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        upstream_accepts.load(Ordering::SeqCst),
        0,
        "ZERO upstream connections may be dialed for malformed/smuggling requests!"
    );

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    upstream_task.abort();
    p1_conn.close(0u32.into(), b"done");
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn http_identity_enforces_max_body_bytes_413_declared_and_chunked_without_truncation() {
    use http_body_util::BodyExt;
    use hyper::body::Incoming;
    use hyper::server::conn::http1 as test_h1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    // Upstream HTTP/1.1 server that counts accepted TCP sockets AND completed request bodies.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_accepts = Arc::new(AtomicUsize::new(0));
    let completed_bodies = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
    let accepts_bg = Arc::clone(&upstream_accepts);
    let completed_bg = Arc::clone(&completed_bodies);
    let upstream_task = tokio::spawn(async move {
        while let Ok((sock, _)) = upstream_listener.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let completed = Arc::clone(&completed_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<Incoming>| {
                    let completed = Arc::clone(&completed);
                    async move {
                        let body = match req.into_body().collect().await {
                            Ok(c) => c.to_bytes(),
                            Err(err) => return Err(err),
                        };
                        completed.lock().unwrap().push(body.len());
                        let msg = format!("OK:{}", body.len());
                        Ok::<_, hyper::Error>(
                            http::Response::builder()
                                .status(200)
                                .header("content-length", msg.len().to_string())
                                .body(http_body_util::Full::new(bytes::Bytes::from(msg)))
                                .unwrap(),
                        )
                    }
                });
                let _ = test_h1::Builder::new()
                    .serve_connection(TokioIo::new(sock), svc)
                    .await;
            });
        }
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let mut spec = StreamServiceSpec::new(
        "id-cap",
        StreamTarget::LoopbackAddr(upstream_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    )
    .with_max_body_bytes_for_test(512);
    spec.http_identity = true;
    let _reg = registry.register(spec, &dial_guard).unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });
    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    let (p1_conn, _guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        host_ep.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    // Case A: Declared Content-Length: 513 (> 512) -> 413 Payload Too Large with ZERO upstream dials!
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("id-cap").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        let mut req = b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 513\r\n\r\n".to_vec();
        req.extend(std::iter::repeat_n(b'A', 513));
        send.write_all(&req).await.unwrap();
        let _ = send.finish();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(8192))
            .await
            .expect("413 declared CL timeout")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "expected 413 Payload Too Large, got {resp_str:?}"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        upstream_accepts.load(Ordering::SeqCst),
        0,
        "declared Content-Length > max_body_bytes MUST reject BEFORE dialing upstream!"
    );

    // Case B: Exact-limit 512-byte chunked body succeeds (200 OK).
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("id-cap").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        let chunk = vec![b'B'; 256];
        let mut req =
            b"POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        req.extend_from_slice(b"100\r\n");
        req.extend_from_slice(&chunk);
        req.extend_from_slice(b"\r\n100\r\n");
        req.extend_from_slice(&chunk);
        req.extend_from_slice(b"\r\n0\r\n\r\n");
        send.write_all(&req).await.unwrap();
        let _ = send.finish();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(8192))
            .await
            .expect("exact-limit chunked timeout")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK\r\n") && resp_str.ends_with("OK:512"),
            "expected 200 OK:512, got {resp_str:?}"
        );
    }
    assert_eq!(*completed_bodies.lock().unwrap(), vec![512]);

    // Case C: Chunked streaming overflow (600 > 512) -> 413 Payload Too Large AND zero truncation!
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("id-cap").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        let chunk = vec![b'C'; 300];
        let mut req =
            b"POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        req.extend_from_slice(b"12c\r\n");
        req.extend_from_slice(&chunk);
        req.extend_from_slice(b"\r\n12c\r\n");
        req.extend_from_slice(&chunk);
        req.extend_from_slice(b"\r\n0\r\n\r\n");
        send.write_all(&req).await.unwrap();
        let _ = send.finish();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(8192))
            .await
            .expect("chunked 413 timeout")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "expected 413 Payload Too Large on chunked overflow, got {resp_str:?}"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        *completed_bodies.lock().unwrap(),
        vec![512],
        "chunked overflow MUST abort upstream cleanly and NEVER deliver a truncated body as complete!"
    );

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    upstream_task.abort();
    p1_conn.close(0u32.into(), b"done");
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn http_identity_headers_trailers_sse_idle_kick_101_and_raw_regression() {
    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    // 1. Raw HTTP/1.1 recorder backend (on both UDS and Loopback TCP) that records exact wire
    //    requests and supports `/inspect`, `/chunked`, `/sse-keepalive`, `/sse-idle`, and `/101`.
    let recorded_raw = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    async fn serve_raw_test_conn<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        mut sock: S,
        recorded: Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let head_end = loop {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                }
            }
        };

        let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let first_line = head_str.lines().next().unwrap_or("");
        let path = first_line.split(' ').nth(1).unwrap_or("/");

        if path == "/chunked" {
            // Read full chunked request until `0\r\n\r\n`.
            while !buf[head_end..].windows(5).any(|w| w == b"0\r\n\r\n") {
                match sock.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let full_raw = String::from_utf8_lossy(&buf).into_owned();
            recorded.lock().unwrap().push(full_raw.clone());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                full_raw.len(),
                full_raw
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
            return;
        }

        if path == "/101" {
            let _ = sock
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await;
            let _ = sock.flush().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            return;
        }

        if path == "/sse-keepalive" {
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await;
            let _ = sock.flush().await;
            for i in 0..4 {
                let evt = format!(":keepalive-{i}\n\n");
                let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                if sock.write_all(chunk.as_bytes()).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            // Now stall completely so idle_timeout tears it down.
            tokio::time::sleep(Duration::from_secs(10)).await;
            return;
        }

        if path == "/sse-idle" {
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n\
                      d\r\ndata: ready\n\n\r\n",
                )
                .await;
            let _ = sock.flush().await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            return;
        }

        // Default `/inspect` (and `/halfclose`): echo exact received head and emit hop-by-hop
        // response headers (`Keep-Alive`, `Connection: X-Resp-Hop`, `X-Resp-Hop: secret`) to
        // verify response hop-by-hop stripping + `Connection: close` enforcement!
        recorded.lock().unwrap().push(head_str.clone());
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nKeep-Alive: timeout=99\r\nConnection: keep-alive, X-Resp-Hop\r\nX-Resp-Hop: must-strip\r\n\r\n{}",
            head_str.len(),
            head_str
        );
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.flush().await;
    }

    // Spawn TCP loopback backend (IPv4)
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let rec_tcp = Arc::clone(&recorded_raw);
    let tcp_task = tokio::spawn(async move {
        while let Ok((sock, _)) = tcp_listener.accept().await {
            tokio::spawn(serve_raw_test_conn(sock, Arc::clone(&rec_tcp)));
        }
    });

    // Spawn raw byte-echo backend for `http_identity = false` regression test.
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_addr = raw_listener.local_addr().unwrap();
    let raw_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = raw_listener.accept().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                let _ = sock.read_to_end(&mut data).await;
                let _ = sock.write_all(&data).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // Spawn UDS backend in a 0700 directory (Unix)
    #[cfg(unix)]
    let (_uds_base, uds_path, uds_task) = {
        use std::os::unix::fs::PermissionsExt;

        let base = TempStateDir::new("id-uds-e");
        let sock_dir = base.child("s");
        std::fs::create_dir_all(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("app.sock");
        let uds_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rec_uds = Arc::clone(&recorded_raw);
        let task = tokio::spawn(async move {
            while let Ok((sock, _)) = uds_listener.accept().await {
                tokio::spawn(serve_raw_test_conn(sock, Arc::clone(&rec_uds)));
            }
        });
        (base, sock_path, task)
    };

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();

    // Register services:
    // - `uds-id`: UDS + http_identity=true
    // - `tcp-id`: LoopbackAddr + http_identity=true + allow_loopback_identity_headers=true
    // - `sse-idle-short`: LoopbackAddr + http_identity=true + idle_timeout=300ms
    // - `raw-svc`: LoopbackAddr + http_identity=false (byte-identical regression!)
    #[cfg(unix)]
    let _reg_uds = {
        let mut s = StreamServiceSpec::new(
            "uds-id",
            StreamTarget::UnixSocket(uds_path.clone()),
            AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
        );
        s.http_identity = true;
        registry.register(s, &dial_guard).unwrap()
    };

    let mut tcp_spec = StreamServiceSpec::new(
        "tcp-id",
        StreamTarget::LoopbackAddr(tcp_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    );
    tcp_spec.http_identity = true;
    let _reg_tcp = registry.register(tcp_spec, &dial_guard).unwrap();

    let mut short_idle_spec = StreamServiceSpec::new(
        "sse-idle-short",
        StreamTarget::LoopbackAddr(tcp_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    )
    .with_idle_timeout_for_test(Duration::from_millis(300));
    short_idle_spec.http_identity = true;
    let _reg_short_idle = registry.register(short_idle_spec, &dial_guard).unwrap();

    let _reg_raw = registry
        .register(
            StreamServiceSpec::new(
                "raw-svc",
                StreamTarget::LoopbackAddr(raw_addr),
                AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
            ),
            &dial_guard,
        )
        .unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });
    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    let (p1_conn, _guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        host_ep.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    // --- A. UDS http_identity: spoofed headers stripped, 4 GMK-free headers injected, Host: localhost,
    //        response hop-by-hop stripped, half-close (`send.finish()`) works cleanly ---
    #[cfg(unix)]
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("uds-id").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        let spoofed_req = concat!(
            "GET /inspect?k=v HTTP/1.1\r\n",
            "Host: spoofed.example\r\n",
            "Connection: keep-alive, X-Custom-Hop, X-Hogman-Peer-Id\r\n",
            "X-Custom-Hop: drop-me\r\n",
            "TE: trailers\r\n",
            "Trailer: X-Hogman-Peer-Id\r\n",
            "X-Hogman-Peer-Id: 0000000000000000000000000000000000000000000000000000000000000000\r\n",
            "X-Hogman-Group-Id: ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\r\n",
            "X-Hogman-Service: evil-svc\r\n",
            "X-Hogman-Scope: admin\r\n",
            "X-Hogman-Handle: spoofed-handle\r\n",
            "X_Hogman_Extra: drop-underscore\r\n",
            "X-Forwarded-For: 1.2.3.4\r\n",
            "X-Forwarded-Host: evil.example\r\n",
            "X-Forwarded-Proto: http\r\n",
            "X-Forwarded-Port: 80\r\n",
            "Forwarded: for=1.2.3.4\r\n",
            "X-Real-IP: 1.2.3.4\r\n",
            "Remote-User: root\r\n",
            "X-WEBAUTH-USER: root\r\n",
            "X-App-Token: keep-me\r\n",
            "\r\n"
        );
        send.write_all(spoofed_req.as_bytes()).await.unwrap();
        // Immediate half-close matching `hogman dial --http`!
        send.finish().unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(32 * 1024))
            .await
            .expect("uds-id response timeout")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        let (resp_head, resp_body) = resp_str.split_once("\r\n\r\n").expect("HTTP response");
        assert!(resp_head.starts_with("HTTP/1.1 200 OK\r\n"), "resp_head={resp_head}");
        let resp_head_lower = resp_head.to_ascii_lowercase();
        assert!(resp_head_lower.contains("connection: close"), "resp_head={resp_head}");
        assert!(!resp_head_lower.contains("keep-alive"), "resp_head={resp_head}");
        assert!(!resp_head_lower.contains("x-resp-hop"), "resp_head={resp_head}");

        let body_lower = resp_body.to_ascii_lowercase();
        assert!(body_lower.contains("host: localhost\r\n"), "upstream={resp_body}");
        assert!(body_lower.contains("connection: close\r\n"), "upstream={resp_body}");
        assert!(
            body_lower.contains(&format!("x-hogman-peer-id: {}\r\n", pen.peer1_pk.to_hex())),
            "upstream={resp_body}"
        );
        assert!(
            body_lower.contains(&format!("x-hogman-group-id: {}\r\n", pen.group_id.to_hex())),
            "upstream={resp_body}"
        );
        assert!(
            body_lower.contains("x-hogman-service: uds-id\r\n"),
            "upstream={resp_body}"
        );
        assert!(
            body_lower.contains("x-hogman-scope: root\r\n"),
            "upstream={resp_body}"
        );
        assert!(body_lower.contains("x-app-token: keep-me\r\n"), "upstream={resp_body}");

        // Verify ALL spoofed & hop-by-hop headers are absent (and ZERO GMK handle/pen headers!).
        for forbidden in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "evil-svc",
            "x-hogman-handle",
            "x_hogman_extra",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-port",
            "forwarded:",
            "x-real-ip",
            "remote-user",
            "x-webauth-user",
            "x-custom-hop",
            "te:",
            "trailer:",
            "spoofed.example",
        ] {
            assert!(
                !body_lower.contains(forbidden),
                "forbidden token {forbidden:?} leaked to upstream:\n{resp_body}"
            );
        }
    }

    // --- B. Loopback TCP http_identity overwrites Host with addr.to_string() (IPv4 & IPv6)
    //        and strictly enforces single-request-per-stream (pipelined 2nd request dropped) ---
    {
        let recorded_before = recorded_raw.lock().unwrap().len();
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("tcp-id").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(
            b"GET /inspect HTTP/1.1\r\nHost: evil.example\r\nConnection: keep-alive\r\n\r\n\
              GET /pipelined-evil HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        )
        .await
        .unwrap();
        send.finish().unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(32 * 1024))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str
                .to_ascii_lowercase()
                .contains(&format!("host: {tcp_addr}\r\n")),
            "expected Host overwritten with {tcp_addr}, got {resp_str}"
        );
        assert!(!resp_str.contains("/pipelined-evil"));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            recorded_raw.lock().unwrap().len(),
            recorded_before + 1,
            "strict keep_alive=false must execute ONLY 1 HTTP/1.1 request per QUIC bi-stream"
        );
    }

    // IPv6 `[::1]:port` Host formatting check (when IPv6 loopback is available on test runner).
    if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
        let v6_addr = v6_listener.local_addr().unwrap();
        let rec_v6 = Arc::clone(&recorded_raw);
        let v6_task = tokio::spawn(async move {
            if let Ok((sock, _)) = v6_listener.accept().await {
                serve_raw_test_conn(sock, rec_v6).await;
            }
        });
        let mut v6_spec = StreamServiceSpec::new(
            "tcp6-id",
            StreamTarget::LoopbackAddr(v6_addr),
            AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
        );
        v6_spec.http_identity = true;
        let _reg_v6 = registry.register(v6_spec, server.dial_guard()).unwrap();

        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("tcp6-id").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"GET /inspect HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            .await
            .unwrap();
        send.finish().unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(32 * 1024))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str
                .to_ascii_lowercase()
                .contains(&format!("host: {v6_addr}\r\n")),
            "expected IPv6 Host overwritten with {v6_addr}, got {resp_str}"
        );
        v6_task.abort();
    }

    // --- C. Chunked POST + inbound chunked trailer (`X-Hogman-Peer-Id` in trailer) dropped! ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("tcp-id").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        let chunked_with_trailer = concat!(
            "POST /chunked HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Trailer: X-Hogman-Peer-Id\r\n",
            "\r\n",
            "5\r\nhello\r\n",
            "0\r\n",
            "X-Hogman-Peer-Id: 1111111111111111111111111111111111111111111111111111111111111111\r\n",
            "X-Trailer-Inject: evil-trailer\r\n",
            "\r\n"
        );
        send.write_all(chunked_with_trailer.as_bytes()).await.unwrap();
        send.finish().unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(32 * 1024))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        let (_, echoed_upstream) = resp_str.split_once("\r\n\r\n").unwrap();
        assert!(echoed_upstream.contains("hello"), "upstream={echoed_upstream}");
        assert!(
            !echoed_upstream.contains("1111111111111111"),
            "inbound chunked trailer X-Hogman-Peer-Id MUST be dropped:\n{echoed_upstream}"
        );
        assert!(
            !echoed_upstream.contains("evil-trailer"),
            "all inbound chunked trailers MUST be dropped:\n{echoed_upstream}"
        );
    }

    // --- D. Upstream 101 Switching Protocols rejected as 502 Bad Gateway! ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("tcp-id").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"GET /101 HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        send.finish().unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(8192))
            .await
            .expect("101 -> 502 timeout")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "upstream 101 MUST be rejected as 502 Bad Gateway, got {resp_str:?}"
        );
    }

    // --- E. Activity-resetting idle_timeout keeps live SSE keepalives open, then tears down on stall! ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("sse-idle-short").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"GET /sse-keepalive HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        send.finish().unwrap();

        let mut received = Vec::new();
        let mut tmp = [0u8; 1024];
        // Read all 4 keepalive pulses (~480ms > 300ms idle_timeout!), then expect idle teardown.
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Ok(Some(n)) = recv.read(&mut tmp).await {
                received.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .expect("stalled SSE stream must be torn down by idle_timeout");
        let text = String::from_utf8_lossy(&received);
        for i in 0..4 {
            assert!(
                text.contains(&format!(":keepalive-{i}")),
                "activity-resetting idle timeout must preserve live keepalive-{i}, got:\n{text}"
            );
        }
    }

    // --- F. http_identity = false regression: 100% byte-identical raw stream splicing ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("raw-svc").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        let raw_payload =
            b"GET /raw HTTP/1.1\r\nHost: untouched.example\r\nX-Hogman-Peer-Id: raw-spoof\r\n\r\n\x00\x01\xff";
        send.write_all(raw_payload).await.unwrap();
        send.finish().unwrap();

        let echoed = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(4096))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            echoed.as_slice(),
            raw_payload.as_slice(),
            "http_identity = false MUST remain 100% byte-identical raw byte splicing!"
        );
    }

    // --- G. Streaming SSE + mid-stream acl_cancel (hogman kick) tears down instantaneously (< 1s)! ---
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("tcp-id").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"GET /sse-idle HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        send.finish().unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(2), async {
            while !String::from_utf8_lossy(&buf).contains("data: ready") {
                let n = recv.read(&mut tmp).await.unwrap().expect("sse data");
                buf.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .expect("initial SSE event timeout");

        // Now SSE is completely idle -> apply RevokeDevice(peer1) (`acl_cancel`).
        let kick_started = tokio::time::Instant::now();
        let revoke = pen.sign_revoke_device(pen.peer1_pk);
        server.acl().apply_log_entry(revoke, None).await.unwrap();

        let kick_res = tokio::time::timeout(Duration::from_secs(1), recv.read(&mut tmp))
            .await
            .expect("acl_cancel MUST tear down idle SSE stream within < 1s");
        assert!(
            matches!(kick_res, Ok(None) | Err(_)),
            "expected SSE termination on kick, got {kick_res:?}"
        );
        assert!(kick_started.elapsed() < Duration::from_secs(1));
    }

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    tcp_task.abort();
    raw_task.abort();
    #[cfg(unix)]
    uds_task.abort();
    p1_conn.close(0u32.into(), b"done");
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn stream_host_log_requests_and_active_streams_observability() {
    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;
    let peer2_ep = pen.bind_endpoint(&pen.peer2_sk).await;

    // Raw echo backend that holds the stream until client finishes sending.
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_addr = raw_listener.local_addr().unwrap();
    let raw_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = raw_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Simple HTTP/1.1 200 OK backend.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();

    let raw_spec = StreamServiceSpec::new(
        "obs-raw",
        StreamTarget::LoopbackAddr(raw_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    );
    let _reg_raw = registry.register(raw_spec, &dial_guard).unwrap();

    let all_spec = StreamServiceSpec::new(
        "obs-all",
        StreamTarget::LoopbackAddr(raw_addr),
        AllowedPeers::AllPenMembers,
    );
    let _reg_all = registry.register(all_spec, &dial_guard).unwrap();

    let mut http_spec = StreamServiceSpec::new(
        "obs-http",
        StreamTarget::LoopbackAddr(http_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    );
    http_spec.http_identity = true;
    let _reg_http = registry.register(http_spec, &dial_guard).unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    // 1. Unauthorized peer2 denied on Explicit `obs-raw`, but allowed on `AllowedPeers::AllPenMembers` `obs-all`!
    let (p2_conn, _g2) = connect_stream_direct(
        peer2_ep.endpoint(),
        host_ep.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    {
        let (mut send, mut recv) = p2_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("obs-raw").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::denied());
    }
    {
        let (mut send, mut recv) = p2_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("obs-all").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"all").await.unwrap();
        send.finish().unwrap();
        let got = recv.read_to_end(64).await.unwrap();
        assert_eq!(&got, b"all");
    }

    // 2. Authorized peer1 raw stream -> live `active_streams` count increments & decrements cleanly!
    let (p1_conn, _g1) = connect_stream_direct(
        peer1_ep.endpoint(),
        host_ep.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("obs-raw").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        // Stream is open -> active_streams MUST be 1!
        let live_info = registry
            .list_services()
            .into_iter()
            .find(|s| s.service == "obs-raw")
            .unwrap();
        assert_eq!(live_info.active_streams, 1);

        send.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        recv.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        send.finish().unwrap();
        let _ = recv.read_to_end(64).await;
    }

    // Wait briefly for stream handler drop -> active_streams returns to 0!
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let active = registry
                .list_services()
                .into_iter()
                .find(|s| s.service == "obs-raw")
                .unwrap()
                .active_streams;
            if active == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("active_streams should drop back to 0");

    // 3. HTTP identity request returns 200 OK.
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("obs-http").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        let body = b"ok-body";
        let req = format!(
            "POST /check HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        );
        send.write_all(req.as_bytes()).await.unwrap();
        send.write_all(body).await.unwrap();
        send.finish().unwrap();
        let resp = recv.read_to_end(4096).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
    }

    // 4. Malformed HTTP request -> returns 400 Bad Request.
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("obs-http").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
            .await
            .unwrap();
        send.finish().unwrap();
        let resp = recv.read_to_end(4096).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"));
    }

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    raw_task.abort();
    http_task.abort();
    p1_conn.close(0u32.into(), b"done");
    p2_conn.close(0u32.into(), b"done");
    peer1_ep.shutdown().await;
    peer2_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn pr1_response_header_timeout_and_symmetric_stop_sending_preserve_413() {
    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    // 1. Slow HTTP/1.1 upstream sleeping 1.4 s before sending headers.
    let slow_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_ln.local_addr().unwrap();
    let slow_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = slow_ln.accept().await {
            tokio::spawn(async move {
                let mut req = [0u8; 2048];
                let _ = sock.read(&mut req).await;
                tokio::time::sleep(Duration::from_millis(1400)).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nwarm",
                    )
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // 2. Raw TCP backend that immediately sends a full 413 response and closes its read half
    //    (causing BrokenPipe/ConnectionReset on server's local_write while client keeps uploading).
    let body_413 = "oversized body rejected by raw backend\n".repeat(100);
    let expected_413 = format!(
        "HTTP/1.1 413 Payload Too Large\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_413.len(),
        body_413
    );
    let resp_413_bg = expected_413.clone();
    let early_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let early_addr = early_ln.local_addr().unwrap();
    let early_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = early_ln.accept().await {
            let resp = resp_413_bg.clone();
            tokio::spawn(async move {
                let mut first = [0u8; 128];
                let _ = sock.read(&mut first).await;
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                // Drop socket immediately without draining the remaining 512 KiB request body!
                drop(sock);
            });
        }
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();

    // Service A: 1 s response-header timeout -> must 504 against 1.4 s slow backend.
    let mut spec_short = StreamServiceSpec::new(
        "slow-short",
        StreamTarget::LoopbackAddr(slow_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    )
    .with_response_header_timeout_for_test(Duration::from_secs(1));
    spec_short.http_identity = true;
    let _reg_short = registry.register(spec_short, &dial_guard).unwrap();

    // Service B: 3 s response-header timeout -> must 200 OK against 1.4 s slow backend.
    let mut spec_long = StreamServiceSpec::new(
        "slow-long",
        StreamTarget::LoopbackAddr(slow_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    )
    .with_response_header_timeout_for_test(Duration::from_secs(3));
    spec_long.http_identity = true;
    let _reg_long = registry.register(spec_long, &dial_guard).unwrap();

    // Service C: raw TCP forward to early-413 backend.
    let spec_raw = StreamServiceSpec::new(
        "raw-413",
        StreamTarget::LoopbackAddr(early_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    );
    let _reg_raw = registry.register(spec_raw, &dial_guard).unwrap();

    // Validation check: response_header_timeout > idle_timeout fails closed!
    let spec_bad = StreamServiceSpec::new(
        "bad-to",
        StreamTarget::LoopbackAddr(slow_addr),
        AllowedPeers::Explicit(HashSet::from([pen.peer1_pk])),
    )
    .with_idle_timeout_for_test(Duration::from_secs(10))
    .with_response_header_timeout_for_test(Duration::from_secs(11));
    assert!(registry.register(spec_bad, &dial_guard).is_err());

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;
    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });
    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    let (p1_conn, _guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        host_ep.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    // Check 1: 1 s timeout triggers 504 Gateway Timeout.
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("slow-short").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"GET /load HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        send.finish().unwrap();
        let resp = recv.read_to_end(8192).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 504 Gateway Timeout"),
            "1s response-header timeout must return 504, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }

    // Check 2: 3 s timeout succeeds with 200 OK ("warm").
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("slow-long").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"GET /load HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        send.finish().unwrap();
        let resp = recv.read_to_end(8192).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK") && resp_str.ends_with("\r\n\r\nwarm"),
            "3s response-header timeout must return 200 warm, got: {resp_str:?}"
        );
    }

    // Check 3: Raw TCP symmetric BrokenPipe/ConnectionReset STOP_SENDING fix preserves full 413!
    {
        let (mut send, mut recv) = p1_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("raw-413").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        // Push header + a 512 KiB upload concurrently while reading response.
        let mut req = b"POST /big HTTP/1.1\r\nHost: localhost\r\nContent-Length: 524288\r\n\r\n"
            .to_vec();
        req.resize(req.len() + 512 * 1024, b'Z');
        let writer = tokio::spawn(async move {
            let _ = send.write_all(&req).await;
            let _ = send.finish();
        });
        let resp = tokio::time::timeout(Duration::from_secs(4), recv.read_to_end(64 * 1024))
            .await
            .expect("must read complete 413 promptly")
            .expect("recv must finish cleanly without RESET");
        assert_eq!(
            String::from_utf8(resp).unwrap(),
            expected_413,
            "symmetric stream_host STOP_SENDING fix must preserve complete early 413 response"
        );
        let _ = writer.await;
    }

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    slow_task.abort();
    early_task.abort();
    p1_conn.close(0u32.into(), b"done");
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn pr1_embedded_hostd_loads_streams_file_reconciles_live_and_toggles_relay_window() {
    use hogman_hostd::config::{LocalAllowedPeers, LocalStreamSpec, LocalStreamsFile};

    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_ln.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(&buf[..n]).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let dir = TempStateDir::new("emb-str");
    let streams_path = dir.child("streams.json");

    // 1. Initial streams.json v2 with one direct-only service.
    let mut initial = LocalStreamsFile::empty();
    initial.upsert_stream(LocalStreamSpec::tcp(
        "worker-a",
        echo_addr,
        LocalAllowedPeers::Explicit(vec![pen.peer1_pk.to_hex()]),
    ));
    initial.save_to_file(&streams_path).unwrap();

    let cfg = pen.embedded_hostd_config();
    let opts = EmbeddedHostdOptions::new(
        Arc::clone(&host_ep),
        Ed25519SecretKey::from_bytes(*pen.host_sk.as_bytes()),
    );
    let server = HostdServer::start_embedded(cfg, pen.state.clone(), ShareCertResolver::new(), opts)
        .await
        .expect("embedded HostdServer must start cleanly");

    let initial_specs = LocalStreamsFile::load_from_file(&streams_path)
        .unwrap()
        .to_stream_service_specs(server.dial_guard())
        .unwrap();
    server.reload_streams(initial_specs).unwrap();
    assert_eq!(server.stream_registry().len(), 1);
    assert!(!server.stream_registry().any_allow_relay());
    assert_eq!(
        server.endpoint().alpns(),
        vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()]
    );

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    // Direct client connects and echoes through worker-a.
    let host_addr = server.local_addr().to_iroh_addr().unwrap();
    let (conn_a, _g) = connect_stream_direct(peer1_ep.endpoint(), host_addr.clone(), Duration::from_secs(3))
        .await
        .unwrap();
    {
        let (mut send, mut recv) = conn_a.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("worker-a").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"hello-a").await.unwrap();
        send.finish().unwrap();
        let got = recv.read_to_end(64).await.unwrap();
        assert_eq!(&got, b"hello-a");
    }

    // 2. Live reconcile adding a second direct_only=false service toggles any_allow_relay()
    //    dynamically without restarting HostdServer!
    let mut updated = initial.clone();
    let mut relay_spec = LocalStreamSpec::tcp(
        "worker-r",
        echo_addr,
        LocalAllowedPeers::Explicit(vec![pen.peer1_pk.to_hex()]),
    );
    relay_spec.direct_only = false;
    updated.upsert_stream(relay_spec);
    updated.save_to_file(&streams_path).unwrap();

    let updated_specs = LocalStreamsFile::load_from_file(&streams_path)
        .unwrap()
        .to_stream_service_specs(server.dial_guard())
        .unwrap();
    let outcome = server.reload_streams(updated_specs).unwrap();
    assert_eq!(outcome.added, 1);
    assert_eq!(outcome.unchanged, 1);
    assert!(server.stream_registry().any_allow_relay());

    // A new connection accepted while any_allow_relay() == true succeeds cleanly with clamped fallback!
    let conn_r = hogman_net::stream::connect_stream_relayed(peer1_ep.endpoint(), host_addr)
        .await
        .expect("connect_stream_relayed after dynamic reload");
    {
        let (mut send, mut recv) = conn_r.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("worker-r").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"hello-r").await.unwrap();
        send.finish().unwrap();
        let got = recv.read_to_end(64).await.unwrap();
        assert_eq!(&got, b"hello-r");
    }

    conn_a.close(0u32.into(), b"done");
    conn_r.close(0u32.into(), b"done");
    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    echo_task.abort();
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[test]
fn d130_peer_identity_key_validation_matrix_and_regressions() {
    let pen = TestPen::new();
    let explicit = AllowedPeers::Explicit(HashSet::from([pen.peer1_pk]));
    let dial_guard = DialGuard::new();

    // Regressions (all platforms):
    // 1. `http_identity = true` + `allow = "all"` MUST remain strictly forbidden.
    let mut http_all = StreamServiceSpec::new(
        "http-all",
        StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 19100))),
        AllowedPeers::AllPenMembers,
    );
    http_all.http_identity = true;
    assert!(validate_stream_service_spec(&http_all, &dial_guard).is_err());

    // 2. Normal high-port TCP and UDP listeners with `allow = "all"` MUST remain allowed.
    let tcp_all = StreamServiceSpec::new(
        "game-tcp",
        StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 25565))),
        AllowedPeers::AllPenMembers,
    );
    assert!(validate_stream_service_spec(&tcp_all, &dial_guard).is_ok());

    let udp_all = StreamServiceSpec::new(
        "game-udp",
        StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 2456))),
        AllowedPeers::AllPenMembers,
    )
    .with_proto(hogman_dag::StreamProto::Udp);
    assert!(validate_stream_service_spec(&udp_all, &dial_guard).is_ok());

    // 3. `peer_identity_key` on TCP loopback -> REJECTED on all platforms.
    let tcp_with_key = StreamServiceSpec::new(
        "tcp-key",
        StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 19101))),
        explicit.clone(),
    )
    .with_peer_identity_key("/tmp/nonexistent/peer_identity.key");
    assert!(validate_stream_service_spec(&tcp_with_key, &dial_guard).is_err());

    // 4. `peer_identity_key` on UDP and TcpUdp -> REJECTED on all platforms.
    for proto in [hogman_dag::StreamProto::Udp, hogman_dag::StreamProto::TcpUdp] {
        let udp_with_key = StreamServiceSpec::new(
            "udp-key",
            StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], 19102))),
            explicit.clone(),
        )
        .with_proto(proto)
        .with_peer_identity_key("/tmp/nonexistent/peer_identity.key");
        assert!(validate_stream_service_spec(&udp_with_key, &dial_guard).is_err());
    }

    // 5. On non-Unix (Windows), UDS + peer_identity_key is rejected fail-closed.
    #[cfg(not(unix))]
    {
        let uds_win = StreamServiceSpec::new(
            "win-ssh",
            StreamTarget::UnixSocket(std::path::PathBuf::from(r"C:\Temp\ssh.sock")),
            AllowedPeers::AllPenMembers,
        )
        .with_peer_identity_key(r"C:\Temp\peer_identity.key");
        let err = validate_stream_service_spec(&uds_win, &dial_guard).unwrap_err();
        assert!(
            err.to_string().contains("not supported on Windows"),
            "unexpected Windows error: {err}"
        );
    }

    // 6. Unix-specific validation matrix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let base = PathBuf::from("/tmp").join(format!("hm-d130-val-{}", hex::encode(rnd)));
        let run_dir = base.join("run");
        let state_dir = base.join("state");
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let guarded = DialGuard::new().with_forbidden_unix_prefixes(vec![state_dir.clone()]);
        let sock_path = run_dir.join("addon.sock");
        let key_path = run_dir.join("peer_identity.key");

        // 6a. UDS + 0700 parent + TCP + http_identity=false + allow="all" + MISSING key file -> OK (boot-order safe)!
        let ok_spec = StreamServiceSpec::new(
            "home-server",
            StreamTarget::UnixSocket(sock_path.clone()),
            AllowedPeers::AllPenMembers,
        )
        .with_peer_identity_key(&key_path);
        assert!(validate_stream_service_spec(&ok_spec, &guarded).is_ok());

        // 6b. `peer_identity_key` + `http_identity = true` -> REJECTED!
        let mut both = StreamServiceSpec::new(
            "home-server",
            StreamTarget::UnixSocket(sock_path.clone()),
            explicit.clone(),
        )
        .with_peer_identity_key(&key_path);
        both.http_identity = true;
        assert!(validate_stream_service_spec(&both, &guarded).is_err());

        // 6c. `peer_identity_key` inside forbidden HOGMAN_STATE_DIR -> REJECTED!
        let in_state = StreamServiceSpec::new(
            "home-server",
            StreamTarget::UnixSocket(sock_path.clone()),
            AllowedPeers::AllPenMembers,
        )
        .with_peer_identity_key(state_dir.join("peer_identity.key"));
        assert!(validate_stream_service_spec(&in_state, &guarded).is_err());

        // 6d. Non-0700 parent dir -> REJECTED!
        let bad_dir = base.join("bad-dir");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let bad_parent = StreamServiceSpec::new(
            "home-server",
            StreamTarget::UnixSocket(sock_path.clone()),
            AllowedPeers::AllPenMembers,
        )
        .with_peer_identity_key(bad_dir.join("peer_identity.key"));
        assert!(validate_stream_service_spec(&bad_parent, &guarded).is_err());

        // 6e. Symlinked parent dir -> REJECTED!
        let link_dir = base.join("link-run");
        std::os::unix::fs::symlink(&run_dir, &link_dir).unwrap();
        let via_link = StreamServiceSpec::new(
            "home-server",
            StreamTarget::UnixSocket(sock_path),
            AllowedPeers::AllPenMembers,
        )
        .with_peer_identity_key(link_dir.join("peer_identity.key"));
        assert!(validate_stream_service_spec(&via_link, &guarded).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn d130_uds_peer_identity_preamble_e2e_null_rotation_fail_closed_and_raw_uds_unchanged() {
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aws_lc_rs::hmac;
    use hogman_hostd::acl::{PeerIdentityMap, PeerIdentityView};
    use hogman_hostd::stream_host::PEER_IDENTITY_PREAMBLE_HEADER;
    use tokio::net::UnixListener;

    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let base = PathBuf::from("/tmp").join(format!("hm-d130-e2e-{}", hex::encode(rnd)));
    let run_dir = base.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let preamble_sock_path = run_dir.join("ssh.sock");
    let raw_sock_path = run_dir.join("raw.sock");
    let key_path = run_dir.join("peer_identity.key");

    // 1. Bind the UDS backend that records every accepted connection & its bytes.
    let preamble_listener = UnixListener::bind(&preamble_sock_path).unwrap();
    std::fs::set_permissions(&preamble_sock_path, std::fs::Permissions::from_mode(0o600))
        .unwrap();
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let (captured_tx, mut captured_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let accept_counter = Arc::clone(&accepted_count);
    let preamble_backend = tokio::spawn(async move {
        while let Ok((mut sock, _)) = preamble_listener.accept().await {
            accept_counter.fetch_add(1, Ordering::SeqCst);
            let tx = captured_tx.clone();
            tokio::spawn(async move {
                // Read header + payload + tag + client app bytes, echo app reply back.
                let mut hdr = [0u8; 7];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut body_and_tag = vec![0u8; len + 32];
                if sock.read_exact(&mut body_and_tag).await.is_err() {
                    return;
                }
                let mut client_app = [0u8; 16];
                if sock.read_exact(&mut client_app).await.is_err() {
                    return;
                }
                let mut full = Vec::with_capacity(7 + body_and_tag.len() + client_app.len());
                full.extend_from_slice(&hdr);
                full.extend_from_slice(&body_and_tag);
                full.extend_from_slice(&client_app);
                let _ = tx.send(full);
                let _ = sock.write_all(b"SSH-2.0-server\r\n").await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // 2. Bind a raw UDS backend (NO peer_identity_key) to assert 100% byte-identical raw splicing.
    let raw_listener = UnixListener::bind(&raw_sock_path).unwrap();
    std::fs::set_permissions(&raw_sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let raw_backend = tokio::spawn(async move {
        while let Ok((mut sock, _)) = raw_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = sock.read_to_end(&mut buf).await;
                let _ = sock.write_all(&buf).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // 3. Register BOTH services BEFORE `key_path` exists on disk (boot-order safety)!
    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let _reg_preamble = registry
        .register(
            StreamServiceSpec::new(
                "home-server",
                StreamTarget::UnixSocket(preamble_sock_path.clone()),
                AllowedPeers::AllPenMembers,
            )
            .with_peer_identity_key(&key_path),
            &dial_guard,
        )
        .expect("registering peer_identity_key listener before key file exists MUST succeed");

    let _reg_raw = registry
        .register(
            StreamServiceSpec::new(
                "raw-uds",
                StreamTarget::UnixSocket(raw_sock_path.clone()),
                AllowedPeers::AllPenMembers,
            ),
            &dial_guard,
        )
        .unwrap();

    // Start HostdServer with custom `pen_slug = "my-pen"`!
    let mut cfg = pen.embedded_hostd_config();
    cfg.pen_slug = "my-pen".to_owned();
    let mut opts = EmbeddedHostdOptions::new(
        Arc::clone(&host_ep),
        Ed25519SecretKey::from_bytes(*pen.host_sk.as_bytes()),
    );
    opts.dial_guard = dial_guard;
    opts.stream_registry = Some(Arc::clone(&registry));
    let server = HostdServer::start_embedded(cfg, pen.state.clone(), ShareCertResolver::new(), opts)
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    let host_addr = server.local_addr().to_iroh_addr().unwrap();
    let (conn, _direct_guard) =
        connect_stream_direct(peer1_ep.endpoint(), host_addr, Duration::from_secs(3))
            .await
            .unwrap();

    let dial_expect_denied = |conn: &iroh::endpoint::Connection, svc: &str| {
        let conn = conn.clone();
        let svc = svc.to_owned();
        async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let ack = exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new(&svc).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(ack, StreamBindAck::denied());
        }
    };

    // 4. Missing key file -> stream refused fail-closed, 0 UDS connections!
    dial_expect_denied(&conn, "home-server").await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        accepted_count.load(Ordering::SeqCst),
        0,
        "missing peer_identity_key must refuse stream without connecting to UDS"
    );

    // 5. Write valid 32-byte 0600 key #1 + push Phase-B PeerIdentityMap with device_name.
    let key1_bytes = [0xA1u8; 32];
    std::fs::write(&key_path, key1_bytes).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut id_map: PeerIdentityMap = HashMap::new();
    id_map.insert(
        pen.peer1_pk,
        PeerIdentityView {
            handle: "alice".to_owned(),
            device_name: "macbook-pro".to_owned(),
            member_id: [0x55; 16],
        },
    );
    server.acl().update_peer_identities(id_map).await;

    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("home-server").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        send.finish().unwrap();
        let reply = recv.read_to_end(64).await.unwrap();
        assert_eq!(&reply, b"SSH-2.0-server\r\n");

        let captured = captured_rx.recv().await.expect("captured UDS wire bytes");
        assert_eq!(&captured[..5], PEER_IDENTITY_PREAMBLE_HEADER);
        let payload_len = u16::from_be_bytes([captured[5], captured[6]]) as usize;
        let prefix = &captured[..7 + payload_len];
        let tag = &captured[7 + payload_len..7 + payload_len + 32];
        let app_bytes = &captured[7 + payload_len + 32..];

        let k1 = hmac::Key::new(hmac::HMAC_SHA256, &key1_bytes);
        assert!(
            hmac::verify(&k1, prefix, tag).is_ok(),
            "HMAC-SHA256 tag must verify over HGPI\\x01 || len_be || payload"
        );
        assert_eq!(app_bytes, b"SSH-2.0-client\r\n");

        let json: serde_json::Value = serde_json::from_slice(&captured[7..7 + payload_len]).unwrap();
        assert_eq!(json["v"], 1);
        assert_eq!(json["group_id"], pen.group_id.to_hex());
        assert_eq!(json["pen"], "my-pen");
        assert_eq!(json["service"], "home-server");
        assert_eq!(json["peer_id"], pen.peer1_pk.to_hex());
        assert_eq!(json["member_id"], hex::encode([0x55; 16]));
        assert_eq!(json["handle"], "alice");
        assert_eq!(json["device"], "macbook-pro");
        assert!(json["ts"].as_i64().unwrap() > 0);
        assert_eq!(json["nonce"].as_str().unwrap().len(), 32);
    }

    // 6. Phase-A / post-RotateOwner missing PeerIdentityView -> literal JSON `null`s, never omitted!
    server.acl().update_peer_identities(HashMap::new()).await;
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("home-server").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        send.finish().unwrap();
        let reply = recv.read_to_end(64).await.unwrap();
        assert_eq!(&reply, b"SSH-2.0-server\r\n");

        let captured = captured_rx.recv().await.unwrap();
        let payload_len = u16::from_be_bytes([captured[5], captured[6]]) as usize;
        let payload_str = std::str::from_utf8(&captured[7..7 + payload_len]).unwrap();
        assert!(payload_str.contains("\"member_id\":null"), "payload={payload_str}");
        assert!(payload_str.contains("\"handle\":null"), "payload={payload_str}");
        assert!(payload_str.contains("\"device\":null"), "payload={payload_str}");
        let k1 = hmac::Key::new(hmac::HMAC_SHA256, &key1_bytes);
        assert!(
            hmac::verify(
                &k1,
                &captured[..7 + payload_len],
                &captured[7 + payload_len..7 + payload_len + 32],
            )
            .is_ok()
        );
    }

    // 7. Live atomic key rotation (`rename` new 0600 32B key over path while HostdServer runs)
    //    -> next dial IMMEDIATELY signs with NEW key with zero daemon restart!
    let key2_bytes = [0xB2u8; 32];
    let tmp_key = run_dir.join("peer_identity.key.tmp");
    std::fs::write(&tmp_key, key2_bytes).unwrap();
    std::fs::set_permissions(&tmp_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::rename(&tmp_key, &key_path).unwrap();

    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("home-server").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        send.finish().unwrap();
        let _ = recv.read_to_end(64).await.unwrap();

        let captured = captured_rx.recv().await.unwrap();
        let payload_len = u16::from_be_bytes([captured[5], captured[6]]) as usize;
        let prefix = &captured[..7 + payload_len];
        let tag = &captured[7 + payload_len..7 + payload_len + 32];
        let k1 = hmac::Key::new(hmac::HMAC_SHA256, &key1_bytes);
        let k2 = hmac::Key::new(hmac::HMAC_SHA256, &key2_bytes);
        assert!(hmac::verify(&k1, prefix, tag).is_err(), "old key must no longer verify");
        assert!(hmac::verify(&k2, prefix, tag).is_ok(), "rotated key must verify immediately");
    }

    // 8. Per-dial fail-closed checks on live HostdServer (0 additional UDS connects!).
    let count_before_bad = accepted_count.load(Ordering::SeqCst);

    // 8a. Bad permissions: 0640, 0644, 0700.
    for bad_mode in [0o640, 0o644, 0o700] {
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
        dial_expect_denied(&conn, "home-server").await;
    }

    // 8b. Wrong lengths: 0, 31, 33, 64 hex ASCII bytes.
    for bad_len_data in [
        vec![],
        vec![0x11u8; 31],
        vec![0x11u8; 33],
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_vec(),
    ] {
        std::fs::write(&key_path, &bad_len_data).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        dial_expect_denied(&conn, "home-server").await;
    }

    // 8c. Symlinked key file (even inside the same 0700 directory!).
    let real_key = run_dir.join("real.key");
    std::fs::write(&real_key, key2_bytes).unwrap();
    std::fs::set_permissions(&real_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&key_path).unwrap();
    std::os::unix::fs::symlink(&real_key, &key_path).unwrap();
    dial_expect_denied(&conn, "home-server").await;

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        accepted_count.load(Ordering::SeqCst),
        count_before_bad,
        "invalid/symlinked/wrong-length/bad-mode peer_identity_key must NEVER dial UDS"
    );

    // 9. Raw UDS listener WITHOUT peer_identity_key remains 100% byte-identical raw splicing!
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("raw-uds").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"RAW-PAYLOAD-123").await.unwrap();
        send.finish().unwrap();
        let got = recv.read_to_end(64).await.unwrap();
        assert_eq!(&got, b"RAW-PAYLOAD-123");
    }

    conn.close(0u32.into(), b"done");
    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    preamble_backend.abort();
    raw_backend.abort();
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// RUN-038 Bug #1 regression: when a UDS backend performs a full `close()` (both plain UDS and
/// `peer_identity_key` UDS, with 0 bytes, with a disconnect banner, or with pipelined client
/// bytes unread in the backend's receive queue), `hogman-hostd` must flush `send.finish()`,
/// emit QUIC `STOP_SENDING(0)` immediately via `is_write_closed()`, unblock idle clients
/// (including `splice_quic_and_stream` with an open stdin), and release stream permits in `< 1 s`.
#[cfg(unix)]
#[tokio::test]
async fn run038_uds_full_close_sends_stop_sending_frees_permits_and_unblocks_idle_client() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hogman_net::stream::splice_quic_and_stream;
    use tokio::net::UnixListener;

    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let base = PathBuf::from("/tmp").join(format!("hm-r038-close-{}", hex::encode(rnd)));
    let run_dir = base.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let raw_sock_path = run_dir.join("raw-close.sock");
    let hgpi_sock_path = run_dir.join("hgpi-close.sock");
    let key_path = run_dir.join("peer_identity.key");
    std::fs::write(&key_path, [0x42u8; 32]).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // 1. Plain UDS backend:
    //    - conn 0: immediate 0-byte full close (`drop(sock)`)
    //    - conn 1: disconnect banner + full close
    //    - conn 2: disconnect banner + full close (for `splice_quic_and_stream` idle-stdin check)
    //    - conn 3+: normal echo (proves `max_streams_per_peer = 1` permit freed immediately!)
    let raw_ln = UnixListener::bind(&raw_sock_path).unwrap();
    std::fs::set_permissions(&raw_sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let raw_seq = Arc::new(AtomicUsize::new(0));
    let raw_seq_bg = Arc::clone(&raw_seq);
    let raw_close_gate = Arc::new(tokio::sync::Notify::new());
    let raw_close_gate_bg = Arc::clone(&raw_close_gate);
    let raw_backend = tokio::spawn(async move {
        while let Ok((mut sock, _)) = raw_ln.accept().await {
            let idx = raw_seq_bg.fetch_add(1, Ordering::SeqCst);
            let gate = Arc::clone(&raw_close_gate_bg);
            tokio::spawn(async move {
                match idx {
                    0 => {
                        gate.notified().await;
                        drop(sock);
                    }
                    1 => {
                        gate.notified().await;
                        let _ = sock.write_all(b"denied: unauthorized user\r\n").await;
                        let _ = sock.flush().await;
                        drop(sock);
                    }
                    2 => {
                        gate.notified().await;
                        let _ = sock.write_all(b"SSH-2.0-closed\r\n").await;
                        let _ = sock.flush().await;
                        drop(sock);
                    }
                    _ => {
                        let mut buf = [0u8; 4];
                        if sock.read_exact(&mut buf).await.is_ok() {
                            let _ = sock.write_all(b"next-ok").await;
                            let _ = sock.shutdown().await;
                        }
                    }
                }
            });
        }
    });

    // 2. `peer_identity_key` UDS backend: parses HGPI preamble, then closes on conn 0 & 1 and
    //    echoes on conn 2+ (proving `max_streams_per_peer = 1` permit freed immediately).
    let hgpi_ln = UnixListener::bind(&hgpi_sock_path).unwrap();
    std::fs::set_permissions(&hgpi_sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let hgpi_seq = Arc::new(AtomicUsize::new(0));
    let hgpi_seq_bg = Arc::clone(&hgpi_seq);
    let hgpi_backend = tokio::spawn(async move {
        while let Ok((mut sock, _)) = hgpi_ln.accept().await {
            let idx = hgpi_seq_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut hdr = [0u8; 7];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let payload_len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut rest = vec![0u8; payload_len + 32];
                if sock.read_exact(&mut rest).await.is_err() {
                    return;
                }
                match idx {
                    0 => {
                        // Brief pause so client's pipelined SSH banner is queued in our UDS recv
                        // buffer when we `drop(sock)` (exercising ECONNRESET / is_write_closed).
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let _ = sock.write_all(b"root login rejected\r\n").await;
                        let _ = sock.flush().await;
                        drop(sock);
                    }
                    1 => {
                        drop(sock);
                    }
                    _ => {
                        let mut msg = [0u8; 5];
                        if sock.read_exact(&mut msg).await.is_ok() {
                            let _ = sock.write_all(b"world").await;
                            let _ = sock.shutdown().await;
                        }
                    }
                }
            });
        }
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let _reg_raw = registry
        .register(
            StreamServiceSpec::new(
                "raw-close-uds",
                StreamTarget::UnixSocket(raw_sock_path.clone()),
                AllowedPeers::AllPenMembers,
            )
            .with_concurrency_for_test(1, 1),
            &dial_guard,
        )
        .unwrap();
    let _reg_hgpi = registry
        .register(
            StreamServiceSpec::new(
                "hgpi-close-uds",
                StreamTarget::UnixSocket(hgpi_sock_path.clone()),
                AllowedPeers::AllPenMembers,
            )
            .with_peer_identity_key(&key_path)
            .with_concurrency_for_test(1, 1),
            &dial_guard,
        )
        .unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;
    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });
    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    let (conn, _direct_guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        server.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    // Case 1a: Plain UDS 0-byte immediate drop(sock) while client keeps send stream open!
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("raw-close-uds").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        raw_close_gate.notify_one();

        let (data, stop_code) = tokio::time::timeout(Duration::from_secs(1), async {
            let data = recv.read_to_end(1024).await.unwrap();
            let stop_code = send.stopped().await.unwrap();
            (data, stop_code)
        })
        .await
        .expect("0-byte UDS full close must deliver EOF + STOP_SENDING(0) within 1 s");
        assert!(data.is_empty());
        assert_eq!(stop_code, Some(iroh::endpoint::VarInt::from_u32(0)));
    }

    // Case 1b: Plain UDS banner + full close while client keeps send stream open!
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("raw-close-uds").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        raw_close_gate.notify_one();

        let (data, stop_code) = tokio::time::timeout(Duration::from_secs(1), async {
            let data = recv.read_to_end(1024).await.unwrap();
            let stop_code = send.stopped().await.unwrap();
            (data, stop_code)
        })
        .await
        .expect("banner UDS full close must deliver full banner + STOP_SENDING(0) within 1 s");
        assert_eq!(data, b"denied: unauthorized user\r\n");
        assert_eq!(stop_code, Some(iroh::endpoint::VarInt::from_u32(0)));
    }

    // Case 1c: End-to-end `splice_quic_and_stream` with an idle duplex (never closes write side!)
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("raw-close-uds").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        raw_close_gate.notify_one();

        let (client_side, splice_side) = tokio::io::duplex(4096);
        let (mut client_read, _idle_client_write) = tokio::io::split(client_side);
        let (splice_read, splice_write) = tokio::io::split(splice_side);
        let splice_task = tokio::spawn(splice_quic_and_stream(
            send,
            recv,
            splice_read,
            splice_write,
            Vec::new(),
            CancellationToken::new(),
        ));

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client_read.read_to_end(&mut got))
            .await
            .expect("client must receive banner + EOF within 1 s")
            .unwrap();
        assert_eq!(got, b"SSH-2.0-closed\r\n");

        let clean = tokio::time::timeout(Duration::from_secs(1), splice_task)
            .await
            .expect("splice_quic_and_stream must unwind within 1 s despite idle client write")
            .unwrap();
        assert!(clean, "clean backend close must complete splice cleanly");
    }

    // Case 1d: Verify `max_streams_per_peer = 1` permit was freed immediately by opening a fresh dial!
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = tokio::time::timeout(
            Duration::from_secs(1),
            exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("raw-close-uds").unwrap(),
            ),
        )
        .await
        .expect("fresh dial after UDS close must succeed within 1 s")
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        let reply = recv.read_to_end(64).await.unwrap();
        assert_eq!(reply, b"next-ok");
    }

    // Case 2a: `peer_identity_key` UDS with pipelined client bytes unread when backend closes!
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("hgpi-close-uds").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").await.unwrap();
        // Deliberately do NOT call `send.finish()` (client keeps stdin open).

        let (data, stop_code) = tokio::time::timeout(Duration::from_secs(1), async {
            let data = recv.read_to_end(1024).await.unwrap();
            let stop_code = send.stopped().await.unwrap();
            (data, stop_code)
        })
        .await
        .expect("HGPI UDS full close with pipelined bytes must deliver banner + STOP_SENDING(0) within 1 s");
        assert_eq!(data, b"root login rejected\r\n");
        assert_eq!(stop_code, Some(iroh::endpoint::VarInt::from_u32(0)));
    }

    // Case 2b: `peer_identity_key` UDS immediate 0-byte close + immediate fresh dial (`limit = 1`)!
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("hgpi-close-uds").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        let (data, stop_code) = tokio::time::timeout(Duration::from_secs(1), async {
            let data = recv.read_to_end(1024).await.unwrap();
            let stop_code = send.stopped().await.unwrap();
            (data, stop_code)
        })
        .await
        .expect("HGPI UDS 0-byte close must deliver EOF + STOP_SENDING(0) within 1 s");
        assert!(data.is_empty());
        assert_eq!(stop_code, Some(iroh::endpoint::VarInt::from_u32(0)));

        // Fresh dial immediately proves `max_streams_per_peer = 1` permit is free!
        let (mut send2, mut recv2) = conn.open_bi().await.unwrap();
        let ack2 = tokio::time::timeout(
            Duration::from_secs(1),
            exchange_stream_bind(
                &mut send2,
                &mut recv2,
                &StreamBindPreamble::new("hgpi-close-uds").unwrap(),
            ),
        )
        .await
        .expect("fresh HGPI dial after UDS close must succeed within 1 s")
        .unwrap();
        assert_eq!(ack2, StreamBindAck::ok());
        send2.write_all(b"hello").await.unwrap();
        send2.finish().unwrap();
        let reply = recv2.read_to_end(64).await.unwrap();
        assert_eq!(reply, b"world");
    }

    // Wait briefly for permit drop on hostd task and verify active_streams == 0 on both services.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while registry.get("raw-close-uds").unwrap().active_streams() != 0
        || registry.get("hgpi-close-uds").unwrap().active_streams() != 0
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "hostd stream slots did not return to 0"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    conn.close(0u32.into(), b"done");
    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    raw_backend.abort();
    hgpi_backend.abort();
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// DoS-prevention regression (`RUN-038`): on an `allow = "all"` `peer_identity_key` UDS listener
/// with tight concurrency limits (`max_concurrent_streams = 2, max_streams_per_peer = 2`), an
/// unauthorized peer opening `N = 8` rejected connections in a row (leaving every QUIC send stream
/// open) must NEVER exhaust hostd's stream slots — all `N` unwind promptly via `STOP_SENDING(0)`,
/// `active_streams()` returns to 0, and an authorized peer connects cleanly within `< 1 s`.
#[cfg(unix)]
#[tokio::test]
async fn run038_uds_peer_identity_rejected_connect_dos_prevention_releases_all_slots() {
    use std::os::unix::fs::PermissionsExt;

    use tokio::net::UnixListener;

    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let unauth_ep = pen.bind_endpoint(&pen.peer1_sk).await;
    let auth_ep = pen.bind_endpoint(&pen.peer2_sk).await;
    let authorized_peer_hex = pen.peer2_pk.to_hex();

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let base = PathBuf::from("/tmp").join(format!("hm-r038-dos-{}", hex::encode(rnd)));
    let run_dir = base.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let sock_path = run_dir.join("ssh-dos.sock");
    let key_path = run_dir.join("peer_identity.key");
    std::fs::write(&key_path, [0x7Au8; 32]).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let ln = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let auth_hex_bg = authorized_peer_hex.clone();
    let backend = tokio::spawn(async move {
        while let Ok((mut sock, _)) = ln.accept().await {
            let allow_hex = auth_hex_bg.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 7];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let payload_len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut payload = vec![0u8; payload_len];
                if sock.read_exact(&mut payload).await.is_err() {
                    return;
                }
                let mut tag = [0u8; 32];
                if sock.read_exact(&mut tag).await.is_err() {
                    return;
                }
                let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                if json["peer_id"].as_str() != Some(allow_hex.as_str()) {
                    // Reject unauthorized peer with immediate full `close()` (simulating
                    // `hogman-ssh serve` rejecting `root` / unauthorized peer / bad key).
                    drop(sock);
                    return;
                }
                let mut req = Vec::new();
                if sock.read_to_end(&mut req).await.is_ok() {
                    let mut reply = b"AUTHORIZED:".to_vec();
                    reply.extend_from_slice(&req);
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let _reg = registry
        .register(
            StreamServiceSpec::new(
                "ssh-dos",
                StreamTarget::UnixSocket(sock_path.clone()),
                AllowedPeers::AllPenMembers,
            )
            .with_peer_identity_key(&key_path)
            .with_concurrency_for_test(2, 2),
            &dial_guard,
        )
        .unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;
    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });
    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    let host_addr = server.local_addr().to_iroh_addr().unwrap();
    let (unauth_conn, _g1) =
        connect_stream_direct(unauth_ep.endpoint(), host_addr.clone(), Duration::from_secs(3))
            .await
            .unwrap();
    let (auth_conn, _g2) =
        connect_stream_direct(auth_ep.endpoint(), host_addr, Duration::from_secs(3))
            .await
            .unwrap();

    // Unauthorized peer opens N = 8 rejected streams in a row (4x the 2-slot cap!) while holding
    // every `send` stream open without calling `finish()` (idle stdin DoS attempt).
    let mut held_rejected_sends = Vec::new();
    for attempt in 0..8usize {
        let (mut send, mut recv) = unauth_conn.open_bi().await.unwrap();
        let ack = tokio::time::timeout(
            Duration::from_secs(1),
            exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("ssh-dos").unwrap(),
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("rejected attempt #{attempt} timed out on bind (slot leaked!)"))
        .unwrap();
        assert_eq!(
            ack,
            StreamBindAck::ok(),
            "attempt #{attempt} must not hit concurrency denial from leaked slots"
        );

        let (eof_bytes, stop_code) = tokio::time::timeout(Duration::from_secs(1), async {
            let eof_bytes = recv.read_to_end(256).await.unwrap();
            let stop_code = send.stopped().await.unwrap();
            (eof_bytes, stop_code)
        })
        .await
        .unwrap_or_else(|_| panic!("rejected attempt #{attempt} hung instead of unwinding"));
        assert!(eof_bytes.is_empty());
        assert_eq!(stop_code, Some(iroh::endpoint::VarInt::from_u32(0)));
        // Deliberately keep `send` alive across subsequent attempts to prove hostd freed its slot
        // independently of client drop timing.
        held_rejected_sends.push(send);
    }

    // Active stream slot count MUST return to baseline (0).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while registry.get("ssh-dos").unwrap().active_streams() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "active_streams did not return to 0 after 8 rejected connects (got {})",
            registry.get("ssh-dos").unwrap().active_streams()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Authorized peer immediately succeeds within < 1 s.
    {
        let (mut send, mut recv) = auth_conn.open_bi().await.unwrap();
        let ack = tokio::time::timeout(
            Duration::from_secs(1),
            exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("ssh-dos").unwrap(),
            ),
        )
        .await
        .expect("authorized peer dial must succeed immediately after rejected flood")
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        send.write_all(b"whoami").await.unwrap();
        send.finish().unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(1), recv.read_to_end(256))
            .await
            .expect("authorized peer reply must arrive within 1 s")
            .unwrap();
        assert_eq!(reply, b"AUTHORIZED:whoami");
    }

    drop(held_rejected_sends);
    unauth_conn.close(0u32.into(), b"done");
    auth_conn.close(0u32.into(), b"done");
    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    backend.abort();
    unauth_ep.shutdown().await;
    auth_ep.shutdown().await;
    host_ep.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Half-close preservation regression (`RUN-038`): an upload-only UDS backend that immediately
/// calls `shutdown(SHUT_WR)` (keeping its read half open) must NOT be prematurely aborted by
/// `wait_for_write_closed()` — the client can finish uploading arbitrarily many bytes after
/// seeing remote EOF, and the backend receives 100% of them intact.
#[cfg(unix)]
#[tokio::test]
async fn run038_uds_half_close_upload_only_backend_preserved() {
    use std::os::unix::fs::PermissionsExt;

    use futures_util::FutureExt;
    use tokio::net::UnixListener;

    let pen = TestPen::new();
    let host_ep = pen.bind_endpoint(&pen.host_sk).await;
    let peer1_ep = pen.bind_endpoint(&pen.peer1_sk).await;

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let base = PathBuf::from("/tmp").join(format!("hm-r038-half-{}", hex::encode(rnd)));
    let run_dir = base.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let sock_path = run_dir.join("upload-sink.sock");
    let ln = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (uploaded_tx, uploaded_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let backend = tokio::spawn(async move {
        let (mut sock, _) = ln.accept().await.unwrap();
        // Send header and half-close WRITE ONLY (`SHUT_WR`), keeping read side open!
        sock.write_all(b"READY\n").await.unwrap();
        sock.flush().await.unwrap();
        sock.shutdown().await.unwrap();
        let mut received = Vec::new();
        sock.read_to_end(&mut received).await.unwrap();
        let _ = uploaded_tx.send(received);
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let _reg = registry
        .register(
            StreamServiceSpec::new(
                "upload-sink",
                StreamTarget::UnixSocket(sock_path.clone()),
                AllowedPeers::AllPenMembers,
            )
            .with_concurrency_for_test(1, 1),
            &dial_guard,
        )
        .unwrap();

    let server = pen
        .start_stream_host(&host_ep, dial_guard, Arc::clone(&registry))
        .await;
    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });
    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    let (conn, _direct_guard) = connect_stream_direct(
        peer1_ep.endpoint(),
        server.local_addr().to_iroh_addr().unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let ack = exchange_stream_bind(
        &mut send,
        &mut recv,
        &StreamBindPreamble::new("upload-sink").unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(ack, StreamBindAck::ok());

    // 1. Client observes remote EOF (`READY\n` + FIN) immediately.
    let header = tokio::time::timeout(Duration::from_secs(1), recv.read_to_end(64))
        .await
        .expect("upload sink header + FIN must arrive")
        .unwrap();
    assert_eq!(header, b"READY\n");

    // 2. Sleep longer than `wait_for_write_closed`'s 50 ms backoff and verify hostd did NOT send
    //    `STOP_SENDING` because the backend only called `shutdown(SHUT_WR)`!
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        send.stopped().now_or_never().is_none(),
        "half-closed upload-only UDS backend MUST NOT trigger premature STOP_SENDING"
    );

    // 3. Upload 128 KiB payload after remote EOF, finish cleanly, and verify byte-exact delivery.
    let payload: Vec<u8> = (0usize..(128 * 1024))
        .map(|i| ((i.wrapping_mul(31)) ^ (i >> 6)) as u8)
        .collect();
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), send.stopped())
            .await
            .expect("FIN ACK")
            .unwrap(),
        None,
        "upload-only backend must cleanly ACK client FIN without STOP_SENDING"
    );

    let got = tokio::time::timeout(Duration::from_secs(2), uploaded_rx)
        .await
        .expect("backend must receive complete upload")
        .unwrap();
    assert_eq!(got, payload);

    // 4. Verify hostd permit returned to 0 cleanly after client FIN.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while registry.get("upload-sink").unwrap().active_streams() != 0 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    conn.close(0u32.into(), b"done");
    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    backend.await.unwrap();
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// E2E Guardrail #6 (`D-132` / `T-54`): `hogman kick` (`RevokeDevice`) simultaneously revokes:
/// 1. Device membership & rotates GMK on Layer-0 (`AuthorityState`),
/// 2. Active HTTPS `CertGrant`s (`is_host_active == false`, `effective_active_grants` empty for peer),
/// 3. `D-130` `peer_identity_key` / `HGPI\x01` (`hogman-ssh`) UDS access on `hogman-hostd`:
///    - Before kick: peer dials and UDS backend receives valid HMAC-SHA256 verified `HGPI\x01`
///      preamble with `member_id`/`handle`/`device`, and an active stream stays open.
///    - On `RevokeDevice`: hostd immediately terminates the active peer stream/connection,
///      prunes `PeerIdentityMap`, and rejects any subsequent dial with ZERO `HGPI\x01` bytes
///      delivered to the UDS backend!
#[cfg(unix)]
#[tokio::test]
async fn d132_kick_revokes_layer0_gmk_cert_grants_and_peer_identity_uds_access() {
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hogman_dag::{
        GrantId, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        sign_acme_root_grant,
    };
    use hogman_hostd::acl::{PeerIdentityMap, PeerIdentityView};
    use hogman_hostd::stream_host::PEER_IDENTITY_PREAMBLE_HEADER;
    use aws_lc_rs::hmac;
    use tokio::net::UnixListener;

    hogman_net::ensure_crypto_provider();
    let mut fx = DagFixture::new_pen_with_options("mypen", true, false);
    // Add peer1 as an active HOST (`is_host = true`) and issue an active HTTPS CertGrant!
    let peer1 = fx.add_device(true);
    let grant_id = GrantId::generate().unwrap();
    let grant_exp = 1_900_000_000i64;
    let ns1_grant_sig = sign_acme_root_grant(
        &fx.owner_sk,
        &fx.group_id,
        fx.state.owner_epoch(),
        &grant_id,
        &peer1.pk,
        grant_exp,
    );
    let grant_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: fx.state.owner_epoch(),
        recovery_epoch: fx.state.recovery_epoch(),
        author: fx.owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: peer1.pk,
            expires_at_unix: grant_exp,
            ns1_grant_sig,
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    fx.state.apply_entry(grant_entry, None).unwrap();
    assert_eq!(fx.state.gmk_epoch(), 1);
    assert!(fx.state.is_host_active(&peer1.pk));
    assert!(
        fx.state
            .effective_active_grants()
            .any(|(_, g)| g.host_pubkey == peer1.pk && g.grant_id == grant_id)
    );

    let host_ep = bind_loopback_endpoint(fx.group_id, &fx.initial_device_sk).await;
    let peer1_ep = bind_loopback_endpoint(fx.group_id, &peer1.sk).await;

    let tmp_base = TempStateDir::new("d132-kick-hgpi");
    let run_dir = tmp_base.path().join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = run_dir.join("ssh.sock");
    let key_path = run_dir.join("peer_identity.key");
    let key_bytes = [0xC3u8; 32];
    std::fs::write(&key_path, key_bytes).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let uds_listener = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let (captured_tx, mut captured_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let accept_counter = Arc::clone(&accepted_count);
    let backend = tokio::spawn(async move {
        while let Ok((mut sock, _)) = uds_listener.accept().await {
            accept_counter.fetch_add(1, Ordering::SeqCst);
            let tx = captured_tx.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 7];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut body_and_tag = vec![0u8; len + 32];
                if sock.read_exact(&mut body_and_tag).await.is_err() {
                    return;
                }
                let mut full = Vec::with_capacity(7 + body_and_tag.len());
                full.extend_from_slice(&hdr);
                full.extend_from_slice(&body_and_tag);
                let _ = tx.send(full);
                // Keep session alive echoing back until peer disconnects or is kicked.
                let mut buf = [0u8; 64];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let _reg = registry
        .register(
            StreamServiceSpec::new(
                "hogman-ssh",
                StreamTarget::UnixSocket(sock_path.clone()),
                AllowedPeers::AllPenMembers,
            )
            .with_peer_identity_key(&key_path),
            &dial_guard,
        )
        .unwrap();

    let mut cfg = base_hostd_config(&fx.state, TEST_APEX);
    cfg.allow_insecure_http = true;
    cfg.pen_slug = "mypen".to_owned();
    let mut opts = EmbeddedHostdOptions::new(
        Arc::clone(&host_ep),
        Ed25519SecretKey::from_bytes(*fx.initial_device_sk.as_bytes()),
    );
    opts.dial_guard = dial_guard;
    opts.stream_registry = Some(Arc::clone(&registry));
    let server = HostdServer::start_embedded(cfg, fx.state.clone(), ShareCertResolver::new(), opts)
        .await
        .unwrap();

    let mut id_map: PeerIdentityMap = HashMap::new();
    id_map.insert(
        peer1.pk,
        PeerIdentityView {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: [0x42; 16],
        },
    );
    server.acl().update_peer_identities(id_map).await;
    assert!(server.acl().peer_identity(&peer1.pk).is_some());

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });
    wait_until_alpns(&host_ep, &[ALPN_STREAM, ALPN_REVOCATION_PUSH]).await;

    // 1. Before kick: peer1 dials `hogman-ssh` and UDS receives HMAC-verified `HGPI\x01` preamble.
    let host_addr = server.local_addr().to_iroh_addr().unwrap();
    let (conn, _direct_guard) =
        connect_stream_direct(peer1_ep.endpoint(), host_addr.clone(), Duration::from_secs(3))
            .await
            .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let ack = exchange_stream_bind(
        &mut send,
        &mut recv,
        &StreamBindPreamble::new("hogman-ssh").unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(ack, StreamBindAck::ok());
    send.write_all(b"ping").await.unwrap();
    let mut pong = [0u8; 4];
    recv.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"ping");

    let captured = tokio::time::timeout(Duration::from_secs(2), captured_rx.recv())
        .await
        .expect("HGPI preamble received")
        .unwrap();
    assert_eq!(&captured[..5], PEER_IDENTITY_PREAMBLE_HEADER);
    let payload_len = u16::from_be_bytes([captured[5], captured[6]]) as usize;
    let k = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
    assert!(
        hmac::verify(
            &k,
            &captured[..7 + payload_len],
            &captured[7 + payload_len..7 + payload_len + 32],
        )
        .is_ok()
    );
    let payload_json: serde_json::Value =
        serde_json::from_slice(&captured[7..7 + payload_len]).unwrap();
    assert_eq!(payload_json["handle"], "alice");
    assert_eq!(payload_json["device"], "alice-laptop");
    assert_eq!(payload_json["member_id"], hex::encode([0x42; 16]));
    assert_eq!(accepted_count.load(Ordering::SeqCst), 1);

    // 2. Apply `RevokeDevice(peer1)` (`hogman kick`) with GMK rotation to hostd's AclController!
    let (revoke_op, _new_gmk) =
        fx.build_revoke_device_op(peer1.pk, std::collections::BTreeSet::new());
    let revoke_entry = fx.sign_owner_op(
        Some(fx.state.ek_recovery().wrap_alg),
        LogOp::RevokeDevice(Box::new(revoke_op)),
    );
    server
        .acl()
        .apply_log_entry(revoke_entry.clone(), None)
        .await
        .unwrap();
    fx.state.apply_entry(revoke_entry, None).unwrap();

    // 3. Assert Layer-0 revocation + GMK rotation + HTTPS CertGrant invalidation + PeerIdentityMap pruning!
    assert_eq!(server.acl().head_seq().await, fx.state.head_seq());
    assert!(!fx.state.active_devices().contains_key(&peer1.pk));
    assert!(fx.state.revoked_pubkeys().contains(&peer1.pk));
    assert_eq!(fx.state.gmk_epoch(), 2, "RevokeDevice must rotate GMK");
    assert!(
        !fx.state.is_host_active(&peer1.pk),
        "RevokeDevice must deactivate host status"
    );
    assert!(
        !fx.state
            .effective_active_grants()
            .any(|(_, g)| g.host_pubkey == peer1.pk),
        "RevokeDevice must clear all active HTTPS CertGrants for kicked peer"
    );
    assert!(
        server.acl().peer_identity(&peer1.pk).is_none(),
        "RevokeDevice must immediately prune kicked peer from PeerIdentityMap"
    );

    // 4. Assert the active `hogman-ssh` stream is terminated immediately!
    let mut buf = [0u8; 16];
    let kicked_read = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf))
        .await
        .expect("kicked peer stream must terminate immediately");
    assert!(
        kicked_read.is_err() || matches!(kicked_read, Ok(None)),
        "kicked peer stream must close/error, got: {kicked_read:?}"
    );

    // 5. Subsequent dial attempt by kicked peer MUST fail closed with ZERO new UDS accepts / HGPI bytes!
    if let Ok((conn2, _g2)) =
        connect_stream_direct(peer1_ep.endpoint(), host_addr, Duration::from_secs(2)).await
    {
        if let Ok((mut s2, mut r2)) = conn2.open_bi().await {
            let bind_res =
                exchange_stream_bind(&mut s2, &mut r2, &StreamBindPreamble::new("hogman-ssh").unwrap())
                    .await;
            let denied = StreamBindAck::denied();
            assert!(
                matches!(bind_res, Ok(ref ack) if *ack == denied) || bind_res.is_err(),
                "kicked peer re-dial must be denied/closed, got: {bind_res:?}"
            );
        }
        conn2.close(0u32.into(), b"done");
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        accepted_count.load(Ordering::SeqCst),
        1,
        "kicked peer re-dial MUST deliver zero HGPI\\x01 bytes and make zero UDS accepts"
    );
    assert!(
        captured_rx.try_recv().is_err(),
        "no second HGPI\\x01 preamble may reach UDS backend after kick"
    );

    cancel.cancel();
    run_handle.await.unwrap().unwrap();
    backend.abort();
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}
