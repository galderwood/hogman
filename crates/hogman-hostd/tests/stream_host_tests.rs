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

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hogman_dag::{
    ALPN_GAME, ALPN_STREAM, ALPN_WEB, AddDeviceOp, AuthorityState, CanonicalCbor,
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg,
    SignedLogEntry, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
    sign_device_pop, wrap_gmk,
};
use hogman_hostd::acl::ALPN_REVOCATION_PUSH;
use hogman_hostd::config::{
    HostdConfig, SetCookieGuardMode, ShareConfig, ShareScope, UpstreamTarget,
};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::sidecar::CaBundleConfig;
use hogman_hostd::ssrf::{DialGuard, IdentityHeaderConfig, UpstreamPolicy};
use hogman_hostd::stream_host::{
    DEFAULT_STREAM_MAX_CONCURRENT, DEFAULT_STREAM_MAX_PER_PEER, StreamHostRegistry,
    StreamServiceSpec, StreamTarget,
};
use hogman_hostd::{
    EmbeddedHostdOptions, HostdError, HostdServer, compute_endpoint_alpns, recompute_endpoint_alpns,
};
use hogman_net::NetError;
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::stream::{
    MAX_STREAM_PREAMBLE_CBOR_BYTES, STREAM_BIND_MAGIC, StreamBindAck, StreamBindPreamble,
    connect_stream_direct, exchange_stream_bind,
};
use hogman_net::transport::PenTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const TEST_APEX: &str = "p.hogman-stream-test.example";

struct TestPen {
    group_id: GroupId,
    owner_sk: Ed25519SecretKey,
    owner_pk: Ed25519PublicKey,
    genesis_hash: EntryHash,
    gmk: Gmk,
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
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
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
                initial_device_ek: host_ek.clone(),
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_pk,
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let genesis_hash = genesis.entry_hash().unwrap();
        let state = AuthorityState::from_genesis(genesis).unwrap();

        let mut pen = Self {
            group_id,
            owner_sk,
            owner_pk,
            genesis_hash,
            gmk,
            host_sk,
            peer1_sk: Ed25519SecretKey::generate().unwrap(),
            peer1_pk: Ed25519PublicKey([0u8; 32]),
            peer2_sk: Ed25519SecretKey::generate().unwrap(),
            peer2_pk: Ed25519PublicKey([0u8; 32]),
            state,
        };
        pen.peer1_pk = pen.peer1_sk.public_key();
        pen.peer2_pk = pen.peer2_sk.public_key();
        pen.add_device(&pen.peer1_sk.clone());
        pen.add_device(&pen.peer2_sk.clone());
        pen
    }

    fn add_device(&mut self, sk: &Ed25519SecretKey) {
        let pk = sk.public_key();
        let kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let ek = kp.public_key().unwrap();
        let pop = sign_device_pop(sk, &self.group_id, &ek).unwrap();
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &pk,
        )
        .unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_pk,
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
        .sign(&self.owner_sk)
        .unwrap();
        self.state.apply_entry(entry, None).unwrap();
    }

    fn sign_revoke_device(&self, victim: Ed25519PublicKey) -> SignedLogEntry {
        let next_gmk = Gmk::generate().unwrap();
        let next_gmk_epoch = self.state.gmk_epoch() + 1;
        let owner_epoch = self.state.owner_epoch();
        let rec_wrap = wrap_gmk(
            &next_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            owner_epoch,
            next_gmk_epoch,
            &self.state.pk_recovery(),
        )
        .unwrap();
        let dir = encrypt_directory(
            &next_gmk,
            &self.group_id,
            owner_epoch,
            next_gmk_epoch,
            1,
            &self.owner_pk,
            &DirectorySnapshot::default(),
        )
        .unwrap();

        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: victim,
                gmk_epoch: next_gmk_epoch,
                key_commit: compute_key_commit(
                    &self.group_id,
                    owner_epoch,
                    next_gmk_epoch,
                    &next_gmk,
                ),
                recovery_wrap: rec_wrap,
                directory: dir,
                additional_device_pubkeys: BTreeSet::new(),
            })),
        }
        .sign(&self.owner_sk)
        .unwrap()
    }

    fn embedded_hostd_config(&self) -> HostdConfig {
        HostdConfig {
            group_id: self.group_id,
            pen_apex: TEST_APEX.to_owned(),
            host_secret_key_hex: String::new(),
            host_secret_key_file: None,
            pinned_genesis_hash: Some(self.genesis_hash),
            pinned_pk_owner: Some(self.owner_pk),
            min_owner_epoch: 1,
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
            shares: Vec::new(),
            config_path: None,
            shares_file: None,
            pid_file: None,
            cert_status_file: None,
            max_streams_per_peer: 16,
            max_requests_per_share: 16,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 5_000,
        }
    }

    async fn bind_endpoint(&self, sk: &Ed25519SecretKey) -> Arc<ManagedPenEndpoint> {
        let mut cfg = PenEndpointConfig::new(*self.group_id.as_bytes(), *sk.as_bytes(), Vec::new());
        cfg.allow_relay_disabled = true;
        cfg.https_probes = false;
        cfg.alpns = Vec::new();
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        ManagedPenEndpoint::bind(cfg).await.unwrap()
    }
}

fn dummy_web_share(port: u16) -> ShareConfig {
    ShareConfig {
        fqdn: format!("app--mypen.{TEST_APEX}"),
        scope: ShareScope::RootPen,
        target: UpstreamTarget::Http {
            url: url::Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
            upstream_host: None,
        },
        identity_headers: IdentityHeaderConfig::default(),
        set_cookie_guard: SetCookieGuardMode::Strip,
    }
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
    // 1. Pure truth table across all 4 (has_shares, has_stream_listeners) combinations.
    assert_eq!(compute_endpoint_alpns(false, false), Vec::<Vec<u8>>::new());
    assert_eq!(
        compute_endpoint_alpns(true, false),
        vec![
            ALPN_WEB.to_vec(),
            ALPN_GAME.to_vec(),
            ALPN_REVOCATION_PUSH.to_vec(),
        ]
    );
    assert_eq!(
        compute_endpoint_alpns(false, true),
        vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()]
    );
    assert_eq!(
        compute_endpoint_alpns(true, true),
        vec![
            ALPN_WEB.to_vec(),
            ALPN_GAME.to_vec(),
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
    recompute_endpoint_alpns(&ep, false, false).unwrap();
    assert!(ep.alpns().is_empty());

    // 2. Dynamic transitions inside live HostdServer::run starting with 0 shares and 1 pre-registered listener!
    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();
    let allowed = HashSet::from([pen.peer1_pk]);
    let reg1 = registry
        .register(
            StreamServiceSpec::new(
                "pre-reg",
                StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 19001))),
                allowed.clone(),
            ),
            &dial_guard,
        )
        .unwrap();

    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&ep));
    opts.host_secret_key = Some(Ed25519SecretKey::from_bytes(*pen.host_sk.as_bytes()));
    opts.dial_guard = dial_guard.clone();
    opts.stream_registry = Some(Arc::clone(&registry));

    let server = HostdServer::start_embedded(
        pen.embedded_hostd_config(),
        pen.state.clone(),
        ShareCertResolver::new(),
        opts,
    )
    .await
    .unwrap();

    // Starting with 0 shares + 1 stream listener -> [ALPN_STREAM, ALPN_REVOCATION_PUSH].
    assert_eq!(
        ep.alpns(),
        vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()]
    );

    let cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    // Adding a share transitions immediately to [ALPN_WEB, ALPN_GAME, ALPN_STREAM, ALPN_REVOCATION_PUSH].
    server
        .set_shares_from_configs(vec![dummy_web_share(19002)])
        .unwrap();
    wait_until_alpns(
        &ep,
        &[ALPN_WEB, ALPN_GAME, ALPN_STREAM, ALPN_REVOCATION_PUSH],
    )
    .await;

    // Dropping the last stream listener transitions dynamically to [ALPN_WEB, ALPN_GAME, ALPN_REVOCATION_PUSH].
    drop(reg1);
    wait_until_alpns(&ep, &[ALPN_WEB, ALPN_GAME, ALPN_REVOCATION_PUSH]).await;

    // Clearing all shares transitions to [].
    server.set_shares_from_configs(Vec::new()).unwrap();
    wait_until_alpns(&ep, &[]).await;

    // Registering a fresh listener while 0 shares exist brings back [ALPN_STREAM, ALPN_REVOCATION_PUSH].
    let reg2 = registry
        .register(
            StreamServiceSpec::new(
                "dyn-svc",
                StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 19003))),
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
    let allowed = HashSet::from([peer]);
    let dial_guard = DialGuard::new();
    dial_guard.add_forbidden_port(29999);
    let registry = StreamHostRegistry::new();

    // 1. Empty allowlist rejected (default-deny).
    assert!(matches!(
        registry.register(
            StreamServiceSpec::new(
                "svc-empty",
                StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 18080))),
                HashSet::new(),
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
                StreamTarget::LoopbackTcp(SocketAddr::from(([192, 168, 1, 10], 18080))),
                allowed.clone(),
            ),
            &dial_guard,
        ),
        Err(HostdError::Ssrf(_))
    ));

    // 3. Port 0 ALWAYS rejected even with allow_sensitive_port = true!
    let mut port_zero = StreamServiceSpec::new(
        "svc-zero",
        StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 0))),
        allowed.clone(),
    );
    port_zero.allow_sensitive_port = true;
    assert!(matches!(
        registry.register(port_zero, &dial_guard),
        Err(HostdError::Config(_))
    ));

    // 4. Forbidden DialGuard self-port ALWAYS rejected even with allow_sensitive_port = true!
    let mut self_port = StreamServiceSpec::new(
        "svc-self",
        StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 29999))),
        allowed.clone(),
    );
    self_port.allow_sensitive_port = true;
    assert!(matches!(
        registry.register(self_port, &dial_guard),
        Err(HostdError::Ssrf(_))
    ));

    // 5. D-92 sensitive & privileged ports rejected by default, allowed with allow_sensitive_port = true.
    for sensitive_port in [22u16, 5432, 6379] {
        assert!(
            matches!(
                registry.register(
                    StreamServiceSpec::new(
                        "sens-deny",
                        StreamTarget::LoopbackTcp(SocketAddr::from((
                            [127, 0, 0, 1],
                            sensitive_port
                        ))),
                        allowed.clone(),
                    ),
                    &dial_guard,
                ),
                Err(HostdError::Config(_))
            ),
            "port {sensitive_port} must be rejected without allow_sensitive_port"
        );

        let mut allowed_sens = StreamServiceSpec::new(
            format!("sens-ok-{sensitive_port}"),
            StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], sensitive_port))),
            allowed.clone(),
        );
        allowed_sens.allow_sensitive_port = true;
        let _reg = registry
            .register(allowed_sens, &dial_guard)
            .expect("allow_sensitive_port must permit privileged/D-92 port");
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

        let base = PathBuf::from("/tmp").join(format!(
            "hm-stream-uds-val-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let bad_dir = base.join("wide");
        let good_dir = base.join("priv");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::create_dir_all(&good_dir).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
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
        let _ = std::fs::remove_dir_all(&base);
    }

    // 7. Duplicate registration fails closed; unregister cancels token; stale guard drop does NOT remove new registration.
    let reg_a = registry
        .register(
            StreamServiceSpec::new(
                "dup-svc",
                StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 18100))),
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
                StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 18101))),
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
                StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 18102))),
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
    let (uds_base, uds_path, uds_task) = {
        use std::os::unix::fs::PermissionsExt;
        let base = PathBuf::from("/tmp").join(format!(
            "hm-stream-uds-e2e-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sock_dir = base.join("s");
        std::fs::create_dir_all(&sock_dir).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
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
    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&host_ep));
    opts.host_secret_key = Some(Ed25519SecretKey::from_bytes(*pen.host_sk.as_bytes()));
    opts.dial_guard = dial_guard.clone();
    opts.stream_registry = Some(Arc::clone(&registry));

    let server = HostdServer::start_embedded(
        pen.embedded_hostd_config(),
        pen.state.clone(),
        ShareCertResolver::new(),
        opts,
    )
    .await
    .unwrap();

    let host_cancel = CancellationToken::new();
    let run_srv = Arc::clone(&server);
    let run_cancel = host_cancel.clone();
    let run_handle = tokio::spawn(async move { run_srv.run(run_cancel).await });

    // Register services:
    // - tcp-echo: peer1 only (direct_only)
    // - relay-svc: peer1 only (allow_relay = true) -> tests mixed-policy rejection on same conn
    // - uds-echo: peer1 only (direct_only, UDS)
    // - cap-svc: peer1 & peer2 (default per-peer=8, custom total cap test)
    // - idle-svc: peer1 (short 250ms idle timeout)
    let _reg_tcp = registry
        .register(
            StreamServiceSpec::new(
                "tcp-echo",
                StreamTarget::LoopbackTcp(tcp_addr),
                HashSet::from([pen.peer1_pk]),
            ),
            &dial_guard,
        )
        .unwrap();

    let mut relay_spec = StreamServiceSpec::new(
        "relay-svc",
        StreamTarget::LoopbackTcp(tcp_addr),
        HashSet::from([pen.peer1_pk]),
    );
    relay_spec.allow_relay = true;
    let _reg_relay = registry.register(relay_spec, &dial_guard).unwrap();

    #[cfg(unix)]
    let _reg_uds = registry
        .register(
            StreamServiceSpec::new(
                "uds-echo",
                StreamTarget::UnixSocket(uds_path.clone()),
                HashSet::from([pen.peer1_pk]),
            ),
            &dial_guard,
        )
        .unwrap();

    // Default cap service (verifies defaults are 32 total / 8 per peer!)
    let default_cap_spec = StreamServiceSpec::new(
        "cap-default",
        StreamTarget::LoopbackTcp(hold_addr),
        HashSet::from([pen.peer1_pk, pen.peer2_pk]),
    );
    assert_eq!(
        default_cap_spec.max_concurrent_streams,
        DEFAULT_STREAM_MAX_CONCURRENT
    );
    assert_eq!(
        default_cap_spec.max_streams_per_peer,
        DEFAULT_STREAM_MAX_PER_PEER
    );
    let _reg_cap_default = registry.register(default_cap_spec, &dial_guard).unwrap();

    // Total service cap test with 2 peers (max_concurrent = 10, max_per_peer = 8 -> peer1 takes 8, peer2 takes 2, peer2's 3rd fails!)
    let mut total_cap_spec = StreamServiceSpec::new(
        "cap-total",
        StreamTarget::LoopbackTcp(hold_addr),
        HashSet::from([pen.peer1_pk, pen.peer2_pk]),
    );
    total_cap_spec.max_concurrent_streams = 10;
    total_cap_spec.max_streams_per_peer = 8;
    let _reg_cap_total = registry.register(total_cap_spec, &dial_guard).unwrap();

    let mut idle_spec = StreamServiceSpec::new(
        "idle-svc",
        StreamTarget::LoopbackTcp(hold_addr),
        HashSet::from([pen.peer1_pk]),
    );
    idle_spec.idle_timeout = Duration::from_millis(250);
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

    // --- H. Unreachable direct peer fails closed with DirectPathRequired ---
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
            matches!(err, NetError::DirectPathRequired),
            "expected DirectPathRequired, got {err:?}"
        );
    }

    host_cancel.cancel();
    run_handle.await.unwrap().unwrap();
    tcp_task.abort();
    hold_task.abort();
    #[cfg(unix)]
    {
        uds_task.abort();
        let _ = std::fs::remove_dir_all(&uds_base);
    }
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
                StreamTarget::LoopbackTcp(tcp_addr),
                HashSet::from([pen.peer1_pk]),
            ),
            &dial_guard,
        )
        .unwrap();

    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&host_ep));
    opts.host_secret_key = Some(Ed25519SecretKey::from_bytes(*pen.host_sk.as_bytes()));
    opts.dial_guard = dial_guard;
    opts.stream_registry = Some(Arc::clone(&registry));

    let server = HostdServer::start_embedded(
        pen.embedded_hostd_config(),
        pen.state.clone(),
        ShareCertResolver::new(),
        opts,
    )
    .await
    .unwrap();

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
                StreamTarget::LoopbackTcp(hold_addr),
                HashSet::from([pen.peer1_pk]),
            ),
            &dial_guard,
        )
        .unwrap();

    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&host_ep));
    opts.host_secret_key = Some(Ed25519SecretKey::from_bytes(*pen.host_sk.as_bytes()));
    opts.dial_guard = dial_guard;
    opts.stream_registry = Some(Arc::clone(&registry));

    let server = HostdServer::start_embedded(
        pen.embedded_hostd_config(),
        pen.state.clone(),
        ShareCertResolver::new(),
        opts,
    )
    .await
    .unwrap();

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
