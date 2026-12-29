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
#[cfg(unix)]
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
    DEFAULT_STREAM_MAX_BODY_BYTES, DEFAULT_STREAM_MAX_CONCURRENT, DEFAULT_STREAM_MAX_PER_PEER,
    MAX_STREAM_MAX_BODY_BYTES, MAX_STREAM_MAX_CONCURRENT, MAX_STREAM_MAX_PER_PEER,
    StreamHostRegistry, StreamServiceSpec, StreamTarget, validate_stream_service_spec,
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
            streams_file: None,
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
        direct_only: false,
        forwarded_headers: true,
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

#[test]
fn http_identity_validation_enforces_loopback_opt_in_and_bounds() {
    let peer = Ed25519SecretKey::generate().unwrap().public_key();
    let allowed = HashSet::from([peer]);
    let dial_guard = DialGuard::new();

    // 1. Loopback TCP with http_identity = true FAILS CLOSED without allow_loopback_identity_headers.
    let mut lb_fail = StreamServiceSpec::new(
        "id-tcp",
        StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 18080))),
        allowed.clone(),
    );
    lb_fail.http_identity = true;
    assert!(matches!(
        validate_stream_service_spec(&lb_fail, &dial_guard),
        Err(HostdError::Config(_))
    ));

    // 2. Loopback TCP with http_identity = true + allow_loopback_identity_headers = true succeeds (IPv4 & IPv6).
    lb_fail.allow_loopback_identity_headers = true;
    assert!(validate_stream_service_spec(&lb_fail, &dial_guard).is_ok());
    let mut lb_v6 = StreamServiceSpec::new(
        "id-tcp6",
        StreamTarget::LoopbackTcp("[::1]:18080".parse().unwrap()),
        allowed.clone(),
    );
    lb_v6.http_identity = true;
    lb_v6.allow_loopback_identity_headers = true;
    assert!(validate_stream_service_spec(&lb_v6, &dial_guard).is_ok());

    // 3. allow_loopback_identity_headers = true with http_identity = false FAILS CLOSED!
    let mut opt_without_id = StreamServiceSpec::new(
        "id-bad-flag",
        StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 18080))),
        allowed.clone(),
    );
    opt_without_id.allow_loopback_identity_headers = true;
    assert!(matches!(
        validate_stream_service_spec(&opt_without_id, &dial_guard),
        Err(HostdError::Config(_))
    ));

    // 4. Unix socket inside 0700 parent succeeds with http_identity = true and allow_loopback_identity_headers = false.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let base = PathBuf::from("/tmp").join(format!(
            "hm-id-uds-val-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let priv_dir = base.join("priv");
        std::fs::create_dir_all(&priv_dir).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut uds_id = StreamServiceSpec::new(
            "id-uds",
            StreamTarget::UnixSocket(priv_dir.join("app.sock")),
            allowed.clone(),
        );
        uds_id.http_identity = true;
        assert!(validate_stream_service_spec(&uds_id, &dial_guard).is_ok());

        let _ = std::fs::remove_dir_all(&base);
    }

    // 5. Concurrency bounds: max_streams_per_peer in 1..=64, max_concurrent_streams in 1..=256,
    //    and max_streams_per_peer <= max_concurrent_streams.
    let base_tcp = || {
        StreamServiceSpec::new(
            "bounds-svc",
            StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 18080))),
            allowed.clone(),
        )
    };

    let mut s = base_tcp();
    s.max_streams_per_peer = 0;
    assert!(matches!(
        validate_stream_service_spec(&s, &dial_guard),
        Err(HostdError::Config(_))
    ));

    let mut s = base_tcp();
    s.max_concurrent_streams = MAX_STREAM_MAX_CONCURRENT;
    s.max_streams_per_peer = MAX_STREAM_MAX_PER_PEER + 1;
    assert!(matches!(
        validate_stream_service_spec(&s, &dial_guard),
        Err(HostdError::Config(_))
    ));

    let mut s = base_tcp();
    s.max_concurrent_streams = 0;
    assert!(matches!(
        validate_stream_service_spec(&s, &dial_guard),
        Err(HostdError::Config(_))
    ));

    let mut s = base_tcp();
    s.max_concurrent_streams = MAX_STREAM_MAX_CONCURRENT + 1;
    assert!(matches!(
        validate_stream_service_spec(&s, &dial_guard),
        Err(HostdError::Config(_))
    ));

    let mut s = base_tcp();
    s.max_concurrent_streams = 8;
    s.max_streams_per_peer = 9;
    assert!(matches!(
        validate_stream_service_spec(&s, &dial_guard),
        Err(HostdError::Config(_))
    ));

    let mut s = base_tcp();
    s.max_concurrent_streams = MAX_STREAM_MAX_CONCURRENT;
    s.max_streams_per_peer = MAX_STREAM_MAX_PER_PEER;
    assert!(validate_stream_service_spec(&s, &dial_guard).is_ok());

    // 6. D-56 max_body_bytes bounds: 1..=512 MiB (0 and >512 MiB rejected fail-closed).
    assert_eq!(base_tcp().max_body_bytes, DEFAULT_STREAM_MAX_BODY_BYTES);
    let mut s = base_tcp();
    s.max_body_bytes = 0;
    assert!(matches!(
        validate_stream_service_spec(&s, &dial_guard),
        Err(HostdError::Config(_))
    ));
    let mut s = base_tcp();
    s.max_body_bytes = MAX_STREAM_MAX_BODY_BYTES + 1;
    assert!(matches!(
        validate_stream_service_spec(&s, &dial_guard),
        Err(HostdError::Config(_))
    ));
    let mut s = base_tcp();
    s.max_body_bytes = 1;
    assert!(validate_stream_service_spec(&s, &dial_guard).is_ok());
    let mut s = base_tcp();
    s.max_body_bytes = MAX_STREAM_MAX_BODY_BYTES;
    assert!(validate_stream_service_spec(&s, &dial_guard).is_ok());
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
        StreamTarget::LoopbackTcp(upstream_addr),
        HashSet::from([pen.peer1_pk]),
    );
    spec.http_identity = true;
    spec.allow_loopback_identity_headers = true;
    let _reg = registry.register(spec, &dial_guard).unwrap();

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
        StreamTarget::LoopbackTcp(upstream_addr),
        HashSet::from([pen.peer1_pk]),
    );
    spec.http_identity = true;
    spec.allow_loopback_identity_headers = true;
    spec.max_body_bytes = 512;
    let _reg = registry.register(spec, &dial_guard).unwrap();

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
    let (uds_base, uds_path, uds_task) = {
        use std::os::unix::fs::PermissionsExt;

        let base = PathBuf::from("/tmp").join(format!(
            "hm-id-uds-e2e-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sock_dir = base.join("s");
        std::fs::create_dir_all(&sock_dir).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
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
    // - `tcp-id`: LoopbackTcp + http_identity=true + allow_loopback_identity_headers=true
    // - `sse-idle-short`: LoopbackTcp + http_identity=true + idle_timeout=300ms
    // - `raw-svc`: LoopbackTcp + http_identity=false (byte-identical regression!)
    #[cfg(unix)]
    let _reg_uds = {
        let mut s = StreamServiceSpec::new(
            "uds-id",
            StreamTarget::UnixSocket(uds_path.clone()),
            HashSet::from([pen.peer1_pk]),
        );
        s.http_identity = true;
        registry.register(s, &dial_guard).unwrap()
    };

    let mut tcp_spec = StreamServiceSpec::new(
        "tcp-id",
        StreamTarget::LoopbackTcp(tcp_addr),
        HashSet::from([pen.peer1_pk]),
    );
    tcp_spec.http_identity = true;
    tcp_spec.allow_loopback_identity_headers = true;
    let _reg_tcp = registry.register(tcp_spec, &dial_guard).unwrap();

    let mut short_idle_spec = StreamServiceSpec::new(
        "sse-idle-short",
        StreamTarget::LoopbackTcp(tcp_addr),
        HashSet::from([pen.peer1_pk]),
    );
    short_idle_spec.http_identity = true;
    short_idle_spec.allow_loopback_identity_headers = true;
    short_idle_spec.idle_timeout = Duration::from_millis(300);
    let _reg_short_idle = registry.register(short_idle_spec, &dial_guard).unwrap();

    let _reg_raw = registry
        .register(
            StreamServiceSpec::new(
                "raw-svc",
                StreamTarget::LoopbackTcp(raw_addr),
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
            StreamTarget::LoopbackTcp(v6_addr),
            HashSet::from([pen.peer1_pk]),
        );
        v6_spec.http_identity = true;
        v6_spec.allow_loopback_identity_headers = true;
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
    {
        uds_task.abort();
        let _ = std::fs::remove_dir_all(&uds_base);
    }
    p1_conn.close(0u32.into(), b"done");
    peer1_ep.shutdown().await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn stream_host_log_requests_and_active_streams_observability() {
    use hogman_hostd::stream_host::StreamRequestLogEvent;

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

    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<StreamRequestLogEvent>(32);
    let registry = StreamHostRegistry::new();
    let dial_guard = DialGuard::new();

    let mut raw_spec = StreamServiceSpec::new(
        "obs-raw",
        StreamTarget::LoopbackTcp(raw_addr),
        HashSet::from([pen.peer1_pk]),
    );
    raw_spec.log_requests = true;
    raw_spec.request_log_tx = Some(log_tx.clone());
    let _reg_raw = registry.register(raw_spec, &dial_guard).unwrap();

    let mut http_spec = StreamServiceSpec::new(
        "obs-http",
        StreamTarget::LoopbackTcp(http_addr),
        HashSet::from([pen.peer1_pk]),
    );
    http_spec.http_identity = true;
    http_spec.allow_loopback_identity_headers = true;
    http_spec.log_requests = true;
    http_spec.request_log_tx = Some(log_tx);
    let _reg_http = registry.register(http_spec, &dial_guard).unwrap();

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

    let p1_prefix = hex::encode(&pen.peer1_pk.as_bytes()[..6]);
    let p2_prefix = hex::encode(&pen.peer2_pk.as_bytes()[..6]);

    // 1. Unauthorized peer2 denied -> emits `denied_allowlist` with 12-hex prefix.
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
    let ev_deny = tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev_deny.peer_prefix, p2_prefix);
    assert_eq!(ev_deny.service, "obs-raw");
    assert_eq!(ev_deny.outcome, "denied_allowlist");
    assert_eq!(ev_deny.status, None);

    // 2. Authorized peer1 raw stream -> `accepted` + live `active_streams` count!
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

        let ev_acc = tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev_acc.peer_prefix, p1_prefix);
        assert_eq!(ev_acc.service, "obs-raw");
        assert_eq!(ev_acc.outcome, "accepted");
        assert_eq!(ev_acc.status, None);

        // Stream is open -> active_streams MUST be 1!
        let live_info = registry
            .list_services()
            .into_iter()
            .find(|s| s.service == "obs-raw")
            .unwrap();
        assert_eq!(live_info.active_streams, 1);
        assert!(live_info.log_requests);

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

    // 3. HTTP identity request with sensitive header, query string, and body -> logs ONLY
    //    12-hex peer prefix, service name, and HTTP 200 status (zero header/query/body leakage!).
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
        let body = b"SECRET_BODY_CANARY_999";
        let req = format!(
            "POST /secret-path?token=SECRET_QUERY_CANARY_888 HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer SECRET_HEADER_CANARY_777\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        );
        send.write_all(req.as_bytes()).await.unwrap();
        send.write_all(body).await.unwrap();
        send.finish().unwrap();
        let resp = recv.read_to_end(4096).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
    }
    let ev_http = tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev_http.peer_prefix, p1_prefix);
    assert_eq!(ev_http.service, "obs-http");
    assert_eq!(ev_http.outcome, "http_response");
    assert_eq!(ev_http.status, Some(200));
    let serialized = serde_json::to_string(&ev_http).unwrap();
    for canary in [
        "SECRET_HEADER_CANARY_777",
        "SECRET_QUERY_CANARY_888",
        "SECRET_BODY_CANARY_999",
        "secret-path",
    ] {
        assert!(
            !serialized.contains(canary),
            "log event leaked sensitive data {canary}: {serialized}"
        );
    }

    // 4. Malformed HTTP request -> emits `http_rejected` with 400 status.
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
    let ev_bad = tokio::time::timeout(Duration::from_secs(2), log_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev_bad.peer_prefix, p1_prefix);
    assert_eq!(ev_bad.service, "obs-http");
    assert_eq!(ev_bad.outcome, "http_rejected");
    assert_eq!(ev_bad.status, Some(400));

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
        StreamTarget::LoopbackTcp(slow_addr),
        HashSet::from([pen.peer1_pk]),
    );
    spec_short.http_identity = true;
    spec_short.allow_loopback_identity_headers = true;
    spec_short.upstream_response_header_timeout_secs = 1;
    let _reg_short = registry.register(spec_short, &dial_guard).unwrap();

    // Service B: 3 s response-header timeout -> must 200 OK against 1.4 s slow backend.
    let mut spec_long = StreamServiceSpec::new(
        "slow-long",
        StreamTarget::LoopbackTcp(slow_addr),
        HashSet::from([pen.peer1_pk]),
    );
    spec_long.http_identity = true;
    spec_long.allow_loopback_identity_headers = true;
    spec_long.upstream_response_header_timeout_secs = 3;
    let _reg_long = registry.register(spec_long, &dial_guard).unwrap();

    // Service C: raw TCP forward to early-413 backend.
    let spec_raw = StreamServiceSpec::new(
        "raw-413",
        StreamTarget::LoopbackTcp(early_addr),
        HashSet::from([pen.peer1_pk]),
    );
    let _reg_raw = registry.register(spec_raw, &dial_guard).unwrap();

    // Validation check: response_header_timeout > idle_timeout fails closed!
    let mut spec_bad = StreamServiceSpec::new(
        "bad-to",
        StreamTarget::LoopbackTcp(slow_addr),
        HashSet::from([pen.peer1_pk]),
    );
    spec_bad.idle_timeout = Duration::from_secs(10);
    spec_bad.upstream_response_header_timeout_secs = 11;
    assert!(registry.register(spec_bad, &dial_guard).is_err());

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
async fn pr1_standalone_hostd_loads_streams_file_reconciles_live_and_toggles_relay_window() {
    use hogman_hostd::config::{LocalStreamSpec, LocalStreamsFile};

    let pen = TestPen::new();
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

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-standalone-streams-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let streams_path = dir.join("streams.json");

    // 1. Initial streams.json with one direct-only service.
    let mut initial = LocalStreamsFile::empty();
    initial.upsert_stream(LocalStreamSpec::tcp(
        "worker-a",
        echo_addr,
        vec![pen.peer1_pk.to_hex()],
    ));
    initial.save_to_file(&streams_path).unwrap();

    let mut cfg = pen.embedded_hostd_config();
    cfg.host_secret_key_hex = hex::encode(pen.host_sk.as_bytes());
    cfg.streams_file = Some(streams_path.clone());

    let server = HostdServer::start(cfg, pen.state.clone(), ShareCertResolver::new())
        .await
        .expect("standalone HostdServer with streams_file must start cleanly");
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

    // 2. Live reconcile adding a second allow_relay=true service toggles any_allow_relay()
    //    dynamically without restarting HostdServer!
    let mut updated = initial.clone();
    let mut relay_spec =
        LocalStreamSpec::tcp("worker-r", echo_addr, vec![pen.peer1_pk.to_hex()]);
    relay_spec.allow_relay = true;
    updated.upsert_stream(relay_spec);
    updated.save_to_file(&streams_path).unwrap();

    let outcome = server
        .reload_streams_from_file()
        .await
        .unwrap()
        .expect("streams_file configured");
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
    let _ = std::fs::remove_dir_all(&dir);
}
