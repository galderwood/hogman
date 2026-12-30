//! Integration tests for `hogman-hostd` local `0600` `O_NOFOLLOW` `shares_file`,
//! `hostd.pid` lifecycle, strict target validation on startup & reload, and live
//! `SIGHUP` / `reload_shares()` hot-reloading of Web, Folder, and Game shares
//! (`#4393`, `#4395`, `#4402`, `#4420`).

#![forbid(unsafe_code)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hogman_acme::build_certified_key;
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg,
    compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
};
use hogman_hostd::HostdServer;
use hogman_hostd::config::{
    HostdConfig, LocalAllowedPeers, LocalShareSpec, LocalSharesFile, LocalStreamSpec,
    LocalStreamsFile, MAX_LOCAL_SHARES_FILE_BYTES, pid_lock_path, read_pid_file,
    write_strict_owner_file,
};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::sidecar::CaBundleConfig;
use hogman_hostd::ssrf::UpstreamPolicy;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const TEST_APEX: &str = "pens.example";

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(tag: &str) -> Self {
        hogman_net::ensure_crypto_provider();
        let mut rand_buf = [0u8; 6];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut rand_buf)
            .unwrap();
        let dir = std::env::temp_dir().join(format!(
            "hogman-hostd-reload-{tag}-{}",
            hex::encode(rand_buf)
        ));
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestCa {
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    ca_params: rcgen::CertificateParams,
    ca_key: rcgen::KeyPair,
}

impl TestCa {
    fn new() -> Self {
        hogman_net::ensure_crypto_provider();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = params.self_signed(&ca_key).unwrap();
        Self {
            ca_cert_der: ca_cert.der().clone(),
            ca_cert_pem: ca_cert.pem(),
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

    fn client_tls_connector(&self) -> TlsConnector {
        let mut store = RootCertStore::empty();
        store.add(self.ca_cert_der.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(store)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    }
}

fn make_test_pen() -> (
    hogman_dag::GroupId,
    Ed25519SecretKey,
    Ed25519SecretKey,
    AuthorityState,
) {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();
    let (group_id, rec) =
        GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768).unwrap();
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
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_pk,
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
                &owner_pk,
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
    (group_id, owner_sk, host_sk, state)
}

fn make_hostd_config(
    group_id: hogman_dag::GroupId,
    owner_sk: &Ed25519SecretKey,
    host_sk: &Ed25519SecretKey,
    state: &AuthorityState,
    shares_file: Option<PathBuf>,
    pid_file: Option<PathBuf>,
) -> HostdConfig {
    HostdConfig {
        group_id,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(owner_sk.public_key()),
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
        shares_file,
        streams_file: None,
        pid_file,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    }
}

async fn spawn_static_http_upstream(body: &'static str) -> (SocketAddr, CancellationToken) {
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
            let Ok((mut tcp, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = tcp.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.shutdown().await;
            });
        }
    });

    (addr, cancel)
}

async fn send_https_get(
    server: &Arc<HostdServer>,
    ca: &TestCa,
    peer_pk: hogman_dag::Ed25519PublicKey,
    fqdn: &str,
    path: &str,
) -> (StatusCode, String) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let proxy = Arc::clone(server.http_proxy());
    let target = fqdn.to_owned();
    let stream_cancel = CancellationToken::new();
    let srv_task = tokio::spawn(async move {
        let _ = proxy
            .handle_tls_stream(peer_pk, target, server_io, stream_cancel)
            .await;
    });

    let connector = ca.client_tls_connector();
    let server_name = ServerName::try_from(fqdn.to_owned()).unwrap();
    let tls = connector.connect(server_name, client_io).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", fqdn)
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    drop(sender);
    conn_task.abort();
    srv_task.abort();

    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn hostd_missing_shares_file_starts_cleanly_writes_pid_file_and_cleans_up_on_shutdown() {
    let tmp = TempTestDir::new("missing-file");
    let shares_path = tmp.0.join("shares.json");
    let pid_path = tmp.0.join("hostd.pid");
    let lock_path = pid_lock_path(&pid_path);
    assert!(!shares_path.exists());

    let (group_id, owner_sk, host_sk, state) = make_test_pen();
    let cfg = make_hostd_config(
        group_id,
        &owner_sk,
        &host_sk,
        &state,
        Some(shares_path.clone()),
        None, // defaults to <shares_file_dir>/hostd.pid
    );

    let hostd = HostdServer::start(cfg, state, ShareCertResolver::new())
        .await
        .expect("hostd must start cleanly with 0 shares when shares_file does not exist yet");

    assert!(hostd.active_shares().is_empty());
    assert_eq!(hostd.http_proxy().route_count(), 0);
    assert_eq!(hostd.game_host().share_count(), 0);
    assert_eq!(hostd.pid_file_path().as_deref(), Some(pid_path.as_path()));
    assert_eq!(
        read_pid_file(&pid_path).expect("0600 hostd.pid must be written on start"),
        std::process::id()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&pid_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
        let lock_mode = fs::symlink_metadata(&lock_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(lock_mode, 0o600);
        let probe = fs::File::open(&lock_path).expect("open hostd.pid.lock");
        assert!(
            matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)),
            "live HostdServer MUST hold exclusive flock on hostd.pid.lock"
        );
    }

    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    cancel.cancel();
    run_task.await.unwrap().unwrap();

    assert!(
        !pid_path.exists(),
        "hostd.pid must be removed cleanly on shutdown"
    );
    assert!(
        lock_path.exists(),
        "hostd.pid.lock 0-byte 0600 inode must be preserved on shutdown to prevent POSIX flock inode-swap races"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let lock_meta = fs::symlink_metadata(&lock_path).unwrap();
        assert_eq!(lock_meta.len(), 0);
        assert_eq!(lock_meta.permissions().mode() & 0o7777, 0o600);
        let probe = fs::File::open(&lock_path).expect("open preserved hostd.pid.lock");
        probe
            .try_lock()
            .expect("hostd.pid.lock must be unlocked on shutdown");
        probe.unlock().unwrap();
    }
}

#[tokio::test]
async fn hostd_reload_shares_updates_live_http_folder_game_routes_and_preserves_on_invalid_edit() {
    let tmp = TempTestDir::new("direct-reload");
    let state_dir = tmp.0.join("hostd-state");
    fs::create_dir_all(&state_dir).unwrap();
    let shares_path = state_dir.join("shares.json");
    let streams_path = state_dir.join("streams.json");
    let folder_dir = tmp.0.join("static-docs");
    fs::create_dir_all(&folder_dir).unwrap();
    fs::write(folder_dir.join("hello.txt"), b"folder-payload-v1").unwrap();

    let (up1_addr, up1_cancel) = spawn_static_http_upstream("from-share-one").await;
    let (up2_addr, up2_cancel) = spawn_static_http_upstream("from-share-two").await;

    let fqdn1 = "app1--mypen.pens.example";
    let fqdn2 = "app2--mypen.pens.example";
    let fqdn_folder = "files--mypen.pens.example";
    let fqdn_game = "mcsrv--mypen.pens.example";

    // Start with 1 Web share (`app1`) and empty `streams.json` v2.
    let mut file = LocalSharesFile::empty(Some("mypen".to_owned()));
    file.upsert_share(LocalShareSpec::web("app1", format!("http://{up1_addr}")));
    file.save_to_file(&shares_path).unwrap();

    let mut streams_file = LocalStreamsFile::empty();
    streams_file.pen_slug = Some("mypen".to_owned());
    streams_file.save_to_file(&streams_path).unwrap();

    let (group_id, owner_sk, host_sk, state) = make_test_pen();
    let host_pk = host_sk.public_key();
    let ca = TestCa::new();
    let cert_resolver = ShareCertResolver::new();
    cert_resolver.insert_cert(fqdn1, ca.issue_single_san(fqdn1));
    cert_resolver.insert_cert(fqdn2, ca.issue_single_san(fqdn2));
    cert_resolver.insert_cert(fqdn_folder, ca.issue_single_san(fqdn_folder));

    let mut cfg = make_hostd_config(
        group_id,
        &owner_sk,
        &host_sk,
        &state,
        Some(shares_path.clone()),
        Some(state_dir.join("custom.pid")),
    );
    cfg.streams_file = Some(streams_path.clone());
    let hostd = HostdServer::start(cfg, state, Arc::clone(&cert_resolver))
        .await
        .expect("start hostd with initial share");

    // 1. Verify initial live routing: app1 -> 200, app2 -> 404.
    let (st1, body1) = send_https_get(&hostd, &ca, host_pk, fqdn1, "/").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(body1, "from-share-one");
    let (st2_before, _) = send_https_get(&hostd, &ca, host_pk, fqdn2, "/").await;
    assert_eq!(st2_before, StatusCode::NOT_FOUND);
    assert!(!hostd.game_host().has_share(fqdn_game));

    // 2. Add app2 (Web) and files (Folder) to shares.json v2, and mcsrv (tcp_udp) to streams.json v2!
    file.upsert_share(LocalShareSpec::web("app2", format!("http://{up2_addr}")));
    file.upsert_share(LocalShareSpec::folder("files", &folder_dir));
    file.save_to_file(&shares_path).unwrap();

    streams_file.upsert_stream(LocalStreamSpec::tcp_udp(
        "mcsrv",
        "127.0.0.1:25565".parse().unwrap(),
        LocalAllowedPeers::All,
    ));
    streams_file.save_to_file(&streams_path).unwrap();

    let new_count = hostd
        .reload_shares()
        .await
        .expect("valid reload_shares must succeed");
    assert_eq!(new_count, 3);
    hostd
        .reload_streams_from_file()
        .await
        .expect("valid reload_streams_from_file must succeed");

    let (st1, body1) = send_https_get(&hostd, &ca, host_pk, fqdn1, "/").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(body1, "from-share-one");
    let (st2, body2) = send_https_get(&hostd, &ca, host_pk, fqdn2, "/").await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(body2, "from-share-two");
    let (st_dir, body_dir) = send_https_get(&hostd, &ca, host_pk, fqdn_folder, "/hello.txt").await;
    assert_eq!(st_dir, StatusCode::OK);
    assert_eq!(body_dir, "folder-payload-v1");
    assert!(hostd.game_host().has_share(fqdn_game));

    // 3. Invalid edits MUST fail closed WITHOUT dropping any of the existing live shares/listeners!
    let self_port = *hostd
        .forbidden_self_ports()
        .first()
        .expect("hostd must report at least one bound self-port");

    // 3a. Cloud metadata IMDS target
    let mut bad_imds = LocalSharesFile::empty(Some("mypen".to_owned()));
    bad_imds.upsert_share(LocalShareSpec::web(
        "bad",
        "http://169.254.169.254/latest/meta-data/",
    ));
    bad_imds.save_to_file(&shares_path).unwrap();
    assert!(hostd.reload_shares().await.is_err());

    // 3b. Hostd self-port target
    let mut bad_self = LocalSharesFile::empty(Some("mypen".to_owned()));
    bad_self.upsert_share(LocalShareSpec::web(
        "selfloop",
        format!("http://127.0.0.1:{self_port}"),
    ));
    bad_self.save_to_file(&shares_path).unwrap();
    assert!(
        hostd.reload_shares().await.is_err(),
        "reload targeting hostd's own bound port {self_port} MUST fail closed"
    );

    // 3c. Legacy v1 shares.json (with retired game kind) fails closed on reload
    write_strict_owner_file(
        &shares_path,
        br#"{"version":1,"pen_slug":"mypen","shares":[{"slug":"badgame","kind":"game","protocol":"sctp","target":"127.0.0.1:25565"}]}"#,
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    assert!(hostd.reload_shares().await.is_err());

    // 3d. Corrupt JSON
    write_strict_owner_file(
        &shares_path,
        b"{not valid json",
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    assert!(hostd.reload_shares().await.is_err());

    // 3e. Unsafe file permissions (0644) on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.save_to_file(&shares_path).unwrap();
        fs::set_permissions(&shares_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            hostd.reload_shares().await.is_err(),
            "0644 shares_file must fail closed on reload"
        );
        fs::set_permissions(&shares_path, fs::Permissions::from_mode(0o600)).unwrap();

        // 3f. Symlinked folder target
        let link_folder = tmp.0.join("symlink-folder");
        std::os::unix::fs::symlink(&folder_dir, &link_folder).unwrap();
        let mut bad_folder = LocalSharesFile::empty(Some("mypen".to_owned()));
        bad_folder.upsert_share(LocalShareSpec::folder("slink", &link_folder));
        bad_folder.save_to_file(&shares_path).unwrap();
        assert!(
            hostd.reload_shares().await.is_err(),
            "symlinked folder target must fail closed on reload"
        );

        // 3g. Folder target overlapping hostd's own shares/PID state dir or dot-prefixed dir MUST fail closed!
        let mut bad_state_share = LocalSharesFile::empty(Some("mypen".to_owned()));
        bad_state_share.upsert_share(LocalShareSpec::folder("steal", &state_dir));
        bad_state_share.save_to_file(&shares_path).unwrap();
        assert!(
            hostd.reload_shares().await.is_err(),
            "folder share pointing at hostd state dir must fail closed on reload"
        );
    }

    // Confirm ALL previous valid shares and game listener are STILL alive and serving traffic!
    assert_eq!(hostd.active_shares().len(), 3);
    let (st1_after, body1_after) = send_https_get(&hostd, &ca, host_pk, fqdn1, "/").await;
    assert_eq!(st1_after, StatusCode::OK);
    assert_eq!(body1_after, "from-share-one");
    let (st2_after, body2_after) = send_https_get(&hostd, &ca, host_pk, fqdn2, "/").await;
    assert_eq!(st2_after, StatusCode::OK);
    assert_eq!(body2_after, "from-share-two");
    assert!(hostd.game_host().has_share(fqdn_game));

    // 4. Remove app1 from shares.json and mcsrv from streams.json -> routes & cert unloaded!
    assert!(file.remove_share("app1"));
    file.save_to_file(&shares_path).unwrap();
    assert_eq!(hostd.reload_shares().await.unwrap(), 2);

    assert!(streams_file.remove_stream("mcsrv"));
    streams_file.save_to_file(&streams_path).unwrap();
    hostd.reload_streams_from_file().await.unwrap();

    assert!(!hostd.http_proxy().has_route(fqdn1));
    assert!(
        !cert_resolver.has_cert(fqdn1),
        "removed share cert must be unloaded from ShareCertResolver"
    );
    assert!(!hostd.game_host().has_share(fqdn_game));
    assert!(hostd.http_proxy().has_route(fqdn2));
    assert!(hostd.http_proxy().has_route(fqdn_folder));

    let (st2_final, body2_final) = send_https_get(&hostd, &ca, host_pk, fqdn2, "/").await;
    assert_eq!(st2_final, StatusCode::OK);
    assert_eq!(body2_final, "from-share-two");

    up1_cancel.cancel();
    up2_cancel.cancel();
}

#[cfg(unix)]
#[tokio::test]
async fn hostd_live_sighup_reloads_shares_from_pid_file_and_serves_new_share_live() {
    let tmp = TempTestDir::new("live-sighup");
    let shares_path = tmp.0.join("shares.json");
    let pid_path = tmp.0.join("hostd.pid");

    let (up1_addr, up1_cancel) = spawn_static_http_upstream("sighup-one").await;
    let (up2_addr, up2_cancel) = spawn_static_http_upstream("sighup-two").await;

    let fqdn1 = "one--mypen.pens.example";
    let fqdn2 = "two--mypen.pens.example";

    let mut file = LocalSharesFile::empty(Some("mypen".to_owned()));
    file.upsert_share(LocalShareSpec::web("one", format!("http://{up1_addr}")));
    file.save_to_file(&shares_path).unwrap();

    let (group_id, owner_sk, host_sk, state) = make_test_pen();
    let host_pk = host_sk.public_key();
    let ca = TestCa::new();
    let cert_resolver = ShareCertResolver::new();
    cert_resolver.insert_cert(fqdn1, ca.issue_single_san(fqdn1));
    cert_resolver.insert_cert(fqdn2, ca.issue_single_san(fqdn2));

    let cfg = make_hostd_config(
        group_id,
        &owner_sk,
        &host_sk,
        &state,
        Some(shares_path.clone()),
        None,
    );
    let hostd = HostdServer::start(cfg, state, Arc::clone(&cert_resolver))
        .await
        .expect("start hostd");

    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Initial state: one -> 200, two -> 404.
    let (st1, body1) = send_https_get(&hostd, &ca, host_pk, fqdn1, "/").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(body1, "sighup-one");
    let (st2_before, _) = send_https_get(&hostd, &ca, host_pk, fqdn2, "/").await;
    assert_eq!(st2_before, StatusCode::NOT_FOUND);

    // Verify live HostdServer holds `<pid_path>.lock` before delivering SIGHUP.
    let lock_path = pid_lock_path(&pid_path);
    let probe = fs::File::open(&lock_path).expect("open live hostd.pid.lock");
    assert!(
        matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)),
        "live HostdServer must hold exclusive flock on hostd.pid.lock prior to SIGHUP"
    );
    drop(probe);

    // Write 2nd share into shares.json and deliver real SIGHUP to PID from hostd.pid.
    file.upsert_share(LocalShareSpec::web("two", format!("http://{up2_addr}")));
    file.save_to_file(&shares_path).unwrap();
    let pid = read_pid_file(&pid_path).expect("read hostd.pid");
    let status = std::process::Command::new("/bin/kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("send SIGHUP");
    assert!(status.success());

    tokio::time::timeout(Duration::from_secs(5), async {
        while !hostd.http_proxy().has_route(fqdn2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("SIGHUP must reload share table live");

    let (st2_after, body2_after) = send_https_get(&hostd, &ca, host_pk, fqdn2, "/").await;
    assert_eq!(st2_after, StatusCode::OK);
    assert_eq!(body2_after, "sighup-two");

    // Invalid edit + SIGHUP must NOT drop existing valid shares!
    let mut bad = LocalSharesFile::empty(Some("mypen".to_owned()));
    bad.upsert_share(LocalShareSpec::web("bad", "http://example.com:8080"));
    bad.save_to_file(&shares_path).unwrap();
    let status = std::process::Command::new("/bin/kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("send SIGHUP for invalid edit");
    assert!(status.success());
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (st1_kept, body1_kept) = send_https_get(&hostd, &ca, host_pk, fqdn1, "/").await;
    assert_eq!(st1_kept, StatusCode::OK);
    assert_eq!(body1_kept, "sighup-one");
    let (st2_kept, body2_kept) = send_https_get(&hostd, &ca, host_pk, fqdn2, "/").await;
    assert_eq!(st2_kept, StatusCode::OK);
    assert_eq!(body2_kept, "sighup-two");

    cancel.cancel();
    run_task.await.unwrap().unwrap();
    assert!(!pid_path.exists());
    assert!(
        lock_path.exists(),
        "hostd.pid.lock inode must be preserved across shutdown to prevent POSIX flock inode-swap races"
    );
    let post_meta = fs::symlink_metadata(&lock_path).unwrap();
    assert_eq!(post_meta.len(), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(post_meta.permissions().mode() & 0o777, 0o600);
    }
    let post_probe = fs::File::open(&lock_path).expect("open preserved hostd.pid.lock");
    post_probe
        .try_lock()
        .expect("preserved hostd.pid.lock must be unlocked after HostdServer shutdown");
    post_probe.unlock().unwrap();
    up1_cancel.cancel();
    up2_cancel.cancel();
}

#[cfg(unix)]
#[tokio::test]
async fn c5_stale_pen_slug_binding_starts_cleanly_and_sighup_reloads_new_epoch_binding_live() {
    use hogman_dag::{
        RotateOwnerOp, sign_acme_owner_rotate, sign_epoch_freshness_attestation,
        sign_genesis_freshness_attestation, sign_pen_slug_binding,
    };
    use std::collections::BTreeSet;

    let tmp = TempTestDir::new("c5-sighup-binding");
    let shares_path = tmp.0.join("shares.json");
    let pid_path = tmp.0.join("hostd.pid");
    let cfg_path = tmp.0.join("hostd.json");
    let key_path = tmp.0.join("hostd.key");

    let (up_addr, up_cancel) = spawn_static_http_upstream("c5-share-live").await;
    let fqdn = "app--mypen.pens.example";
    let mut file = LocalSharesFile::empty(Some("mypen".to_owned()));
    file.upsert_share(LocalShareSpec::web("app", format!("http://{up_addr}")));
    file.save_to_file(&shares_path).unwrap();

    // Build a pen with Genesis (epoch 1) + RotateOwner (epoch 2).
    let owner1_sk = Ed25519SecretKey::generate().unwrap();
    let owner1_pk = owner1_sk.public_key();
    let (group_id, rec) =
        GeneratedRecoveryBundle::generate_for_genesis(&owner1_pk, WrapAlg::X25519MlKem768).unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let host_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
    let gmk1 = Gmk::generate().unwrap();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60;
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner1_pk,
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
            initial_device_wrap: wrap_gmk(&gmk1, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
            recovery_wrap: wrap_gmk(&gmk1, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &group_id,
                1,
                1,
                1,
                &owner1_pk,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rec.sk_recovery,
                group_id,
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&owner1_sk)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let binding_ep1 = sign_pen_slug_binding(&owner1_sk, group_id, 1, "mypen").unwrap();

    // RotateOwner -> epoch 2.
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rec.ek_recovery, &group_id, 2, 2, &rec.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                2,
                2,
                2,
                &owner2_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec.sk_recovery,
                &group_id,
                2,
                &owner2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec.sk_recovery,
                group_id,
                2,
                1,
                1,
                *state.head_hash().as_bytes(),
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec.sk_recovery)
    .unwrap();
    state.apply_entry(rot_entry, None).unwrap();
    let binding_ep2 = sign_pen_slug_binding(&owner2_sk, group_id, 2, "mypen").unwrap();

    // Write 0600 hostd.key and hostd.json carrying the STALE epoch-1 pen_slug_binding.
    write_strict_owner_file(
        &key_path,
        format!("{}\n", hex::encode(host_sk.as_bytes())).as_bytes(),
        4096,
    )
    .unwrap();
    let genesis_hash_hex = state.genesis_hash().to_hex();
    let write_cfg_json = |binding: Option<&hogman_dag::PenSlugBinding>| {
        let json = serde_json::json!({
            "group_id": group_id.to_hex(),
            "pen_apex": TEST_APEX,
            "host_secret_key_file": key_path,
            "pinned_genesis_hash": genesis_hash_hex,
            "pinned_pk_owner": owner1_pk.to_hex(),
            "min_owner_epoch": 1,
            "allowed_relay_urls": [],
            "allow_relay_disabled": true,
            "allow_insecure_http": false,
            "bind_addrs": ["127.0.0.1:0"],
            "pen_slug_binding": binding,
            "shares": [],
            "shares_file": shares_path,
            "pid_file": pid_path,
        });
        write_strict_owner_file(
            &cfg_path,
            serde_json::to_vec_pretty(&json).unwrap().as_slice(),
            1024 * 1024,
        )
        .unwrap();
    };
    write_cfg_json(Some(&binding_ep1));

    // 1. HostdServer::start MUST succeed with stale epoch-1 binding, dropping it to None
    //    while keeping shares online!
    let loaded_cfg = HostdConfig::load_from_file(&cfg_path).expect("load hostd.json");
    let ca = TestCa::new();
    let cert_resolver = ShareCertResolver::new();
    cert_resolver.insert_cert(fqdn, ca.issue_single_san(fqdn));
    let hostd = HostdServer::start(loaded_cfg, state, Arc::clone(&cert_resolver))
        .await
        .expect("hostd MUST start cleanly with stale epoch-1 pen_slug_binding");
    assert_eq!(
        hostd.active_pen_slug_binding(),
        None,
        "stale epoch-1 pen_slug_binding must be dropped to None on startup"
    );

    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    let (st, body) = send_https_get(&hostd, &ca, host_pk, fqdn, "/").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "c5-share-live");

    // 2. Write fresh epoch-2 binding into hostd.json and send real SIGHUP -> reloads live!
    write_cfg_json(Some(&binding_ep2));
    let pid = read_pid_file(&pid_path).expect("read hostd.pid");
    let status = std::process::Command::new("/bin/kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("send SIGHUP");
    assert!(status.success());

    tokio::time::timeout(Duration::from_secs(5), async {
        while hostd.active_pen_slug_binding().as_ref() != Some(&binding_ep2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("SIGHUP MUST reload updated epoch-2 pen_slug_binding live");

    // 3. Forged binding in hostd.json on SIGHUP MUST fail closed without clearing valid binding!
    let attacker_sk = Ed25519SecretKey::generate().unwrap();
    let forged_ep2 = sign_pen_slug_binding(&attacker_sk, group_id, 2, "mypen").unwrap();
    write_cfg_json(Some(&forged_ep2));
    assert!(
        hostd.reload_pen_admission().await.is_err(),
        "forged pen_slug_binding MUST fail closed on reload"
    );
    assert_eq!(
        hostd.active_pen_slug_binding().as_ref(),
        Some(&binding_ep2),
        "forged reload MUST preserve previously active valid epoch-2 binding"
    );

    cancel.cancel();
    run_task.await.unwrap().unwrap();
    up_cancel.cancel();
}

#[cfg(unix)]
#[tokio::test]
async fn l1_sighup_reloads_pen_slug_binding_and_admission_voucher_atomically_and_rejects_mismatched_pairs()
 {
    use hogman_dag::{SignupAdmissionVoucher, sign_pen_slug_binding};

    let tmp = TempTestDir::new("l1-sighup-admission-pair");
    let shares_path = tmp.0.join("shares.json");
    let pid_path = tmp.0.join("hostd.pid");
    let cfg_path = tmp.0.join("hostd.json");
    let key_path = tmp.0.join("hostd.key");

    let (group_id, owner_sk, host_sk, state) = make_test_pen();
    let owner_pk = owner_sk.public_key();
    let genesis_hash_hex = state.genesis_hash().to_hex();

    write_strict_owner_file(
        &key_path,
        format!("{}\n", hex::encode(host_sk.as_bytes())).as_bytes(),
        4096,
    )
    .unwrap();

    let binding_a = sign_pen_slug_binding(&owner_sk, group_id, 1, "penone").unwrap();
    let voucher_a = SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: group_id.to_hex(),
        pen_slug: "penone".to_owned(),
        tier: "paid".to_owned(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_900,
        nonce: "11".repeat(16),
        signature_hex: "aa".repeat(64),
    };
    let binding_b = sign_pen_slug_binding(&owner_sk, group_id, 1, "pentwo").unwrap();
    let voucher_b = SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: group_id.to_hex(),
        pen_slug: "pentwo".to_owned(),
        tier: "work".to_owned(),
        issued_at: 1_700_001_000,
        expires_at: 1_700_001_900,
        nonce: "22".repeat(16),
        signature_hex: "bb".repeat(64),
    };

    let write_cfg_json = |binding: Option<&hogman_dag::PenSlugBinding>,
                          voucher: Option<&SignupAdmissionVoucher>| {
        let json = serde_json::json!({
            "group_id": group_id.to_hex(),
            "pen_apex": TEST_APEX,
            "host_secret_key_file": key_path,
            "pinned_genesis_hash": genesis_hash_hex,
            "pinned_pk_owner": owner_pk.to_hex(),
            "min_owner_epoch": 1,
            "allowed_relay_urls": [],
            "allow_relay_disabled": true,
            "allow_insecure_http": false,
            "bind_addrs": ["127.0.0.1:0"],
            "pen_slug_binding": binding,
            "admission_voucher": voucher,
            "shares": [],
            "shares_file": shares_path,
            "pid_file": pid_path,
        });
        write_strict_owner_file(
            &cfg_path,
            serde_json::to_vec_pretty(&json).unwrap().as_slice(),
            1024 * 1024,
        )
        .unwrap();
    };

    // 1. Start hostd with no pen_slug_binding and no admission_voucher.
    write_cfg_json(None, None);
    let loaded_cfg = HostdConfig::load_from_file(&cfg_path).expect("load initial hostd.json");
    let hostd = HostdServer::start(loaded_cfg, state, ShareCertResolver::new())
        .await
        .expect("start hostd");
    assert_eq!(hostd.active_pen_slug_binding(), None);
    assert_eq!(hostd.active_admission_voucher(), None);

    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Write valid matching (binding_a, voucher_a) and send real SIGHUP -> BOTH reload atomically!
    write_cfg_json(Some(&binding_a), Some(&voucher_a));
    let pid = read_pid_file(&pid_path).expect("read hostd.pid");
    assert!(
        std::process::Command::new("/bin/kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .expect("send SIGHUP")
            .success()
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while hostd.active_pen_slug_binding().as_ref() != Some(&binding_a)
            || hostd.active_admission_voucher().as_ref() != Some(&voucher_a)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("SIGHUP MUST reload both pen_slug_binding and admission_voucher atomically");

    // 3a. Mismatched pen_slug between binding_b ("pentwo") and voucher_a ("penone") MUST fail closed
    //     WITHOUT mutating EITHER live pen_slug_binding OR live admission_voucher!
    write_cfg_json(Some(&binding_b), Some(&voucher_a));
    assert!(
        hostd.reload_pen_admission().await.is_err(),
        "mismatched (pen_slug_binding, admission_voucher) pair MUST fail closed"
    );
    assert_eq!(hostd.active_pen_slug_binding().as_ref(), Some(&binding_a));
    assert_eq!(hostd.active_admission_voucher().as_ref(), Some(&voucher_a));

    // 3b. Structurally invalid voucher (bad version) paired with valid binding_b MUST fail closed
    //     WITHOUT mutating live state!
    let mut bad_voucher = voucher_b.clone();
    bad_voucher.version = "v99".to_owned();
    write_cfg_json(Some(&binding_b), Some(&bad_voucher));
    assert!(
        hostd.reload_pen_admission().await.is_err(),
        "structurally invalid admission_voucher MUST fail closed"
    );
    assert_eq!(hostd.active_pen_slug_binding().as_ref(), Some(&binding_a));
    assert_eq!(hostd.active_admission_voucher().as_ref(), Some(&voucher_a));

    // 3c. Voucher with wrong group_id paired with valid binding_b MUST fail closed!
    let mut wrong_gid_voucher = voucher_b.clone();
    wrong_gid_voucher.group_id = "ff".repeat(32);
    write_cfg_json(Some(&binding_b), Some(&wrong_gid_voucher));
    assert!(
        hostd.reload_pen_admission().await.is_err(),
        "admission_voucher with mismatched group_id MUST fail closed"
    );
    assert_eq!(hostd.active_pen_slug_binding().as_ref(), Some(&binding_a));
    assert_eq!(hostd.active_admission_voucher().as_ref(), Some(&voucher_a));

    // 3d. Forged pen_slug_binding paired with valid voucher_b MUST fail closed WITHOUT swapping voucher_b!
    let attacker_sk = Ed25519SecretKey::generate().unwrap();
    let forged_binding_b = sign_pen_slug_binding(&attacker_sk, group_id, 1, "pentwo").unwrap();
    write_cfg_json(Some(&forged_binding_b), Some(&voucher_b));
    assert!(
        hostd.reload_pen_admission().await.is_err(),
        "forged pen_slug_binding paired with valid voucher MUST fail closed atomically"
    );
    assert_eq!(hostd.active_pen_slug_binding().as_ref(), Some(&binding_a));
    assert_eq!(hostd.active_admission_voucher().as_ref(), Some(&voucher_a));

    // 4. Write valid matching (binding_b, voucher_b) and send SIGHUP -> BOTH swap atomically!
    write_cfg_json(Some(&binding_b), Some(&voucher_b));
    assert!(
        std::process::Command::new("/bin/kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .expect("send second SIGHUP")
            .success()
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while hostd.active_pen_slug_binding().as_ref() != Some(&binding_b)
            || hostd.active_admission_voucher().as_ref() != Some(&voucher_b)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("SIGHUP MUST atomically swap updated matching (binding_b, voucher_b) pair");

    cancel.cancel();
    run_task.await.unwrap().unwrap();
}
