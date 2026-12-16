//! Safe-Rust integration tests for `hogman-mobile`:
//! - Blind `CONNECT` PQ `ClientHello` SNI pinning (`rustls::server::Acceptor`)
//! - Fragmented PQ `ClientHello` + verbatim trailing / 0-RTT byte forwarding
//! - Rejections (SNI mismatch, missing SNI, non-443, non-CONNECT, multi-label,
//!   IP literal, reserved share, scope violation, >16 records, >16 KiB, timeout)
//! - End-to-end PQ TLS 1.3 tunnel over live `iroh` `ALPN_WEB` bi-stream
//! - Same-port foreground resume re-bind + fallback `requires_webview_recreate`
//! - Serialized Android pen switch (Pen A closed strictly before Pen B exposed)
//! - Root-Pen vs Sub-Pen quarantine + GMK zeroization + preserved identity/recovery pin

#![forbid(unsafe_code)]

use std::io::Write;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hogman_dag::{ALPN_WEB, Ed25519SecretKey, Gmk, GroupId, ShareLabel, SubPenId};
use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::ensure_crypto_provider;
use hogman_net::preamble::WebStreamPreamble;
use hogman_net::transport::{BoxFuture, PeerConnection, PenTransport};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use hogman_mobile::{
    BlindConnectProxy, BoxedUpstreamStream, MobileError, MobileEvent, MobileEventListener,
    MobileRuntime, MobileRuntimeConfig, ScopeProxyPolicy, ScopeStartConfig, ScopeUpstreamDialer,
    ShareRouteConfig,
};

const TEST_APEX: &str = "pens.example";

fn make_scope_config(
    pen_id: GroupId,
    pen_slug: &str,
    subpen: Option<(SubPenId, &str)>,
    routes: Vec<ShareRouteConfig>,
) -> ScopeStartConfig {
    let transport_sk = Ed25519SecretKey::generate().expect("generate transport key");
    let recovery_sk = Ed25519SecretKey::generate().expect("generate recovery key");
    let gmk = Gmk::generate().expect("generate gmk");
    ScopeStartConfig {
        scope_id: None,
        pen_id,
        pen_slug: pen_slug.to_owned(),
        subpen_id: subpen.map(|(id, _)| id),
        subpen_slug: subpen.map(|(_, s)| s.to_owned()),
        pen_apex: TEST_APEX.to_owned(),
        transport_secret_key_hex: hex::encode(transport_sk.as_bytes()),
        pk_recovery: recovery_sk.public_key(),
        gmk_hex: Some(hex::encode(gmk.as_bytes())),
        allowed_relay_urls: Vec::new(),
        relay_quic_port: None,
        preferred_port: 0,
        share_routes: routes,
        allow_relay_disabled: true,
    }
}

/// Generates a self-signed single-SAN leaf cert for `fqdn` using `rcgen` (`aws_lc_rs`, no `ring`).
fn generate_leaf_tls_configs(
    fqdn: &str,
) -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    ensure_crypto_provider();
    let certified = rcgen::generate_simple_self_signed(vec![fqdn.to_owned()])
        .expect("rcgen single-SAN cert");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("server TLS13")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server cert");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add root cert");
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("client TLS13")
        .with_root_certificates(roots)
        .with_no_client_auth();

    (Arc::new(server_cfg), Arc::new(client_cfg))
}

#[derive(Debug)]
struct LoopbackTcpDialer {
    target: SocketAddr,
    dials: Arc<AtomicUsize>,
}

impl ScopeUpstreamDialer for LoopbackTcpDialer {
    fn dial_share<'a>(
        &'a self,
        _fqdn: &'a str,
        _label: &'a ShareLabel,
    ) -> BoxFuture<'a, hogman_mobile::Result<BoxedUpstreamStream>> {
        Box::pin(async move {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let stream = TcpStream::connect(self.target)
                .await
                .map_err(|e| MobileError::Runtime(e.to_string()))?;
            Ok(Box::new(stream) as BoxedUpstreamStream)
        })
    }
}

/// Sends a `CONNECT` request and reads the HTTP status line + headers.
async fn send_connect(stream: &mut TcpStream, req: &str) -> String {
    stream.write_all(req.as_bytes()).await.expect("write connect");
    stream.flush().await.expect("flush connect");

    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut b).await.expect("read connect resp");
        if n == 0 {
            break;
        }
        buf.push(b[0]);
        if buf.len() > 4096 {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Captures the exact raw PQ `ClientHello` bytes emitted by `rustls` (`aws-lc-rs` + `prefer-post-quantum`).
fn capture_pq_client_hello(sni: &str, client_cfg: Arc<rustls::ClientConfig>) -> Vec<u8> {
    let server_name = ServerName::try_from(sni.to_owned()).expect("valid SNI");
    let mut conn =
        rustls::ClientConnection::new(client_cfg, server_name).expect("ClientConnection");
    let mut out = Vec::new();
    conn.write_tls(&mut out).expect("write ClientHello");
    assert!(
        out.len() > 1000,
        "expected post-quantum X25519MLKEM768 ClientHello > 1000 bytes, got {}",
        out.len()
    );
    out
}

/// Splits a single TLS Handshake record into `chunk_count` TLS Handshake records of `chunk_size` bytes.
fn fragment_tls_handshake_record(single_record: &[u8], max_fragment_len: usize) -> Vec<u8> {
    assert_eq!(single_record[0], 22, "expected TLS Handshake record");
    let ver = &single_record[1..3];
    let payload_len = u16::from_be_bytes([single_record[3], single_record[4]]) as usize;
    let payload = &single_record[5..5 + payload_len];
    let mut fragmented = Vec::with_capacity(single_record.len() + 64);
    for chunk in payload.chunks(max_fragment_len) {
        fragmented.push(22);
        fragmented.extend_from_slice(ver);
        fragmented.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        fragmented.extend_from_slice(chunk);
    }
    fragmented
}

#[tokio::test]
async fn blind_connect_pq_client_hello_passes_and_proxies_tls() {
    let fqdn = "app--home.pens.example";
    let (server_cfg, client_cfg) = generate_leaf_tls_configs(fqdn);
    let tls_acceptor = TlsAcceptor::from(server_cfg);

    // Mock HTTPS upstream echoing one line over PQ TLS 1.3.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    let server_task = tokio::spawn(async move {
        let (tcp, _) = upstream_listener.accept().await.expect("accept upstream");
        let mut tls = tls_acceptor.accept(tcp).await.expect("TLS accept");
        let mut req = [0u8; 64];
        let n = tls.read(&mut req).await.expect("read app data");
        assert_eq!(&req[..n], b"hello-pq-mobile");
        tls.write_all(b"ack-pq-mobile").await.expect("write app data");
        tls.shutdown().await.expect("shutdown tls");
    });

    let dials = Arc::new(AtomicUsize::new(0));
    let dialer = Arc::new(LoopbackTcpDialer {
        target: upstream_addr,
        dials: Arc::clone(&dials),
    });
    let policy = ScopeProxyPolicy::new("home", None, TEST_APEX).expect("valid policy");
    let proxy = BlindConnectProxy::bind(0, policy, dialer).expect("bind proxy");

    let mut tcp = TcpStream::connect(proxy.addr()).await.expect("connect proxy");
    let resp = send_connect(
        &mut tcp,
        &format!("CONNECT {fqdn}:443 HTTP/1.1\r\nHost: {fqdn}:443\r\n\r\n"),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "unexpected response: {resp:?}");

    let connector = TlsConnector::from(client_cfg);
    let server_name = ServerName::try_from(fqdn.to_owned()).expect("server name");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("PQ TLS handshake through blind CONNECT proxy");

    // Verify post-quantum key exchange (X25519MLKEM768) negotiated transparently!
    let kex_group = tls.get_ref().1.negotiated_key_exchange_group();
    assert_eq!(
        kex_group.map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "expected X25519MLKEM768 PQ key exchange through blind CONNECT proxy"
    );

    tls.write_all(b"hello-pq-mobile").await.expect("write");
    tls.flush().await.expect("flush");
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply).await.expect("read reply");
    assert_eq!(reply, b"ack-pq-mobile");
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    server_task.await.expect("server task");
    proxy.shutdown().await;
}

#[tokio::test]
async fn blind_connect_fragmented_pq_client_hello_preserves_verbatim_trailing_bytes() {
    let fqdn = "docs--devs--home.pens.example";
    let (_server_cfg, client_cfg) = generate_leaf_tls_configs(fqdn);
    let single_hello = capture_pq_client_hello(fqdn, client_cfg);
    // Fragment across 6 TLS records (well within <= 16 record limit) + trailing 0-RTT bytes.
    let fragmented = fragment_tls_handshake_record(&single_hello, 300);
    let trailing_0rtt = b"\x14\x03\x03\x00\x01\x01TRAILING_0RTT_BYTES_12345";
    let mut expected_wire = fragmented.clone();
    expected_wire.extend_from_slice(trailing_0rtt);

    let received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let received_clone = Arc::clone(&received);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let expected_len = expected_wire.len();
    let server_task = tokio::spawn(async move {
        let (mut tcp, _) = upstream_listener.accept().await.expect("accept");
        let mut buf = vec![0u8; expected_len];
        tcp.read_exact(&mut buf).await.expect("read verbatim bytes");
        *received_clone.lock().expect("lock") = buf;
    });

    let dials = Arc::new(AtomicUsize::new(0));
    let dialer = Arc::new(LoopbackTcpDialer {
        target: upstream_addr,
        dials: Arc::clone(&dials),
    });
    let policy =
        ScopeProxyPolicy::new("home", Some("devs".to_owned()), TEST_APEX).expect("subpen policy");
    let proxy = BlindConnectProxy::bind(0, policy, dialer).expect("bind proxy");

    let mut tcp = TcpStream::connect(proxy.addr()).await.expect("connect proxy");
    let resp = send_connect(
        &mut tcp,
        &format!("CONNECT {fqdn}:443 HTTP/1.1\r\nHost: {fqdn}:443\r\n\r\n"),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"));

    // Trickle fragmented records across multiple TCP writes, ending with trailing 0-RTT bytes.
    let mid = expected_wire.len() / 2;
    tcp.write_all(&expected_wire[..mid]).await.expect("write part 1");
    tcp.flush().await.expect("flush part 1");
    tokio::time::sleep(Duration::from_millis(15)).await;
    tcp.write_all(&expected_wire[mid..]).await.expect("write part 2");
    tcp.flush().await.expect("flush part 2");

    server_task.await.expect("server task");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(*received.lock().expect("lock"), expected_wire);

    proxy.shutdown().await;
}

#[tokio::test]
async fn blind_connect_rejects_sni_mismatch_non_443_multi_label_and_limits() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let dials = Arc::new(AtomicUsize::new(0));
    let dialer = Arc::new(LoopbackTcpDialer {
        target: upstream_addr,
        dials: Arc::clone(&dials),
    });

    let mut policy = ScopeProxyPolicy::new("home", None, TEST_APEX).expect("policy");
    policy.client_hello_timeout = Duration::from_millis(200);
    let proxy = BlindConnectProxy::bind(0, policy, dialer).expect("bind proxy");

    // 1. Non-CONNECT method -> 405
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(&mut s, "GET / HTTP/1.1\r\nHost: app--home.pens.example\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 405"), "expected 405, got {r:?}");

    // 2. Non-443 port -> 403
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT app--home.pens.example:8443 HTTP/1.1\r\nHost: app--home.pens.example:8443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 403"), "expected 403, got {r:?}");

    // 3. Multi-label host -> 403
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT sub.app--home.pens.example:443 HTTP/1.1\r\nHost: sub.app--home.pens.example:443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 403"), "expected 403, got {r:?}");

    // 4. IP literal -> 403
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(&mut s, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 403"), "expected 403, got {r:?}");

    // 5. Reserved share slug -> 403
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT admin--home.pens.example:443 HTTP/1.1\r\nHost: admin--home.pens.example:443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 403"), "expected 403, got {r:?}");

    // 6. Cross-pen & cross-Sub-Pen scope violations -> 403
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT app--otherpen.pens.example:443 HTTP/1.1\r\nHost: app--otherpen.pens.example:443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 403"), "expected 403, got {r:?}");

    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT app--devs--home.pens.example:443 HTTP/1.1\r\nHost: app--devs--home.pens.example:443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 403"), "expected 403, got {r:?}");

    // 7. CONNECT host != ClientHello SNI -> closed with ZERO upstream dials
    let (_, client_cfg) = generate_leaf_tls_configs("other--home.pens.example");
    let wrong_sni_hello = capture_pq_client_hello("other--home.pens.example", client_cfg);
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT app--home.pens.example:443 HTTP/1.1\r\nHost: app--home.pens.example:443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"));
    s.write_all(&wrong_sni_hello).await.expect("write wrong sni");
    let mut drain = [0u8; 16];
    let n = s.read(&mut drain).await.expect("read eof");
    assert_eq!(n, 0, "proxy must close immediately on SNI mismatch");

    // 8. > 16 TLS records -> rejected immediately
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT app--home.pens.example:443 HTTP/1.1\r\nHost: app--home.pens.example:443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"));
    let mut seventeen_records = Vec::new();
    for _ in 0..17 {
        // 1-byte handshake fragment record
        seventeen_records.extend_from_slice(&[22, 0x03, 0x01, 0x00, 0x01, 0x01]);
    }
    let _ = s.write_all(&seventeen_records).await;
    let mut drain = [0u8; 16];
    let n = s.read(&mut drain).await.unwrap_or(0);
    assert_eq!(n, 0, "proxy must reject >16 TLS records");

    // 9. > 16 KiB ClientHello -> rejected immediately
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT app--home.pens.example:443 HTTP/1.1\r\nHost: app--home.pens.example:443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"));
    // Header declaring 16,384-byte payload => 5 + 16384 = 16389 > 16384 limit.
    let _ = s.write_all(&[22, 0x03, 0x01, 0x40, 0x00]).await;
    let mut drain = [0u8; 16];
    let n = s.read(&mut drain).await.unwrap_or(0);
    assert_eq!(n, 0, "proxy must reject >16 KiB ClientHello");

    // 10. ClientHello timeout -> closed cleanly
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let r = send_connect(
        &mut s,
        "CONNECT app--home.pens.example:443 HTTP/1.1\r\nHost: app--home.pens.example:443\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"));
    let mut drain = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut drain))
        .await
        .expect("timeout should close connection")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // Every single rejected request must result in ZERO upstream dials.
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    proxy.shutdown().await;
}

#[tokio::test]
async fn end_to_end_iroh_alpn_web_pq_tls_and_quarantine_teardown() {
    ensure_crypto_provider();
    let pen_id = GroupId::generate().expect("group id");
    let fqdn = "app--home.pens.example";
    let (server_cfg, client_cfg) = generate_leaf_tls_configs(fqdn);
    let tls_acceptor = TlsAcceptor::from(server_cfg);

    // Spin up a local mock `hostd` ManagedPenEndpoint on loopback.
    let host_sk = Ed25519SecretKey::generate().expect("host sk");
    let mut host_ep_cfg = PenEndpointConfig::new(*pen_id.as_bytes(), *host_sk.as_bytes(), vec![]);
    host_ep_cfg.allow_relay_disabled = true;
    host_ep_cfg.alpns = vec![ALPN_WEB.to_vec()];
    host_ep_cfg.ca_mode = CaRootMode::System {
        extra_roots: Vec::new(),
        load_ssl_cert_file: false,
    };
    host_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().expect("loopback")];
    let host_ep = ManagedPenEndpoint::bind(host_ep_cfg).await.expect("bind host ep");
    let host_addr = host_ep.local_addr();

    let host_ep_clone = Arc::clone(&host_ep);
    let host_task = tokio::spawn(async move {
        let conn = host_ep_clone
            .accept()
            .await
            .expect("incoming")
            .expect("accept conn");
        assert_eq!(conn.alpn(), ALPN_WEB);
        let (send, mut recv) = conn.accept_bi().await.expect("accept bi");
        let preamble = WebStreamPreamble::read_from(&mut recv)
            .await
            .expect("hostd must receive canonical ALPN_WEB WebStreamPreamble");
        assert_eq!(preamble.target_fqdn, fqdn);
        assert!(preamble.gossip_entries_cbor.is_empty());
        let io = tokio::io::join(recv, send);
        let mut tls = tls_acceptor.accept(io).await.expect("TLS accept over iroh");
        let mut buf = [0u8; 32];
        let n = tls.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"ping-over-iroh");
        tls.write_all(b"pong-over-iroh").await.expect("write");
        tls.flush().await.expect("flush");
        tls.shutdown().await.expect("TLS close_notify shutdown");
        // Keep the QUIC connection alive until the client finishes reading close_notify.
        let mut eof = [0u8; 1];
        let _ = tls.read(&mut eof).await;
        conn
    });

    let runtime = MobileRuntime::new(MobileRuntimeConfig { worker_threads: 2 }).expect("runtime");
    let route = ShareRouteConfig {
        share_slug: "app".to_owned(),
        host_peer_id_hex: hex::encode(host_addr.peer_id),
        relay_urls: vec![],
        direct_addrs: host_addr.direct_addrs.clone(),
    };
    let scope_cfg = make_scope_config(pen_id, "home", None, vec![route]);
    let expected_pk_recovery = scope_cfg.pk_recovery;
    let (scope_id, port) = runtime.start_scope_async(scope_cfg).await.expect("start scope");

    let mut tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect loopback proxy");
    let resp = send_connect(
        &mut tcp,
        &format!("CONNECT {fqdn}:443 HTTP/1.1\r\nHost: {fqdn}:443\r\n\r\n"),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"));

    let connector = TlsConnector::from(client_cfg);
    let mut tls = connector
        .connect(ServerName::try_from(fqdn.to_owned()).expect("sni"), tcp)
        .await
        .expect("PQ TLS over iroh ALPN_WEB");
    tls.write_all(b"ping-over-iroh").await.expect("write");
    tls.flush().await.expect("flush");
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply).await.expect("read reply");
    assert_eq!(reply, b"pong-over-iroh");
    let _ = tls.shutdown().await;
    drop(tls);

    let _host_conn = host_task.await.expect("host task");

    // Now quarantine the scope and verify loopback closed, GMK zeroized, identity + pk_recovery preserved.
    let report = runtime
        .on_revoked_async(&scope_id, "remote-kick")
        .await
        .expect("quarantine");
    assert!(report.gmk_zeroized);
    assert!(report.identity_preserved);
    assert_eq!(report.pk_recovery, expected_pk_recovery);

    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "loopback port must be closed immediately after quarantine"
    );
    let preserved = runtime
        .preserved_identity(&pen_id)
        .expect("identity must remain preserved after quarantine");
    assert!(preserved.pen_quarantined);
    assert!(!preserved.has_gmk_in_memory);
    assert!(!preserved.endpoint_active);
    assert_eq!(preserved.pk_recovery, expected_pk_recovery);

    runtime.shutdown_async().await.expect("shutdown");
    host_ep.shutdown().await;
}

#[derive(Debug, Default)]
struct RecordingEvents {
    events: Mutex<Vec<MobileEvent>>,
    port_a_closed_before_pen_b: Mutex<Option<bool>>,
    watched_port_a: Mutex<Option<u16>>,
}

impl MobileEventListener for RecordingEvents {
    fn on_event(&self, event: &MobileEvent) {
        if let MobileEvent::ScopeStopped { scope_id, port, .. } = event
            && scope_id == "pena"
        {
            let watched = *self.watched_port_a.lock().expect("lock");
            if watched == Some(*port) {
                // Probe synchronously inside ScopeStopped (fires strictly before Pen B starts):
                // connecting to Pen A's port MUST already fail with ConnectionRefused.
                let closed = std::net::TcpStream::connect(("127.0.0.1", *port)).is_err();
                *self.port_a_closed_before_pen_b.lock().expect("lock") = Some(closed);
            }
        }
        self.events.lock().expect("lock").push(event.clone());
    }
}

#[tokio::test]
async fn android_serialized_pen_switch_closes_pen_a_before_exposing_pen_b() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("runtime");
    let recorder = Arc::new(RecordingEvents::default());
    runtime.register_event_listener(Some(Arc::clone(&recorder) as Arc<dyn MobileEventListener>));

    let pen_a = GroupId::generate().expect("pen a");
    let pen_b = GroupId::generate().expect("pen b");

    let cfg_a = make_scope_config(pen_a, "pena", None, vec![]);
    let (id_a, port_a) = runtime.start_scope_async(cfg_a).await.expect("start pen a");
    assert_eq!(id_a, "pena");
    *recorder.watched_port_a.lock().expect("lock") = Some(port_a);

    // Confirm Pen A port is open before switching.
    let probe_a = TcpStream::connect(("127.0.0.1", port_a))
        .await
        .expect("pen a reachable");
    drop(probe_a);

    // Invalid target config must NOT tear down Pen A (fail-closed pre-validation).
    let mut bad_cfg_b = make_scope_config(pen_b, "penb", None, vec![]);
    bad_cfg_b.pen_slug = "x".to_owned(); // too short (<3)
    assert!(
        runtime
            .switch_active_pen_with_dialer_async(Some("pena"), bad_cfg_b, None)
            .await
            .is_err()
    );
    assert!(
        TcpStream::connect(("127.0.0.1", port_a)).await.is_ok(),
        "Pen A must remain alive if Pen B config fails pre-validation"
    );

    // Valid serialized switch Pen A -> Pen B.
    let cfg_b = make_scope_config(pen_b, "penb", None, vec![]);
    let switched = runtime
        .switch_active_pen_with_dialer_async(Some("pena"), cfg_b, None)
        .await
        .expect("switch active pen");

    assert_eq!(switched.stopped_scopes, vec![("pena".to_owned(), port_a)]);
    assert_eq!(switched.active_scope_id, "penb");
    assert_ne!(switched.active_port, 0);

    // Verify Pen A's port was already closed BEFORE Pen B was started/exposed!
    assert_eq!(
        *recorder.port_a_closed_before_pen_b.lock().expect("lock"),
        Some(true),
        "Pen A loopback port must be closed before Pen B starts"
    );
    assert!(TcpStream::connect(("127.0.0.1", port_a)).await.is_err());
    assert!(TcpStream::connect(("127.0.0.1", switched.active_port)).await.is_ok());

    // Pen A endpoint deactivated and Pen A GMK zeroized; only Pen B endpoint active.
    assert!(runtime.endpoint_manager().get_active(pen_a.as_bytes()).is_none());
    assert!(
        !runtime
            .preserved_identity(&pen_a)
            .expect("pen a preserved identity")
            .has_gmk_in_memory,
        "Pen A GMK must be zeroized when switching away to Pen B"
    );
    assert!(runtime.endpoint_manager().get_active(pen_b.as_bytes()).is_some());

    // Verify strict event ordering: ScopeStopped("pena") precedes ScopeStarted("penb") precedes PenSwitched.
    let events = recorder.events.lock().expect("lock").clone();
    let idx_stop = events
        .iter()
        .position(|e| matches!(e, MobileEvent::ScopeStopped { scope_id, .. } if scope_id == "pena"))
        .expect("ScopeStopped(pena)");
    let idx_start_b = events
        .iter()
        .position(|e| matches!(e, MobileEvent::ScopeStarted { scope_id, .. } if scope_id == "penb"))
        .expect("ScopeStarted(penb)");
    let idx_switched = events
        .iter()
        .position(|e| matches!(e, MobileEvent::PenSwitched { active_scope_id, .. } if active_scope_id == "penb"))
        .expect("PenSwitched(penb)");
    assert!(idx_stop < idx_start_b && idx_start_b < idx_switched);

    runtime.shutdown_async().await.expect("shutdown");
}

#[tokio::test]
async fn foreground_resume_rebinds_same_port_and_falls_back_when_claimed() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("runtime");
    let pen_id = GroupId::generate().expect("pen id");
    let cfg = make_scope_config(pen_id, "alpha", None, vec![]);
    let (scope_id, orig_port) = runtime.start_scope_async(cfg).await.expect("start scope");

    // Case 1: Normal foreground resume reclaims exact same port.
    let report1 = runtime.on_foreground_async().await.expect("foreground 1");
    assert!(!report1.any_webview_recreate_required);
    assert_eq!(report1.network_change_notified_pens, 1);
    assert_eq!(report1.scopes.len(), 1);
    assert_eq!(report1.scopes[0].previous_port, orig_port);
    assert_eq!(report1.scopes[0].current_port, orig_port);
    assert!(report1.scopes[0].rebound_same_port);
    assert!(!report1.scopes[0].requires_webview_recreate);
    assert!(TcpStream::connect(("127.0.0.1", orig_port)).await.is_ok());

    // Case 2: Background suspends socket and another process claims `orig_port`.
    let suspended = runtime.on_background_async().await.expect("background");
    assert_eq!(suspended, 1);
    let rival = StdTcpListener::bind(("127.0.0.1", orig_port)).expect("rival binds old port");

    let report2 = runtime.on_foreground_async().await.expect("foreground 2");
    assert!(report2.any_webview_recreate_required);
    assert_eq!(report2.scopes.len(), 1);
    assert_eq!(report2.scopes[0].previous_port, orig_port);
    assert_ne!(report2.scopes[0].current_port, orig_port);
    assert!(!report2.scopes[0].rebound_same_port);
    assert!(report2.scopes[0].requires_webview_recreate);

    let new_port = runtime.get_scope_port(&scope_id).expect("updated port");
    assert_eq!(new_port, report2.scopes[0].current_port);
    assert!(TcpStream::connect(("127.0.0.1", new_port)).await.is_ok());

    drop(rival);
    runtime.shutdown_async().await.expect("shutdown");
}

#[tokio::test]
async fn subpen_kick_vs_root_pen_kick_isolation_and_identity_preservation() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("runtime");
    let pen_id = GroupId::generate().expect("pen id");
    let subpen_id = SubPenId::generate().expect("subpen id");

    let root_cfg = make_scope_config(pen_id, "family", None, vec![]);
    let pk_recovery = root_cfg.pk_recovery;
    let transport_hex = root_cfg.transport_secret_key_hex.clone();

    let mut sub_cfg = make_scope_config(pen_id, "family", Some((subpen_id, "kids")), vec![]);
    sub_cfg.transport_secret_key_hex = transport_hex;
    sub_cfg.pk_recovery = pk_recovery;

    let (root_id, root_port) = runtime.start_scope_async(root_cfg).await.expect("start root");
    let (sub_id, sub_port) = runtime.start_scope_async(sub_cfg).await.expect("start subpen");
    assert_eq!(root_id, "family");
    assert_eq!(sub_id, "family/kids");
    assert_ne!(root_port, sub_port);

    // Both scopes MUST share ONE lazy per-pen iroh::Endpoint.
    assert_eq!(runtime.endpoint_manager().active_pen_ids().len(), 1);

    // 1. Sub-Pen kick quarantines ONLY the Sub-Pen; root pen + shared endpoint remain active.
    let sub_report = runtime
        .on_revoked_async(&sub_id, "subpen-removed")
        .await
        .expect("subpen revoke");
    assert_eq!(sub_report.quarantined_scopes, vec!["family/kids".to_owned()]);
    assert!(sub_report.gmk_zeroized);
    assert!(sub_report.identity_preserved);
    assert!(TcpStream::connect(("127.0.0.1", sub_port)).await.is_err());
    assert!(TcpStream::connect(("127.0.0.1", root_port)).await.is_ok());
    assert_eq!(runtime.endpoint_manager().active_pen_ids().len(), 1);

    // 2. Root-Pen kick tears down root scope + shared endpoint, zeros pen GMK, preserves identity.
    let root_report = runtime
        .on_revoked_async(&root_id, "device-revoked")
        .await
        .expect("root revoke");
    assert!(root_report.gmk_zeroized);
    assert!(root_report.identity_preserved);
    assert_eq!(root_report.pk_recovery, pk_recovery);
    assert!(TcpStream::connect(("127.0.0.1", root_port)).await.is_err());
    assert!(runtime.endpoint_manager().active_pen_ids().is_empty());

    let preserved = runtime.preserved_identity(&pen_id).expect("preserved");
    assert!(preserved.pen_quarantined);
    assert!(!preserved.has_gmk_in_memory);
    assert_eq!(preserved.pk_recovery, pk_recovery);

    // Re-starting while quarantined fails closed.
    let retry_cfg = make_scope_config(pen_id, "family", None, vec![]);
    let err = runtime
        .start_scope_async(retry_cfg)
        .await
        .expect_err("quarantined pen must fail closed");
    assert!(matches!(err, MobileError::Quarantined(_)));

    // Only explicit user deletion removes the preserved identity keypair & pk_recovery pin.
    assert!(runtime.delete_pen_identity_async(pen_id).await.expect("delete"));
    assert!(runtime.preserved_identity(&pen_id).is_none());
    runtime.shutdown_async().await.expect("shutdown");
}

#[test]
fn invalid_runtime_worker_bounds_fail_closed() {
    assert!(MobileRuntime::new(MobileRuntimeConfig { worker_threads: 0 }).is_err());
    assert!(MobileRuntime::new(MobileRuntimeConfig { worker_threads: 1 }).is_err());
    assert!(MobileRuntime::new(MobileRuntimeConfig { worker_threads: 5 }).is_err());
    assert!(MobileRuntime::new(MobileRuntimeConfig { worker_threads: 2 }).is_ok());
    assert!(MobileRuntime::new(MobileRuntimeConfig { worker_threads: 4 }).is_ok());
}

#[test]
fn scope_start_config_debug_redacts_secrets() {
    let pen_id = GroupId::generate().expect("group id");
    let cfg = make_scope_config(pen_id, "secretpen", None, vec![]);
    let mut rendered = Vec::new();
    write!(&mut rendered, "{cfg:?}").expect("debug write");
    let text = String::from_utf8(rendered).expect("utf8");
    assert!(text.contains("<redacted>"));
    assert!(!text.contains(&cfg.transport_secret_key_hex));
    assert!(!text.contains(cfg.gmk_hex.as_deref().unwrap()));
}

#[tokio::test]
async fn blind_connect_rejects_missing_sni_client_hello() {
    let fqdn = "app--home.pens.example";
    let (_server_cfg, base_client_cfg) = generate_leaf_tls_configs(fqdn);
    let mut no_sni_cfg = (*base_client_cfg).clone();
    no_sni_cfg.enable_sni = false;
    let no_sni_hello = capture_pq_client_hello(fqdn, Arc::new(no_sni_cfg));

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let dials = Arc::new(AtomicUsize::new(0));
    let dialer = Arc::new(LoopbackTcpDialer {
        target: upstream_addr,
        dials: Arc::clone(&dials),
    });
    let policy = ScopeProxyPolicy::new("home", None, TEST_APEX).expect("policy");
    let proxy = BlindConnectProxy::bind(0, policy, dialer).expect("bind proxy");

    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let resp = send_connect(
        &mut s,
        &format!("CONNECT {fqdn}:443 HTTP/1.1\r\nHost: {fqdn}:443\r\n\r\n"),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"));
    s.write_all(&no_sni_hello).await.expect("write no-sni hello");
    let mut drain = [0u8; 16];
    let n = s.read(&mut drain).await.unwrap_or(0);
    assert_eq!(n, 0, "ClientHello without SNI must be rejected immediately");
    assert_eq!(dials.load(Ordering::SeqCst), 0);

    proxy.shutdown().await;
}

#[tokio::test]
async fn quarantine_immediately_severs_active_streaming_tunnel() {
    let fqdn = "stream--home.pens.example";
    let (server_cfg, client_cfg) = generate_leaf_tls_configs(fqdn);
    let tls_acceptor = TlsAcceptor::from(server_cfg);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let _server_task = tokio::spawn(async move {
        let (tcp, _) = upstream_listener.accept().await.expect("accept");
        let mut tls = tls_acceptor.accept(tcp).await.expect("tls accept");
        // Hold stream open indefinitely (simulating an active wss:// WebSocket) until client/proxy severs it.
        let mut buf = [0u8; 32];
        let _ = tls.read(&mut buf).await;
    });

    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("runtime");
    let pen_id = GroupId::generate().expect("pen id");
    let cfg = make_scope_config(pen_id, "home", None, vec![]);
    let dialer = Arc::new(LoopbackTcpDialer {
        target: upstream_addr,
        dials: Arc::new(AtomicUsize::new(0)),
    });
    let (scope_id, port) = runtime
        .start_scope_with_dialer_async(cfg, dialer)
        .await
        .expect("start scope");

    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
    let resp = send_connect(
        &mut tcp,
        &format!("CONNECT {fqdn}:443 HTTP/1.1\r\nHost: {fqdn}:443\r\n\r\n"),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"));

    let connector = TlsConnector::from(client_cfg);
    let mut tls = connector
        .connect(ServerName::try_from(fqdn.to_owned()).expect("sni"), tcp)
        .await
        .expect("handshake");

    // Quarantine while the TLS stream is actively open and idle.
    runtime
        .on_revoked_async(&scope_id, "active-tunnel-kick")
        .await
        .expect("quarantine");

    // The active tunnel must be severed promptly (not hanging until remote timeout).
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf))
        .await
        .expect("active tunnel must sever promptly on quarantine");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF or closed error after quarantine, got {read_res:?}"
    );

    runtime.shutdown_async().await.expect("shutdown");
}

#[tokio::test]
async fn relay_policy_fails_closed_without_allowed_relays_and_pins_custom_relay() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("runtime");
    let pen_id = GroupId::generate().expect("pen id");

    // Default `allow_relay_disabled = false` with empty relays must fail closed (zero public n0 fallback).
    let mut no_relay_cfg = make_scope_config(pen_id, "pinned", None, vec![]);
    no_relay_cfg.allow_relay_disabled = false;
    no_relay_cfg.allowed_relay_urls.clear();
    let err = runtime
        .start_scope_async(no_relay_cfg)
        .await
        .expect_err("empty allowed_relay_urls must fail closed");
    assert!(matches!(err, MobileError::InvalidArgument(_)));

    // Explicit custom relay URL binds cleanly and exposes ONLY that pinned relay (zero n0 URLs).
    let mut pinned_cfg = make_scope_config(pen_id, "pinned", None, vec![]);
    pinned_cfg.allow_relay_disabled = false;
    pinned_cfg.allowed_relay_urls = vec!["https://relay-1.example.invalid".to_owned()];
    let (scope_id, port) = runtime
        .start_scope_async(pinned_cfg)
        .await
        .expect("start pinned scope");
    assert_ne!(port, 0);

    let ep = runtime
        .endpoint_manager()
        .get_active(pen_id.as_bytes())
        .expect("active endpoint");
    let relays: Vec<String> = ep
        .allowed_relay_urls()
        .into_iter()
        .map(|u| u.to_string())
        .collect();
    assert_eq!(relays, vec!["https://relay-1.example.invalid/"]);
    assert!(relays.iter().all(|u| !u.contains("iroh.network") && !u.contains("n0.computer")));

    runtime.stop_scope_async(&scope_id).await.expect("stop");
    runtime.shutdown_async().await.expect("shutdown");
}

#[tokio::test]
async fn stop_scope_zeroizes_pen_gmk_when_last_scope_stops() {
    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("runtime");
    let pen_id = GroupId::generate().expect("pen id");
    let subpen_id = SubPenId::generate().expect("subpen id");

    let root_cfg = make_scope_config(pen_id, "family", None, vec![]);
    let transport_hex = root_cfg.transport_secret_key_hex.clone();
    let pk_recovery = root_cfg.pk_recovery;
    let mut sub_cfg = make_scope_config(pen_id, "family", Some((subpen_id, "kids")), vec![]);
    sub_cfg.transport_secret_key_hex = transport_hex;
    sub_cfg.pk_recovery = pk_recovery;

    let (root_id, _) = runtime.start_scope_async(root_cfg).await.expect("start root");
    let (sub_id, _) = runtime.start_scope_async(sub_cfg).await.expect("start sub");

    assert!(runtime.preserved_identity(&pen_id).unwrap().has_gmk_in_memory);

    // Stopping one scope while another remains active keeps the pen endpoint & GMK live.
    runtime.stop_scope_async(&sub_id).await.expect("stop sub");
    let mid = runtime.preserved_identity(&pen_id).unwrap();
    assert!(mid.has_gmk_in_memory);
    assert!(mid.endpoint_active);

    // Stopping the last active scope MUST zeroize PenState.gmk and deactivate the endpoint.
    runtime.stop_scope_async(&root_id).await.expect("stop root");
    let after = runtime.preserved_identity(&pen_id).unwrap();
    assert!(
        !after.has_gmk_in_memory,
        "PenState.gmk must be zeroized when active_scopes becomes empty"
    );
    assert!(!after.endpoint_active);

    runtime.shutdown_async().await.expect("shutdown");
}

#[tokio::test]
async fn concurrent_background_and_foreground_transitions_never_leave_inconsistent_sockets() {
    let runtime = Arc::new(MobileRuntime::new(MobileRuntimeConfig::default()).expect("runtime"));
    let pen_id = GroupId::generate().expect("pen id");
    let cfg = make_scope_config(pen_id, "racepen", None, vec![]);
    let (scope_id, _) = runtime.start_scope_async(cfg).await.expect("start scope");

    // Race background and foreground concurrently across multiple iterations.
    for _ in 0..8 {
        let rt1 = Arc::clone(&runtime);
        let rt2 = Arc::clone(&runtime);
        let (bg_res, fg_res) = tokio::join!(rt1.on_background_async(), rt2.on_foreground_async());
        bg_res.expect("background");
        fg_res.expect("foreground");

        // After the serialized transitions complete, `backgrounded` MUST strictly agree
        // with actual loopback listener state (never a live bound socket while backgrounded).
        let snap = runtime.snapshot();
        let sc = snap
            .scopes
            .iter()
            .find(|s| s.scope_id == scope_id)
            .expect("scope present");
        if runtime.is_backgrounded() {
            assert!(
                !sc.listener_running,
                "loopback proxy must never remain bound when backgrounded"
            );
            assert!(TcpStream::connect(("127.0.0.1", sc.bound_port)).await.is_err());
        } else {
            assert!(
                sc.listener_running,
                "loopback proxy must be running when foregrounded"
            );
            assert!(TcpStream::connect(("127.0.0.1", sc.bound_port)).await.is_ok());
        }
    }

    runtime.shutdown_async().await.expect("shutdown");
}

#[tokio::test]
async fn iroh_dialer_evicts_stale_conn_and_does_not_block_other_hosts_during_connect() {
    ensure_crypto_provider();
    let pen_id = GroupId::generate().expect("pen id");
    let fqdn_ok = "good--home.pens.example";
    let fqdn_bad = "dead--home.pens.example";
    let (server_cfg, client_cfg) = generate_leaf_tls_configs(fqdn_ok);
    let tls_acceptor = TlsAcceptor::from(server_cfg);

    // Healthy mock hostd that accepts 2 sequential connections: closes connection 1 after
    // serving one request (forcing stale cached connection eviction), then serves connection 2.
    let host_sk = Ed25519SecretKey::generate().expect("host sk");
    let mut host_ep_cfg = PenEndpointConfig::new(*pen_id.as_bytes(), *host_sk.as_bytes(), vec![]);
    host_ep_cfg.allow_relay_disabled = true;
    host_ep_cfg.alpns = vec![ALPN_WEB.to_vec()];
    host_ep_cfg.ca_mode = CaRootMode::System {
        extra_roots: Vec::new(),
        load_ssl_cert_file: false,
    };
    host_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().expect("loopback")];
    let host_ep = ManagedPenEndpoint::bind(host_ep_cfg).await.expect("bind host ep");
    let host_addr = host_ep.local_addr();

    let host_ep_clone = Arc::clone(&host_ep);
    let host_task = tokio::spawn(async move {
        for expected_msg in [b"req-1".as_slice(), b"req-2".as_slice()] {
            let conn = host_ep_clone
                .accept()
                .await
                .expect("incoming")
                .expect("accept conn");
            let (send, mut recv) = conn.accept_bi().await.expect("accept bi");
            let preamble = WebStreamPreamble::read_from(&mut recv)
                .await
                .expect("read preamble");
            assert_eq!(preamble.target_fqdn, fqdn_ok);
            let io = tokio::io::join(recv, send);
            let mut tls = tls_acceptor.accept(io).await.expect("tls accept");
            let mut buf = [0u8; 16];
            let n = tls.read(&mut buf).await.expect("read");
            assert_eq!(&buf[..n], expected_msg);
            tls.write_all(b"ok").await.expect("write");
            tls.flush().await.expect("flush");
            let _ = tls.shutdown().await;
            let mut eof = [0u8; 1];
            let _ = tls.read(&mut eof).await;
            // Explicitly close this QUIC connection so the mobile dialer must evict and reconnect.
            conn.close(0, b"rotate");
        }
    });

    // Unreachable peer route (unused UDP port on loopback, no peer listening -> connect hangs until timeout).
    let blackhole_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind blackhole udp");
    let blackhole_addr = blackhole_udp.local_addr().expect("blackhole addr");
    let dead_sk = Ed25519SecretKey::generate().expect("dead sk");

    let routes = vec![
        ShareRouteConfig {
            share_slug: "good".to_owned(),
            host_peer_id_hex: hex::encode(host_addr.peer_id),
            relay_urls: vec![],
            direct_addrs: host_addr.direct_addrs.clone(),
        },
        ShareRouteConfig {
            share_slug: "dead".to_owned(),
            host_peer_id_hex: hex::encode(dead_sk.public_key().as_bytes()),
            relay_urls: vec![],
            direct_addrs: vec![blackhole_addr],
        },
    ];

    let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("runtime");
    let cfg = make_scope_config(pen_id, "home", None, routes);
    let (_scope_id, port) = runtime.start_scope_async(cfg).await.expect("start scope");

    // 1. Start a slow/hanging dial to the unreachable peer in the background.
    let (_, bad_client_cfg) = generate_leaf_tls_configs(fqdn_bad);
    let dead_hello = capture_pq_client_hello(fqdn_bad, bad_client_cfg);
    let slow_dial_task = tokio::spawn(async move {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
        let r = send_connect(
            &mut s,
            &format!("CONNECT {fqdn_bad}:443 HTTP/1.1\r\nHost: {fqdn_bad}:443\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200"));
        let _ = s.write_all(&dead_hello).await;
        let _ = s.flush().await;
        let mut drain = [0u8; 8];
        let _ = s.read(&mut drain).await;
    });

    // Give the slow peer dial a moment to enter `ep.connect(...)`.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 2. Dialing the healthy peer MUST succeed immediately (well under the 10s timeout),
    // proving `IrohScopeDialer` drops `self.conns` before `ep.connect(...)`.
    let connector = TlsConnector::from(client_cfg);
    for msg in [b"req-1".as_slice(), b"req-2".as_slice()] {
        let res = tokio::time::timeout(Duration::from_secs(4), async {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
            let r = send_connect(
                &mut tcp,
                &format!("CONNECT {fqdn_ok}:443 HTTP/1.1\r\nHost: {fqdn_ok}:443\r\n\r\n"),
            )
            .await;
            assert!(r.starts_with("HTTP/1.1 200"));
            let mut tls = connector
                .connect(ServerName::try_from(fqdn_ok.to_owned()).unwrap(), tcp)
                .await
                .expect("tls connect");
            tls.write_all(msg).await.expect("write");
            tls.flush().await.expect("flush");
            let mut reply = Vec::new();
            tls.read_to_end(&mut reply).await.expect("read");
            assert_eq!(reply, b"ok");
            let _ = tls.shutdown().await;
        })
        .await;
        assert!(
            res.is_ok(),
            "healthy peer dial must not be blocked by hanging peer or stale conn"
        );
        // Brief pause after req-1 so the host's conn.close() propagates before req-2.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    host_task.await.expect("host task");
    slow_dial_task.abort();
    drop(blackhole_udp);
    runtime.shutdown_async().await.expect("shutdown");
    host_ep.shutdown().await;
}
