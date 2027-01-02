//! Gate 3 loopback integration tests for `hogman-cli`:
//! - Blind `CONNECT` proxy: real PQ TLS + fragmented multi-record 2.4 KiB PQ `ClientHello`
//!   SNI pinning, trailing / TLS 1.3 0-RTT raw byte preservation, SNI mismatch reject,
//!   >16 KiB / >16 records / non-443 / multi-label / wrong pen / plain `GET` reject
//! - Read-only Native Messaging host (`u32 LE` framing + `0600` Unix socket ownership +
//!   mutation rejection + insecure-mode/symlink rejection)
//! - Static 1-line PAC exact-suffix routing
//! - Direct-only `StreamUdpTunnel` TCP + 1300 B fragmented UDP over loopback `ALPN_STREAM` endpoints

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
#[cfg(unix)]
use tokio_util::sync::CancellationToken;

use hogman_desktop_platform::pac::{
    FAIL_CLOSED_PAC_PROXY, PacPenEntry, evaluate_pac_route, generate_static_pac,
};
use hogman_daemon::blind_proxy::{
    BlindConnectProxy, BlindProxyConfig, BlindProxyError, BoxedPenTunnelStream, DialFuture,
    PenTunnelDialer,
};
use hogman_daemon::stream_forward::{
    DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, StreamUdpTunnel, StreamUdpTunnelConfig,
};
#[cfg(unix)]
use hogman_daemon::native_host::{
    NativeErrorResponse, NativeHostSnapshot, NativePenEntry, read_native_frame,
    run_native_host_loop, write_native_frame,
};
use hogman_dag::names::ShareLabel;
use hogman_dag::{ALPN_STREAM, StreamProto};
use hogman_net::direct::DIRECT_BARRIER_TIMEOUT;
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::stream::{
    StreamBindAck, StreamBindMode, StreamBindPreamble, UdpFragmenter, UdpReassembler,
    enforce_stream_direct_only, server_stream_transport_config,
};

/// Builds a synthetic TLS 1.3 `ClientHello` handshake payload >= `min_handshake_len` bytes
/// (simulating a >= 2.4 KiB post-quantum `ClientHello` with SNI = `sni` and a valid TLS
/// padding extension `0x0015`) that `rustls::server::Acceptor` parses cleanly.
fn build_large_pq_client_hello_handshake(sni: &str, min_handshake_len: usize) -> Vec<u8> {
    let mut extensions = Vec::new();

    // 1. server_name (0x0000)
    let sni_bytes = sni.as_bytes();
    let list_len = 1 + 2 + sni_bytes.len();
    let ext_len = 2 + list_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(list_len as u16).to_be_bytes());
    extensions.push(0x00); // host_name
    extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    // 2. supported_versions (0x002b): TLS 1.3 (0x0304)
    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.push(2);
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());

    // 3. supported_groups (0x000a): X25519MLKEM768 (0x11ec) + X25519 (0x001d)
    extensions.extend_from_slice(&0x000au16.to_be_bytes());
    extensions.extend_from_slice(&6u16.to_be_bytes());
    extensions.extend_from_slice(&4u16.to_be_bytes());
    extensions.extend_from_slice(&0x11ecu16.to_be_bytes());
    extensions.extend_from_slice(&0x001du16.to_be_bytes());

    // 4. signature_algorithms (0x000d): ed25519 (0x0807), ecdsa_secp256r1_sha256 (0x0403)
    extensions.extend_from_slice(&0x000du16.to_be_bytes());
    extensions.extend_from_slice(&6u16.to_be_bytes());
    extensions.extend_from_slice(&4u16.to_be_bytes());
    extensions.extend_from_slice(&0x0807u16.to_be_bytes());
    extensions.extend_from_slice(&0x0403u16.to_be_bytes());

    // 5. key_share (0x0033): X25519MLKEM768 (1216-byte key share) + X25519 (32-byte key share)
    let mlkem_share = vec![0x42u8; 1216];
    let x25519_share = vec![0x24u8; 32];
    let key_share_entries_len = (2 + 2 + mlkem_share.len()) + (2 + 2 + x25519_share.len());
    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&((2 + key_share_entries_len) as u16).to_be_bytes());
    extensions.extend_from_slice(&(key_share_entries_len as u16).to_be_bytes());
    extensions.extend_from_slice(&0x11ecu16.to_be_bytes());
    extensions.extend_from_slice(&(mlkem_share.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&mlkem_share);
    extensions.extend_from_slice(&0x001du16.to_be_bytes());
    extensions.extend_from_slice(&(x25519_share.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&x25519_share);

    // 6. padding extension (0x0015) to guarantee total handshake message >= min_handshake_len (e.g. 2400 B)
    let base_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensions.len();
    let base_handshake_len = 4 + base_body_len;
    if base_handshake_len + 4 < min_handshake_len {
        let pad_len = min_handshake_len - (base_handshake_len + 4);
        extensions.extend_from_slice(&0x0015u16.to_be_bytes());
        extensions.extend_from_slice(&(pad_len as u16).to_be_bytes());
        extensions.resize(extensions.len() + pad_len, 0x00);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version = TLS 1.2
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(0x00); // legacy_session_id len = 0
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len = 2
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // compression_methods len = 1
    body.push(0x00); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // HandshakeType::ClientHello
    let len_be = (body.len() as u32).to_be_bytes();
    hs.extend_from_slice(&len_be[1..4]); // 24-bit length
    hs.extend_from_slice(&body);
    hs
}

/// Splits a raw TLS Handshake message into multiple TLS Handshake (`0x16`) records of at most `chunk_size` bytes.
fn wrap_into_fragmented_tls_records(handshake_msg: &[u8], chunk_size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in handshake_msg.chunks(chunk_size) {
        out.push(0x16); // Handshake
        out.extend_from_slice(&[0x03, 0x01]); // legacy record version TLS 1.0
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Sends a raw HTTP request on `stream` and reads the HTTP response head (`\r\n\r\n`).
async fn send_raw_http_and_read_head(stream: &mut TcpStream, req: &[u8]) -> String {
    stream.write_all(req).await.expect("write raw http");
    stream.flush().await.expect("flush raw http");
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.expect("read http head");
        assert!(n > 0, "unexpected EOF before HTTP response head");
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

/// Sends a full HTTP/1.1 request and reads the entire response (works cleanly with Connection: close).
async fn raw_http_exchange(addr: SocketAddr, req: &[u8]) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(req).await?;
    stream.flush().await?;
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                resp.extend_from_slice(&buf[..n]);
                // If we already have headers + Content-Length body, stop early without waiting for keep-alive close.
                if let Some(body_start) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head_str = String::from_utf8_lossy(&resp[..body_start]);
                    if let Some(cl_line) = head_str
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                        && let Some(val) = cl_line.split_once(':').map(|(_, v)| v.trim())
                        && let Ok(cl) = val.parse::<usize>()
                        && resp.len() >= body_start + 4 + cl
                    {
                        break;
                    }
                }
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => break,
        }
    }
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

#[derive(Debug)]
struct RecordingLoopbackDialer {
    upstream_addr: SocketAddr,
    dial_count: Arc<AtomicUsize>,
    last_fqdn: Arc<Mutex<Option<String>>>,
}

impl PenTunnelDialer for RecordingLoopbackDialer {
    fn dial_share(&self, _target: ShareLabel, fqdn: String) -> DialFuture<'_> {
        let addr = self.upstream_addr;
        let count = self.dial_count.clone();
        let last = self.last_fqdn.clone();
        Box::pin(async move {
            count.fetch_add(1, Ordering::SeqCst);
            *last.lock().await = Some(fqdn);
            let tcp = TcpStream::connect(addr)
                .await
                .map_err(|e| BlindProxyError::UpstreamDial(e.to_string()))?;
            let _ = tcp.set_nodelay(true);
            Ok(Box::new(tcp) as BoxedPenTunnelStream)
        })
    }
}

#[tokio::test]
async fn gate3_blind_proxy_fragmented_2400b_pq_client_hello_and_0rtt_verbatim_flush() {
    hogman_net::ensure_crypto_provider();

    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("addr");

    let dial_count = Arc::new(AtomicUsize::new(0));
    let last_fqdn = Arc::new(Mutex::new(None));
    let dialer = Arc::new(RecordingLoopbackDialer {
        upstream_addr,
        dial_count: dial_count.clone(),
        last_fqdn: last_fqdn.clone(),
    });

    let cfg = BlindProxyConfig::new("myfarm", "pens.example").expect("config");
    let proxy = BlindConnectProxy::start(cfg, dialer)
        .await
        .expect("start proxy");

    // Build a 2.5 KiB PQ ClientHello split across 6 TLS Handshake records (~420 B each),
    // followed immediately by synthetic TLS 1.3 ChangeCipherSpec + 0-RTT early data bytes.
    let target_fqdn = "photos--myfarm.pens.example";
    let ch_hs = build_large_pq_client_hello_handshake(target_fqdn, 2450);
    assert!(ch_hs.len() >= 2450);
    let mut fragmented_records = wrap_into_fragmented_tls_records(&ch_hs, 420);
    let record_count = ch_hs.len().div_ceil(420);
    assert!((6..=16).contains(&record_count));

    let trailing_0rtt: &[u8] = &[
        0x14, 0x03, 0x03, 0x00, 0x01, 0x01, // ChangeCipherSpec
        0x17, 0x03, 0x03, 0x00, 0x0d, // ApplicationData (0-RTT early data)
        b'0', b'R', b'T', b'T', b'-', b'P', b'A', b'Y', b'L', b'O', b'A', b'D', b'!',
    ];
    fragmented_records.extend_from_slice(trailing_0rtt);
    let expected_initial_bytes = fragmented_records.clone();
    let expected_len = expected_initial_bytes.len();

    // Upstream task verifies every single raw byte (all 6 fragmented Handshake records +
    // trailing 0-RTT bytes) arrives verbatim, then echoes a follow-up marker back.
    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream_listener.accept().await.expect("accept upstream");
        let mut received = vec![0u8; expected_len];
        sock.read_exact(&mut received)
            .await
            .expect("read verbatim tee bytes");
        assert_eq!(
            received, expected_initial_bytes,
            "raw tee buffer (fragmented PQ ClientHello + 0-RTT bytes) must arrive verbatim"
        );
        sock.write_all(b"UPSTREAM_ACK_OK").await.expect("write ack");
        sock.flush().await.expect("flush ack");
    });

    // Connect to blind proxy using uppercase CONNECT host to verify case-insensitive SNI pinning.
    let mut client = TcpStream::connect(proxy.local_addr())
        .await
        .expect("connect proxy");
    let connect_req = "CONNECT PHOTOS--MYFARM.PENS.EXAMPLE:443 HTTP/1.1\r\nHost: PHOTOS--MYFARM.PENS.EXAMPLE:443\r\n\r\n";
    let head = send_raw_http_and_read_head(&mut client, connect_req.as_bytes()).await;
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "unexpected response: {head}"
    );

    // Drip-feed the fragmented PQ ClientHello + trailing 0-RTT bytes in irregular 173-byte TCP chunks.
    for chunk in fragmented_records.chunks(173) {
        client.write_all(chunk).await.expect("write chunk");
        client.flush().await.expect("flush chunk");
    }

    let mut ack = [0u8; 15];
    client
        .read_exact(&mut ack)
        .await
        .expect("read upstream ack");
    assert_eq!(&ack, b"UPSTREAM_ACK_OK");

    upstream_task.await.expect("upstream task");
    assert_eq!(dial_count.load(Ordering::SeqCst), 1);
    assert_eq!(last_fqdn.lock().await.as_deref(), Some(target_fqdn));

    proxy.shutdown().await;
}

#[tokio::test]
async fn gate3_blind_proxy_real_rustls_pq_end_to_end_tls_tunnel() {
    hogman_net::ensure_crypto_provider();

    let fqdn = "wiki--myfarm.pens.example";
    let certified = rcgen::generate_simple_self_signed(vec![fqdn.to_string()]).expect("rcgen cert");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_tls_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server tls cfg");
    let tls_acceptor = TlsAcceptor::from(Arc::new(server_tls_cfg));

    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tls upstream");
    let upstream_addr = upstream_listener.local_addr().expect("addr");

    let upstream_task = tokio::spawn(async move {
        let (tcp, _) = upstream_listener.accept().await.expect("accept");
        let mut tls = tls_acceptor.accept(tcp).await.expect("tls accept");
        let mut msg = [0u8; 11];
        tls.read_exact(&mut msg).await.expect("read msg");
        assert_eq!(&msg, b"hello-v2-pq");
        tls.write_all(b"pong-v2-pq!").await.expect("write pong");
        tls.flush().await.expect("flush");
    });

    let dialer = Arc::new(RecordingLoopbackDialer {
        upstream_addr,
        dial_count: Arc::new(AtomicUsize::new(0)),
        last_fqdn: Arc::new(Mutex::new(None)),
    });
    let proxy = BlindConnectProxy::start(
        BlindProxyConfig::new("myfarm", "pens.example").expect("cfg"),
        dialer,
    )
    .await
    .expect("start proxy");

    let mut tcp = TcpStream::connect(proxy.local_addr())
        .await
        .expect("connect");
    let connect_req = format!("CONNECT {fqdn}:443 HTTP/1.1\r\nHost: {fqdn}:443\r\n\r\n");
    let head = send_raw_http_and_read_head(&mut tcp, connect_req.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200"));

    // Real rustls client with default aws-lc-rs + prefer-post-quantum X25519MLKEM768!
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add cert");
    let client_tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_tls_cfg));
    let server_name = ServerName::try_from(fqdn.to_string()).expect("server name");

    let mut tls_client = connector
        .connect(server_name, tcp)
        .await
        .expect("end-to-end PQ TLS handshake through blind CONNECT proxy");
    tls_client.write_all(b"hello-v2-pq").await.expect("write");
    tls_client.flush().await.expect("flush");
    let mut reply = [0u8; 11];
    tls_client.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"pong-v2-pq!");

    upstream_task.await.expect("upstream task");
    proxy.shutdown().await;
}

#[tokio::test]
async fn gate3_blind_proxy_rejects_sni_mismatch_oversized_records_bad_targets_and_plain_http() {
    hogman_net::ensure_crypto_provider();

    let dummy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("dummy");
    let dial_count = Arc::new(AtomicUsize::new(0));
    let dialer = Arc::new(RecordingLoopbackDialer {
        upstream_addr: dummy_listener.local_addr().unwrap(),
        dial_count: dial_count.clone(),
        last_fqdn: Arc::new(Mutex::new(None)),
    });

    let mut cfg = BlindProxyConfig::new("bar", "pens.example").expect("cfg");
    cfg.client_hello_timeout = Duration::from_secs(2);
    let proxy = BlindConnectProxy::start(cfg, dialer)
        .await
        .expect("start proxy");

    // 1. Plain HTTP GET rejected with 405 Method Not Allowed.
    let get_resp = raw_http_exchange(
        proxy.local_addr(),
        b"GET http://app--bar.pens.example/ HTTP/1.1\r\nHost: app--bar.pens.example\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("get resp");
    assert!(get_resp.starts_with("HTTP/1.1 405"), "got: {get_resp}");

    // 2. Non-443, multi-label prefix, partial pen suffix, reserved slug, IP literal -> 403.
    for bad_target in [
        "app--bar.pens.example:8443",
        "app--bar.pens.example:80",
        "a.b--bar.pens.example:443",
        "app--foobar.pens.example:443",
        "admin--bar.pens.example:443",
        "127.0.0.1:443",
    ] {
        let req = format!(
            "CONNECT {bad_target} HTTP/1.1\r\nHost: {bad_target}\r\nConnection: close\r\n\r\n"
        );
        let resp = raw_http_exchange(proxy.local_addr(), req.as_bytes())
            .await
            .expect("403 resp");
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "expected 403 for {bad_target}, got: {resp}"
        );
    }

    // 3. CONNECT host != ClientHello SNI -> rejected before dialing upstream!
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let head = send_raw_http_and_read_head(
            &mut s,
            b"CONNECT app--bar.pens.example:443 HTTP/1.1\r\nHost: app--bar.pens.example:443\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let bad_sni_ch = build_large_pq_client_hello_handshake("other--bar.pens.example", 512);
        let recs = wrap_into_fragmented_tls_records(&bad_sni_ch, 512);
        s.write_all(&recs).await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "SNI mismatch must close socket cleanly");
    }

    // 4. >16 KiB ClientHello -> rejected before dialing upstream!
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let head = send_raw_http_and_read_head(
            &mut s,
            b"CONNECT app--bar.pens.example:443 HTTP/1.1\r\nHost: app--bar.pens.example:443\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let huge_ch = build_large_pq_client_hello_handshake("app--bar.pens.example", 17 * 1024);
        let recs = wrap_into_fragmented_tls_records(&huge_ch, 4096);
        let _ = s.write_all(&recs).await;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, ">16 KiB ClientHello must be rejected");
    }

    // 5. >16 TLS Handshake records (17 small records < 16 KiB) -> rejected!
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let head = send_raw_http_and_read_head(
            &mut s,
            b"CONNECT app--bar.pens.example:443 HTTP/1.1\r\nHost: app--bar.pens.example:443\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let ch = build_large_pq_client_hello_handshake("app--bar.pens.example", 2400);
        // Chunk size 120 -> 20+ TLS Handshake records (> 16).
        let recs = wrap_into_fragmented_tls_records(&ch, 120);
        let _ = s.write_all(&recs).await;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, ">16 TLS records must be rejected");
    }

    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "upstream dialer must NEVER be called for any rejected request"
    );
    proxy.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn gate3_read_only_native_host_u32_le_framing_and_0600_unix_socket_verification() {
    use std::os::unix::fs::PermissionsExt;

    use hogman_daemon::native_host::{
        DaemonSnapshotSource, NativeHostError, UnixDaemonSnapshotServer, UnixSocketSnapshotSource,
    };

    let mut rand_bytes = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_bytes)
        .unwrap();
    let dir = std::env::temp_dir().join(format!("hogman-nm-{}", hex::encode(rand_bytes)));
    let sock_path = dir.join("daemon.sock");

    let initial = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("bar", "pens.example", 54321, true).expect("entry"),
    ]);
    let daemon = UnixDaemonSnapshotServer::bind(sock_path.clone(), initial.clone())
        .expect("bind 0600 daemon socket");

    // Verify socket permissions are strictly 0600.
    let mode = std::fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let source = Arc::new(UnixSocketSnapshotSource::new(sock_path.clone()));
    let (mut browser_tx, host_rx) = tokio::io::duplex(8192);
    let (host_tx, mut browser_rx) = tokio::io::duplex(8192);
    let cancel = CancellationToken::new();

    let host_task = tokio::spawn(run_native_host_loop(
        host_rx,
        host_tx,
        source.clone(),
        Some(daemon.subscribe()),
        cancel.clone(),
    ));

    // 1. Read-only `list_pens` returns exact V2 snapshot with u32 LE framing.
    write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "list_pens" }))
        .await
        .expect("write list_pens");
    let raw_reply = read_native_frame(&mut browser_rx)
        .await
        .expect("read reply")
        .expect("frame");
    let decoded: NativeHostSnapshot = serde_json::from_slice(&raw_reply).expect("decode snapshot");
    assert_eq!(decoded, initial);

    // 2. Any mutating operation is strictly rejected (read-only contract).
    write_native_frame(
        &mut browser_tx,
        &serde_json::json!({ "op": "rotate_owner", "pen": "bar" }),
    )
    .await
    .expect("write mutating op");
    let err_raw = read_native_frame(&mut browser_rx)
        .await
        .expect("read err")
        .expect("frame");
    let err_resp: NativeErrorResponse = serde_json::from_slice(&err_raw).expect("decode err");
    assert!(!err_resp.ok);
    assert!(err_resp.error.contains("read-only"));

    // Close browser stdin -> host loop terminates cleanly.
    drop(browser_tx);
    host_task.await.expect("join").expect("host loop ok");

    // 3. Relaxing socket permissions to 0644 MUST be rejected by UnixSocketSnapshotSource!
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let insecure_err = source
        .fetch_snapshot()
        .await
        .expect_err("0644 socket must be rejected");
    assert!(matches!(
        insecure_err,
        NativeHostError::InsecureDaemonSocket(_)
    ));

    // 4. Symlink at socket path MUST be rejected!
    let symlink_path = dir.join("evil-link.sock");
    std::os::unix::fs::symlink(&sock_path, &symlink_path).unwrap();
    let symlink_src = UnixSocketSnapshotSource::new(symlink_path);
    let symlink_err = symlink_src
        .fetch_snapshot()
        .await
        .expect_err("symlink socket must be rejected");
    assert!(matches!(
        symlink_err,
        NativeHostError::InsecureDaemonSocket(_)
    ));

    daemon.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gate3_static_pac_exact_suffix_routing_verified_in_rust_and_js() {
    let entries = vec![PacPenEntry::new("bar", "pens.example", 54321).expect("entry")];
    let pac = generate_static_pac(&entries, true).expect("generate pac");

    assert_eq!(
        evaluate_pac_route(&entries, "app--bar.pens.example", true),
        "PROXY 127.0.0.1:54321"
    );
    assert_eq!(
        evaluate_pac_route(&entries, "app--sub--bar.pens.example", true),
        FAIL_CLOSED_PAC_PROXY
    );
    assert_eq!(
        evaluate_pac_route(&entries, "app--foobar.pens.example", true),
        FAIL_CLOSED_PAC_PROXY
    );
    assert_eq!(
        evaluate_pac_route(&entries, "a.b--bar.pens.example", true),
        FAIL_CLOSED_PAC_PROXY
    );
    assert_eq!(evaluate_pac_route(&entries, "example.com", true), "DIRECT");

    // Also verify the emitted PAC JS itself runs cleanly when `node` is present in PATH.
    if let Ok(output) = std::process::Command::new("node")
        .arg("-e")
        .arg(format!(
            r#"{pac}
const assert = require("node:assert/strict");
assert.equal(FindProxyForURL("https://app--bar.pens.example/", "app--bar.pens.example"), "PROXY 127.0.0.1:54321");
assert.equal(FindProxyForURL("https://app--sub--bar.pens.example/", "app--sub--bar.pens.example"), "{FAIL_CLOSED_PAC_PROXY}");
assert.equal(FindProxyForURL("https://app--foobar.pens.example/", "app--foobar.pens.example"), "{FAIL_CLOSED_PAC_PROXY}");
assert.equal(FindProxyForURL("https://a.b--bar.pens.example/", "a.b--bar.pens.example"), "{FAIL_CLOSED_PAC_PROXY}");
assert.equal(FindProxyForURL("https://--bar.pens.example/", "--bar.pens.example"), "{FAIL_CLOSED_PAC_PROXY}");
assert.equal(FindProxyForURL("https://example.com/", "example.com"), "DIRECT");
"#
        ))
        .output()
    {
        assert!(
            output.status.success(),
            "Node PAC evaluation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[tokio::test]
async fn gate3_stream_udp_tunnel_direct_only_tcp_and_1300b_fragmented_udp_loopback() {
    hogman_net::ensure_crypto_provider();

    let pen_id = [0x42u8; 32];
    let mut host_cfg = PenEndpointConfig::new(pen_id, [0x11u8; 32], Vec::new());
    host_cfg.allow_relay_disabled = true;
    host_cfg.alpns = vec![ALPN_STREAM.to_vec()];
    host_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let host_ep = ManagedPenEndpoint::bind(host_cfg)
        .await
        .expect("bind host endpoint");

    let mut client_cfg = PenEndpointConfig::new(pen_id, [0x22u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let client_ep = ManagedPenEndpoint::bind(client_cfg)
        .await
        .expect("bind client endpoint");

    let host_addr = host_ep.local_addr();
    let host_udp_cfg = Arc::new(
        host_ep
            .endpoint()
            .create_server_config_builder(vec![ALPN_STREAM.to_vec()])
            .set_transport_config(server_stream_transport_config(false, true))
            .build(),
    );

    // Host accepts unified ALPN_STREAM connection with datagrams enabled, enforces server-side
    // Direct-Only barrier, and echoes both TCP bi-streams and 6-byte fragmented UDP datagrams back.
    let host_ep_clone = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let incoming = host_ep_clone.endpoint().accept().await.expect("incoming");
        let conn = incoming
            .accept_with(host_udp_cfg)
            .expect("accept_with udp transport")
            .await
            .expect("accept conn");
        enforce_stream_direct_only(&conn, DIRECT_BARRIER_TIMEOUT)
            .await
            .expect("host direct-only barrier");

        // Read & acknowledge the HGMS StreamBindPreamble (UdpDatagram) control stream (matching hogman-hostd).
        {
            let (mut ack_send, mut bind_recv) = conn.accept_bi().await.expect("bind stream");
            let bind = StreamBindPreamble::read_from(&mut bind_recv)
                .await
                .expect("read HGMS UdpDatagram bind preamble");
            assert_eq!(bind.service(), Some("valheim"));
            assert_eq!(bind.mode, StreamBindMode::UdpDatagram);
            StreamBindAck::ok()
                .write_to(&mut ack_send)
                .await
                .expect("write bind ack");
            ack_send.finish().expect("finish bind ack");
        }

        let tcp_conn = conn.clone();
        let tcp_echo = tokio::spawn(async move {
            if let Ok((mut send, mut recv)) = tcp_conn.accept_bi().await {
                let bind = StreamBindPreamble::read_from(&mut recv)
                    .await
                    .expect("read HGMS TcpStream bind preamble");
                assert_eq!(bind.service(), Some("valheim"));
                assert_eq!(bind.mode, StreamBindMode::TcpStream);
                StreamBindAck::ok()
                    .write_to(&mut send)
                    .await
                    .expect("write tcp bind ack");
                let mut buf = [0u8; 16];
                if recv.read_exact(&mut buf).await.is_ok() {
                    let _ = send.write_all(&buf).await;
                    let _ = send.finish();
                }
            }
        });

        let mut reasm = UdpReassembler::new();
        let mut frag = UdpFragmenter::new();
        loop {
            let Ok(raw) = conn.read_datagram().await else {
                break;
            };
            if let Ok(Some(full)) = reasm.push_now(raw) {
                let mds = conn.max_datagram_size().unwrap_or(1200);
                let frames = frag.fragment(&full, mds).expect("re-fragment");
                for f in frames {
                    conn.send_datagram(f).expect("host send_datagram");
                }
                break;
            }
        }
        let _ = tcp_echo.await;
        // Keep the server connection open until the client shuts down so echoed
        // datagrams are transmitted cleanly.
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    });

    let tunnel = StreamUdpTunnel::start(
        client_ep.clone(),
        StreamUdpTunnelConfig {
            service: "valheim".to_string(),
            gossip_entries_cbor: Vec::new(),
            host_addr,
            proto: StreamProto::TcpUdp,
            local_tcp_port: 0,
            local_udp_port: 0,
            advisory_default_port: None,
            auto_reconnect: false,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        },
    )
    .await
    .expect("start direct-only stream UDP tunnel");

    // 1. Verify local TCP game forwarding.
    let tcp_addr = tunnel.local_tcp_addr().expect("tcp addr");
    let mut local_tcp = TcpStream::connect(tcp_addr)
        .await
        .expect("connect local tcp");
    local_tcp
        .write_all(b"MINECRAFT-TICK01")
        .await
        .expect("write tcp");
    let mut tcp_reply = [0u8; 16];
    local_tcp
        .read_exact(&mut tcp_reply)
        .await
        .expect("read tcp echo");
    assert_eq!(&tcp_reply, b"MINECRAFT-TICK01");

    // 2. Verify local 1300-byte UDP game forwarding (requires 2 fragments over 6-byte framer!).
    let udp_addr = tunnel.local_udp_addr().expect("udp addr");
    let local_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local udp client");
    let payload_1300 = vec![0x5Au8; 1300];
    local_udp
        .send_to(&payload_1300, udp_addr)
        .await
        .expect("send 1300B udp");
    let mut rx_buf = vec![0u8; 2048];
    let (rx_len, _) =
        tokio::time::timeout(Duration::from_secs(5), local_udp.recv_from(&mut rx_buf))
            .await
            .expect("udp echo timeout")
            .expect("udp recv");
    assert_eq!(rx_len, 1300);
    assert_eq!(&rx_buf[..rx_len], payload_1300.as_slice());

    // 3. Verify UDP reply-address lock (#4322 #6): a second local UDP socket cannot hijack
    //    the active tunnel's reply address!
    let hijacker_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind hijacker udp");
    hijacker_udp
        .send_to(b"HIJACK-ATTEMPT", udp_addr)
        .await
        .expect("send hijack attempt");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut hijack_buf = [0u8; 64];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(120),
            hijacker_udp.recv_from(&mut hijack_buf),
        )
        .await
        .is_err(),
        "hijacker UDP port must never receive echoed replies from locked session"
    );

    // Original locked client continues sending and receiving normally!
    let stats = tunnel.stats();
    assert!(
        stats.udp_rejected_senders >= 1,
        "hijacker datagram must be rejected by UDP reply lock"
    );
    assert_eq!(stats.tcp_streams_opened, 1);
    assert_eq!(stats.udp_tx_datagrams, 1);
    assert!(
        stats.udp_tx_fragments >= 2,
        "1300B UDP datagram must fragment into >= 2 QUIC datagrams"
    );
    assert_eq!(stats.udp_rx_datagrams, 1);

    tunnel.shutdown().await;
    client_ep.shutdown().await;
    let _ = host_task.await;
    host_ep.shutdown().await;
}

#[tokio::test]
async fn put_and_get_host_shares_roundtrip_against_mock_registry() {
    use hogman_client_core::registry_client::RegistryClient;
    use hogman_dag::{
        DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
        HostShareEntry, HostShareKind, HostSharesPayload, HybridKemKeyPair, LogOp,
        PROTOCOL_VERSION, SigAlg, StreamProto, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_and_sign_host_shares, encrypt_directory, sign_device_pop,
        verify_and_decrypt_host_shares, wrap_gmk,
    };

    let registry = hogman_test_support::mock_registry::MockRegistry::start().await;
    let client = RegistryClient::new(registry.public_url().clone(), true).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_kem = HybridKemKeyPair::generate().unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_sk.public_key()).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let enc_dir = encrypt_directory(
        &gmk,
        &group_id,
        1,
        1,
        1,
        &sk_owner.public_key(),
        &DirectorySnapshot {
            pen_name: "Shares Pen".to_owned(),
            pen_slug: "sharespen".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: host_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek,
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: host_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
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
    .sign(&sk_owner)
    .unwrap();

    client
        .create_pen(&sk_owner, &genesis, &[], None)
        .await
        .unwrap();

    let payload = HostSharesPayload {
        group_id,
        host_pubkey: host_sk.public_key(),
        gmk_epoch: 1,
        shares_seq: 1,
        shares: vec![HostShareEntry {
            slug: "valheim".to_owned(),
            kind: HostShareKind::Stream,
            display_name: Some("Valheim".to_owned()),
            stream_proto: Some(StreamProto::TcpUdp),
            default_port: Some(2456),
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
    };
    let signed = encrypt_and_sign_host_shares(&gmk, &host_sk, &payload).unwrap();
    let put_resp = client
        .put_host_shares(&host_sk, &group_id, &signed)
        .await
        .expect("put_host_shares should succeed");
    assert!(put_resp.ok);
    assert_eq!(put_resp.shares_seq, 1);

    // Non-monotonic replay must fail with 409 Conflict.
    let replay_err = client
        .put_host_shares(&host_sk, &group_id, &signed)
        .await
        .unwrap_err();
    assert_eq!(replay_err.http_status(), Some(409));

    let list_resp = client
        .get_host_shares(&host_sk, &group_id)
        .await
        .expect("get_host_shares should succeed");
    assert_eq!(list_resp.group_id, group_id);
    assert_eq!(list_resp.hosts.len(), 1);
    let dec = verify_and_decrypt_host_shares(
        &gmk,
        &group_id,
        &host_sk.public_key(),
        &list_resp.hosts[0].signed,
    )
    .unwrap();
    assert_eq!(dec, payload);

    registry.shutdown().await;
}
