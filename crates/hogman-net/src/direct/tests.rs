use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::stream::{
    STREAM_UDP_DATAGRAM_RECEIVE_BUFFER_BYTES, STREAM_UDP_DATAGRAM_SEND_BUFFER_BYTES,
    STREAM_UDP_PATH_KEEP_ALIVE_INTERVAL, STREAM_UDP_PATH_MAX_IDLE_TIMEOUT,
    STREAM_UDP_RECEIVE_WINDOW_BYTES, STREAM_UDP_SEND_WINDOW_BYTES,
    STREAM_UDP_STREAM_RECEIVE_WINDOW_BYTES, UdpFragmenter, UdpReassembler,
    connect_stream_udp_direct, enforce_stream_direct_only, server_stream_transport_config,
    stream_udp_direct_connect_options, stream_udp_direct_transport_config,
};
use crate::{ALPN_STREAM, ALPN_WEB, NetError, ensure_crypto_provider};

#[test]
fn stream_udp_transport_bounds_match_v2_contract() {
    assert_eq!(STREAM_UDP_PATH_MAX_IDLE_TIMEOUT, Duration::from_secs(5));
    assert_eq!(STREAM_UDP_PATH_KEEP_ALIVE_INTERVAL, Duration::from_secs(1));
    assert_eq!(STREAM_UDP_SEND_WINDOW_BYTES, 256 * 1024);
    assert_eq!(STREAM_UDP_STREAM_RECEIVE_WINDOW_BYTES, 256 * 1024);
    assert_eq!(STREAM_UDP_RECEIVE_WINDOW_BYTES, 256 * 1024);
    assert_eq!(STREAM_UDP_DATAGRAM_SEND_BUFFER_BYTES, 32 * 1024);
    assert_eq!(STREAM_UDP_DATAGRAM_RECEIVE_BUFFER_BYTES, 256 * 1024);

    let cfg_dbg = format!("{:?}", stream_udp_direct_transport_config());
    assert!(
        cfg_dbg.contains("keep_alive_interval: Some(1s)")
            && cfg_dbg.contains("default_path_keep_alive_interval: Some(1s)")
            && cfg_dbg.contains("max_idle_timeout: Some(5000)")
            && cfg_dbg.contains("receive_window: 262144")
            && cfg_dbg.contains("stream_receive_window: 262144")
            && cfg_dbg.contains("send_window: 262144")
            && cfg_dbg.contains("datagram_send_buffer_size: 32768")
            && cfg_dbg.contains("datagram_receive_buffer_size: Some(262144)"),
        "stream_udp_direct_transport_config bounds mismatch: {cfg_dbg}"
    );
    let _opts = stream_udp_direct_connect_options();
}

#[test]
fn watch_direct_only_multi_interface_ip_prune_guard() {
    // Secondary IP path pruned while another direct IP path remains selected -> keep open!
    assert!(!should_close_on_ip_path_closed(true, true));
    // Relay path closed -> ignore
    assert!(!should_close_on_ip_path_closed(false, true));
    assert!(!should_close_on_ip_path_closed(false, false));
    // Direct IP path closed leaving NO direct IP path selected -> close immediately!
    assert!(should_close_on_ip_path_closed(true, false));

    // A-L3 fail-closed allowlist: ONLY direct IP paths are allowed on PathEvent::Selected!
    assert!(!should_close_on_selected_path(true));
    assert!(should_close_on_selected_path(false));

    // Multi-IP handoff classification (iroh `record_abandoned` clears `selected = None`
    // immediately before `select_path` selects the remaining open direct IP path).
    // Handoff grace is ONLY allowed when ZERO non-IP/relay paths are open on the connection
    // (not even `PathStatus::Backup`), so `noq` can never schedule app bytes onto a relay.
    // Another direct IP path already selected -> ignore (even if a backup relay path exists).
    assert_eq!(
        classify_ip_path_closed(true, true, false, true),
        IpPathClosedAction::Ignore
    );
    assert_eq!(
        classify_ip_path_closed(true, true, true, true),
        IpPathClosedAction::Ignore
    );
    // Non-IP path closed -> ignore.
    assert_eq!(
        classify_ip_path_closed(false, false, false, false),
        IpPathClosedAction::Ignore
    );
    // Selected IP path closed while another direct IP path is open & ZERO non-IP paths exist -> await handoff.
    assert_eq!(
        classify_ip_path_closed(true, false, false, true),
        IpPathClosedAction::AwaitDirectHandoff
    );
    // Selected IP path closed with NO other open direct IP path -> close immediately (0 delay).
    assert_eq!(
        classify_ip_path_closed(true, false, false, false),
        IpPathClosedAction::CloseImmediately
    );
    // Selected IP path closed while ANY non-IP/relay path is open (including `PathStatus::Backup`,
    // even when unselected and another IP path is open) -> close immediately (0 delay, zero relay bytes).
    assert_eq!(
        classify_ip_path_closed(true, false, true, true),
        IpPathClosedAction::CloseImmediately
    );
    assert_eq!(
        classify_ip_path_closed(true, false, true, false),
        IpPathClosedAction::CloseImmediately
    );
}

#[tokio::test]
async fn real_loopback_alpn_stream_udp_direct_barrier_and_udp_framer() {
    use crate::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

    ensure_crypto_provider();
    let pen_id = [0x42; 32];

    let mut server_cfg = PenEndpointConfig::new(pen_id, [1u8; 32], Vec::new());
    server_cfg.allow_relay_disabled = true;
    server_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    server_cfg.alpns = vec![ALPN_STREAM.to_vec()];
    server_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let mut client_cfg = PenEndpointConfig::new(pen_id, [2u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    client_cfg.alpns = Vec::new();
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let server_ep = ManagedPenEndpoint::bind(server_cfg).await.unwrap();
    let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

    let server_udp_cfg = Arc::new(
        server_ep
            .endpoint()
            .create_server_config_builder(vec![ALPN_STREAM.to_vec()])
            .set_transport_config(server_stream_transport_config(false, true))
            .build(),
    );
    let server_addr = server_ep.endpoint().addr();
    let server_ep_clone = server_ep.clone();
    let server_task = tokio::spawn(async move {
        let incoming = server_ep_clone.endpoint().accept().await.unwrap();
        let conn = incoming.accept_with(server_udp_cfg).unwrap().await.unwrap();
        enforce_stream_direct_only(&conn, DIRECT_BARRIER_TIMEOUT)
            .await
            .unwrap();
        let _guard = watch_direct_only(conn.clone());
        let mut reasm = UdpReassembler::new();
        loop {
            let dgram = conn.read_datagram().await.unwrap();
            if let Some(full) = reasm.push_now(dgram).unwrap() {
                return full;
            }
        }
    });

    let (client_conn, guard) =
        connect_stream_udp_direct(client_ep.endpoint(), server_addr, DIRECT_BARRIER_TIMEOUT)
            .await
            .expect("direct loopback ALPN_STREAM UDP connect");
    assert_eq!(client_conn.alpn(), ALPN_STREAM);
    assert!(is_direct_selected(&client_conn));

    let mds = client_conn.max_datagram_size().expect("datagrams enabled");
    let payload = vec![0xCD; 1300];
    let mut frag = UdpFragmenter::new();
    for frame in frag.fragment(&payload, mds).unwrap() {
        client_conn.send_datagram(frame).unwrap();
    }

    let received = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server recv timeout")
        .expect("server task join");
    assert_eq!(received.as_ref(), payload.as_slice());

    guard.abort();
    client_conn.close(0u32.into(), b"done");
    client_ep.shutdown().await;
    server_ep.shutdown().await;
}

#[tokio::test]
async fn fric024_unreachable_peer_returns_handshake_timeout_not_direct_path_required() {
    use crate::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

    ensure_crypto_provider();
    let pen_id = [0x44; 32];

    let mut client_cfg = PenEndpointConfig::new(pen_id, [11u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

    // Bind and immediately shut down a ghost peer so QUIC handshake never completes.
    let mut ghost_cfg = PenEndpointConfig::new(pen_id, [12u8; 32], Vec::new());
    ghost_cfg.allow_relay_disabled = true;
    ghost_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    ghost_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let ghost_ep = ManagedPenEndpoint::bind(ghost_cfg).await.unwrap();
    let ghost_addr = ghost_ep.endpoint().addr();
    ghost_ep.shutdown().await;

    let err = connect_stream_udp_direct(
        client_ep.endpoint(),
        ghost_addr,
        Duration::from_millis(250),
    )
    .await
    .expect_err("unreachable peer must fail closed");
    assert!(
        matches!(err, NetError::HandshakeTimeout),
        "relay/QUIC handshake timeout must return NetError::HandshakeTimeout, got {err:?}"
    );

    client_ep.shutdown().await;
}

#[tokio::test]
async fn fric024_pre_qnt_handshake_error_retries_once_and_single_qnt_window_is_not_split() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

    ensure_crypto_provider();
    // Production barrier budget must accommodate noq-proto 1.7.0's ~4.1 s 9-probe QNT round.
    assert!(DIRECT_BARRIER_TIMEOUT >= Duration::from_secs(5));

    let pen_id = [0x45; 32];
    let mut server_cfg = PenEndpointConfig::new(pen_id, [21u8; 32], Vec::new());
    server_cfg.allow_relay_disabled = true;
    server_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    server_cfg.alpns = vec![ALPN_STREAM.to_vec()];
    server_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let server_ep = ManagedPenEndpoint::bind(server_cfg).await.unwrap();

    let mut client_cfg = PenEndpointConfig::new(pen_id, [22u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    client_cfg.alpns = Vec::new();
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

    let server_addr = server_ep.endpoint().addr();

    // Case 1: Server refuses Attempt 1 pre-QNT (`incoming.refuse()`), then accepts Attempt 2.
    // Client MUST retry once with remaining budget and succeed on Attempt 2.
    //
    // Note (I-164): Under `rustls/prefer-post-quantum` (`X25519MLKEM768`), a QUIC ClientHello
    // spans 2 Initial UDP datagrams. Calling `first.refuse()` removes Attempt 1's DCID from
    // `noq`'s incoming table immediately; on stacks that deliver loopback datagrams one packet
    // at a time (such as Windows IOCP), Packet 2 of Attempt 1 can arrive *after* `first.refuse()`
    // and surface as a second, incomplete `Incoming` that will never complete a handshake.
    // Like production `PenInboundRouter`/`HostdServer`, drive post-refuse accepts concurrently
    // so an orphaned trailing fragment from Attempt 1 never blocks accepting Attempt 2.
    let refused_count = Arc::new(AtomicUsize::new(0));
    let completed_count = Arc::new(AtomicUsize::new(0));
    let refused_count_srv = Arc::clone(&refused_count);
    let completed_count_srv = Arc::clone(&completed_count);
    let (srv1_verified_tx, srv1_verified_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_ep1 = server_ep.clone();
    let srv_task1 = tokio::spawn(async move {
        let first = srv_ep1.endpoint().accept().await.unwrap();
        refused_count_srv.fetch_add(1, Ordering::SeqCst);
        first.refuse();

        let mut handshakes = tokio::task::JoinSet::new();
        let conn = loop {
            tokio::select! {
                inc = srv_ep1.endpoint().accept() => {
                    let Some(inc) = inc else {
                        panic!("server endpoint closed before Attempt 2 completed");
                    };
                    handshakes.spawn(async move { inc.await });
                }
                Some(res) = handshakes.join_next(), if !handshakes.is_empty() => {
                    if let Ok(Ok(conn)) = res {
                        break conn;
                    }
                }
            }
        };
        handshakes.abort_all();
        completed_count_srv.fetch_add(1, Ordering::SeqCst);
        enforce_stream_direct_only(&conn, Duration::from_secs(15))
            .await
            .unwrap();
        let _ = srv1_verified_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    });

    let (conn, _guard1) = connect_stream_udp_direct(
        client_ep.endpoint(),
        server_addr.clone(),
        Duration::from_secs(10),
    )
    .await
    .expect("pre-QNT refused handshake must retry once and succeed on attempt 2");
    assert!(is_direct_selected(&conn));
    assert_eq!(
        refused_count.load(Ordering::SeqCst),
        1,
        "expected exactly 1 refused pre-QNT handshake"
    );
    tokio::time::timeout(Duration::from_secs(15), srv1_verified_rx)
        .await
        .expect("server task 1 must finish direct-only barrier before close")
        .expect("server task 1 exited before verifying direct-only barrier");
    conn.close(0u32.into(), b"done");
    srv_task1.await.unwrap();
    assert_eq!(
        completed_count.load(Ordering::SeqCst),
        1,
        "expected exactly 1 completed handshake on retry (2 total handshakes)"
    );

    // Case 2: Server delays accepting Attempt 1 past half of `total_timeout` (1250 ms of 2400 ms).
    // Without the old 50%/2.5 s split, Attempt 1 must NOT be killed mid-flight and server must
    // see ONLY 1 incoming connection!
    let delayed_count = Arc::new(AtomicUsize::new(0));
    let delayed_count_srv = Arc::clone(&delayed_count);
    let (srv2_verified_tx, srv2_verified_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_ep2 = server_ep.clone();
    let srv_task2 = tokio::spawn(async move {
        let first = srv_ep2.endpoint().accept().await.unwrap();
        delayed_count_srv.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1250)).await;
        let conn = first.await.unwrap();
        enforce_stream_direct_only(&conn, Duration::from_secs(15))
            .await
            .unwrap();
        let _ = srv2_verified_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    });

    let (conn2, _guard2) = connect_stream_udp_direct(
        client_ep.endpoint(),
        server_addr,
        Duration::from_millis(2400),
    )
    .await
    .expect("single connection must receive full budget without mid-budget abort");
    assert!(is_direct_selected(&conn2));
    assert_eq!(
        delayed_count.load(Ordering::SeqCst),
        1,
        "single-budget connect must not split and open a second connection"
    );
    tokio::time::timeout(Duration::from_secs(15), srv2_verified_rx)
        .await
        .expect("server task 2 must finish direct-only barrier before close")
        .expect("server task 2 exited before verifying direct-only barrier");

    // Case 3: Closing a connection before direct path selection causes `wait_for_direct_path`
    // to fail closed with `NetError::DirectPathRequired` (distinct from `HandshakeTimeout`).
    conn2.close(0u32.into(), b"closed-before-barrier");
    let _ = conn2.closed().await;
    let barrier_err = wait_for_direct_path(&conn2, Duration::from_millis(50))
        .await
        .expect_err("closed connection without direct path must return DirectPathRequired");
    assert!(
        matches!(barrier_err, NetError::DirectPathRequired),
        "expected DirectPathRequired from wait_for_direct_path, got {barrier_err:?}"
    );

    srv_task2.await.unwrap();
    client_ep.shutdown().await;
    server_ep.shutdown().await;
}

#[tokio::test]
async fn real_loopback_direct_path_monitor_acquires_guard_and_cleans_up_on_drop() {
    use crate::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};

    ensure_crypto_provider();
    let pen_id = [0x61; 32];

    let mut server_cfg = PenEndpointConfig::new(pen_id, [31u8; 32], Vec::new());
    server_cfg.allow_relay_disabled = true;
    server_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    server_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let server_ep = ManagedPenEndpoint::bind(server_cfg).await.unwrap();
    server_ep.set_alpns(vec![ALPN_WEB.to_vec()]).unwrap();

    let mut client_cfg = PenEndpointConfig::new(pen_id, [32u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

    let server_addr = server_ep.endpoint().addr();
    let srv_ep = server_ep.clone();
    let srv_task = tokio::spawn(async move {
        let inc = srv_ep.endpoint().accept().await.unwrap();
        let conn = inc.await.unwrap();
        let monitor = DirectPathMonitor::new(conn.clone());
        assert!(!monitor.is_started(), "monitor must start lazily");
        let guard = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("loopback ALPN_WEB connection must be direct");
        assert!(monitor.is_started());
        assert!(!guard.is_lost());
        assert!(conn.close_reason().is_none());
        drop(monitor);
        assert!(guard.is_lost(), "dropping monitor cancels active guard");
        // Underlying connection was NOT closed by DirectPathMonitor::drop!
        assert!(
            conn.close_reason().is_none(),
            "DirectPathMonitor must NEVER close the underlying QUIC connection"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    });

    let client_conn = client_ep
        .endpoint()
        .connect(server_addr, ALPN_WEB)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    client_conn.close(0u32.into(), b"done");

    srv_task.await.unwrap();
    client_ep.shutdown().await;
    server_ep.shutdown().await;
}

#[test]
fn fric035_connecting_error_classifies_timeout_and_barrier_close_code() {
    use iroh::endpoint::{ApplicationClose, ConnectionError, VarInt};

    let (timeout_err, timeout_stage) =
        classify_connecting_connection_error(ALPN_STREAM, &ConnectionError::TimedOut);
    assert!(
        matches!(timeout_err, NetError::HandshakeTimeout),
        "ConnectionError::TimedOut must map to NetError::HandshakeTimeout, got {timeout_err:?}"
    );
    assert_eq!(timeout_stage, "quic_handshake");
    let timeout_display = timeout_err.to_string();
    assert!(
        timeout_display.contains("handshake timed out") && timeout_display.contains("--verbose"),
        "HandshakeTimeout display should include actionable context: {timeout_display}"
    );

    let barrier_close = ConnectionError::ApplicationClosed(ApplicationClose {
        error_code: VarInt::from_u32(DIRECT_CLOSE_CODE_BARRIER_TIMEOUT),
        reason: b"direct-only barrier timeout".as_slice().into(),
    });
    let (barrier_err, barrier_stage) =
        classify_connecting_connection_error(ALPN_STREAM, &barrier_close);
    assert!(
        matches!(barrier_err, NetError::DirectPathRequired),
        "DIRECT_CLOSE_CODE_BARRIER_TIMEOUT close must map to NetError::DirectPathRequired, got {barrier_err:?}"
    );
    assert_eq!(barrier_stage, "direct_barrier");
    let barrier_display = barrier_err.to_string();
    assert!(
        barrier_display.contains("direct-only path barrier timed out")
            && barrier_display.contains("NAT")
            && barrier_display.contains("--verbose"),
        "DirectPathRequired display should include direct-path / NAT context: {barrier_display}"
    );

    let other_close = ConnectionError::ApplicationClosed(ApplicationClose {
        error_code: VarInt::from_u32(0x1234),
        reason: b"other reason".as_slice().into(),
    });
    let (other_err, other_stage) = classify_connecting_connection_error(ALPN_STREAM, &other_close);
    assert!(
        matches!(other_err, NetError::Connection(ref msg) if msg.contains("hogman-stream/1 handshake failed")),
        "unrelated ApplicationClosed must remain NetError::Connection, got {other_err:?}"
    );
    assert_eq!(other_stage, "quic_handshake");
}

/// Spawns a loopback UDP forwarder sitting in front of `server_addr` that relays packets
/// bidirectionally between a single client address and `server_addr`, dropping all packets
/// immediately whenever `drop_flag` is set to `true`.
async fn spawn_udp_path_forwarder(
    server_addr: std::net::SocketAddr,
    drop_flag: Arc<std::sync::atomic::AtomicBool>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use std::sync::atomic::Ordering;

    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(server_addr).await.unwrap();
    let front_addr = front.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        let mut front_buf = vec![0u8; 65_535];
        let mut back_buf = vec![0u8; 65_535];
        let mut last_client: Option<std::net::SocketAddr> = None;

        loop {
            tokio::select! {
                res = front.recv_from(&mut front_buf) => {
                    let Ok((n, src)) = res else { break };
                    last_client = Some(src);
                    if !drop_flag.load(Ordering::Acquire) {
                        let _ = back.send(&front_buf[..n]).await;
                    }
                }
                res = back.recv(&mut back_buf) => {
                    let Ok(n) = res else { break };
                    if !drop_flag.load(Ordering::Acquire)
                        && let Some(cli) = last_client
                    {
                        let _ = front.send_to(&back_buf[..n], cli).await;
                    }
                }
            }
        }
    });

    (front_addr, handle)
}

#[tokio::test]
async fn t51_noq_multipath_sticky_stream_sends_zero_frames_on_relay_after_direct_drop() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use noq::{ClientConfig, Endpoint, FourTuple, PathId, PathStatus, ServerConfig, StreamAffinity, TransportConfig};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    ensure_crypto_provider();

    // Build self-signed TLS 1.3 certs for deterministic in-process `noq` multipath endpoints.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut rustls_srv = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    rustls_srv.alpn_protocols = vec![b"t51-mp".to_vec()];

    let mut rustls_cli = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    rustls_cli.alpn_protocols = vec![b"t51-mp".to_vec()];

    let mut transport = TransportConfig::default();
    transport.max_concurrent_multipath_paths(2);
    transport.keep_alive_interval(Some(Duration::from_millis(200)));
    let transport = Arc::new(transport);

    let mut server_cfg = ServerConfig::with_crypto(Arc::new(
        noq::crypto::rustls::QuicServerConfig::try_from(rustls_srv).unwrap(),
    ));
    server_cfg.transport_config(Arc::clone(&transport));

    let mut client_cfg = ClientConfig::new(Arc::new(
        noq::crypto::rustls::QuicClientConfig::try_from(rustls_cli).unwrap(),
    ));
    client_cfg.transport_config(transport);

    let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(client_cfg);

    // Two distinct loopback UDP forwarders -> two distinct 4-tuples on the client:
    // - Forwarder A: always-on "relay" path (PathId::ZERO)
    // - Forwarder B: switchable "direct" path (PathId(1))
    let relay_drop = Arc::new(AtomicBool::new(false));
    let direct_drop = Arc::new(AtomicBool::new(false));
    let (relay_fwd_addr, relay_fwd_task) =
        spawn_udp_path_forwarder(server_addr, Arc::clone(&relay_drop)).await;
    let (direct_fwd_addr, direct_fwd_task) =
        spawn_udp_path_forwarder(server_addr, Arc::clone(&direct_drop)).await;

    let (srv_conn_tx, srv_conn_rx) = tokio::sync::oneshot::channel();
    let srv_accept = tokio::spawn(async move {
        let incoming = server_ep.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        let _ = srv_conn_tx.send(conn.clone());
        let _ = conn.closed().await;
    });

    // Connect initially via the relay forwarder (PathId::ZERO).
    let conn = client_ep
        .connect(relay_fwd_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let server_conn = srv_conn_rx.await.unwrap();

    // Open the second path through the direct forwarder.
    let direct_path_handle = loop {
        match conn
            .open_path(FourTuple::from_remote(direct_fwd_addr), PathStatus::Available)
            .await
        {
            Ok(p) => break p,
            Err(noq::PathError::RemoteCidsExhausted) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => panic!("open_path direct failed: {err:#}"),
        }
    };
    let relay_path = PathId::ZERO;
    let direct_path = direct_path_handle.id();
    assert_ne!(direct_path, relay_path);

    // Put relay path into Backup (mirroring iroh's RemoteStateActor when direct is selected).
    let relay_path_handle = conn.path(relay_path).expect("relay path handle");
    relay_path_handle.set_status(PathStatus::Backup).unwrap();

    // 1. Open Stream 1 (pinned `Sticky(direct_path)`) and Stream 2 (unpinned `Any`, counterfactual)
    //    while the direct path is healthy, and prove both deliver initial probes cleanly!
    let mut sticky_send = conn.open_uni().await.unwrap();
    sticky_send
        .set_affinity(StreamAffinity::Sticky(direct_path))
        .unwrap();
    sticky_send.write_all(b"STICKY_INIT!").await.unwrap();

    let mut sticky_recv = tokio::time::timeout(Duration::from_secs(5), server_conn.accept_uni())
        .await
        .expect("server accept sticky stream")
        .unwrap();
    let mut init_buf = [0u8; 12];
    sticky_recv.read_exact(&mut init_buf).await.unwrap();
    assert_eq!(&init_buf, b"STICKY_INIT!");

    let mut unpinned_send = conn.open_uni().await.unwrap();
    unpinned_send.write_all(b"ANY_INIT!!!!").await.unwrap();

    let mut unpinned_recv =
        tokio::time::timeout(Duration::from_secs(5), server_conn.accept_uni())
            .await
            .expect("server accept unpinned counterfactual stream")
            .unwrap();
    let mut any_init_buf = [0u8; 12];
    unpinned_recv.read_exact(&mut any_init_buf).await.unwrap();
    assert_eq!(&any_init_buf, b"ANY_INIT!!!!");

    // 2. Force direct-path failure: blackhole direct forwarder, close direct path, and promote
    //    relay path back to Available!
    direct_drop.store(true, Ordering::Release);
    relay_path_handle.set_status(PathStatus::Available).unwrap();
    direct_path_handle.close().unwrap();

    // Wait briefly for path close state to settle, then snapshot relay STREAM frame counter.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let relay_stream_frames_before = conn.path_stats(relay_path).unwrap().frame_tx.stream;

    // 3. Attempt to push 64 KiB of 0xDE marker payload on the `Sticky(direct_path)` stream.
    //    Because the stream is pinned `Sticky(direct_path)` and `direct_path` is dead/closed,
    //    `noq` MUST transmit strictly 0 STREAM frames and 0 bytes of this payload on `relay_path`!
    let sticky_writer = tokio::spawn(async move {
        let payload = vec![0xDEu8; 64 * 1024];
        let _ = sticky_send.write_all(&payload).await;
        sticky_send
    });

    // Give noq multiple pacing/retransmit ticks to prove zero leakage onto relay_path.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let relay_stream_frames_after_sticky = conn.path_stats(relay_path).unwrap().frame_tx.stream;
    assert_eq!(
        relay_stream_frames_after_sticky - relay_stream_frames_before,
        0,
        "Sticky(direct_path) stream MUST emit strictly 0 STREAM frames on relay_path after direct drop (before={relay_stream_frames_before}, after={relay_stream_frames_after_sticky})"
    );
    let mut sticky_probe = [0u8; 16];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), sticky_recv.read(&mut sticky_probe))
            .await
            .is_err(),
        "server MUST receive 0 post-drop payload bytes from Sticky(direct_path) stream over relay"
    );

    // 4. Prove a live sibling unpinned (`Any`) stream succeeds cleanly over `relay_path` on the
    //    exact same connection while `sticky_send` STILL leaks 0 bytes!
    let mut sibling_send = conn.open_uni().await.unwrap();
    sibling_send.write_all(b"relay-sibling-ok").await.unwrap();
    sibling_send.finish().unwrap();

    let sibling_data = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sibling_recv = server_conn.accept_uni().await.unwrap();
        sibling_recv.read_to_end(1024).await.unwrap()
    })
    .await
    .expect("live unpinned sibling stream must succeed on relay path");
    assert_eq!(sibling_data, b"relay-sibling-ok");
    assert!(
        conn.path_stats(relay_path).unwrap().frame_tx.stream > relay_stream_frames_before,
        "relay_path must actively carry STREAM frames for unpinned sibling stream"
    );

    // Confirm sticky_recv STILL has 0 post-drop bytes even after relay_path transmitted sibling frames.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), sticky_recv.read(&mut sticky_probe))
            .await
            .is_err(),
        "Sticky(direct_path) stream must STILL deliver 0 bytes over relay while sibling runs"
    );

    // 5. Counterfactual: write 16 KiB onto the pre-existing unpinned (`Any`) stream -> it MUST
    //    immediately spill onto `relay_path`, proving the test harness actually catches relay
    //    spill whenever `Sticky(direct_path)` is omitted!
    let counterfactual_payload = vec![0xEFu8; 16 * 1024];
    unpinned_send
        .write_all(&counterfactual_payload)
        .await
        .unwrap();
    unpinned_send.finish().unwrap();

    let counterfactual_received = tokio::time::timeout(
        Duration::from_secs(5),
        unpinned_recv.read_to_end(32 * 1024),
    )
    .await
    .expect("unpinned counterfactual stream must spill onto relay immediately")
    .unwrap();
    assert_eq!(counterfactual_received, counterfactual_payload);

    // Clean teardown.
    sticky_writer.abort();
    conn.close(0u32.into(), b"done");
    let _ = srv_accept.await;
    relay_fwd_task.abort();
    direct_fwd_task.abort();
}

#[tokio::test]
async fn t51_managed_endpoint_direct_path_pinning_and_fail_closed() {
    use tokio::io::AsyncWriteExt;

    use crate::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
    use crate::transport::IrohPeerConnection;

    ensure_crypto_provider();
    let pen_id = [0x71; 32];

    let mut server_cfg = PenEndpointConfig::new(pen_id, [41u8; 32], Vec::new());
    server_cfg.allow_relay_disabled = true;
    server_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    server_cfg.alpns = vec![ALPN_STREAM.to_vec()];
    server_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let server_ep = ManagedPenEndpoint::bind(server_cfg).await.unwrap();

    let mut client_cfg = PenEndpointConfig::new(pen_id, [42u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    client_cfg.alpns = Vec::new();
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

    let server_addr = server_ep.endpoint().addr();
    let srv_ep = Arc::clone(&server_ep);
    let srv_task = tokio::spawn(async move {
        let inc = srv_ep.endpoint().accept().await.unwrap();
        let conn = inc.await.unwrap();
        let monitor = DirectPathMonitor::new(conn.clone());
        let guard = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("loopback connection must yield direct guard");
        let direct_id = selected_direct_path_id(&conn).expect("server direct PathId");
        assert_eq!(
            guard.direct_path_id(),
            Some(direct_id),
            "DirectPathMonitor guard must expose selected direct PathId"
        );

        let wrapped = IrohPeerConnection::new(conn.clone());
        assert_eq!(wrapped.selected_direct_path_id(), Some(direct_id));

        let (mut send, mut recv) = wrapped.accept_bi().await.unwrap();
        let pinned_id = send
            .pin_to_direct_path(&wrapped)
            .expect("NetSendStream::pin_to_direct_path must succeed on loopback direct path");
        assert_eq!(pinned_id, direct_id);

        let mut req_buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut recv, &mut req_buf)
            .await
            .unwrap();
        assert_eq!(req_buf, b"hello-direct-pin");

        send.write_all(b"reply-direct-pin").await.unwrap();
        send.finish().unwrap();

        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    });

    let client_conn = client_ep
        .endpoint()
        .connect(server_addr, ALPN_STREAM)
        .await
        .unwrap();
    wait_for_direct_path(&client_conn, Duration::from_secs(5))
        .await
        .unwrap();
    let cli_direct_id = selected_direct_path_id(&client_conn).expect("client direct PathId");

    // Pin raw SendStream on client side and verify clean full transfer (zero premature FIN).
    let (mut send, mut recv) = client_conn.open_bi().await.unwrap();
    let pinned_cli_id = pin_send_stream_to_direct_path(&client_conn, &send)
        .expect("pin_send_stream_to_direct_path must succeed on live direct path");
    assert_eq!(pinned_cli_id, cli_direct_id);

    send.write_all(b"hello-direct-pin").await.unwrap();
    send.finish().unwrap();
    let reply = recv.read_to_end(1024).await.unwrap();
    assert_eq!(reply, b"reply-direct-pin");

    // Pinning an already-finished/closed SendStream on a still-live direct connection must
    // exercise the `set_affinity(Sticky)` error branch and fail closed with `DirectPathRequired`.
    let closed_stream_err = pin_send_stream_to_direct_path(&client_conn, &send)
        .expect_err("pinning a finished send stream must fail closed");
    assert!(
        matches!(closed_stream_err, NetError::DirectPathRequired),
        "expected NetError::DirectPathRequired for finished stream, got {closed_stream_err:?}"
    );

    // Now close connection -> `pin_send_stream_to_direct_path` MUST fail closed with
    // `NetError::DirectPathRequired` (and set `StreamAffinity::Block`)!
    let (send_after, _recv_after) = client_conn.open_bi().await.unwrap();
    client_conn.close(0u32.into(), b"done");
    let _ = client_conn.closed().await;
    let err = pin_send_stream_to_direct_path(&client_conn, &send_after)
        .expect_err("pinning on closed/non-direct connection must fail closed");
    assert!(
        matches!(err, NetError::DirectPathRequired),
        "expected NetError::DirectPathRequired, got {err:?}"
    );

    srv_task.await.unwrap();
    client_ep.shutdown().await;
    server_ep.shutdown().await;
}
