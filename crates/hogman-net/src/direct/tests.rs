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
