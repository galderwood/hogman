//! Generic direct-first bidirectional stream transport (`ALPN_STREAM = b"hogman-stream/1"`).
//!
//! Enforces `iroh 1.7.0` flow-control window invariants:
//! - Endpoint-level default [`QuicTransportConfig`] bounded to `4 MiB` stream receive,
//!   `8 MiB` connection receive, and `8 MiB` send.
//! - Direct-only `ALPN_STREAM` clients use `4 MiB` / `8 MiB` / `8 MiB` windows, enforce
//!   the Direct-Path Barrier before sending application bytes, and arm [`watch_direct_only`].
//! - Explicitly relayed `ALPN_STREAM` clients (`--allow-relay`) clamp `stream_receive_window`,
//!   `receive_window`, and `send_window` to `256 KiB`.
//! - Server-side post-handshake handlers clamp `ALPN_GAME` connections to `256 KiB` via
//!   [`clamp_game_connection_receive_window`] and dynamically adjust `ALPN_STREAM` connection
//!   receive windows (`256 KiB` on Relay, `8 MiB` on DirectIp) via
//!   [`spawn_stream_path_window_adjuster`].

pub mod preamble;

use std::time::Duration;

use futures_util::StreamExt;
use iroh::endpoint::{ConnectOptions, Connection, PathEvent, QuicTransportConfig, VarInt};
use iroh::{Endpoint, EndpointAddr};
use tokio::task::AbortHandle;
use tracing::debug;

use crate::game::{
    DIRECT_BARRIER_RETRY_AT, DIRECT_BARRIER_TIMEOUT, DirectPathGuard, GAME_RECEIVE_WINDOW_BYTES,
    connect_direct_only_with_alpn, is_direct_selected, wait_for_direct_path, watch_direct_only,
};
use crate::{ALPN_STREAM, NetError, Result};

pub use preamble::{
    DEFAULT_PREAMBLE_READ_TIMEOUT, MAX_STREAM_ACK_BYTES, MAX_STREAM_ACK_CBOR_BYTES,
    MAX_STREAM_PREAMBLE_BYTES, MAX_STREAM_PREAMBLE_CBOR_BYTES, MAX_STREAM_PREAMBLE_GOSSIP_COUNT,
    MAX_STREAM_SERVICE_SLUG_LEN, MIN_STREAM_SERVICE_SLUG_LEN, STREAM_BIND_ACK_MAGIC,
    STREAM_BIND_MAGIC, StreamBindAck, StreamBindPreamble, StreamBindStatus, exchange_stream_bind,
    exchange_stream_bind_with_timeout, validate_stream_service_slug,
};

/// Direct `ALPN_STREAM` and endpoint default per-stream receive window (`4 MiB`).
pub const STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

/// Direct `ALPN_STREAM` and endpoint default connection-level receive window (`8 MiB`).
pub const STREAM_DIRECT_RECEIVE_WINDOW_BYTES: u32 = 8 * 1024 * 1024;

/// Direct `ALPN_STREAM` and endpoint default send window (`8 MiB`).
pub const STREAM_DIRECT_SEND_WINDOW_BYTES: u64 = 8 * 1024 * 1024;

/// Clamped per-stream receive window for relayed `ALPN_STREAM` (`256 KiB`).
pub const STREAM_RELAYED_STREAM_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;

/// Clamped connection-level receive window for relayed `ALPN_STREAM` and `ALPN_GAME` (`256 KiB`).
pub const STREAM_RELAYED_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;

/// Clamped send window for relayed `ALPN_STREAM` (`256 KiB`).
pub const STREAM_RELAYED_SEND_WINDOW_BYTES: u64 = 256 * 1024;

/// Default Direct-Path Barrier timeout for `ALPN_STREAM` direct-only connections (`5 s`).
pub const STREAM_DIRECT_BARRIER_TIMEOUT: Duration = DIRECT_BARRIER_TIMEOUT;

/// Default retry split for `ALPN_STREAM` direct-only connection attempts (`2.5 s`).
pub const STREAM_DIRECT_BARRIER_RETRY_AT: Duration = DIRECT_BARRIER_RETRY_AT;

/// Default QUIC keepalive interval for active cached `ALPN_STREAM` connections (`5 s`, matching
/// `iroh 1.7.0`'s `HEARTBEAT_INTERVAL` ceiling on `default_path_keep_alive_interval`, `PERF-005`).
pub const STREAM_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Builds the bounded endpoint-level [`QuicTransportConfig`] used by
/// [`crate::endpoint::ManagedPenEndpoint`] (`4 MiB` stream rx / `8 MiB` conn rx / `8 MiB` send).
pub fn endpoint_default_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(STREAM_DIRECT_RECEIVE_WINDOW_BYTES))
        .send_window(STREAM_DIRECT_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the [`QuicTransportConfig`] for direct `ALPN_STREAM` connections
/// (`4 MiB` stream rx / `8 MiB` conn rx / `8 MiB` send, `5 s` QUIC keepalive).
pub fn stream_direct_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(STREAM_DIRECT_RECEIVE_WINDOW_BYTES))
        .send_window(STREAM_DIRECT_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the [`QuicTransportConfig`] for explicitly relayed `ALPN_STREAM` connections
/// (`256 KiB` stream rx / `256 KiB` conn rx / `256 KiB` send, `5 s` QUIC keepalive).
pub fn stream_relayed_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .stream_receive_window(VarInt::from_u32(STREAM_RELAYED_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(STREAM_RELAYED_RECEIVE_WINDOW_BYTES))
        .send_window(STREAM_RELAYED_SEND_WINDOW_BYTES)
        .build()
}

/// Builds [`ConnectOptions`] configured for direct `ALPN_STREAM` connections
/// (`4 MiB` stream rx / `8 MiB` conn rx / `8 MiB` send).
pub fn stream_direct_connect_options() -> ConnectOptions {
    ConnectOptions::new().with_transport_config(stream_direct_transport_config())
}

/// Builds [`ConnectOptions`] configured for explicitly relayed `ALPN_STREAM` connections
/// (`256 KiB` stream rx / `256 KiB` conn rx / `256 KiB` send).
pub fn stream_relayed_connect_options() -> ConnectOptions {
    ConnectOptions::new().with_transport_config(stream_relayed_transport_config())
}

/// Clamps an accepted `ALPN_GAME` connection's receive window to `256 KiB` post-handshake.
pub fn clamp_game_connection_receive_window(conn: &Connection) {
    conn.set_receive_window(VarInt::from_u32(GAME_RECEIVE_WINDOW_BYTES));
}

#[inline]
fn apply_stream_window_for_path(conn: &Connection, is_direct: bool) {
    let window = if is_direct {
        STREAM_DIRECT_RECEIVE_WINDOW_BYTES
    } else {
        STREAM_RELAYED_RECEIVE_WINDOW_BYTES
    };
    conn.set_receive_window(VarInt::from_u32(window));
}

/// Spawns a background task watching `conn.path_events()` that adjusts the connection-level
/// receive window to `256 KiB` whenever the selected path is relayed (or non-IP) and
/// `8 MiB` whenever the selected path is `DirectIp`.
///
/// Aborting the returned [`AbortHandle`] stops the watcher cleanly.
pub fn spawn_stream_path_window_adjuster(conn: Connection) -> AbortHandle {
    let handle = tokio::spawn(async move {
        // Subscribe BEFORE inspecting current path state so no path transition is missed.
        let mut events = conn.path_events();
        apply_stream_window_for_path(&conn, is_direct_selected(&conn));

        let closed = conn.closed();
        tokio::pin!(closed);

        loop {
            tokio::select! {
                biased;
                _ = &mut closed => break,
                maybe_ev = events.next() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    match ev {
                        PathEvent::Selected { remote_addr, .. } => {
                            let direct = remote_addr.is_ip();
                            apply_stream_window_for_path(&conn, direct);
                            debug!(direct, "adjusted ALPN_STREAM connection receive window on path selection");
                        }
                        PathEvent::Closed { .. } | PathEvent::Lagged { .. } => {
                            let direct = is_direct_selected(&conn);
                            apply_stream_window_for_path(&conn, direct);
                            debug!(direct, "re-evaluated ALPN_STREAM connection receive window");
                        }
                        _ => {}
                    }
                }
            }
        }
    });
    handle.abort_handle()
}

/// Server-side Direct-Path Barrier helper for `ALPN_STREAM` connections bound to a
/// `direct_only` (`allow_relay = false`) service.
///
/// Reuses the exact `ALPN_GAME` Direct-Path Barrier (`wait_for_direct_path`), closing
/// `conn` and failing closed with [`NetError::DirectPathRequired`] if a direct IP path
/// is not selected within `timeout`.
pub async fn enforce_stream_direct_only(conn: &Connection, timeout: Duration) -> Result<()> {
    if conn.alpn() != ALPN_STREAM {
        return Err(NetError::Connection(format!(
            "expected ALPN_STREAM, got {:?}",
            String::from_utf8_lossy(conn.alpn())
        )));
    }
    wait_for_direct_path(conn, timeout).await
}

/// Opens a direct-only `ALPN_STREAM` connection on `endpoint` with `4 MiB` / `8 MiB` /
/// `8 MiB` windows, enforces the Direct-Path Barrier (with 1 retry at `min(timeout/2, 2.5s)`),
/// and immediately arms [`watch_direct_only`] before returning `(conn, direct_guard)`.
pub async fn connect_stream_direct(
    endpoint: &Endpoint,
    peer_addr: EndpointAddr,
    timeout: Duration,
) -> Result<(Connection, DirectPathGuard)> {
    let retry_at = (timeout / 2).min(STREAM_DIRECT_BARRIER_RETRY_AT);
    let retry_at = if retry_at.is_zero() {
        timeout
    } else {
        retry_at
    };

    let conn = connect_direct_only_with_alpn(
        endpoint,
        peer_addr,
        ALPN_STREAM,
        stream_direct_connect_options,
        timeout,
        retry_at,
    )
    .await?;

    let guard = watch_direct_only(conn.clone());
    if !is_direct_selected(&conn) {
        return Err(NetError::DirectPathRequired);
    }
    Ok((conn, guard))
}

/// Opens an explicitly relay-permitted `ALPN_STREAM` connection on `endpoint` with
/// client flow-control windows clamped to `256 KiB` (`--allow-relay`).
pub async fn connect_stream_relayed(
    endpoint: &Endpoint,
    peer_addr: EndpointAddr,
) -> Result<Connection> {
    let connecting = endpoint
        .connect_with_opts(peer_addr, ALPN_STREAM, stream_relayed_connect_options())
        .await
        .map_err(|err| NetError::Connection(format!("ALPN_STREAM connect failed: {err}")))?;
    connecting
        .await
        .map_err(|err| NetError::Connection(format!("ALPN_STREAM handshake failed: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
    use crate::transport::PenTransport;

    async fn bind_loopback_endpoint(
        pen_id: [u8; 32],
        key_byte: u8,
        alpns: Vec<Vec<u8>>,
    ) -> std::sync::Arc<ManagedPenEndpoint> {
        crate::ensure_crypto_provider();
        let mut cfg = PenEndpointConfig::new(pen_id, [key_byte; 32], Vec::new());
        cfg.allow_relay_disabled = true;
        cfg.https_probes = false;
        cfg.alpns = alpns;
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        ManagedPenEndpoint::bind(cfg)
            .await
            .expect("bind loopback endpoint")
    }

    #[tokio::test]
    async fn connect_stream_direct_and_preamble_exchange_over_loopback() {
        let pen_id = [0x42u8; 32];
        let server_ep = bind_loopback_endpoint(pen_id, 0x11, vec![ALPN_STREAM.to_vec()]).await;
        let client_ep = bind_loopback_endpoint(pen_id, 0x22, Vec::new()).await;

        let server_bg = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = server_bg.endpoint().accept().await.expect("incoming");
            let conn = incoming.await.expect("accept conn");
            let adjuster = spawn_stream_path_window_adjuster(conn.clone());
            enforce_stream_direct_only(&conn, Duration::from_secs(3))
                .await
                .expect("loopback direct path");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            let preamble = StreamBindPreamble::read_from(&mut recv)
                .await
                .expect("read preamble");
            assert_eq!(preamble.service, "echo-svc");
            StreamBindAck::ok()
                .write_to(&mut send)
                .await
                .expect("write ack");

            // Raw byte echo after ack on the exact same bi-stream.
            let mut msg = [0u8; 11];
            recv.read_exact(&mut msg).await.expect("read payload");
            send.write_all(&msg).await.expect("echo payload");
            send.finish().expect("finish send");
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
            adjuster.abort();
        });

        let server_addr = server_ep.local_addr().to_iroh_addr().unwrap();
        let (cli_conn, _direct_guard) =
            connect_stream_direct(client_ep.endpoint(), server_addr, Duration::from_secs(3))
                .await
                .expect("connect_stream_direct");
        assert_eq!(cli_conn.alpn(), ALPN_STREAM);
        assert!(is_direct_selected(&cli_conn));

        let (mut send, mut recv) = cli_conn.open_bi().await.expect("open_bi");
        let preamble = StreamBindPreamble::new("echo-svc").unwrap();
        let ack = exchange_stream_bind(&mut send, &mut recv, &preamble)
            .await
            .expect("exchange_stream_bind");
        assert_eq!(ack, StreamBindAck::ok());

        send.write_all(b"hello-world").await.expect("write raw");
        let mut echoed = [0u8; 11];
        recv.read_exact(&mut echoed).await.expect("read echoed");
        assert_eq!(&echoed, b"hello-world");

        cli_conn.close(VarInt::from_u32(0), b"done");
        srv_task.await.expect("server task");
        client_ep.shutdown().await;
        server_ep.shutdown().await;
    }

    #[tokio::test]
    async fn connect_stream_relayed_and_clamp_game_window_succeed() {
        let pen_id = [0x43u8; 32];
        let server_ep = bind_loopback_endpoint(
            pen_id,
            0x31,
            vec![ALPN_STREAM.to_vec(), crate::ALPN_GAME.to_vec()],
        )
        .await;
        let client_ep = bind_loopback_endpoint(pen_id, 0x32, Vec::new()).await;

        let server_bg = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            for _ in 0..2 {
                let incoming = server_bg.endpoint().accept().await.expect("incoming");
                let conn = incoming.await.expect("accept");
                if conn.alpn() == crate::ALPN_GAME {
                    clamp_game_connection_receive_window(&conn);
                    assert!(
                        enforce_stream_direct_only(&conn, Duration::from_millis(200))
                            .await
                            .is_err(),
                        "enforce_stream_direct_only must reject non-ALPN_STREAM connection"
                    );
                } else {
                    let adjuster = spawn_stream_path_window_adjuster(conn.clone());
                    let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
                    let _ = StreamBindPreamble::read_from(&mut recv).await.unwrap();
                    StreamBindAck::denied().write_to(&mut send).await.unwrap();
                    let _ = send.finish();
                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
                    adjuster.abort();
                }
            }
        });

        let server_addr = server_ep.local_addr().to_iroh_addr().unwrap();
        let relayed_conn = connect_stream_relayed(client_ep.endpoint(), server_addr.clone())
            .await
            .expect("connect_stream_relayed");
        let (mut send, mut recv) = relayed_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("denied-svc").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::denied());
        relayed_conn.close(VarInt::from_u32(0), b"done");

        let game_conn = client_ep
            .endpoint()
            .connect(server_addr, crate::ALPN_GAME)
            .await
            .expect("connect ALPN_GAME");
        clamp_game_connection_receive_window(&game_conn);
        game_conn.close(VarInt::from_u32(0), b"done");

        srv_task.await.expect("server task");
        client_ep.shutdown().await;
        server_ep.shutdown().await;
    }

    #[test]
    fn stream_keepalive_within_iroh_heartbeat_ceiling() {
        // iroh 1.7.0 ignores `default_path_keep_alive_interval` > 5s (`HEARTBEAT_INTERVAL`, PERF-005).
        assert!(STREAM_KEEP_ALIVE_INTERVAL <= Duration::from_secs(5));
        assert!(!STREAM_KEEP_ALIVE_INTERVAL.is_zero());
    }
}
