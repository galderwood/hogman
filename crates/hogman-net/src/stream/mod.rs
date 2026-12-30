//! Generic direct-first bidirectional stream transport (`ALPN_STREAM = b"hogman-stream/1"`).
//!
//! Enforces `iroh 1.7.0` PQ-safe flow-control window invariants (`Sec P0-1`):
//! - Endpoint-level default [`QuicTransportConfig`] starts fail-closed with `256 KiB`
//!   connection `receive_window` (`8 MiB` `stream_receive_window`, `8 MiB` `send_window`) so
//!   every unauthenticated, revoked, 2-packet PQ (`rustls/prefer-post-quantum`), or relayed
//!   peer can push at most `256 KiB` before ACL authorization and path verification.
//! - Post-ACL server promotion:
//!   - `ALPN_WEB`: promoted to `8 MiB` via [`promote_web_connection_receive_window`] strictly
//!     after `AclController` authorizes the connection.
//!   - `ALPN_STREAM`: promoted to `16 MiB` via [`spawn_stream_path_window_adjuster`] strictly
//!     after `AclController` authorizes AND `PathEvent::Selected { DirectIp }` is active
//!     (shrinking back to `256 KiB` on relay fallback).
//!   - `ALPN_GAME`: remains at `256 KiB` (with defense-in-depth
//!     [`clamp_game_connection_receive_window`]).
//! - Direct-only `ALPN_STREAM` clients use `8 MiB` stream rx / `16 MiB` conn rx / `16 MiB`
//!   send (`5 s` keepalive, `90 s` max idle timeout), enforce the Direct-Path Barrier before
//!   sending application bytes, and arm [`watch_direct_only`].
//! - Explicitly relayed `ALPN_STREAM` clients (`--allow-relay`) clamp `stream_receive_window`,
//!   `receive_window`, and `send_window` to `256 KiB` and enforce a `10 s` connect timeout.

pub mod preamble;
mod splice;

pub use splice::splice_quic_and_stream;

use std::time::Duration;

use futures_util::StreamExt;
use iroh::endpoint::{
    ConnectOptions, Connection, IdleTimeout, PathEvent, QuicTransportConfig, VarInt,
};
use iroh::{Endpoint, EndpointAddr};
use tokio::task::AbortHandle;
use tracing::debug;

use crate::game::{
    DIRECT_BARRIER_TIMEOUT, DirectPathGuard, GAME_RECEIVE_WINDOW_BYTES,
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

/// Fail-closed initial connection-level receive window on [`ManagedPenEndpoint`] (`256 KiB`).
///
/// Caps every unauthenticated, revoked, 2-packet PQ (`X25519MLKEM768`), or relayed peer to
/// `<= 256 KiB` prior to ACL authorization and path verification (`Sec P0-1`).
pub const ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;

/// Post-ACL promoted connection-level receive window for `ALPN_WEB` (`8 MiB`).
pub const WEB_RECEIVE_WINDOW_BYTES: u32 = 8 * 1024 * 1024;

/// Bounded send window for `ALPN_WEB` and default non-relayed fallback configs (`8 MiB`).
pub const WEB_SEND_WINDOW_BYTES: u64 = 8 * 1024 * 1024;

/// Direct `ALPN_STREAM` and endpoint default per-stream receive window (`8 MiB`).
pub const STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES: u32 = 8 * 1024 * 1024;

/// Direct `ALPN_STREAM` connection-level receive window (`16 MiB`).
pub const STREAM_DIRECT_RECEIVE_WINDOW_BYTES: u32 = 16 * 1024 * 1024;

/// Direct `ALPN_STREAM` send window (`16 MiB`).
pub const STREAM_DIRECT_SEND_WINDOW_BYTES: u64 = 16 * 1024 * 1024;

/// Clamped per-stream receive window for relayed `ALPN_STREAM`, `ALPN_GAME`, and
/// `ALPN_REVOCATION_PUSH` (`256 KiB`).
pub const STREAM_RELAYED_STREAM_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;

/// Clamped connection-level receive window for relayed `ALPN_STREAM` and `ALPN_GAME` (`256 KiB`).
pub const STREAM_RELAYED_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;

/// Clamped send window for relayed `ALPN_STREAM`, `ALPN_GAME`, and `ALPN_REVOCATION_PUSH` (`256 KiB`).
pub const STREAM_RELAYED_SEND_WINDOW_BYTES: u64 = 256 * 1024;

/// Default Direct-Path Barrier timeout for `ALPN_STREAM` direct-only connections (`5 s`).
pub const STREAM_DIRECT_BARRIER_TIMEOUT: Duration = DIRECT_BARRIER_TIMEOUT;

/// Default QUIC keepalive interval for active cached `ALPN_STREAM` connections (`5 s`, matching
/// `iroh 1.7.0`'s `HEARTBEAT_INTERVAL` ceiling on `default_path_keep_alive_interval`, `PERF-005`).
pub const STREAM_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum QUIC idle timeout for direct `ALPN_STREAM` connections (`90 s`).
pub const STREAM_DIRECT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Explicit connect/handshake timeout for relayed `ALPN_STREAM` connections (`10 s`, `Sec P1-3`).
pub const STREAM_RELAYED_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn stream_direct_idle_timeout() -> IdleTimeout {
    IdleTimeout::try_from(STREAM_DIRECT_MAX_IDLE_TIMEOUT)
        .expect("90s fits in QUIC VarInt IdleTimeout")
}

/// Builds the fail-closed endpoint-level [`QuicTransportConfig`] used by
/// [`crate::endpoint::ManagedPenEndpoint`] (`8 MiB` stream rx / `256 KiB` initial conn rx /
/// `8 MiB` send, keeping `iroh 1.7.0`'s default `30 s` `max_idle_timeout` rather than `90 s`
/// for non-stream `hogman-mobile` / `ALPN_WEB` endpoints, `#5974`).
///
/// Note: `iroh 1.7.0`'s `QuicTransportConfig::builder()` itself defaults to `5 s`
/// `keep_alive_interval` / `default_path_keep_alive_interval` (`QuicTransportConfigBuilder` does
/// not expose `None`), and `hogman-mobile` explicitly tears down proxies/endpoints on `stop_scope`,
/// `on_background`, and `shutdown_all`.
///
/// QUIC enforces `min(conn_max_data, stream_max_data)`, so every peer is capped to `256 KiB`
/// until `HostdServer` promotes the connection after ACL (and `DirectIp` for `ALPN_STREAM`).
pub fn endpoint_default_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES))
        .send_window(WEB_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the server-side direct-stream multi-ALPN fallback [`QuicTransportConfig`] used by
/// `HostdServer` for 2-packet PQ ClientHellos when at least one `ALPN_STREAM` listener is
/// active and all stream services are `direct_only` (`8 MiB` stream rx / `256 KiB` initial
/// conn rx / `8 MiB` send, `5 s` QUIC keepalive, `90 s` max idle, `#5962`/`#5974`).
pub fn endpoint_stream_direct_fallback_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .max_idle_timeout(Some(stream_direct_idle_timeout()))
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES))
        .send_window(WEB_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the relay-clamped multi-ALPN fallback [`QuicTransportConfig`] used for 2-packet PQ
/// ClientHellos whenever any registered `ALPN_STREAM` service permits relay fallback
/// (`8 MiB` stream rx / `256 KiB` initial conn rx / `256 KiB` send).
pub fn endpoint_relay_clamped_fallback_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .max_idle_timeout(Some(stream_direct_idle_timeout()))
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES))
        .send_window(STREAM_RELAYED_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the single-ALPN server [`QuicTransportConfig`] for `ALPN_WEB`
/// (`8 MiB` stream rx / `256 KiB` initial conn rx / `8 MiB` send).
pub fn server_web_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES))
        .send_window(WEB_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the single-ALPN server [`QuicTransportConfig`] for `ALPN_GAME` and
/// `ALPN_REVOCATION_PUSH` (`256 KiB` stream rx / `256 KiB` conn rx / `256 KiB` send).
pub fn server_clamped_control_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(STREAM_RELAYED_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES))
        .send_window(STREAM_RELAYED_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the single-ALPN server [`QuicTransportConfig`] for `ALPN_STREAM` when all registered
/// services are `direct_only` (`8 MiB` stream rx / `256 KiB` initial conn rx / `16 MiB` send).
pub fn server_stream_direct_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .max_idle_timeout(Some(stream_direct_idle_timeout()))
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES))
        .send_window(STREAM_DIRECT_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the single-ALPN server [`QuicTransportConfig`] for `ALPN_STREAM` when any registered
/// service permits relay fallback (`8 MiB` stream rx / `256 KiB` initial conn rx / `256 KiB` send).
pub fn server_stream_relayed_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .max_idle_timeout(Some(stream_direct_idle_timeout()))
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES))
        .send_window(STREAM_RELAYED_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the client [`QuicTransportConfig`] for direct `ALPN_STREAM` connections
/// (`8 MiB` stream rx / `16 MiB` conn rx / `16 MiB` send, `5 s` QUIC keepalive, `90 s` max idle).
pub fn stream_direct_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(STREAM_KEEP_ALIVE_INTERVAL)
        .max_idle_timeout(Some(stream_direct_idle_timeout()))
        .stream_receive_window(VarInt::from_u32(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(STREAM_DIRECT_RECEIVE_WINDOW_BYTES))
        .send_window(STREAM_DIRECT_SEND_WINDOW_BYTES)
        .build()
}

/// Builds the client [`QuicTransportConfig`] for explicitly relayed `ALPN_STREAM` connections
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
/// (`8 MiB` stream rx / `16 MiB` conn rx / `16 MiB` send).
pub fn stream_direct_connect_options() -> ConnectOptions {
    ConnectOptions::new().with_transport_config(stream_direct_transport_config())
}

/// Builds [`ConnectOptions`] configured for explicitly relayed `ALPN_STREAM` connections
/// (`256 KiB` stream rx / `256 KiB` conn rx / `256 KiB` send).
pub fn stream_relayed_connect_options() -> ConnectOptions {
    ConnectOptions::new().with_transport_config(stream_relayed_transport_config())
}

/// Promotes an ACL-authorized `ALPN_WEB` connection's receive window from the fail-closed
/// `256 KiB` endpoint default to `8 MiB`.
pub fn promote_web_connection_receive_window(conn: &Connection) {
    conn.set_receive_window(VarInt::from_u32(WEB_RECEIVE_WINDOW_BYTES));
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
/// `16 MiB` whenever the selected path is `DirectIp`.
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

/// Opens a direct-only `ALPN_STREAM` connection on `endpoint` with `8 MiB` / `16 MiB` /
/// `16 MiB` windows, enforces the full-window Direct-Path Barrier (no 2.5 s split, retrying
/// once only on pre-QNT handshake error), and immediately arms [`watch_direct_only`] before
/// returning `(conn, direct_guard)`.
pub async fn connect_stream_direct(
    endpoint: &Endpoint,
    peer_addr: EndpointAddr,
    timeout: Duration,
) -> Result<(Connection, DirectPathGuard)> {
    let conn = connect_direct_only_with_alpn(
        endpoint,
        peer_addr,
        ALPN_STREAM,
        stream_direct_connect_options,
        timeout,
    )
    .await?;

    let guard = watch_direct_only(conn.clone());
    if !is_direct_selected(&conn) {
        return Err(NetError::DirectPathRequired);
    }
    Ok((conn, guard))
}

/// Opens an explicitly relay-permitted `ALPN_STREAM` connection on `endpoint` with
/// client flow-control windows clamped to `256 KiB` (`--allow-relay`) and bounded by
/// [`STREAM_RELAYED_CONNECT_TIMEOUT`] (`10 s`, `Sec P1-3`).
pub async fn connect_stream_relayed(
    endpoint: &Endpoint,
    peer_addr: EndpointAddr,
) -> Result<Connection> {
    connect_stream_relayed_with_timeout(endpoint, peer_addr, STREAM_RELAYED_CONNECT_TIMEOUT).await
}

/// Opens an explicitly relay-permitted `ALPN_STREAM` connection on `endpoint` bounded by
/// an explicit `timeout` covering both connect initiation and QUIC handshake completion.
pub async fn connect_stream_relayed_with_timeout(
    endpoint: &Endpoint,
    peer_addr: EndpointAddr,
    timeout: Duration,
) -> Result<Connection> {
    let fut = async {
        let connecting = endpoint
            .connect_with_opts(peer_addr, ALPN_STREAM, stream_relayed_connect_options())
            .await
            .map_err(|err| NetError::Connection(format!("ALPN_STREAM connect failed: {err}")))?;
        connecting
            .await
            .map_err(|err| NetError::Connection(format!("ALPN_STREAM handshake failed: {err}")))
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| {
        NetError::Connection(format!(
            "ALPN_STREAM relayed connect timed out after {} ms",
            timeout.as_millis()
        ))
    })?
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
        assert!(STREAM_DIRECT_BARRIER_TIMEOUT >= Duration::from_secs(5));
        assert_eq!(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES, 256 * 1024);
        assert_eq!(WEB_RECEIVE_WINDOW_BYTES, 8 * 1024 * 1024);
        assert_eq!(STREAM_DIRECT_STREAM_RECEIVE_WINDOW_BYTES, 8 * 1024 * 1024);
        assert_eq!(STREAM_DIRECT_RECEIVE_WINDOW_BYTES, 16 * 1024 * 1024);
        assert_eq!(STREAM_DIRECT_SEND_WINDOW_BYTES, 16 * 1024 * 1024);
        assert_eq!(STREAM_DIRECT_MAX_IDLE_TIMEOUT, Duration::from_secs(90));
        assert_eq!(STREAM_RELAYED_CONNECT_TIMEOUT, Duration::from_secs(10));
    }

    #[test]
    fn endpoint_default_keeps_30s_idle_while_stream_pq_fallbacks_enforce_5s_and_90s() {
        // `#5974`: `endpoint_default_transport_config()` is inherited by `hogman-mobile` and
        // `ALPN_WEB` endpoints; keep `iroh 1.7.0`'s default 30 s `max_idle_timeout` (note `iroh`
        // itself defaults `keep_alive_interval` to `Some(5s)` inside `QuicTransportConfig::builder()`).
        let default_dbg = format!("{:?}", endpoint_default_transport_config());
        assert!(
            default_dbg.contains("max_idle_timeout: Some(30000)"),
            "endpoint_default_transport_config should keep iroh's 30s default max_idle_timeout: {default_dbg}"
        );
        assert!(
            default_dbg.contains("receive_window: 262144"),
            "endpoint_default_transport_config must keep 256 KiB fail-closed initial receive_window: {default_dbg}"
        );

        // `#5962`/`#5974`: Server-side `HostdServer` PQ 2-packet fallback configs (used only when
        // `ALPN_STREAM` listeners are registered) MUST enforce 5 s keepalive and 90 s max idle.
        for (name, cfg_dbg) in [
            (
                "endpoint_stream_direct_fallback_transport_config",
                format!("{:?}", endpoint_stream_direct_fallback_transport_config()),
            ),
            (
                "endpoint_relay_clamped_fallback_transport_config",
                format!("{:?}", endpoint_relay_clamped_fallback_transport_config()),
            ),
        ] {
            assert!(
                cfg_dbg.contains("keep_alive_interval: Some(5s)")
                    && cfg_dbg.contains("default_path_keep_alive_interval: Some(5s)")
                    && cfg_dbg.contains("max_idle_timeout: Some(90000)")
                    && cfg_dbg.contains("receive_window: 262144"),
                "{name} mismatch: {cfg_dbg}"
            );
        }
    }

    #[tokio::test]
    async fn pq_fail_closed_256kib_initial_window_blocks_until_promoted_to_16mib() {
        let pen_id = [0x44u8; 32];
        let server_ep = bind_loopback_endpoint(pen_id, 0x41, vec![ALPN_STREAM.to_vec()]).await;
        let client_ep = bind_loopback_endpoint(pen_id, 0x42, Vec::new()).await;

        let (promote_tx, promote_rx) = tokio::sync::oneshot::channel::<()>();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<bool>();
        let (drained_tx, drained_rx) = tokio::sync::oneshot::channel::<()>();

        let server_bg = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = server_bg.endpoint().accept().await.expect("incoming");
            // Under workspace `rustls/prefer-post-quantum` (`X25519MLKEM768`), packet 1 typically
            // cannot carry the full ~1.5 KiB ClientHello so `decrypt().alpns()` returns None.
            // Either way, endpoint_default_transport_config() MUST enforce <= 256 KiB pre-promotion!
            let decrypted_had_alpns = incoming
                .decrypt()
                .and_then(|d| d.alpns())
                .is_some();
            let _ = accepted_tx.send(decrypted_had_alpns);

            let conn = incoming.await.expect("accept conn");
            let (_send, mut recv) = conn.accept_bi().await.expect("accept_bi");

            // Wait until the client confirms its >256 KiB burst is blocked by flow control
            // before promoting via spawn_stream_path_window_adjuster (DirectIp -> 16 MiB).
            promote_rx.await.expect("promote signal");
            let adjuster = spawn_stream_path_window_adjuster(conn.clone());

            let mut drained = vec![0u8; 512 * 1024];
            recv.read_exact(&mut drained)
                .await
                .expect("drain 512 KiB after DirectIp promotion");
            let _ = drained_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
            adjuster.abort();
        });

        let server_addr = server_ep.local_addr().to_iroh_addr().unwrap();
        let (cli_conn, _guard) =
            connect_stream_direct(client_ep.endpoint(), server_addr, Duration::from_secs(3))
                .await
                .expect("connect_stream_direct");
        let _decrypted_had_alpns = accepted_rx.await.expect("accepted signal");

        let (mut send, _recv) = cli_conn.open_bi().await.expect("open_bi");
        let payload = vec![0xABu8; 512 * 1024];

        // While server stays at the fail-closed 256 KiB initial receive_window (and is not reading),
        // writing 512 KiB MUST stall at <= 256 KiB and time out!
        {
            let write_fut = send.write_all(&payload);
            tokio::pin!(write_fut);
            let pre_promote = tokio::time::timeout(Duration::from_millis(250), &mut write_fut).await;
            assert!(
                pre_promote.is_err(),
                "512 KiB write MUST block under fail-closed 256 KiB initial receive_window before ACL/DirectIp promotion"
            );

            // Promote connection to DirectIp 16 MiB receive_window; the stalled 512 KiB write must
            // unblock and finish promptly.
            promote_tx.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(3), &mut write_fut)
                .await
                .expect("512 KiB write must complete after 16 MiB DirectIp promotion")
                .expect("write_all ok");
        }
        send.finish().expect("finish send");
        tokio::time::timeout(Duration::from_secs(3), drained_rx)
            .await
            .expect("server must finish draining 512 KiB")
            .expect("drained signal");

        cli_conn.close(VarInt::from_u32(0), b"done");
        srv_task.await.expect("server task");
        client_ep.shutdown().await;
        server_ep.shutdown().await;
    }

    #[tokio::test]
    async fn connect_stream_relayed_with_timeout_fails_promptly_on_unreachable_peer() {
        let pen_id = [0x45u8; 32];
        let client_ep = bind_loopback_endpoint(pen_id, 0x51, Vec::new()).await;
        let ghost_ep = bind_loopback_endpoint(pen_id, 0x52, Vec::new()).await;
        let ghost_addr = ghost_ep.local_addr().to_iroh_addr().unwrap();
        ghost_ep.shutdown().await;

        let started = tokio::time::Instant::now();
        let err = connect_stream_relayed_with_timeout(
            client_ep.endpoint(),
            ghost_addr,
            Duration::from_millis(200),
        )
        .await
        .expect_err("connect_stream_relayed to unreachable peer must fail");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "relayed connect must fail promptly, took {:?}",
            started.elapsed()
        );
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );
        client_ep.shutdown().await;
    }
}
