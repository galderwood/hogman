//! Direct-only QUIC transport helpers and flow-control discipline for `ALPN_SEND`.
//!
//! Security and bandwidth invariants:
//! - Every `ALPN_SEND` connection MUST pass the `5 s` Direct-Path Barrier
//!   ([`DIRECT_BARRIER_TIMEOUT`]) and arm [`DirectPathGuard`] BEFORE sending or reading
//!   even the `<= 16 KiB` `TransferOffer` so zero file bytes ever traverse `hogman-relay`.
//! - Receiver connections start fail-closed at `ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES`
//!   (`256 KiB`) through 2-packet PQ ClientHello, Layer-0 ACL, direct-path barrier, offer
//!   receipt, and human consent wait.
//! - [`promote_send_receive_window`] expands the receiver's connection receive window to
//!   `16 MiB` (`SEND_CONN_RECEIVE_WINDOW_BYTES`) strictly AFTER Layer-0 ACL + `DirectIp` +
//!   explicit recipient acceptance.

use std::time::Duration;

use iroh::endpoint::{ConnectOptions, Connection, IdleTimeout, QuicTransportConfig, VarInt};
use iroh::{Endpoint, EndpointAddr};

use crate::direct::{
    DIRECT_BARRIER_TIMEOUT, DirectPathGuard, connect_direct_only_with_alpn_and_close_code,
    is_direct_selected, wait_for_direct_path_with_close_code, watch_direct_only_with_close_code,
};
use crate::stream::ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES;
use crate::transport::IrohPeerConnection;
use crate::{ALPN_SEND, NetError, Result};

/// Per-stream QUIC receive window for `ALPN_SEND` (`8 MiB`, pipelining up to 32 × 256 KiB chunks).
pub const SEND_STREAM_RECEIVE_WINDOW_BYTES: u32 = 8 * 1024 * 1024;

/// Promoted connection-level QUIC receive window for accepted direct `ALPN_SEND` transfers (`16 MiB`).
pub const SEND_CONN_RECEIVE_WINDOW_BYTES: u32 = 16 * 1024 * 1024;

/// Client-side connection-level QUIC send window for direct `ALPN_SEND` transfers (`16 MiB`).
pub const SEND_CONN_SEND_WINDOW_BYTES: u64 = 16 * 1024 * 1024;

/// Server-side connection-level QUIC send window for `ALPN_SEND` (`256 KiB` — receivers only send
/// compact control frames such as `OfferDecision`, `ResumePlan`, and `TransferDone`).
pub const SEND_SERVER_INITIAL_SEND_WINDOW_BYTES: u64 = 256 * 1024;

/// Maximum QUIC idle timeout for `ALPN_SEND` connections (`90 s`).
pub const SEND_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// QUIC keepalive interval for `ALPN_SEND` connections (`5 s`, matching `iroh 1.7.0`'s
/// `HEARTBEAT_INTERVAL` ceiling).
pub const SEND_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Default Direct-Path Barrier timeout for `ALPN_SEND` (`5 s`).
pub const SEND_DIRECT_BARRIER_TIMEOUT: Duration = DIRECT_BARRIER_TIMEOUT;

// Application QUIC close codes (`"SND\x01"..`, distinct from `DIRECT_CLOSE_CODE_* = 0x4741_4D*`,
// `WEB_DIRECT_ONLY_STOP_CODE = 0x5745_4201`, and `HOSTD_CLOSE_CODE_* = 0x484F_53*`).

/// Application QUIC close code sent when an `ALPN_SEND` connection loses its direct IP path.
pub const SEND_CLOSE_CODE_RELAY_FALLBACK: u32 = 0x534E_4401;

/// Application QUIC close code sent when the `ALPN_SEND` direct-path barrier times out.
pub const SEND_CLOSE_CODE_BARRIER_TIMEOUT: u32 = 0x534E_4402;

/// Application QUIC close code sent when a chunk or file BLAKE3 digest fails verification.
pub const SEND_CLOSE_CODE_HASH_MISMATCH: u32 = 0x534E_4403;

/// Application QUIC close code sent when a peer/pen is revoked or owner-rotated mid-transfer.
pub const SEND_CLOSE_CODE_REVOKED: u32 = 0x534E_4404;

/// Application QUIC close code sent when `ALPN_SEND` is disabled on the receiving pen.
pub const SEND_CLOSE_CODE_DISABLED: u32 = 0x534E_4405;

/// Application QUIC close code sent on malformed `hogman-send/1` wire framing or state violations.
pub const SEND_CLOSE_CODE_PROTOCOL_ERROR: u32 = 0x534E_4406;

/// Application QUIC close code sent on clean user cancellation.
pub const SEND_CLOSE_CODE_CANCELLED: u32 = 0x534E_4407;

fn send_idle_timeout() -> IdleTimeout {
    IdleTimeout::try_from(SEND_MAX_IDLE_TIMEOUT)
        .expect("90s fits in QUIC VarInt IdleTimeout")
}

/// Builds the sender-side [`QuicTransportConfig`] for direct-only `ALPN_SEND` connections
/// (`8 MiB` stream rx / `16 MiB` conn rx / `16 MiB` send, `5 s` keepalive, `90 s` max idle).
pub fn send_client_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(SEND_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(SEND_KEEP_ALIVE_INTERVAL)
        .max_idle_timeout(Some(send_idle_timeout()))
        .stream_receive_window(VarInt::from_u32(SEND_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(SEND_CONN_RECEIVE_WINDOW_BYTES))
        .send_window(SEND_CONN_SEND_WINDOW_BYTES)
        .datagram_receive_buffer_size(None)
        .build()
}

/// Builds [`ConnectOptions`] configured with [`send_client_transport_config`].
pub fn send_client_connect_options() -> ConnectOptions {
    ConnectOptions::new().with_transport_config(send_client_transport_config())
}

/// Builds the receiver-side [`QuicTransportConfig`] for `ALPN_SEND` connections.
///
/// Starts fail-closed at `ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES` (`256 KiB`) connection-level
/// receive window and `256 KiB` send window so unauthenticated, pre-ACL, pre-DirectIp, and
/// pre-consent peers cannot buffer more than `256 KiB` before explicit recipient approval
/// triggers [`promote_send_receive_window`].
pub fn send_server_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .default_path_keep_alive_interval(SEND_KEEP_ALIVE_INTERVAL)
        .keep_alive_interval(SEND_KEEP_ALIVE_INTERVAL)
        .max_idle_timeout(Some(send_idle_timeout()))
        .stream_receive_window(VarInt::from_u32(SEND_STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES))
        .send_window(SEND_SERVER_INITIAL_SEND_WINDOW_BYTES)
        .datagram_receive_buffer_size(None)
        .build()
}

/// Opens a direct-only `ALPN_SEND` connection on `endpoint` with [`DIRECT_BARRIER_TIMEOUT`]
/// (`5 s`), enforces the Direct-Path Barrier before returning, and arms a closing
/// [`DirectPathGuard`] (`0 ms` teardown on `Direct -> Relay` fallback).
pub async fn connect_send_direct(
    endpoint: &Endpoint,
    peer_addr: EndpointAddr,
) -> Result<(IrohPeerConnection, DirectPathGuard)> {
    connect_send_direct_with_budget(endpoint, peer_addr, SEND_DIRECT_BARRIER_TIMEOUT).await
}

/// Configurable-budget variant of [`connect_send_direct`] (useful for deterministic tests).
pub async fn connect_send_direct_with_budget(
    endpoint: &Endpoint,
    peer_addr: EndpointAddr,
    timeout: Duration,
) -> Result<(IrohPeerConnection, DirectPathGuard)> {
    let conn = connect_direct_only_with_alpn_and_close_code(
        endpoint,
        peer_addr,
        ALPN_SEND,
        send_client_connect_options,
        timeout,
        SEND_CLOSE_CODE_BARRIER_TIMEOUT,
    )
    .await?;

    let guard = watch_direct_only_with_close_code(conn.clone(), SEND_CLOSE_CODE_RELAY_FALLBACK);
    if !is_direct_selected(&conn) {
        conn.close(
            VarInt::from_u32(SEND_CLOSE_CODE_RELAY_FALLBACK),
            b"direct path required",
        );
        return Err(NetError::DirectPathRequired);
    }
    Ok((IrohPeerConnection::new(conn), guard))
}

/// Receiver-side Direct-Path Barrier helper invoked strictly BEFORE accepting any
/// `TransferOffer` or payload stream on an accepted `ALPN_SEND` connection.
///
/// Verifies `conn.alpn() == ALPN_SEND`, waits up to `timeout` for a selected direct IP path,
/// arms [`DirectPathGuard`] (closing with [`SEND_CLOSE_CODE_RELAY_FALLBACK`] on any fallback
/// to relay), and re-verifies `is_direct_selected(conn)`.
pub async fn enforce_send_direct_only(
    conn: &Connection,
    timeout: Duration,
) -> Result<DirectPathGuard> {
    if conn.alpn() != ALPN_SEND {
        conn.close(
            VarInt::from_u32(SEND_CLOSE_CODE_PROTOCOL_ERROR),
            b"expected ALPN_SEND",
        );
        return Err(NetError::Connection(format!(
            "expected ALPN_SEND, got {:?}",
            String::from_utf8_lossy(conn.alpn())
        )));
    }
    wait_for_direct_path_with_close_code(conn, timeout, SEND_CLOSE_CODE_BARRIER_TIMEOUT).await?;
    let guard = watch_direct_only_with_close_code(conn.clone(), SEND_CLOSE_CODE_RELAY_FALLBACK);
    if !is_direct_selected(conn) {
        conn.close(
            VarInt::from_u32(SEND_CLOSE_CODE_RELAY_FALLBACK),
            b"direct path required",
        );
        return Err(NetError::DirectPathRequired);
    }
    Ok(guard)
}

/// Promotes an accepted, ACL-authorized, direct-only `ALPN_SEND` receiver connection from
/// the fail-closed `256 KiB` initial receive window to `16 MiB`
/// ([`SEND_CONN_RECEIVE_WINDOW_BYTES`]).
///
/// Callers MUST invoke this strictly AFTER:
/// 1. Layer-0 `AuthorityState` ACL check passes (and re-passes at Accept time),
/// 2. [`enforce_send_direct_only`] passes and `is_direct_selected(conn)` still holds, AND
/// 3. The recipient has explicitly accepted the transfer offer.
pub fn promote_send_receive_window(conn: &Connection) {
    conn.set_receive_window(VarInt::from_u32(SEND_CONN_RECEIVE_WINDOW_BYTES));
}
