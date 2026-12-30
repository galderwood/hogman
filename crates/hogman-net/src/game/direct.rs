use std::fmt;
use std::time::Duration;

use futures_util::StreamExt;
use iroh::endpoint::{
    ConnectOptions, ConnectingError, Connection, ConnectionError, PathEvent, QuicTransportConfig,
    VarInt,
};
use iroh::{Endpoint, EndpointAddr};
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tracing::{debug, warn};

use crate::send::{
    SEND_CLOSE_CODE_BARRIER_TIMEOUT, SEND_CLOSE_CODE_DISABLED,
};
use crate::{ALPN_GAME, ALPN_SEND, NetError, Result};

/// Default per-path idle timeout for dedicated `ALPN_GAME` connections (5 s).
pub const GAME_PATH_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default per-path keepalive interval for dedicated `ALPN_GAME` connections (1 s).
pub const GAME_PATH_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// Clamped `send_window` for `ALPN_GAME` connections (256 KiB).
pub const GAME_SEND_WINDOW_BYTES: u64 = 256 * 1024;

/// Clamped `stream_receive_window` for `ALPN_GAME` connections (256 KiB).
pub const GAME_STREAM_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;

/// Clamped connection-level `receive_window` for `ALPN_GAME` connections (256 KiB).
pub const GAME_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;

/// Clamped `datagram_send_buffer_size` for `ALPN_GAME` connections (32 KiB).
pub const GAME_DATAGRAM_SEND_BUFFER_BYTES: usize = 32 * 1024;

/// Datagram receive buffer cap for `ALPN_GAME` connections (256 KiB).
pub const GAME_DATAGRAM_RECEIVE_BUFFER_BYTES: usize = 256 * 1024;

/// Authoritative Direct-Path Barrier total budget (5 s).
///
/// Sized `>= 5 s` so `noq-proto 1.7.0`'s ~4.1 s 9-probe QNT holepunch round always runs to
/// completion on a single connection without truncation (`FRIC-024`).
pub const DIRECT_BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

/// Application QUIC close code sent when a game connection loses its direct path.
pub const GAME_CLOSE_CODE_RELAY_FALLBACK: u32 = 0x4741_4D01;

/// Application QUIC close code sent when the 5 s direct-path barrier times out.
pub const GAME_CLOSE_CODE_BARRIER_TIMEOUT: u32 = 0x4741_4D02;

/// Explicit, inspectable transport bounds applied to every `ALPN_GAME` connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GameTransportBounds {
    pub path_max_idle_timeout: Duration,
    pub path_keep_alive_interval: Duration,
    pub send_window_bytes: u64,
    pub stream_receive_window_bytes: u32,
    pub receive_window_bytes: u32,
    pub datagram_send_buffer_bytes: usize,
    pub datagram_receive_buffer_bytes: usize,
}

impl Default for GameTransportBounds {
    fn default() -> Self {
        Self {
            path_max_idle_timeout: GAME_PATH_MAX_IDLE_TIMEOUT,
            path_keep_alive_interval: GAME_PATH_KEEP_ALIVE_INTERVAL,
            send_window_bytes: GAME_SEND_WINDOW_BYTES,
            stream_receive_window_bytes: GAME_STREAM_RECEIVE_WINDOW_BYTES,
            receive_window_bytes: GAME_RECEIVE_WINDOW_BYTES,
            datagram_send_buffer_bytes: GAME_DATAGRAM_SEND_BUFFER_BYTES,
            datagram_receive_buffer_bytes: GAME_DATAGRAM_RECEIVE_BUFFER_BYTES,
        }
    }
}

impl GameTransportBounds {
    /// Converts these bounds into an `iroh` [`QuicTransportConfig`], clamping every
    /// parameter to the hard V2.0 game-sharing safety ceilings.
    pub fn into_quic_transport_config(self) -> QuicTransportConfig {
        let idle = self.path_max_idle_timeout.min(GAME_PATH_MAX_IDLE_TIMEOUT);
        let keepalive = self
            .path_keep_alive_interval
            .min(GAME_PATH_KEEP_ALIVE_INTERVAL);
        let send_window = self.send_window_bytes.min(GAME_SEND_WINDOW_BYTES);
        let stream_rx = self
            .stream_receive_window_bytes
            .min(GAME_STREAM_RECEIVE_WINDOW_BYTES);
        let conn_rx = self.receive_window_bytes.min(GAME_RECEIVE_WINDOW_BYTES);
        let dgram_send = self
            .datagram_send_buffer_bytes
            .min(GAME_DATAGRAM_SEND_BUFFER_BYTES);
        let dgram_recv = self
            .datagram_receive_buffer_bytes
            .min(GAME_DATAGRAM_RECEIVE_BUFFER_BYTES);

        QuicTransportConfig::builder()
            .default_path_max_idle_timeout(idle)
            .default_path_keep_alive_interval(keepalive)
            .keep_alive_interval(keepalive)
            .max_idle_timeout(Some(
                idle.try_into().expect("5s idle timeout always fits VarInt"),
            ))
            .send_window(send_window)
            .stream_receive_window(VarInt::from_u32(stream_rx))
            .receive_window(VarInt::from_u32(conn_rx))
            .datagram_send_buffer_size(dgram_send)
            .datagram_receive_buffer_size(Some(dgram_recv))
            .build()
    }
}

/// Builds the canonical [`QuicTransportConfig`] for dedicated `ALPN_GAME` connections.
pub fn game_transport_config() -> QuicTransportConfig {
    GameTransportBounds::default().into_quic_transport_config()
}

/// Builds [`ConnectOptions`] configured with [`game_transport_config`].
pub fn game_connect_options() -> ConnectOptions {
    ConnectOptions::new().with_transport_config(game_transport_config())
}

/// Returns `true` iff `conn` currently has a selected direct IP path.
pub fn is_direct_selected(conn: &Connection) -> bool {
    conn.paths().iter().any(|p| p.is_selected() && p.is_ip())
}

/// Returns `true` iff `conn` currently has ANY open non-IP (e.g. relay or custom) path,
/// regardless of whether it is `Selected`/`Available` or `PathStatus::Backup`.
///
/// In `iroh 1.7.0`, `RemoteStateActor::apply_selected_path` deliberately keeps non-selected
/// relay paths open at `PathStatus::Backup`, and `noq` can schedule application traffic onto
/// any `Backup` path whenever no `Available` path exists (`selected == None`). Therefore
/// [`watch_direct_only`] MUST NEVER enter a handoff grace window while any non-IP path is open.
pub(super) fn has_open_non_ip_path(conn: &Connection) -> bool {
    conn.paths().iter().any(|p| !p.is_ip())
}

/// Returns `true` iff `conn` currently has at least one open direct IP path.
pub(super) fn has_open_direct_ip_path(conn: &Connection) -> bool {
    conn.paths().iter().any(|p| p.is_ip())
}

/// Reason why [`watch_direct_only`] terminated a game connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectLossReason {
    /// A direct IP path closed (`PathEvent::Closed` on IP).
    DirectPathClosed,
    /// Transmission path fell back to a relay (`PathEvent::Selected` on relay).
    SelectedRelay,
    /// The connection closed before losing directness.
    ConnectionClosed,
}

/// Guard owning a spawned [`watch_direct_only`] monitor task.
///
/// Dropping this guard aborts the background watcher task unless ownership was
/// transferred via [`Self::into_parts`].
pub struct DirectPathGuard {
    loss_rx: Option<oneshot::Receiver<DirectLossReason>>,
    abort: Option<AbortHandle>,
}

impl fmt::Debug for DirectPathGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectPathGuard").finish_non_exhaustive()
    }
}

impl Drop for DirectPathGuard {
    fn drop(&mut self) {
        if let Some(abort) = self.abort.take() {
            abort.abort();
        }
    }
}

impl DirectPathGuard {
    /// Awaits the direct-path loss or connection termination reason.
    pub async fn wait_lost(mut self) -> Option<DirectLossReason> {
        let rx = self.loss_rx.take()?;
        let res = rx.await.ok();
        if let Some(abort) = self.abort.take() {
            abort.abort();
        }
        res
    }

    /// Consumes the guard and yields the loss receiver plus abort handle for
    /// `tokio::select!` integration without aborting on drop.
    pub fn into_parts(mut self) -> (oneshot::Receiver<DirectLossReason>, AbortHandle) {
        let rx = self.loss_rx.take().expect("loss_rx already taken");
        let abort = self.abort.take().expect("abort handle already taken");
        (rx, abort)
    }

    /// Aborts the background path monitor task.
    pub fn abort(&self) {
        if let Some(abort) = &self.abort {
            abort.abort();
        }
    }
}

fn format_direct_barrier_paths(conn: &Connection) -> (Vec<String>, bool) {
    let mut paths = Vec::new();
    let mut has_relay = false;
    for p in conn.paths().iter() {
        if p.is_relay() {
            has_relay = true;
        }
        let kind = if p.is_ip() {
            "ip"
        } else if p.is_relay() {
            "relay"
        } else {
            "other"
        };
        let state = if p.is_selected() { "selected" } else { "backup" };
        paths.push(format!(
            "id={} kind={kind} state={state} remote={:?} rtt_ms={}",
            p.id(),
            p.remote_addr(),
            p.rtt().as_millis()
        ));
    }
    (paths, has_relay)
}

/// Authoritative Direct-Path Barrier helper for an established `ALPN_GAME` or direct-only
/// `ALPN_STREAM` connection.
///
/// Waits up to `timeout` for a direct IP path to become selected. On timeout or closure
/// without a direct IP path, logs `conn.paths()` and relay state, immediately closes `conn`,
/// and returns [`NetError::DirectPathRequired`] so zero application bytes are ever relayed.
pub async fn wait_for_direct_path(conn: &Connection, timeout: Duration) -> Result<()> {
    wait_for_direct_path_with_close_code(conn, timeout, GAME_CLOSE_CODE_BARRIER_TIMEOUT).await
}

pub(crate) async fn wait_for_direct_path_with_close_code(
    conn: &Connection,
    timeout: Duration,
    barrier_close_code: u32,
) -> Result<()> {
    // Subscribe BEFORE checking snapshot so no transition is missed.
    let mut events = conn.path_events();
    if conn.close_reason().is_none() && is_direct_selected(conn) {
        return Ok(());
    }

    let waited = tokio::time::timeout(timeout, async {
        while let Some(ev) = events.next().await {
            match ev {
                PathEvent::Selected { remote_addr, .. } if remote_addr.is_ip() => {
                    return Ok(());
                }
                PathEvent::Lagged { .. }
                    if conn.close_reason().is_none() && is_direct_selected(conn) =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        Err(NetError::DirectPathRequired)
    })
    .await;

    match waited {
        Ok(Ok(())) => Ok(()),
        outcome => {
            let (paths, has_relay_path) = format_direct_barrier_paths(conn);
            let reason = match outcome {
                Err(_) => "timeout",
                Ok(Err(_)) => "connection_closed",
                Ok(Ok(())) => unreachable!(),
            };
            warn!(
                alpn = %String::from_utf8_lossy(conn.alpn()),
                stage = "direct_barrier",
                reason,
                timeout_ms = timeout.as_millis() as u64,
                has_relay_path,
                open_paths = paths.len(),
                ?paths,
                close_reason = ?conn.close_reason(),
                "direct-only path barrier failed without a selected direct IP path; closing connection"
            );
            conn.close(
                VarInt::from_u32(barrier_close_code),
                b"direct-only barrier timeout",
            );
            Err(NetError::DirectPathRequired)
        }
    }
}

/// Opens a dedicated `ALPN_GAME` connection on the **same** per-pen `Endpoint` and
/// enforces the authoritative `>= 5 s` Direct-Path Barrier on a single connection
/// (retrying once only if the pre-QNT QUIC handshake fails before QNT starts).
///
/// Never spawns a second `Endpoint` (which would self-evict on the relay).
pub async fn connect_game_direct_only(
    endpoint: &Endpoint,
    addr: EndpointAddr,
) -> Result<Connection> {
    connect_game_direct_only_with_budget(endpoint, addr, DIRECT_BARRIER_TIMEOUT).await
}

/// Configurable variant of [`connect_game_direct_only`] (useful for deterministic tests).
///
/// Gives a single connection the full `total_timeout` QNT direct-path barrier window
/// without splitting at 2.5 s (`FRIC-024`), and retries once only if `connect_with_opts`
/// or `connecting.await` fails with a non-timeout error before QNT starts.
pub async fn connect_game_direct_only_with_budget(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    total_timeout: Duration,
) -> Result<Connection> {
    connect_direct_only_with_alpn(
        endpoint,
        addr,
        ALPN_GAME,
        game_connect_options,
        total_timeout,
    )
    .await
}

/// Shared direct-only connection + Direct-Path Barrier helper used by both
/// `ALPN_GAME` and direct-only `ALPN_STREAM`.
///
/// Design (`FRIC-024`):
/// - Phase 1 (pre-QNT bootstrap/handshake): establishes one QUIC connection via
///   `connect_with_opts` + `connecting.await`, retrying once **only** if that handshake
///   itself fails with a non-timeout error before QNT begins and budget remains. Timeouts
///   in Phase 1 return [`NetError::HandshakeTimeout`] (never collapsed into
///   [`NetError::DirectPathRequired`]).
/// - Phase 2 (QNT direct-path barrier): gives that single established connection the
///   entire remaining `total_timeout` window so `noq-proto 1.7.0`'s ~4.1 s 9-probe QNT
///   round is never killed mid-flight or re-attempted inside `iroh 1.7.0`'s 5 s
///   `HOLEPUNCH_ATTEMPTS_INTERVAL` throttle.
pub(crate) fn classify_connecting_connection_error(
    alpn: &[u8],
    err: &ConnectionError,
) -> (NetError, &'static str) {
    match err {
        ConnectionError::TimedOut => (NetError::HandshakeTimeout, "quic_handshake"),
        ConnectionError::ApplicationClosed(close)
            if close.error_code == VarInt::from_u32(GAME_CLOSE_CODE_BARRIER_TIMEOUT)
                || close.error_code == VarInt::from_u32(SEND_CLOSE_CODE_BARRIER_TIMEOUT) =>
        {
            (NetError::DirectPathRequired, "direct_barrier")
        }
        ConnectionError::ApplicationClosed(close)
            if alpn == ALPN_SEND
                && close.error_code == VarInt::from_u32(SEND_CLOSE_CODE_DISABLED) =>
        {
            (NetError::SendDisabledByPeer, "alpn_send_disabled")
        }
        ConnectionError::ConnectionClosed(frame)
            if alpn == ALPN_SEND
                && (frame.error_code == noq::TransportErrorCode::CONNECTION_REFUSED
                    || frame.error_code == noq::TransportErrorCode::crypto(120)) =>
        {
            (NetError::SendDisabledByPeer, "alpn_send_refused")
        }
        other => (
            NetError::Connection(format!(
                "{} handshake failed: {other}",
                String::from_utf8_lossy(alpn)
            )),
            "quic_handshake",
        ),
    }
}

pub(crate) fn classify_connecting_error(
    alpn: &[u8],
    err: ConnectingError,
) -> (NetError, &'static str) {
    match err {
        ConnectingError::ConnectionError { source, .. } => {
            classify_connecting_connection_error(alpn, &source)
        }
        other => (
            NetError::Connection(format!(
                "{} handshake failed: {other}",
                String::from_utf8_lossy(alpn)
            )),
            "quic_handshake",
        ),
    }
}

pub(crate) async fn connect_direct_only_with_alpn<F>(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    alpn: &[u8],
    build_opts: F,
    total_timeout: Duration,
) -> Result<Connection>
where
    F: Fn() -> ConnectOptions,
{
    let barrier_close_code = if alpn == ALPN_SEND {
        SEND_CLOSE_CODE_BARRIER_TIMEOUT
    } else {
        GAME_CLOSE_CODE_BARRIER_TIMEOUT
    };
    connect_direct_only_with_alpn_and_close_code(
        endpoint,
        addr,
        alpn,
        build_opts,
        total_timeout,
        barrier_close_code,
    )
    .await
}

pub(crate) async fn connect_direct_only_with_alpn_and_close_code<F>(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    alpn: &[u8],
    build_opts: F,
    total_timeout: Duration,
    barrier_close_code: u32,
) -> Result<Connection>
where
    F: Fn() -> ConnectOptions,
{
    let deadline = tokio::time::Instant::now() + total_timeout;
    let relay_count = addr.relay_urls().count();
    let direct_addr_count = addr.ip_addrs().count();

    // Phase 1: Establish QUIC connection (pre-QNT). Retry once ONLY if connect/handshake
    // itself fails with a non-timeout, non-barrier, non-refused error while budget remains.
    let conn =
        match try_handshake_before_qnt(endpoint, addr.clone(), alpn, build_opts(), deadline).await {
            Ok(conn) => conn,
            Err((
                err @ (NetError::HandshakeTimeout
                | NetError::DirectPathRequired
                | NetError::SendDisabledByPeer),
                stage,
            )) => {
                warn!(
                    alpn = %String::from_utf8_lossy(alpn),
                    relay_count,
                    direct_addr_count,
                    stage,
                    %err,
                    "direct-only Phase 1 connect failed"
                );
                return Err(err);
            }
            Err((err, stage)) => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    warn!(
                        alpn = %String::from_utf8_lossy(alpn),
                        relay_count,
                        direct_addr_count,
                        stage,
                        %err,
                        "direct-only Phase 1 connect failed with no retry budget remaining"
                    );
                    return Err(err);
                }
                debug!(
                    %err,
                    alpn = %String::from_utf8_lossy(alpn),
                    relay_count,
                    direct_addr_count,
                    stage,
                    remaining_ms = remaining.as_millis() as u64,
                    "direct-only pre-QNT handshake attempt 1 failed; retrying once with remaining budget"
                );
                match try_handshake_before_qnt(endpoint, addr, alpn, build_opts(), deadline).await {
                    Ok(conn) => conn,
                    Err((err2, stage2)) => {
                        warn!(
                            alpn = %String::from_utf8_lossy(alpn),
                            relay_count,
                            direct_addr_count,
                            stage = stage2,
                            %err2,
                            "direct-only Phase 1 connect failed after retry"
                        );
                        return Err(err2);
                    }
                }
            }
        };

    // Phase 2: Give this single established connection the full remaining QNT barrier budget.
    let barrier_budget = deadline.saturating_duration_since(tokio::time::Instant::now());
    if barrier_budget.is_zero() && !is_direct_selected(&conn) {
        let (paths, has_relay_path) = format_direct_barrier_paths(&conn);
        warn!(
            alpn = %String::from_utf8_lossy(conn.alpn()),
            stage = "direct_barrier",
            reason = "budget_exhausted_after_handshake",
            relay_count,
            direct_addr_count,
            has_relay_path,
            open_paths = paths.len(),
            ?paths,
            "direct-only path barrier had zero remaining budget after handshake without a direct IP path; closing connection"
        );
        conn.close(
            VarInt::from_u32(barrier_close_code),
            b"direct-only barrier timeout",
        );
        return Err(NetError::DirectPathRequired);
    }

    wait_for_direct_path_with_close_code(&conn, barrier_budget, barrier_close_code).await?;
    Ok(conn)
}

async fn try_handshake_before_qnt(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    alpn: &[u8],
    opts: ConnectOptions,
    deadline: tokio::time::Instant,
) -> std::result::Result<Connection, (NetError, &'static str)> {
    let relay_count = addr.relay_urls().count();
    let direct_addr_count = addr.ip_addrs().count();

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        debug!(
            alpn = %String::from_utf8_lossy(alpn),
            relay_count,
            direct_addr_count,
            stage = "quic_handshake",
            "direct-only pre-QNT handshake timed out before connect_with_opts"
        );
        return Err((NetError::HandshakeTimeout, "quic_handshake"));
    }

    let connecting = tokio::time::timeout(remaining, endpoint.connect_with_opts(addr, alpn, opts))
        .await
        .map_err(|_| {
            debug!(
                alpn = %String::from_utf8_lossy(alpn),
                relay_count,
                direct_addr_count,
                stage = "quic_handshake",
                "direct-only pre-QNT connect_with_opts timed out"
            );
            (NetError::HandshakeTimeout, "quic_handshake")
        })?
        .map_err(|err| {
            (
                NetError::Connection(format!(
                    "{} connect failed: {err}",
                    String::from_utf8_lossy(alpn)
                )),
                "quic_handshake",
            )
        })?;

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        debug!(
            alpn = %String::from_utf8_lossy(alpn),
            relay_count,
            direct_addr_count,
            stage = "quic_handshake",
            "direct-only pre-QNT handshake timed out before connecting.await"
        );
        return Err((NetError::HandshakeTimeout, "quic_handshake"));
    }

    tokio::time::timeout(remaining, connecting)
        .await
        .map_err(|_| {
            debug!(
                alpn = %String::from_utf8_lossy(alpn),
                relay_count,
                direct_addr_count,
                stage = "quic_handshake",
                "direct-only pre-QNT QUIC/relay handshake timed out"
            );
            (NetError::HandshakeTimeout, "quic_handshake")
        })?
        .map_err(|err| classify_connecting_error(alpn, err))
}

/// Server-side Direct-Path Barrier helper invoked by `hostd` immediately after
/// `incoming.await` completes and confirms `conn.alpn() == ALPN_GAME`.
///
/// Must be called before reading or writing any game streams/datagrams.
pub async fn enforce_server_direct_only(conn: &Connection) -> Result<()> {
    if conn.alpn() != ALPN_GAME {
        return Err(NetError::Connection(format!(
            "expected ALPN_GAME, got {:?}",
            String::from_utf8_lossy(conn.alpn())
        )));
    }
    wait_for_direct_path(conn, DIRECT_BARRIER_TIMEOUT).await
}

/// Test-only variant of [`enforce_server_direct_only`] with an explicit direct-path barrier
/// timeout so loopback unit tests on loaded hosts can grant extra headroom without altering
/// production [`DIRECT_BARRIER_TIMEOUT`] fail-closed behavior (`I-168`).
#[cfg(test)]
pub(super) async fn enforce_server_direct_only_with_timeout(
    conn: &Connection,
    timeout: Duration,
) -> Result<()> {
    if conn.alpn() != ALPN_GAME {
        return Err(NetError::Connection(format!(
            "expected ALPN_GAME, got {:?}",
            String::from_utf8_lossy(conn.alpn())
        )));
    }
    wait_for_direct_path(conn, timeout).await
}

/// Returns `true` iff a `PathEvent::Closed` on an IP path requires closing the `ALPN_GAME`
/// connection — i.e., the closed path was direct IP AND no other direct IP path remains selected
/// (so pruning a secondary/non-selected IP path on a multi-homed host never falsely closes a
/// healthy direct connection).
#[inline]
pub fn should_close_on_ip_path_closed(remote_is_ip: bool, direct_still_selected: bool) -> bool {
    remote_is_ip && !direct_still_selected
}

/// Returns `true` iff a `PathEvent::Selected` must terminate the `ALPN_GAME` connection
/// (fail-closed allowlist: ONLY direct IP paths are permitted; relay or any non-IP
/// transport path triggers immediate closure).
#[inline]
pub fn should_close_on_selected_path(remote_is_ip: bool) -> bool {
    !remote_is_ip
}

/// Action taken by [`watch_direct_only`] when an IP path closes on a direct-only connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpPathClosedAction {
    /// Another direct IP path is already selected, or the closed path was non-IP.
    Ignore,
    /// Another direct IP path is already open and ZERO non-IP/relay paths exist on the
    /// connection (not even `PathStatus::Backup`) while `iroh`'s `RemoteStateActor`
    /// synchronously transitions selection between `record_abandoned` (`selected = None`)
    /// and `select_path()` in the same actor turn.
    AwaitDirectHandoff,
    /// No other open direct IP path remains, or ANY non-IP/relay path is open (including
    /// `PathStatus::Backup`): close the connection immediately with zero delay.
    CloseImmediately,
}

#[inline]
pub(crate) fn classify_ip_path_closed(
    remote_is_ip: bool,
    direct_still_selected: bool,
    any_non_ip_path_open: bool,
    other_open_ip_path_exists: bool,
) -> IpPathClosedAction {
    if !remote_is_ip || direct_still_selected {
        return IpPathClosedAction::Ignore;
    }
    if !any_non_ip_path_open && other_open_ip_path_exists {
        IpPathClosedAction::AwaitDirectHandoff
    } else {
        IpPathClosedAction::CloseImmediately
    }
}

/// Maximum time [`watch_direct_only`] waits for `iroh`'s synchronous `record_abandoned` ->
/// `select_path` direct-IP handoff when another direct IP path is already open and ZERO
/// non-IP/relay paths exist on the connection. Fails closed immediately if any non-IP path
/// opens, all open IP paths disappear, or the deadline expires.
pub(super) const DIRECT_IP_HANDOFF_GRACE: Duration = Duration::from_millis(50);

async fn await_direct_ip_handoff(
    conn: &Connection,
    events: &mut iroh::endpoint::PathEventStream,
    close_code: u32,
) -> std::result::Result<(), DirectLossReason> {
    let deadline = tokio::time::Instant::now() + DIRECT_IP_HANDOFF_GRACE;
    loop {
        if is_direct_selected(conn) {
            return Ok(());
        }
        if has_open_non_ip_path(conn) {
            warn!(
                alpn = %String::from_utf8_lossy(conn.alpn()),
                "direct-only connection has an open non-IP path while no direct path is selected; terminating connection immediately"
            );
            conn.close(VarInt::from_u32(close_code), b"direct IP path required");
            return Err(DirectLossReason::SelectedRelay);
        }
        if !has_open_direct_ip_path(conn) {
            warn!(
                alpn = %String::from_utf8_lossy(conn.alpn()),
                "direct-only IP path closed with no direct path remaining; terminating connection immediately"
            );
            conn.close(VarInt::from_u32(close_code), b"direct path closed");
            return Err(DirectLossReason::DirectPathClosed);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            warn!(
                alpn = %String::from_utf8_lossy(conn.alpn()),
                "direct-only IP handoff did not select a direct path within {} ms; terminating connection",
                DIRECT_IP_HANDOFF_GRACE.as_millis()
            );
            conn.close(VarInt::from_u32(close_code), b"direct path closed");
            return Err(DirectLossReason::DirectPathClosed);
        }

        match tokio::time::timeout(remaining, events.next()).await {
            Ok(Some(PathEvent::Selected { remote_addr, .. })) => {
                if should_close_on_selected_path(remote_addr.is_ip()) {
                    warn!(
                        alpn = %String::from_utf8_lossy(conn.alpn()),
                        "direct-only connection selected non-IP path; terminating connection immediately"
                    );
                    conn.close(VarInt::from_u32(close_code), b"direct IP path required");
                    return Err(DirectLossReason::SelectedRelay);
                }
                return Ok(());
            }
            Ok(Some(PathEvent::Opened { remote_addr, .. })) if !remote_addr.is_ip() => {
                if is_direct_selected(conn) {
                    return Ok(());
                }
                warn!(
                    alpn = %String::from_utf8_lossy(conn.alpn()),
                    "direct-only connection opened non-IP path during direct IP handoff; terminating connection immediately"
                );
                conn.close(VarInt::from_u32(close_code), b"direct IP path required");
                return Err(DirectLossReason::SelectedRelay);
            }
            Ok(Some(_)) => {
                // Re-evaluate live `conn.paths()` snapshot on next iteration.
            }
            Ok(None) => {
                return Err(DirectLossReason::ConnectionClosed);
            }
            Err(_) => {
                if is_direct_selected(conn) {
                    return Ok(());
                }
                warn!(
                    alpn = %String::from_utf8_lossy(conn.alpn()),
                    "direct-only IP handoff timed out without a selected direct path; terminating connection"
                );
                conn.close(VarInt::from_u32(close_code), b"direct path closed");
                return Err(DirectLossReason::DirectPathClosed);
            }
        }
    }
}

/// Spawns a monitor task watching `conn.path_events()` and immediately closing `conn`
/// if its selected direct IP path closes (leaving no selected direct IP path) or
/// transmission falls back to a relay path.
///
/// This bounds any transient relay spillover strictly to the clamped `<= 256 KiB`
/// `ALPN_GAME` window while tolerating secondary interface path pruning and synchronous
/// relay-free direct-IP-to-direct-IP handoffs on multi-homed hosts (failing closed at 0 ms
/// whenever any non-IP/relay path is open on the connection).
pub fn watch_direct_only(conn: Connection) -> DirectPathGuard {
    watch_direct_only_with_close_code(conn, GAME_CLOSE_CODE_RELAY_FALLBACK)
}

pub(crate) fn watch_direct_only_with_close_code(
    conn: Connection,
    close_code: u32,
) -> DirectPathGuard {
    let (loss_tx, loss_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let mut events = conn.path_events();
        if !is_direct_selected(&conn) {
            if !has_open_non_ip_path(&conn) && has_open_direct_ip_path(&conn) {
                if let Err(reason) = await_direct_ip_handoff(&conn, &mut events, close_code).await {
                    let _ = loss_tx.send(reason);
                    return;
                }
            } else {
                warn!(
                    alpn = %String::from_utf8_lossy(conn.alpn()),
                    "direct-only connection has no selected direct path; closing immediately"
                );
                conn.close(VarInt::from_u32(close_code), b"direct path required");
                let _ = loss_tx.send(DirectLossReason::SelectedRelay);
                return;
            }
        }

        while let Some(ev) = events.next().await {
            match ev {
                PathEvent::Closed { remote_addr, .. } => {
                    match classify_ip_path_closed(
                        remote_addr.is_ip(),
                        is_direct_selected(&conn),
                        has_open_non_ip_path(&conn),
                        has_open_direct_ip_path(&conn),
                    ) {
                        IpPathClosedAction::Ignore => {}
                        IpPathClosedAction::CloseImmediately => {
                            warn!(
                                alpn = %String::from_utf8_lossy(conn.alpn()),
                                "direct-only IP path closed with no direct path selected; terminating connection immediately"
                            );
                            conn.close(VarInt::from_u32(close_code), b"direct path closed");
                            let _ = loss_tx.send(DirectLossReason::DirectPathClosed);
                            return;
                        }
                        IpPathClosedAction::AwaitDirectHandoff => {
                            if let Err(reason) =
                                await_direct_ip_handoff(&conn, &mut events, close_code).await
                            {
                                let _ = loss_tx.send(reason);
                                return;
                            }
                        }
                    }
                }
                PathEvent::Selected { remote_addr, .. }
                    if should_close_on_selected_path(remote_addr.is_ip()) =>
                {
                    warn!(
                        alpn = %String::from_utf8_lossy(conn.alpn()),
                        "direct-only connection selected non-IP path; terminating connection immediately"
                    );
                    conn.close(VarInt::from_u32(close_code), b"direct IP path required");
                    let _ = loss_tx.send(DirectLossReason::SelectedRelay);
                    return;
                }
                PathEvent::Lagged { .. } if !is_direct_selected(&conn) => {
                    if !has_open_non_ip_path(&conn) && has_open_direct_ip_path(&conn) {
                        if let Err(reason) =
                            await_direct_ip_handoff(&conn, &mut events, close_code).await
                        {
                            let _ = loss_tx.send(reason);
                            return;
                        }
                    } else {
                        warn!(
                            alpn = %String::from_utf8_lossy(conn.alpn()),
                            "direct-only path events lagged and direct path lost; closing"
                        );
                        conn.close(VarInt::from_u32(close_code), b"direct path lost");
                        let _ = loss_tx.send(DirectLossReason::SelectedRelay);
                        return;
                    }
                }
                _ => {}
            }
        }

        let _ = loss_tx.send(DirectLossReason::ConnectionClosed);
    });

    DirectPathGuard {
        loss_rx: Some(loss_rx),
        abort: Some(handle.abort_handle()),
    }
}

/// Closes any previous `ALPN_GAME` connection and immediately opens a fresh `ALPN_GAME`
/// connection on the **same** per-pen `Endpoint` to trigger fresh holepunching.
pub async fn reconnect_game_direct_only(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    previous: Option<&Connection>,
) -> Result<Connection> {
    if let Some(old) = previous {
        old.close(
            VarInt::from_u32(GAME_CLOSE_CODE_RELAY_FALLBACK),
            b"reconnecting direct game path",
        );
    }
    connect_game_direct_only(endpoint, addr).await
}
