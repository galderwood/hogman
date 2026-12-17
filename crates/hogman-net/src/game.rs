//! Dedicated `ALPN_GAME` direct-only connection management and 6-byte bounded UDP framer.
//!
//! Contracts implemented (V2 Blueprint Section 4.2.2):
//! - Dedicated `ALPN_GAME` `Connection` opened on the **same** per-pen `iroh::Endpoint`
//!   via `Endpoint::connect_with_opts` with tight direct-path transport bounds:
//!   5 s path max-idle timeout, 1 s keepalive, `send_window` and `stream_receive_window`
//!   clamped to `256 KiB`, `datagram_send_buffer_size` clamped to `32 KiB`.
//! - Authoritative 5 s Direct-Path Barrier (client with 1 retry at 2.5 s + server helper
//!   enforced post-`incoming.await`). Fails closed with 0 game bytes relayed when direct
//!   connectivity cannot be established.
//! - Continuous `watch_direct_only` task watching `conn.path_events()` and immediately
//!   calling `conn.close()` on direct-path `PathEvent::Closed` or `PathEvent::Selected(relay)`,
//!   plus a reconnect helper that opens a fresh `ALPN_GAME` connection for immediate re-punch.
//! - Fixed 6-byte UDP fragment header `[u32 msg_id (BE)][u8 idx][u8 total]` with
//!   `1 <= total <= 16`, `chunk_cap = min(mds.saturating_sub(6), 1140)`, and an O(1)
//!   bounded 64-slot / 256 KiB ring reassembler with 250 ms expiry.

use std::fmt;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::StreamExt;
use iroh::endpoint::{ConnectOptions, Connection, PathEvent, QuicTransportConfig, VarInt};
use iroh::{Endpoint, EndpointAddr};
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tracing::{debug, warn};

use crate::{
    ALPN_GAME, NetError, Result, UDP_FRAME_HEADER_LEN, UDP_FRAME_MAX_CHUNK,
    UDP_FRAME_MAX_FRAGMENTS, UDP_FRAME_MAX_PAYLOAD,
};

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
pub const DIRECT_BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

/// Elapsed threshold at which the client opens 1 fresh retry connection (2.5 s).
pub const DIRECT_BARRIER_RETRY_AT: Duration = Duration::from_millis(2500);

/// Application QUIC close code sent when a game connection loses its direct path.
pub const GAME_CLOSE_CODE_RELAY_FALLBACK: u32 = 0x4741_4D01;

/// Application QUIC close code sent when the 5 s direct-path barrier times out.
pub const GAME_CLOSE_CODE_BARRIER_TIMEOUT: u32 = 0x4741_4D02;

/// Fixed slot count of the O(1) bounded UDP reassembler ring.
pub const REASSEMBLER_MAX_SLOTS: usize = 64;

/// Hard memory cap across all in-flight reassembly slots (256 KiB).
pub const REASSEMBLER_MAX_BYTES: usize = 256 * 1024;

/// Expiry age for incomplete fragmented UDP messages (250 ms).
pub const REASSEMBLER_EXPIRY: Duration = Duration::from_millis(250);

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

/// Authoritative Direct-Path Barrier helper for an established `ALPN_GAME` connection.
///
/// Waits up to `timeout` for a direct IP path to become selected. On timeout or closure
/// without a direct IP path, immediately closes `conn` and returns
/// [`NetError::DirectPathRequired`] so zero game bytes are ever relayed.
pub async fn wait_for_direct_path(conn: &Connection, timeout: Duration) -> Result<()> {
    // Subscribe BEFORE checking snapshot so no transition is missed.
    let mut events = conn.path_events();
    if is_direct_selected(conn) {
        return Ok(());
    }

    let waited = tokio::time::timeout(timeout, async {
        while let Some(ev) = events.next().await {
            match ev {
                PathEvent::Selected { remote_addr, .. } if remote_addr.is_ip() => {
                    return Ok(());
                }
                PathEvent::Lagged { .. } if is_direct_selected(conn) => {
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
        _ => {
            conn.close(
                VarInt::from_u32(GAME_CLOSE_CODE_BARRIER_TIMEOUT),
                b"direct-only barrier timeout",
            );
            Err(NetError::DirectPathRequired)
        }
    }
}

/// Opens a dedicated `ALPN_GAME` connection on the **same** per-pen `Endpoint` and
/// enforces the authoritative 5 s Direct-Path Barrier with 1 retry at 2.5 s.
///
/// Never spawns a second `Endpoint` (which would self-evict on the relay).
pub async fn connect_game_direct_only(
    endpoint: &Endpoint,
    addr: EndpointAddr,
) -> Result<Connection> {
    connect_game_direct_only_with_budget(
        endpoint,
        addr,
        DIRECT_BARRIER_TIMEOUT,
        DIRECT_BARRIER_RETRY_AT,
    )
    .await
}

/// Configurable variant of [`connect_game_direct_only`] (useful for deterministic tests).
pub async fn connect_game_direct_only_with_budget(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    total_timeout: Duration,
    retry_at: Duration,
) -> Result<Connection> {
    let deadline = tokio::time::Instant::now() + total_timeout;
    let first_budget = retry_at.min(total_timeout);

    // Attempt 1
    match try_single_game_attempt(endpoint, addr.clone(), first_budget).await {
        Ok(conn) => return Ok(conn),
        Err(err) => {
            debug!(%err, "ALPN_GAME attempt 1 did not achieve direct path; retrying once");
        }
    }

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(NetError::DirectPathRequired);
    }

    // Attempt 2 (fresh Connection on the same Endpoint triggers fresh holepunching)
    try_single_game_attempt(endpoint, addr, remaining).await
}

async fn try_single_game_attempt(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    budget: Duration,
) -> Result<Connection> {
    let start = tokio::time::Instant::now();
    let connecting = tokio::time::timeout(
        budget,
        endpoint.connect_with_opts(addr, ALPN_GAME, game_connect_options()),
    )
    .await
    .map_err(|_| NetError::DirectPathRequired)?
    .map_err(|err| NetError::Connection(format!("ALPN_GAME connect failed: {err}")))?;

    let remaining = budget.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(NetError::DirectPathRequired);
    }

    let conn = tokio::time::timeout(remaining, connecting)
        .await
        .map_err(|_| NetError::DirectPathRequired)?
        .map_err(|err| NetError::Connection(format!("ALPN_GAME handshake failed: {err}")))?;

    let barrier_budget = budget.saturating_sub(start.elapsed());
    if barrier_budget.is_zero() && !is_direct_selected(&conn) {
        conn.close(
            VarInt::from_u32(GAME_CLOSE_CODE_BARRIER_TIMEOUT),
            b"direct-only barrier timeout",
        );
        return Err(NetError::DirectPathRequired);
    }

    wait_for_direct_path(&conn, barrier_budget).await?;
    Ok(conn)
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

/// Spawns a monitor task watching `conn.path_events()` and immediately closing `conn`
/// if its selected direct IP path closes (leaving no selected direct IP path) or
/// transmission falls back to a relay path.
///
/// This bounds any transient relay spillover strictly to the clamped `<= 256 KiB`
/// `ALPN_GAME` window while tolerating secondary interface path pruning on multi-homed hosts.
pub fn watch_direct_only(conn: Connection) -> DirectPathGuard {
    let (loss_tx, loss_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let mut events = conn.path_events();
        if !is_direct_selected(&conn) {
            warn!("ALPN_GAME connection has no selected direct path; closing immediately");
            conn.close(
                VarInt::from_u32(GAME_CLOSE_CODE_RELAY_FALLBACK),
                b"direct path required",
            );
            let _ = loss_tx.send(DirectLossReason::SelectedRelay);
            return;
        }

        while let Some(ev) = events.next().await {
            match ev {
                PathEvent::Closed { remote_addr, .. }
                    if should_close_on_ip_path_closed(
                        remote_addr.is_ip(),
                        is_direct_selected(&conn),
                    ) =>
                {
                    warn!("ALPN_GAME direct IP path closed with no direct path selected; terminating connection immediately");
                    conn.close(
                        VarInt::from_u32(GAME_CLOSE_CODE_RELAY_FALLBACK),
                        b"direct path closed",
                    );
                    let _ = loss_tx.send(DirectLossReason::DirectPathClosed);
                    return;
                }
                PathEvent::Selected { remote_addr, .. }
                    if should_close_on_selected_path(remote_addr.is_ip()) =>
                {
                    warn!("ALPN_GAME selected non-IP path; terminating connection immediately");
                    conn.close(
                        VarInt::from_u32(GAME_CLOSE_CODE_RELAY_FALLBACK),
                        b"direct IP path required",
                    );
                    let _ = loss_tx.send(DirectLossReason::SelectedRelay);
                    return;
                }
                PathEvent::Lagged { .. } if !is_direct_selected(&conn) => {
                    warn!("ALPN_GAME path events lagged and direct path lost; closing");
                    conn.close(
                        VarInt::from_u32(GAME_CLOSE_CODE_RELAY_FALLBACK),
                        b"direct path lost",
                    );
                    let _ = loss_tx.send(DirectLossReason::SelectedRelay);
                    return;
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

/// Computes the per-fragment payload capacity given QUIC's `max_datagram_size` (`mds`):
/// `min(mds.saturating_sub(6), 1140)`.
#[inline]
pub fn fragment_chunk_cap(max_datagram_size: usize) -> usize {
    max_datagram_size
        .saturating_sub(UDP_FRAME_HEADER_LEN)
        .min(UDP_FRAME_MAX_CHUNK)
}

/// Stateful helper that assigns monotonic 32-bit `msg_id`s and fragments app-level
/// UDP datagrams into bounded 6-byte-headed QUIC datagrams.
#[derive(Debug, Default)]
pub struct UdpFragmenter {
    next_msg_id: u32,
}

impl UdpFragmenter {
    /// Creates a new fragmenter starting at `msg_id = 0`.
    pub fn new() -> Self {
        Self { next_msg_id: 0 }
    }

    /// Creates a new fragmenter with a custom starting `msg_id`.
    pub fn with_initial_id(next_msg_id: u32) -> Self {
        Self { next_msg_id }
    }

    /// Fragments `payload` for a connection with `max_datagram_size`.
    pub fn fragment(&mut self, payload: &[u8], max_datagram_size: usize) -> Result<Vec<Bytes>> {
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1);
        fragment_datagram(msg_id, payload, max_datagram_size)
    }
}

/// Fragments `payload` into `1..=16` datagrams with the 6-byte header
/// `[u32 msg_id (BE)][u8 idx][u8 total]`.
pub fn fragment_datagram(
    msg_id: u32,
    payload: &[u8],
    max_datagram_size: usize,
) -> Result<Vec<Bytes>> {
    let chunk_cap = fragment_chunk_cap(max_datagram_size);
    if chunk_cap == 0 {
        return Err(NetError::Framing(format!(
            "max_datagram_size {max_datagram_size} is too small for 6-byte header"
        )));
    }
    if payload.len() > UDP_FRAME_MAX_PAYLOAD {
        return Err(NetError::Framing(format!(
            "payload length {} exceeds max {} bytes",
            payload.len(),
            UDP_FRAME_MAX_PAYLOAD
        )));
    }

    if payload.is_empty() {
        let mut frame = BytesMut::with_capacity(UDP_FRAME_HEADER_LEN);
        frame.put_u32(msg_id);
        frame.put_u8(0);
        frame.put_u8(1);
        return Ok(vec![frame.freeze()]);
    }

    let total = payload.len().div_ceil(chunk_cap);
    if total > usize::from(UDP_FRAME_MAX_FRAGMENTS) {
        return Err(NetError::Framing(format!(
            "payload of {} bytes requires {total} fragments at chunk_cap {chunk_cap}, exceeding max {}",
            payload.len(),
            UDP_FRAME_MAX_FRAGMENTS
        )));
    }
    let total_u8 = total as u8;

    let mut out = Vec::with_capacity(total);
    for (idx, chunk) in payload.chunks(chunk_cap).enumerate() {
        let mut frame = BytesMut::with_capacity(UDP_FRAME_HEADER_LEN + chunk.len());
        frame.put_u32(msg_id);
        frame.put_u8(idx as u8);
        frame.put_u8(total_u8);
        frame.put_slice(chunk);
        out.push(frame.freeze());
    }
    Ok(out)
}

#[derive(Debug)]
struct AssemblySlot {
    msg_id: u32,
    total: u8,
    received_mask: u16,
    received_count: u8,
    created_at: Instant,
    buffered_bytes: usize,
    chunks: [Option<Bytes>; UDP_FRAME_MAX_FRAGMENTS as usize],
}

impl AssemblySlot {
    fn new(msg_id: u32, total: u8, idx: u8, payload: Bytes, now: Instant) -> Self {
        let len = payload.len();
        let mut chunks: [Option<Bytes>; UDP_FRAME_MAX_FRAGMENTS as usize] = Default::default();
        chunks[usize::from(idx)] = Some(payload);
        Self {
            msg_id,
            total,
            received_mask: 1u16 << idx,
            received_count: 1,
            created_at: now,
            buffered_bytes: len,
            chunks,
        }
    }

    fn assemble(mut self) -> Bytes {
        let mut out = BytesMut::with_capacity(self.buffered_bytes);
        for slot in self.chunks.iter_mut().take(usize::from(self.total)) {
            if let Some(chunk) = slot.take() {
                out.put_slice(&chunk);
            }
        }
        out.freeze()
    }
}

/// Bounded O(1) 64-slot / 256 KiB ring reassembler with 250 ms expiry.
///
/// Guarantees zero unbounded allocations: at most 64 partial messages and at most
/// 256 KiB of buffered fragment payload bytes exist at any instant.
pub struct UdpReassembler {
    slots: [Option<AssemblySlot>; REASSEMBLER_MAX_SLOTS],
    ring_cursor: usize,
    active_slots: usize,
    total_buffered_bytes: usize,
    expiry: Duration,
}

impl fmt::Debug for UdpReassembler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpReassembler")
            .field("active_slots", &self.active_slots)
            .field("total_buffered_bytes", &self.total_buffered_bytes)
            .field("expiry", &self.expiry)
            .finish()
    }
}

impl Default for UdpReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpReassembler {
    /// Creates a reassembler with the canonical 64-slot / 256 KiB / 250 ms limits.
    pub fn new() -> Self {
        Self::with_expiry(REASSEMBLER_EXPIRY)
    }

    /// Creates a reassembler with a custom expiry duration.
    pub fn with_expiry(expiry: Duration) -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            ring_cursor: 0,
            active_slots: 0,
            total_buffered_bytes: 0,
            expiry,
        }
    }

    /// Number of partially reassembled messages currently resident in the ring.
    pub fn active_slots(&self) -> usize {
        self.active_slots
    }

    /// Total payload bytes currently buffered across all in-flight slots (`<= 256 KiB`).
    pub fn buffered_bytes(&self) -> usize {
        self.total_buffered_bytes
    }

    /// Convenience wrapper around [`Self::push`] using `Instant::now()`.
    pub fn push_now(&mut self, frame: Bytes) -> Result<Option<Bytes>> {
        self.push(frame, Instant::now())
    }

    /// Reaps any incomplete messages older than `expiry` as of `now`.
    pub fn reap_expired(&mut self, now: Instant) {
        for slot_opt in &mut self.slots {
            if let Some(slot) = slot_opt
                && now.saturating_duration_since(slot.created_at) >= self.expiry
            {
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(slot.buffered_bytes);
                self.active_slots = self.active_slots.saturating_sub(1);
                *slot_opt = None;
            }
        }
    }

    /// Feeds one raw QUIC datagram frame into the reassembler.
    ///
    /// Returns:
    /// - `Ok(Some(payload))` when a full datagram has been assembled.
    /// - `Ok(None)` when the fragment was accepted into a partial slot.
    /// - `Err(NetError::Framing(_))` on malformed, out-of-bounds, oversized,
    ///   inconsistent, or duplicate fragments.
    pub fn push(&mut self, frame: Bytes, now: Instant) -> Result<Option<Bytes>> {
        if frame.len() < UDP_FRAME_HEADER_LEN {
            return Err(NetError::Framing(format!(
                "frame too short: {} bytes (minimum {})",
                frame.len(),
                UDP_FRAME_HEADER_LEN
            )));
        }

        let msg_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let idx = frame[4];
        let total = frame[5];

        if total == 0 || total > UDP_FRAME_MAX_FRAGMENTS {
            return Err(NetError::Framing(format!(
                "invalid fragment total {total} (must be 1..={UDP_FRAME_MAX_FRAGMENTS})"
            )));
        }
        if idx >= total {
            return Err(NetError::Framing(format!(
                "fragment idx {idx} out of bounds for total {total}"
            )));
        }

        let payload = frame.slice(UDP_FRAME_HEADER_LEN..);
        if payload.len() > UDP_FRAME_MAX_CHUNK {
            return Err(NetError::Framing(format!(
                "fragment payload {} exceeds max chunk {UDP_FRAME_MAX_CHUNK}",
                payload.len()
            )));
        }

        // Fast path: single-fragment datagrams bypass the ring completely.
        if total == 1 {
            return Ok(Some(payload));
        }

        self.reap_expired(now);

        // Lookup existing slot for msg_id (fixed 64-entry scan = O(1)).
        if let Some(pos) = self
            .slots
            .iter()
            .position(|s| matches!(s, Some(slot) if slot.msg_id == msg_id))
        {
            // Validate before mutating ring memory.
            {
                let slot = self.slots[pos].as_ref().expect("slot exists");
                if slot.total != total {
                    return Err(NetError::Framing(format!(
                        "inconsistent fragment total for msg {msg_id}: expected {}, got {total}",
                        slot.total
                    )));
                }
                if (slot.received_mask & (1u16 << idx)) != 0 {
                    return Err(NetError::Framing(format!(
                        "duplicate fragment idx {idx} for msg {msg_id}"
                    )));
                }
                if slot.buffered_bytes + payload.len() > UDP_FRAME_MAX_PAYLOAD {
                    return Err(NetError::Framing(format!(
                        "reassembled payload for msg {msg_id} exceeds max {UDP_FRAME_MAX_PAYLOAD} bytes"
                    )));
                }
            }

            // Enforce strict <= 256 KiB total cap by evicting oldest OTHER slots if needed.
            self.evict_for_budget(payload.len(), Some(pos))?;

            let completed = {
                let slot = self.slots[pos].as_mut().expect("slot exists");
                let add_len = payload.len();
                slot.chunks[usize::from(idx)] = Some(payload);
                slot.received_mask |= 1u16 << idx;
                slot.received_count += 1;
                slot.buffered_bytes += add_len;
                self.total_buffered_bytes += add_len;
                slot.received_count == slot.total
            };

            if completed {
                let slot = self.slots[pos].take().expect("slot exists");
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(slot.buffered_bytes);
                self.active_slots = self.active_slots.saturating_sub(1);
                return Ok(Some(slot.assemble()));
            }
            return Ok(None);
        }

        // New partial message: ensure byte budget first, then allocate or evict a ring slot.
        self.evict_for_budget(payload.len(), None)?;
        let target_pos = self.allocate_slot_index();
        let add_len = payload.len();
        self.slots[target_pos] = Some(AssemblySlot::new(msg_id, total, idx, payload, now));
        self.active_slots += 1;
        self.total_buffered_bytes += add_len;
        Ok(None)
    }

    fn evict_for_budget(&mut self, incoming_bytes: usize, protect_pos: Option<usize>) -> Result<()> {
        while self.total_buffered_bytes + incoming_bytes > REASSEMBLER_MAX_BYTES {
            let Some(victim) = self.find_oldest_slot(protect_pos) else {
                return Err(NetError::Framing(
                    "reassembler memory budget exhausted".to_string(),
                ));
            };
            self.evict_slot(victim);
        }
        Ok(())
    }

    fn find_oldest_slot(&self, protect_pos: Option<usize>) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != protect_pos)
            .filter_map(|(i, s)| s.as_ref().map(|slot| (i, slot.created_at)))
            .min_by_key(|(_, created)| *created)
            .map(|(i, _)| i)
    }

    fn allocate_slot_index(&mut self) -> usize {
        for offset in 0..REASSEMBLER_MAX_SLOTS {
            let idx = (self.ring_cursor + offset) % REASSEMBLER_MAX_SLOTS;
            if self.slots[idx].is_none() {
                self.ring_cursor = (idx + 1) % REASSEMBLER_MAX_SLOTS;
                return idx;
            }
        }
        // Ring is full (64 active slots): evict the oldest slot (or ring cursor).
        let victim = self.find_oldest_slot(None).unwrap_or(self.ring_cursor);
        self.evict_slot(victim);
        self.ring_cursor = (victim + 1) % REASSEMBLER_MAX_SLOTS;
        victim
    }

    fn evict_slot(&mut self, idx: usize) {
        if let Some(slot) = self.slots[idx].take() {
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(slot.buffered_bytes);
            self.active_slots = self.active_slots.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framer_1300b_roundtrip() {
        let mut frag = UdpFragmenter::new();
        let mut reasm = UdpReassembler::new();
        let payload = vec![0xAB; 1300];
        let frames = frag.fragment(&payload, 1200).expect("fragment 1300B");
        assert_eq!(frames.len(), 2);
        // Header check: chunk_cap = min(1200 - 6, 1140) = 1140
        assert_eq!(frames[0].len(), 6 + 1140);
        assert_eq!(frames[1].len(), 6 + 160);
        assert_eq!(frames[0][4], 0);
        assert_eq!(frames[0][5], 2);
        assert_eq!(frames[1][4], 1);
        assert_eq!(frames[1][5], 2);

        let now = Instant::now();
        // Out-of-order reassembly
        assert_eq!(reasm.push(frames[1].clone(), now).unwrap(), None);
        assert_eq!(reasm.active_slots(), 1);
        let out = reasm.push(frames[0].clone(), now).unwrap().unwrap();
        assert_eq!(out.as_ref(), payload.as_slice());
        assert_eq!(reasm.active_slots(), 0);
        assert_eq!(reasm.buffered_bytes(), 0);
    }

    #[test]
    fn framer_max_18kib_payload_and_over_16_rejected() {
        let mut frag = UdpFragmenter::new();
        let mut reasm = UdpReassembler::new();
        let max_payload: Vec<u8> = (0..UDP_FRAME_MAX_PAYLOAD)
            .map(|i| (i % 251) as u8)
            .collect();
        assert!(max_payload.len() <= 18 * 1024);

        let frames = frag.fragment(&max_payload, 1500).expect("fragment max");
        assert_eq!(frames.len(), 16);

        let now = Instant::now();
        for (i, frame) in frames.iter().enumerate() {
            let res = reasm.push(frame.clone(), now).unwrap();
            if i + 1 < frames.len() {
                assert!(res.is_none());
            } else {
                assert_eq!(res.unwrap().as_ref(), max_payload.as_slice());
            }
        }

        // > 16 fragments (1 byte over max payload) must be rejected.
        let too_big = vec![0u8; UDP_FRAME_MAX_PAYLOAD + 1];
        assert!(frag.fragment(&too_big, 1500).is_err());

        // Also reject when smaller mds forces > 16 fragments (e.g. chunk_cap=100, payload=1601).
        let too_many_frags = vec![0u8; 1601];
        assert!(frag.fragment(&too_many_frags, 106).is_err());
    }

    #[test]
    fn reassembler_250ms_expiry() {
        let mut reasm = UdpReassembler::new();
        let t0 = Instant::now();
        let frames = fragment_datagram(7, &[42u8; 1500], 1200).unwrap();
        assert_eq!(frames.len(), 2);

        assert_eq!(reasm.push(frames[0].clone(), t0).unwrap(), None);
        assert_eq!(reasm.active_slots(), 1);
        assert_eq!(reasm.buffered_bytes(), 1140);

        // After 250ms, the first fragment expires so pushing the second fragment
        // starts a fresh partial slot instead of completing the stale message.
        let t1 = t0 + Duration::from_millis(250);
        assert_eq!(reasm.push(frames[1].clone(), t1).unwrap(), None);
        assert_eq!(reasm.active_slots(), 1);
        assert_eq!(reasm.buffered_bytes(), 360);
    }

    #[test]
    fn reassembler_64_slot_and_256kib_cap() {
        let mut reasm = UdpReassembler::new();
        let t0 = Instant::now();

        // Push 100 distinct incomplete messages: active slots must stay <= 64.
        for msg_id in 0u32..100 {
            let frames = fragment_datagram(msg_id, &[1u8; 2000], 1200).unwrap();
            assert_eq!(
                reasm
                    .push(frames[0].clone(), t0 + Duration::from_micros(msg_id as u64))
                    .unwrap(),
                None
            );
            assert!(reasm.active_slots() <= REASSEMBLER_MAX_SLOTS);
            assert!(reasm.buffered_bytes() <= REASSEMBLER_MAX_BYTES);
        }
        assert_eq!(reasm.active_slots(), REASSEMBLER_MAX_SLOTS);

        // Now push heavy 15-fragment incomplete messages to verify 256 KiB byte cap.
        let mut reasm_bytes = UdpReassembler::new();
        for msg_id in 0u32..40 {
            let frames = fragment_datagram(msg_id, &[2u8; 16 * 1140], 1500).unwrap();
            for frame in frames.iter().take(15) {
                let res = reasm_bytes
                    .push(frame.clone(), t0 + Duration::from_micros(msg_id as u64))
                    .unwrap();
                assert!(res.is_none());
                assert!(reasm_bytes.buffered_bytes() <= REASSEMBLER_MAX_BYTES);
                assert!(reasm_bytes.active_slots() <= REASSEMBLER_MAX_SLOTS);
            }
        }
    }

    #[test]
    fn reassembler_rejects_corrupt_and_duplicate_fragments() {
        let mut reasm = UdpReassembler::new();
        let now = Instant::now();

        // Truncated header (< 6 bytes)
        assert!(reasm.push(Bytes::from_static(&[0, 1, 2, 3, 4]), now).is_err());

        // total == 0
        assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 0, 0]), now).is_err());

        // total > 16
        assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 0, 17]), now).is_err());

        // idx >= total
        assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 2, 2]), now).is_err());

        // Chunk > 1140 bytes
        let mut oversized = BytesMut::with_capacity(6 + 1141);
        oversized.put_u32(99);
        oversized.put_u8(0);
        oversized.put_u8(2);
        oversized.put_bytes(0x55, 1141);
        assert!(reasm.push(oversized.freeze(), now).is_err());

        // Duplicate idx
        let frames = fragment_datagram(55, &[7u8; 1500], 1200).unwrap();
        assert_eq!(reasm.push(frames[0].clone(), now).unwrap(), None);
        assert!(reasm.push(frames[0].clone(), now).is_err());

        // Inconsistent total for same msg_id
        let mut bad_total = BytesMut::with_capacity(16);
        bad_total.put_u32(55);
        bad_total.put_u8(1);
        bad_total.put_u8(3); // slot expects total=2
        bad_total.put_slice(b"abc");
        assert!(reasm.push(bad_total.freeze(), now).is_err());
    }

    #[test]
    fn game_transport_bounds_match_v2_contract() {
        let bounds = GameTransportBounds::default();
        assert_eq!(bounds.path_max_idle_timeout, Duration::from_secs(5));
        assert_eq!(bounds.path_keep_alive_interval, Duration::from_secs(1));
        assert_eq!(bounds.send_window_bytes, 256 * 1024);
        assert_eq!(bounds.stream_receive_window_bytes, 256 * 1024);
        assert_eq!(bounds.receive_window_bytes, 256 * 1024);
        assert_eq!(bounds.datagram_send_buffer_bytes, 32 * 1024);

        // Building QuicTransportConfig & ConnectOptions must succeed cleanly.
        let _cfg = game_transport_config();
        let _opts = game_connect_options();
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
    }

    #[tokio::test]
    async fn real_loopback_alpn_game_direct_barrier_and_udp_framer() {
        use crate::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use crate::ensure_crypto_provider;

        ensure_crypto_provider();
        let pen_id = [0x42; 32];

        let mut server_cfg = PenEndpointConfig::new(pen_id, [1u8; 32], Vec::new());
        server_cfg.allow_relay_disabled = true;
        server_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        server_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

        let mut client_cfg = PenEndpointConfig::new(pen_id, [2u8; 32], Vec::new());
        client_cfg.allow_relay_disabled = true;
        client_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

        let server_ep = ManagedPenEndpoint::bind(server_cfg).await.unwrap();
        let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

        let server_addr = server_ep.endpoint().addr();
        let server_ep_clone = server_ep.clone();
        let server_task = tokio::spawn(async move {
            let incoming = server_ep_clone.endpoint().accept().await.unwrap();
            let conn = incoming.await.unwrap();
            enforce_server_direct_only(&conn).await.unwrap();
            let _guard = watch_direct_only(conn.clone());
            let mut reasm = UdpReassembler::new();
            loop {
                let dgram = conn.read_datagram().await.unwrap();
                if let Some(full) = reasm.push_now(dgram).unwrap() {
                    return full;
                }
            }
        });

        let client_conn = connect_game_direct_only(client_ep.endpoint(), server_addr)
            .await
            .expect("direct loopback ALPN_GAME connect");
        assert!(is_direct_selected(&client_conn));
        let guard = watch_direct_only(client_conn.clone());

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
}
