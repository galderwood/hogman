//! Dedicated `ALPN_GAME` direct-only connection management and 6-byte bounded UDP framer.
//!
//! Contracts implemented (V2 Blueprint Section 4.2.2):
//! - Dedicated `ALPN_GAME` `Connection` opened on the **same** per-pen `iroh::Endpoint`
//!   via `Endpoint::connect_with_opts` with tight direct-path transport bounds:
//!   5 s path max-idle timeout, 1 s keepalive, `send_window` and `stream_receive_window`
//!   clamped to `256 KiB`, `datagram_send_buffer_size` clamped to `32 KiB`.
//! - Authoritative `>= 5 s` Direct-Path Barrier (single connection gets the full QNT window,
//!   with 1 retry only if the pre-QNT handshake fails before QNT starts + server helper
//!   enforced post-`incoming.await`). Fails closed with 0 game bytes relayed when direct
//!   connectivity cannot be established.
//! - Continuous `watch_direct_only` task watching `conn.path_events()` and immediately
//!   calling `conn.close()` on direct-path `PathEvent::Closed` or `PathEvent::Selected(relay)`,
//!   plus a reconnect helper that opens a fresh `ALPN_GAME` connection for immediate re-punch.
//! - Fixed 6-byte UDP fragment header `[u32 msg_id (BE)][u8 idx][u8 total]` with
//!   `1 <= total <= 16`, `chunk_cap = min(mds.saturating_sub(6), 1140)`, and an O(1)
//!   bounded 64-slot / 256 KiB ring reassembler with 250 ms expiry.

pub(crate) mod direct;
mod direct_monitor;
mod framing;

#[cfg(test)]
mod tests;

pub(crate) use direct::connect_direct_only_with_alpn;
pub use direct::{
    DIRECT_BARRIER_TIMEOUT, DirectLossReason, DirectPathGuard,
    GAME_CLOSE_CODE_BARRIER_TIMEOUT, GAME_CLOSE_CODE_RELAY_FALLBACK,
    GAME_DATAGRAM_RECEIVE_BUFFER_BYTES, GAME_DATAGRAM_SEND_BUFFER_BYTES,
    GAME_PATH_KEEP_ALIVE_INTERVAL, GAME_PATH_MAX_IDLE_TIMEOUT, GAME_RECEIVE_WINDOW_BYTES,
    GAME_SEND_WINDOW_BYTES, GAME_STREAM_RECEIVE_WINDOW_BYTES, GameTransportBounds,
    connect_game_direct_only, connect_game_direct_only_with_budget, enforce_server_direct_only,
    game_connect_options, game_transport_config, is_direct_selected, reconnect_game_direct_only,
    should_close_on_ip_path_closed, should_close_on_selected_path, wait_for_direct_path,
    watch_direct_only,
};
pub use direct_monitor::{
    DirectOnlyDenied, DirectOnlyGuard, DirectPathMonitor, WEB_DIRECT_ONLY_STOP_CODE,
};
pub use framing::{
    REASSEMBLER_EXPIRY, REASSEMBLER_MAX_BYTES, REASSEMBLER_MAX_SLOTS, UdpFragmenter,
    UdpReassembler, fragment_chunk_cap, fragment_datagram,
};
