//! Pre-ACL per-`(peer, scope)` cancellation controller, `AuthorityState` wrapper,
//! signed `RevocationAck` emitter, and local-first revocation ingestion (registry
//! watch stream, direct Owner->`hostd` LAN/QUIC push, and peer gossip).
//!
//! Concurrency proof (race-free Pre-ACL registration):
//! 1. `register_and_authorize(peer, scope)` inserts a fresh `CancellationToken` into
//!    `active_sessions[(peer, scope)]` **BEFORE** acquiring `state.read()`.
//! 2. `apply_log_entry(...)` acquires `state.write()`, reduces `AuthorityState`, and
//!    **AFTER** mutating `state` (before returning) scans `active_sessions` and cancels
//!    every matching `(peer, scope)` token (and closes all connections on Root-Pen kick).
//! 3. Therefore:
//!    - If `apply_log_entry` runs before `state.read()`, the ACL check fails closed AND
//!      the token is discarded.
//!    - If `state.read()` runs before `apply_log_entry`, the token is already present in
//!      `active_sessions` when `apply_log_entry` runs, so it is GUARANTEED to be cancelled!
//!    - No concurrent kick can EVER race past registration.

mod apply;
mod bootstrap;
mod controller;
mod identity;
mod persistence;
mod pin;
mod push;
mod registry_watch;
mod session;
mod sse;

#[cfg(test)]
mod tests;

pub use bootstrap::load_or_bootstrap_authority_state;
pub use controller::{AclController, ExternalEntriesHook, find_active_cert_grant_in_state};
pub use identity::{
    PEER_HANDLE_MAX_LEN, PeerIdentityMap, PeerIdentityView, is_valid_peer_handle,
};
pub use persistence::{
    PersistedAuthorityLog, load_authority_log_from_file_with_pin,
    load_authority_state_from_file_with_pin, save_authority_log_atomic,
    save_authority_state_to_file, save_authority_state_with_min_epoch,
};
pub use pin::{
    AUTHORITY_PIN_VERSION, AuthorityPinRecord, MAX_AUTHORITY_PIN_FILE_BYTES,
    authority_pin_path_for_log, load_authority_pin_file, verify_pin_matches_genesis,
    verify_state_against_pin, verify_state_against_pin_with_freshness,
};
pub use push::{
    ALPN_REVOCATION_PUSH, DEFAULT_LOG_PUSH_READ_TIMEOUT, LogPushItem, LogPushRequest,
    LogPushResponse, MAX_CONCURRENT_REVOCATION_PUSHES, MAX_LOG_PUSH_FRAME_BYTES,
    handle_direct_log_push_stream, handle_direct_log_push_stream_with_timeout,
    read_bounded_frame_into, send_direct_log_push,
};
pub use registry_watch::{
    DEFAULT_REGISTRY_ENTRIES_PAGE_LIMIT, MAX_TOTAL_BOOTSTRAP_BYTES, MAX_TOTAL_BOOTSTRAP_ENTRIES,
    REGISTRY_WATCH_STALE_WARN_SECS, RegistryWatchFreshness, RegistryWatchStatus,
    bootstrap_authority_log_from_registry, bootstrap_authority_log_from_registry_with_limit,
    refetch_entries_from_registry, refetch_entries_from_registry_with_limit,
    spawn_registry_watch_loop, spawn_registry_watch_loop_with_freshness,
};
pub use session::{
    AclScope, ApplyOutcome, ConnectionCloser, HOSTD_CLOSE_CODE_DIRECT_LOST,
    HOSTD_CLOSE_CODE_FROZEN, HOSTD_CLOSE_CODE_PENDING_DELETE, HOSTD_CLOSE_CODE_REVOKED,
    PeerConnectionGuard, SessionCancellationGuard,
};
pub use sse::{
    REGISTRY_REQUEST_AUTH_DOMAIN, SseMessage, SseStreamParser, canonical_request_auth_message,
    normalized_url_authority,
};
