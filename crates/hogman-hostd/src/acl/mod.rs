//! Pre-ACL per-peer cancellation controller, `AuthorityState` wrapper,
//! signed `RevocationAck` emitter, and local-first revocation ingestion
//! (direct Owner->`hostd` LAN/QUIC push, peer gossip, and embedded daemon state sync).
//!
//! Concurrency proof (race-free Pre-ACL registration):
//! 1. `register_and_authorize(peer)` inserts a fresh `CancellationToken` into
//!    `active_sessions[peer]` **BEFORE** acquiring `state.read()`.
//! 2. `apply_log_entry(...)` acquires `state.write()`, reduces `AuthorityState`, and
//!    **AFTER** mutating `state` (before returning) cancels every matching `peer` token
//!    (and closes all connections on Root-Pen kick).
//! 3. Therefore:
//!    - If `apply_log_entry` runs before `state.read()`, the ACL check fails closed AND
//!      the token is discarded.
//!    - If `state.read()` runs before `apply_log_entry`, the token is already present in
//!      `active_sessions` when `apply_log_entry` runs, so it is GUARANTEED to be cancelled!
//!    - No concurrent kick can EVER race past registration.

use std::collections::HashSet;

use hogman_dag::Ed25519PublicKey;

/// Peer authorization policy for a hosted TCP (`ALPN_STREAM`) or UDP/TCP+UDP (`ALPN_GAME`)
/// listener.
///
/// Hard security invariants (enforced across CLI, manifest validation, `streams.json`,
/// `stream_host.rs`, and `game_host.rs`):
/// - [`AllowedPeers::AllPenMembers`] is unconditionally forbidden on `< 1024` / D-92 sensitive
///   ports and whenever `http_identity == true`.
/// - [`AllowedPeers::Explicit`] is default-deny and must contain `1..=128` valid Ed25519 keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowedPeers {
    /// Every active, non-revoked Layer-0 pen member (verified by `AclController`).
    AllPenMembers,
    /// Default-deny explicit set of verified Layer-0 Ed25519 device public keys.
    Explicit(HashSet<Ed25519PublicKey>),
}

impl AllowedPeers {
    /// Returns `true` iff `peer` is permitted by this listener's allowlist (always evaluated
    /// strictly AFTER `AclController` verifies active, non-revoked Layer-0 pen membership).
    pub fn permits(&self, peer: &Ed25519PublicKey) -> bool {
        match self {
            Self::AllPenMembers => true,
            Self::Explicit(set) => set.contains(peer),
        }
    }

    /// Returns `true` iff this listener authorizes all active Layer-0 pen members.
    pub const fn is_all(&self) -> bool {
        matches!(self, Self::AllPenMembers)
    }

    /// Returns the explicit allowlist set, or `None` when [`Self::AllPenMembers`].
    pub fn explicit_peers(&self) -> Option<&HashSet<Ed25519PublicKey>> {
        match self {
            Self::AllPenMembers => None,
            Self::Explicit(set) => Some(set),
        }
    }

    /// Returns deterministically sorted explicit peer public keys (empty when
    /// [`Self::AllPenMembers`]).
    pub fn sorted_explicit_peers(&self) -> Vec<Ed25519PublicKey> {
        match self {
            Self::AllPenMembers => Vec::new(),
            Self::Explicit(set) => {
                let mut peers: Vec<Ed25519PublicKey> = set.iter().copied().collect();
                peers.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                peers
            }
        }
    }
}

mod apply;
mod controller;
mod identity;
mod pin;
mod push;
mod session;

#[cfg(test)]
mod tests;

pub use controller::{AclController, ExternalEntriesHook, find_active_cert_grant_in_state};
pub use identity::{
    PEER_HANDLE_MAX_LEN, PeerIdentityMap, PeerIdentityView, is_valid_peer_handle,
};
pub use pin::{
    AUTHORITY_PIN_VERSION, AuthorityPinRecord, verify_state_against_pin,
    verify_state_against_pin_with_freshness,
};
pub use push::{
    ALPN_REVOCATION_PUSH, DEFAULT_LOG_PUSH_READ_TIMEOUT, LogPushItem, LogPushRequest,
    LogPushResponse, MAX_CONCURRENT_REVOCATION_PUSHES, MAX_LOG_PUSH_FRAME_BYTES,
    handle_direct_log_push_stream, handle_direct_log_push_stream_with_timeout,
    read_bounded_frame_into, send_direct_log_push,
};
pub use session::{
    ApplyOutcome, ConnectionCloser, HOSTD_CLOSE_CODE_DIRECT_LOST, HOSTD_CLOSE_CODE_FROZEN,
    HOSTD_CLOSE_CODE_PENDING_DELETE, HOSTD_CLOSE_CODE_REVOKED, PeerConnectionGuard,
    SessionCancellationGuard,
};
