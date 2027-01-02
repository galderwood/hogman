//! In-memory per-pen [`EphemeralStreamTable`] powering Core Primitive #3 (Ephemeral
//! Peer-Authenticated `ALPN_STREAM` listeners) inside [`super::inbound_router::PenInboundRouter`].
//!
//! Security & resource invariants (Wave 4B-1 §3.2 & §5):
//! - Strictly in-memory: ZERO writes to `streams.json`, `SignedHostShares`, or `hogman.toml`.
//! - Keyed by `blake3::derive_key("hogman-eph-stream-id-v1", token)` + full constant-time
//!   (`subtle::ConstantTimeEq`) comparison on the 32-byte `ZeroizeOnDrop` [`EphemeralStreamToken`].
//! - Default-deny explicit `allowed_peers` (never empty, never wildcard `all` by default).
//! - Hard caps: `8` active ephemeral listeners per pen, `16` daemon-wide (shared semaphore),
//!   `8` concurrent inbound ephemeral connections per peer, `ttl_secs` clamped `5..=600`,
//!   `max_connections` in `1..=16` (default `1`).
//! - Single-use atomic removal on `claim_inbound_slot` BEFORE `StreamBindAck::ok()` so replay
//!   is impossible even under concurrent races.
//! - Multi-connection (`2..=16`) listeners mint a 256-bit `accept_secret` verified in constant
//!   time when claiming a pending `conn_id` within `10 s`.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use iroh::endpoint::{RecvStream, SendStream, VarInt};
use subtle::ConstantTimeEq;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use hogman_desktop_platform::ephemeral_stream::{
    EPHEMERAL_STREAM_ACCEPT_CLAIM_TIMEOUT_SECS, EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP,
    EPHEMERAL_STREAM_MAX_TTL_SECS, EPHEMERAL_STREAM_MIN_TTL_SECS, VerifiedRemotePeer,
};
use hogman_dag::Ed25519PublicKey;
use hogman_net::direct::DIRECT_BARRIER_TIMEOUT;
use hogman_net::stream::{EphemeralStreamToken, spawn_stream_path_window_adjuster};
use hogman_net::transport::IrohPeerConnection;

/// Maximum simultaneous active ephemeral listeners on a single pen (`8`).
pub const MAX_EPHEMERAL_LISTENERS_PER_PEN: usize = 8;

/// Maximum simultaneous active ephemeral listeners across the entire daemon (`16`).
pub const MAX_EPHEMERAL_LISTENERS_GLOBAL: usize = 16;

/// Maximum concurrent inbound ephemeral `ALPN_STREAM` connections per remote peer (`8`).
pub const MAX_CONCURRENT_EPHEMERAL_CONNS_PER_PEER: usize = 8;

/// Maximum time waiting for the first bi-stream on an ephemeral/mixed inbound connection (`5 s`).
pub const EPHEMERAL_ACCEPT_BI_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time reading the `StreamBindPreamble` on an ephemeral/mixed inbound connection (`5 s`).
pub const EPHEMERAL_PREAMBLE_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Direct-Path Barrier timeout for `direct_only == true` ephemeral listeners (`5 s`).
pub const EPHEMERAL_DIRECT_BARRIER_TIMEOUT: Duration = DIRECT_BARRIER_TIMEOUT;

/// Maximum time a pending `max_connections > 1` stream waits to be claimed (`10 s`).
pub const EPHEMERAL_ACCEPT_CLAIM_TIMEOUT: Duration =
    Duration::from_secs(EPHEMERAL_STREAM_ACCEPT_CLAIM_TIMEOUT_SECS);

/// QUIC application error code when closing an ephemeral stream due to listener disable/expiry.
pub const EPHEMERAL_CLOSE_CODE_DISABLED: u32 = 0x102;

/// QUIC application error code when resetting an aborted or unclaimed ephemeral bi-stream.
const EPHEMERAL_STREAM_ABORT_CODE: u32 = 1;

/// RAII wrapper aborting a background Tokio task (e.g., path-window adjuster) on drop.
pub(crate) struct EphemeralAbortOnDrop(pub(crate) AbortHandle);

impl Drop for EphemeralAbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Errors returned when registering a new ephemeral listener.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EphemeralRegisterError {
    #[error("{0}")]
    InvalidParams(String),
    #[error("maximum active ephemeral listeners per pen reached ({MAX_EPHEMERAL_LISTENERS_PER_PEN})")]
    PenCapReached,
    #[error("maximum active ephemeral listeners daemon-wide reached ({MAX_EPHEMERAL_LISTENERS_GLOBAL})")]
    GlobalCapReached,
    #[error("{0}")]
    PenUnavailable(String),
    #[error("{0}")]
    Internal(String),
}

/// Distinct typed error returned by outbound ephemeral `ALPN_STREAM` dials.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EphemeralDialError {
    #[error("{0}")]
    DirectRequired(String),
    #[error("{0}")]
    Timeout(String),
    #[error("{0}")]
    Denied(String),
    #[error("{0}")]
    Revoked(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    BadRequest(String),
}

impl EphemeralDialError {
    /// Returns the canonical wire error code string (`direct_required`, `timeout`, `denied`,
    /// `revoked`, `unavailable`, `bad_request`).
    pub const fn code(&self) -> &'static str {
        match self {
            Self::DirectRequired(_) => "direct_required",
            Self::Timeout(_) => "timeout",
            Self::Denied(_) => "denied",
            Self::Revoked(_) => "revoked",
            Self::Unavailable(_) => "unavailable",
            Self::BadRequest(_) => "bad_request",
        }
    }
}

/// Fully authenticated, policy-verified inbound ephemeral stream ready to splice into local IPC.
pub struct AcceptedEphemeralStream {
    pub remote_peer: VerifiedRemotePeer,
    pub conn: IrohPeerConnection,
    pub send: SendStream,
    pub recv: RecvStream,
    pub cancel: CancellationToken,
    pub(crate) window_adjuster: Option<EphemeralAbortOnDrop>,
    pub(crate) _active_guard: Box<dyn Send + Sync>,
}

impl fmt::Debug for AcceptedEphemeralStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedEphemeralStream")
            .field("remote_peer", &self.remote_peer)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl AcceptedEphemeralStream {
    /// Promotes the underlying QUIC connection's receive window from fail-closed `256 KiB`
    /// to dynamic `16 MiB` (direct) / `256 KiB` (relayed) once claimed for splicing.
    pub fn promote_receive_window(&mut self) {
        if self.window_adjuster.is_none() {
            let handle = spawn_stream_path_window_adjuster(self.conn.inner().clone());
            self.window_adjuster = Some(EphemeralAbortOnDrop(handle));
        }
    }

    /// Aborts and closes the bi-stream cleanly when dropped unclaimed or rejected.
    pub fn abort_stream(mut self) {
        let _ = self.send.reset(VarInt::from_u32(EPHEMERAL_STREAM_ABORT_CODE));
        let _ = self.recv.stop(VarInt::from_u32(EPHEMERAL_STREAM_ABORT_CODE));
        self.conn
            .close(EPHEMERAL_CLOSE_CODE_DISABLED, b"ephemeral stream closed");
    }
}

/// Notification sent over the control tether when a `max_connections > 1` peer is ready to claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralIncomingNotification {
    pub conn_id: [u8; 16],
    pub remote_peer: VerifiedRemotePeer,
}

/// Receiver side returned when registering an ephemeral listener.
pub enum EphemeralListenerReceiver {
    Single(oneshot::Receiver<AcceptedEphemeralStream>),
    Multi(mpsc::Receiver<EphemeralIncomingNotification>),
}

impl fmt::Debug for EphemeralListenerReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single(_) => f.write_str("EphemeralListenerReceiver::Single(..)"),
            Self::Multi(_) => f.write_str("EphemeralListenerReceiver::Multi(..)"),
        }
    }
}

/// Registration output returned by [`EphemeralStreamTable::register`].
pub struct RegisteredEphemeralEntry {
    pub listener_id: [u8; 16],
    pub token: EphemeralStreamToken,
    pub accept_secret: Option<Zeroizing<[u8; 32]>>,
    pub expires_at: Instant,
    pub expires_at_unix: i64,
    pub cancel: CancellationToken,
    pub receiver: EphemeralListenerReceiver,
}

impl fmt::Debug for RegisteredEphemeralEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredEphemeralEntry")
            .field("listener_id", &hex::encode(self.listener_id))
            .field("token", &self.token)
            .field("has_accept_secret", &self.accept_secret.is_some())
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

enum EphemeralDeliverySink {
    Single(Option<oneshot::Sender<AcceptedEphemeralStream>>),
    Multi(mpsc::Sender<EphemeralIncomingNotification>),
}

/// Claimed delivery target produced atomically by [`EphemeralStreamTable::claim_inbound_slot`].
pub(crate) enum ClaimedEphemeralDelivery {
    Single(oneshot::Sender<AcceptedEphemeralStream>),
    Multi {
        listener_id: [u8; 16],
        notify_tx: mpsc::Sender<EphemeralIncomingNotification>,
    },
}

/// Result of atomically validating & claiming a slot for an incoming ephemeral token.
pub(crate) struct ClaimedEphemeralSlot {
    pub direct_only: bool,
    pub listener_cancel: CancellationToken,
    pub delivery: ClaimedEphemeralDelivery,
    pub table_became_empty_or_removed: bool,
}

struct EphemeralListenerEntry {
    listener_id: [u8; 16],
    token: EphemeralStreamToken,
    allowed_peers: HashSet<Ed25519PublicKey>,
    direct_only: bool,
    expires_at: Instant,
    max_connections: u8,
    accepted_count: u8,
    cancel: CancellationToken,
    sink: EphemeralDeliverySink,
    _global_permit: OwnedSemaphorePermit,
}

struct PendingClaimEntry {
    stream: AcceptedEphemeralStream,
    deadline: Instant,
}

struct MultiAcceptSecretEntry {
    secret: Zeroizing<[u8; 32]>,
    /// Retained until `unregister(listener_id)` or `expires_at + EPHEMERAL_ACCEPT_CLAIM_TIMEOUT`
    /// so in-flight claims from the final `max_connections` slot cannot have their secret pruned
    /// before `insert_pending_claim` runs.
    retain_until: Instant,
}

#[derive(Default)]
struct EphemeralTableInner {
    by_token: HashMap<[u8; 32], EphemeralListenerEntry>,
    id_to_token: HashMap<[u8; 16], [u8; 32]>,
    multi_accept_secrets: HashMap<[u8; 16], MultiAcceptSecretEntry>,
    pending_claims: HashMap<([u8; 16], [u8; 16]), PendingClaimEntry>,
}

impl EphemeralTableInner {
    fn prune_expired_locked(&mut self, now: Instant) -> (bool, bool) {
        let expired_keys: Vec<[u8; 32]> = self
            .by_token
            .iter()
            .filter(|(_, e)| now >= e.expires_at || e.cancel.is_cancelled())
            .map(|(k, _)| *k)
            .collect();
        let removed_any = !expired_keys.is_empty();
        for key in expired_keys {
            if let Some(entry) = self.by_token.remove(&key) {
                self.id_to_token.remove(&entry.listener_id);
                entry.cancel.cancel();
            }
        }

        let expired_claims: Vec<([u8; 16], [u8; 16])> = self
            .pending_claims
            .iter()
            .filter(|(_, c)| now >= c.deadline || c.stream.cancel.is_cancelled())
            .map(|(k, _)| *k)
            .collect();
        let removed_claims = !expired_claims.is_empty();
        for claim_key in expired_claims {
            if let Some(expired) = self.pending_claims.remove(&claim_key) {
                expired.stream.abort_stream();
            }
        }

        // Drop accept secrets once the listener is no longer active, has zero pending claims,
        // AND its claim retention window (`expires_at + 10 s`) has elapsed.
        let active_listener_ids: HashSet<[u8; 16]> = self
            .id_to_token
            .keys()
            .copied()
            .chain(self.pending_claims.keys().map(|(lid, _)| *lid))
            .collect();
        self.multi_accept_secrets
            .retain(|lid, entry| active_listener_ids.contains(lid) || now < entry.retain_until);

        (removed_any, removed_claims)
    }
}

/// Thread-safe per-pen table of active ephemeral `ALPN_STREAM` listeners and unclaimed
/// multi-connection streams.
pub struct EphemeralStreamTable {
    inner: Mutex<EphemeralTableInner>,
    claims_changed: Notify,
}

impl fmt::Debug for EphemeralStreamTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (listeners, pending) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (guard.by_token.len(), guard.pending_claims.len())
        };
        f.debug_struct("EphemeralStreamTable")
            .field("active_listeners", &listeners)
            .field("pending_claims", &pending)
            .finish()
    }
}

impl Default for EphemeralStreamTable {
    fn default() -> Self {
        Self::new()
    }
}

impl EphemeralStreamTable {
    /// Creates an empty [`EphemeralStreamTable`].
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(EphemeralTableInner::default()),
            claims_changed: Notify::new(),
        }
    }

    /// Registers a new ephemeral listener enforcing per-pen (`8`), global (`16`), TTL
    /// (`5..=600 s`), `max_connections` (`1..=16`), and non-empty `allowed_peers` bounds.
    pub fn register(
        &self,
        allowed_peers: HashSet<Ed25519PublicKey>,
        direct_only: bool,
        ttl: Duration,
        max_connections: u8,
        global_budget: &Arc<Semaphore>,
    ) -> Result<RegisteredEphemeralEntry, EphemeralRegisterError> {
        if allowed_peers.is_empty() {
            return Err(EphemeralRegisterError::InvalidParams(
                "ephemeral listener requires at least one allowed peer (default-deny)".to_owned(),
            ));
        }
        if max_connections == 0 || max_connections > EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP {
            return Err(EphemeralRegisterError::InvalidParams(format!(
                "max_connections must be in 1..={EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP}"
            )));
        }

        let clamped_ttl = Duration::from_secs(
            ttl.as_secs()
                .clamp(EPHEMERAL_STREAM_MIN_TTL_SECS, EPHEMERAL_STREAM_MAX_TTL_SECS),
        );

        let rng = SystemRandom::new();
        let mut listener_id = [0u8; 16];
        rng.fill(&mut listener_id).map_err(|_| {
            EphemeralRegisterError::Internal(
                "OS CSPRNG failed generating ephemeral listener_id".to_owned(),
            )
        })?;
        let token = EphemeralStreamToken::generate()
            .map_err(|err| EphemeralRegisterError::Internal(err.to_string()))?;
        let token_lookup_id = token.lookup_id();

        let accept_secret = if max_connections > 1 {
            let mut secret = Zeroizing::new([0u8; 32]);
            rng.fill(secret.as_mut()).map_err(|_| {
                EphemeralRegisterError::Internal(
                    "OS CSPRNG failed generating ephemeral accept_secret".to_owned(),
                )
            })?;
            Some(secret)
        } else {
            None
        };

        let now = Instant::now();
        let expires_at = now + clamped_ttl;
        let expires_at_unix = hogman_client_core::unix_now_secs()
            .saturating_add(i64::try_from(clamped_ttl.as_secs()).unwrap_or(600));

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired_locked(now);

        if guard.by_token.len() >= MAX_EPHEMERAL_LISTENERS_PER_PEN {
            return Err(EphemeralRegisterError::PenCapReached);
        }
        let global_permit = Arc::clone(global_budget)
            .try_acquire_owned()
            .map_err(|_| EphemeralRegisterError::GlobalCapReached)?;

        let cancel = CancellationToken::new();
        let (sink, receiver) = if max_connections == 1 {
            let (tx, rx) = oneshot::channel();
            (
                EphemeralDeliverySink::Single(Some(tx)),
                EphemeralListenerReceiver::Single(rx),
            )
        } else {
            let (tx, rx) = mpsc::channel(usize::from(max_connections).max(4));
            (
                EphemeralDeliverySink::Multi(tx),
                EphemeralListenerReceiver::Multi(rx),
            )
        };

        if let Some(ref secret) = accept_secret {
            guard.multi_accept_secrets.insert(
                listener_id,
                MultiAcceptSecretEntry {
                    secret: secret.clone(),
                    retain_until: expires_at + EPHEMERAL_ACCEPT_CLAIM_TIMEOUT,
                },
            );
        }
        guard.id_to_token.insert(listener_id, token_lookup_id);
        guard.by_token.insert(
            token_lookup_id,
            EphemeralListenerEntry {
                listener_id,
                token: token.clone(),
                allowed_peers,
                direct_only,
                expires_at,
                max_connections,
                accepted_count: 0,
                cancel: cancel.clone(),
                sink,
                _global_permit: global_permit,
            },
        );

        Ok(RegisteredEphemeralEntry {
            listener_id,
            token,
            accept_secret,
            expires_at,
            expires_at_unix,
            cancel,
            receiver,
        })
    }

    /// Atomically verifies `token` (`blake3` lookup + constant-time 32-byte compare),
    /// `!expired`, `!cancelled`, `allowed_peers`, and remaining connection slots, immediately
    /// consuming the slot (and removing single-use/exhausted entries before ack so replay is
    /// impossible).
    pub(crate) fn claim_inbound_slot(
        &self,
        token: &EphemeralStreamToken,
        peer: &Ed25519PublicKey,
    ) -> Option<ClaimedEphemeralSlot> {
        let lookup_id = token.lookup_id();
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired_locked(now);

        let entry = guard.by_token.get_mut(&lookup_id)?;
        if !bool::from(entry.token.ct_eq(token)) {
            return None;
        }
        if now >= entry.expires_at || entry.cancel.is_cancelled() {
            return None;
        }
        if !entry.allowed_peers.contains(peer) {
            return None;
        }
        if entry.accepted_count >= entry.max_connections {
            return None;
        }

        let sink_open = match &entry.sink {
            EphemeralDeliverySink::Single(Some(tx)) => !tx.is_closed(),
            EphemeralDeliverySink::Single(None) => false,
            EphemeralDeliverySink::Multi(tx) => !tx.is_closed(),
        };
        if !sink_open {
            return None;
        }

        entry.accepted_count = entry.accepted_count.saturating_add(1);
        let direct_only = entry.direct_only;
        let listener_cancel = entry.cancel.clone();
        let listener_id = entry.listener_id;
        let exhausted = entry.accepted_count >= entry.max_connections;

        let delivery = match &mut entry.sink {
            EphemeralDeliverySink::Single(slot) => {
                let tx = slot.take()?;
                ClaimedEphemeralDelivery::Single(tx)
            }
            EphemeralDeliverySink::Multi(tx) => ClaimedEphemeralDelivery::Multi {
                listener_id,
                notify_tx: tx.clone(),
            },
        };

        let mut removed = false;
        if exhausted {
            guard.by_token.remove(&lookup_id);
            guard.id_to_token.remove(&listener_id);
            removed = true;
        }

        Some(ClaimedEphemeralSlot {
            direct_only,
            listener_cancel,
            delivery,
            table_became_empty_or_removed: removed,
        })
    }

    /// Inserts a verified `max_connections > 1` accepted stream awaiting `ephemeral_stream_accept`
    /// within [`EPHEMERAL_ACCEPT_CLAIM_TIMEOUT`] (`10 s`).
    pub(crate) fn insert_pending_claim(
        &self,
        listener_id: [u8; 16],
        conn_id: [u8; 16],
        stream: AcceptedEphemeralStream,
    ) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired_locked(now);
        if !guard.multi_accept_secrets.contains_key(&listener_id) {
            stream.abort_stream();
            return false;
        }
        guard.pending_claims.insert(
            (listener_id, conn_id),
            PendingClaimEntry {
                stream,
                deadline: now + EPHEMERAL_ACCEPT_CLAIM_TIMEOUT,
            },
        );
        true
    }

    /// Verifies `accept_secret` in constant time and claims the pending `(listener_id, conn_id)`
    /// stream for upgrade.
    pub fn take_pending_claim(
        &self,
        listener_id: [u8; 16],
        conn_id: [u8; 16],
        provided_secret: &[u8; 32],
    ) -> Result<AcceptedEphemeralStream, &'static str> {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired_locked(now);

        let Some(expected) = guard.multi_accept_secrets.get(&listener_id) else {
            return Err("ephemeral listener not found or expired");
        };
        if !bool::from(expected.secret.as_slice().ct_eq(provided_secret.as_slice())) {
            return Err("invalid ephemeral accept_secret");
        }
        let Some(pending) = guard.pending_claims.remove(&(listener_id, conn_id)) else {
            return Err("ephemeral connection not found or claim timed out");
        };

        // Clean up accept secret if listener is already exhausted/unregistered and no claims remain.
        if !guard.id_to_token.contains_key(&listener_id)
            && !guard.pending_claims.keys().any(|(lid, _)| *lid == listener_id)
        {
            guard.multi_accept_secrets.remove(&listener_id);
        }
        drop(guard);
        self.claims_changed.notify_waiters();

        if now >= pending.deadline || pending.stream.cancel.is_cancelled() {
            pending.stream.abort_stream();
            return Err("ephemeral connection claim expired or cancelled");
        }
        Ok(pending.stream)
    }

    /// Drops an unclaimed pending connection if it has expired or wasn't claimed in time.
    pub(crate) fn expire_pending_claim(&self, listener_id: [u8; 16], conn_id: [u8; 16]) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let removed = if let Some(pending) = guard.pending_claims.remove(&(listener_id, conn_id)) {
            pending.stream.abort_stream();
            true
        } else {
            false
        };
        if !guard.id_to_token.contains_key(&listener_id)
            && !guard.pending_claims.keys().any(|(lid, _)| *lid == listener_id)
        {
            guard.multi_accept_secrets.remove(&listener_id);
        }
        drop(guard);
        if removed {
            self.claims_changed.notify_waiters();
        }
    }

    /// Returns `true` iff `listener_id` currently has at least one unclaimed pending stream.
    pub fn has_pending_claims(&self, listener_id: [u8; 16]) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (_, removed_claims) = guard.prune_expired_locked(Instant::now());
        let has_any = guard
            .pending_claims
            .keys()
            .any(|(lid, _)| *lid == listener_id);
        drop(guard);
        if removed_claims {
            self.claims_changed.notify_waiters();
        }
        has_any
    }

    /// Waits until all unclaimed pending connections for `listener_id` have been claimed or
    /// expired.
    pub async fn wait_pending_claims_drained(&self, listener_id: [u8; 16]) {
        loop {
            let notified = self.claims_changed.notified();
            if !self.has_pending_claims(listener_id) {
                return;
            }
            notified.await;
        }
    }

    /// Unregisters a listener by `listener_id`, cancels its token, and drops any unclaimed
    /// pending streams associated with it.
    pub fn unregister(&self, listener_id: [u8; 16]) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let removed_listener = if let Some(token_id) = guard.id_to_token.remove(&listener_id) {
            if let Some(entry) = guard.by_token.remove(&token_id) {
                entry.cancel.cancel();
                true
            } else {
                false
            }
        } else {
            false
        };

        let stale_claims: Vec<([u8; 16], [u8; 16])> = guard
            .pending_claims
            .keys()
            .copied()
            .filter(|(lid, _)| *lid == listener_id)
            .collect();
        for key in stale_claims {
            if let Some(pending) = guard.pending_claims.remove(&key) {
                pending.stream.abort_stream();
            }
        }
        guard.multi_accept_secrets.remove(&listener_id);
        drop(guard);
        self.claims_changed.notify_waiters();
        removed_listener
    }

    /// Removes all expired entries and returns `true` iff at least one listener was removed.
    pub fn prune_expired(&self) -> bool {
        let (removed_listeners, removed_claims) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.prune_expired_locked(Instant::now())
        };
        if removed_claims {
            self.claims_changed.notify_waiters();
        }
        removed_listeners
    }

    /// Cancels and clears all active listeners and unclaimed pending streams (e.g., on
    /// `RotateOwner`, self-revocation, freeze, delete, or router shutdown).
    pub fn cancel_all(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for (_, entry) in guard.by_token.drain() {
            entry.cancel.cancel();
        }
        guard.id_to_token.clear();
        for (_, pending) in guard.pending_claims.drain() {
            pending.stream.abort_stream();
        }
        guard.multi_accept_secrets.clear();
        drop(guard);
        self.claims_changed.notify_waiters();
    }

    /// Returns `true` iff zero non-expired ephemeral listeners are currently active.
    pub fn is_empty(&self) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired_locked(Instant::now());
        guard.by_token.is_empty()
    }

    /// Returns the number of currently active non-expired ephemeral listeners.
    pub fn len(&self) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired_locked(Instant::now());
        guard.by_token.len()
    }

    /// Returns `true` iff any currently active ephemeral listener permits relay fallback.
    pub fn any_allow_relay(&self) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired_locked(Instant::now());
        guard.by_token.values().any(|e| !e.direct_only)
    }

    /// Generates a fresh 16-byte random `conn_id` for a `max_connections > 1` pending stream.
    pub(crate) fn generate_conn_id() -> Result<[u8; 16], EphemeralRegisterError> {
        let mut id = [0u8; 16];
        SystemRandom::new().fill(&mut id).map_err(|_| {
            EphemeralRegisterError::Internal("OS CSPRNG failed generating conn_id".to_owned())
        })?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::Ed25519SecretKey;

    fn rand_pk() -> Ed25519PublicKey {
        Ed25519SecretKey::generate().unwrap().public_key()
    }

    #[test]
    fn ephemeral_table_enforces_per_pen_and_global_caps_and_single_use_replay() {
        let global = Arc::new(Semaphore::new(MAX_EPHEMERAL_LISTENERS_GLOBAL));
        let table_a = EphemeralStreamTable::new();
        let table_b = EphemeralStreamTable::new();
        let table_c = EphemeralStreamTable::new();
        let peer1 = rand_pk();
        let peer2 = rand_pk();

        // 1. Empty allowed_peers & invalid max_connections rejected.
        assert!(matches!(
            table_a.register(HashSet::new(), true, Duration::from_secs(60), 1, &global),
            Err(EphemeralRegisterError::InvalidParams(_))
        ));
        assert!(matches!(
            table_a.register(HashSet::from([peer1]), true, Duration::from_secs(60), 0, &global),
            Err(EphemeralRegisterError::InvalidParams(_))
        ));
        assert!(matches!(
            table_a.register(
                HashSet::from([peer1]),
                true,
                Duration::from_secs(60),
                EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP + 1,
                &global,
            ),
            Err(EphemeralRegisterError::InvalidParams(_))
        ));

        // 2. Per-pen cap of 8 enforced strictly.
        let mut regs_a = Vec::new();
        for _ in 0..MAX_EPHEMERAL_LISTENERS_PER_PEN {
            regs_a.push(
                table_a
                    .register(HashSet::from([peer1]), true, Duration::from_secs(60), 1, &global)
                    .expect("register within per-pen cap"),
            );
        }
        assert!(matches!(
            table_a.register(HashSet::from([peer1]), true, Duration::from_secs(60), 1, &global),
            Err(EphemeralRegisterError::PenCapReached)
        ));

        // 3. Global cap of 16 enforced across pens.
        let mut regs_b = Vec::new();
        for _ in 0..MAX_EPHEMERAL_LISTENERS_PER_PEN {
            regs_b.push(
                table_b
                    .register(HashSet::from([peer1]), true, Duration::from_secs(60), 1, &global)
                    .expect("register in pen B"),
            );
        }
        assert!(matches!(
            table_c.register(HashSet::from([peer1]), true, Duration::from_secs(60), 1, &global),
            Err(EphemeralRegisterError::GlobalCapReached)
        ));

        // 4. Cross-peer rejected, wrong token rejected, valid single-use succeeds once then replay fails!
        let target_tok = regs_a[0].token.clone();
        assert!(
            table_a.claim_inbound_slot(&target_tok, &peer2).is_none(),
            "cross-peer token must be rejected"
        );
        let wrong_tok = EphemeralStreamToken::generate().unwrap();
        assert!(
            table_a.claim_inbound_slot(&wrong_tok, &peer1).is_none(),
            "unknown token must be rejected"
        );
        let claimed = table_a
            .claim_inbound_slot(&target_tok, &peer1)
            .expect("first single-use claim must succeed");
        assert!(claimed.direct_only);
        assert!(claimed.table_became_empty_or_removed);
        assert!(
            table_a.claim_inbound_slot(&target_tok, &peer1).is_none(),
            "single-use replay MUST fail closed"
        );

        // Removing one entry freed both per-pen and global budget!
        assert_eq!(table_a.len(), MAX_EPHEMERAL_LISTENERS_PER_PEN - 1);
        let reg_c = table_c
            .register(HashSet::from([peer2]), false, Duration::from_secs(60), 2, &global)
            .expect("global slot freed after single-use removal");
        assert!(reg_c.accept_secret.is_some());
        assert!(table_c.any_allow_relay());

        // Multi-connection allows 2 claims then rejects 3rd.
        assert!(table_c.claim_inbound_slot(&reg_c.token, &peer2).is_some());
        let second = table_c.claim_inbound_slot(&reg_c.token, &peer2).unwrap();
        assert!(second.table_became_empty_or_removed);
        assert!(table_c.claim_inbound_slot(&reg_c.token, &peer2).is_none());

        // Wrong accept_secret fails closed.
        let bad_secret = [0xFFu8; 32];
        assert!(
            table_c
                .take_pending_claim(reg_c.listener_id, [1u8; 16], &bad_secret)
                .is_err()
        );

        table_a.cancel_all();
        table_b.cancel_all();
        table_c.cancel_all();
        assert!(table_a.is_empty());
        assert_eq!(global.available_permits(), MAX_EPHEMERAL_LISTENERS_GLOBAL);
    }

    #[test]
    fn ephemeral_table_rejects_expired_ttl_entries() {
        let global = Arc::new(Semaphore::new(MAX_EPHEMERAL_LISTENERS_GLOBAL));
        let table = EphemeralStreamTable::new();
        let peer = rand_pk();

        let reg = table
            .register(HashSet::from([peer]), true, Duration::from_secs(5), 1, &global)
            .expect("register");
        // Backdate expires_at to simulate expiry deterministically without sleeping 5 s.
        {
            let mut guard = table.inner.lock().unwrap();
            let entry = guard.by_token.get_mut(&reg.token.lookup_id()).unwrap();
            entry.expires_at = Instant::now() - Duration::from_millis(1);
        }
        assert!(
            table.claim_inbound_slot(&reg.token, &peer).is_none(),
            "expired ephemeral token must fail closed"
        );
        assert!(table.is_empty());
        assert_eq!(global.available_permits(), MAX_EPHEMERAL_LISTENERS_GLOBAL);
    }
}
