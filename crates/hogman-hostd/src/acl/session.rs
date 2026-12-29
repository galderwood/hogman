use std::fmt;
use std::sync::Arc;

use hogman_dag::{Ed25519PublicKey, EntryHash, RevocationAck};
use hogman_net::transport::{IrohPeerConnection, PeerConnection};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;

use super::controller::AclController;
use crate::config::ShareScope;
use crate::ssrf::IdentityScope;

/// Application QUIC close code used when closing a revoked peer's connection or stream.
pub const HOSTD_CLOSE_CODE_REVOKED: u32 = 0x484F_5301;

/// Application QUIC close code used when closing connections during an equivocation freeze.
pub const HOSTD_CLOSE_CODE_FROZEN: u32 = 0x484F_5302;

/// Application QUIC close code used when closing connections during a pen pending-deletion grace window.
pub const HOSTD_CLOSE_CODE_PENDING_DELETE: u32 = 0x484F_5303;

/// Application QUIC stream reset/stop code used when severing a `direct_only` `ALPN_WEB`
/// bi-stream after direct-path loss without closing the parent QUIC connection.
pub const HOSTD_CLOSE_CODE_DIRECT_LOST: u32 = 0x484F_5304;

/// Access scope enforced by [`AclController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AclScope {
    /// Root-Pen access (any active, non-revoked pen device).
    RootPen,
}

impl From<&ShareScope> for AclScope {
    fn from(scope: &ShareScope) -> Self {
        match scope {
            ShareScope::RootPen => Self::RootPen,
        }
    }
}

impl From<AclScope> for IdentityScope {
    fn from(scope: AclScope) -> Self {
        match scope {
            AclScope::RootPen => Self::RootPen,
        }
    }
}

/// Abstract handle allowing [`AclController`] to immediately terminate a peer's
/// active QUIC/`iroh` connection on Root-Pen kick or equivocation freeze.
pub trait ConnectionCloser: fmt::Debug + Send + Sync + 'static {
    fn close_connection(&self, error_code: u32, reason: &[u8]);
}

impl ConnectionCloser for IrohPeerConnection {
    fn close_connection(&self, error_code: u32, reason: &[u8]) {
        PeerConnection::close(self, error_code, reason);
    }
}

/// Entry stored for one registered active stream/session.
#[derive(Debug)]
pub(super) struct RegisteredSession {
    pub(super) token: CancellationToken,
    abort_handles: std::sync::Mutex<Vec<AbortHandle>>,
}

impl RegisteredSession {
    pub(super) fn new() -> Self {
        Self {
            token: CancellationToken::new(),
            abort_handles: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub(super) fn cancel_and_abort(&self) {
        self.token.cancel();
        let mut handles = self.abort_handles.lock().unwrap_or_else(|e| {
            tracing::error!("session abort_handles mutex poisoned");
            e.into_inner()
        });
        for h in handles.drain(..) {
            h.abort();
        }
    }

    fn attach_abort(&self, handle: AbortHandle) {
        if self.token.is_cancelled() {
            handle.abort();
            return;
        }
        let mut handles = self.abort_handles.lock().unwrap_or_else(|e| {
            tracing::error!("session abort_handles mutex poisoned");
            e.into_inner()
        });
        if self.token.is_cancelled() {
            handle.abort();
        } else {
            handles.retain(|h| !h.is_finished());
            handles.push(handle);
        }
    }

    fn abort_handle_count(&self) -> usize {
        self.abort_handles
            .lock()
            .unwrap_or_else(|e| {
                tracing::error!("session abort_handles mutex poisoned");
                e.into_inner()
            })
            .len()
    }
}

/// RAII guard for a pre-ACL registered `(peer, scope)` session.
///
/// Must be kept alive for the entire lifetime of the HTTP request, upgraded `wss://`
/// bidirectional copy task, or `ALPN_GAME` bridge. Dropping the guard cleans up the
/// registration automatically.
pub struct SessionCancellationGuard {
    pub(super) controller: Arc<AclController>,
    pub(super) peer: Ed25519PublicKey,
    pub(super) scope: AclScope,
    pub(super) session_id: u64,
    pub(super) session: Arc<RegisteredSession>,
}

impl fmt::Debug for SessionCancellationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCancellationGuard")
            .field("peer", &hex::encode(self.peer.as_bytes()))
            .field("scope", &self.scope)
            .field("session_id", &self.session_id)
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl SessionCancellationGuard {
    /// Returns the `CancellationToken` cancelled immediately when this `(peer, scope)` is kicked.
    pub fn token(&self) -> CancellationToken {
        self.session.token.clone()
    }

    /// Returns `true` if this session has already been cancelled by a revocation.
    pub fn is_cancelled(&self) -> bool {
        self.session.token.is_cancelled()
    }

    /// Attaches an upstream request `AbortHandle` that will be aborted immediately if
    /// this session is kicked. Finished handles are pruned before insertion.
    pub fn attach_abort_handle(&self, handle: AbortHandle) {
        self.session.attach_abort(handle);
    }

    /// Returns the number of currently tracked `AbortHandle`s on this session.
    pub fn active_abort_handle_count(&self) -> usize {
        self.session.abort_handle_count()
    }

    /// Returns the authenticated peer public key bound to this session.
    pub const fn peer(&self) -> Ed25519PublicKey {
        self.peer
    }

    /// Returns the ACL scope bound to this session.
    pub const fn scope(&self) -> AclScope {
        self.scope
    }

    /// Cancels this session's token and aborts all attached upstream/upgrade task handles
    /// without closing the parent QUIC connection or affecting sibling streams.
    pub(crate) fn cancel_and_abort(&self) {
        self.session.cancel_and_abort();
    }

    /// Returns a lightweight handle capable of invoking [`RegisteredSession::cancel_and_abort`]
    /// without keeping this [`SessionCancellationGuard`] registered in [`AclController`].
    pub(crate) fn cancel_handle(&self) -> SessionCancelHandle {
        SessionCancelHandle {
            session: Arc::clone(&self.session),
        }
    }
}

/// Lightweight handle allowing per-stream monitor tasks (e.g., `direct_only` path-loss or
/// `route_cancel` watchers) to cancel and abort a session's attached tasks without extending
/// [`SessionCancellationGuard`]'s ACL registration lifetime.
#[derive(Clone, Debug)]
pub(crate) struct SessionCancelHandle {
    session: Arc<RegisteredSession>,
}

impl SessionCancelHandle {
    pub(crate) fn cancel_and_abort(&self) {
        self.session.cancel_and_abort();
    }
}

impl Drop for SessionCancellationGuard {
    fn drop(&mut self) {
        self.controller
            .unregister_session(self.peer, self.scope, self.session_id);
    }
}

/// RAII guard for a registered peer connection (`iroh::Connection`), ensuring the
/// connection is immediately closed on Root-Pen kick and cleaned up on disconnect.
pub struct PeerConnectionGuard {
    pub(super) controller: Arc<AclController>,
    pub(super) peer: Ed25519PublicKey,
    pub(super) conn_id: u64,
}

impl fmt::Debug for PeerConnectionGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConnectionGuard")
            .field("peer", &hex::encode(self.peer.as_bytes()))
            .field("conn_id", &self.conn_id)
            .finish()
    }
}

impl Drop for PeerConnectionGuard {
    fn drop(&mut self) {
        self.controller
            .unregister_connection(self.peer, self.conn_id);
    }
}

/// Outcome returned when applying one Layer-0 [`hogman_dag::SignedLogEntry`] to [`AclController`].
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub seq: u64,
    pub entry_hash: EntryHash,
    pub root_kicked_peers: Vec<Ed25519PublicKey>,
    pub pen_frozen: bool,
    pub pen_pending_delete: bool,
    pub self_revoked: bool,
    pub ack: Option<RevocationAck>,
}
