//! Strictly crate-internal (`pub(crate)`) `ALPN_WEB` path context for host-local
//! `direct_only` enforcement (`#6167` / `#6170`).
//!
//! Security invariant: `WebStreamPathContext` is NEVER exposed publicly from `hogman-hostd`.
//! - `WebStreamPathContext::AlwaysDirect` is constructed strictly inside `pub(crate)` in-process
//!   self-dial handling (`HostdServer::handle_self_dial_web_stream` ->
//!   `handle_self_dial_duplex_web_stream`).
//! - `WebStreamPathContext::Iroh(Arc<WebConnectionPathContext>)` shares ONE lazy non-closing
//!   [`DirectPathMonitor`] per accepted `ALPN_WEB` QUIC connection (`HostdServer::dispatch_connection`).
//! - `WebStreamPathContext::Unknown` (used by `handle_tls_stream` and fallback callers without
//!   a connection path monitor) ALWAYS fails closed with `503` for `direct_only = true` shares.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use hogman_net::direct::{DirectOnlyDenied, DirectOnlyGuard, DirectPathMonitor};
use tokio_util::sync::CancellationToken;

/// Per-connection `ALPN_WEB` direct-path context shared across every multiplexed stream
/// accepted on one `iroh` QUIC connection.
pub(crate) struct WebConnectionPathContext {
    inner: WebConnectionPathInner,
}

enum WebConnectionPathInner {
    Iroh(DirectPathMonitor),
    #[cfg(test)]
    Simulated(SimulatedPathState),
}

impl fmt::Debug for WebConnectionPathContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebConnectionPathContext")
            .finish_non_exhaustive()
    }
}

impl WebConnectionPathContext {
    /// Creates one lazy per-connection path monitor for an accepted `ALPN_WEB` `iroh::Connection`.
    pub(crate) fn new(conn: iroh::endpoint::Connection) -> Self {
        Self {
            inner: WebConnectionPathInner::Iroh(DirectPathMonitor::new(conn)),
        }
    }

    /// Acquires a [`DirectOnlyGuard`] on this shared QUIC connection, waiting up to `timeout`
    /// on the single coalesced monitor if currently relayed without ever closing the connection.
    pub(crate) async fn acquire_direct_only_guard(
        &self,
        timeout: Duration,
    ) -> std::result::Result<DirectOnlyGuard, DirectOnlyDenied> {
        match &self.inner {
            WebConnectionPathInner::Iroh(monitor) => {
                monitor.acquire_direct_only_guard(timeout).await
            }
            #[cfg(test)]
            WebConnectionPathInner::Simulated(sim) => sim.acquire(timeout).await,
        }
    }
}

/// Strictly non-public (`pub(crate)`) path context attached to one `ALPN_WEB` TLS stream.
#[derive(Clone)]
pub(crate) enum WebStreamPathContext {
    /// In-process duplex self-dial constructed strictly inside `handle_self_dial_duplex_web_stream`
    /// (invoked by `HostdServer::handle_self_dial_web_stream`): unconditionally direct.
    AlwaysDirect,
    /// Shared per-connection `ALPN_WEB` `iroh` QUIC path monitor instantiated once in
    /// `HostdServer::dispatch_connection`.
    Iroh(Arc<WebConnectionPathContext>),
    /// Path state unavailable (any ingress entering via `handle_tls_stream`):
    /// treated fail-closed as relayed (`503`) whenever `route.direct_only == true`.
    Unknown,
}

impl fmt::Debug for WebStreamPathContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlwaysDirect => f.write_str("WebStreamPathContext::AlwaysDirect"),
            Self::Iroh(_) => f.write_str("WebStreamPathContext::Iroh(..)"),
            Self::Unknown => f.write_str("WebStreamPathContext::Unknown"),
        }
    }
}

impl WebStreamPathContext {
    /// Enforces `direct_only` against this stream's path context.
    pub(crate) async fn acquire_direct_only_guard(
        &self,
        timeout: Duration,
    ) -> std::result::Result<DirectOnlyGuard, DirectOnlyDenied> {
        match self {
            Self::AlwaysDirect => Ok(DirectOnlyGuard::from_loss_cancel(CancellationToken::new())),
            Self::Iroh(ctx) => ctx.acquire_direct_only_guard(timeout).await,
            Self::Unknown => Err(DirectOnlyDenied::Timeout),
        }
    }
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct SimulatedPathController {
    tx: Arc<tokio::sync::watch::Sender<SimulatedMode>>,
    path_id: Option<hogman_net::direct::PathId>,
}

#[cfg(test)]
#[derive(Clone)]
enum SimulatedMode {
    Direct(CancellationToken, Option<hogman_net::direct::PathId>),
    Relayed,
}

#[cfg(test)]
struct SimulatedPathState {
    tx: Arc<tokio::sync::watch::Sender<SimulatedMode>>,
}

#[cfg(test)]
impl SimulatedPathState {
    async fn acquire(
        &self,
        timeout: Duration,
    ) -> std::result::Result<DirectOnlyGuard, DirectOnlyDenied> {
        let mut rx = self.tx.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let SimulatedMode::Direct(ref tok, path_id) = *rx.borrow_and_update() {
                return Ok(
                    DirectOnlyGuard::from_loss_cancel(tok.child_token())
                        .with_direct_path_id(path_id),
                );
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(DirectOnlyDenied::Timeout);
            }
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(DirectOnlyDenied::ConnectionClosed),
                Err(_) => return Err(DirectOnlyDenied::Timeout),
            }
        }
    }
}

#[cfg(test)]
impl WebConnectionPathContext {
    pub(crate) fn new_simulated(initially_direct: bool) -> (Arc<Self>, SimulatedPathController) {
        Self::new_simulated_with_path_id(initially_direct, None)
    }

    pub(crate) fn new_simulated_with_path_id(
        initially_direct: bool,
        path_id: Option<hogman_net::direct::PathId>,
    ) -> (Arc<Self>, SimulatedPathController) {
        let init = if initially_direct {
            SimulatedMode::Direct(CancellationToken::new(), path_id)
        } else {
            SimulatedMode::Relayed
        };
        let (tx, _rx) = tokio::sync::watch::channel(init);
        let tx = Arc::new(tx);
        let ctx = Arc::new(Self {
            inner: WebConnectionPathInner::Simulated(SimulatedPathState { tx: Arc::clone(&tx) }),
        });
        (ctx, SimulatedPathController { tx, path_id })
    }
}

#[cfg(test)]
impl SimulatedPathController {
    pub(crate) fn set_relayed(&self) {
        let prev = self.tx.send_replace(SimulatedMode::Relayed);
        if let SimulatedMode::Direct(tok, _) = prev {
            tok.cancel();
        }
    }

    pub(crate) fn set_direct(&self) {
        if matches!(*self.tx.borrow(), SimulatedMode::Direct(_, _)) {
            return;
        }
        let _ = self
            .tx
            .send_replace(SimulatedMode::Direct(CancellationToken::new(), self.path_id));
    }
}
