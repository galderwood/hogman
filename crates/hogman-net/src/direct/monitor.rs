//! Unified non-closing per-connection direct-path barrier and watcher for multiplexed
//! `ALPN_WEB` connections (`#6167` / `#6170`).
//!
//! Unlike direct-only `ALPN_STREAM` (`wait_for_direct_path` / `watch_direct_only`), a single `ALPN_WEB`
//! QUIC connection multiplexes streams for both `direct_only = true` and `direct_only = false`
//! shares. Therefore [`DirectPathMonitor`] **never** calls `conn.close(...)` on timeout or
//! relay fallback:
//! - Opens at most **ONE** `conn.path_events()` subscription per QUIC connection (lazy-started
//!   on the first [`DirectPathMonitor::acquire_direct_only_guard`] call, aborted cleanly on `Drop`).
//! - Checks [`is_direct_selected`] strictly **after** subscribing to `path_events()` so zero
//!   transitions between check and subscribe can ever be missed (zero barrier-to-watcher TOCTOU).
//! - Coalesces concurrent callers in `Waiting` or `Relayed` onto **ONE** shared bounded wait
//!   on that same existing `path_events()` monitor (zero per-stream task/timer fanout).
//! - Cancels active `direct_only` stream tokens immediately (`0 ms` when any non-IP/relay path
//!   is open, preserving the `50 ms` relay-free direct-IP handoff grace) on `Direct -> Relay`
//!   without closing the underlying QUIC connection.

use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use iroh::endpoint::{Connection, PathEvent, PathId};
use tokio::sync::{Notify, watch};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::{
    DIRECT_IP_HANDOFF_GRACE, IpPathClosedAction, classify_ip_path_closed, has_open_direct_ip_path,
    has_open_non_ip_path, selected_direct_path_id, should_close_on_selected_path,
};

/// Non-closing QUIC `STOP_SENDING` application error code sent on an incoming `ALPN_WEB`
/// bi-stream when a `direct_only` share denies a relayed HTTP/1.1 request with `503`
/// without reading its request body or closing the shared QUIC connection.
pub const WEB_DIRECT_ONLY_STOP_CODE: u32 = 0x5745_4201;

/// Reason a [`DirectPathMonitor::acquire_direct_only_guard`] request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectOnlyDenied {
    /// No direct IP path became selected within the bounded shared wait window.
    Timeout,
    /// The underlying QUIC connection closed or its path-event stream ended.
    ConnectionClosed,
}

/// Guard proving a direct IP path was selected when acquired on a shared connection.
///
/// [`Self::loss_cancel`] returns a child [`CancellationToken`] tied to the current
/// direct-active generation on the shared monitor: it fires immediately if the connection
/// transitions `Direct -> Relay` or loses its selected direct IP path, WITHOUT closing the
/// parent QUIC connection.
#[derive(Debug, Clone)]
pub struct DirectOnlyGuard {
    loss_cancel: CancellationToken,
    direct_path_id: Option<PathId>,
}

impl DirectOnlyGuard {
    /// Returns a cancellation token cancelled immediately if the direct IP path is lost
    /// or replaced by a different direct path ID.
    pub fn loss_cancel(&self) -> CancellationToken {
        self.loss_cancel.clone()
    }

    /// Returns `true` if the direct IP path has already been lost since acquisition.
    pub fn is_lost(&self) -> bool {
        self.loss_cancel.is_cancelled()
    }

    /// Returns the selected direct IP [`PathId`] observed when this guard was acquired,
    /// if backed by a real QUIC connection.
    pub fn direct_path_id(&self) -> Option<PathId> {
        self.direct_path_id
    }

    /// Constructs a guard backed by a caller-provided cancellation token (e.g. for
    /// unconditionally direct in-process streams or deterministic unit tests).
    pub fn from_loss_cancel(loss_cancel: CancellationToken) -> Self {
        Self {
            loss_cancel,
            direct_path_id: None,
        }
    }

    /// Attaches an explicit [`PathId`] to this guard (useful for deterministic tests).
    pub fn with_direct_path_id(mut self, direct_path_id: Option<PathId>) -> Self {
        self.direct_path_id = direct_path_id;
        self
    }
}

pub(crate) type PathEventBoxStream = Pin<Box<dyn Stream<Item = PathMonitorEvent> + Send + 'static>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathProbeSnapshot {
    pub(crate) closed: bool,
    pub(crate) direct_selected: bool,
    pub(crate) selected_direct_path_id: Option<PathId>,
    pub(crate) any_non_ip_open: bool,
    pub(crate) any_direct_ip_open: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathMonitorEvent {
    Selected {
        is_ip: bool,
        path_id: Option<PathId>,
    },
    Closed {
        is_ip: bool,
    },
    Opened {
        is_ip: bool,
    },
    Lagged,
    Other,
}

pub(crate) trait DirectPathSource: Send + Sync + 'static {
    fn subscribe(&self) -> PathEventBoxStream;
    fn snapshot(&self) -> PathProbeSnapshot;
}

struct IrohConnectionPathSource {
    conn: Connection,
}

impl DirectPathSource for IrohConnectionPathSource {
    fn subscribe(&self) -> PathEventBoxStream {
        let stream = self.conn.path_events().map(|ev| match ev {
            PathEvent::Selected {
                id, remote_addr, ..
            } => {
                let is_ip = remote_addr.is_ip();
                PathMonitorEvent::Selected {
                    is_ip,
                    path_id: is_ip.then_some(id),
                }
            }
            PathEvent::Closed { remote_addr, .. } => PathMonitorEvent::Closed {
                is_ip: remote_addr.is_ip(),
            },
            PathEvent::Opened { remote_addr, .. } => PathMonitorEvent::Opened {
                is_ip: remote_addr.is_ip(),
            },
            PathEvent::Lagged { .. } => PathMonitorEvent::Lagged,
            _ => PathMonitorEvent::Other,
        });
        Box::pin(stream)
    }

    fn snapshot(&self) -> PathProbeSnapshot {
        let direct_id = selected_direct_path_id(&self.conn);
        PathProbeSnapshot {
            closed: self.conn.close_reason().is_some(),
            direct_selected: direct_id.is_some(),
            selected_direct_path_id: direct_id,
            any_non_ip_open: has_open_non_ip_path(&self.conn),
            any_direct_ip_open: has_open_direct_ip_path(&self.conn),
        }
    }
}

#[derive(Clone, Debug)]
enum PublishedState {
    /// Monitor has not yet been started (lazy — zero background task or subscription).
    Idle,
    /// Actively waiting on shared bounded wait wave `wait_id` until `deadline`.
    Waiting {
        wait_id: u64,
        deadline: tokio::time::Instant,
    },
    /// A direct IP path is currently selected. All guards in this generation receive
    /// child tokens of `gen_cancel` and the observed `direct_path_id`.
    DirectActive {
        gen_cancel: CancellationToken,
        direct_path_id: Option<PathId>,
    },
    /// Currently relayed (not waiting). `completed_wait_id` records the highest wait wave
    /// that has already completed (either timed out or transitioned through `DirectActive`
    /// and subsequently lost directness), ensuring stale waiters never hang.
    Relayed { completed_wait_id: u64 },
    /// Underlying connection closed or path-event stream ended.
    Closed,
}

struct MonitorInner {
    next_wait_id: u64,
    latest_wait_id: u64,
}

struct MonitorShared {
    source: Arc<dyn DirectPathSource>,
    inner: Mutex<MonitorInner>,
    state_tx: watch::Sender<PublishedState>,
    wait_notify: Notify,
}

impl MonitorShared {
    fn transition_to_direct_active(&self, direct_path_id: Option<PathId>) -> CancellationToken {
        let _guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let PublishedState::DirectActive {
            gen_cancel: existing,
            direct_path_id: existing_id,
        } = self.state_tx.borrow().clone()
        {
            if existing_id == direct_path_id {
                return existing;
            }
            // Direct IP path rotated to a different `PathId`: cancel the old generation so
            // streams pinned `Sticky(old_id)` abort cleanly instead of stalling, and publish
            // a fresh generation for `direct_path_id`.
            existing.cancel();
        }
        if matches!(*self.state_tx.borrow(), PublishedState::Closed) {
            let dead = CancellationToken::new();
            dead.cancel();
            return dead;
        }
        let gen_token = CancellationToken::new();
        let _ = self.state_tx.send_replace(PublishedState::DirectActive {
            gen_cancel: gen_token.clone(),
            direct_path_id,
        });
        gen_token
    }

    fn transition_direct_lost_to_relayed(&self, lost_token: &CancellationToken) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        lost_token.cancel();
        if matches!(*self.state_tx.borrow(), PublishedState::Closed) {
            return;
        }
        // Only transition to Relayed if this DirectActive generation is still current;
        // do not clobber a fresh `Waiting` wave started by `acquire_direct_only_guard`'s
        // live-snapshot freshness check.
        if !matches!(*self.state_tx.borrow(), PublishedState::DirectActive { .. }) {
            return;
        }
        let completed_wait_id = guard.latest_wait_id;
        let _ = self
            .state_tx
            .send_replace(PublishedState::Relayed { completed_wait_id });
    }

    fn transition_wait_timeout_to_relayed(&self, timed_out_wait_id: u64) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let matches_wave = matches!(
            *self.state_tx.borrow(),
            PublishedState::Waiting { wait_id, .. } if wait_id == timed_out_wait_id
        );
        if matches_wave {
            let completed_wait_id = guard.latest_wait_id.max(timed_out_wait_id);
            let _ = self
                .state_tx
                .send_replace(PublishedState::Relayed { completed_wait_id });
        }
    }

    fn transition_to_closed(&self) {
        let _guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let PublishedState::DirectActive {
            gen_cancel: tok, ..
        } = self.state_tx.borrow().clone()
        {
            tok.cancel();
        }
        let _ = self.state_tx.send_replace(PublishedState::Closed);
    }
}

/// Unified non-closing per-connection direct-path barrier + watcher for shared `ALPN_WEB`
/// QUIC connections.
///
/// Dropping [`DirectPathMonitor`] aborts its background monitor task cleanly and cancels
/// any active generation token without closing the underlying QUIC connection.
pub struct DirectPathMonitor {
    shared: Arc<MonitorShared>,
    abort_slot: Mutex<Option<AbortHandle>>,
}

impl fmt::Debug for DirectPathMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectPathMonitor")
            .field("started", &self.is_started())
            .finish_non_exhaustive()
    }
}

impl Drop for DirectPathMonitor {
    fn drop(&mut self) {
        if let Some(abort) = self
            .abort_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            abort.abort();
        }
        self.shared.transition_to_closed();
    }
}

impl DirectPathMonitor {
    /// Creates a lazy [`DirectPathMonitor`] for `conn`.
    ///
    /// Performs zero background work and opens zero `path_events()` subscriptions until
    /// [`Self::acquire_direct_only_guard`] is first called.
    pub fn new(conn: Connection) -> Self {
        Self::from_source(Arc::new(IrohConnectionPathSource { conn }))
    }

    pub(crate) fn from_source(source: Arc<dyn DirectPathSource>) -> Self {
        let (state_tx, _rx) = watch::channel(PublishedState::Idle);
        Self {
            shared: Arc::new(MonitorShared {
                source,
                inner: Mutex::new(MonitorInner {
                    next_wait_id: 0,
                    latest_wait_id: 0,
                }),
                state_tx,
                wait_notify: Notify::new(),
            }),
            abort_slot: Mutex::new(None),
        }
    }

    /// Returns `true` if the single background `path_events()` monitor task has been started.
    pub fn is_started(&self) -> bool {
        self.abort_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Acquires a [`DirectOnlyGuard`] proving that a direct IP path is selected on this
    /// connection, coalescing onto one shared bounded `<= timeout` wait when the connection
    /// is currently `Waiting` or `Relayed`.
    ///
    /// Never calls `conn.close(...)` on timeout or relay fallback.
    pub async fn acquire_direct_only_guard(
        &self,
        timeout: Duration,
    ) -> std::result::Result<DirectOnlyGuard, DirectOnlyDenied> {
        enum FastDecision {
            Immediate(std::result::Result<DirectOnlyGuard, DirectOnlyDenied>),
            Wait {
                rx: watch::Receiver<PublishedState>,
                my_wait_id: u64,
            },
        }

        let decision = {
            let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let cur = self.shared.state_tx.borrow().clone();
            match cur {
                PublishedState::DirectActive {
                    gen_cancel: gen_token,
                    direct_path_id,
                } => {
                    // Live-snapshot freshness check (`#221` Nit 3): if the connection already
                    // switched away from direct before the background monitor task processed
                    // the event, cancel the stale generation token and enter the coalesced
                    // wait path rather than handing out an already-stale guard. If a different
                    // direct IP `PathId` is now selected, rotate generation immediately so
                    // streams pinned to the old `PathId` do not stall.
                    let snap = self.shared.source.snapshot();
                    if snap.closed {
                        gen_token.cancel();
                        let _ = self.shared.state_tx.send_replace(PublishedState::Closed);
                        FastDecision::Immediate(Err(DirectOnlyDenied::ConnectionClosed))
                    } else if snap.direct_selected {
                        if snap.selected_direct_path_id == direct_path_id {
                            FastDecision::Immediate(Ok(DirectOnlyGuard {
                                loss_cancel: gen_token.child_token(),
                                direct_path_id,
                            }))
                        } else {
                            gen_token.cancel();
                            let fresh_token = CancellationToken::new();
                            let _ = self.shared.state_tx.send_replace(
                                PublishedState::DirectActive {
                                    gen_cancel: fresh_token.clone(),
                                    direct_path_id: snap.selected_direct_path_id,
                                },
                            );
                            self.shared.wait_notify.notify_one();
                            FastDecision::Immediate(Ok(DirectOnlyGuard {
                                loss_cancel: fresh_token.child_token(),
                                direct_path_id: snap.selected_direct_path_id,
                            }))
                        }
                    } else {
                        gen_token.cancel();
                        inner.next_wait_id = inner.next_wait_id.saturating_add(1);
                        let wait_id = inner.next_wait_id;
                        inner.latest_wait_id = wait_id;
                        let deadline = tokio::time::Instant::now() + timeout;
                        let _ = self
                            .shared
                            .state_tx
                            .send_replace(PublishedState::Waiting { wait_id, deadline });
                        let rx = self.shared.state_tx.subscribe();
                        self.shared.wait_notify.notify_one();
                        FastDecision::Wait {
                            rx,
                            my_wait_id: wait_id,
                        }
                    }
                }
                PublishedState::Closed => {
                    FastDecision::Immediate(Err(DirectOnlyDenied::ConnectionClosed))
                }
                PublishedState::Waiting { wait_id, .. } => FastDecision::Wait {
                    rx: self.shared.state_tx.subscribe(),
                    my_wait_id: wait_id,
                },
                PublishedState::Idle => {
                    // Subscribe BEFORE reading live snapshot -> zero TOCTOU!
                    let events = self.shared.source.subscribe();
                    let snap = self.shared.source.snapshot();
                    if snap.closed {
                        let _ = self.shared.state_tx.send_replace(PublishedState::Closed);
                        FastDecision::Immediate(Err(DirectOnlyDenied::ConnectionClosed))
                    } else if snap.direct_selected {
                        let gen_token = CancellationToken::new();
                        let _ = self.shared.state_tx.send_replace(
                            PublishedState::DirectActive {
                                gen_cancel: gen_token.clone(),
                                direct_path_id: snap.selected_direct_path_id,
                            },
                        );
                        let handle = tokio::spawn(run_monitor(Arc::clone(&self.shared), events));
                        *self.abort_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(handle.abort_handle());
                        FastDecision::Immediate(Ok(DirectOnlyGuard {
                            loss_cancel: gen_token.child_token(),
                            direct_path_id: snap.selected_direct_path_id,
                        }))
                    } else {
                        inner.next_wait_id = inner.next_wait_id.saturating_add(1);
                        let wait_id = inner.next_wait_id;
                        inner.latest_wait_id = wait_id;
                        let deadline = tokio::time::Instant::now() + timeout;
                        let _ = self
                            .shared
                            .state_tx
                            .send_replace(PublishedState::Waiting { wait_id, deadline });
                        let rx = self.shared.state_tx.subscribe();
                        let handle = tokio::spawn(run_monitor(Arc::clone(&self.shared), events));
                        *self.abort_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(handle.abort_handle());
                        FastDecision::Wait {
                            rx,
                            my_wait_id: wait_id,
                        }
                    }
                }
                PublishedState::Relayed { .. } => {
                    let snap = self.shared.source.snapshot();
                    if snap.closed {
                        let _ = self.shared.state_tx.send_replace(PublishedState::Closed);
                        FastDecision::Immediate(Err(DirectOnlyDenied::ConnectionClosed))
                    } else {
                        // Coalesce onto ONE fresh bounded `<= timeout` wait on the SAME
                        // existing monitor task without opening a second `path_events()` stream.
                        inner.next_wait_id = inner.next_wait_id.saturating_add(1);
                        let wait_id = inner.next_wait_id;
                        inner.latest_wait_id = wait_id;
                        let deadline = tokio::time::Instant::now() + timeout;
                        let _ = self
                            .shared
                            .state_tx
                            .send_replace(PublishedState::Waiting { wait_id, deadline });
                        let rx = self.shared.state_tx.subscribe();
                        self.shared.wait_notify.notify_one();
                        FastDecision::Wait {
                            rx,
                            my_wait_id: wait_id,
                        }
                    }
                }
            }
        };

        match decision {
            FastDecision::Immediate(res) => res,
            FastDecision::Wait { mut rx, my_wait_id } => loop {
                {
                    let st = rx.borrow_and_update();
                    match &*st {
                        PublishedState::DirectActive {
                            gen_cancel: gen_token,
                            direct_path_id,
                        } => {
                            return Ok(DirectOnlyGuard {
                                loss_cancel: gen_token.child_token(),
                                direct_path_id: *direct_path_id,
                            });
                        }
                        PublishedState::Closed => {
                            return Err(DirectOnlyDenied::ConnectionClosed);
                        }
                        PublishedState::Relayed { completed_wait_id }
                            if *completed_wait_id >= my_wait_id =>
                        {
                            return Err(DirectOnlyDenied::Timeout);
                        }
                        PublishedState::Waiting { wait_id, .. } if *wait_id > my_wait_id => {
                            // Our wave already ended and a newer wave started before wakeup.
                            return Err(DirectOnlyDenied::Timeout);
                        }
                        _ => {}
                    }
                }
                if rx.changed().await.is_err() {
                    return Err(DirectOnlyDenied::ConnectionClosed);
                }
            },
        }
    }
}

enum HandoffOutcome {
    DirectMaintained(Option<PathId>),
    Lost,
    ConnectionClosed,
}

async fn await_non_closing_direct_handoff(
    source: &dyn DirectPathSource,
    events: &mut PathEventBoxStream,
) -> HandoffOutcome {
    let deadline = tokio::time::Instant::now() + DIRECT_IP_HANDOFF_GRACE;
    loop {
        let snap = source.snapshot();
        if snap.closed {
            return HandoffOutcome::ConnectionClosed;
        }
        if snap.direct_selected {
            return HandoffOutcome::DirectMaintained(snap.selected_direct_path_id);
        }
        if snap.any_non_ip_open {
            warn!(
                "ALPN_WEB direct-only monitor observed open non-IP path while no direct IP path is selected; cancelling direct-only streams immediately"
            );
            return HandoffOutcome::Lost;
        }
        if !snap.any_direct_ip_open {
            warn!(
                "ALPN_WEB direct-only monitor observed direct IP path closed with no direct path remaining; cancelling direct-only streams immediately"
            );
            return HandoffOutcome::Lost;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            warn!(
                "ALPN_WEB direct-only IP handoff did not select a direct path within {} ms; cancelling direct-only streams",
                DIRECT_IP_HANDOFF_GRACE.as_millis()
            );
            return HandoffOutcome::Lost;
        }

        match tokio::time::timeout(remaining, events.next()).await {
            Ok(Some(PathMonitorEvent::Selected { is_ip, path_id })) => {
                if should_close_on_selected_path(is_ip) {
                    warn!(
                        "ALPN_WEB direct-only monitor observed non-IP path selected during handoff; cancelling direct-only streams"
                    );
                    return HandoffOutcome::Lost;
                }
                let next_id = path_id.or_else(|| source.snapshot().selected_direct_path_id);
                return HandoffOutcome::DirectMaintained(next_id);
            }
            Ok(Some(PathMonitorEvent::Opened { is_ip: false })) => {
                let snap = source.snapshot();
                if snap.direct_selected {
                    return HandoffOutcome::DirectMaintained(snap.selected_direct_path_id);
                }
                warn!(
                    "ALPN_WEB direct-only monitor observed non-IP path opened during handoff; cancelling direct-only streams"
                );
                return HandoffOutcome::Lost;
            }
            Ok(Some(_)) => {}
            Ok(None) => return HandoffOutcome::ConnectionClosed,
            Err(_) => {
                let final_snap = source.snapshot();
                if final_snap.closed {
                    return HandoffOutcome::ConnectionClosed;
                }
                if final_snap.direct_selected {
                    return HandoffOutcome::DirectMaintained(final_snap.selected_direct_path_id);
                }
                return HandoffOutcome::Lost;
            }
        }
    }
}

async fn run_monitor(shared: Arc<MonitorShared>, mut events: PathEventBoxStream) {
    loop {
        let state = shared.state_tx.borrow().clone();
        match state {
            PublishedState::Idle | PublishedState::Closed => return,

            PublishedState::DirectActive {
                gen_cancel: gen_token,
                direct_path_id: active_path_id,
            } => {
                tokio::select! {
                    biased;
                    ev = events.next() => match ev {
                        None => {
                            shared.transition_to_closed();
                            return;
                        }
                        Some(PathMonitorEvent::Selected { is_ip, path_id }) => {
                            if should_close_on_selected_path(is_ip) {
                                warn!(
                                    "ALPN_WEB connection selected non-IP path; cancelling active direct-only streams without closing QUIC connection"
                                );
                                shared.transition_direct_lost_to_relayed(&gen_token);
                            } else {
                                let snap = shared.source.snapshot();
                                if snap.closed {
                                    shared.transition_to_closed();
                                    return;
                                }
                                let next_id = path_id.or(snap.selected_direct_path_id);
                                if active_path_id.is_some() && next_id != active_path_id {
                                    debug!(
                                        old_path = ?active_path_id,
                                        new_path = ?next_id,
                                        "ALPN_WEB direct IP path switched; rotating direct-only generation to avoid stalled sticky streams"
                                    );
                                    let _ = shared.transition_to_direct_active(next_id);
                                }
                            }
                        }
                        Some(PathMonitorEvent::Closed { is_ip }) => {
                            let snap = shared.source.snapshot();
                            if snap.closed {
                                shared.transition_to_closed();
                                return;
                            }
                            match classify_ip_path_closed(
                                is_ip,
                                snap.direct_selected,
                                snap.any_non_ip_open,
                                snap.any_direct_ip_open,
                            ) {
                                IpPathClosedAction::Ignore => {
                                    if active_path_id.is_some()
                                        && snap.selected_direct_path_id != active_path_id
                                    {
                                        debug!(
                                            old_path = ?active_path_id,
                                            new_path = ?snap.selected_direct_path_id,
                                            "ALPN_WEB direct IP path closed and another direct IP path is selected; rotating direct-only generation"
                                        );
                                        let _ = shared
                                            .transition_to_direct_active(snap.selected_direct_path_id);
                                    }
                                }
                                IpPathClosedAction::CloseImmediately => {
                                    warn!(
                                        "ALPN_WEB direct IP path closed with no direct IP path selected; cancelling active direct-only streams without closing QUIC connection"
                                    );
                                    shared.transition_direct_lost_to_relayed(&gen_token);
                                }
                                IpPathClosedAction::AwaitDirectHandoff => {
                                    match await_non_closing_direct_handoff(
                                        shared.source.as_ref(),
                                        &mut events,
                                    )
                                    .await
                                    {
                                        HandoffOutcome::DirectMaintained(next_id) => {
                                            if active_path_id.is_some() && next_id != active_path_id
                                            {
                                                debug!(
                                                    old_path = ?active_path_id,
                                                    new_path = ?next_id,
                                                    "ALPN_WEB direct IP handoff selected new PathId; rotating direct-only generation"
                                                );
                                                let _ =
                                                    shared.transition_to_direct_active(next_id);
                                            }
                                        }
                                        HandoffOutcome::Lost => {
                                            shared.transition_direct_lost_to_relayed(&gen_token);
                                        }
                                        HandoffOutcome::ConnectionClosed => {
                                            shared.transition_to_closed();
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                        Some(PathMonitorEvent::Lagged) => {
                            let snap = shared.source.snapshot();
                            if snap.closed {
                                shared.transition_to_closed();
                                return;
                            }
                            if !snap.direct_selected {
                                if !snap.any_non_ip_open && snap.any_direct_ip_open {
                                    match await_non_closing_direct_handoff(
                                        shared.source.as_ref(),
                                        &mut events,
                                    )
                                    .await
                                    {
                                        HandoffOutcome::DirectMaintained(next_id) => {
                                            if active_path_id.is_some() && next_id != active_path_id
                                            {
                                                let _ =
                                                    shared.transition_to_direct_active(next_id);
                                            }
                                        }
                                        HandoffOutcome::Lost => {
                                            shared.transition_direct_lost_to_relayed(&gen_token);
                                        }
                                        HandoffOutcome::ConnectionClosed => {
                                            shared.transition_to_closed();
                                            return;
                                        }
                                    }
                                } else {
                                    warn!(
                                        "ALPN_WEB path events lagged and direct IP path is not selected; cancelling active direct-only streams without closing QUIC connection"
                                    );
                                    shared.transition_direct_lost_to_relayed(&gen_token);
                                }
                            } else if active_path_id.is_some()
                                && snap.selected_direct_path_id != active_path_id
                            {
                                let _ =
                                    shared.transition_to_direct_active(snap.selected_direct_path_id);
                            }
                        }
                        Some(_) => {}
                    },
                    _ = shared.wait_notify.notified() => {
                        // State transitioned out of `DirectActive` (e.g. stale live-snapshot check
                        // moved into `Waiting` or rotated path ID); re-enter loop immediately.
                    }
                }
            }

            PublishedState::Waiting { wait_id, deadline } => {
                tokio::select! {
                    biased;
                    ev = events.next() => match ev {
                        None => {
                            shared.transition_to_closed();
                            return;
                        }
                        Some(PathMonitorEvent::Selected {
                            is_ip: true,
                            path_id,
                        }) => {
                            let snap = shared.source.snapshot();
                            if snap.closed {
                                shared.transition_to_closed();
                                return;
                            }
                            debug!("ALPN_WEB direct-only wait succeeded: direct IP path selected");
                            let _ = shared
                                .transition_to_direct_active(path_id.or(snap.selected_direct_path_id));
                        }
                        Some(PathMonitorEvent::Lagged) => {
                            let snap = shared.source.snapshot();
                            if snap.closed {
                                shared.transition_to_closed();
                                return;
                            }
                            if snap.direct_selected {
                                let _ = shared
                                    .transition_to_direct_active(snap.selected_direct_path_id);
                            }
                        }
                        Some(_) => {}
                    },
                    _ = tokio::time::sleep_until(deadline) => {
                        let snap = shared.source.snapshot();
                        if snap.closed {
                            shared.transition_to_closed();
                            return;
                        }
                        if snap.direct_selected {
                            let _ =
                                shared.transition_to_direct_active(snap.selected_direct_path_id);
                        } else {
                            debug!(wait_id, "ALPN_WEB direct-only shared wait timed out while relayed; keeping QUIC connection open");
                            shared.transition_wait_timeout_to_relayed(wait_id);
                        }
                    }
                }
            }

            PublishedState::Relayed { .. } => {
                tokio::select! {
                    biased;
                    ev = events.next() => match ev {
                        None => {
                            shared.transition_to_closed();
                            return;
                        }
                        Some(PathMonitorEvent::Selected {
                            is_ip: true,
                            path_id,
                        }) => {
                            let snap = shared.source.snapshot();
                            if snap.closed {
                                shared.transition_to_closed();
                                return;
                            }
                            debug!("ALPN_WEB connection recovered direct IP path while relayed");
                            let _ = shared
                                .transition_to_direct_active(path_id.or(snap.selected_direct_path_id));
                        }
                        Some(PathMonitorEvent::Lagged) => {
                            let snap = shared.source.snapshot();
                            if snap.closed {
                                shared.transition_to_closed();
                                return;
                            }
                            if snap.direct_selected {
                                let _ = shared
                                    .transition_to_direct_active(snap.selected_direct_path_id);
                            }
                        }
                        Some(_) => {}
                    },
                    _ = shared.wait_notify.notified() => {
                        // State transitioned `Relayed -> Waiting`; re-enter loop immediately.
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::mpsc;

    use super::*;

    struct MockPathController {
        snap: Mutex<PathProbeSnapshot>,
        tx: Mutex<Option<mpsc::UnboundedSender<PathMonitorEvent>>>,
        rx: Mutex<Option<mpsc::UnboundedReceiver<PathMonitorEvent>>>,
        subscribe_count: AtomicUsize,
    }

    impl MockPathController {
        fn new(initial: PathProbeSnapshot) -> Arc<Self> {
            let (tx, rx) = mpsc::unbounded_channel();
            Arc::new(Self {
                snap: Mutex::new(initial),
                tx: Mutex::new(Some(tx)),
                rx: Mutex::new(Some(rx)),
                subscribe_count: AtomicUsize::new(0),
            })
        }

        fn set_snapshot(&self, next: PathProbeSnapshot) {
            *self.snap.lock().unwrap() = next;
        }

        fn emit(&self, ev: PathMonitorEvent) {
            if let Some(ref tx) = *self.tx.lock().unwrap() {
                let _ = tx.send(ev);
            }
        }

        fn close_stream(&self) {
            self.snap.lock().unwrap().closed = true;
            self.tx.lock().unwrap().take();
        }

        fn subscribe_count(&self) -> usize {
            self.subscribe_count.load(Ordering::SeqCst)
        }
    }

    impl DirectPathSource for MockPathController {
        fn subscribe(&self) -> PathEventBoxStream {
            self.subscribe_count.fetch_add(1, Ordering::SeqCst);
            let rx = self
                .rx
                .lock()
                .unwrap()
                .take()
                .expect("DirectPathMonitor MUST open at most ONE path_events subscription");
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|ev| (ev, rx))
            });
            Box::pin(stream)
        }

        fn snapshot(&self) -> PathProbeSnapshot {
            *self.snap.lock().unwrap()
        }
    }

    const SNAP_DIRECT: PathProbeSnapshot = PathProbeSnapshot {
        closed: false,
        direct_selected: true,
        selected_direct_path_id: Some(PathId::ZERO),
        any_non_ip_open: true,
        any_direct_ip_open: true,
    };

    const SNAP_RELAYED: PathProbeSnapshot = PathProbeSnapshot {
        closed: false,
        direct_selected: false,
        selected_direct_path_id: None,
        any_non_ip_open: true,
        any_direct_ip_open: false,
    };

    #[tokio::test]
    async fn already_direct_returns_immediate_guard_and_cancels_on_relay_fallback() {
        let ctrl = MockPathController::new(SNAP_DIRECT);
        let monitor = DirectPathMonitor::from_source(Arc::clone(&ctrl) as Arc<dyn DirectPathSource>);

        // Lazy: zero subscriptions before first acquire.
        assert!(!monitor.is_started());
        assert_eq!(ctrl.subscribe_count(), 0);

        let guard1 = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("already-direct must succeed immediately");
        assert!(monitor.is_started());
        assert_eq!(ctrl.subscribe_count(), 1);
        assert!(!guard1.is_lost());

        let guard2 = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("subsequent direct acquire must succeed immediately");
        assert_eq!(ctrl.subscribe_count(), 1);
        assert!(!guard2.is_lost());

        // Transition Direct -> Relay: both guards cancel immediately without closing connection.
        ctrl.set_snapshot(SNAP_RELAYED);
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: false,
            path_id: None,
        });

        tokio::time::timeout(Duration::from_secs(1), guard1.loss_cancel().cancelled())
            .await
            .expect("guard1 must cancel immediately on Direct -> Relay");
        tokio::time::timeout(Duration::from_secs(1), guard2.loss_cancel().cancelled())
            .await
            .expect("guard2 must cancel immediately on Direct -> Relay");
        assert!(!ctrl.snapshot().closed, "monitor must never close connection");
        assert_eq!(ctrl.subscribe_count(), 1);
    }

    #[tokio::test]
    async fn waiting_transitions_to_direct_within_timeout_and_wakes_all_coalesced_callers() {
        let ctrl = MockPathController::new(SNAP_RELAYED);
        let monitor = Arc::new(DirectPathMonitor::from_source(
            Arc::clone(&ctrl) as Arc<dyn DirectPathSource>,
        ));

        // Launch 32 concurrent callers while relayed -> all coalesce onto ONE wait & ONE subscription.
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let m = Arc::clone(&monitor);
            tasks.push(tokio::spawn(async move {
                m.acquire_direct_only_guard(Duration::from_secs(5)).await
            }));
        }

        // Wait briefly for callers to enter Waiting, then switch to Direct.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(ctrl.subscribe_count(), 1);

        ctrl.set_snapshot(SNAP_DIRECT);
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: true,
            path_id: Some(PathId::ZERO),
        });

        for task in tasks {
            let guard = tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("waiter must wake promptly")
                .expect("task join")
                .expect("must succeed when Direct arrives within timeout");
            assert!(!guard.is_lost());
        }
        assert_eq!(ctrl.subscribe_count(), 1);
    }

    #[tokio::test]
    async fn waiting_times_out_for_all_coalesced_callers_without_closing_connection() {
        let ctrl = MockPathController::new(SNAP_RELAYED);
        let monitor = Arc::new(DirectPathMonitor::from_source(
            Arc::clone(&ctrl) as Arc<dyn DirectPathSource>,
        ));

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let m = Arc::clone(&monitor);
            tasks.push(tokio::spawn(async move {
                m.acquire_direct_only_guard(Duration::from_millis(80)).await
            }));
        }

        for task in tasks {
            let res = tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("waiter must finish on timeout")
                .expect("task join");
            assert_eq!(res.unwrap_err(), DirectOnlyDenied::Timeout);
        }
        assert_eq!(ctrl.subscribe_count(), 1);
        assert!(!ctrl.snapshot().closed);
    }

    #[tokio::test]
    async fn relayed_new_request_coalesces_fresh_wait_on_same_monitor_and_recovers_on_direct() {
        let ctrl = MockPathController::new(SNAP_DIRECT);
        let monitor = Arc::new(DirectPathMonitor::from_source(
            Arc::clone(&ctrl) as Arc<dyn DirectPathSource>,
        ));

        // 1. Start DirectActive, acquire guard, then drop to Relayed.
        let old_guard = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("initial direct guard");
        ctrl.set_snapshot(SNAP_RELAYED);
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: false,
            path_id: None,
        });
        tokio::time::timeout(Duration::from_secs(1), old_guard.loss_cancel().cancelled())
            .await
            .expect("old guard cancelled on relay fallback");

        // 2. While Relayed, multiple fresh requests arrive: MUST NOT return instant 503/Timeout;
        //    MUST coalesce onto ONE bounded wait on the SAME monitor (still subscribe_count == 1).
        let mut waiters = Vec::new();
        for _ in 0..8 {
            let m = Arc::clone(&monitor);
            waiters.push(tokio::spawn(async move {
                m.acquire_direct_only_guard(Duration::from_secs(2)).await
            }));
        }

        // Wait 60 ms: none of the waiters should have failed instantly.
        tokio::time::sleep(Duration::from_millis(60)).await;
        for w in &waiters {
            assert!(
                !w.is_finished(),
                "fresh requests in Relayed must wait up to timeout, not fail instantly"
            );
        }
        assert_eq!(
            ctrl.subscribe_count(),
            1,
            "must reuse the single existing path_events subscription"
        );

        // 3. Path recovers to Direct during the fresh coalesced wait -> all waiters wake with new guard!
        ctrl.set_snapshot(SNAP_DIRECT);
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: true,
            path_id: Some(PathId::ZERO),
        });

        for w in waiters {
            let new_guard = tokio::time::timeout(Duration::from_secs(1), w)
                .await
                .expect("waiter must wake on Direct recovery")
                .expect("task join")
                .expect("must recover with fresh DirectOnlyGuard");
            assert!(
                !new_guard.is_lost(),
                "new generation token must be live (not pre-cancelled)"
            );
        }
        assert!(
            old_guard.is_lost(),
            "old generation guard must remain cancelled after recovery"
        );
        assert_eq!(ctrl.subscribe_count(), 1);
    }

    #[tokio::test]
    async fn direct_ip_handoff_grace_honors_zero_non_ip_rule_and_never_closes() {
        // Case 1: Backup relay open -> 0 ms fail-closed on IP path Closed with no selected IP.
        let ctrl_with_relay = MockPathController::new(SNAP_DIRECT);
        let monitor_with_relay = DirectPathMonitor::from_source(
            Arc::clone(&ctrl_with_relay) as Arc<dyn DirectPathSource>,
        );
        let guard = monitor_with_relay
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .unwrap();
        ctrl_with_relay.set_snapshot(PathProbeSnapshot {
            closed: false,
            direct_selected: false,
            selected_direct_path_id: None,
            any_non_ip_open: true,
            any_direct_ip_open: true,
        });
        ctrl_with_relay.emit(PathMonitorEvent::Closed { is_ip: true });
        tokio::time::timeout(Duration::from_millis(200), guard.loss_cancel().cancelled())
            .await
            .expect("must cancel at 0 ms when any non-IP path is open");

        // Case 2: Zero non-IP paths open & another direct IP path open -> 50 ms handoff succeeds
        // when the selected direct PathId is preserved!
        let ctrl_multi_ip = MockPathController::new(PathProbeSnapshot {
            closed: false,
            direct_selected: true,
            selected_direct_path_id: Some(PathId::ZERO),
            any_non_ip_open: false,
            any_direct_ip_open: true,
        });
        let monitor_multi_ip = DirectPathMonitor::from_source(
            Arc::clone(&ctrl_multi_ip) as Arc<dyn DirectPathSource>,
        );
        let guard_multi = monitor_multi_ip
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .unwrap();
        ctrl_multi_ip.set_snapshot(PathProbeSnapshot {
            closed: false,
            direct_selected: false,
            selected_direct_path_id: None,
            any_non_ip_open: false,
            any_direct_ip_open: true,
        });
        ctrl_multi_ip.emit(PathMonitorEvent::Closed { is_ip: true });
        tokio::time::sleep(Duration::from_millis(10)).await;
        ctrl_multi_ip.set_snapshot(PathProbeSnapshot {
            closed: false,
            direct_selected: true,
            selected_direct_path_id: Some(PathId::ZERO),
            any_non_ip_open: false,
            any_direct_ip_open: true,
        });
        ctrl_multi_ip.emit(PathMonitorEvent::Selected {
            is_ip: true,
            path_id: Some(PathId::ZERO),
        });
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(
            !guard_multi.is_lost(),
            "relay-free multi-IP handoff within 50 ms must keep guard alive"
        );
    }

    #[tokio::test]
    async fn direct_ip_path_id_rotation_cancels_old_generation_and_serves_new_path_id() {
        let p1 = PathId::from(1u32);
        let p2 = PathId::from(2u32);
        let ctrl = MockPathController::new(PathProbeSnapshot {
            closed: false,
            direct_selected: true,
            selected_direct_path_id: Some(p1),
            any_non_ip_open: false,
            any_direct_ip_open: true,
        });
        let monitor =
            DirectPathMonitor::from_source(Arc::clone(&ctrl) as Arc<dyn DirectPathSource>);

        let g1 = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("initial direct guard on p1");
        assert_eq!(g1.direct_path_id(), Some(p1));
        assert!(!g1.is_lost());

        // Hand off from p1 to distinct direct IP path p2: old generation MUST cancel so
        // streams pinned `Sticky(p1)` do not stall, while new guards receive `Some(p2)`!
        ctrl.set_snapshot(PathProbeSnapshot {
            closed: false,
            direct_selected: true,
            selected_direct_path_id: Some(p2),
            any_non_ip_open: false,
            any_direct_ip_open: true,
        });
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: true,
            path_id: Some(p2),
        });

        tokio::time::timeout(Duration::from_secs(1), g1.loss_cancel().cancelled())
            .await
            .expect("old p1 generation must cancel when direct IP rotates to p2");

        let g2 = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("new direct guard on p2");
        assert_eq!(g2.direct_path_id(), Some(p2));
        assert!(!g2.is_lost());
    }

    #[tokio::test]
    async fn drop_aborts_monitor_task_and_cancels_active_guard_cleanly() {
        let ctrl = MockPathController::new(SNAP_DIRECT);
        let monitor = DirectPathMonitor::from_source(Arc::clone(&ctrl) as Arc<dyn DirectPathSource>);
        let guard = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!guard.is_lost());

        drop(monitor);
        assert!(
            guard.is_lost(),
            "dropping DirectPathMonitor must cancel active generation token cleanly"
        );
        // After Drop, monitor task is aborted and drops its receiver.
        tokio::task::yield_now().await;
        assert!(
            ctrl.tx
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .send(PathMonitorEvent::Other)
                .is_err(),
            "monitor task must be aborted and drop its event stream receiver on Drop"
        );
    }

    #[tokio::test]
    async fn stream_end_cancels_active_guard_and_denies_subsequent_acquires() {
        let ctrl = MockPathController::new(SNAP_DIRECT);
        let monitor = DirectPathMonitor::from_source(Arc::clone(&ctrl) as Arc<dyn DirectPathSource>);
        let guard = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .unwrap();

        ctrl.close_stream();
        tokio::time::timeout(Duration::from_secs(1), guard.loss_cancel().cancelled())
            .await
            .expect("ending path_events stream must cancel active guard");

        let err = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err, DirectOnlyDenied::ConnectionClosed);
    }

    #[tokio::test]
    async fn relayed_repeated_timeout_waves_stay_on_single_monitor_and_later_recover() {
        let ctrl = MockPathController::new(SNAP_RELAYED);
        let monitor = Arc::new(DirectPathMonitor::from_source(
            Arc::clone(&ctrl) as Arc<dyn DirectPathSource>,
        ));

        // Wave 1 times out while relayed.
        let err1 = monitor
            .acquire_direct_only_guard(Duration::from_millis(40))
            .await
            .unwrap_err();
        assert_eq!(err1, DirectOnlyDenied::Timeout);
        assert_eq!(ctrl.subscribe_count(), 1);

        // Wave 2 starts a fresh bounded wait from Relayed and also times out.
        let err2 = monitor
            .acquire_direct_only_guard(Duration::from_millis(40))
            .await
            .unwrap_err();
        assert_eq!(err2, DirectOnlyDenied::Timeout);
        assert_eq!(ctrl.subscribe_count(), 1);

        // Wave 3 starts a fresh bounded wait from Relayed and recovers when Direct arrives!
        let m = Arc::clone(&monitor);
        let wave3 = tokio::spawn(async move {
            m.acquire_direct_only_guard(Duration::from_secs(2)).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        ctrl.set_snapshot(SNAP_DIRECT);
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: true,
            path_id: Some(PathId::ZERO),
        });

        let guard = tokio::time::timeout(Duration::from_secs(1), wave3)
            .await
            .expect("wave3 must wake on Direct")
            .expect("join")
            .expect("wave3 must recover");
        assert!(!guard.is_lost());
        assert_eq!(ctrl.subscribe_count(), 1);
    }

    #[tokio::test]
    async fn direct_active_fast_path_checks_live_snapshot_and_enters_coalesced_wait_when_stale() {
        let ctrl = MockPathController::new(SNAP_DIRECT);
        let monitor = Arc::new(DirectPathMonitor::from_source(
            Arc::clone(&ctrl) as Arc<dyn DirectPathSource>,
        ));

        let initial_guard = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("initial direct guard");
        assert!(!initial_guard.is_lost());

        // Path switches to relayed BEFORE the monitor task receives the event!
        ctrl.set_snapshot(SNAP_RELAYED);

        // Case 1: Fresh acquire MUST NOT hand out a stale DirectOnlyGuard; it cancels the
        // stale generation and enters the coalesced wait path, timing out if still relayed
        // (even if the delayed Selected { is_ip: false } event arrives mid-wait).
        let m1 = Arc::clone(&monitor);
        let wait_timeout = tokio::spawn(async move {
            m1.acquire_direct_only_guard(Duration::from_millis(80))
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(
            initial_guard.is_lost(),
            "stale DirectActive generation must be cancelled immediately when snapshot is non-direct"
        );
        assert!(
            !wait_timeout.is_finished(),
            "caller must enter coalesced Waiting rather than failing or succeeding instantaneously"
        );
        // Delayed non-IP event arrives mid-wait: MUST NOT prematurely fail the wait before deadline.
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: false,
            path_id: None,
        });
        let res1 = tokio::time::timeout(Duration::from_secs(1), wait_timeout)
            .await
            .expect("wait must complete")
            .expect("join");
        assert_eq!(res1.unwrap_err(), DirectOnlyDenied::Timeout);
        assert_eq!(ctrl.subscribe_count(), 1);

        // Case 2: Recover to DirectActive, flip snapshot stale again, then recover during wait.
        ctrl.set_snapshot(SNAP_DIRECT);
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: true,
            path_id: Some(PathId::ZERO),
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let gen2_guard = monitor
            .acquire_direct_only_guard(Duration::from_secs(5))
            .await
            .expect("recovered direct guard");
        assert!(!gen2_guard.is_lost());

        ctrl.set_snapshot(SNAP_RELAYED);
        let m2 = Arc::clone(&monitor);
        let wait_recover = tokio::spawn(async move {
            m2.acquire_direct_only_guard(Duration::from_secs(2)).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(gen2_guard.is_lost());
        assert!(!wait_recover.is_finished());

        ctrl.set_snapshot(SNAP_DIRECT);
        ctrl.emit(PathMonitorEvent::Selected {
            is_ip: true,
            path_id: Some(PathId::ZERO),
        });
        let gen3_guard = tokio::time::timeout(Duration::from_secs(1), wait_recover)
            .await
            .expect("wait must wake on Direct recovery")
            .expect("join")
            .expect("recovered guard");
        assert!(!gen3_guard.is_lost());
        assert_eq!(ctrl.subscribe_count(), 1);
    }
}
