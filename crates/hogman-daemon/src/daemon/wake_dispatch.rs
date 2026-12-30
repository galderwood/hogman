//! Bounded, non-blocking asynchronous outbound wake dispatcher (`WakeDispatcher`) for
//! `hogman daemon` (Design v2.1 §7).
//!
//! Security & isolation invariants (`#5608`):
//! - Holds ZERO keychain handles, ZERO `DaemonInner` reference, ZERO `ClientStore::open`
//!   handles (uses strictly `ClientStore::open_readonly`), and ZERO Owner operations.
//! - Holds ZERO `WakeHookSecrets` in RAM while jobs wait in the queue or while trailing /
//!   retry timers sleep — queues and timers store ONLY `(GroupId, Ed25519PublicKey)`.
//! - Coordinator and timer tasks hold ONLY `Weak<WakeDispatcherInner>` + child
//!   `CancellationToken` (ZERO `Arc` cycles on `DaemonRuntime::drop`).
//! - Drops every `WakeReservation` immediately after the HTTP POST completes or cancels
//!   so webhook URLs, bearer tokens, and static JSON bodies are zeroized promptly.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use hogman_dag::{Ed25519PublicKey, GroupId};

use crate::ops::wake_http::{
    LiveWakeHttpExecutor, WakeErrorClass, WakeHttpExecutor, WakeHttpOutcome,
};
use crate::state::{
    ClientStore, PenLifecycleStatus, ValidatedAuthorityCache, WakeBindingState, WakeSlotMode,
    WakeSlotRejection, WakeSlotReservation, record_wake_result_atomic,
    reserve_wake_slot_with_authority_atomic,
};

use super::events::{DaemonEvent, DaemonEventBus};

/// Maximum simultaneous outbound wake HTTPS POST workers (`Design v2.1 §7.1`).
pub const MAX_WAKE_CONCURRENT_TASKS: usize = 8;

/// Maximum deduplicated pending `(GroupId, bot_device_pubkey)` entries in the wake queue.
pub const MAX_WAKE_QUEUE_ENTRIES: usize = 64;

/// Maximum simultaneous armed trailing/retry timers across all pens.
pub const MAX_WAKE_TIMERS: usize = 64;

/// Maximum CSPRNG jitter seconds added to a trailing-edge coalesced wake timer (`0..=5 s`).
pub const WAKE_TRAILING_JITTER_MAX_SECS: u64 = 5;

/// Delay before attempting the single allowed daemon transient retry (`30 s`, Design v2.1 §7.3).
pub const WAKE_TRANSIENT_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Bounded drain timeout during `WakeDispatcher::shutdown` before aborting remaining tasks.
const WAKE_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

type WakeKey = (GroupId, Ed25519PublicKey);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WakeJobKind {
    Immediate,
    Trailing,
    TransientRetry,
}

impl WakeJobKind {
    const fn to_slot_mode(self) -> WakeSlotMode {
        match self {
            Self::Immediate => WakeSlotMode::Daemon,
            Self::Trailing => WakeSlotMode::DaemonTrailing,
            Self::TransientRetry => WakeSlotMode::DaemonRetry,
        }
    }

    const fn merge(existing: Self, incoming: Self) -> Self {
        match (existing, incoming) {
            (Self::TransientRetry, _) | (_, Self::TransientRetry) => Self::TransientRetry,
            (Self::Immediate, _) | (_, Self::Immediate) => Self::Immediate,
            (Self::Trailing, Self::Trailing) => Self::Trailing,
        }
    }
}

struct ArmedWakeTimer {
    id: u64,
    kind: WakeJobKind,
    fire_at_unix: i64,
    handle: JoinHandle<()>,
}

#[derive(Default)]
struct WakeQueueState {
    queued: HashMap<WakeKey, WakeJobKind>,
    order: VecDeque<WakeKey>,
    in_flight: HashSet<WakeKey>,
    requeue_on_finish: HashMap<WakeKey, WakeJobKind>,
    timers: HashMap<WakeKey, ArmedWakeTimer>,
    next_timer_id: u64,
    pen_cancels: HashMap<GroupId, CancellationToken>,
}

struct WakeDispatcherInner {
    state_dir: PathBuf,
    authority_cache: Arc<ValidatedAuthorityCache>,
    event_bus: DaemonEventBus,
    executor: Arc<dyn WakeHttpExecutor>,
    state: Mutex<WakeQueueState>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
    max_concurrent_tasks: usize,
    max_queue_entries: usize,
    max_timers: usize,
    trailing_jitter_max_secs: u64,
    transient_retry_delay: Duration,
    now_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
}

/// Bounded asynchronous post-upload wake dispatcher owned by `hogman daemon` and injected into
/// `DaemonApiPoboxSender`.
pub struct WakeDispatcher {
    inner: Arc<WakeDispatcherInner>,
    coordinator: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for WakeDispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakeDispatcher")
            .field("state_dir", &self.inner.state_dir)
            .field("max_concurrent_tasks", &self.inner.max_concurrent_tasks)
            .field("max_queue_entries", &self.inner.max_queue_entries)
            .field("max_timers", &self.inner.max_timers)
            .finish_non_exhaustive()
    }
}

impl Drop for WakeDispatcher {
    fn drop(&mut self) {
        self.inner.cancel.cancel();
        if let Ok(mut st) = self.inner.state.lock() {
            for (_, timer) in st.timers.drain() {
                timer.handle.abort();
            }
            for (_, tok) in st.pen_cancels.drain() {
                tok.cancel();
            }
            st.queued.clear();
            st.order.clear();
            st.requeue_on_finish.clear();
        }
        if let Ok(mut coord) = self.coordinator.lock()
            && let Some(handle) = coord.take()
        {
            handle.abort();
        }
    }
}

impl WakeDispatcher {
    /// Creates a production [`WakeDispatcher`] using [`LiveWakeHttpExecutor`] and the standard
    /// Design v2.1 §7 concurrency, queue, timer, jitter, and retry bounds.
    pub fn new(
        state_dir: PathBuf,
        authority_cache: Arc<ValidatedAuthorityCache>,
        event_bus: DaemonEventBus,
        cancel: CancellationToken,
    ) -> Self {
        Self::new_with_executor(
            state_dir,
            authority_cache,
            event_bus,
            Arc::new(LiveWakeHttpExecutor),
            cancel,
            WAKE_TRAILING_JITTER_MAX_SECS,
            WAKE_TRANSIENT_RETRY_DELAY,
        )
    }

    /// Creates a [`WakeDispatcher`] using the standard Design v2.1 §7 concurrency/queue/timer
    /// bounds and caller-supplied [`WakeHttpExecutor`] + trailing/retry timings.
    pub(crate) fn new_with_executor(
        state_dir: PathBuf,
        authority_cache: Arc<ValidatedAuthorityCache>,
        event_bus: DaemonEventBus,
        executor: Arc<dyn WakeHttpExecutor>,
        cancel: CancellationToken,
        trailing_jitter_max_secs: u64,
        transient_retry_delay: Duration,
    ) -> Self {
        Self::new_with_config(
            state_dir,
            authority_cache,
            event_bus,
            executor,
            cancel,
            MAX_WAKE_CONCURRENT_TASKS,
            MAX_WAKE_QUEUE_ENTRIES,
            MAX_WAKE_TIMERS,
            trailing_jitter_max_secs,
            transient_retry_delay,
            Arc::new(crate::ops::unix_now_secs),
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_for_test(
        state_dir: PathBuf,
        authority_cache: Arc<ValidatedAuthorityCache>,
        event_bus: DaemonEventBus,
        executor: Arc<dyn WakeHttpExecutor>,
        cancel: CancellationToken,
        max_concurrent_tasks: usize,
        max_queue_entries: usize,
        max_timers: usize,
        trailing_jitter_max_secs: u64,
        transient_retry_delay: Duration,
        now_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self::new_with_config(
            state_dir,
            authority_cache,
            event_bus,
            executor,
            cancel,
            max_concurrent_tasks,
            max_queue_entries,
            max_timers,
            trailing_jitter_max_secs,
            transient_retry_delay,
            now_fn,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_config(
        state_dir: PathBuf,
        authority_cache: Arc<ValidatedAuthorityCache>,
        event_bus: DaemonEventBus,
        executor: Arc<dyn WakeHttpExecutor>,
        cancel: CancellationToken,
        max_concurrent_tasks: usize,
        max_queue_entries: usize,
        max_timers: usize,
        trailing_jitter_max_secs: u64,
        transient_retry_delay: Duration,
        now_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        let notify = Arc::new(Notify::new());
        let inner = Arc::new(WakeDispatcherInner {
            state_dir,
            authority_cache,
            event_bus,
            executor,
            state: Mutex::new(WakeQueueState::default()),
            notify: Arc::clone(&notify),
            cancel: cancel.clone(),
            max_concurrent_tasks: max_concurrent_tasks.max(1),
            max_queue_entries: max_queue_entries.max(1),
            max_timers: max_timers.max(1),
            trailing_jitter_max_secs,
            transient_retry_delay,
            now_fn,
        });

        let weak_inner = Arc::downgrade(&inner);
        let coord_cancel = cancel.child_token();
        let max_concurrent = inner.max_concurrent_tasks;
        let coordinator = tokio::runtime::Handle::try_current().ok().map(|rt| {
            rt.spawn(run_coordinator(
                weak_inner,
                notify,
                coord_cancel,
                max_concurrent,
            ))
        });

        Self {
            inner,
            coordinator: Mutex::new(coordinator),
        }
    }

    /// Synchronously enqueues deduplicated post-upload wake notifications for `accepted_devices`
    /// in `O(k)` time without awaiting or performing disk/network I/O.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn notify(&self, group_id: GroupId, accepted_devices: &[Ed25519PublicKey]) {
        if accepted_devices.is_empty() || self.inner.cancel.is_cancelled() {
            return;
        }
        let mut woke_any = false;
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            for &bot_pk in accepted_devices {
                if enqueue_locked(
                    &mut st,
                    (group_id, bot_pk),
                    WakeJobKind::Immediate,
                    self.inner.max_queue_entries,
                ) {
                    woke_any = true;
                }
            }
        }
        if woke_any {
            self.inner.notify.notify_one();
        }
    }

    /// Immediately cancels all queued jobs, armed trailing/retry timers, and in-flight HTTP
    /// workers for `group_id` without affecting other active pens.
    pub fn cancel_pen(&self, group_id: &GroupId) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.queued.retain(|(gid, _), _| gid != group_id);
        st.order.retain(|(gid, _)| gid != group_id);
        st.requeue_on_finish.retain(|(gid, _), _| gid != group_id);
        let to_abort: Vec<WakeKey> = st
            .timers
            .keys()
            .filter(|(gid, _)| gid == group_id)
            .copied()
            .collect();
        for key in to_abort {
            if let Some(timer) = st.timers.remove(&key) {
                timer.handle.abort();
            }
        }
        if let Some(pen_cancel) = st.pen_cancels.remove(group_id) {
            pen_cancel.cancel();
        }
    }

    /// Gracefully shuts down the dispatcher: cancels tokens, aborts armed timers, and waits
    /// up to `2 s` for in-flight HTTP workers to drain before aborting any remaining tasks.
    pub async fn shutdown(&self) {
        self.inner.cancel.cancel();
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            for (_, timer) in st.timers.drain() {
                timer.handle.abort();
            }
            for (_, tok) in st.pen_cancels.drain() {
                tok.cancel();
            }
            st.queued.clear();
            st.order.clear();
            st.requeue_on_finish.clear();
        }
        self.inner.notify.notify_waiters();

        let coord = self
            .coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut handle) = coord
            && tokio::time::timeout(
                WAKE_SHUTDOWN_DRAIN_TIMEOUT + Duration::from_millis(500),
                &mut handle,
            )
            .await
            .is_err()
        {
            handle.abort();
        }
    }

    #[cfg(test)]
    pub(crate) fn debug_counts(&self) -> (usize, usize, usize) {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.queued.len(), st.in_flight.len(), st.timers.len())
    }
}

fn enqueue_locked(
    st: &mut WakeQueueState,
    key: WakeKey,
    kind: WakeJobKind,
    max_queue_entries: usize,
) -> bool {
    if st.in_flight.contains(&key) {
        if let Some(existing) = st.requeue_on_finish.get_mut(&key) {
            *existing = WakeJobKind::merge(*existing, kind);
        } else if st.requeue_on_finish.len() < max_queue_entries {
            st.requeue_on_finish.insert(key, kind);
        } else {
            tracing::warn!(
                group_id = %key.0.to_hex(),
                bot_prefix = %&key.1.to_hex()[..12],
                max_queue_entries,
                "wake requeue buffer saturated; dropping wake notification"
            );
        }
        return false;
    }

    if let Some(existing) = st.queued.get_mut(&key) {
        *existing = WakeJobKind::merge(*existing, kind);
        return true;
    }

    if st.queued.len() >= max_queue_entries {
        tracing::warn!(
            group_id = %key.0.to_hex(),
            bot_prefix = %&key.1.to_hex()[..12],
            max_queue_entries,
            "wake dispatch queue saturated; dropping wake notification"
        );
        return false;
    }

    st.queued.insert(key, kind);
    st.order.push_back(key);
    true
}

impl WakeDispatcherInner {
    fn pop_next_job(&self) -> Option<(WakeKey, WakeJobKind, CancellationToken)> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(key) = st.order.pop_front() {
            let Some(kind) = st.queued.remove(&key) else {
                continue;
            };
            st.in_flight.insert(key);
            let pen_cancel = st
                .pen_cancels
                .entry(key.0)
                .or_insert_with(|| self.cancel.child_token())
                .clone();
            return Some((key, kind, pen_cancel));
        }
        None
    }

    fn abort_timer_and_clear_pending(&self, key: &WakeKey) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(timer) = st.timers.remove(key) {
            timer.handle.abort();
        }
        st.queued.remove(key);
        st.order.retain(|k| k != key);
        st.requeue_on_finish.remove(key);
    }

    fn arm_timer(
        self: &Arc<Self>,
        key: WakeKey,
        kind: WakeJobKind,
        fire_at_unix: i64,
        delay: Duration,
    ) {
        if self.cancel.is_cancelled() {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(existing) = st.timers.get(&key) {
            match (existing.kind, kind) {
                // Keep an already-armed Trailing timer unless cooldown moved further out (e.g. 429).
                (WakeJobKind::Trailing, WakeJobKind::Trailing)
                    if fire_at_unix <= existing.fire_at_unix =>
                {
                    return;
                }
                // Keep an already-armed earlier TransientRetry when a Trailing cooldown arrives.
                (WakeJobKind::TransientRetry, WakeJobKind::Trailing) => {
                    return;
                }
                _ => {
                    if let Some(old) = st.timers.remove(&key) {
                        old.handle.abort();
                    }
                }
            }
        } else if st.timers.len() >= self.max_timers {
            tracing::warn!(
                group_id = %key.0.to_hex(),
                bot_prefix = %&key.1.to_hex()[..12],
                max_timers = self.max_timers,
                "wake timer pool saturated; dropping deferred wake timer"
            );
            return;
        }

        let pen_cancel = st
            .pen_cancels
            .entry(key.0)
            .or_insert_with(|| self.cancel.child_token())
            .clone();
        if pen_cancel.is_cancelled() {
            return;
        }

        st.next_timer_id = st.next_timer_id.wrapping_add(1);
        let timer_id = st.next_timer_id;
        let weak = Arc::downgrade(self);
        // Timer task captures ONLY `(GroupId, Ed25519PublicKey)` — ZERO `WakeHookSecrets` in RAM.
        let handle = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = pen_cancel.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            if pen_cancel.is_cancelled() {
                return;
            }
            if let Some(inner) = weak.upgrade() {
                inner.on_timer_fired(timer_id, key, kind);
            }
        });

        st.timers.insert(
            key,
            ArmedWakeTimer {
                id: timer_id,
                kind,
                fire_at_unix,
                handle,
            },
        );
    }

    fn on_timer_fired(&self, timer_id: u64, key: WakeKey, kind: WakeJobKind) {
        if self.cancel.is_cancelled() {
            return;
        }
        let enqueued = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let still_ours = st.timers.get(&key).is_some_and(|t| t.id == timer_id);
            if !still_ours {
                return;
            }
            st.timers.remove(&key);
            enqueue_locked(&mut st, key, kind, self.max_queue_entries)
        };
        if enqueued {
            self.notify.notify_one();
        }
    }
}

struct InFlightGuard {
    inner: Weak<WakeDispatcherInner>,
    key: WakeKey,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let requeued = {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.in_flight.remove(&self.key);
            if inner.cancel.is_cancelled() {
                st.requeue_on_finish.remove(&self.key);
                false
            } else if let Some(next_kind) = st.requeue_on_finish.remove(&self.key) {
                enqueue_locked(&mut st, self.key, next_kind, inner.max_queue_entries)
            } else {
                false
            }
        };
        if requeued {
            inner.notify.notify_one();
        }
    }
}

async fn run_coordinator(
    weak_inner: Weak<WakeDispatcherInner>,
    notify: Arc<Notify>,
    coord_cancel: CancellationToken,
    max_concurrent: usize,
) {
    let mut active_workers: JoinSet<()> = JoinSet::new();

    loop {
        while let Some(res) = active_workers.try_join_next() {
            if let Err(err) = res {
                tracing::warn!(%err, "wake dispatch worker panicked");
            }
        }

        if coord_cancel.is_cancelled() {
            break;
        }

        let Some(inner) = weak_inner.upgrade() else {
            break;
        };
        while active_workers.len() < inner.max_concurrent_tasks {
            let Some((key, kind, pen_cancel)) = inner.pop_next_job() else {
                break;
            };
            let worker_inner = Arc::clone(&inner);
            active_workers.spawn(async move {
                run_wake_worker(worker_inner, key, kind, pen_cancel).await;
            });
        }
        drop(inner);

        if active_workers.is_empty() {
            tokio::select! {
                biased;
                _ = coord_cancel.cancelled() => break,
                _ = notify.notified() => {}
            }
        } else if active_workers.len() >= max_concurrent {
            tokio::select! {
                biased;
                _ = coord_cancel.cancelled() => break,
                res = active_workers.join_next() => {
                    if let Some(Err(err)) = res {
                        tracing::warn!(%err, "wake dispatch worker panicked");
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = coord_cancel.cancelled() => break,
                res = active_workers.join_next() => {
                    if let Some(Err(err)) = res {
                        tracing::warn!(%err, "wake dispatch worker panicked");
                    }
                }
                _ = notify.notified() => {}
            }
        }
    }

    // Bounded graceful drain on cancellation before aborting any remaining HTTP workers.
    let drain = async {
        while let Some(res) = active_workers.join_next().await {
            if let Err(err) = res {
                tracing::warn!(%err, "wake dispatch worker panicked during shutdown drain");
            }
        }
    };
    if tokio::time::timeout(WAKE_SHUTDOWN_DRAIN_TIMEOUT, drain)
        .await
        .is_err()
    {
        active_workers.shutdown().await;
    }
}

fn csprng_u64() -> u64 {
    let mut buf = [0u8; 8];
    let _ = aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut buf);
    u64::from_le_bytes(buf)
}

async fn run_wake_worker(
    inner: Arc<WakeDispatcherInner>,
    key: WakeKey,
    kind: WakeJobKind,
    pen_cancel: CancellationToken,
) {
    let _in_flight_guard = InFlightGuard {
        inner: Arc::downgrade(&inner),
        key,
    };

    if pen_cancel.is_cancelled() || inner.cancel.is_cancelled() {
        return;
    }

    let (gid, bot_pk) = key;
    let bot_hex = bot_pk.to_hex();
    let bot_prefix = &bot_hex[..12];

    // 1. Verify active pen, Layer-0 AuthorityState, and reserve slot strictly under `.state.lock`
    //    in a blocking task (releasing `.state.lock` before any outbound network `.await`).
    let reserve_now = (inner.now_fn)();
    let state_dir = inner.state_dir.clone();
    let authority_cache = Arc::clone(&inner.authority_cache);
    let slot_mode = kind.to_slot_mode();
    let reserve_res = tokio::task::spawn_blocking(move || -> crate::Result<WakeSlotReservation> {
        let store = ClientStore::open_readonly(state_dir.clone())?;
        let Some(rec) = store.get_pen(&gid) else {
            return Ok(WakeSlotReservation::Rejected(
                WakeSlotRejection::PenNotActive,
            ));
        };
        if !matches!(rec.status, PenLifecycleStatus::Active) {
            return Ok(WakeSlotReservation::Rejected(
                WakeSlotRejection::PenNotActive,
            ));
        }
        let Some(authority) = authority_cache.get_or_load_readonly(&store, rec)? else {
            return Ok(WakeSlotReservation::Rejected(
                WakeSlotRejection::PenNotActive,
            ));
        };
        reserve_wake_slot_with_authority_atomic(
            &state_dir, &gid, &authority, &bot_pk, reserve_now, slot_mode,
        )
    })
    .await;

    let reservation = match reserve_res {
        Ok(Ok(WakeSlotReservation::Reserved(res))) => res,
        Ok(Ok(WakeSlotReservation::Rejected(WakeSlotRejection::Cooldown {
            retry_after_unix,
        }))) => {
            if matches!(kind, WakeJobKind::Immediate | WakeJobKind::Trailing)
                && !pen_cancel.is_cancelled()
            {
                let jitter_secs = if inner.trailing_jitter_max_secs == 0 {
                    0
                } else {
                    csprng_u64() % (inner.trailing_jitter_max_secs.saturating_add(1))
                };
                let now = (inner.now_fn)();
                let wait_secs = u64::try_from(retry_after_unix.saturating_sub(now).max(0))
                    .unwrap_or(0)
                    .saturating_add(jitter_secs);
                let target_unix = retry_after_unix.saturating_add(jitter_secs as i64);
                inner.arm_timer(
                    key,
                    WakeJobKind::Trailing,
                    target_unix,
                    Duration::from_secs(wait_secs),
                );
            }
            return;
        }
        Ok(Ok(WakeSlotReservation::Rejected(_))) => return,
        Ok(Err(_)) => {
            tracing::warn!(
                group_id = %gid.to_hex(),
                bot_prefix,
                "daemon wake slot reservation failed; skipping wake"
            );
            return;
        }
        Err(err) => {
            tracing::warn!(
                group_id = %gid.to_hex(),
                bot_prefix,
                %err,
                "daemon wake slot reservation task panicked"
            );
            return;
        }
    };

    let pen_slug = reservation.pen_slug.clone();
    let is_half_open_probe = reservation.is_half_open_probe;

    // 2. Execute outbound HTTPS POST racing with pen/daemon cancellation, then IMMEDIATELY
    //    drop `reservation` so secrets are zeroized before recording result.
    let outcome_opt = tokio::select! {
        biased;
        _ = pen_cancel.cancelled() => None,
        out = inner.executor.execute_wake(
            &reservation.pen_slug,
            &reservation.bot_device_pubkey,
            &reservation.secrets,
        ) => Some(out),
    };
    drop(reservation);

    let Some(outcome) = outcome_opt else {
        return;
    };

    // 3. Persist wake outcome & circuit-breaker state atomically.
    let record_now = (inner.now_fn)();
    let state_dir_rec = inner.state_dir.clone();
    let recorded = match tokio::task::spawn_blocking(move || {
        record_wake_result_atomic(&state_dir_rec, &gid, &bot_pk, &outcome, record_now)
    })
    .await
    {
        Ok(Ok(Some(rec))) => rec,
        Ok(Ok(None)) => return,
        Ok(Err(_)) => {
            tracing::warn!(
                group_id = %gid.to_hex(),
                bot_prefix,
                "daemon wake result persistence failed"
            );
            return;
        }
        Err(err) => {
            tracing::warn!(
                group_id = %gid.to_hex(),
                bot_prefix,
                %err,
                "daemon wake result persistence task panicked"
            );
            return;
        }
    };

    // 4. Handle circuit-breaker trip (host-only event + cancel pending timers/requeues).
    if recorded.circuit_breaker_tripped {
        inner.abort_timer_and_clear_pending(&key);
        inner
            .event_bus
            .publish(DaemonEvent::WakeCircuitBreakerTripped {
                pen: pen_slug,
                group_id: gid.to_hex(),
                bot_peer_id: bot_hex,
                reason: recorded
                    .trip_reason
                    .unwrap_or("consecutive_transient")
                    .to_owned(),
            });
        return;
    }

    // 5. At most 1x transient retry on `Trusted` ONLY for `5xx` or non-`DnsBlocked` errors.
    let is_retryable = matches!(
        outcome,
        WakeHttpOutcome::HttpStatus { status, .. } if (500..=599).contains(&status)
    ) || matches!(
        outcome,
        WakeHttpOutcome::Error { class, .. } if class != WakeErrorClass::DnsBlocked
    );

    if kind != WakeJobKind::TransientRetry
        && !is_half_open_probe
        && !recorded.circuit_breaker_tripped
        && recorded.new_state == WakeBindingState::Trusted
        && is_retryable
        && !pen_cancel.is_cancelled()
    {
        let retry_delay = inner.transient_retry_delay;
        let target_unix =
            record_now.saturating_add(i64::try_from(retry_delay.as_secs()).unwrap_or(30));
        inner.arm_timer(key, WakeJobKind::TransientRetry, target_unix, retry_delay);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Barrier;
    use url::Url;

    use hogman_dag::pobox::{
        POBOX_ID_LEN, SignedWakeConfig, WAKE_CONFIG_VERSION, WakeAction, WakeUpsertConfig,
    };
    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, Ed25519Signature,
        EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp,
        MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg,
        compute_key_commit, encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation,
        wrap_gmk,
    };

    use crate::ops::wake_http::WakeHttpBoxFuture;
    use crate::state::{
        LocalManualWakeInput, PenClientRecord, WakeHookSecrets, ingest_signed_wake_config_atomic,
        load_pen_wakes_readonly, pen_wakes_file_path, set_local_manual_wake_atomic,
        trust_wake_binding_atomic,
    };

    struct CountingMockExecutor {
        calls: AtomicUsize,
        outcomes: Mutex<VecDeque<WakeHttpOutcome>>,
        default_outcome: Mutex<WakeHttpOutcome>,
        notify_call: Notify,
    }

    impl CountingMockExecutor {
        fn new(default_outcome: WakeHttpOutcome) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                outcomes: Mutex::new(VecDeque::new()),
                default_outcome: Mutex::new(default_outcome),
                notify_call: Notify::new(),
            })
        }

        fn push_outcomes(&self, seq: impl IntoIterator<Item = WakeHttpOutcome>) {
            self.outcomes.lock().unwrap().extend(seq);
        }

        fn set_default(&self, outcome: WakeHttpOutcome) {
            *self.default_outcome.lock().unwrap() = outcome;
        }

        fn count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl WakeHttpExecutor for CountingMockExecutor {
        fn execute_wake<'a>(
            &'a self,
            _pen_slug: &'a str,
            _bot_device_pubkey: &'a Ed25519PublicKey,
            _secrets: &'a WakeHookSecrets,
        ) -> WakeHttpBoxFuture<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let out = self
                .outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| *self.default_outcome.lock().unwrap());
            self.notify_call.notify_waiters();
            Box::pin(async move { out })
        }
    }

    struct DispatchFixture {
        root: PathBuf,
        gid: GroupId,
        waker_sk: Ed25519SecretKey,
        bot_sks: Vec<Ed25519SecretKey>,
        revoked_bot_sk: Ed25519SecretKey,
        base_rec: PenClientRecord,
    }

    impl Drop for DispatchFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl DispatchFixture {
        fn new(tag: &str, bot_count: usize, now: i64) -> Self {
            let mut rnd = [0u8; 6];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .unwrap();
            let root =
                std::env::temp_dir().join(format!("hm-wdisp-{tag}-{}", hex::encode(rnd)));
            std::fs::create_dir_all(&root).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            }

            let owner_sk = Ed25519SecretKey::generate().unwrap();
            let (gid, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
                &owner_sk.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .unwrap();
            let waker_sk = Ed25519SecretKey::generate().unwrap();
            let waker_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
            let gmk1 = Gmk::from_bytes([0x51; 32]);
            let mut dir = DirectorySnapshot {
                pen_name: "Wake Dispatch Pen".to_owned(),
                pen_slug: "wake-dispatch-pen".to_owned(),
                ..Default::default()
            };
            dir.members.insert(
                waker_sk.public_key(),
                MemberProfile {
                    handle: "waker".to_owned(),
                    device_name: "daemon".to_owned(),
                    member_id: None,
                },
            );

            let genesis = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: 1,
                prev_hash: EntryHash::ZERO,
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::Genesis(Box::new(GenesisOp {
                    pk_owner: owner_sk.public_key(),
                    owner_key_alg: SigAlg::Ed25519,
                    pk_recovery: rec_bundle.pk_recovery,
                    recovery_key_alg: SigAlg::Ed25519,
                    ek_recovery: rec_bundle.ek_recovery.clone(),
                    enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                    initial_device_pubkey: waker_sk.public_key(),
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: waker_ek.clone(),
                    initial_device_pop: sign_device_pop(&waker_sk, &gid, &waker_ek).unwrap(),
                    initial_device_is_host: false,
                    initial_device_wrap: wrap_gmk(
                        &gmk1,
                        &waker_ek,
                        &gid,
                        1,
                        1,
                        &waker_sk.public_key(),
                    )
                    .unwrap(),
                    recovery_wrap: wrap_gmk(
                        &gmk1,
                        &rec_bundle.ek_recovery,
                        &gid,
                        1,
                        1,
                        &rec_bundle.pk_recovery,
                    )
                    .unwrap(),
                    key_commit: compute_key_commit(&gid, 1, 1, &gmk1),
                    directory: encrypt_directory(
                        &gmk1,
                        &gid,
                        1,
                        1,
                        1,
                        &owner_sk.public_key(),
                        &dir,
                    )
                    .unwrap(),
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                    freshness_attestation: sign_genesis_freshness_attestation(
                        &rec_bundle.sk_recovery,
                        gid,
                        now - 60,
                    )
                    .unwrap(),
                    owner_ek_hash: None,
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            let mut state = AuthorityState::from_genesis(genesis).unwrap();

            let mut bot_sks = Vec::with_capacity(bot_count);
            for _ in 0..bot_count {
                let sk = Ed25519SecretKey::generate().unwrap();
                let ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
                let add = UnsignedLogEntry {
                    protocol_version: PROTOCOL_VERSION,
                    group_id: gid,
                    seq: state.head_seq() + 1,
                    prev_hash: state.head_hash(),
                    owner_epoch: 1,
                    recovery_epoch: 1,
                    author: owner_sk.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: Some(WrapAlg::X25519MlKem768),
                    op: LogOp::AddDevice(Box::new(AddDeviceOp {
                        device_pubkey: sk.public_key(),
                        device_key_alg: SigAlg::Ed25519,
                        device_ek: ek.clone(),
                        device_pop: sign_device_pop(&sk, &gid, &ek).unwrap(),
                        is_host: false,
                        device_wrap: wrap_gmk(&gmk1, &ek, &gid, 1, 1, &sk.public_key()).unwrap(),
                    })),
                }
                .sign(&owner_sk)
                .unwrap();
                state.apply_entry(add, None).unwrap();
                bot_sks.push(sk);
            }

            let revoked_bot_sk = Ed25519SecretKey::generate().unwrap();
            let revoked_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
            let add_rev = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: revoked_bot_sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: revoked_ek.clone(),
                    device_pop: sign_device_pop(&revoked_bot_sk, &gid, &revoked_ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(
                        &gmk1,
                        &revoked_ek,
                        &gid,
                        1,
                        1,
                        &revoked_bot_sk.public_key(),
                    )
                    .unwrap(),
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            state.apply_entry(add_rev, None).unwrap();

            let gmk2 = Gmk::from_bytes([0x52; 32]);
            let revoke = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                    device_pubkey: revoked_bot_sk.public_key(),
                    gmk_epoch: 2,
                    key_commit: compute_key_commit(&gid, 1, 2, &gmk2),
                    recovery_wrap: wrap_gmk(
                        &gmk2,
                        &rec_bundle.ek_recovery,
                        &gid,
                        1,
                        2,
                        &rec_bundle.pk_recovery,
                    )
                    .unwrap(),
                    directory: encrypt_directory(
                        &gmk2,
                        &gid,
                        1,
                        2,
                        2,
                        &owner_sk.public_key(),
                        &dir,
                    )
                    .unwrap(),
                    additional_device_pubkeys: BTreeSet::new(),
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            state.apply_entry(revoke, None).unwrap();

            let mut store = ClientStore::open(root.clone()).unwrap();
            let mut rec = PenClientRecord::new_active(
                gid,
                state.genesis_hash(),
                "wake-dispatch-pen".to_owned(),
                "hogman.example".to_owned(),
                waker_sk.public_key(),
                owner_sk.public_key(),
                rec_bundle.pk_recovery,
                1,
                1,
                2,
                2,
                state.head_hash(),
                Url::parse("https://registry.example").unwrap(),
                vec![],
                None,
            );
            rec.record_verified_authority_head(&state);
            let base_rec = rec.clone();
            store.upsert_pen(rec).unwrap();
            store.save_pen_authority_log(&state).unwrap();

            Self {
                root,
                gid,
                waker_sk,
                bot_sks,
                revoked_bot_sk,
                base_rec,
            }
        }

        fn set_pen_status(&self, status: PenLifecycleStatus) {
            let mut store = ClientStore::open(self.root.clone()).unwrap();
            let _ = store.remove_pen(&self.gid).unwrap();
            let mut rec = self.base_rec.clone();
            rec.status = status;
            store.upsert_pen(rec).unwrap();
        }

        fn seed_trusted_manual(
            &self,
            bot_pk: &Ed25519PublicKey,
            min_interval_secs: u32,
            max_per_day: u32,
            now: i64,
            expires_at_unix: Option<i64>,
        ) {
            set_local_manual_wake_atomic(
                &self.root,
                &self.gid,
                bot_pk,
                LocalManualWakeInput {
                    secrets: WakeHookSecrets {
                        target_url: "https://hooks.dispatch-test.example/v1/trigger".to_owned(),
                        authorization: Some("Bearer wake-test-canary-token-04".to_owned()),
                        accept: None,
                        static_body: br#"{"wake":"ping"}"#.to_vec(),
                    },
                    min_interval_secs,
                    max_per_day,
                    expires_at_unix,
                },
                now,
            )
            .unwrap();
        }

        fn mutate_binding(
            &self,
            bot_pk: &Ed25519PublicKey,
            f: impl FnOnce(&mut crate::state::WakeBindingRecord),
        ) {
            let mut file = load_pen_wakes_readonly(&self.root, &self.gid).unwrap();
            f(file.bindings.get_mut(&bot_pk.to_hex()).unwrap());
            let bytes = serde_json::to_vec_pretty(&file).unwrap();
            let path = pen_wakes_file_path(&self.root, &self.gid);
            std::fs::write(&path, bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    }

    async fn wait_until_idle(dispatcher: &WakeDispatcher) {
        for _ in 0..80 {
            let (q, inflight, _) = dispatcher.debug_counts();
            if q == 0 && inflight == 0 {
                tokio::task::yield_now().await;
                let (q2, inflight2, _) = dispatcher.debug_counts();
                if q2 == 0 && inflight2 == 0 {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn wake_dispatcher_zero_network_calls_across_every_non_dispatchable_state_6105() {
        let now = 1_760_000_000i64;
        let fx = DispatchFixture::new("zero-6105", 1, now);
        let bot_sk = &fx.bot_sks[0];
        let bot_pk = bot_sk.public_key();
        let rev_pk = fx.revoked_bot_sk.public_key();
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(now));
        let clock_fn = {
            let c = Arc::clone(&clock);
            Arc::new(move || c.load(Ordering::SeqCst))
        };

        let mock = CountingMockExecutor::new(WakeHttpOutcome::HttpStatus {
            status: 200,
            retry_after_secs: None,
            latency_ms: 3,
        });
        let dispatcher = WakeDispatcher::new_for_test(
            fx.root.clone(),
            Arc::new(ValidatedAuthorityCache::new()),
            DaemonEventBus::new(),
            Arc::clone(&mock) as Arc<dyn WakeHttpExecutor>,
            CancellationToken::new(),
            MAX_WAKE_CONCURRENT_TASKS,
            MAX_WAKE_QUEUE_ENTRIES,
            MAX_WAKE_TIMERS,
            0,
            Duration::from_secs(30),
            clock_fn,
        );

        // 1. Rejected upload (empty slice) -> 0 calls.
        dispatcher.notify(fx.gid, &[]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0);

        // 2. NotFound -> 0 calls.
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0);

        // 3. PendingConsent -> 0 calls.
        let mut cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id: fx.gid,
            bot_device_pubkey: bot_pk,
            waker_device_pubkey: fx.waker_sk.public_key(),
            config_seq: 1,
            action: WakeAction::Upsert(WakeUpsertConfig {
                target_url: "https://hooks.dispatch-test.example/v1/trigger".to_owned(),
                authorization: None,
                accept: None,
                static_body: br#"{}"#.to_vec(),
                min_interval_secs: 60,
                max_per_day: 2,
                expires_at_unix: Some(now + 3600),
            }),
            sig: Ed25519Signature([0u8; 64]),
        };
        cfg.sign(bot_sk).unwrap();
        ingest_signed_wake_config_atomic(
            &fx.root,
            &fx.gid,
            *bot_pk.as_bytes(),
            [1u8; POBOX_ID_LEN],
            now,
            now,
            &cfg,
        )
        .unwrap();
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0, "PendingConsent must make 0 calls");

        trust_wake_binding_atomic(
            &fx.root,
            &fx.gid,
            &bot_pk,
            "hooks.dispatch-test.example",
            Some(60),
            Some(2),
            now,
        )
        .unwrap();

        // 4. ReconsentRequired, PausedCircuitBreaker, Cleared -> 0 calls.
        for blocked in [
            WakeBindingState::ReconsentRequired,
            WakeBindingState::PausedCircuitBreaker,
            WakeBindingState::Cleared,
        ] {
            fx.mutate_binding(&bot_pk, |r| {
                r.state = blocked;
                if blocked == WakeBindingState::Cleared {
                    r.secrets = None;
                }
            });
            dispatcher.notify(fx.gid, &[bot_pk]);
            wait_until_idle(&dispatcher).await;
            assert_eq!(mock.count(), 0, "{blocked:?} must make 0 calls");
            fx.mutate_binding(&bot_pk, |r| {
                r.state = WakeBindingState::Trusted;
                r.pinned_url_host = Some("hooks.dispatch-test.example".to_owned());
                r.current_url_host = Some("hooks.dispatch-test.example".to_owned());
                r.secrets = Some(WakeHookSecrets {
                    target_url: "https://hooks.dispatch-test.example/v1/trigger".to_owned(),
                    authorization: Some("Bearer wake-test-canary-token-04".to_owned()),
                    accept: None,
                    static_body: br#"{"wake":"ping"}"#.to_vec(),
                });
                r.expires_at_unix = Some(now + 3600);
            });
        }

        // 5. Expired -> 0 calls.
        clock.store(now + 3600, Ordering::SeqCst);
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0, "Expired must make 0 calls");
        clock.store(now, Ordering::SeqCst);

        // 6. HalfOpenProbe in-flight & consumed -> 0 calls.
        fx.mutate_binding(&bot_pk, |r| {
            r.state = WakeBindingState::HalfOpenProbe;
            r.half_open_in_flight = true;
            r.half_open_consumed = false;
        });
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0, "HalfOpenBusy must make 0 calls");

        fx.mutate_binding(&bot_pk, |r| {
            r.state = WakeBindingState::HalfOpenProbe;
            r.half_open_in_flight = false;
            r.half_open_consumed = true;
        });
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0, "HalfOpenConsumed must make 0 calls");

        // Restore Trusted.
        fx.mutate_binding(&bot_pk, |r| {
            r.state = WakeBindingState::Trusted;
            r.half_open_in_flight = false;
            r.half_open_consumed = false;
        });

        // 7. Pen Frozen / Quarantined / PendingDelete -> 0 calls.
        for status in [
            PenLifecycleStatus::Frozen { equiv_seq: 9 },
            PenLifecycleStatus::Quarantined {
                reason: "revoked".to_owned(),
                revoked_at_seq: Some(9),
                webview_cache_purged: true,
            },
            PenLifecycleStatus::PendingDelete {
                delete_seq: 9,
                requested_at_unix: now as u64,
                delete_at_unix: Some(now + 86_400),
            },
        ] {
            fx.set_pen_status(status);
            dispatcher.notify(fx.gid, &[bot_pk]);
            wait_until_idle(&dispatcher).await;
            assert_eq!(mock.count(), 0, "inactive pen must make 0 calls");
        }
        fx.set_pen_status(PenLifecycleStatus::Active);

        // 8. BotNotActive -> 0 calls.
        fx.seed_trusted_manual(&rev_pk, 60, 10, now, Some(now + 3600));
        dispatcher.notify(fx.gid, &[rev_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0, "BotNotActive must make 0 calls");

        // 9. DailyCapReached -> 0 calls.
        fx.mutate_binding(&bot_pk, |r| {
            r.daily_utc_day = now.div_euclid(86_400);
            r.daily_count = 2;
        });
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0, "DailyCapReached must make 0 calls");

        // 10. PinnedHostMismatch -> 0 calls.
        fx.mutate_binding(&bot_pk, |r| {
            r.daily_count = 0;
            r.secrets.as_mut().unwrap().target_url =
                "https://hooks.evil-mismatch.example/v1/trigger".to_owned();
        });
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 0, "PinnedHostMismatch must make 0 calls");
        fx.mutate_binding(&bot_pk, |r| {
            r.secrets.as_mut().unwrap().target_url =
                "https://hooks.dispatch-test.example/v1/trigger".to_owned();
        });

        // 11. Positive proof: Trusted -> exactly 1 call.
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 1, "Trusted must make 1 call");

        // 12. Positive proof: single-shot HalfOpenProbe -> exactly 1 call (2 total).
        fx.mutate_binding(&bot_pk, |r| {
            r.state = WakeBindingState::HalfOpenProbe;
            r.half_open_in_flight = false;
            r.half_open_consumed = false;
            r.next_allowed_at_unix = 0;
        });
        dispatcher.notify(fx.gid, &[bot_pk]);
        wait_until_idle(&dispatcher).await;
        assert_eq!(mock.count(), 2, "HalfOpenProbe must fire once");
        let after = load_pen_wakes_readonly(&fx.root, &fx.gid).unwrap();
        assert_eq!(
            after.bindings[&bot_pk.to_hex()].state,
            WakeBindingState::Trusted
        );

        dispatcher.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn wake_dispatcher_coalesces_burst_to_one_immediate_and_at_most_one_trailing() {
        let base_unix = 1_760_000_000i64;
        let start_instant = tokio::time::Instant::now();
        let now_fn = Arc::new(move || {
            base_unix + tokio::time::Instant::now().duration_since(start_instant).as_secs() as i64
        });

        let fx = DispatchFixture::new("coalesce", 1, base_unix);
        let bot_pk = fx.bot_sks[0].public_key();
        fx.seed_trusted_manual(&bot_pk, 60, 100, base_unix, Some(base_unix + 86_400));

        let mock = CountingMockExecutor::new(WakeHttpOutcome::HttpStatus {
            status: 200,
            retry_after_secs: None,
            latency_ms: 2,
        });
        let dispatcher = WakeDispatcher::new_for_test(
            fx.root.clone(),
            Arc::new(ValidatedAuthorityCache::new()),
            DaemonEventBus::new(),
            Arc::clone(&mock) as Arc<dyn WakeHttpExecutor>,
            CancellationToken::new(),
            MAX_WAKE_CONCURRENT_TASKS,
            MAX_WAKE_QUEUE_ENTRIES,
            MAX_WAKE_TIMERS,
            0,
            Duration::from_secs(30),
            now_fn,
        );

        // Send #1: fires immediately (1 call).
        dispatcher.notify(fx.gid, &[bot_pk]);
        for _ in 0..40 {
            if mock.count() == 1 && dispatcher.debug_counts().1 == 0 {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(mock.count(), 1);

        // Sends #2..#5 during the 60s cooldown burst -> 0 immediate calls, 1 trailing timer armed.
        for _ in 0..4 {
            dispatcher.notify(fx.gid, &[bot_pk]);
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        assert_eq!(mock.count(), 1, "burst inside cooldown must not fire extra immediate wakes");
        assert_eq!(dispatcher.debug_counts().2, 1, "exactly 1 trailing timer must be armed");

        // Advance past the 60s cooldown -> exactly 1 trailing wake fires (total = 2, never 5).
        tokio::time::advance(Duration::from_secs(60)).await;
        for _ in 0..40 {
            if mock.count() == 2 {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(mock.count(), 2, "burst of 5 sends must fire 1 immediate + 1 trailing");

        // Advancing another 120s must NOT trigger any phantom wake.
        tokio::time::advance(Duration::from_secs(120)).await;
        tokio::task::yield_now().await;
        assert_eq!(mock.count(), 2);

        dispatcher.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn wake_dispatcher_transient_retry_matrix_and_disk_reverification() {
        let base_unix = 1_760_000_000i64;
        let start_instant = tokio::time::Instant::now();
        let now_fn = Arc::new(move || {
            base_unix + tokio::time::Instant::now().duration_since(start_instant).as_secs() as i64
        });

        let fx = DispatchFixture::new("retry-matrix", 4, base_unix);
        let bot_5xx = fx.bot_sks[0].public_key();
        let bot_no_retry = fx.bot_sks[1].public_key();
        let bot_half_open = fx.bot_sks[2].public_key();
        let bot_reverify = fx.bot_sks[3].public_key();

        for pk in [&bot_5xx, &bot_no_retry, &bot_half_open, &bot_reverify] {
            fx.seed_trusted_manual(pk, 60, 100, base_unix, Some(base_unix + 86_400));
        }

        let bus = DaemonEventBus::new();
        let mut bus_rx = bus.subscribe();
        let mock = CountingMockExecutor::new(WakeHttpOutcome::HttpStatus {
            status: 503,
            retry_after_secs: None,
            latency_ms: 4,
        });
        let dispatcher = WakeDispatcher::new_for_test(
            fx.root.clone(),
            Arc::new(ValidatedAuthorityCache::new()),
            bus.clone(),
            Arc::clone(&mock) as Arc<dyn WakeHttpExecutor>,
            CancellationToken::new(),
            MAX_WAKE_CONCURRENT_TASKS,
            MAX_WAKE_QUEUE_ENTRIES,
            MAX_WAKE_TIMERS,
            0,
            Duration::from_secs(30),
            now_fn,
        );

        // 1. 5xx on Trusted -> 1 initial + 1 retry after 30s (NEVER 3 calls even if retry returns 503!).
        dispatcher.notify(fx.gid, &[bot_5xx]);
        for _ in 0..40 {
            if mock.count() == 1 && dispatcher.debug_counts().2 == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(mock.count(), 1);
        assert_eq!(dispatcher.debug_counts().2, 1);

        tokio::time::advance(Duration::from_secs(31)).await;
        for _ in 0..40 {
            if mock.count() == 2 && dispatcher.debug_counts().1 == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(mock.count(), 2, "5xx on Trusted must execute exactly 1 retry");
        assert_eq!(
            dispatcher.debug_counts().2,
            0,
            "second 5xx on TransientRetry must NOT arm another retry timer"
        );

        // 2. 4xx (403), 429, and DnsBlocked -> 0 retries each!
        mock.push_outcomes([
            WakeHttpOutcome::HttpStatus {
                status: 403,
                retry_after_secs: None,
                latency_ms: 2,
            },
            WakeHttpOutcome::HttpStatus {
                status: 429,
                retry_after_secs: Some(120),
                latency_ms: 2,
            },
            WakeHttpOutcome::Error {
                class: WakeErrorClass::DnsBlocked,
                latency_ms: 2,
            },
        ]);
        for expected_calls in [3usize, 4, 5] {
            fx.mutate_binding(&bot_no_retry, |r| r.next_allowed_at_unix = 0);
            dispatcher.notify(fx.gid, &[bot_no_retry]);
            for _ in 0..40 {
                if mock.count() == expected_calls && dispatcher.debug_counts().1 == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(mock.count(), expected_calls);
            assert_eq!(
                dispatcher.debug_counts().2,
                0,
                "4xx / 429 / DnsBlocked must arm 0 retry timers"
            );
        }

        // 3. HalfOpenProbe returning 503 -> 0 retries + immediate PausedCircuitBreaker + host-only event!
        fx.mutate_binding(&bot_half_open, |r| {
            r.state = WakeBindingState::HalfOpenProbe;
            r.half_open_in_flight = false;
            r.half_open_consumed = false;
            r.next_allowed_at_unix = 0;
        });
        mock.set_default(WakeHttpOutcome::HttpStatus {
            status: 503,
            retry_after_secs: None,
            latency_ms: 4,
        });
        dispatcher.notify(fx.gid, &[bot_half_open]);
        for _ in 0..40 {
            if mock.count() == 6 && dispatcher.debug_counts().1 == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(mock.count(), 6);
        assert_eq!(dispatcher.debug_counts().2, 0, "HalfOpenProbe must arm 0 retry timers");
        let ev = bus_rx.try_recv().expect("expected WakeCircuitBreakerTripped event");
        assert!(!ev.is_api_visible());
        assert!(matches!(
            ev,
            DaemonEvent::WakeCircuitBreakerTripped {
                ref bot_peer_id,
                ref reason,
                ..
            } if bot_peer_id == &bot_half_open.to_hex() && reason == "half_open_probe_failed"
        ));

        // 4. Retry re-verification: 503 arms retry timer, then binding is cleared before 30s ->
        //    retry makes ZERO network call!
        mock.set_default(WakeHttpOutcome::Error {
            class: WakeErrorClass::ConnectTimeout,
            latency_ms: 5000,
        });
        dispatcher.notify(fx.gid, &[bot_reverify]);
        for _ in 0..40 {
            if mock.count() == 7 && dispatcher.debug_counts().2 == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(mock.count(), 7);
        assert_eq!(dispatcher.debug_counts().2, 1);

        // Clear binding before 30s retry fires!
        crate::state::remove_wake_binding_atomic(&fx.root, &fx.gid, &bot_reverify, base_unix + 50)
            .unwrap();
        tokio::time::advance(Duration::from_secs(35)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            mock.count(),
            7,
            "TransientRetry must re-verify disk state and make 0 calls after binding removal"
        );

        dispatcher.shutdown().await;
    }

    #[tokio::test]
    async fn wake_dispatcher_breaker_trip_concurrency_queue_cancel_pen_and_shutdown() {
        let now = 1_760_000_000i64;
        let fx = DispatchFixture::new("bounds", 6, now);
        for sk in &fx.bot_sks {
            fx.seed_trusted_manual(&sk.public_key(), 30, 100, now, Some(now + 86_400));
        }

        // Part A: Bounded concurrency (max 2 across 6 bots).
        struct ConcurrencyMeasuringExecutor {
            active: AtomicUsize,
            peak: AtomicUsize,
            completed: AtomicUsize,
            release: Arc<Notify>,
            entered_two: Arc<Barrier>,
            gated: std::sync::atomic::AtomicBool,
        }
        impl WakeHttpExecutor for ConcurrencyMeasuringExecutor {
            fn execute_wake<'a>(
                &'a self,
                _pen_slug: &'a str,
                _bot_device_pubkey: &'a Ed25519PublicKey,
                _secrets: &'a WakeHookSecrets,
            ) -> WakeHttpBoxFuture<'a> {
                Box::pin(async move {
                    let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                    self.peak.fetch_max(cur, Ordering::SeqCst);
                    if self.gated.load(Ordering::SeqCst) {
                        self.entered_two.wait().await;
                        self.release.notified().await;
                    }
                    self.active.fetch_sub(1, Ordering::SeqCst);
                    self.completed.fetch_add(1, Ordering::SeqCst);
                    WakeHttpOutcome::HttpStatus {
                        status: 200,
                        retry_after_secs: None,
                        latency_ms: 1,
                    }
                })
            }
        }

        let exec = Arc::new(ConcurrencyMeasuringExecutor {
            active: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            completed: AtomicUsize::new(0),
            release: Arc::new(Notify::new()),
            entered_two: Arc::new(Barrier::new(3)),
            gated: std::sync::atomic::AtomicBool::new(true),
        });
        let dispatcher = WakeDispatcher::new_for_test(
            fx.root.clone(),
            Arc::new(ValidatedAuthorityCache::new()),
            DaemonEventBus::new(),
            Arc::clone(&exec) as Arc<dyn WakeHttpExecutor>,
            CancellationToken::new(),
            2,
            64,
            64,
            0,
            Duration::from_secs(30),
            Arc::new(move || now),
        );
        let pks: Vec<Ed25519PublicKey> = fx.bot_sks.iter().map(|s| s.public_key()).collect();
        dispatcher.notify(fx.gid, &pks);
        tokio::time::timeout(Duration::from_secs(3), exec.entered_two.wait())
            .await
            .expect("2 workers should enter concurrently");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(exec.peak.load(Ordering::SeqCst), 2, "must never exceed max_concurrent_tasks=2");
        exec.gated.store(false, Ordering::SeqCst);
        exec.release.notify_waiters();
        wait_until_idle(&dispatcher).await;
        assert_eq!(exec.completed.load(Ordering::SeqCst), 6);
        assert!(exec.peak.load(Ordering::SeqCst) <= 2);

        // Part B: 3 consecutive 401s trip circuit breaker and emit WakeCircuitBreakerTripped.
        let bus = DaemonEventBus::new();
        let mut bus_rx = bus.subscribe();
        let mock_401 = CountingMockExecutor::new(WakeHttpOutcome::HttpStatus {
            status: 401,
            retry_after_secs: None,
            latency_ms: 2,
        });
        let breaker_disp = WakeDispatcher::new_for_test(
            fx.root.clone(),
            Arc::new(ValidatedAuthorityCache::new()),
            bus.clone(),
            Arc::clone(&mock_401) as Arc<dyn WakeHttpExecutor>,
            CancellationToken::new(),
            4,
            64,
            64,
            0,
            Duration::from_secs(30),
            Arc::new(move || now),
        );
        let target_bot = pks[0];
        for i in 1..=3 {
            fx.mutate_binding(&target_bot, |r| r.next_allowed_at_unix = 0);
            breaker_disp.notify(fx.gid, &[target_bot]);
            wait_until_idle(&breaker_disp).await;
            assert_eq!(mock_401.count(), i);
        }
        let trip_ev = bus_rx.try_recv().expect("expected WakeCircuitBreakerTripped");
        assert!(!trip_ev.is_api_visible());
        assert!(matches!(
            trip_ev,
            DaemonEvent::WakeCircuitBreakerTripped {
                ref bot_peer_id,
                ref reason,
                ..
            } if bot_peer_id == &target_bot.to_hex() && reason == "consecutive_4xx"
        ));
        // Further notifies after trip -> 0 HTTP calls.
        fx.mutate_binding(&target_bot, |r| r.next_allowed_at_unix = 0);
        breaker_disp.notify(fx.gid, &[target_bot]);
        wait_until_idle(&breaker_disp).await;
        assert_eq!(mock_401.count(), 3);

        // Part C: cancel_pen clears queued/timers for target pen, and shutdown drops Arc cleanly (no cycle).
        let weak_inner = Arc::downgrade(&breaker_disp.inner);
        fx.mutate_binding(&pks[1], |r| r.next_allowed_at_unix = now + 300);
        breaker_disp.notify(fx.gid, &[pks[1]]);
        wait_until_idle(&breaker_disp).await;
        assert_eq!(breaker_disp.debug_counts().2, 1, "trailing timer should be armed");
        breaker_disp.cancel_pen(&fx.gid);
        assert_eq!(breaker_disp.debug_counts().2, 0, "cancel_pen must abort pen timers");

        breaker_disp.shutdown().await;
        drop(breaker_disp);
        for _ in 0..40 {
            if weak_inner.upgrade().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            weak_inner.upgrade().is_none(),
            "WakeDispatcherInner must drop cleanly with zero Arc cycles"
        );
        dispatcher.shutdown().await;

        // Part D: Bounded queue cap (max_queue_entries = 2) + bounded shutdown drain on hung worker.
        struct HungExecutor {
            started: Arc<Notify>,
        }
        impl WakeHttpExecutor for HungExecutor {
            fn execute_wake<'a>(
                &'a self,
                _pen_slug: &'a str,
                _bot_device_pubkey: &'a Ed25519PublicKey,
                _secrets: &'a WakeHookSecrets,
            ) -> WakeHttpBoxFuture<'a> {
                self.started.notify_one();
                Box::pin(std::future::pending())
            }
        }
        for pk in &pks {
            fx.seed_trusted_manual(pk, 30, 100, now, Some(now + 86_400));
        }
        let hung_started = Arc::new(Notify::new());
        let hung_disp = WakeDispatcher::new_for_test(
            fx.root.clone(),
            Arc::new(ValidatedAuthorityCache::new()),
            DaemonEventBus::new(),
            Arc::new(HungExecutor {
                started: Arc::clone(&hung_started),
            }),
            CancellationToken::new(),
            1,
            2,
            2,
            0,
            Duration::from_secs(30),
            Arc::new(move || now),
        );
        // Enqueue 1 to occupy the single worker slot, wait until it enters execute_wake.
        hung_disp.notify(fx.gid, &[pks[0]]);
        tokio::time::timeout(Duration::from_secs(2), hung_started.notified())
            .await
            .expect("hung worker should start");
        // Enqueue 5 more bots while worker is occupied -> queue caps cleanly at max_queue_entries=2.
        hung_disp.notify(fx.gid, &pks[1..]);
        let (queued_len, inflight_len, _) = hung_disp.debug_counts();
        assert_eq!(inflight_len, 1);
        assert!(
            queued_len <= 2,
            "wake queue must never exceed max_queue_entries=2, got {queued_len}"
        );
        // shutdown().await must finish promptly because pen_cancel cancels the hung select!
        let weak_hung = Arc::downgrade(&hung_disp.inner);
        tokio::time::timeout(Duration::from_secs(2), hung_disp.shutdown())
            .await
            .expect("shutdown() must cancel hung HTTP worker promptly");
        drop(hung_disp);
        for _ in 0..40 {
            if weak_hung.upgrade().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(weak_hung.upgrade().is_none());
    }
}
