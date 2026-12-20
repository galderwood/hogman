//! Live Timed Door controller (`LiveDoorController`) backing `hogman vt100`.
//!
//! Wraps [`crate::ops::door::DoorSession`] inside a single owned background task with:
//! - A 20s monotonic signed heartbeat task (`session.heartbeat_handle().tick()`).
//! - A [`DOOR_POLL_INTERVAL`] (1.5s) knock poll loop emitting [`DoorEvent`] updates to the UI.
//! - Explicit FIFO pending-SAS queueing when multiple knocks arrive concurrently.
//! - `I-135` R2-1 belt-and-braces [`DOOR_POST_APPROVE_CLOSE_DELAY`] (3s, cancelable on `/close`,
//!   `Ctrl-C`, or `/quit`) before calling `session.close().await` when approving the lifetime-cap
//!   knock so joiners polling every 1.2s reliably read their terminal result.
//! - Guaranteed `session.close().await` completion on `/close`, `Ctrl-C`, and `/quit`.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::bail;
use hogman_dag::{
    DOOR_HEARTBEAT_INTERVAL_SECS, DOOR_MAX_LIFETIME_KNOCKS, DoorOpenerKind,
    format_device_name_for_render,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::ops::door::{
    DOOR_POLL_INTERVAL, DOOR_POST_APPROVE_CLOSE_DELAY, DoorEvent as SessionDoorEvent, DoorSession,
    PendingKnockKind, ResolveKnockOutcome, VerifiedDoorKnock,
};
use crate::ops::resolve_pen;
use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, LocalFileKeychain};

use super::app::{DoorController, DoorEvent, DoorFuture};
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{ActiveDoorView, LogLevel, PendingDoorKnockView};

#[derive(Debug)]
enum DoorWorkerCmd {
    ResolveKnock {
        knock_id: String,
        approved: bool,
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
    Close {
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
}

#[derive(Debug)]
struct ActiveDoorHandle {
    cmd_tx: mpsc::Sender<DoorWorkerCmd>,
    cancel_tx: watch::Sender<bool>,
    join: JoinHandle<()>,
}

/// Live [`DoorController`] implementation backed by [`crate::ops::door::DoorSession`].
#[derive(Debug)]
pub struct LiveDoorController {
    state_dir: PathBuf,
    allow_insecure_http: bool,
    event_tx: mpsc::UnboundedSender<DoorEvent>,
    event_rx: mpsc::UnboundedReceiver<DoorEvent>,
    active: Option<ActiveDoorHandle>,
    closed_emitted: bool,
}

impl LiveDoorController {
    /// Creates a new [`LiveDoorController`] scoped to `state_dir`.
    pub fn new(state_dir: PathBuf, allow_insecure_http: bool) -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        Self {
            state_dir,
            allow_insecure_http,
            event_tx,
            event_rx,
            active: None,
            closed_emitted: false,
        }
    }

    async fn stop_active(&mut self, report_error: bool) -> anyhow::Result<()> {
        let Some(handle) = self.active.take() else {
            return Ok(());
        };
        let _ = handle.cancel_tx.send(true);
        let (reply_tx, reply_rx) = oneshot::channel();
        let send_ok = handle
            .cmd_tx
            .send(DoorWorkerCmd::Close { reply: reply_tx })
            .await
            .is_ok();
        let close_res = if send_ok {
            reply_rx.await.unwrap_or(Ok(()))
        } else {
            Ok(())
        };
        let _ = handle.join.await;
        if report_error { close_res } else { Ok(()) }
    }
}

impl DoorController for LiveDoorController {
    fn open<'a>(
        &'a mut self,
        pen_slug: &'a str,
        max_duration_secs: Option<u64>,
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>> {
        let pen_slug = pen_slug.to_owned();
        Box::pin(async move {
            // Reap any previously finished worker before opening a new door.
            if self.active.as_ref().is_some_and(|a| a.join.is_finished()) {
                let _ = self.stop_active(false).await;
            }
            if self.active.is_some() {
                bail!("A Timed Door is already open; run /close first.");
            }

            let mut store = ClientStore::open(self.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(self.state_dir.join("keys"))?;
            let rec = resolve_pen(&store, &pen_slug)?.clone();
            let client = RegistryClient::for_state_dir(
                store.root_dir(),
                rec.registry_url.clone(),
                self.allow_insecure_http,
            )?;

            let session =
                DoorSession::open(&mut store, &keychain, client, rec, max_duration_secs).await?;
            let initial_view = build_active_door_view(&session, None);

            let (cmd_tx, cmd_rx) = mpsc::channel::<DoorWorkerCmd>(16);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let event_tx = self.event_tx.clone();
            let _ = event_tx.send(DoorEvent::Opened(initial_view.clone()));

            let join = tokio::spawn(run_door_worker(
                session,
                store,
                keychain,
                initial_view.clone(),
                cmd_rx,
                cancel_rx,
                event_tx,
            ));

            self.closed_emitted = false;
            self.active = Some(ActiveDoorHandle {
                cmd_tx,
                cancel_tx,
                join,
            });
            Ok(initial_view)
        })
    }

    fn close<'a>(&'a mut self) -> DoorFuture<'a, anyhow::Result<()>> {
        Box::pin(async move { self.stop_active(true).await })
    }

    fn resolve_knock<'a>(
        &'a mut self,
        knock_id: &'a str,
        approved: bool,
    ) -> DoorFuture<'a, anyhow::Result<()>> {
        let knock_id = knock_id.to_owned();
        Box::pin(async move {
            let Some(ref handle) = self.active else {
                bail!("No active Timed Door is open.");
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            if handle
                .cmd_tx
                .send(DoorWorkerCmd::ResolveKnock {
                    knock_id,
                    approved,
                    reply: reply_tx,
                })
                .await
                .is_err()
            {
                bail!("The active Timed Door has already closed.");
            }
            reply_rx
                .await
                .map_err(|_| anyhow::anyhow!("The active Timed Door closed before replying."))?
        })
    }

    fn poll_event(&mut self) -> Option<DoorEvent> {
        match self.event_rx.try_recv() {
            Ok(ev) => {
                if matches!(ev, DoorEvent::Closed(_)) {
                    self.closed_emitted = true;
                    if self.active.as_ref().is_some_and(|a| a.join.is_finished()) {
                        self.active = None;
                    }
                }
                Some(ev)
            }
            Err(mpsc::error::TryRecvError::Empty) => {
                if !self.closed_emitted
                    && self.active.as_ref().is_some_and(|a| a.join.is_finished())
                {
                    self.closed_emitted = true;
                    self.active = None;
                    Some(DoorEvent::Closed(
                        "door worker stopped unexpectedly".to_owned(),
                    ))
                } else {
                    None
                }
            }
            Err(mpsc::error::TryRecvError::Disconnected) => {
                if self.active.is_some() && !self.closed_emitted {
                    self.closed_emitted = true;
                    self.active = None;
                    Some(DoorEvent::Closed(
                        "door worker stopped unexpectedly".to_owned(),
                    ))
                } else {
                    None
                }
            }
        }
    }

    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, Option<anyhow::Result<()>>> {
        Box::pin(async move {
            self.active.as_ref()?;
            if self.closed_emitted && self.active.as_ref().is_some_and(|a| a.join.is_finished()) {
                let _ = self.stop_active(false).await;
                return None;
            }
            Some(self.stop_active(true).await)
        })
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_expires_label(hard_expires_at_unix: Option<i64>) -> String {
    let Some(expires_at) = hard_expires_at_unix else {
        return "no timeout".to_owned();
    };
    let remaining = expires_at.saturating_sub(unix_now_secs());
    if remaining <= 0 {
        return "expiring".to_owned();
    }
    let hours = remaining / 3600;
    let mins = (remaining % 3600) / 60;
    let secs = remaining % 60;
    if hours > 0 {
        format!("{hours}h{mins}m left")
    } else if mins > 0 {
        format!("{mins}m{secs:02}s left")
    } else {
        format!("{secs}s left")
    }
}

fn build_active_door_view(
    session: &DoorSession,
    pending_sas: Option<PendingDoorKnockView>,
) -> ActiveDoorView {
    let role_label = match session.opener_kind() {
        DoorOpenerKind::Owner => "owner",
        DoorOpenerKind::Member => "member",
    };
    let max_knocks = session.max_knocks().min(DOOR_MAX_LIFETIME_KNOCKS);
    ActiveDoorView {
        window_id_hex: hex::encode(session.window_id()),
        pen_slug: session.pen_slug().to_owned(),
        door_code: session.door_code().to_owned(),
        role_label: role_label.to_owned(),
        expires_label: format_expires_label(session.hard_expires_at_unix()),
        knocks_count: session.pinned_knocks_count() as u64,
        max_knocks: u64::from(max_knocks),
        pending_sas,
    }
}

fn build_pending_sas_view(verified: &VerifiedDoorKnock) -> PendingDoorKnockView {
    let (warning, is_owner_own_device) = match verified.kind {
        PendingKnockKind::OwnerOwnDevice => (
            Some(
                "WARNING: claiming to be YOUR device (same handle). Verify SAS outside Hogman."
                    .to_owned(),
            ),
            true,
        ),
        PendingKnockKind::OwnerNewMember => (
            Some("Verify SAS outside Hogman before approving new member.".to_owned()),
            false,
        ),
        PendingKnockKind::MemberOwnDevice => (
            Some("Verify SAS outside Hogman. Pen owner will approve next.".to_owned()),
            false,
        ),
    };
    let safe_dev = sanitize_single_line(&format_device_name_for_render(
        &verified.device_name,
        &verified.pk_joiner,
    ));
    PendingDoorKnockView {
        knock_id: verified.knock_id_hex.clone(),
        handle: sanitize_single_line(&verified.raw_handle),
        device_name: safe_dev,
        sas_code: verified.sas_formatted.clone(),
        warning,
        is_owner_own_device,
    }
}

async fn wait_for_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl).await,
        None => std::future::pending::<()>().await,
    }
}

async fn wait_for_cancel(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow_and_update() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            return;
        }
    }
}

struct WorkerState {
    session: DoorSession,
    store: ClientStore,
    keychain: LocalFileKeychain,
    view: ActiveDoorView,
    verified_knocks: HashMap<String, VerifiedDoorKnock>,
    pending_queue: VecDeque<String>,
    pending_cap_close_reason: Option<&'static str>,
    last_approved_at: Option<Instant>,
    event_tx: mpsc::UnboundedSender<DoorEvent>,
}

impl WorkerState {
    fn emit_log(&self, level: LogLevel, msg: impl Into<String>) {
        let _ = self.event_tx.send(DoorEvent::Log(level, msg.into()));
    }

    fn sync_view_and_emit(&mut self) {
        let pending_sas = self
            .pending_queue
            .front()
            .and_then(|id| self.verified_knocks.get(id))
            .map(build_pending_sas_view);
        self.view = build_active_door_view(&self.session, pending_sas);
        let _ = self.event_tx.send(DoorEvent::Updated(self.view.clone()));
    }

    fn handle_session_events(&mut self, events: Vec<SessionDoorEvent>) {
        for event in events {
            match event {
                SessionDoorEvent::KnockIgnored { reason, .. } => {
                    if reason.contains("malformed") {
                        self.emit_log(LogLevel::Warn, sanitize_single_line(&reason));
                    }
                }
                SessionDoorEvent::ChallengeFailed {
                    attempt,
                    max_attempts,
                    error,
                    ..
                } => {
                    self.emit_log(
                        LogLevel::Warn,
                        format!(
                            "Door challenge attempt {attempt}/{max_attempts} failed: {}",
                            sanitize_single_line(&error)
                        ),
                    );
                }
                SessionDoorEvent::KnockAutoRejected { reason, .. } => {
                    self.emit_log(
                        LogLevel::Warn,
                        format!("Knock rejected: {}", sanitize_single_line(&reason)),
                    );
                }
                SessionDoorEvent::KnockReady(verified) => {
                    let safe_handle = sanitize_single_line(&verified.raw_handle);
                    let safe_dev = sanitize_single_line(&format_device_name_for_render(
                        &verified.device_name,
                        &verified.pk_joiner,
                    ));
                    match verified.kind {
                        PendingKnockKind::OwnerOwnDevice => {
                            self.emit_log(
                                LogLevel::Warn,
                                format!(
                                    "WARNING: device claiming to be YOURS ('{safe_dev}') knocked | SAS: {} — verify outside Hogman and type last 3 SAS digits to approve (n/Enter cancels).",
                                    sanitize_single_line(&verified.sas_formatted)
                                ),
                            );
                        }
                        PendingKnockKind::OwnerNewMember => {
                            self.emit_log(
                                LogLevel::Warn,
                                format!(
                                    "NEW member '{safe_handle}' ('{safe_dev}') knocked | SAS: {} — verify outside Hogman and type last 3 SAS digits to approve (n/Enter cancels).",
                                    sanitize_single_line(&verified.sas_formatted)
                                ),
                            );
                        }
                        PendingKnockKind::MemberOwnDevice => {
                            self.emit_log(
                                LogLevel::Warn,
                                format!(
                                    "Your device '{safe_dev}' knocked | SAS: {} — verify outside Hogman and type last 3 SAS digits to vouch (n/Enter cancels).",
                                    sanitize_single_line(&verified.sas_formatted)
                                ),
                            );
                        }
                    }
                    let id = verified.knock_id_hex.clone();
                    self.verified_knocks.insert(id.clone(), *verified);
                    self.pending_queue.push_back(id);
                }
            }
        }
        self.sync_view_and_emit();
    }

    async fn handle_resolve_knock(
        &mut self,
        knock_id: &str,
        approved: bool,
    ) -> anyhow::Result<Option<&'static str>> {
        self.pending_queue.retain(|id| id != knock_id);
        let Some(verified) = self.verified_knocks.remove(knock_id) else {
            self.sync_view_and_emit();
            bail!("Knock is no longer pending (may have expired or closed).");
        };
        let safe_handle = sanitize_single_line(&verified.raw_handle);
        let safe_dev = sanitize_single_line(&format_device_name_for_render(
            &verified.device_name,
            &verified.pk_joiner,
        ));

        let mut close_now = None;
        if !approved {
            let declined_msg = match verified.kind {
                PendingKnockKind::MemberOwnDevice => "declined by member",
                _ => "declined by pen owner",
            };
            let res = self
                .session
                .resolve_reject(&verified.knock_id_hex, declined_msg)
                .await;
            self.sync_view_and_emit();
            res?;
            self.emit_log(
                LogLevel::Warn,
                format!("Rejected knock for '{safe_handle}' ({safe_dev})."),
            );
            return Ok(None);
        }

        let outcome = self
            .session
            .resolve_approve(&mut self.store, &self.keychain, &verified)
            .await;
        match outcome {
            Ok(ResolveKnockOutcome::Approved {
                post_append_warnings,
                ..
            }) => {
                self.last_approved_at = Some(Instant::now());
                for w in &post_append_warnings {
                    self.emit_log(LogLevel::Warn, w.clone());
                }
                if post_append_warnings.is_empty() {
                    self.emit_log(
                        LogLevel::Ok,
                        format!("Approved '{safe_handle}' ({safe_dev})."),
                    );
                } else {
                    self.emit_log(
                        LogLevel::Warn,
                        "Device was approved on Layer-0; run /sync to finish updating local/directory state.",
                    );
                }
            }
            Ok(ResolveKnockOutcome::PendingOwnerApproval { .. }) => {
                self.last_approved_at = Some(Instant::now());
                self.emit_log(
                    LogLevel::Ok,
                    format!(
                        "Sent \"{safe_dev}\" to the pen owner for approval (`hogman approve`)."
                    ),
                );
            }
            Ok(ResolveKnockOutcome::Rejected { reason }) => {
                self.emit_log(LogLevel::Warn, sanitize_single_line(&reason));
            }
            Ok(ResolveKnockOutcome::DoorClosed { reason }) => {
                self.emit_log(
                    LogLevel::Warn,
                    "Door closed or expired before approval completed; please re-run `hogman join`.",
                );
                close_now = Some(reason);
            }
            Ok(ResolveKnockOutcome::CommittedWithError { error }) => {
                self.emit_log(
                    LogLevel::Warn,
                    format!(
                        "Device was approved on Layer-0 ({}); run /sync to finish updating local/directory state.",
                        sanitize_single_line(&error)
                    ),
                );
            }
            Err(err) => {
                self.sync_view_and_emit();
                return Err(err);
            }
        }
        self.sync_view_and_emit();
        Ok(close_now)
    }
}

async fn run_door_worker(
    session: DoorSession,
    store: ClientStore,
    keychain: LocalFileKeychain,
    initial_view: ActiveDoorView,
    mut cmd_rx: mpsc::Receiver<DoorWorkerCmd>,
    mut cancel_rx: watch::Receiver<bool>,
    event_tx: mpsc::UnboundedSender<DoorEvent>,
) {
    let (hb_stop_tx, mut hb_stop_rx) = watch::channel(false);
    let hb_handle = session.heartbeat_handle();
    let hb_event_tx = event_tx.clone();
    let hb_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(DOOR_HEARTBEAT_INTERVAL_SECS));
        interval.tick().await; // skip immediate tick
        loop {
            tokio::select! {
                _ = hb_stop_rx.changed() => break,
                _ = interval.tick() => {
                    match hb_handle.tick().await {
                        Ok(r) if !r.closed => {}
                        Ok(_) => {
                            let _ = hb_event_tx.send(DoorEvent::Log(
                                LogLevel::Warn,
                                "Door closed by registry.".to_owned(),
                            ));
                            break;
                        }
                        Err(err) => {
                            let _ = hb_event_tx.send(DoorEvent::Log(
                                LogLevel::Warn,
                                format!(
                                    "Door heartbeat failed ({}); closing.",
                                    sanitize_single_line(&err.to_string())
                                ),
                            ));
                            break;
                        }
                    }
                }
            }
        }
    });

    let mut worker = WorkerState {
        session,
        store,
        keychain,
        view: initial_view,
        verified_knocks: HashMap::new(),
        pending_queue: VecDeque::new(),
        pending_cap_close_reason: None,
        last_approved_at: None,
        event_tx,
    };

    let mut poll_ticker = tokio::time::interval(DOOR_POLL_INTERVAL);
    poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    poll_ticker.tick().await; // first poll runs after interval

    let mut close_reply: Option<oneshot::Sender<anyhow::Result<()>>> = None;
    let mut user_canceled = false;

    let exit_reason: &'static str = loop {
        // Check if lifetime cap was reached and all pending knocks have been resolved.
        if let Some(reason) = worker.pending_cap_close_reason
            && worker.verified_knocks.is_empty()
        {
            break reason;
        }

        if !worker.session.liveness().is_still_open() {
            break worker.session.liveness().closed_reason();
        }

        let liveness = worker.session.liveness().clone();
        let can_poll = worker.pending_cap_close_reason.is_none();
        tokio::select! {
            _ = wait_for_cancel(&mut cancel_rx) => {
                user_canceled = true;
                break "closed by operator";
            }
            reason = liveness.wait_closed() => {
                break reason;
            }
            _ = wait_for_deadline(liveness.deadline) => {
                break "door duration reached";
            }
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    Some(DoorWorkerCmd::ResolveKnock { knock_id, approved, reply }) => {
                        match worker.handle_resolve_knock(&knock_id, approved).await {
                            Ok(Some(reason)) => {
                                let _ = reply.send(Ok(()));
                                break reason;
                            }
                            Ok(None) => {
                                let _ = reply.send(Ok(()));
                            }
                            Err(err) => {
                                let _ = reply.send(Err(err));
                            }
                        }
                    }
                    Some(DoorWorkerCmd::Close { reply }) => {
                        user_canceled = true;
                        close_reply = Some(reply);
                        break "closed by operator";
                    }
                    None => {
                        user_canceled = true;
                        break "terminal closed";
                    }
                }
            }
            _ = poll_ticker.tick(), if can_poll => {
                match worker
                    .session
                    .poll_knocks(&mut worker.store, &worker.keychain)
                    .await
                {
                    Ok(batch) => {
                        if let Some(ref err) = batch.poll_error {
                            worker.emit_log(
                                LogLevel::Warn,
                                format!("Door poll ended ({}).", sanitize_single_line(err)),
                            );
                        }
                        worker.handle_session_events(batch.events);
                        if let Some(reason) = batch.close_reason {
                            if reason == "door knock lifetime cap reached"
                                && !worker.verified_knocks.is_empty()
                            {
                                worker.pending_cap_close_reason = Some(reason);
                            } else {
                                break reason;
                            }
                        }
                    }
                    Err(err) => {
                        worker.emit_log(
                            LogLevel::Error,
                            format_safe_error("Door poll failed", err),
                        );
                        break "door poll failed";
                    }
                }
            }
        }
    };

    // I-135 R2-1 belt-and-braces: keep door open briefly after approving the 10th/cap knock
    // so joiners polling every 1.2s reliably read their terminal result before close_door runs.
    if !user_canceled
        && exit_reason == "door knock lifetime cap reached"
        && let Some(approved_at) = worker.last_approved_at
    {
        let remaining = DOOR_POST_APPROVE_CLOSE_DELAY.saturating_sub(approved_at.elapsed());
        if !remaining.is_zero() {
            let liveness = worker.session.liveness().clone();
            tokio::select! {
                _ = tokio::time::sleep(remaining) => {}
                _ = wait_for_cancel(&mut cancel_rx) => {}
                _ = liveness.wait_closed() => {}
                maybe_cmd = cmd_rx.recv() => {
                    if let Some(DoorWorkerCmd::Close { reply }) = maybe_cmd {
                        close_reply = Some(reply);
                    }
                }
            }
        }
    }

    let _ = hb_stop_tx.send(true);
    worker.session.mark_closed();
    let _ = hb_task.await;
    let close_res = worker.session.close().await;

    if let Some(reply) = close_reply {
        let _ = reply.send(close_res);
    } else if let Err(err) = close_res {
        worker.emit_log(LogLevel::Warn, format_safe_error("Door close warning", err));
    }
    let _ = worker
        .event_tx
        .send(DoorEvent::Closed(exit_reason.to_owned()));
}
