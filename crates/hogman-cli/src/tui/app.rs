//! TTY guard, panic-safe terminal lifecycle, non-blocking async event loop, conflict-free
//! `lazygit` keymap, OSC 8 + OSC 52 post-flush hooks, and door-session orchestration.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::io::{self, IsTerminal, Write as _};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::bail;
use crossterm::cursor::Show;
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use hogman_dag::HostShareKind;
use hogman_dag::names::ShareLabel;
use hogman_dag::pobox::{DoorKind, POBOX_MAX_DROPS_LIMIT};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::buffer::CellDiffOption;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::cli::CliContext;

use super::commands::{
    ActionReport, CommandContext, ModalConfirmDecision, check_pen_mutable,
    evaluate_modal_confirmation, execute_commit_add_own_forward, execute_commit_join_approval,
    execute_commit_join_backfill, execute_commit_owner_device_add, execute_doctor,
    execute_kick_device, execute_refresh_approvals, execute_send_dm, execute_send_shout,
    execute_share_publish, execute_share_remove, execute_sync_pen,
    format_in_flight_interrupt_warning,
};
use super::osc8::{Osc8Link, build_validated_share_https_url, emit_osc8_links};
use super::osc52::{ClipboardStrategy, copy_to_clipboard};
use super::render::{RenderOutput, render_with_output};
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{
    ActiveDoorView, ComposeField, ComposeMode, DoorPanelRow, DoorTtlPreset, FocusPanel, LogLevel,
    MAX_INPUT_BYTES, ModalInput, ModalInputInsert, ModalState, NewShareField, PenPendingApprovals,
    PendingRequestItem, RightTab, TuiSnapshot, TuiState, load_tui_snapshot,
};
use super::theme::Theme;
use super::tracing_sink::{activate_tui_tracing_sink, deactivate_tui_tracing_sink};

static TUI_PANICKED: AtomicBool = AtomicBool::new(false);

/// Backstop interval for refreshing remote PO Box pending approvals (avoids 3s registry polling).
const APPROVALS_BACKSTOP_INTERVAL: Duration = Duration::from_secs(60);

/// Asynchronous event emitted by a live [`DoorController`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorEvent {
    Opened(ActiveDoorView),
    Updated(ActiveDoorView),
    Log(LogLevel, String),
    Closed(String),
}

/// Boxed `Send` future alias used by [`DoorController`].
pub type DoorFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Operator decision passed to [`DoorController::resolve_knock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorKnockDecision {
    Approve {
        knock_id: String,
        confirm_server: Option<String>,
        confirm_owner_handle: bool,
    },
    Decline {
        knock_id: String,
    },
}

/// Result returned by [`DoorController::resolve_knock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorKnockResolution {
    ApprovedJoin {
        pen_slug: String,
        handle: String,
        device_name: String,
        is_host: bool,
        entry_seq: u64,
        door_closed: bool,
    },
    ForwardedDeviceAdd {
        pen_slug: String,
        device_name: String,
        door_closed: bool,
    },
    Declined,
}

/// Hook interface decoupling the TUI event loop from door controllers.
pub trait DoorController: fmt::Debug + Send {
    /// Opens a Unified PO Box door for `pen_slug` with TTL `ttl_secs` (`1..=7d`) and `max_drops`.
    fn open<'a>(
        &'a mut self,
        pen_slug: &'a str,
        ttl_secs: i64,
        max_drops: u8,
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>>;

    /// Closes the active PO Box door (or an explicit/persisted open door for `pen_slug`).
    fn close<'a>(
        &'a mut self,
        pen_slug: Option<&'a str>,
        explicit_door_id: Option<&'a str>,
    ) -> DoorFuture<'a, anyhow::Result<String>>;

    /// Approves or declines a pending PO Box door knock after mandatory confirmation gates.
    fn resolve_knock<'a>(
        &'a mut self,
        decision: DoorKnockDecision,
    ) -> DoorFuture<'a, anyhow::Result<DoorKnockResolution>>;

    /// Non-blockingly drains the next queued [`DoorEvent`], if available.
    fn poll_event(&mut self) -> Option<DoorEvent>;

    /// Stops any active door poller after the terminal has been restored (`N2`).
    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, Option<anyhow::Result<String>>>;
}

/// Synchronous follow-up action returned by [`handle_key_event_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyAction {
    None,
    Quit,
    RefreshApprovals {
        pen_slug: String,
        auto_handle_recovery: bool,
    },
    CopyToClipboard {
        payload: String,
        label: String,
    },
    OpenDoor {
        pen_slug: String,
        ttl_secs: i64,
        max_drops: u8,
    },
    CloseDoor {
        pen_slug: Option<String>,
        door_id: Option<String>,
        reopen_after: bool,
    },
    ResolveLiveKnock {
        pen_slug: String,
        door_id_hex: String,
        decision: DoorKnockDecision,
    },
    CommitJoinApproval {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        confirm_server: Option<String>,
        confirm_owner_handle: bool,
    },
    CommitAddOwnForward {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
    },
    CommitOwnerDeviceAdd {
        pen_slug: String,
        msg_id_hex: String,
    },
    CommitJoinBackfill {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        confirm_owner_handle: bool,
    },
    KickDevice {
        pen_slug: String,
        device_pubkey_hex: String,
        target_summary: String,
    },
    PublishShare {
        pen_slug: String,
        slug: String,
        target: String,
        display_name: Option<String>,
    },
    RemoveShare {
        pen_slug: String,
        share_slug: String,
    },
    SendDm {
        pen_slug: String,
        recipient: String,
        body: String,
    },
    SendShout {
        pen_slug: String,
        body: String,
        pinned: bool,
    },
    SyncPen {
        pen_slug: String,
    },
    RunDoctor,
}

impl KeyAction {
    /// Returns the human-readable spinner label and optional `in_flight_commit` tag (`N4`) for
    /// foreground async actions.
    fn busy_meta(&self) -> Option<(String, Option<&'static str>)> {
        match self {
            Self::OpenDoor { pen_slug, .. } => Some((
                format!("Opening door for '{}'...", sanitize_single_line(pen_slug)),
                None,
            )),
            Self::CloseDoor { pen_slug, .. } => {
                let suffix = pen_slug
                    .as_deref()
                    .map(|s| format!(" for '{}'", sanitize_single_line(s)))
                    .unwrap_or_default();
                Some((format!("Closing door{suffix}..."), None))
            }
            Self::ResolveLiveKnock { decision, .. } => match decision {
                DoorKnockDecision::Approve { .. } => {
                    Some(("Approving join request...".to_owned(), Some("door approve")))
                }
                DoorKnockDecision::Decline { .. } => {
                    Some(("Declining join request...".to_owned(), None))
                }
            },
            Self::CommitJoinApproval { .. } => {
                Some(("Approving join request...".to_owned(), Some("approve")))
            }
            Self::CommitAddOwnForward { .. } => Some((
                "Forwarding device-add to owner...".to_owned(),
                Some("device-add"),
            )),
            Self::CommitOwnerDeviceAdd { .. } => {
                Some(("Approving device-add...".to_owned(), Some("approve")))
            }
            Self::CommitJoinBackfill { .. } => Some((
                "Backfilling directory entry...".to_owned(),
                Some("directory backfill"),
            )),
            Self::KickDevice { .. } => Some(("Revoking device...".to_owned(), Some("kick"))),
            Self::PublishShare { slug, .. } => Some((
                format!("Publishing share '{}'...", sanitize_single_line(slug)),
                Some("share publish"),
            )),
            Self::RemoveShare { share_slug, .. } => Some((
                format!("Removing share '{}'...", sanitize_single_line(share_slug)),
                Some("share remove"),
            )),
            Self::SendDm { recipient, .. } => Some((
                format!("Sending DM to @{}...", sanitize_single_line(recipient)),
                None,
            )),
            Self::SendShout { pen_slug, .. } => Some((
                format!("Posting shout to #{}...", sanitize_single_line(pen_slug)),
                None,
            )),
            Self::SyncPen { pen_slug } => Some((
                format!("Syncing '{}'...", sanitize_single_line(pen_slug)),
                None,
            )),
            Self::RunDoctor => Some(("Running hogman doctor...".to_owned(), None)),
            Self::None
            | Self::Quit
            | Self::RefreshApprovals { .. }
            | Self::CopyToClipboard { .. } => None,
        }
    }
}

/// Completed non-blocking background task result delivered to the main event loop.
enum BgTaskResult {
    Action(ActionReport),
    DoorOpened {
        result: anyhow::Result<ActiveDoorView>,
    },
    DoorClosed {
        pen_slug: Option<String>,
        door_id: Option<String>,
        reopen_after: bool,
        result: anyhow::Result<String>,
    },
    LiveKnockResolved {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        result: anyhow::Result<DoorKnockResolution>,
    },
    PassiveApprovals {
        pen_slug: String,
        approvals: Option<PenPendingApprovals>,
        logs: Vec<(LogLevel, String)>,
    },
}

/// Returns an error if the panic hook recorded an internal TUI panic (`N1`).
pub(crate) fn check_tui_panicked(panicked: bool) -> anyhow::Result<()> {
    if panicked {
        bail!("hogman vt100 terminated after internal panic");
    }
    Ok(())
}

/// Idempotently restores bracketed paste, raw mode, alternate screen, cursor visibility, and
/// routes `tracing` back to `stderr` (`N2`).
fn restore_terminal_best_effort(restored: &AtomicBool) {
    if restored.swap(true, Ordering::SeqCst) {
        return;
    }
    deactivate_tui_tracing_sink();
    let _ = disable_raw_mode();
    let _ = execute!(
        io::stdout(),
        DisableBracketedPaste,
        LeaveAlternateScreen,
        Show
    );
}

/// RAII guard guaranteeing terminal restoration on normal exit, error return, and panic.
///
/// Strictly omits `EnableMouseCapture` so native terminal text selection and Cmd+click OSC 8
/// share links work everywhere.
struct TerminalGuard {
    restored: Arc<AtomicBool>,
}

impl TerminalGuard {
    fn enter(
        tracing_tx: mpsc::UnboundedSender<String>,
    ) -> anyhow::Result<(Terminal<CrosstermBackend<io::Stdout>>, Self)> {
        TUI_PANICKED.store(false, Ordering::SeqCst);
        let restored = Arc::new(AtomicBool::new(false));
        let hook_restored = Arc::clone(&restored);
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal_best_effort(&hook_restored);
            TUI_PANICKED.store(true, Ordering::SeqCst);
            prev_hook(info);
        }));

        activate_tui_tracing_sink(tracing_tx);

        if let Err(err) = enable_raw_mode() {
            restore_terminal_best_effort(&restored);
            return Err(err.into());
        }
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableBracketedPaste) {
            restore_terminal_best_effort(&restored);
            return Err(err.into());
        }
        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(err) => {
                restore_terminal_best_effort(&restored);
                return Err(err.into());
            }
        };

        Ok((terminal, Self { restored }))
    }

    fn restore(&self) {
        restore_terminal_best_effort(&self.restored);
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Performs a single-flush draw cycle with safe post-draw OSC 8 hyperlink emission.
///
/// Any cells that previously hosted an OSC 8 link which disappeared or changed are marked with
/// `CellDiffOption::AlwaysUpdate` so `terminal.flush()` redraws them cleanly and no stale
/// hyperlink lingers.
fn draw_frame_with_osc8(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    state: &TuiState,
    theme: &Theme,
    prev_links: &mut Vec<Osc8Link>,
) -> io::Result<RenderOutput> {
    terminal.autoresize()?;
    let out = {
        let mut frame = terminal.get_frame();
        let out = render_with_output(&mut frame, state, theme);
        let buf = frame.buffer_mut();
        for old in prev_links.iter() {
            if !out.links.iter().any(|cur| cur == old) {
                for dx in 0..old.label.chars().count() {
                    let x = old.x.saturating_add(u16::try_from(dx).unwrap_or(u16::MAX));
                    if let Some(cell) = buf.cell_mut((x, old.y)) {
                        cell.set_diff_option(CellDiffOption::AlwaysUpdate);
                    }
                }
            }
        }
        out
    };
    terminal.flush()?;
    emit_osc8_links(terminal.backend_mut(), &out.links)?;
    match out.cursor_pos {
        Some(pos) => {
            terminal.set_cursor_position(pos)?;
            terminal.show_cursor()?;
        }
        None => {
            terminal.hide_cursor()?;
        }
    }
    terminal.swap_buffers();
    terminal.backend_mut().flush()?;
    *prev_links = out.links.clone();
    Ok(out)
}

/// Starts `hogman vt100` with an injected [`DoorController`].
pub(crate) async fn run_terminal_with_door(
    ctx: &CliContext,
    pen: Option<String>,
    refresh_secs: u64,
    door: Box<dyn DoorController>,
) -> anyhow::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "hogman vt100 requires an interactive TTY; use hogman status for non-interactive output"
        );
    }

    let theme = Theme::from_env();
    let refresh_dur = Duration::from_secs(refresh_secs.clamp(2, 300));
    let cmd_ctx = CommandContext {
        state_dir: ctx.state_dir.clone(),
        using_default_state_dir: ctx.using_default_state_dir,
        allow_insecure_http: ctx.allow_insecure_http,
        config: ctx.config.clone(),
    };

    let initial_snapshot = load_tui_snapshot(
        &cmd_ctx.state_dir,
        cmd_ctx.using_default_state_dir,
        &cmd_ctx.config,
    )
    .await;
    let mut state = TuiState::new(pen, initial_snapshot);
    state.push_log(
        LogLevel::Info,
        "HÖGMAN VT100 ready. Press 1-4/Tab to focus panels, [/] for tabs, or ? for keybindings.",
    );
    state.record_snapshot_diagnostics(None, &[]);

    let door = Arc::new(AsyncMutex::new(door));
    let (tracing_tx, mut tracing_rx) = mpsc::unbounded_channel::<String>();
    let (mut terminal, guard) = TerminalGuard::enter(tracing_tx)?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (ev_tx, mut ev_rx) = mpsc::channel::<Event>(64);
    let reader_stop = Arc::clone(&stop_flag);
    let reader_handle = std::thread::Builder::new()
        .name("hogman-tui-input".to_owned())
        .spawn(move || {
            while !reader_stop.load(Ordering::Relaxed) {
                match event::poll(Duration::from_millis(50)) {
                    Ok(true) => match event::read() {
                        Ok(ev) => {
                            if ev_tx.blocking_send(ev).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    },
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        })?;

    let (bg_tx, mut bg_rx) = mpsc::unbounded_channel::<BgTaskResult>();
    let mut active_task: Option<JoinHandle<()>> = None;
    let mut approvals_task: Option<JoinHandle<()>> = None;
    let mut refresh_task: Option<JoinHandle<TuiSnapshot>> = None;

    // Trigger initial passive pending-approvals inspection for active pen on startup.
    if let Some(slug) = state.active_pen.clone()
        && state.snapshot.state_error.is_none()
    {
        approvals_task = Some(spawn_passive_approvals_refresh(
            cmd_ctx.clone(),
            slug,
            bg_tx.clone(),
        ));
    }

    let mut refresh_ticker = tokio::time::interval(refresh_dur);
    refresh_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    refresh_ticker.tick().await;

    let mut approvals_backstop = tokio::time::interval(APPROVALS_BACKSTOP_INTERVAL);
    approvals_backstop.set_missed_tick_behavior(MissedTickBehavior::Delay);
    approvals_backstop.tick().await;

    let mut door_poll_ticker = tokio::time::interval(Duration::from_millis(200));
    door_poll_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut spin_ticker = tokio::time::interval(Duration::from_millis(100));
    spin_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut prev_links: Vec<Osc8Link> = Vec::new();

    let loop_result: anyhow::Result<()> = loop {
        if let Err(err) = check_tui_panicked(TUI_PANICKED.load(Ordering::SeqCst)) {
            break Err(err);
        }
        drain_tracing_logs(&mut state, &mut tracing_rx);
        if let Ok(mut door_guard) = door.try_lock() {
            drain_door_events_at(&mut state, door_guard.as_mut(), Instant::now());
        }
        state.expire_toast(Instant::now());

        if let Err(err) = draw_frame_with_osc8(&mut terminal, &state, &theme, &mut prev_links) {
            break Err(err.into());
        }

        if state.should_quit {
            break Ok(());
        }

        tokio::select! {
            maybe_ev = ev_rx.recv() => {
                if let Err(err) = check_tui_panicked(TUI_PANICKED.load(Ordering::SeqCst)) {
                    break Err(err);
                }
                let Some(ev) = maybe_ev else {
                    break Ok(());
                };
                match ev {
                    Event::Key(key) => {
                        let now = Instant::now();
                        let action = handle_key_event_at(
                            &mut state,
                            key.code,
                            key.modifiers,
                            key.kind,
                            now,
                        );
                        match action {
                            KeyAction::None => {}
                            KeyAction::Quit => {
                                state.should_quit = true;
                            }
                            KeyAction::RefreshApprovals {
                                pen_slug,
                                auto_handle_recovery: false,
                            } => {
                                if approvals_task.is_none()
                                    && state.snapshot.state_error.is_none()
                                {
                                    approvals_task = Some(spawn_passive_approvals_refresh(
                                        cmd_ctx.clone(),
                                        pen_slug,
                                        bg_tx.clone(),
                                    ));
                                }
                            }
                            KeyAction::CopyToClipboard { payload, label } => {
                                match copy_to_clipboard(terminal.backend_mut(), &payload).await {
                                    Ok(strategy) => {
                                        let via = match strategy {
                                            ClipboardStrategy::Osc52 { in_tmux: true } => {
                                                "OSC 52 / tmux"
                                            }
                                            ClipboardStrategy::Osc52 { in_tmux: false } => {
                                                "OSC 52"
                                            }
                                            ClipboardStrategy::LocalMacOsPbcopy => "pbcopy",
                                            ClipboardStrategy::UnsupportedAppleTerminalSsh => {
                                                "unsupported"
                                            }
                                        };
                                        let msg = format!(
                                            "Copied {} ({via})",
                                            sanitize_single_line(&label)
                                        );
                                        state.push_log(LogLevel::Ok, &msg);
                                        state.set_toast(LogLevel::Ok, msg, Instant::now());
                                    }
                                    Err(err) => {
                                        let msg = format_safe_error("Copy failed", err);
                                        state.push_log(LogLevel::Warn, &msg);
                                        state.set_toast(LogLevel::Warn, msg, Instant::now());
                                    }
                                }
                            }
                            other => {
                                if active_task.is_some() || state.in_flight_commit.is_some() {
                                    state.set_toast(
                                        LogLevel::Warn,
                                        "Operation in progress — wait for it to finish.",
                                        now,
                                    );
                                } else if let Some((busy_label, commit_tag)) = other.busy_meta() {
                                    state.busy_status = Some((busy_label, 0));
                                    state.in_flight_commit = commit_tag;
                                    active_task = Some(spawn_foreground_action(
                                        other,
                                        cmd_ctx.clone(),
                                        Arc::clone(&door),
                                        bg_tx.clone(),
                                    ));
                                }
                            }
                        }
                    }
                    Event::Paste(raw) => {
                        handle_paste_event(&mut state, &raw);
                    }
                    _ => {}
                }
            }
            maybe_bg = bg_rx.recv() => {
                if let Some(bg_res) = maybe_bg {
                    let trigger_snapshot = apply_bg_task_result(&mut state, bg_res, Instant::now(), &mut active_task, &mut approvals_task);
                    if trigger_snapshot && refresh_task.is_none() {
                        refresh_task = Some(spawn_local_snapshot_refresh(cmd_ctx.clone()));
                    }
                }
            }
            maybe_line = tracing_rx.recv() => {
                if let Some(line) = maybe_line {
                    state.push_log(LogLevel::Warn, sanitize_single_line(&line));
                }
            }
            _ = refresh_ticker.tick() => {
                if refresh_task.is_none() {
                    refresh_task = Some(spawn_local_snapshot_refresh(cmd_ctx.clone()));
                }
            }
            res = async {
                refresh_task.as_mut().expect("guarded by if").await
            }, if refresh_task.is_some() => {
                refresh_task = None;
                match res {
                    Ok(next) => state.apply_snapshot(next),
                    Err(err) => state.push_log(
                        LogLevel::Error,
                        format_safe_error("Background refresh failed", err),
                    ),
                }
            }
            _ = approvals_backstop.tick() => {
                if approvals_task.is_none()
                    && state.snapshot.state_error.is_none()
                    && let Some(slug) = state.active_pen.clone()
                {
                    approvals_task = Some(spawn_passive_approvals_refresh(
                        cmd_ctx.clone(),
                        slug,
                        bg_tx.clone(),
                    ));
                }
            }
            _ = door_poll_ticker.tick() => {
                if let Ok(mut door_guard) = door.try_lock() {
                    drain_door_events_at(&mut state, door_guard.as_mut(), Instant::now());
                }
            }
            _ = spin_ticker.tick() => {
                if state.busy_status.is_some() {
                    state.advance_spinner();
                }
                state.expire_toast(Instant::now());
            }
        }

        if let Err(err) = check_tui_panicked(TUI_PANICKED.load(Ordering::SeqCst)) {
            break Err(err);
        }
    };

    // N2: Abort background work, stop/join input reader, and restore terminal FIRST before
    // running potentially slow shutdown for an open PO Box door.
    if let Some(task) = refresh_task {
        task.abort();
    }
    if let Some(task) = approvals_task {
        task.abort();
    }
    if let Some(task) = active_task {
        task.abort();
        // Await cancellation so any held `door` mutex lock releases before `door.shutdown()`.
        let _ = task.await;
    }
    stop_flag.store(true, Ordering::Relaxed);
    let _ = reader_handle.join();
    guard.restore();

    // N4: Warn the operator if Ctrl-C interrupted an in-flight mutation commit.
    if let Some(op) = state.in_flight_commit {
        eprintln!("{}", format_in_flight_interrupt_warning(op));
    }

    let mut door_guard = door.lock().await;
    match door_guard.shutdown().await {
        None => {}
        Some(Ok(msg)) => {
            println!("{}", sanitize_single_line(&msg));
        }
        Some(Err(err)) => {
            eprintln!(
                "Warning: failed shutting down door watcher cleanly: {}",
                sanitize_single_line(&err.to_string())
            );
        }
    }

    loop_result
}

fn spawn_local_snapshot_refresh(ctx: CommandContext) -> JoinHandle<TuiSnapshot> {
    tokio::spawn(async move {
        load_tui_snapshot(&ctx.state_dir, ctx.using_default_state_dir, &ctx.config).await
    })
}

fn spawn_passive_approvals_refresh(
    ctx: CommandContext,
    pen_slug: String,
    tx: mpsc::UnboundedSender<BgTaskResult>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let report = execute_refresh_approvals(ctx, pen_slug.clone(), false).await;
        let approvals = report.updated_approvals.map(|(_, a)| a);
        let _ = tx.send(BgTaskResult::PassiveApprovals {
            pen_slug,
            approvals,
            logs: report.logs,
        });
    })
}

fn spawn_foreground_action(
    action: KeyAction,
    ctx: CommandContext,
    door: Arc<AsyncMutex<Box<dyn DoorController>>>,
    tx: mpsc::UnboundedSender<BgTaskResult>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let msg = match action {
            KeyAction::OpenDoor {
                pen_slug,
                ttl_secs,
                max_drops,
            } => {
                let mut guard = door.lock().await;
                let result = guard.open(&pen_slug, ttl_secs, max_drops).await;
                BgTaskResult::DoorOpened { result }
            }
            KeyAction::CloseDoor {
                pen_slug,
                door_id,
                reopen_after,
            } => {
                let mut guard = door.lock().await;
                let result = guard.close(pen_slug.as_deref(), door_id.as_deref()).await;
                BgTaskResult::DoorClosed {
                    pen_slug,
                    door_id,
                    reopen_after,
                    result,
                }
            }
            KeyAction::ResolveLiveKnock {
                pen_slug,
                door_id_hex,
                decision,
            } => {
                let knock_id = match &decision {
                    DoorKnockDecision::Approve { knock_id, .. }
                    | DoorKnockDecision::Decline { knock_id } => knock_id.clone(),
                };
                let mut guard = door.lock().await;
                let result = guard.resolve_knock(decision).await;
                BgTaskResult::LiveKnockResolved {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    result,
                }
            }
            KeyAction::CommitJoinApproval {
                pen_slug,
                door_id_hex,
                knock_id,
                confirm_server,
                confirm_owner_handle,
            } => BgTaskResult::Action(
                execute_commit_join_approval(
                    ctx,
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    confirm_server,
                    confirm_owner_handle,
                )
                .await,
            ),
            KeyAction::CommitAddOwnForward {
                pen_slug,
                door_id_hex,
                knock_id,
            } => BgTaskResult::Action(
                execute_commit_add_own_forward(ctx, pen_slug, door_id_hex, knock_id).await,
            ),
            KeyAction::CommitOwnerDeviceAdd {
                pen_slug,
                msg_id_hex,
            } => BgTaskResult::Action(
                execute_commit_owner_device_add(ctx, pen_slug, msg_id_hex).await,
            ),
            KeyAction::CommitJoinBackfill {
                pen_slug,
                door_id_hex,
                knock_id,
                handle,
                device_name,
                confirm_owner_handle,
            } => BgTaskResult::Action(
                execute_commit_join_backfill(
                    ctx,
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    handle,
                    device_name,
                    confirm_owner_handle,
                )
                .await,
            ),
            KeyAction::KickDevice {
                pen_slug,
                device_pubkey_hex,
                target_summary,
            } => BgTaskResult::Action(
                execute_kick_device(ctx, pen_slug, device_pubkey_hex, target_summary).await,
            ),
            KeyAction::PublishShare {
                pen_slug,
                slug,
                target,
                display_name,
            } => BgTaskResult::Action(
                execute_share_publish(ctx, pen_slug, slug, target, display_name).await,
            ),
            KeyAction::RemoveShare {
                pen_slug,
                share_slug,
            } => BgTaskResult::Action(execute_share_remove(ctx, pen_slug, share_slug).await),
            KeyAction::SendDm {
                pen_slug,
                recipient,
                body,
            } => BgTaskResult::Action(execute_send_dm(ctx, pen_slug, recipient, body).await),
            KeyAction::SendShout {
                pen_slug,
                body,
                pinned,
            } => BgTaskResult::Action(execute_send_shout(ctx, pen_slug, body, pinned).await),
            KeyAction::SyncPen { pen_slug } => {
                BgTaskResult::Action(execute_sync_pen(ctx, pen_slug).await)
            }
            KeyAction::RunDoctor => BgTaskResult::Action(execute_doctor(ctx).await),
            KeyAction::RefreshApprovals {
                pen_slug,
                auto_handle_recovery,
            } => BgTaskResult::Action(
                execute_refresh_approvals(ctx, pen_slug, auto_handle_recovery).await,
            ),
            KeyAction::None | KeyAction::Quit | KeyAction::CopyToClipboard { .. } => return,
        };
        let _ = tx.send(msg);
    })
}

fn apply_bg_task_result(
    state: &mut TuiState,
    res: BgTaskResult,
    now: Instant,
    active_task: &mut Option<JoinHandle<()>>,
    approvals_task: &mut Option<JoinHandle<()>>,
) -> bool {
    match res {
        BgTaskResult::PassiveApprovals {
            pen_slug,
            approvals,
            logs,
        } => {
            *approvals_task = None;
            for (level, text) in logs {
                state.push_log(level, text);
            }
            if let Some(a) = approvals {
                state.apply_pen_pending_approvals(pen_slug, a);
            }
            false
        }
        BgTaskResult::Action(report) => {
            *active_task = None;
            state.busy_status = None;
            state.in_flight_commit = None;
            apply_action_report(state, report, now)
        }
        BgTaskResult::DoorOpened { result } => {
            *active_task = None;
            state.busy_status = None;
            state.in_flight_commit = None;
            match result {
                Ok(view) => {
                    let pen_slug = view.pen_slug.clone();
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Opened {} PO Box door on '{}' ({}, max {} drops).",
                            sanitize_single_line(&view.role_label),
                            sanitize_single_line(&view.pen_slug),
                            sanitize_single_line(&view.expires_label),
                            view.max_knocks,
                        ),
                    );
                    state.active_door = Some(view);
                    state.sync_all_panel_selections();
                    state.open_modal_at(ModalState::OpenDoorLive { pen_slug }, now);
                    true
                }
                Err(err) => {
                    let msg = format_safe_error("Open door failed", err);
                    state.push_log(LogLevel::Error, &msg);
                    state.set_toast(LogLevel::Error, msg, now);
                    false
                }
            }
        }
        BgTaskResult::DoorClosed {
            pen_slug,
            door_id,
            reopen_after,
            result,
        } => {
            *active_task = None;
            state.busy_status = None;
            state.in_flight_commit = None;
            match result {
                Ok(msg) => {
                    let closed_active = match (&state.active_door, door_id.as_deref()) {
                        (Some(active), None) => pen_slug
                            .as_deref()
                            .is_none_or(|slug| slug == active.pen_slug),
                        (Some(active), Some(id)) => {
                            active.window_id_hex.eq_ignore_ascii_case(id.trim())
                        }
                        (None, _) => false,
                    };
                    if closed_active {
                        if let Some(active) = state.active_door.take() {
                            state.prune_stale_live_door_knocks(
                                &active.window_id_hex,
                                &HashSet::new(),
                                false,
                            );
                        }
                        if matches!(state.modal, Some(ModalState::OpenDoorLive { .. })) {
                            state.close_modal();
                        }
                    }
                    if let Some(ref slug) = pen_slug {
                        state.snapshot.open_doors_by_pen.remove(slug);
                    }
                    state.sync_all_panel_selections();
                    let clean = sanitize_single_line(&msg);
                    state.push_log(LogLevel::Ok, &clean);
                    state.set_toast(LogLevel::Ok, clean, now);
                    if reopen_after {
                        open_door_config_for_active_pen(state, now);
                    }
                    true
                }
                Err(err) => {
                    let msg = format_safe_error("Close door failed", err);
                    state.push_log(LogLevel::Error, &msg);
                    state.set_toast(LogLevel::Error, msg, now);
                    false
                }
            }
        }
        BgTaskResult::LiveKnockResolved {
            pen_slug,
            door_id_hex,
            knock_id,
            result,
        } => {
            *active_task = None;
            state.busy_status = None;
            state.in_flight_commit = None;
            state.remove_resolved_request(&pen_slug, Some(&door_id_hex), &knock_id);
            match result {
                Ok(DoorKnockResolution::ApprovedJoin {
                    pen_slug,
                    handle,
                    device_name,
                    is_host,
                    entry_seq,
                    door_closed,
                }) => {
                    let role = if is_host { "SERVER" } else { "personal" };
                    let h = sanitize_single_line(&handle);
                    let d = sanitize_single_line(&device_name);
                    let p = sanitize_single_line(&pen_slug);
                    state.push_log(
                        LogLevel::Ok,
                        format!("Approved '@{h}' ({d}, {role}) in pen '{p}' (seq={entry_seq})."),
                    );
                    state.set_toast(LogLevel::Ok, format!("Approved @{h} / {d} ({role})"), now);
                    if door_closed {
                        state.active_door = None;
                        state.snapshot.open_doors_by_pen.remove(&pen_slug);
                        state.push_log(LogLevel::Info, "Door auto-closed (max_drops reached).");
                    }
                    state.sync_all_panel_selections();
                    true
                }
                Ok(DoorKnockResolution::ForwardedDeviceAdd {
                    pen_slug,
                    device_name,
                    door_closed,
                }) => {
                    let d = sanitize_single_line(&device_name);
                    let p = sanitize_single_line(&pen_slug);
                    let suffix = if door_closed { " (door closed)" } else { "" };
                    state.push_log(
                        LogLevel::Ok,
                        format!("Forwarded device-add for '{d}' in '{p}' to pen owner{suffix}."),
                    );
                    state.set_toast(
                        LogLevel::Ok,
                        format!("Forwarded '{d}' to pen owner{suffix}"),
                        now,
                    );
                    if door_closed {
                        state.active_door = None;
                        state.snapshot.open_doors_by_pen.remove(&pen_slug);
                    }
                    state.sync_all_panel_selections();
                    true
                }
                Ok(DoorKnockResolution::Declined) => {
                    state.push_log(LogLevel::Warn, "Declined join request.");
                    state.set_toast(LogLevel::Warn, "Declined join request.", now);
                    false
                }
                Err(err) => {
                    let msg = format_safe_error("Door approval failed", err);
                    state.push_log(LogLevel::Error, &msg);
                    state.set_toast(LogLevel::Error, msg, now);
                    true
                }
            }
        }
    }
}

pub(crate) fn apply_action_report(
    state: &mut TuiState,
    report: ActionReport,
    now: Instant,
) -> bool {
    for (level, text) in report.logs {
        state.push_log(level, text);
    }
    if let Some((level, msg)) = report.toast {
        state.set_toast(level, msg, now);
    }
    if let Some((slug, approvals)) = report.updated_approvals {
        state.apply_pen_pending_approvals(slug, approvals);
    }
    if let Some(closed_id) = report.close_live_door_id {
        if state
            .active_door
            .as_ref()
            .is_some_and(|d| d.window_id_hex == closed_id)
        {
            if let Some(active) = state.active_door.take() {
                state.snapshot.open_doors_by_pen.remove(&active.pen_slug);
            }
            if matches!(state.modal, Some(ModalState::OpenDoorLive { .. })) {
                state.close_modal();
            }
        }
        state.sync_all_panel_selections();
    }
    if report.focus_activity_tab {
        state.set_right_tab(RightTab::Activity);
    } else if report.focus_messages_tab {
        state.set_right_tab(RightTab::Messages);
    }
    report.refresh_snapshot
}

fn drain_tracing_logs(state: &mut TuiState, tracing_rx: &mut mpsc::UnboundedReceiver<String>) {
    while let Ok(line) = tracing_rx.try_recv() {
        state.push_log(LogLevel::Warn, sanitize_single_line(&line));
    }
}

/// Drains queued [`DoorEvent`]s into `state` without EVER clobbering an open modal.
pub(crate) fn drain_door_events_at(
    state: &mut TuiState,
    door: &mut dyn DoorController,
    now: Instant,
) {
    while let Some(ev) = door.poll_event() {
        match ev {
            DoorEvent::Opened(view) => {
                state.active_door = Some(view);
                state.sync_all_panel_selections();
            }
            DoorEvent::Updated(view) => {
                let door_id_hex = view.window_id_hex.clone();
                let pen_slug = view.pen_slug.clone();
                let live_ids: HashSet<String> = view
                    .pending_knocks
                    .iter()
                    .map(|k| k.knock_id.clone())
                    .collect();
                state.prune_stale_live_door_knocks(&door_id_hex, &live_ids, true);
                let knocks = view.pending_knocks.clone();
                state.active_door = Some(view);
                for knock in knocks {
                    state.enqueue_live_door_knock(&pen_slug, knock, now);
                }
                state.sync_all_panel_selections();
            }
            DoorEvent::Log(level, msg) => {
                state.push_log(level, sanitize_single_line(&msg));
            }
            DoorEvent::Closed(reason) => {
                if let Some(active) = state.active_door.take() {
                    state.prune_stale_live_door_knocks(
                        &active.window_id_hex,
                        &HashSet::new(),
                        false,
                    );
                    state.snapshot.open_doors_by_pen.remove(&active.pen_slug);
                }
                if matches!(state.modal, Some(ModalState::OpenDoorLive { .. })) {
                    state.close_modal();
                }
                state.sync_all_panel_selections();
                state.push_log(
                    LogLevel::Warn,
                    format!("Door closed: {}", sanitize_single_line(&reason)),
                );
            }
        }
    }
}

/// Handles a bracketed paste event fail-closed (`N3`):
/// - STRICTLY disabled inside confirmation modals (`Approve*`, `KickDevice`, `RemoveShare`).
/// - Rejects all multi-line pastes (`\r` / `\n`) and oversize pastes (`> 4096` bytes before or
///   after sanitization) in editable non-confirmation modals (`NewShare`, `ComposeMessage`).
pub(crate) fn handle_paste_event(state: &mut TuiState, raw: &str) {
    let Some(ref mut modal) = state.modal else {
        return;
    };
    if modal.is_confirmation() {
        let msg = "Paste disabled during confirmation prompts — type your answer manually.";
        modal.set_error(Some(msg.to_owned()));
        state.push_log(LogLevel::Warn, msg);
        return;
    }
    let Some(input) = modal.active_input_mut() else {
        return;
    };
    match input.paste(raw) {
        Ok(()) => {
            modal.set_error(None);
        }
        Err(err) => {
            modal.set_error(Some(err.clone()));
            state.push_log(LogLevel::Warn, err);
        }
    }
}

/// Resolves the strictly allowlisted clipboard copy payload for the `y` hotkey.
///
/// NEVER copies arbitrary secret plaintext, message bodies, or unvalidated URLs.
pub(crate) fn resolve_copy_payload(state: &TuiState) -> Result<(String, String), String> {
    if let Some(ModalState::OpenDoorLive { ref pen_slug }) = state.modal {
        let door = state
            .active_door
            .as_ref()
            .filter(|d| d.pen_slug == *pen_slug)
            .or(state.active_door.as_ref())
            .ok_or_else(|| "No active live door key in memory.".to_owned())?;
        return Ok((
            door.door_code.clone(),
            "hgd1. door key (clear clipboard after use; SAS still protects join)".to_owned(),
        ));
    }

    let Some(pen) = state.active_pen_view() else {
        return Err("No active pen selected.".to_owned());
    };

    match state.focus {
        FocusPanel::Pens => Ok((
            pen.pen_slug.clone(),
            format!("pen slug '{}'", sanitize_single_line(&pen.pen_slug)),
        )),
        FocusPanel::Devices => match state.selected_device() {
            Ok(Some(dev)) => Ok((
                dev.fingerprint.clone(),
                format!("Key ID {}", sanitize_single_line(&dev.fingerprint)),
            )),
            Ok(None) => Err("No device selected.".to_owned()),
            Err(_) => Err("Selection changed after refresh — move with j/k first.".to_owned()),
        },
        FocusPanel::Shares => match state.selected_share() {
            Ok(Some(share)) => {
                if share.kind == HostShareKind::Game {
                    let cmd = format!(
                        "hogman game connect --pen {} {}",
                        pen.pen_slug, share.share_slug
                    );
                    Ok((cmd.clone(), format!("'{}'", sanitize_single_line(&cmd))))
                } else {
                    let url = build_validated_share_https_url(&share.fqdn).ok_or_else(|| {
                        "Share FQDN failed strict HTTPS validation — copy refused.".to_owned()
                    })?;
                    Ok((url.clone(), url))
                }
            }
            Ok(None) => Err("No share selected.".to_owned()),
            Err(_) => Err("Selection changed after refresh — move with j/k first.".to_owned()),
        },
        FocusPanel::DoorsRequests => match state.selected_door_row() {
            Ok(Some(DoorPanelRow::LiveDoor(d))) => Ok((
                d.door_code,
                "hgd1. door key (clear clipboard after use; SAS still protects join)".to_owned(),
            )),
            Ok(Some(DoorPanelRow::PersistedDoor(_))) => Err(
                "Shell-opened door key is not held in memory — check original shell or close & reopen."
                    .to_owned(),
            ),
            Ok(Some(DoorPanelRow::NoDoor)) | Ok(None) => {
                Err("No open door or request to copy — press o to open a door.".to_owned())
            }
            Ok(Some(DoorPanelRow::Request(req))) => {
                let fp = req.fingerprint().to_owned();
                Ok((
                    fp.clone(),
                    format!("request Key ID {}", sanitize_single_line(&fp)),
                ))
            }
            Err(_) => Err("Selection changed after refresh — move with j/k first.".to_owned()),
        },
    }
}

/// Processes a single key event against `state`, enforcing `KeyEventKind::Repeat` rejection on
/// `Enter` and confirmation modals, 500ms confirmation debounce, fail-closed mutation guards, and
/// the full conflict-free `lazygit` keymap.
pub(crate) fn handle_key_event_at(
    state: &mut TuiState,
    code: KeyCode,
    modifiers: KeyModifiers,
    kind: KeyEventKind,
    now: Instant,
) -> KeyAction {
    // Reject release events universally.
    if kind == KeyEventKind::Release {
        return KeyAction::None;
    }

    // Ctrl-C always quits cleanly (even on repeat or while busy/modal).
    if modifiers.contains(KeyModifiers::CONTROL)
        && matches!(code, KeyCode::Char('c') | KeyCode::Char('C'))
    {
        state.should_quit = true;
        return KeyAction::Quit;
    }

    // Reject KeyEventKind::Repeat on Enter universally, and reject Repeat on ALL confirmation
    // modal keys so held keys can never accidentally confirm destructive/privileged actions.
    if kind == KeyEventKind::Repeat {
        if code == KeyCode::Enter {
            return KeyAction::None;
        }
        if state
            .modal
            .as_ref()
            .is_some_and(ModalState::is_confirmation)
        {
            return KeyAction::None;
        }
    }

    // Route to active modal if one is open.
    if state.modal.is_some() {
        return handle_modal_key_event(state, code, modifiers, now);
    }

    // Normal mode (no modal open).
    // While a foreground async task is running, keep scrolling, tab switching, and `?` help
    // responsive while blocking overlapping mutations cleanly.
    let busy = state.busy_status.is_some() || state.in_flight_commit.is_some();

    // Right-pane scrolling (MacBook-friendly Ctrl-U/Ctrl-D, J/K, PgUp/PgDn).
    if modifiers.contains(KeyModifiers::CONTROL)
        && matches!(code, KeyCode::Char('u') | KeyCode::Char('U'))
    {
        state.scroll_right_up(10);
        return KeyAction::None;
    }
    if modifiers.contains(KeyModifiers::CONTROL)
        && matches!(code, KeyCode::Char('d') | KeyCode::Char('D'))
    {
        state.scroll_right_down(10);
        return KeyAction::None;
    }

    match code {
        KeyCode::PageUp => {
            state.scroll_right_up(10);
            KeyAction::None
        }
        KeyCode::PageDown => {
            state.scroll_right_down(10);
            KeyAction::None
        }
        KeyCode::Char('K') if !modifiers.contains(KeyModifiers::CONTROL) => {
            state.scroll_right_up(3);
            KeyAction::None
        }
        KeyCode::Char('J') if !modifiers.contains(KeyModifiers::CONTROL) => {
            state.scroll_right_down(3);
            KeyAction::None
        }
        KeyCode::Char('[') if !modifiers.contains(KeyModifiers::CONTROL) => {
            state.set_right_tab(state.right_tab.prev());
            KeyAction::None
        }
        KeyCode::Char(']') if !modifiers.contains(KeyModifiers::CONTROL) => {
            state.set_right_tab(state.right_tab.next());
            KeyAction::None
        }
        KeyCode::Char('?') if !modifiers.contains(KeyModifiers::CONTROL) => {
            state.open_modal_at(ModalState::Help, now);
            KeyAction::None
        }
        KeyCode::Char('q') if !modifiers.contains(KeyModifiers::CONTROL) => {
            state.should_quit = true;
            KeyAction::Quit
        }
        KeyCode::Char(d @ '1'..='4')
            if !modifiers.contains(KeyModifiers::CONTROL)
                && !modifiers.contains(KeyModifiers::ALT) =>
        {
            if let Some(panel) = FocusPanel::from_digit(d as u8 - b'0') {
                return set_focus_panel(state, panel);
            }
            KeyAction::None
        }
        KeyCode::Tab => {
            let next = state.focus.next();
            set_focus_panel(state, next)
        }
        KeyCode::BackTab => {
            let prev = state.focus.prev();
            set_focus_panel(state, prev)
        }
        KeyCode::Char('j') | KeyCode::Down if !modifiers.contains(KeyModifiers::CONTROL) => {
            move_focused_selection(state, ListMove::Next)
        }
        KeyCode::Char('k') | KeyCode::Up if !modifiers.contains(KeyModifiers::CONTROL) => {
            // `k` is STRICTLY Up — NEVER Kick!
            move_focused_selection(state, ListMove::Prev)
        }
        KeyCode::Char('g') | KeyCode::Home if !modifiers.contains(KeyModifiers::CONTROL) => {
            move_focused_selection(state, ListMove::Home)
        }
        KeyCode::Char('G') | KeyCode::End if !modifiers.contains(KeyModifiers::CONTROL) => {
            move_focused_selection(state, ListMove::End)
        }
        KeyCode::Char('y') if !modifiers.contains(KeyModifiers::CONTROL) => {
            match resolve_copy_payload(state) {
                Ok((payload, label)) => KeyAction::CopyToClipboard { payload, label },
                Err(msg) => {
                    state.set_toast(LogLevel::Warn, msg, now);
                    KeyAction::None
                }
            }
        }
        KeyCode::Char('o') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            trigger_open_door(state, now);
            KeyAction::None
        }
        KeyCode::Char('c') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            trigger_close_door(state, now)
        }
        KeyCode::Char('a') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            trigger_approve_request(state, now);
            KeyAction::None
        }
        KeyCode::Char('x' | 'd') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            match state.focus {
                FocusPanel::Devices => trigger_kick_device(state, now),
                FocusPanel::Shares => trigger_remove_share(state, now),
                _ => {
                    state.set_toast(
                        LogLevel::Info,
                        "Select a device in [2] to kick or a local share in [3] to remove.",
                        now,
                    );
                }
            }
            KeyAction::None
        }
        KeyCode::Char('n') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            trigger_new_share(state, now);
            KeyAction::None
        }
        KeyCode::Char('m') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            trigger_compose(state, ComposeMode::Direct, now);
            KeyAction::None
        }
        KeyCode::Char('s') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            trigger_compose(state, ComposeMode::Shout, now);
            KeyAction::None
        }
        KeyCode::Char('r') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            let Some(pen_slug) = state.active_pen.clone() else {
                state.set_toast(LogLevel::Warn, "No active pen selected to sync.", now);
                return KeyAction::None;
            };
            KeyAction::SyncPen { pen_slug }
        }
        KeyCode::Char('D') if !modifiers.contains(KeyModifiers::CONTROL) => {
            if busy {
                state.set_toast(
                    LogLevel::Warn,
                    "Operation in progress — wait for it to finish.",
                    now,
                );
                return KeyAction::None;
            }
            state.set_right_tab(RightTab::Activity);
            KeyAction::RunDoctor
        }
        KeyCode::Enter => match state.focus {
            FocusPanel::Pens => set_focus_panel(state, FocusPanel::Devices),
            FocusPanel::DoorsRequests => {
                if busy {
                    state.set_toast(
                        LogLevel::Warn,
                        "Operation in progress — wait for it to finish.",
                        now,
                    );
                    return KeyAction::None;
                }
                match state.selected_door_row() {
                    Ok(Some(DoorPanelRow::Request(_))) => trigger_approve_request(state, now),
                    Ok(Some(_)) => trigger_open_door(state, now),
                    Ok(None) => {}
                    Err(_) => {
                        state.set_toast(
                            LogLevel::Warn,
                            "Selection changed after refresh — try again.",
                            now,
                        );
                    }
                }
                KeyAction::None
            }
            FocusPanel::Devices | FocusPanel::Shares => {
                state.set_right_tab(RightTab::Details);
                KeyAction::None
            }
        },
        _ => KeyAction::None,
    }
}

#[derive(Debug, Clone, Copy)]
enum ListMove {
    Next,
    Prev,
    Home,
    End,
}

fn set_focus_panel(state: &mut TuiState, panel: FocusPanel) -> KeyAction {
    state.focus = panel;
    state.right_scroll[RightTab::Details.index()] = 0;
    state.right_scroll_paused[RightTab::Details.index()] = false;
    if panel == FocusPanel::DoorsRequests
        && let Some(slug) = state.active_pen.clone()
    {
        return KeyAction::RefreshApprovals {
            pen_slug: slug,
            auto_handle_recovery: false,
        };
    }
    KeyAction::None
}

fn move_focused_selection(state: &mut TuiState, mv: ListMove) -> KeyAction {
    let panel = state.focus;
    let keys = state.keys_for_panel(panel);
    let ps = state.panel_state_mut(panel);
    match mv {
        ListMove::Next => ps.move_next(&keys),
        ListMove::Prev => ps.move_prev(&keys),
        ListMove::Home => ps.move_home(&keys),
        ListMove::End => ps.move_end(&keys),
    }
    state.right_scroll[RightTab::Details.index()] = 0;
    state.right_scroll_paused[RightTab::Details.index()] = false;

    if panel == FocusPanel::Pens
        && let Some(new_slug) = state.panel_state(FocusPanel::Pens).selected_key.clone()
        && state.active_pen.as_deref() != Some(new_slug.as_str())
    {
        state.select_pen(&new_slug);
        return KeyAction::RefreshApprovals {
            pen_slug: new_slug,
            auto_handle_recovery: false,
        };
    }
    KeyAction::None
}

fn open_door_config_for_active_pen(state: &mut TuiState, now: Instant) {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return;
    };
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    let door_kind = if pen.local_is_owner {
        DoorKind::JoinPen
    } else {
        DoorKind::AddOwnDevice
    };
    let max_drops = match door_kind {
        DoorKind::JoinPen => POBOX_MAX_DROPS_LIMIT,
        DoorKind::AddOwnDevice => 1,
    };
    state.open_modal_at(
        ModalState::OpenDoorConfig {
            pen_slug: pen.pen_slug,
            door_kind,
            ttl_preset: DoorTtlPreset::OneHour,
            max_drops,
            error: None,
        },
        now,
    );
}

fn trigger_open_door(state: &mut TuiState, now: Instant) {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return;
    };
    // Reopening the live borderless key band for an already-open live door is always allowed.
    if state
        .active_door
        .as_ref()
        .is_some_and(|d| d.pen_slug == pen.pen_slug)
    {
        state.open_modal_at(
            ModalState::OpenDoorLive {
                pen_slug: pen.pen_slug,
            },
            now,
        );
        return;
    }
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    if let Some(persisted) = state.snapshot.open_doors_by_pen.get(&pen.pen_slug).cloned() {
        state.open_modal_at(
            ModalState::OpenDoorAlreadyExists {
                pen_slug: pen.pen_slug,
                door_id_hex: persisted.door_id_hex,
                expires_at_unix: persisted.expires_at_unix,
            },
            now,
        );
        return;
    }
    open_door_config_for_active_pen(state, now);
}

fn trigger_close_door(state: &mut TuiState, now: Instant) -> KeyAction {
    // Closing a door is intentionally ALLOWED on frozen / pending_delete / quarantined / pending
    // pens so operators can always wipe local door secrets.
    let Some(pen_slug) = state.active_pen.clone() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return KeyAction::None;
    };
    if !state.pen_has_open_door(&pen_slug) {
        state.set_toast(
            LogLevel::Info,
            format!(
                "No open PO Box door on '{}'.",
                sanitize_single_line(&pen_slug)
            ),
            now,
        );
        return KeyAction::None;
    }
    let door_id = state
        .active_door
        .as_ref()
        .filter(|d| d.pen_slug == pen_slug)
        .map(|d| d.window_id_hex.clone())
        .or_else(|| {
            state
                .snapshot
                .open_doors_by_pen
                .get(&pen_slug)
                .map(|d| d.door_id_hex.clone())
        });
    KeyAction::CloseDoor {
        pen_slug: Some(pen_slug),
        door_id,
        reopen_after: false,
    }
}

fn trigger_approve_request(state: &mut TuiState, now: Instant) {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return;
    };
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    let selected_req = if state.focus == FocusPanel::DoorsRequests {
        match state.selected_door_row() {
            Ok(Some(DoorPanelRow::Request(req))) => Some(req),
            Ok(Some(_)) => state
                .pending_requests_for_pen(&pen.pen_slug)
                .into_iter()
                .next(),
            Ok(None) => None,
            Err(_) => {
                state.set_toast(
                    LogLevel::Warn,
                    "Selection changed after refresh — try again.",
                    now,
                );
                return;
            }
        }
    } else {
        state.focus = FocusPanel::DoorsRequests;
        state
            .pending_requests_for_pen(&pen.pen_slug)
            .into_iter()
            .next()
    };

    let Some(req) = selected_req else {
        state.set_toast(
            LogLevel::Info,
            format!(
                "No pending requests on '{}' (press r to refresh).",
                sanitize_single_line(&pen.pen_slug)
            ),
            now,
        );
        return;
    };

    let modal = match req {
        PendingRequestItem::JoinDrop {
            door_id_hex,
            knock_id,
            handle,
            device_name,
            fingerprint,
            wants_host,
            sas_code,
            is_owner_handle_collision,
            from_live_door,
        } => ModalState::ApproveKnock {
            pen_slug: pen.pen_slug,
            door_id_hex,
            knock_id,
            door_kind: DoorKind::JoinPen,
            handle,
            device_name,
            fingerprint,
            wants_host,
            sas_code,
            is_owner_handle_collision,
            from_live_door,
            input: ModalInput::default(),
            error: None,
        },
        PendingRequestItem::AddOwnDrop {
            door_id_hex,
            knock_id,
            handle,
            device_name,
            fingerprint,
            sas_code,
            from_live_door,
        } => ModalState::ApproveKnock {
            pen_slug: pen.pen_slug,
            door_id_hex,
            knock_id,
            door_kind: DoorKind::AddOwnDevice,
            handle,
            device_name,
            fingerprint,
            wants_host: false,
            sas_code,
            is_owner_handle_collision: false,
            from_live_door,
            input: ModalInput::default(),
            error: None,
        },
        PendingRequestItem::OwnerDeviceAdd {
            msg_id_hex,
            authoritative_handle,
            requester_device_name,
            new_device_name,
            fingerprint,
        } => ModalState::ApproveOwnerDeviceAdd {
            pen_slug: pen.pen_slug,
            msg_id_hex,
            authoritative_handle,
            requester_device_name,
            new_device_name,
            fingerprint,
            input: ModalInput::default(),
            error: None,
        },
        PendingRequestItem::JoinBackfill {
            door_id_hex,
            knock_id,
            handle,
            device_name,
            fingerprint,
            is_owner_handle_collision,
        } => ModalState::ApproveBackfill {
            pen_slug: pen.pen_slug,
            door_id_hex,
            knock_id,
            handle,
            device_name,
            fingerprint,
            is_owner_handle_collision,
            input: ModalInput::default(),
            error: None,
        },
    };
    state.open_modal_at(modal, now);
}

fn trigger_kick_device(state: &mut TuiState, now: Instant) {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return;
    };
    if !pen.local_is_owner {
        state.set_toast(LogLevel::Warn, "Only the pen owner can kick devices.", now);
        return;
    }
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    let dev = match state.selected_device() {
        Ok(Some(d)) => d.clone(),
        Ok(None) => {
            state.set_toast(LogLevel::Info, "No device selected.", now);
            return;
        }
        Err(_) => {
            state.set_toast(
                LogLevel::Warn,
                "Selection changed after refresh — try again.",
                now,
            );
            return;
        }
    };
    if dev.is_this_device {
        let msg = "Cannot kick this active owner device — use hogman recover";
        state.push_log(LogLevel::Error, msg);
        state.set_toast(LogLevel::Error, msg, now);
        return;
    }
    let require_exact_kick = dev.is_host || dev.is_owner_handle;
    state.open_modal_at(
        ModalState::KickDevice {
            pen_slug: pen.pen_slug,
            handle: dev.handle,
            device_name: dev.device_name,
            device_pubkey_hex: dev.device_pubkey_hex,
            fingerprint: dev.fingerprint,
            is_host: dev.is_host,
            is_owner_handle: dev.is_owner_handle,
            require_exact_kick,
            input: ModalInput::default(),
            error: None,
        },
        now,
    );
}

fn trigger_new_share(state: &mut TuiState, now: Instant) {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return;
    };
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    if !pen.local_is_host {
        let msg = format!(
            "This device is not an active host server for '{}' — publish shares from a host device.",
            sanitize_single_line(&pen.pen_slug)
        );
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    state.focus = FocusPanel::Shares;
    state.open_modal_at(
        ModalState::NewShare {
            pen_slug: pen.pen_slug,
            pen_apex: pen.pen_apex,
            active_field: NewShareField::Slug,
            slug: ModalInput::default(),
            target: ModalInput::default(),
            display_name: ModalInput::default(),
            error: None,
        },
        now,
    );
}

fn trigger_remove_share(state: &mut TuiState, now: Instant) {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return;
    };
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    let share = match state.selected_share() {
        Ok(Some(s)) => s.clone(),
        Ok(None) => {
            state.set_toast(LogLevel::Info, "No share selected.", now);
            return;
        }
        Err(_) => {
            state.set_toast(
                LogLevel::Warn,
                "Selection changed after refresh — try again.",
                now,
            );
            return;
        }
    };
    if !share.hosted_by_this_device {
        let msg = format!(
            "Share '{}' is hosted on {} — remove it from that host.",
            sanitize_single_line(&share.share_slug),
            sanitize_single_line(&share.host_device_name),
        );
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    state.open_modal_at(
        ModalState::RemoveShare {
            pen_slug: pen.pen_slug,
            share_slug: share.share_slug,
            fqdn: share.fqdn,
            input: ModalInput::default(),
            error: None,
        },
        now,
    );
}

fn trigger_compose(state: &mut TuiState, mode: ComposeMode, now: Instant) {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return;
    };
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    let mut prefill_recipient = String::new();
    if state.focus == FocusPanel::Devices
        && let Ok(Some(dev)) = state.selected_device()
        && !dev.is_this_device
    {
        prefill_recipient = dev.handle.clone();
    }
    if prefill_recipient.is_empty()
        && let Some(other) = pen.members.iter().find(|m| !m.is_this_device)
    {
        prefill_recipient = other.handle.clone();
    }
    let active_field = match mode {
        ComposeMode::Direct if prefill_recipient.is_empty() => ComposeField::Recipient,
        _ => ComposeField::Body,
    };
    state.open_modal_at(
        ModalState::ComposeMessage {
            pen_slug: pen.pen_slug,
            is_owner: pen.local_is_owner,
            mode,
            active_field,
            recipient: ModalInput::new(prefill_recipient),
            body: ModalInput::default(),
            pinned: false,
            error: None,
        },
        now,
    );
}

fn handle_modal_key_event(
    state: &mut TuiState,
    code: KeyCode,
    modifiers: KeyModifiers,
    now: Instant,
) -> KeyAction {
    // Esc closes every modal cleanly.
    if code == KeyCode::Esc {
        state.close_modal();
        return KeyAction::None;
    }

    // Handle non-text-input modals first.
    match state.modal.as_mut() {
        Some(ModalState::Help) => {
            if code == KeyCode::Char('?') {
                state.close_modal();
            }
            return KeyAction::None;
        }
        Some(ModalState::OpenDoorLive { .. }) => {
            return match code {
                KeyCode::Char('y') if !modifiers.contains(KeyModifiers::CONTROL) => {
                    match resolve_copy_payload(state) {
                        Ok((payload, label)) => KeyAction::CopyToClipboard { payload, label },
                        Err(msg) => {
                            state.set_toast(LogLevel::Warn, msg, now);
                            KeyAction::None
                        }
                    }
                }
                KeyCode::Char('c') if !modifiers.contains(KeyModifiers::CONTROL) => {
                    state.close_modal();
                    trigger_close_door(state, now)
                }
                _ => KeyAction::None,
            };
        }
        Some(ModalState::OpenDoorAlreadyExists {
            pen_slug,
            door_id_hex,
            ..
        }) => {
            if matches!(code, KeyCode::Char('c')) && !modifiers.contains(KeyModifiers::CONTROL) {
                let pen = pen_slug.clone();
                let did = door_id_hex.clone();
                state.close_modal();
                return KeyAction::CloseDoor {
                    pen_slug: Some(pen),
                    door_id: Some(did),
                    reopen_after: true,
                };
            }
            return KeyAction::None;
        }
        Some(ModalState::OpenDoorConfig {
            pen_slug,
            door_kind,
            ttl_preset,
            max_drops,
            error,
        }) => {
            match code {
                KeyCode::Left | KeyCode::Char('h') => {
                    *ttl_preset = ttl_preset.prev();
                    *error = None;
                }
                KeyCode::Right | KeyCode::Char('l') => {
                    *ttl_preset = ttl_preset.next();
                    *error = None;
                }
                KeyCode::Char('+' | '=') | KeyCode::Up => {
                    if *door_kind == DoorKind::JoinPen {
                        *max_drops =
                            TuiState::clamp_door_max_drops(*door_kind, max_drops.saturating_add(1));
                        *error = None;
                    } else {
                        *error = Some("AddOwnDevice doors are locked to 1 drop.".to_owned());
                    }
                }
                KeyCode::Char('-' | '_') | KeyCode::Down => {
                    if *door_kind == DoorKind::JoinPen {
                        *max_drops =
                            TuiState::clamp_door_max_drops(*door_kind, max_drops.saturating_sub(1));
                        *error = None;
                    } else {
                        *error = Some("AddOwnDevice doors are locked to 1 drop.".to_owned());
                    }
                }
                KeyCode::Enter => {
                    let pen = pen_slug.clone();
                    let ttl_secs = ttl_preset.secs();
                    let drops = TuiState::clamp_door_max_drops(*door_kind, *max_drops);
                    state.close_modal();
                    return KeyAction::OpenDoor {
                        pen_slug: pen,
                        ttl_secs,
                        max_drops: drops,
                    };
                }
                _ => {}
            }
            return KeyAction::None;
        }
        _ => {}
    }

    // Shortcuts inside `NewShare` and `ComposeMessage`.
    match state.modal.as_mut() {
        Some(ModalState::NewShare { active_field, .. }) => match code {
            KeyCode::Tab | KeyCode::Down => {
                *active_field = active_field.next();
                return KeyAction::None;
            }
            KeyCode::BackTab | KeyCode::Up => {
                *active_field = active_field.prev();
                return KeyAction::None;
            }
            _ => {}
        },
        Some(ModalState::ComposeMessage {
            is_owner,
            mode,
            active_field,
            recipient,
            pinned,
            error,
            ..
        }) => {
            if modifiers.contains(KeyModifiers::CONTROL)
                && matches!(code, KeyCode::Char('t') | KeyCode::Char('T'))
            {
                *mode = match *mode {
                    ComposeMode::Direct => ComposeMode::Shout,
                    ComposeMode::Shout => ComposeMode::Direct,
                };
                *active_field = match *mode {
                    ComposeMode::Direct if recipient.text.trim().is_empty() => {
                        ComposeField::Recipient
                    }
                    _ => ComposeField::Body,
                };
                if *mode == ComposeMode::Direct {
                    *pinned = false;
                }
                *error = None;
                return KeyAction::None;
            }
            if modifiers.contains(KeyModifiers::CONTROL)
                && matches!(code, KeyCode::Char('p') | KeyCode::Char('P'))
            {
                if *mode == ComposeMode::Shout && *is_owner {
                    *pinned = !*pinned;
                    *error = None;
                }
                return KeyAction::None;
            }
            if *mode == ComposeMode::Direct
                && matches!(
                    code,
                    KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down
                )
            {
                *active_field = match *active_field {
                    ComposeField::Recipient => ComposeField::Body,
                    ComposeField::Body => ComposeField::Recipient,
                };
                return KeyAction::None;
            }
        }
        _ => {}
    }

    // Submit on Enter.
    if code == KeyCode::Enter {
        return submit_active_modal(state, now);
    }

    // Standard UTF-8 line editing inside any modal with an active `ModalInput`.
    let mut cap_warn = false;
    if let Some(ref mut modal) = state.modal
        && let Some(input) = modal.active_input_mut()
    {
        match code {
            KeyCode::Left => input.move_left(),
            KeyCode::Right => input.move_right(),
            KeyCode::Home => input.move_home(),
            KeyCode::End => input.move_end(),
            KeyCode::Backspace => {
                input.backspace();
                modal.set_error(None);
            }
            KeyCode::Delete => {
                input.delete_char();
                modal.set_error(None);
            }
            KeyCode::Char(ch)
                if !modifiers.contains(KeyModifiers::CONTROL)
                    && !modifiers.contains(KeyModifiers::ALT) =>
            {
                match input.insert_char(ch) {
                    ModalInputInsert::Inserted => modal.set_error(None),
                    ModalInputInsert::SaturatedFirst => {
                        cap_warn = true;
                        modal.set_error(Some(format!(
                            "Input limit reached ({MAX_INPUT_BYTES} bytes)."
                        )));
                    }
                    ModalInputInsert::SaturatedRepeat => {}
                }
            }
            _ => {}
        }
    }
    if cap_warn {
        state.push_log(
            LogLevel::Warn,
            format!("Input limit reached ({MAX_INPUT_BYTES} bytes)."),
        );
    }
    KeyAction::None
}

fn submit_active_modal(state: &mut TuiState, now: Instant) -> KeyAction {
    if state.is_confirm_debounced(now) {
        if let Some(ref mut modal) = state.modal {
            modal.set_error(Some(
                "Confirmation just appeared — wait 500ms and press Enter again.".to_owned(),
            ));
        }
        return KeyAction::None;
    }

    let Some(modal_snapshot) = state.modal.clone() else {
        return KeyAction::None;
    };

    let confirm_decision = match &modal_snapshot {
        ModalState::ApproveKnock { input, .. }
        | ModalState::ApproveEscalation { input, .. }
        | ModalState::ApproveOwnerDeviceAdd { input, .. }
        | ModalState::ApproveBackfill { input, .. }
        | ModalState::KickDevice { input, .. }
        | ModalState::RemoveShare { input, .. } => {
            Some(evaluate_modal_confirmation(&modal_snapshot, &input.text))
        }
        _ => None,
    };

    match modal_snapshot {
        ModalState::ApproveKnock {
            pen_slug,
            door_id_hex,
            knock_id,
            door_kind,
            handle,
            device_name,
            fingerprint,
            wants_host,
            is_owner_handle_collision,
            from_live_door,
            ..
        } => match confirm_decision.expect("confirmation modal") {
            ModalConfirmDecision::Confirmed => {
                if door_kind == DoorKind::JoinPen && is_owner_handle_collision {
                    state.open_modal_at(
                        ModalState::ApproveEscalation {
                            pen_slug,
                            door_id_hex,
                            knock_id,
                            handle,
                            device_name,
                            fingerprint,
                            required_token: "OWNER-HANDLE",
                            from_live_door,
                            backfill_only: false,
                            input: ModalInput::default(),
                            error: None,
                        },
                        now,
                    );
                    return KeyAction::None;
                }
                if door_kind == DoorKind::JoinPen && wants_host {
                    state.open_modal_at(
                        ModalState::ApproveEscalation {
                            pen_slug,
                            door_id_hex,
                            knock_id,
                            handle,
                            device_name,
                            fingerprint,
                            required_token: "SERVER",
                            from_live_door,
                            backfill_only: false,
                            input: ModalInput::default(),
                            error: None,
                        },
                        now,
                    );
                    return KeyAction::None;
                }
                state.close_modal();
                if from_live_door {
                    KeyAction::ResolveLiveKnock {
                        pen_slug,
                        door_id_hex,
                        decision: DoorKnockDecision::Approve {
                            knock_id,
                            confirm_server: None,
                            confirm_owner_handle: false,
                        },
                    }
                } else if door_kind == DoorKind::JoinPen {
                    KeyAction::CommitJoinApproval {
                        pen_slug,
                        door_id_hex,
                        knock_id,
                        confirm_server: None,
                        confirm_owner_handle: false,
                    }
                } else {
                    KeyAction::CommitAddOwnForward {
                        pen_slug,
                        door_id_hex,
                        knock_id,
                    }
                }
            }
            ModalConfirmDecision::Declined => {
                state.close_modal();
                if from_live_door {
                    KeyAction::ResolveLiveKnock {
                        pen_slug,
                        door_id_hex,
                        decision: DoorKnockDecision::Decline { knock_id },
                    }
                } else {
                    state.push_log(LogLevel::Warn, "Skipped join request.");
                    state.set_toast(LogLevel::Warn, "Skipped join request.", now);
                    KeyAction::None
                }
            }
            ModalConfirmDecision::Invalid(err) => {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(err));
                }
                KeyAction::None
            }
        },
        ModalState::ApproveEscalation {
            pen_slug,
            door_id_hex,
            knock_id,
            handle,
            device_name,
            required_token,
            from_live_door,
            backfill_only,
            ..
        } => match confirm_decision.expect("confirmation modal") {
            ModalConfirmDecision::Confirmed => {
                state.close_modal();
                let confirm_server = (required_token == "SERVER").then(|| "SERVER".to_owned());
                let confirm_owner_handle = required_token == "OWNER-HANDLE";
                if backfill_only {
                    KeyAction::CommitJoinBackfill {
                        pen_slug,
                        door_id_hex,
                        knock_id,
                        handle,
                        device_name,
                        confirm_owner_handle,
                    }
                } else if from_live_door {
                    KeyAction::ResolveLiveKnock {
                        pen_slug,
                        door_id_hex,
                        decision: DoorKnockDecision::Approve {
                            knock_id,
                            confirm_server,
                            confirm_owner_handle,
                        },
                    }
                } else {
                    KeyAction::CommitJoinApproval {
                        pen_slug,
                        door_id_hex,
                        knock_id,
                        confirm_server,
                        confirm_owner_handle,
                    }
                }
            }
            ModalConfirmDecision::Declined => {
                state.close_modal();
                state.push_log(
                    LogLevel::Warn,
                    format!("Approval declined (required {required_token})."),
                );
                if from_live_door {
                    KeyAction::ResolveLiveKnock {
                        pen_slug,
                        door_id_hex,
                        decision: DoorKnockDecision::Decline { knock_id },
                    }
                } else {
                    KeyAction::None
                }
            }
            ModalConfirmDecision::Invalid(err) => {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(err));
                }
                KeyAction::None
            }
        },
        ModalState::ApproveOwnerDeviceAdd {
            pen_slug,
            msg_id_hex,
            ..
        } => match confirm_decision.expect("confirmation modal") {
            ModalConfirmDecision::Confirmed => {
                state.close_modal();
                KeyAction::CommitOwnerDeviceAdd {
                    pen_slug,
                    msg_id_hex,
                }
            }
            ModalConfirmDecision::Declined => {
                state.close_modal();
                state.push_log(LogLevel::Warn, "Owner device-add request skipped.");
                state.set_toast(LogLevel::Warn, "Skipped device-add request.", now);
                KeyAction::None
            }
            ModalConfirmDecision::Invalid(err) => {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(err));
                }
                KeyAction::None
            }
        },
        ModalState::ApproveBackfill {
            pen_slug,
            door_id_hex,
            knock_id,
            handle,
            device_name,
            is_owner_handle_collision,
            ..
        } => match confirm_decision.expect("confirmation modal") {
            ModalConfirmDecision::Confirmed => {
                state.close_modal();
                KeyAction::CommitJoinBackfill {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    handle,
                    device_name,
                    confirm_owner_handle: is_owner_handle_collision,
                }
            }
            ModalConfirmDecision::Declined => {
                state.close_modal();
                state.push_log(LogLevel::Warn, "Directory backfill skipped.");
                state.set_toast(LogLevel::Warn, "Skipped directory backfill.", now);
                KeyAction::None
            }
            ModalConfirmDecision::Invalid(err) => {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(err));
                }
                KeyAction::None
            }
        },
        ModalState::KickDevice {
            pen_slug,
            handle,
            device_name,
            device_pubkey_hex,
            ..
        } => match confirm_decision.expect("confirmation modal") {
            ModalConfirmDecision::Confirmed => {
                state.close_modal();
                let target_summary = format!(
                    "@{} / {}",
                    sanitize_single_line(&handle),
                    sanitize_single_line(&device_name)
                );
                KeyAction::KickDevice {
                    pen_slug,
                    device_pubkey_hex,
                    target_summary,
                }
            }
            ModalConfirmDecision::Declined => {
                state.close_modal();
                state.push_log(LogLevel::Warn, "Kick canceled.");
                KeyAction::None
            }
            ModalConfirmDecision::Invalid(err) => {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(err));
                }
                KeyAction::None
            }
        },
        ModalState::RemoveShare {
            pen_slug,
            share_slug,
            ..
        } => match confirm_decision.expect("confirmation modal") {
            ModalConfirmDecision::Confirmed => {
                state.close_modal();
                KeyAction::RemoveShare {
                    pen_slug,
                    share_slug,
                }
            }
            ModalConfirmDecision::Declined => {
                state.close_modal();
                KeyAction::None
            }
            ModalConfirmDecision::Invalid(err) => {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(err));
                }
                KeyAction::None
            }
        },
        ModalState::NewShare {
            pen_slug,
            slug,
            target,
            display_name,
            ..
        } => {
            let slug_clean = slug.text.trim().to_ascii_lowercase();
            if let Err(err) = ShareLabel::new(&slug_clean, &pen_slug) {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(sanitize_single_line(&err.to_string())));
                }
                return KeyAction::None;
            }
            let target_clean = target.text.trim().to_owned();
            if target_clean.is_empty() {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(
                        "Target (http://127.0.0.1:PORT or /local/dir) is required.".to_owned(),
                    ));
                }
                return KeyAction::None;
            }
            let display_opt = {
                let d = display_name.text.trim();
                (!d.is_empty()).then(|| d.to_owned())
            };
            state.close_modal();
            KeyAction::PublishShare {
                pen_slug,
                slug: slug_clean,
                target: target_clean,
                display_name: display_opt,
            }
        }
        ModalState::ComposeMessage {
            pen_slug,
            is_owner,
            mode,
            recipient,
            body,
            pinned,
            ..
        } => {
            let body_clean = body.text.trim().to_owned();
            if body_clean.is_empty() {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some("Message cannot be empty.".to_owned()));
                }
                return KeyAction::None;
            }
            match mode {
                ComposeMode::Direct => {
                    let rec_clean = recipient.text.trim().trim_start_matches('@').to_owned();
                    if rec_clean.is_empty() {
                        if let Some(ref mut m) = state.modal {
                            m.set_error(Some("Recipient @handle is required.".to_owned()));
                        }
                        return KeyAction::None;
                    }
                    state.close_modal();
                    KeyAction::SendDm {
                        pen_slug,
                        recipient: rec_clean,
                        body: body_clean,
                    }
                }
                ComposeMode::Shout => {
                    state.close_modal();
                    KeyAction::SendShout {
                        pen_slug,
                        body: body_clean,
                        pinned: pinned && is_owner,
                    }
                }
            }
        }
        ModalState::OpenDoorConfig { .. }
        | ModalState::OpenDoorAlreadyExists { .. }
        | ModalState::OpenDoorLive { .. }
        | ModalState::Help => KeyAction::None,
    }
}
