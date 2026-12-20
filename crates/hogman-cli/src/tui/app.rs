//! TTY guard, panic-safe terminal lifecycle, crossterm event loop, and door-session hook points.

use std::fmt;
use std::future::Future;
use std::io::{self, IsTerminal};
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
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::cli::CliContext;

use super::commands::{
    CommandContext, CommandOutcome, execute_pending_confirmation, execute_slash_command,
    parse_slash_command,
};
use super::render::render;
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{ActiveDoorView, LogLevel, TuiSnapshot, TuiState, load_tui_snapshot};
use super::theme::Theme;
use super::tracing_sink::{activate_tui_tracing_sink, deactivate_tui_tracing_sink};

static TUI_PANICKED: AtomicBool = AtomicBool::new(false);

/// Asynchronous event emitted by a live [`DoorController`] implementation (wired in Wave 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorEvent {
    Opened(ActiveDoorView),
    Updated(ActiveDoorView),
    Log(LogLevel, String),
    Closed(String),
}

/// Boxed `Send` future alias used by [`DoorController`].
pub type DoorFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Clean hook interface decoupling the TUI event loop from `ops::door::DoorSession`.
///
/// Wave 2 plugs in a real `DoorController` backed by `ops::door::DoorSession` with zero refactor
/// to `render.rs`, `commands.rs`, or the event loop.
pub trait DoorController: fmt::Debug + Send {
    /// Opens a Timed Door for `pen_slug` with optional maximum lifetime in seconds.
    fn open<'a>(
        &'a mut self,
        pen_slug: &'a str,
        max_duration_secs: Option<u64>,
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>>;

    /// Explicitly closes the active Timed Door, if any.
    fn close<'a>(&'a mut self) -> DoorFuture<'a, anyhow::Result<()>>;

    /// Approves or rejects a pending Timed Door knock identified by `knock_id`.
    fn resolve_knock<'a>(
        &'a mut self,
        knock_id: &'a str,
        approved: bool,
    ) -> DoorFuture<'a, anyhow::Result<()>>;

    /// Non-blockingly drains the next queued [`DoorEvent`], if available.
    fn poll_event(&mut self) -> Option<DoorEvent>;

    /// Gracefully closes any active door session before the terminal exits.
    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, ()>;
}

/// Default placeholder [`DoorController`] used when no live `DoorSession` is attached.
#[derive(Debug, Default)]
pub struct NoopDoorController;

impl DoorController for NoopDoorController {
    fn open<'a>(
        &'a mut self,
        pen_slug: &'a str,
        _max_duration_secs: Option<u64>,
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>> {
        let pen = pen_slug.to_owned();
        Box::pin(async move {
            bail!(
                "Timed Door controller is not attached in this build; run `hogman open --pen {pen}` directly"
            )
        })
    }

    fn close<'a>(&'a mut self) -> DoorFuture<'a, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn resolve_knock<'a>(
        &'a mut self,
        _knock_id: &'a str,
        _approved: bool,
    ) -> DoorFuture<'a, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn poll_event(&mut self) -> Option<DoorEvent> {
        None
    }

    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Idempotently restores raw mode, bracketed paste, alternate screen, cursor visibility, and
/// routes `tracing` back to `stderr`.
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

        // Route tracing away from stderr before transitioning terminal modes.
        activate_tui_tracing_sink(tracing_tx);

        // Install restoration hook first, then transition terminal modes.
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

/// Starts `hogman vt100` with an injected [`DoorController`].
pub(crate) async fn run_terminal_with_door(
    ctx: &CliContext,
    pen: Option<String>,
    refresh_secs: u64,
    mut door: Box<dyn DoorController>,
) -> anyhow::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "hogman vt100 requires an interactive TTY; use hogman status for non-interactive output"
        );
    }

    let theme = Theme::from_env();
    let refresh_dur = Duration::from_secs(refresh_secs.clamp(2, 300));
    let cmd_ctx = CommandContext {
        state_dir: &ctx.state_dir,
        using_default_state_dir: ctx.using_default_state_dir,
        allow_insecure_http: ctx.allow_insecure_http,
        config: &ctx.config,
    };

    let initial_snapshot = load_tui_snapshot(
        cmd_ctx.state_dir,
        cmd_ctx.using_default_state_dir,
        cmd_ctx.allow_insecure_http,
        cmd_ctx.config,
        pen.as_deref(),
        true,
        true,
    )
    .await;
    let mut state = TuiState::new(pen, initial_snapshot);
    state.push_log(
        LogLevel::Info,
        "Welcome to HÖGMAN VT100. Type /help for commands.",
    );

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

    let mut refresh_ticker = tokio::time::interval(refresh_dur);
    refresh_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    refresh_ticker.tick().await;
    let mut refresh_task: Option<JoinHandle<TuiSnapshot>> = None;
    let mut refresh_tick_count: u64 = 0;

    let mut door_poll_ticker = tokio::time::interval(Duration::from_millis(200));
    door_poll_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let loop_result: anyhow::Result<()> = loop {
        if TUI_PANICKED.load(Ordering::SeqCst) {
            break Ok(());
        }
        drain_tracing_logs(&mut state, &mut tracing_rx);
        drain_door_events(&mut state, door.as_mut());

        if let Err(err) = terminal.draw(|frame| render(frame, &state, &theme)) {
            break Err(err.into());
        }

        if state.should_quit {
            break Ok(());
        }

        tokio::select! {
            maybe_ev = ev_rx.recv() => {
                let Some(ev) = maybe_ev else {
                    break Ok(());
                };
                match ev {
                    Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                        let maybe_outcome = tokio::select! {
                            outcome = handle_key_event(&mut state, &cmd_ctx, key.code, key.modifiers) => Some(outcome),
                            _ = wait_for_ctrl_c(&mut ev_rx) => {
                                state.should_quit = true;
                                None
                            }
                        };
                        if let Some(outcome) = maybe_outcome {
                            tokio::select! {
                                res = apply_outcome(&mut state, &cmd_ctx, door.as_mut(), outcome) => {
                                    if let Err(err) = res {
                                        state.push_log(LogLevel::Error, format_safe_error("Error", err));
                                    }
                                }
                                _ = wait_for_ctrl_c(&mut ev_rx) => {
                                    state.should_quit = true;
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
            maybe_line = tracing_rx.recv() => {
                if let Some(line) = maybe_line {
                    state.push_log(LogLevel::Warn, sanitize_single_line(&line));
                }
            }
            _ = refresh_ticker.tick() => {
                if refresh_task.is_none() {
                    refresh_tick_count = refresh_tick_count.wrapping_add(1);
                    let include_inactive = refresh_tick_count.is_multiple_of(12);
                    let state_dir = cmd_ctx.state_dir.to_path_buf();
                    let using_default_state_dir = cmd_ctx.using_default_state_dir;
                    let allow_insecure_http = cmd_ctx.allow_insecure_http;
                    let config = cmd_ctx.config.clone();
                    let active_pen = state.active_pen.clone();
                    refresh_task = Some(tokio::spawn(async move {
                        load_tui_snapshot(
                            &state_dir,
                            using_default_state_dir,
                            allow_insecure_http,
                            &config,
                            active_pen.as_deref(),
                            true,
                            include_inactive,
                        )
                        .await
                    }));
                }
            }
            res = async {
                refresh_task.as_mut().expect("guarded by if").await
            }, if refresh_task.is_some() => {
                refresh_task = None;
                if let Ok(next) = res {
                    state.apply_snapshot(next);
                }
            }
            _ = door_poll_ticker.tick() => {
                drain_door_events(&mut state, door.as_mut());
            }
        }
    };

    if let Some(task) = refresh_task {
        task.abort();
    }
    door.shutdown().await;
    stop_flag.store(true, Ordering::Relaxed);
    let _ = reader_handle.join();
    guard.restore();

    loop_result
}

fn is_ctrl_c(ev: &Event) -> bool {
    matches!(
        ev,
        Event::Key(key)
            if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat)
                && key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
    )
}

async fn wait_for_ctrl_c(ev_rx: &mut mpsc::Receiver<Event>) {
    while let Some(ev) = ev_rx.recv().await {
        if is_ctrl_c(&ev) {
            return;
        }
    }
}

fn drain_tracing_logs(state: &mut TuiState, tracing_rx: &mut mpsc::UnboundedReceiver<String>) {
    while let Ok(line) = tracing_rx.try_recv() {
        state.push_log(LogLevel::Warn, sanitize_single_line(&line));
    }
}

/// Handles a bracketed paste event fail-closed:
/// - Refused completely during active confirmation prompts.
/// - Rejected completely if it contains `\r` or `\n` (prevents newline injection / auto-submit).
/// - Otherwise sanitized as a single line and inserted at the cursor without submitting.
pub(crate) fn handle_paste_event(state: &mut TuiState, raw: &str) {
    if state.pending_confirm.is_some() {
        state.push_log(
            LogLevel::Warn,
            "Paste disabled during confirmation prompts — type your answer manually.",
        );
        return;
    }
    if raw.contains('\r') || raw.contains('\n') {
        state.push_log(
            LogLevel::Warn,
            "Multi-line paste rejected — paste one line at a time.",
        );
        return;
    }
    let clean = sanitize_single_line(raw);
    for ch in clean.chars() {
        state.insert_char(ch);
    }
}

fn drain_door_events(state: &mut TuiState, door: &mut dyn DoorController) {
    drain_door_events_at(state, door, Instant::now());
}

pub(crate) fn drain_door_events_at(
    state: &mut TuiState,
    door: &mut dyn DoorController,
    now: Instant,
) {
    while let Some(ev) = door.poll_event() {
        match ev {
            DoorEvent::Opened(view) => {
                state.active_door = Some(view);
            }
            DoorEvent::Updated(view) => {
                if let Some(knock) = view.pending_sas.clone() {
                    state.prune_stale_door_knock(Some(&knock.knock_id), now);
                    state.enqueue_or_install_door_knock(&view.pen_slug, knock, now);
                } else {
                    state.prune_stale_door_knock(None, now);
                }
                state.active_door = Some(view);
            }
            DoorEvent::Log(level, msg) => {
                state.push_log(level, sanitize_single_line(&msg));
            }
            DoorEvent::Closed(reason) => {
                state.active_door = None;
                state.prune_stale_door_knock(None, now);
                state.push_log(
                    LogLevel::Warn,
                    format!("Door closed: {}", sanitize_single_line(&reason)),
                );
            }
        }
    }
}

pub(crate) async fn handle_key_event(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    code: KeyCode,
    modifiers: KeyModifiers,
) -> CommandOutcome {
    handle_key_event_at(state, ctx, code, modifiers, Instant::now()).await
}

pub(crate) async fn handle_key_event_at(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    code: KeyCode,
    modifiers: KeyModifiers,
    now: Instant,
) -> CommandOutcome {
    if modifiers.contains(KeyModifiers::CONTROL)
        && matches!(code, KeyCode::Char('c') | KeyCode::Char('C'))
    {
        state.should_quit = true;
        return CommandOutcome::Quit;
    }

    match code {
        KeyCode::Enter => {
            if state.is_confirm_debounced(now) {
                state.push_log(
                    LogLevel::Info,
                    "Confirmation just appeared — wait a moment and press Enter again.",
                );
                return CommandOutcome::None;
            }
            let line = state.take_input();
            if state.pending_confirm.is_some() {
                state.push_log(
                    LogLevel::Command,
                    format!("> {}", sanitize_single_line(&line)),
                );
                return execute_pending_confirmation(state, ctx, &line).await;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return CommandOutcome::None;
            }
            state.push_history(trimmed.to_owned());
            state.push_log(
                LogLevel::Command,
                format!("hogman> {}", sanitize_single_line(trimmed)),
            );
            state.scroll_bottom();
            match parse_slash_command(trimmed) {
                Ok(cmd) => execute_slash_command(state, ctx, cmd).await,
                Err(err) => {
                    state.push_log(LogLevel::Error, sanitize_single_line(&err));
                    CommandOutcome::None
                }
            }
        }
        KeyCode::Tab if state.pending_confirm.is_none() => {
            if let Some(next_pen) = state.cycle_pen() {
                state.push_log(
                    LogLevel::Info,
                    format!(
                        "Switched active pen to '{}'.",
                        sanitize_single_line(&next_pen)
                    ),
                );
                CommandOutcome::RefreshSnapshot
            } else {
                CommandOutcome::None
            }
        }
        KeyCode::BackTab if state.pending_confirm.is_none() => {
            if let Some(prev_pen) = state.cycle_pen_prev() {
                state.push_log(
                    LogLevel::Info,
                    format!(
                        "Switched active pen to '{}'.",
                        sanitize_single_line(&prev_pen)
                    ),
                );
                CommandOutcome::RefreshSnapshot
            } else {
                CommandOutcome::None
            }
        }
        KeyCode::Char(ch @ '1'..='9')
            if modifiers.contains(KeyModifiers::ALT)
                && !modifiers.contains(KeyModifiers::CONTROL)
                && state.pending_confirm.is_none() =>
        {
            let idx = usize::from(ch as u8 - b'1');
            if let Some(target_pen) = state.select_pen_index(idx) {
                state.push_log(
                    LogLevel::Info,
                    format!(
                        "Switched active pen to '{}'.",
                        sanitize_single_line(&target_pen)
                    ),
                );
                CommandOutcome::RefreshSnapshot
            } else {
                CommandOutcome::None
            }
        }
        KeyCode::PageUp => {
            state.scroll_up(8);
            CommandOutcome::None
        }
        KeyCode::PageDown => {
            state.scroll_down(8);
            CommandOutcome::None
        }
        KeyCode::Up => {
            state.history_prev();
            CommandOutcome::None
        }
        KeyCode::Down => {
            state.history_next();
            CommandOutcome::None
        }
        KeyCode::Left => {
            state.move_left();
            CommandOutcome::None
        }
        KeyCode::Right => {
            state.move_right();
            CommandOutcome::None
        }
        KeyCode::Home => {
            state.move_home();
            CommandOutcome::None
        }
        KeyCode::End => {
            state.move_end();
            CommandOutcome::None
        }
        KeyCode::Backspace => {
            state.backspace();
            CommandOutcome::None
        }
        KeyCode::Delete => {
            state.delete_char();
            CommandOutcome::None
        }
        KeyCode::Char(ch)
            if !modifiers.contains(KeyModifiers::CONTROL)
                && !modifiers.contains(KeyModifiers::ALT) =>
        {
            state.insert_char(ch);
            CommandOutcome::None
        }
        _ => CommandOutcome::None,
    }
}

async fn apply_outcome(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    door: &mut dyn DoorController,
    outcome: CommandOutcome,
) -> anyhow::Result<()> {
    match outcome {
        CommandOutcome::None => {}
        CommandOutcome::RefreshSnapshot => {
            let next = load_tui_snapshot(
                ctx.state_dir,
                ctx.using_default_state_dir,
                ctx.allow_insecure_http,
                ctx.config,
                state.active_pen.as_deref(),
                true,
                true,
            )
            .await;
            state.apply_snapshot(next);
        }
        CommandOutcome::OpenDoor { max_duration_secs } => {
            let Some(pen_slug) = state.active_pen.clone() else {
                state.push_log(LogLevel::Error, "No active pen selected for /open.");
                return Ok(());
            };
            match door.open(&pen_slug, max_duration_secs).await {
                Ok(view) => {
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Door open for '{}' — join code: {}",
                            sanitize_single_line(&view.pen_slug),
                            sanitize_single_line(&view.door_code)
                        ),
                    );
                    state.active_door = Some(view);
                }
                Err(err) => {
                    state.push_log(LogLevel::Error, sanitize_single_line(&err.to_string()));
                }
            }
        }
        CommandOutcome::CloseDoor => {
            door.close().await?;
            if state.active_door.take().is_some() {
                state.push_log(LogLevel::Info, "Door closed.");
            } else {
                state.push_log(LogLevel::Info, "No active door is open.");
            }
        }
        CommandOutcome::ResolveDoorKnock { knock_id, approved } => {
            door.resolve_knock(&knock_id, approved).await?;
            if let Some(ref mut view) = state.active_door
                && view
                    .pending_sas
                    .as_ref()
                    .is_some_and(|k| k.knock_id == knock_id)
            {
                view.pending_sas = None;
            }
        }
        CommandOutcome::Quit => {
            state.should_quit = true;
        }
    }
    Ok(())
}
