//! TTY guard, panic-safe terminal lifecycle, crossterm event loop, and door-session hook points.

use std::fmt;
use std::future::Future;
use std::io::{self, IsTerminal};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::bail;
use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

use crate::cli::CliContext;

use super::commands::{
    CommandContext, CommandOutcome, execute_pending_confirmation, execute_slash_command,
    parse_slash_command,
};
use super::render::render;
use super::state::{ActiveDoorView, LogLevel, PendingConfirmation, TuiState, load_tui_snapshot};
use super::theme::Theme;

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

/// Idempotently restores raw mode, alternate screen, and cursor visibility.
fn restore_terminal_best_effort(restored: &AtomicBool) {
    if restored.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
}

/// RAII guard guaranteeing terminal restoration on normal exit, error return, and panic.
struct TerminalGuard {
    restored: Arc<AtomicBool>,
}

impl TerminalGuard {
    fn enter() -> anyhow::Result<(Terminal<CrosstermBackend<io::Stdout>>, Self)> {
        let restored = Arc::new(AtomicBool::new(false));
        let hook_restored = Arc::clone(&restored);
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal_best_effort(&hook_restored);
            prev_hook(info);
        }));

        // Install restoration hook first, then transition terminal modes.
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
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
    )
    .await;
    let mut state = TuiState::new(pen, initial_snapshot);
    state.push_log(
        LogLevel::Info,
        "Welcome to HÖGMAN VT100. Type /help for commands.",
    );

    let (mut terminal, guard) = TerminalGuard::enter()?;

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

    let mut door_poll_ticker = tokio::time::interval(Duration::from_millis(200));
    door_poll_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let loop_result: anyhow::Result<()> = loop {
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
                if let Event::Key(key) = ev
                    && matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat)
                {
                    let outcome = handle_key_event(&mut state, &cmd_ctx, key.code, key.modifiers).await;
                    if let Err(err) = apply_outcome(&mut state, &cmd_ctx, door.as_mut(), outcome).await {
                        state.push_log(LogLevel::Error, err.to_string());
                    }
                }
            }
            _ = refresh_ticker.tick() => {
                let next = load_tui_snapshot(
                    cmd_ctx.state_dir,
                    cmd_ctx.using_default_state_dir,
                    cmd_ctx.allow_insecure_http,
                    cmd_ctx.config,
                    state.active_pen.as_deref(),
                    true,
                )
                .await;
                state.apply_snapshot(next);
            }
            _ = door_poll_ticker.tick() => {
                drain_door_events(&mut state, door.as_mut());
            }
        }
    };

    door.shutdown().await;
    stop_flag.store(true, Ordering::Relaxed);
    let _ = reader_handle.join();
    guard.restore();

    loop_result
}

fn drain_door_events(state: &mut TuiState, door: &mut dyn DoorController) {
    while let Some(ev) = door.poll_event() {
        match ev {
            DoorEvent::Opened(view) => {
                state.active_door = Some(view);
            }
            DoorEvent::Updated(view) => {
                if let Some(ref knock) = view.pending_sas {
                    let already_prompting = matches!(
                        state.pending_confirm.as_ref(),
                        Some(PendingConfirmation::DoorKnock { knock_id, .. })
                            if knock_id == &knock.knock_id
                    );
                    if !already_prompting {
                        state.pending_confirm = Some(PendingConfirmation::DoorKnock {
                            knock_id: knock.knock_id.clone(),
                            pen_slug: view.pen_slug.clone(),
                            handle: knock.handle.clone(),
                            device_name: knock.device_name.clone(),
                            sas_code: knock.sas_code.clone(),
                            is_owner_own_device: knock.is_owner_own_device,
                        });
                    }
                }
                state.active_door = Some(view);
            }
            DoorEvent::Log(level, msg) => {
                state.push_log(level, msg);
            }
            DoorEvent::Closed(reason) => {
                state.active_door = None;
                if matches!(
                    state.pending_confirm,
                    Some(PendingConfirmation::DoorKnock { .. })
                ) {
                    state.pending_confirm = None;
                }
                state.push_log(LogLevel::Warn, format!("Door closed: {reason}"));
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
    if modifiers.contains(KeyModifiers::CONTROL)
        && matches!(code, KeyCode::Char('c') | KeyCode::Char('C'))
    {
        state.should_quit = true;
        return CommandOutcome::Quit;
    }

    match code {
        KeyCode::Enter => {
            let line = state.take_input();
            if state.pending_confirm.is_some() {
                state.push_log(LogLevel::Command, format!("> {line}"));
                return execute_pending_confirmation(state, ctx, &line).await;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return CommandOutcome::None;
            }
            state.push_history(trimmed.to_owned());
            state.push_log(LogLevel::Command, format!("hogman> {trimmed}"));
            state.scroll_bottom();
            match parse_slash_command(trimmed) {
                Ok(cmd) => execute_slash_command(state, ctx, cmd).await,
                Err(err) => {
                    state.push_log(LogLevel::Error, err);
                    CommandOutcome::None
                }
            }
        }
        KeyCode::Tab if state.pending_confirm.is_none() => {
            if let Some(next_pen) = state.cycle_pen() {
                state.push_log(
                    LogLevel::Info,
                    format!("Switched active pen to '{next_pen}'."),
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
                    format!("Switched active pen to '{prev_pen}'."),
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
                    format!("Switched active pen to '{target_pen}'."),
                );
                CommandOutcome::RefreshSnapshot
            } else {
                CommandOutcome::None
            }
        }
        KeyCode::Char(ch @ '1'..='9')
            if !modifiers.contains(KeyModifiers::CONTROL)
                && !modifiers.contains(KeyModifiers::ALT)
                && state.input.is_empty()
                && state.pending_confirm.is_none() =>
        {
            let idx = usize::from(ch as u8 - b'1');
            if let Some(target_pen) = state.select_pen_index(idx) {
                state.push_log(
                    LogLevel::Info,
                    format!("Switched active pen to '{target_pen}'."),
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
                            view.pen_slug, view.door_code
                        ),
                    );
                    state.active_door = Some(view);
                }
                Err(err) => {
                    state.push_log(LogLevel::Error, err.to_string());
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
