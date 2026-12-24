//! TTY guard, panic-safe terminal lifecycle, crossterm event loop, and door-session hook points.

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
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::buffer::CellDiffOption;
use ratatui::layout::Position;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::cli::CliContext;

use super::commands::{
    CommandContext, CommandOutcome, SlashCommand, execute_pending_confirmation,
    execute_slash_command, format_in_flight_interrupt_warning, parse_slash_command,
};
use super::osc8::{Osc8Link, emit_osc8_links};
use super::render::{HitTarget, RenderOutput, render_with_output};
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{
    ActiveDoorView, LogLevel, MAX_INPUT_BYTES, TuiSnapshot, TuiState, build_admin_overlay_entries,
    load_tui_snapshot,
};
use super::theme::Theme;
use super::tracing_sink::{activate_tui_tracing_sink, deactivate_tui_tracing_sink};

static TUI_PANICKED: AtomicBool = AtomicBool::new(false);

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
        typed_sas: String,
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
    ///
    /// Returns `None` if no door was open, `Some(Ok(msg))` with a summary line to print on stdout,
    /// or `Some(Err(err))` on error.
    fn shutdown<'a>(&'a mut self) -> DoorFuture<'a, Option<anyhow::Result<String>>>;
}

/// Returns an error if the panic hook recorded an internal TUI panic (`N1`).
pub(crate) fn check_tui_panicked(panicked: bool) -> anyhow::Result<()> {
    if panicked {
        bail!("hogman vt100 terminated after internal panic");
    }
    Ok(())
}

/// Idempotently restores mouse capture, bracketed paste, raw mode, alternate screen, cursor
/// visibility, and routes `tracing` back to `stderr` (`N2`).
fn restore_terminal_best_effort(restored: &AtomicBool) {
    if restored.swap(true, Ordering::SeqCst) {
        return;
    }
    deactivate_tui_tracing_sink();
    let _ = disable_raw_mode();
    let _ = execute!(
        io::stdout(),
        DisableMouseCapture,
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

fn sync_mouse_capture(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    mouse_enabled: &mut bool,
    want_enabled: bool,
) -> io::Result<()> {
    if *mouse_enabled == want_enabled {
        return Ok(());
    }
    if want_enabled {
        execute!(terminal.backend_mut(), EnableMouseCapture)?;
    } else {
        execute!(terminal.backend_mut(), DisableMouseCapture)?;
    }
    *mouse_enabled = want_enabled;
    Ok(())
}

/// Performs a single-flush draw cycle with safe post-draw OSC 8 hyperlink emission (`#4904`).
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
        "Welcome to HÖGMAN VT100. Type /help for commands or press Ctrl-A for admin.",
    );
    state.record_snapshot_diagnostics(None, &[]);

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

    let mut mouse_enabled = false;
    let mut prev_links: Vec<Osc8Link> = Vec::new();
    let mut last_render_output: RenderOutput;

    let loop_result: anyhow::Result<()> = loop {
        if let Err(err) = check_tui_panicked(TUI_PANICKED.load(Ordering::SeqCst)) {
            break Err(err);
        }
        drain_tracing_logs(&mut state, &mut tracing_rx);
        drain_door_events(&mut state, door.as_mut());

        if let Err(err) = sync_mouse_capture(
            &mut terminal,
            &mut mouse_enabled,
            state.pending_confirm.is_none(),
        ) {
            break Err(err.into());
        }

        match draw_frame_with_osc8(&mut terminal, &state, &theme, &mut prev_links) {
            Ok(out) => last_render_output = out,
            Err(err) => break Err(err.into()),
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
                    Event::Key(key)
                        if key.kind == KeyEventKind::Press
                            || (key.kind == KeyEventKind::Repeat && key.code != KeyCode::Enter) =>
                    {
                        let action = prepare_key_event_at(
                            &mut state,
                            key.code,
                            key.modifiers,
                            Instant::now(),
                        );
                        match action {
                            PreparedKeyAction::Done(outcome) => {
                                if outcome != CommandOutcome::None {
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
                            PreparedKeyAction::RunSlash { cmd, busy_label } => {
                                if let Some(label) = busy_label {
                                    let mut spinner_view = state.clone();
                                    spinner_view.busy_status = Some((label, 0));
                                    let outcome_res = run_with_tui_spinner(
                                        &mut terminal,
                                        &mut spinner_view,
                                        &theme,
                                        &mut prev_links,
                                        &mut ev_rx,
                                        async {
                                            let outcome =
                                                execute_slash_command(&mut state, &cmd_ctx, cmd)
                                                    .await;
                                            apply_outcome(
                                                &mut state,
                                                &cmd_ctx,
                                                door.as_mut(),
                                                outcome,
                                            )
                                            .await
                                        },
                                    )
                                    .await;
                                    match outcome_res {
                                        Some(Ok(())) => {}
                                        Some(Err(err)) => {
                                            state.push_log(
                                                LogLevel::Error,
                                                format_safe_error("Error", err),
                                            );
                                        }
                                        None => {
                                            state.should_quit = true;
                                        }
                                    }
                                } else {
                                    let work_res = tokio::select! {
                                        res = async {
                                            let outcome =
                                                execute_slash_command(&mut state, &cmd_ctx, cmd)
                                                    .await;
                                            apply_outcome(
                                                &mut state,
                                                &cmd_ctx,
                                                door.as_mut(),
                                                outcome,
                                            )
                                            .await
                                        } => Some(res),
                                        _ = wait_for_ctrl_c(&mut ev_rx) => None,
                                    };
                                    match work_res {
                                        Some(Ok(())) => {}
                                        Some(Err(err)) => {
                                            state.push_log(
                                                LogLevel::Error,
                                                format_safe_error("Error", err),
                                            );
                                        }
                                        None => {
                                            state.should_quit = true;
                                        }
                                    }
                                }
                            }
                            PreparedKeyAction::RunConfirm { line, busy_label } => {
                                let mut spinner_view = state.clone();
                                spinner_view.busy_status = Some((busy_label, 0));
                                let outcome_res = run_with_tui_spinner(
                                    &mut terminal,
                                    &mut spinner_view,
                                    &theme,
                                    &mut prev_links,
                                    &mut ev_rx,
                                    async {
                                        let outcome =
                                            execute_pending_confirmation(&mut state, &cmd_ctx, &line)
                                                .await;
                                        apply_outcome(
                                            &mut state,
                                            &cmd_ctx,
                                            door.as_mut(),
                                            outcome,
                                        )
                                        .await
                                    },
                                )
                                .await;
                                match outcome_res {
                                    Some(Ok(())) => {}
                                    Some(Err(err)) => {
                                        state.push_log(
                                            LogLevel::Error,
                                            format_safe_error("Error", err),
                                        );
                                    }
                                    None => {
                                        state.should_quit = true;
                                    }
                                }
                            }
                        }
                    }
                    Event::Mouse(mouse) => {
                        let outcome = handle_mouse_event(&mut state, mouse, &last_render_output);
                        if outcome != CommandOutcome::None {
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
                match res {
                    Ok(next) => state.apply_snapshot(next),
                    Err(err) => state.push_log(
                        LogLevel::Error,
                        format_safe_error("Background refresh failed", err),
                    ),
                }
            }
            _ = door_poll_ticker.tick() => {
                drain_door_events(&mut state, door.as_mut());
            }
        }

        if let Err(err) = check_tui_panicked(TUI_PANICKED.load(Ordering::SeqCst)) {
            break Err(err);
        }
    };

    // N2: Abort background work, stop/join input reader, and restore terminal FIRST before
    // running potentially slow network shutdown for an open Timed Door.
    if let Some(task) = refresh_task {
        task.abort();
    }
    stop_flag.store(true, Ordering::Relaxed);
    let _ = reader_handle.join();
    guard.restore();

    // N4: Warn the operator if Ctrl-C interrupted an in-flight mutation commit.
    if let Some(op) = state.in_flight_commit {
        eprintln!("{}", format_in_flight_interrupt_warning(op));
    }

    match door.shutdown().await {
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

fn is_ctrl_c(ev: &Event) -> bool {
    matches!(
        ev,
        Event::Key(key)
            if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat)
                && key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
    )
}

async fn run_with_tui_spinner<T, F>(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    spinner_view: &mut TuiState,
    theme: &Theme,
    prev_links: &mut Vec<Osc8Link>,
    ev_rx: &mut mpsc::Receiver<Event>,
    work: F,
) -> Option<T>
where
    F: Future<Output = T>,
{
    let _ = draw_frame_with_osc8(terminal, spinner_view, theme, prev_links);
    let mut spin_ticker = tokio::time::interval(Duration::from_millis(100));
    spin_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    spin_ticker.tick().await;
    tokio::pin!(work);
    loop {
        tokio::select! {
            res = &mut work => return Some(res),
            _ = spin_ticker.tick() => {
                spinner_view.advance_spinner();
                let _ = draw_frame_with_osc8(terminal, spinner_view, theme, prev_links);
            }
            _ = wait_for_ctrl_c(ev_rx) => return None,
        }
    }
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

/// Handles a bracketed paste event fail-closed (`N3`):
/// - Refused completely during active confirmation prompts.
/// - Rejected completely if it contains `\r` or `\n` (prevents newline injection / auto-submit).
/// - Rejected completely if `raw.len()` or resulting byte length exceeds [`MAX_INPUT_BYTES`]
///   before running unbounded `sanitize_single_line` allocation.
/// - Otherwise sanitized as a single line and inserted at the cursor without submitting.
pub(crate) fn handle_paste_event(state: &mut TuiState, raw: &str) {
    if state.pending_confirm.is_some() {
        state.push_log(
            LogLevel::Warn,
            "Paste disabled during confirmation prompts — type your answer manually.",
        );
        return;
    }
    if state.admin_overlay_open {
        return;
    }
    if raw.contains('\r') || raw.contains('\n') {
        state.push_log(
            LogLevel::Warn,
            "Multi-line paste rejected — paste one line at a time.",
        );
        return;
    }
    if raw.len() > MAX_INPUT_BYTES || state.input.len().saturating_add(raw.len()) > MAX_INPUT_BYTES
    {
        state.push_log(
            LogLevel::Warn,
            format!("Paste rejected — exceeds {MAX_INPUT_BYTES}-byte input limit."),
        );
        return;
    }
    let clean = sanitize_single_line(raw);
    if state.input.len().saturating_add(clean.len()) > MAX_INPUT_BYTES {
        state.push_log(
            LogLevel::Warn,
            format!("Paste rejected — exceeds {MAX_INPUT_BYTES}-byte input limit."),
        );
        return;
    }
    for ch in clean.chars() {
        state.insert_char(ch);
    }
}

/// Handles a mouse event strictly fail-closed (`#4904`):
/// - Ignored completely whenever `state.pending_confirm.is_some()`.
/// - Inside the `Ctrl-A` / `/admin` overlay, clicking a row **strictly fills `state.input`**
///   with that row's command template and closes the overlay — never executing or confirming.
/// - Outside the overlay, clicking a pen tab switches the active pen.
pub(crate) fn handle_mouse_event(
    state: &mut TuiState,
    mouse: MouseEvent,
    render_output: &RenderOutput,
) -> CommandOutcome {
    handle_mouse_event_at(state, mouse, render_output, Instant::now())
}

pub(crate) fn handle_mouse_event_at(
    state: &mut TuiState,
    mouse: MouseEvent,
    render_output: &RenderOutput,
    now: Instant,
) -> CommandOutcome {
    if state.pending_confirm.is_some() {
        return CommandOutcome::None;
    }
    if !matches!(mouse.kind, MouseEventKind::Down(MouseButton::Left)) {
        return CommandOutcome::None;
    }
    let pos = Position::new(mouse.column, mouse.row);
    for target in &render_output.hit_targets {
        match target {
            HitTarget::AdminOverlayRow { rect, key } if state.admin_overlay_open => {
                if rect.contains(pos) {
                    fill_input_from_admin_overlay_by_key(state, key, now);
                    return CommandOutcome::None;
                }
            }
            HitTarget::PenTab { rect, pen_slug }
                if !state.admin_overlay_open && rect.contains(pos) =>
            {
                if state.select_pen(pen_slug) {
                    state.push_log(
                        LogLevel::Info,
                        format!(
                            "Switched active pen to '{}'.",
                            sanitize_single_line(pen_slug)
                        ),
                    );
                    return CommandOutcome::RefreshSnapshot;
                }
                state.push_log(
                    LogLevel::Warn,
                    "Selection changed after refresh — try again.",
                );
                return CommandOutcome::None;
            }
            _ => {}
        }
    }
    CommandOutcome::None
}

fn fill_input_from_admin_overlay_by_key(state: &mut TuiState, key: &str, now: Instant) {
    let entries = build_admin_overlay_entries(state);
    if let Some((index, entry)) = entries.iter().enumerate().find(|(_, e)| e.key == key) {
        state.admin_selected = index;
        state.admin_selected_key = Some(entry.key.clone());
        state.set_input_text(entry.command_template.clone(), now);
    } else {
        state.admin_selected = 0;
        state.admin_selected_key = entries.first().map(|e| e.key.clone());
        state.push_log(
            LogLevel::Warn,
            "Selection changed after refresh — try again.",
        );
    }
    state.close_admin_overlay();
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

/// Synchronous result of processing a single key press before any network/async I/O runs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PreparedKeyAction {
    Done(CommandOutcome),
    RunSlash {
        cmd: SlashCommand,
        busy_label: Option<String>,
    },
    RunConfirm {
        line: String,
        busy_label: String,
    },
}

fn slash_command_busy_label(cmd: &SlashCommand, active_pen: Option<&str>) -> Option<String> {
    let pen_suffix = active_pen
        .map(|s| format!(" for '{}'", sanitize_single_line(s)))
        .unwrap_or_default();
    match cmd {
        SlashCommand::Open { .. } => Some(format!("Opening door{pen_suffix}...")),
        SlashCommand::Close { .. } => Some(format!("Closing door{pen_suffix}...")),
        SlashCommand::Sync => Some(format!("Syncing pen{pen_suffix}...")),
        SlashCommand::ApproveInteractive
        | SlashCommand::ApproveList
        | SlashCommand::ApproveCode { .. } => {
            Some(format!("Checking pending approvals{pen_suffix}..."))
        }
        SlashCommand::Doctor => Some("Running diagnostics...".to_owned()),
        SlashCommand::SharePublish { .. } => Some("Publishing share...".to_owned()),
        SlashCommand::Unshare { .. } => Some("Removing share...".to_owned()),
        SlashCommand::Kick { .. } => Some("Looking up device...".to_owned()),
        SlashCommand::Help
        | SlashCommand::Status
        | SlashCommand::Admin
        | SlashCommand::Pen { .. }
        | SlashCommand::ShareList
        | SlashCommand::Quit => None,
    }
}

pub(crate) fn prepare_key_event_at(
    state: &mut TuiState,
    code: KeyCode,
    modifiers: KeyModifiers,
    now: Instant,
) -> PreparedKeyAction {
    if modifiers.contains(KeyModifiers::CONTROL)
        && matches!(code, KeyCode::Char('c') | KeyCode::Char('C'))
    {
        state.should_quit = true;
        return PreparedKeyAction::Done(CommandOutcome::Quit);
    }

    // Ctrl-A toggles the on-demand admin overlay (disabled during confirmation prompts).
    if modifiers.contains(KeyModifiers::CONTROL)
        && !modifiers.contains(KeyModifiers::ALT)
        && matches!(code, KeyCode::Char('a') | KeyCode::Char('A'))
    {
        if state.admin_overlay_open {
            state.close_admin_overlay();
        } else if !state.open_admin_overlay() {
            state.push_log(
                LogLevel::Warn,
                "Finish or cancel the active confirmation prompt before opening /admin.",
            );
        }
        return PreparedKeyAction::Done(CommandOutcome::None);
    }

    // Modal navigation for the on-demand admin overlay: Enter strictly fills state.input.
    if state.admin_overlay_open {
        let outcome = match code {
            KeyCode::Esc => {
                state.close_admin_overlay();
                CommandOutcome::None
            }
            KeyCode::Up => {
                state.admin_select_prev();
                CommandOutcome::None
            }
            KeyCode::Down => {
                state.admin_select_next();
                CommandOutcome::None
            }
            KeyCode::Home => {
                state.admin_select_home();
                CommandOutcome::None
            }
            KeyCode::End => {
                state.admin_select_end();
                CommandOutcome::None
            }
            KeyCode::Enter => {
                let target_key = state.admin_selected_key.clone().or_else(|| {
                    build_admin_overlay_entries(state)
                        .get(state.admin_selected)
                        .map(|e| e.key.clone())
                });
                if let Some(key) = target_key {
                    fill_input_from_admin_overlay_by_key(state, &key, now);
                } else {
                    state.close_admin_overlay();
                }
                CommandOutcome::None
            }
            KeyCode::Tab => {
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
            KeyCode::BackTab => {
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
                    && !modifiers.contains(KeyModifiers::CONTROL) =>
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
            _ => CommandOutcome::None,
        };
        return PreparedKeyAction::Done(outcome);
    }

    match code {
        KeyCode::Enter => {
            if state.is_confirm_debounced(now) {
                state.push_log(
                    LogLevel::Info,
                    "Confirmation just appeared — wait a moment and press Enter again.",
                );
                return PreparedKeyAction::Done(CommandOutcome::None);
            }
            if state.pending_confirm.is_none() && state.is_input_fill_debounced(now) {
                state.push_log(
                    LogLevel::Info,
                    "Command filled from overlay — wait a moment and press Enter again.",
                );
                return PreparedKeyAction::Done(CommandOutcome::None);
            }
            let line = state.take_input();
            if state.pending_confirm.is_some() {
                state.push_log(
                    LogLevel::Command,
                    format!("> {}", sanitize_single_line(&line)),
                );
                state.scroll_bottom();
                return PreparedKeyAction::RunConfirm {
                    line,
                    busy_label: "Applying confirmation...".to_owned(),
                };
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return PreparedKeyAction::Done(CommandOutcome::None);
            }
            state.push_history(trimmed.to_owned());
            state.push_log(
                LogLevel::Command,
                format!("hogman> {}", sanitize_single_line(trimmed)),
            );
            state.scroll_bottom();
            match parse_slash_command(trimmed) {
                Ok(cmd) => {
                    let busy_label = slash_command_busy_label(&cmd, state.active_pen.as_deref());
                    PreparedKeyAction::RunSlash { cmd, busy_label }
                }
                Err(err) => {
                    state.push_log(LogLevel::Error, sanitize_single_line(&err));
                    PreparedKeyAction::Done(CommandOutcome::None)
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
                PreparedKeyAction::Done(CommandOutcome::RefreshSnapshot)
            } else {
                PreparedKeyAction::Done(CommandOutcome::None)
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
                PreparedKeyAction::Done(CommandOutcome::RefreshSnapshot)
            } else {
                PreparedKeyAction::Done(CommandOutcome::None)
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
                PreparedKeyAction::Done(CommandOutcome::RefreshSnapshot)
            } else {
                PreparedKeyAction::Done(CommandOutcome::None)
            }
        }
        KeyCode::PageUp => {
            state.scroll_up(8);
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::PageDown => {
            state.scroll_down(8);
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::Up => {
            state.history_prev();
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::Down => {
            state.history_next();
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::Left => {
            state.move_left();
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::Right => {
            state.move_right();
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::Home => {
            state.move_home();
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::End => {
            state.move_end();
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::Backspace => {
            state.backspace();
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::Delete => {
            state.delete_char();
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        KeyCode::Char(ch)
            if !modifiers.contains(KeyModifiers::CONTROL)
                && !modifiers.contains(KeyModifiers::ALT) =>
        {
            state.insert_char(ch);
            PreparedKeyAction::Done(CommandOutcome::None)
        }
        _ => PreparedKeyAction::Done(CommandOutcome::None),
    }
}

#[cfg(test)]
pub(crate) async fn handle_key_event_at(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    code: KeyCode,
    modifiers: KeyModifiers,
    now: Instant,
) -> CommandOutcome {
    match prepare_key_event_at(state, code, modifiers, now) {
        PreparedKeyAction::Done(outcome) => outcome,
        PreparedKeyAction::RunSlash { cmd, .. } => execute_slash_command(state, ctx, cmd).await,
        PreparedKeyAction::RunConfirm { line, .. } => {
            execute_pending_confirmation(state, ctx, &line).await
        }
    }
}

pub(crate) async fn apply_outcome(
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
        CommandOutcome::OpenDoor {
            ttl_secs,
            max_drops,
        } => {
            let Some(pen_slug) = state.active_pen.clone() else {
                state.push_log(LogLevel::Error, "No active pen selected for /open.");
                return Ok(());
            };
            match door.open(&pen_slug, ttl_secs, max_drops).await {
                Ok(view) => {
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Pen '{}' is now open to requests (max {}, {}) — run /close to stop.",
                            sanitize_single_line(&view.pen_slug),
                            view.max_knocks,
                            sanitize_single_line(&view.expires_label),
                        ),
                    );
                    state.push_log(
                        LogLevel::Info,
                        format!("Door key: {}", sanitize_single_line(&view.door_code)),
                    );
                    state.active_door = Some(view);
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
                Err(err) => {
                    state.push_log(LogLevel::Error, sanitize_single_line(&err.to_string()));
                }
            }
        }
        CommandOutcome::CloseDoor { door_id } => {
            let msg = door
                .close(state.active_pen.as_deref(), door_id.as_deref())
                .await?;
            let closed_active = match (&state.active_door, door_id.as_deref()) {
                (Some(active), None) => state
                    .active_pen
                    .as_deref()
                    .is_none_or(|slug| slug == active.pen_slug),
                (Some(active), Some(id)) => active.window_id_hex.eq_ignore_ascii_case(id.trim()),
                (None, _) => false,
            };
            if closed_active {
                state.active_door = None;
                state.prune_stale_door_knock(None, Instant::now());
            }
            if let Some(ref slug) = state.active_pen
                && door_id.is_none()
            {
                state.snapshot.open_doors_by_pen.remove(slug);
            }
            state.push_log(LogLevel::Info, sanitize_single_line(&msg));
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
        CommandOutcome::ResolveDoorKnock(decision) => {
            let is_approve = matches!(decision, DoorKnockDecision::Approve { .. });
            let knock_id = match &decision {
                DoorKnockDecision::Approve { knock_id, .. }
                | DoorKnockDecision::Decline { knock_id } => knock_id.clone(),
            };
            if is_approve {
                state.in_flight_commit = Some("door approve");
            }
            let res = door.resolve_knock(decision).await;
            if is_approve {
                state.in_flight_commit = None;
            }
            match res? {
                DoorKnockResolution::ApprovedJoin {
                    pen_slug,
                    handle,
                    device_name,
                    is_host,
                    entry_seq,
                    door_closed,
                } => {
                    let role = if is_host { "SERVER" } else { "personal" };
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Approved '{}' ({}, {role}) in pen '{}' (seq={entry_seq}).",
                            sanitize_single_line(&handle),
                            sanitize_single_line(&device_name),
                            sanitize_single_line(&pen_slug),
                        ),
                    );
                    if door_closed {
                        state.active_door = None;
                        state.push_log(LogLevel::Info, "Door auto-closed (max_drops reached).");
                    }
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
                DoorKnockResolution::ForwardedDeviceAdd {
                    pen_slug,
                    device_name,
                    door_closed,
                } => {
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Forwarded device-add request for '{}' in pen '{}' to pen owner{}.",
                            sanitize_single_line(&device_name),
                            sanitize_single_line(&pen_slug),
                            if door_closed { " (door closed)" } else { "" },
                        ),
                    );
                    state.active_door = None;
                }
                DoorKnockResolution::Declined => {}
            }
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
