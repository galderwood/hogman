//! TTY guard, panic-safe terminal lifecycle, non-blocking async event loop, conflict-free
//! `lazygit` keymap, OSC 8 + OSC 52 post-flush hooks, and door-session orchestration.

mod keys;
mod modals;
mod tasks;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::future::Future;
use std::io::{self, IsTerminal, Write as _};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::bail;
use crossterm::cursor::Show;
use hogman_dag::Ed25519PublicKey;
use crossterm::event::{self, Event};
#[cfg(not(windows))]
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::buffer::CellDiffOption;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::cli::CliContext;
use crate::state::OwnerUnlockCache;

use super::commands::{CommandContext, format_in_flight_interrupt_warning};
use super::config::load_vt100_config;
use super::osc8::{Osc8Link, emit_osc8_links};
use super::osc52::{ClipboardError, ClipboardStrategy, copy_to_clipboard_with_mode};
use super::render::{RenderOutput, render_with_output};
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{
    ActiveDoorView, LogLevel, ModalState, SecretModalInput, TuiSnapshot, TuiState,
    load_tui_snapshot_with_legacy_probe,
};
use super::theme::Theme;
use super::tracing_sink::{
    TUI_LOG_CHANNEL_CAPACITY, activate_tui_tracing_sink, deactivate_tui_tracing_sink,
};

#[cfg(test)]
pub(crate) use self::keys::{
    RAPID_BURST_COOLDOWN, RAPID_BURST_ENTER_GAP, RAPID_BURST_KEY_GAP, RapidBurstPasteGuard,
    handle_key_event_at, handle_key_event_with_burst_guard_at, handle_paste_event,
    resolve_copy_payload, resolve_open_share_url,
};
#[cfg(all(not(test), windows))]
use self::keys::{RapidBurstPasteGuard, handle_key_event_with_burst_guard_at, handle_paste_event};
#[cfg(all(not(test), not(windows)))]
use self::keys::{handle_key_event_at, handle_paste_event};
#[cfg(test)]
pub(crate) use self::tasks::{
    BgApplyOutcome, BgTaskResult, PassiveApprovalsResult, apply_action_report,
    apply_bg_task_result, apply_passive_approvals_result, apply_snapshot_if_current,
    drain_door_events_at, push_tracing_line,
};
#[cfg(all(test, unix))]
pub(crate) use self::tasks::{TuiTransferUpdate, apply_tui_transfer_update};
#[cfg(not(test))]
use self::tasks::{
    BgTaskResult, PassiveApprovalsResult, apply_bg_task_result, apply_passive_approvals_result,
    apply_snapshot_if_current, drain_door_events_at, push_tracing_line,
};
#[cfg(all(not(test), unix))]
use self::tasks::{TuiTransferUpdate, apply_tui_transfer_update};
#[cfg(unix)]
use self::tasks::{
    spawn_daemon_transfer_watcher, spawn_receive_accept_task, spawn_receive_decline_task,
};
use self::tasks::{
    drain_tracing_logs, spawn_foreground_action, spawn_local_snapshot_refresh,
    spawn_passive_approvals_refresh,
};

static TUI_PANICKED: AtomicBool = AtomicBool::new(false);

/// Backstop interval for refreshing remote PO Box pending approvals (avoids 3s registry polling).
const APPROVALS_BACKSTOP_INTERVAL: Duration = Duration::from_secs(60);

/// Asynchronous event emitted by a live [`DoorController`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorEvent {
    Updated(ActiveDoorView),
    Log(LogLevel, String),
    Closed(String),
    /// Emitted when an active `JoinPen` door poller pauses because the owner vault locked
    /// (`paused == true`) or resumes after unlock (`paused == false`).
    VaultLocked {
        paused: bool,
    },
}

/// Zeroizing password wrapper that ALWAYS formats as `[REDACTED]` in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RedactedPassword(pub zeroize::Zeroizing<String>);

impl fmt::Debug for RedactedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Boxed `Send` future alias used by [`DoorController`].
pub type DoorFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Operator decision passed to [`DoorController::resolve_knock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorKnockDecision {
    Approve {
        door_id_hex: String,
        knock_id: String,
        client_only: bool,
        confirm_owner_handle: bool,
        confirm_restore_handle: Option<String>,
    },
    Decline {
        door_id_hex: String,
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
    ApprovedOwnerOwnDevice {
        pen_slug: String,
        handle: String,
        device_name: String,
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

/// Outcome of attempting to attach live polling and key display to a persisted PO Box door.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachDoorOutcome {
    Attached(ActiveDoorView),
    RemoteClosedOrExpired,
    MissingLocalSecret,
}

/// Hook interface decoupling the TUI event loop from door controllers.
pub trait DoorController: fmt::Debug + Send {
    /// Opens a Unified PO Box door for `pen_slug` with TTL `ttl_secs` (`1..=7d`), `max_drops`,
    /// and optional `own_device` flag (`AddOwnDevice` signed with `sk_transport`, zero `HGO1` unlock).
    fn open<'a>(
        &'a mut self,
        pen_slug: &'a str,
        ttl_secs: i64,
        max_drops: u8,
        own_device: bool,
    ) -> DoorFuture<'a, anyhow::Result<ActiveDoorView>>;

    /// Re-attaches live polling and reconstructs the `hgd1.` key for an existing persisted PO Box door.
    fn attach<'a>(
        &'a mut self,
        pen_slug: &'a str,
        door_id_hex: &'a str,
    ) -> DoorFuture<'a, anyhow::Result<AttachDoorOutcome>>;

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
    OpenShareInBrowser {
        url: String,
        share_slug: String,
    },
    OpenDoor {
        pen_slug: String,
        ttl_secs: i64,
        max_drops: u8,
        own_device: bool,
    },
    AttachDoor {
        pen_slug: String,
        door_id_hex: String,
        expires_at_unix: i64,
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
        client_only: bool,
        confirm_owner_handle: bool,
        confirm_restore_handle: Option<String>,
    },
    DeclineDoorDrop {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
    },
    CommitAddOwnForward {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        client_only: bool,
    },
    CommitOwnerDeviceAdd {
        pen_slug: String,
        msg_id_hex: String,
        client_only: bool,
    },
    CommitJoinBackfill {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        confirm_owner_handle: bool,
        confirm_restore_handle: Option<String>,
    },
    CommitOwnDeviceBackfill {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        typed_sas: String,
    },
    KickDevice {
        pen_slug: String,
        device_pubkey_hex: String,
        target_summary: String,
    },
    KickMember {
        pen_slug: String,
        handle: String,
        expected_pks: Vec<Ed25519PublicKey>,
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
    UnlockOwnerVault {
        pen_slug: String,
        group_id_hex: String,
        password: RedactedPassword,
    },
    LockOwnerVaults,
    RunDoctor,
    AcceptIncomingSend {
        pen_slug: String,
        group_id_hex: String,
        transfer_id_hex: String,
        dest_dir: PathBuf,
        root_name: String,
        peer_label: String,
    },
    DeclineIncomingSend {
        pen_slug: String,
        group_id_hex: String,
        transfer_id_hex: String,
        root_name: String,
    },
    CancelActiveTransfer {
        transfer_id_hex: String,
        root_name: String,
    },
}

impl KeyAction {
    /// Returns the target `pen_slug` if executing this action requires an unlocked local owner
    /// vault when the pen is locally owned and password-sealed.
    fn requires_owner_vault_pen(&self) -> Option<&str> {
        match self {
            Self::OpenDoor { pen_slug, .. }
            | Self::ResolveLiveKnock { pen_slug, .. }
            | Self::CommitJoinApproval { pen_slug, .. }
            | Self::CommitOwnerDeviceAdd { pen_slug, .. }
            | Self::CommitJoinBackfill { pen_slug, .. }
            | Self::CommitOwnDeviceBackfill { pen_slug, .. }
            | Self::KickDevice { pen_slug, .. }
            | Self::KickMember { pen_slug, .. } => Some(pen_slug.as_str()),
            Self::SendShout {
                pen_slug,
                pinned: true,
                ..
            } => Some(pen_slug.as_str()),
            Self::CloseDoor {
                pen_slug: Some(pen_slug),
                ..
            } => Some(pen_slug.as_str()),
            _ => None,
        }
    }

    /// Returns the human-readable spinner label and optional `in_flight_commit` tag (`N4`) for
    /// foreground async actions.
    fn busy_meta(&self) -> Option<(String, Option<&'static str>)> {
        match self {
            Self::OpenDoor { pen_slug, .. } => Some((
                format!("Opening door for '{}'...", sanitize_single_line(pen_slug)),
                None,
            )),
            Self::AttachDoor { pen_slug, .. } => Some((
                format!(
                    "Attaching to open door for '{}'...",
                    sanitize_single_line(pen_slug)
                ),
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
            Self::DeclineDoorDrop { .. } => Some(("Declining join request...".to_owned(), None)),
            Self::CommitAddOwnForward { .. } => Some((
                "Forwarding device-add to owner...".to_owned(),
                Some("device-add"),
            )),
            Self::CommitOwnerDeviceAdd { .. } => {
                Some(("Approving device-add...".to_owned(), Some("approve")))
            }
            Self::CommitJoinBackfill { .. } | Self::CommitOwnDeviceBackfill { .. } => Some((
                "Backfilling directory entry...".to_owned(),
                Some("directory backfill"),
            )),
            Self::KickDevice { .. } => Some(("Revoking device...".to_owned(), Some("kick"))),
            Self::KickMember { handle, .. } => Some((
                format!("Revoking @{}...", sanitize_single_line(handle)),
                Some("kick"),
            )),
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
            Self::UnlockOwnerVault { pen_slug, .. } => Some((
                format!(
                    "Unlocking owner vault for '{}'...",
                    sanitize_single_line(pen_slug)
                ),
                None,
            )),
            Self::RunDoctor => Some(("Running hogman doctor...".to_owned(), None)),
            Self::None
            | Self::Quit
            | Self::LockOwnerVaults
            | Self::RefreshApprovals { .. }
            | Self::CopyToClipboard { .. }
            | Self::OpenShareInBrowser { .. }
            | Self::AcceptIncomingSend { .. }
            | Self::DeclineIncomingSend { .. }
            | Self::CancelActiveTransfer { .. } => None,
        }
    }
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
    #[cfg(not(windows))]
    let _ = execute!(
        io::stdout(),
        DisableBracketedPaste,
        LeaveAlternateScreen,
        Show
    );
    #[cfg(windows)]
    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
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
        tracing_tx: mpsc::Sender<String>,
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
        #[cfg(not(windows))]
        let enter_res = execute!(stdout, EnterAlternateScreen, EnableBracketedPaste);
        #[cfg(windows)]
        let enter_res = execute!(stdout, EnterAlternateScreen);
        if let Err(err) = enter_res {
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

/// Signals the input reader thread to stop, closes `ev_rx` so a full channel can never
/// deadlock `blocking_send`, restores the terminal immediately (`N2`), and then joins the reader.
pub(crate) fn stop_input_reader_and_restore<T: Send + 'static>(
    stop_flag: &AtomicBool,
    ev_rx: mpsc::Receiver<T>,
    reader_handle: std::thread::JoinHandle<()>,
    restore_terminal: impl FnOnce(),
) {
    stop_flag.store(true, Ordering::Relaxed);
    drop(ev_rx);
    restore_terminal();
    let _ = reader_handle.join();
}

/// Emits a single ASCII BEL (`\x07`) directly to the terminal writer post-flush (never inside a
/// Ratatui `Buffer` cell).
pub(crate) fn emit_bell<W: io::Write>(writer: &mut W) -> io::Result<()> {
    writer.write_all(b"\x07")?;
    writer.flush()
}

/// Handles `KeyAction::OpenShareInBrowser` with strict SSH detection: when running inside an SSH
/// session (`SSH_CONNECTION` or `SSH_TTY` non-empty), refuses to spawn a browser and displays the
/// `"SSH session — press y to copy URL"` toast instead.
pub(crate) fn execute_open_share_in_browser_with<F>(
    state: &mut TuiState,
    url: &str,
    ssh_connection: Option<&OsStr>,
    ssh_tty: Option<&OsStr>,
    now: Instant,
    launcher: F,
) where
    F: FnOnce(&str) -> io::Result<()>,
{
    if !crate::cli::cli_handoff::should_open_cli_browser(true, ssh_connection, ssh_tty) {
        let msg = "SSH session — press y to copy URL";
        state.push_log(LogLevel::Info, msg);
        state.set_toast(LogLevel::Info, msg, now);
        return;
    }
    match launcher(url) {
        Ok(()) => {
            let msg = format!("Opened {} in browser", sanitize_single_line(url));
            state.push_log(LogLevel::Ok, &msg);
            state.set_toast(LogLevel::Ok, msg, now);
        }
        Err(err) => {
            let msg = format_safe_error("Open in browser failed", err);
            state.push_log(LogLevel::Warn, &msg);
            state.set_toast(LogLevel::Warn, msg, now);
        }
    }
}

/// Starts `hogman vt100` with an injected [`DoorController`].
#[allow(dead_code)]
pub(crate) async fn run_terminal_with_door(
    ctx: &CliContext,
    pen: Option<String>,
    refresh_secs: Option<u64>,
    door: Box<dyn DoorController>,
) -> anyhow::Result<()> {
    run_terminal_with_door_and_cache(
        ctx,
        pen,
        refresh_secs,
        door,
        Arc::new(OwnerUnlockCache::new()),
    )
    .await
}

/// Starts `hogman vt100` with an injected [`DoorController`] sharing `owner_unlock_cache`
/// across the event loop, `CommandContext`, and background door poller (`Crypto P0-4`).
pub(crate) async fn run_terminal_with_door_and_cache(
    ctx: &CliContext,
    pen: Option<String>,
    refresh_secs: Option<u64>,
    door: Box<dyn DoorController>,
    owner_unlock_cache: Arc<OwnerUnlockCache>,
) -> anyhow::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "hogman vt100 requires an interactive TTY; use hogman status for non-interactive output"
        );
    }

    let vt100_load = load_vt100_config(&ctx.state_dir);
    let theme = Theme::from_preset_and_env(vt100_load.config.theme);
    let refresh_dur = Duration::from_secs(vt100_load.config.effective_refresh_secs(refresh_secs));
    let cmd_ctx = CommandContext {
        state_dir: ctx.state_dir.clone(),
        using_default_state_dir: ctx.using_default_state_dir,
        allow_insecure_http: ctx.allow_insecure_http,
        config: ctx.config.clone(),
        owner_unlock_cache: Arc::clone(&owner_unlock_cache),
    };

    let initial_snapshot = load_tui_snapshot_with_legacy_probe(
        &cmd_ctx.state_dir,
        cmd_ctx.using_default_state_dir,
        &cmd_ctx.config,
        true,
    )
    .await;
    let mut state = TuiState::new_with_config(pen, initial_snapshot, vt100_load.config);
    state.push_log(
        LogLevel::Info,
        "HÖGMAN VT100 ready. Press 1-4/Tab to focus panels, ←/→ or [/] for tabs, or ? for keybindings.",
    );
    if let Some(config_warning) = vt100_load.warning {
        state.push_log(LogLevel::Warn, config_warning);
    }
    state.record_snapshot_diagnostics(None, &[]);

    let door = Arc::new(AsyncMutex::new(door));
    let (tracing_tx, mut tracing_rx) = mpsc::channel::<String>(TUI_LOG_CHANNEL_CAPACITY);
    let (mut terminal, guard) = TerminalGuard::enter(tracing_tx)?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (ev_tx, mut ev_rx) = mpsc::channel::<(Event, Instant)>(64);
    let reader_stop = Arc::clone(&stop_flag);
    let reader_handle = std::thread::Builder::new()
        .name("hogman-tui-input".to_owned())
        .spawn(move || {
            while !reader_stop.load(Ordering::Relaxed) {
                match event::poll(Duration::from_millis(50)) {
                    Ok(true) => match event::read() {
                        Ok(ev) => {
                            if ev_tx.blocking_send((ev, Instant::now())).is_err() {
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

    #[cfg(windows)]
    let mut burst_guard = RapidBurstPasteGuard::default();

    let mut active_task: Option<JoinHandle<BgTaskResult>> = None;
    let mut pending_unlock_action: Option<KeyAction> = None;
    let mut approvals_task: Option<JoinHandle<PassiveApprovalsResult>> = None;
    let mut approvals_epoch: u64 = 0;
    let mut queued_approvals_pen: Option<String> = None;
    let mut refresh_task: Option<(u64, JoinHandle<TuiSnapshot>)> = None;
    let mut snapshot_epoch: u64 = 0;

    #[cfg(unix)]
    let (transfer_tx, mut transfer_rx) = mpsc::channel::<TuiTransferUpdate>(64);
    #[cfg(unix)]
    let transfer_refresh_notify = Arc::new(tokio::sync::Notify::new());
    #[cfg(unix)]
    let transfer_watcher_task = spawn_daemon_transfer_watcher(
        cmd_ctx.state_dir.clone(),
        transfer_tx.clone(),
        Arc::clone(&transfer_refresh_notify),
    );
    #[cfg(unix)]
    let mut active_receive_tasks: HashMap<String, JoinHandle<()>> = HashMap::new();
    #[cfg(not(unix))]
    let _unused_receive_tasks: HashMap<String, ()> = HashMap::new();

    // Trigger initial passive pending-approvals inspection for active pen on startup.
    if let Some(slug) = state.active_pen.clone()
        && state.snapshot.state_error.is_none()
    {
        approvals_task = Some(spawn_passive_approvals_refresh(
            cmd_ctx.clone(),
            slug,
            approvals_epoch,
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

    // 1 s sleep-safe proactive owner-vault auto-lock ticker (`Crypto P0-4`): checks monotonic
    // idle (>= 5m), wall-clock idle (>= 5m across laptop suspend), backward wall-clock jump,
    // and 30m absolute cap on every tick.
    let mut vault_ttl_ticker = tokio::time::interval(Duration::from_secs(1));
    vault_ttl_ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut prev_links: Vec<Osc8Link> = Vec::new();
    let mut tracing_open = true;
    #[cfg(unix)]
    let mut transfer_open = true;

    let loop_result: anyhow::Result<()> = loop {
        if let Err(err) = check_tui_panicked(TUI_PANICKED.load(Ordering::SeqCst)) {
            break Err(err);
        }
        drain_tracing_logs(&mut state, &mut tracing_rx);
        if let Ok(mut door_guard) = door.try_lock()
            && drain_door_events_at(&mut state, door_guard.as_mut(), Instant::now())
        {
            snapshot_epoch = snapshot_epoch.wrapping_add(1);
            if let Some((_, old_refresh)) = refresh_task.take() {
                old_refresh.abort();
            }
            refresh_task = Some((
                snapshot_epoch,
                spawn_local_snapshot_refresh(
                    cmd_ctx.clone(),
                    state.snapshot.services.legacy_hostd.is_some(),
                ),
            ));
            approvals_epoch = approvals_epoch.wrapping_add(1);
            if let Some(old_approvals) = approvals_task.take() {
                old_approvals.abort();
            }
            if let Some(slug) = state.active_pen.clone()
                && state.snapshot.state_error.is_none()
            {
                approvals_task = Some(spawn_passive_approvals_refresh(
                    cmd_ctx.clone(),
                    slug,
                    approvals_epoch,
                ));
            }
        }
        state.expire_toast(Instant::now());

        match draw_frame_with_osc8(&mut terminal, &state, &theme, &mut prev_links) {
            Ok(out) => {
                state.record_right_max_scroll(out.right_max_scroll);
                if state.take_pending_bell() {
                    let _ = emit_bell(terminal.backend_mut());
                }
            }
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
                let Some((ev, ev_at)) = maybe_ev else {
                    break Ok(());
                };
                match ev {
                    Event::Key(key) => {
                        let now = ev_at;
                        cmd_ctx.owner_unlock_cache.touch_activity();
                        let was_unlock_modal =
                            matches!(state.modal, Some(ModalState::UnlockOwnerVault { .. }));
                        #[cfg(windows)]
                        let action = handle_key_event_with_burst_guard_at(
                            &mut state,
                            &mut burst_guard,
                            key.code,
                            key.modifiers,
                            key.kind,
                            now,
                        );
                        #[cfg(not(windows))]
                        let action = handle_key_event_at(
                            &mut state,
                            key.code,
                            key.modifiers,
                            key.kind,
                            now,
                        );
                        if was_unlock_modal
                            && state.modal.is_none()
                            && !matches!(action, KeyAction::UnlockOwnerVault { .. })
                        {
                            // Operator pressed Esc in UnlockOwnerVault: clear queued action.
                            pending_unlock_action = None;
                        }
                        match action {
                            KeyAction::None => {}
                            KeyAction::Quit => {
                                state.should_quit = true;
                            }
                            KeyAction::LockOwnerVaults => {
                                pending_unlock_action = None;
                                let locked = cmd_ctx.owner_unlock_cache.lock_all();
                                state.sync_unlocked_pens_from_cache(&cmd_ctx.owner_unlock_cache);
                                let msg = if locked > 0 {
                                    format!("Locked {locked} owner vault(s) in memory.")
                                } else {
                                    "Owner vaults are already locked.".to_owned()
                                };
                                state.push_log(LogLevel::Info, &msg);
                                state.set_toast(LogLevel::Info, msg, now);
                                if locked > 0
                                    && let Some(slug) = state.active_pen.clone()
                                    && state.snapshot.state_error.is_none()
                                {
                                    approvals_epoch = approvals_epoch.wrapping_add(1);
                                    if let Some(old_approvals) = approvals_task.take() {
                                        old_approvals.abort();
                                    }
                                    approvals_task = Some(spawn_passive_approvals_refresh(
                                        cmd_ctx.clone(),
                                        slug,
                                        approvals_epoch,
                                    ));
                                }
                            }
                            KeyAction::RefreshApprovals { pen_slug, .. } => {
                                #[cfg(unix)]
                                transfer_refresh_notify.notify_one();
                                if state.snapshot.state_error.is_none() {
                                    if approvals_task.is_none() {
                                        approvals_task = Some(spawn_passive_approvals_refresh(
                                            cmd_ctx.clone(),
                                            pen_slug,
                                            approvals_epoch,
                                        ));
                                    } else {
                                        queued_approvals_pen = Some(pen_slug);
                                    }
                                }
                            }
                            KeyAction::AcceptIncomingSend {
                                pen_slug,
                                group_id_hex,
                                transfer_id_hex,
                                dest_dir,
                                root_name,
                                peer_label,
                            } => {
                                #[cfg(unix)]
                                {
                                    state.begin_accepting_incoming_send(
                                        &pen_slug,
                                        &group_id_hex,
                                        &transfer_id_hex,
                                        &root_name,
                                        &peer_label,
                                        now,
                                    );
                                    let key = transfer_id_hex.to_ascii_lowercase();
                                    let handle = spawn_receive_accept_task(
                                        cmd_ctx.state_dir.clone(),
                                        pen_slug,
                                        group_id_hex,
                                        transfer_id_hex,
                                        dest_dir,
                                        transfer_tx.clone(),
                                    );
                                    if let Some(old) = active_receive_tasks.insert(key, handle) {
                                        old.abort();
                                    }
                                }
                                #[cfg(not(unix))]
                                {
                                    let _ = (pen_slug, group_id_hex, dest_dir, root_name, peer_label);
                                    state.apply_transfer_local_error(
                                        &transfer_id_hex,
                                        crate::send::WINDOWS_UNSUPPORTED_SEND_MSG,
                                        now,
                                    );
                                }
                            }
                            KeyAction::DeclineIncomingSend {
                                pen_slug: _,
                                group_id_hex,
                                transfer_id_hex,
                                root_name,
                            } => {
                                #[cfg(unix)]
                                spawn_receive_decline_task(
                                    cmd_ctx.state_dir.clone(),
                                    group_id_hex,
                                    transfer_id_hex,
                                    root_name,
                                    transfer_tx.clone(),
                                );
                                #[cfg(not(unix))]
                                {
                                    let _ = group_id_hex;
                                    state.apply_transfer_decline_result(
                                        &transfer_id_hex,
                                        &root_name,
                                        Err(crate::send::WINDOWS_UNSUPPORTED_SEND_MSG.to_owned()),
                                        now,
                                    );
                                }
                            }
                            KeyAction::CancelActiveTransfer {
                                transfer_id_hex,
                                root_name,
                            } => {
                                #[cfg(unix)]
                                if let Some(handle) =
                                    active_receive_tasks.remove(&transfer_id_hex.to_ascii_lowercase())
                                {
                                    handle.abort();
                                }
                                state.active_transfers.retain(|x| {
                                    !x.transfer_id_hex.eq_ignore_ascii_case(&transfer_id_hex)
                                });
                                let short_id: String = transfer_id_hex.chars().take(8).collect();
                                let msg = format!(
                                    "Cancelled transfer [{short_id}] ({}).",
                                    sanitize_single_line(&root_name),
                                );
                                state.push_log(LogLevel::Warn, &msg);
                                state.set_toast(LogLevel::Warn, msg, now);
                                state.sync_all_panel_selections();
                            }
                            KeyAction::CopyToClipboard { payload, label } => {
                                match copy_to_clipboard_with_mode(
                                    terminal.backend_mut(),
                                    &payload,
                                    state.config.clipboard,
                                )
                                .await
                                {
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
                                            ClipboardStrategy::Disabled => "disabled",
                                        };
                                        let msg = format!(
                                            "Copied {} ({via})",
                                            sanitize_single_line(&label)
                                        );
                                        state.push_log(LogLevel::Ok, &msg);
                                        state.set_toast(LogLevel::Ok, msg, Instant::now());
                                    }
                                    Err(ClipboardError::Disabled) => {
                                        let msg = "Clipboard copy is disabled in vt100.json.";
                                        state.push_log(LogLevel::Info, msg);
                                        state.set_toast(LogLevel::Info, msg, Instant::now());
                                    }
                                    Err(err) => {
                                        let msg = format_safe_error("Copy failed", err);
                                        state.push_log(LogLevel::Warn, &msg);
                                        state.set_toast(LogLevel::Warn, msg, Instant::now());
                                    }
                                }
                            }
                            KeyAction::OpenShareInBrowser {
                                url,
                                share_slug: _,
                            } => {
                                execute_open_share_in_browser_with(
                                    &mut state,
                                    &url,
                                    std::env::var_os("SSH_CONNECTION").as_deref(),
                                    std::env::var_os("SSH_TTY").as_deref(),
                                    Instant::now(),
                                    crate::cli::cli_handoff::open_url_in_browser_nonblocking,
                                );
                            }
                            other => {
                                #[cfg(unix)]
                                if matches!(other, KeyAction::SyncPen { .. }) {
                                    transfer_refresh_notify.notify_one();
                                }
                                // Intercept owner-only foreground actions when the target pen's
                                // sealed owner vault is currently locked: open the in-TUI unlock
                                // modal and auto-resume the pending action on unlock (`§4.4`).
                                let locked_target_pen = other
                                    .requires_owner_vault_pen()
                                    .and_then(|target_slug| {
                                        state
                                            .snapshot
                                            .dashboard
                                            .pens
                                            .iter()
                                            .find(|p| p.pen_slug == target_slug)
                                    })
                                    .filter(|p| {
                                        p.local_is_owner
                                            && p.owner_vault_sealed
                                            && !state.is_pen_vault_unlocked(&p.group_id_hex)
                                    })
                                    .map(|p| (p.pen_slug.clone(), p.group_id_hex.clone()));
                                if let Some((lock_slug, lock_gid)) = locked_target_pen {
                                    pending_unlock_action = Some(other);
                                    state.open_modal_at(
                                        ModalState::UnlockOwnerVault {
                                            pen_slug: lock_slug,
                                            group_id_hex: lock_gid,
                                            input: SecretModalInput::default(),
                                            error: None,
                                            has_pending_action: true,
                                        },
                                        now,
                                    );
                                } else if active_task.is_some()
                                    || state.in_flight_commit.is_some()
                                {
                                    state.set_toast(
                                        LogLevel::Warn,
                                        "Operation in progress — wait for it to finish.",
                                        now,
                                    );
                                } else if let Some((busy_label, commit_tag)) = other.busy_meta()
                                    && let Some(handle) = spawn_foreground_action(
                                        other,
                                        cmd_ctx.clone(),
                                        Arc::clone(&door),
                                    )
                                {
                                    state.busy_status = Some((busy_label, 0));
                                    state.in_flight_commit = commit_tag;
                                    active_task = Some(handle);
                                }
                            }
                        }
                    }
                    Event::Paste(raw) => {
                        let raw = zeroize::Zeroizing::new(raw);
                        handle_paste_event(&mut state, &raw);
                    }
                    _ => {}
                }
            }
            res = async {
                active_task.as_mut().expect("guarded by if").await
            }, if active_task.is_some() => {
                active_task = None;
                state.busy_status = None;
                state.in_flight_commit = None;
                let now = Instant::now();
                match res {
                    Ok(BgTaskResult::OwnerVaultUnlocked {
                        pen_slug,
                        group_id_hex,
                        result,
                    }) => match result {
                        Ok(unlocked_slug) => {
                            state.sync_unlocked_pens_from_cache(&cmd_ctx.owner_unlock_cache);
                            state.door_paused_vault_locked = false;
                            let safe = sanitize_single_line(&unlocked_slug);
                            let msg = format!(
                                "Unlocked owner vault for '{safe}' (auto-locks after 5m idle, sleep, or 30m max)."
                            );
                            state.push_log(LogLevel::Ok, &msg);
                            state.set_toast(LogLevel::Ok, msg, now);
                            approvals_epoch = approvals_epoch.wrapping_add(1);
                            if let Some(old_approvals) = approvals_task.take() {
                                old_approvals.abort();
                            }
                            if state.snapshot.state_error.is_none() {
                                approvals_task = Some(spawn_passive_approvals_refresh(
                                    cmd_ctx.clone(),
                                    unlocked_slug,
                                    approvals_epoch,
                                ));
                            }
                            if let Some(resume_action) = pending_unlock_action.take()
                                && let Some((busy_label, commit_tag)) = resume_action.busy_meta()
                                && let Some(handle) = spawn_foreground_action(
                                    resume_action,
                                    cmd_ctx.clone(),
                                    Arc::clone(&door),
                                )
                            {
                                state.busy_status = Some((busy_label, 0));
                                state.in_flight_commit = commit_tag;
                                active_task = Some(handle);
                            }
                        }
                        Err(err_msg) => {
                            state.open_modal_at(
                                ModalState::UnlockOwnerVault {
                                    pen_slug,
                                    group_id_hex,
                                    input: SecretModalInput::default(),
                                    error: Some(err_msg),
                                    has_pending_action: pending_unlock_action.is_some(),
                                },
                                now,
                            );
                        }
                    },
                    Ok(bg_res) => {
                        let outcome = apply_bg_task_result(&mut state, bg_res, now);
                        if outcome.trigger_snapshot {
                            snapshot_epoch = snapshot_epoch.wrapping_add(1);
                            if let Some((_, old_refresh)) = refresh_task.take() {
                                old_refresh.abort();
                            }
                            refresh_task = Some((
                                snapshot_epoch,
                                spawn_local_snapshot_refresh(
                    cmd_ctx.clone(),
                    state.snapshot.services.legacy_hostd.is_some(),
                ),
                            ));
                        }
                        if outcome.bump_approvals_epoch {
                            approvals_epoch = approvals_epoch.wrapping_add(1);
                            if let Some(old_approvals) = approvals_task.take() {
                                old_approvals.abort();
                            }
                            if let Some(refresh_pen) = outcome.refresh_approvals_pen
                                && state.snapshot.state_error.is_none()
                            {
                                if queued_approvals_pen.as_deref() == Some(refresh_pen.as_str()) {
                                    queued_approvals_pen = None;
                                }
                                approvals_task = Some(spawn_passive_approvals_refresh(
                                    cmd_ctx.clone(),
                                    refresh_pen,
                                    approvals_epoch,
                                ));
                            } else if let Some(next_pen) = queued_approvals_pen.take()
                                && state.snapshot.state_error.is_none()
                            {
                                approvals_task = Some(spawn_passive_approvals_refresh(
                                    cmd_ctx.clone(),
                                    next_pen,
                                    approvals_epoch,
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        let msg = format_safe_error("Background operation failed", err);
                        state.push_log(LogLevel::Error, &msg);
                        state.set_toast(LogLevel::Error, msg, now);
                        snapshot_epoch = snapshot_epoch.wrapping_add(1);
                        if let Some((_, old_refresh)) = refresh_task.take() {
                            old_refresh.abort();
                        }
                        refresh_task = Some((
                            snapshot_epoch,
                            spawn_local_snapshot_refresh(
                    cmd_ctx.clone(),
                    state.snapshot.services.legacy_hostd.is_some(),
                ),
                        ));
                    }
                }
            }
            res = async {
                approvals_task.as_mut().expect("guarded by if").await
            }, if approvals_task.is_some() => {
                approvals_task = None;
                match res {
                    Ok(passive_res) => {
                        let _ = apply_passive_approvals_result(
                            &mut state,
                            passive_res,
                            approvals_epoch,
                        );
                    }
                    Err(err) => {
                        state.push_log(
                            LogLevel::Warn,
                            format_safe_error("Pending approvals refresh failed", err),
                        );
                    }
                }
                if let Some(next_pen) = queued_approvals_pen.take()
                    && state.snapshot.state_error.is_none()
                {
                    approvals_task = Some(spawn_passive_approvals_refresh(
                        cmd_ctx.clone(),
                        next_pen,
                        approvals_epoch,
                    ));
                }
            }
            maybe_line = tracing_rx.recv(), if tracing_open => {
                match maybe_line {
                    Some(line) => push_tracing_line(&mut state, &line),
                    None => tracing_open = false,
                }
            }
            maybe_xfr = async {
                #[cfg(unix)]
                {
                    if transfer_open {
                        transfer_rx.recv().await
                    } else {
                        std::future::pending().await
                    }
                }
                #[cfg(not(unix))]
                {
                    std::future::pending::<Option<()>>().await
                }
            } => {
                #[cfg(unix)]
                match maybe_xfr {
                    Some(update) => {
                        if let Some(done_id) = apply_tui_transfer_update(
                            &mut state,
                            update,
                            &cmd_ctx.state_dir,
                            Instant::now(),
                        ) {
                            active_receive_tasks.remove(&done_id.to_ascii_lowercase());
                        }
                    }
                    None => {
                        transfer_open = false;
                    }
                }
                #[cfg(not(unix))]
                let _ = maybe_xfr;
            }
            _ = refresh_ticker.tick() => {
                if refresh_task.is_none() {
                    refresh_task = Some((
                        snapshot_epoch,
                        spawn_local_snapshot_refresh(
                    cmd_ctx.clone(),
                    state.snapshot.services.legacy_hostd.is_some(),
                ),
                    ));
                }
            }
            res = async {
                (&mut refresh_task.as_mut().expect("guarded by if").1).await
            }, if refresh_task.is_some() => {
                let (task_epoch, _) = refresh_task.take().expect("guarded by if");
                match res {
                    Ok(next) => {
                        let _ = apply_snapshot_if_current(
                            &mut state,
                            next,
                            task_epoch,
                            snapshot_epoch,
                        );
                    }
                    Err(err) => {
                        if task_epoch == snapshot_epoch {
                            state.push_log(
                                LogLevel::Error,
                                format_safe_error("Background refresh failed", err),
                            );
                        }
                    }
                }
            }
            _ = approvals_backstop.tick() => {
                if state.snapshot.state_error.is_none()
                    && let Some(slug) = state.active_pen.clone()
                {
                    if approvals_task.is_none() {
                        approvals_task = Some(spawn_passive_approvals_refresh(
                            cmd_ctx.clone(),
                            slug,
                            approvals_epoch,
                        ));
                    } else {
                        queued_approvals_pen = Some(slug);
                    }
                }
            }
            _ = door_poll_ticker.tick() => {
                if let Ok(mut door_guard) = door.try_lock()
                    && drain_door_events_at(&mut state, door_guard.as_mut(), Instant::now())
                {
                    snapshot_epoch = snapshot_epoch.wrapping_add(1);
                    if let Some((_, old_refresh)) = refresh_task.take() {
                        old_refresh.abort();
                    }
                    refresh_task = Some((
                        snapshot_epoch,
                        spawn_local_snapshot_refresh(
                    cmd_ctx.clone(),
                    state.snapshot.services.legacy_hostd.is_some(),
                ),
                    ));
                    approvals_epoch = approvals_epoch.wrapping_add(1);
                    if let Some(old_approvals) = approvals_task.take() {
                        old_approvals.abort();
                    }
                    if let Some(slug) = state.active_pen.clone()
                        && state.snapshot.state_error.is_none()
                    {
                        approvals_task = Some(spawn_passive_approvals_refresh(
                            cmd_ctx.clone(),
                            slug,
                            approvals_epoch,
                        ));
                    }
                }
            }
            _ = spin_ticker.tick() => {
                if state.busy_status.is_some() {
                    state.advance_spinner();
                }
                state.expire_toast(Instant::now());
            }
            _ = vault_ttl_ticker.tick() => {
                state.prune_expired_incoming_sends(crate::ops::unix_now_secs());
                let expired = cmd_ctx.owner_unlock_cache.purge_if_expired();
                if expired > 0 {
                    state.sync_unlocked_pens_from_cache(&cmd_ctx.owner_unlock_cache);
                    let msg = "Owner vault auto-locked (idle/sleep timeout) — press U to unlock.";
                    state.push_log(LogLevel::Warn, msg);
                    state.set_toast(LogLevel::Warn, msg, Instant::now());
                    if let Some(slug) = state.active_pen.clone()
                        && state.snapshot.state_error.is_none()
                    {
                        approvals_epoch = approvals_epoch.wrapping_add(1);
                        if let Some(old_approvals) = approvals_task.take() {
                            old_approvals.abort();
                        }
                        approvals_task = Some(spawn_passive_approvals_refresh(
                            cmd_ctx.clone(),
                            slug,
                            approvals_epoch,
                        ));
                    }
                }
            }
        }

        if let Err(err) = check_tui_panicked(TUI_PANICKED.load(Ordering::SeqCst)) {
            break Err(err);
        }
    };

    // Zeroize all cached in-memory owner keys unconditionally on TUI exit (`Crypto P0-4`).
    let _ = owner_unlock_cache.lock_all();

    // N2: Abort background work, stop/join input reader, and restore terminal FIRST before
    // running potentially slow shutdown for an open PO Box door.
    if let Some((_, task)) = refresh_task {
        task.abort();
    }
    if let Some(task) = approvals_task {
        task.abort();
    }
    #[cfg(unix)]
    {
        transfer_watcher_task.abort();
        for (_, task) in active_receive_tasks.drain() {
            task.abort();
        }
    }
    if let Some(task) = active_task {
        task.abort();
        // Await cancellation so any held `door` mutex lock releases before `door.shutdown()`.
        let _ = task.await;
    }
    stop_input_reader_and_restore(&stop_flag, ev_rx, reader_handle, || guard.restore());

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
                "Warning: {}",
                format_safe_error("failed shutting down door watcher cleanly", err)
            );
        }
    }

    loop_result
}
