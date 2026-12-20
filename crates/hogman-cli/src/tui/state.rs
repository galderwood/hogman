//! Shared live state and snapshot loader for `hogman vt100`.
//!
//! All data is loaded strictly through existing `hogman-cli` helpers:
//! - [`build_admin_dashboard_snapshot`]
//! - [`crate::cli::runtime::fetch_live_daemon_proxy_ports`]
//! - [`build_status_report`]
//! - [`service_status`] for `Daemon` and `Hostd` (when using the default state dir)
//! - [`crate::ops::list_verified_pending_approvals`] (owner-only, non-fatal if offline/error)

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hogman_dag::Ed25519PublicKey;

use crate::admin_ui::{AdminDashboardSnapshot, AdminPenView};
use crate::cli::{PenStatusView, StatusReport, build_status_report};
use crate::config::HogmanConfig;
use crate::daemon::build_admin_dashboard_snapshot;
use crate::native_host::DaemonSnapshotSource;
use crate::ops::{PreparedApproveInvite, list_verified_pending_approvals};
use crate::service::{ServiceEnv, ServiceKind, ServiceStatus, SystemCommandRunner, service_status};
use crate::state::{ClientStore, LocalFileKeychain};

use super::sanitize::{sanitize_multiline, sanitize_single_line};

/// Maximum number of log lines retained in the scrollable output ring buffer.
pub const MAX_LOG_LINES: usize = 500;

/// Maximum number of submitted commands retained in input history.
pub const MAX_HISTORY_LEN: usize = 100;

/// Minimum delay after installing a confirmation prompt before Enter is accepted, preventing
/// accidental approval by a held or queued Enter keypress.
pub const CONFIRM_ENTER_DEBOUNCE: Duration = Duration::from_millis(500);

/// Severity level for entries in the scrollable output log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Ok,
    Warn,
    Error,
    Command,
}

/// One sanitized entry in the scrollable output log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub level: LogLevel,
    pub text: String,
}

/// Live pending SAS verification view for an active Timed Door knock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDoorKnockView {
    pub knock_id: String,
    pub handle: String,
    pub device_name: String,
    pub sas_code: String,
    pub warning: Option<String>,
    pub is_owner_own_device: bool,
}

/// Live Timed Door status rendered in the banner above the output log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDoorView {
    pub window_id_hex: String,
    pub pen_slug: String,
    pub door_code: String,
    pub role_label: String,
    pub expires_label: String,
    pub knocks_count: u64,
    pub max_knocks: u64,
    pub pending_sas: Option<PendingDoorKnockView>,
}

/// Interactive confirmation gate preventing accidental destructive or privileged actions.
#[derive(Debug, Clone)]
pub enum PendingConfirmation {
    /// Confirming a pending invite / device-add approval.
    /// Personal devices require `y`/`yes`; `SERVER` devices require exact `SERVER`.
    Approve {
        prepared: Box<PreparedApproveInvite>,
        require_server_word: bool,
    },
    /// Confirming device revocation (`RevokeDevice`). Requires `y`/`yes` or exact `KICK`.
    Kick {
        pen_slug: String,
        target_summary: String,
        device_pubkeys: Vec<Ed25519PublicKey>,
    },
    /// Confirming a live Timed Door knock after 6-digit SAS verification.
    /// Requires typing the last 3 digits of `sas_code`.
    DoorKnock {
        knock_id: String,
        pen_slug: String,
        handle: String,
        device_name: String,
        sas_code: String,
        is_owner_own_device: bool,
    },
}

/// Per-user background service health for the active machine (default state dir only).
#[derive(Debug, Clone, Default)]
pub struct ServiceHealthSummary {
    pub daemon: Option<ServiceStatus>,
    pub hostd: Option<ServiceStatus>,
}

/// Point-in-time read-only view backing the TUI layout.
#[derive(Debug, Clone, Default)]
pub struct TuiSnapshot {
    pub dashboard: AdminDashboardSnapshot,
    pub status: Option<StatusReport>,
    pub services: ServiceHealthSummary,
    pub pending_approvals: Vec<PreparedApproveInvite>,
    pub pending_approvals_by_pen: BTreeMap<String, usize>,
    pub pending_approvals_warning: Option<String>,
    pub daemon_running: bool,
    pub last_refresh_unix: i64,
}

/// Mutable in-memory state owned by the `hogman vt100` event loop.
#[derive(Debug, Clone)]
pub struct TuiState {
    pub active_pen: Option<String>,
    pub snapshot: TuiSnapshot,
    pub active_door: Option<ActiveDoorView>,
    pub log_lines: Vec<LogLine>,
    pub input: String,
    pub cursor: usize,
    pub history: Vec<String>,
    pub history_index: Option<usize>,
    pub history_draft: Option<String>,
    pub pending_confirm: Option<PendingConfirmation>,
    pub confirm_installed_at: Option<Instant>,
    pub queued_door_knocks: VecDeque<PendingDoorKnockView>,
    pub scroll_offset: usize,
    pub should_quit: bool,
}

impl TuiState {
    /// Creates a new [`TuiState`] initialized from `snapshot` and optional explicit pen slug.
    pub fn new(requested_pen: Option<String>, snapshot: TuiSnapshot) -> Self {
        let active_pen = resolve_initial_active_pen(requested_pen, &snapshot);
        Self {
            active_pen,
            snapshot,
            active_door: None,
            log_lines: Vec::new(),
            input: String::new(),
            cursor: 0,
            history: Vec::new(),
            history_index: None,
            history_draft: None,
            pending_confirm: None,
            confirm_installed_at: None,
            queued_door_knocks: VecDeque::new(),
            scroll_offset: 0,
            should_quit: false,
        }
    }

    /// Replaces `self.snapshot`, preserving cached pending-approval badge counts for pens not
    /// polled on this tick, and keeping `active_pen` pointing to an existing pen when possible.
    pub fn apply_snapshot(&mut self, mut snapshot: TuiSnapshot) {
        for (slug, count) in &self.snapshot.pending_approvals_by_pen {
            if snapshot.dashboard.pens.iter().any(|p| p.pen_slug == *slug) {
                snapshot
                    .pending_approvals_by_pen
                    .entry(slug.clone())
                    .or_insert(*count);
            }
        }
        let current_valid = self
            .active_pen
            .as_deref()
            .is_some_and(|slug| snapshot.dashboard.pens.iter().any(|p| p.pen_slug == slug));
        if !current_valid {
            self.active_pen = resolve_initial_active_pen(self.active_pen.take(), &snapshot);
        }
        self.snapshot = snapshot;
    }

    /// Installs `confirm` as the active confirmation prompt, clearing any in-progress input and
    /// arming the [`CONFIRM_ENTER_DEBOUNCE`] window.
    pub fn install_confirmation(&mut self, confirm: PendingConfirmation) {
        self.install_confirmation_at(confirm, Instant::now());
    }

    /// Deterministic clock variant of [`Self::install_confirmation`] for unit tests.
    pub fn install_confirmation_at(&mut self, confirm: PendingConfirmation, now: Instant) {
        self.pending_confirm = Some(confirm);
        self.input.clear();
        self.cursor = 0;
        self.history_index = None;
        self.history_draft = None;
        self.confirm_installed_at = Some(now);
    }

    /// Clears the active confirmation prompt and promotes the next queued door knock, if any.
    pub fn clear_confirmation(&mut self) {
        self.clear_confirmation_at(Instant::now());
    }

    /// Deterministic clock variant of [`Self::clear_confirmation`] for unit tests.
    pub fn clear_confirmation_at(&mut self, now: Instant) {
        self.pending_confirm = None;
        self.confirm_installed_at = None;
        self.promote_queued_door_knock_at(now);
    }

    /// Promotes the next queued door knock when no confirmation prompt is currently active.
    pub fn promote_queued_door_knock_at(&mut self, now: Instant) {
        if self.pending_confirm.is_some() {
            return;
        }
        if let Some(next_knock) = self.queued_door_knocks.pop_front() {
            let pen_slug = self
                .active_door
                .as_ref()
                .map(|d| d.pen_slug.clone())
                .unwrap_or_default();
            self.install_confirmation_at(
                PendingConfirmation::DoorKnock {
                    knock_id: next_knock.knock_id,
                    pen_slug,
                    handle: next_knock.handle,
                    device_name: next_knock.device_name,
                    sas_code: next_knock.sas_code,
                    is_owner_own_device: next_knock.is_owner_own_device,
                },
                now,
            );
            self.push_log(
                LogLevel::Warn,
                "Next queued door knock is ready — verify the SAS code and type the last 3 digits to approve (n/Enter cancels).",
            );
        }
    }

    /// Returns `true` if a confirmation prompt is active and still inside
    /// [`CONFIRM_ENTER_DEBOUNCE`].
    pub fn is_confirm_debounced(&self, now: Instant) -> bool {
        self.pending_confirm.is_some()
            && self
                .confirm_installed_at
                .is_some_and(|t| now.saturating_duration_since(t) < CONFIRM_ENTER_DEBOUNCE)
    }

    /// Installs an incoming door knock prompt if no confirmation is active, or queues it without
    /// overwriting an existing `Approve`, `Kick`, or `DoorKnock` confirmation.
    pub fn enqueue_or_install_door_knock(
        &mut self,
        pen_slug: &str,
        knock: PendingDoorKnockView,
        now: Instant,
    ) {
        let already_showing = matches!(
            self.pending_confirm.as_ref(),
            Some(PendingConfirmation::DoorKnock { knock_id, .. }) if knock_id == &knock.knock_id
        );
        let already_queued = self
            .queued_door_knocks
            .iter()
            .any(|q| q.knock_id == knock.knock_id);
        if already_showing || already_queued {
            return;
        }
        if self.pending_confirm.is_none() {
            self.install_confirmation_at(
                PendingConfirmation::DoorKnock {
                    knock_id: knock.knock_id,
                    pen_slug: pen_slug.to_owned(),
                    handle: knock.handle,
                    device_name: knock.device_name,
                    sas_code: knock.sas_code,
                    is_owner_own_device: knock.is_owner_own_device,
                },
                now,
            );
        } else {
            self.queued_door_knocks.push_back(knock);
            self.push_log(
                LogLevel::Info,
                "Queued incoming door knock — finish or cancel current prompt first.",
            );
        }
    }

    /// Clears stale `DoorKnock` confirmations and queued knocks that no longer match
    /// `current_pending_id`, without touching active `Approve` or `Kick` confirmations.
    pub fn prune_stale_door_knock(&mut self, current_pending_id: Option<&str>, now: Instant) {
        match current_pending_id {
            None => {
                self.queued_door_knocks.clear();
                if matches!(
                    self.pending_confirm.as_ref(),
                    Some(PendingConfirmation::DoorKnock { .. })
                ) {
                    self.clear_confirmation_at(now);
                }
            }
            Some(active_id) => {
                self.queued_door_knocks.retain(|q| q.knock_id == active_id);
                let is_stale_door = matches!(
                    self.pending_confirm.as_ref(),
                    Some(PendingConfirmation::DoorKnock { knock_id, .. }) if knock_id != active_id
                );
                if is_stale_door {
                    self.clear_confirmation_at(now);
                }
            }
        }
    }

    /// Returns the currently selected [`AdminPenView`], if any.
    pub fn active_pen_view(&self) -> Option<&AdminPenView> {
        let slug = self.active_pen.as_deref()?;
        self.snapshot
            .dashboard
            .pens
            .iter()
            .find(|p| p.pen_slug == slug)
    }

    /// Returns the currently selected [`PenStatusView`], if any.
    pub fn active_pen_status(&self) -> Option<&PenStatusView> {
        let slug = self.active_pen.as_deref()?;
        self.snapshot
            .status
            .as_ref()?
            .pens
            .iter()
            .find(|p| p.pen_slug == slug)
    }

    /// Returns all known pen slugs in sorted order from the dashboard snapshot.
    pub fn pen_slugs(&self) -> Vec<&str> {
        self.snapshot
            .dashboard
            .pens
            .iter()
            .map(|p| p.pen_slug.as_str())
            .collect()
    }

    /// Switches `active_pen` to `slug` if it exists in the current snapshot.
    pub fn select_pen(&mut self, slug: &str) -> bool {
        if self
            .snapshot
            .dashboard
            .pens
            .iter()
            .any(|p| p.pen_slug == slug)
        {
            self.active_pen = Some(slug.to_owned());
            true
        } else {
            false
        }
    }

    /// Switches `active_pen` to the pen at `index` (0-based) if it exists in the current snapshot.
    pub fn select_pen_index(&mut self, index: usize) -> Option<String> {
        let slug = self.snapshot.dashboard.pens.get(index)?.pen_slug.clone();
        self.active_pen = Some(slug.clone());
        Some(slug)
    }

    /// Cycles to the next pen in snapshot order and returns its slug.
    pub fn cycle_pen(&mut self) -> Option<String> {
        let pens = &self.snapshot.dashboard.pens;
        if pens.is_empty() {
            return None;
        }
        let next_idx = match self.active_pen.as_deref() {
            Some(cur) => pens
                .iter()
                .position(|p| p.pen_slug == cur)
                .map_or(0, |i| (i + 1) % pens.len()),
            None => 0,
        };
        let slug = pens[next_idx].pen_slug.clone();
        self.active_pen = Some(slug.clone());
        Some(slug)
    }

    /// Cycles to the previous pen in snapshot order and returns its slug.
    pub fn cycle_pen_prev(&mut self) -> Option<String> {
        let pens = &self.snapshot.dashboard.pens;
        if pens.is_empty() {
            return None;
        }
        let prev_idx = match self.active_pen.as_deref() {
            Some(cur) => pens
                .iter()
                .position(|p| p.pen_slug == cur)
                .map_or(pens.len() - 1, |i| (i + pens.len() - 1) % pens.len()),
            None => pens.len() - 1,
        };
        let slug = pens[prev_idx].pen_slug.clone();
        self.active_pen = Some(slug.clone());
        Some(slug)
    }

    /// Appends a sanitized (possibly multi-line) entry to the bounded output log ring buffer.
    pub fn push_log(&mut self, level: LogLevel, text: impl AsRef<str>) {
        for line in sanitize_multiline(text.as_ref()) {
            self.log_lines.push(LogLine { level, text: line });
        }
        if self.log_lines.len() > MAX_LOG_LINES {
            let excess = self.log_lines.len() - MAX_LOG_LINES;
            self.log_lines.drain(0..excess);
        }
    }

    /// Inserts one character at `self.cursor` (UTF-8 boundary safe).
    pub fn insert_char(&mut self, ch: char) {
        let idx = self.cursor.min(self.input.len());
        self.input.insert(idx, ch);
        self.cursor = idx + ch.len_utf8();
    }

    /// Deletes the character immediately before `self.cursor`.
    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let prev = self.input[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
        self.input.replace_range(prev..self.cursor, "");
        self.cursor = prev;
    }

    /// Deletes the character at `self.cursor`.
    pub fn delete_char(&mut self) {
        if self.cursor >= self.input.len() {
            return;
        }
        let next = self.input[self.cursor..]
            .chars()
            .next()
            .map_or(self.input.len(), |c| self.cursor + c.len_utf8());
        self.input.replace_range(self.cursor..next, "");
    }

    /// Moves the input cursor one UTF-8 character left.
    pub fn move_left(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.cursor = self.input[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
    }

    /// Moves the input cursor one UTF-8 character right.
    pub fn move_right(&mut self) {
        if self.cursor >= self.input.len() {
            return;
        }
        if let Some(ch) = self.input[self.cursor..].chars().next() {
            self.cursor += ch.len_utf8();
        }
    }

    /// Moves the input cursor to the start of the line.
    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    /// Moves the input cursor to the end of the line.
    pub fn move_end(&mut self) {
        self.cursor = self.input.len();
    }

    /// Takes the current input line, resets the buffer/cursor/history navigation, and returns it.
    pub fn take_input(&mut self) -> String {
        self.cursor = 0;
        self.history_index = None;
        self.history_draft = None;
        std::mem::take(&mut self.input)
    }

    /// Records a submitted non-empty command line in the bounded history buffer.
    pub fn push_history(&mut self, line: String) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.history.last().is_some_and(|last| last == trimmed) {
            return;
        }
        self.history.push(trimmed.to_owned());
        if self.history.len() > MAX_HISTORY_LEN {
            let excess = self.history.len() - MAX_HISTORY_LEN;
            self.history.drain(0..excess);
        }
    }

    /// Navigates backward (older) in input history.
    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_index {
            None => {
                self.history_draft = Some(self.input.clone());
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.history_index = Some(next_idx);
        self.input = self.history[next_idx].clone();
        self.cursor = self.input.len();
    }

    /// Navigates forward (newer) in input history, restoring the draft at the end.
    pub fn history_next(&mut self) {
        let Some(cur) = self.history_index else {
            return;
        };
        if cur + 1 < self.history.len() {
            let next_idx = cur + 1;
            self.history_index = Some(next_idx);
            self.input = self.history[next_idx].clone();
        } else {
            self.history_index = None;
            self.input = self.history_draft.take().unwrap_or_default();
        }
        self.cursor = self.input.len();
    }

    /// Scrolls the output log upward (away from the latest line).
    pub fn scroll_up(&mut self, lines: usize) {
        self.scroll_offset = self
            .scroll_offset
            .saturating_add(lines)
            .min(self.log_lines.len());
    }

    /// Scrolls the output log downward (toward the latest line).
    pub fn scroll_down(&mut self, lines: usize) {
        self.scroll_offset = self.scroll_offset.saturating_sub(lines);
    }

    /// Pins the output log back to the bottom.
    pub fn scroll_bottom(&mut self) {
        self.scroll_offset = 0;
    }
}

fn resolve_initial_active_pen(requested: Option<String>, snapshot: &TuiSnapshot) -> Option<String> {
    if let Some(req) = requested {
        if snapshot.dashboard.pens.iter().any(|p| p.pen_slug == req) {
            return Some(req);
        }
        // Preserve explicit request even if snapshot failed to load yet.
        if snapshot.dashboard.pens.is_empty() {
            return Some(req);
        }
    }
    if let Some(default_slug) = snapshot
        .status
        .as_ref()
        .and_then(|s| s.default_pen.as_deref())
        && snapshot
            .dashboard
            .pens
            .iter()
            .any(|p| p.pen_slug == default_slug)
    {
        return Some(default_slug.to_owned());
    }
    snapshot.dashboard.pens.first().map(|p| p.pen_slug.clone())
}

fn daemon_socket_path(state_dir: &Path, config: &HogmanConfig) -> PathBuf {
    config
        .socket
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("daemon.sock"))
}

fn create_daemon_snapshot_source(sock_path: PathBuf) -> Arc<dyn DaemonSnapshotSource> {
    #[cfg(unix)]
    {
        Arc::new(crate::native_host::UnixSocketSnapshotSource::new(sock_path))
    }
    #[cfg(windows)]
    {
        Arc::new(crate::native_host::NamedPipeSnapshotSource::new(
            sock_path.to_string_lossy().into_owned(),
        ))
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Loads a fresh [`TuiSnapshot`] strictly using existing `hogman-cli` helpers.
///
/// Network errors (daemon stopped, registry unreachable) are recorded gracefully rather than
/// aborting the terminal UI.
pub async fn load_tui_snapshot(
    state_dir: &Path,
    using_default_state_dir: bool,
    allow_insecure_http: bool,
    config: &HogmanConfig,
    active_pen_hint: Option<&str>,
    include_remote_approvals: bool,
    include_inactive_pens: bool,
) -> TuiSnapshot {
    let sock_path = daemon_socket_path(state_dir, config);
    let status = build_status_report(state_dir, config, &sock_path, None).ok();
    let daemon_running = status.as_ref().is_some_and(|s| s.daemon_socket_ready);

    let services = if using_default_state_dir {
        let env = ServiceEnv::from_system(state_dir.to_path_buf());
        let runner = SystemCommandRunner;
        ServiceHealthSummary {
            daemon: service_status(&env, &runner, ServiceKind::Daemon).ok(),
            hostd: service_status(&env, &runner, ServiceKind::Hostd).ok(),
        }
    } else {
        ServiceHealthSummary::default()
    };

    let mut pending_approvals = Vec::new();
    let mut pending_approvals_by_pen = BTreeMap::new();
    let mut pending_approvals_warning = None;

    let dashboard = match ClientStore::open(state_dir.to_path_buf()) {
        Ok(mut store) => {
            let source = create_daemon_snapshot_source(sock_path);
            let proxy_ports =
                crate::cli::runtime::fetch_live_daemon_proxy_ports(&store, source.as_ref()).await;
            let snap = build_admin_dashboard_snapshot(&mut store, &proxy_ports);

            if include_remote_approvals {
                let target_slug = active_pen_hint
                    .filter(|slug| snap.pens.iter().any(|p| p.pen_slug == *slug))
                    .or_else(|| {
                        status
                            .as_ref()
                            .and_then(|s| s.default_pen.as_deref())
                            .filter(|slug| snap.pens.iter().any(|p| p.pen_slug == *slug))
                    })
                    .or_else(|| snap.pens.first().map(|p| p.pen_slug.as_str()));

                let owned_slugs: Vec<String> = status
                    .as_ref()
                    .map(|s| {
                        s.pens
                            .iter()
                            .filter(|p| p.is_owner)
                            .map(|p| p.pen_slug.clone())
                            .collect()
                    })
                    .unwrap_or_default();

                if !owned_slugs.is_empty()
                    && let Ok(keychain) = LocalFileKeychain::open(state_dir.join("keys"))
                {
                    let slugs_to_poll: Vec<String> = if include_inactive_pens {
                        owned_slugs
                    } else {
                        owned_slugs
                            .into_iter()
                            .filter(|slug| target_slug == Some(slug.as_str()))
                            .collect()
                    };
                    for slug in slugs_to_poll {
                        match list_verified_pending_approvals(
                            &mut store,
                            &keychain,
                            &slug,
                            allow_insecure_http,
                        )
                        .await
                        {
                            Ok(items) => {
                                pending_approvals_by_pen.insert(slug.clone(), items.len());
                                if target_slug == Some(slug.as_str()) {
                                    pending_approvals = items;
                                }
                            }
                            Err(err) => {
                                if target_slug == Some(slug.as_str()) {
                                    pending_approvals_warning =
                                        Some(sanitize_single_line(&err.to_string()));
                                }
                            }
                        }
                    }
                }
            }

            snap
        }
        Err(err) => {
            pending_approvals_warning = Some(sanitize_single_line(&err.to_string()));
            AdminDashboardSnapshot::default()
        }
    };

    TuiSnapshot {
        dashboard,
        status,
        services,
        pending_approvals,
        pending_approvals_by_pen,
        pending_approvals_warning,
        daemon_running,
        last_refresh_unix: unix_now_secs(),
    }
}
