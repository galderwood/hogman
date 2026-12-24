//! Shared live state and snapshot loader for `hogman vt100`.
//!
//! All data is loaded strictly through existing `hogman-cli` helpers:
//! - [`build_admin_dashboard_snapshot`]
//! - [`crate::cli::runtime::fetch_live_daemon_proxy_ports`]
//! - [`build_status_report`]
//! - [`service_status`] for `Daemon` and `Hostd` (when using the default state dir)

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hogman_dag::Ed25519PublicKey;
use hogman_dag::pobox::DoorKind;

use crate::cli::{PenStatusView, StatusReport, build_status_report};
use crate::config::HogmanConfig;
use crate::daemon::{AdminDashboardSnapshot, AdminPenView, build_admin_dashboard_snapshot};
use crate::native_host::DaemonSnapshotSource;
use crate::service::{ServiceEnv, ServiceKind, ServiceStatus, SystemCommandRunner, service_status};
use crate::state::{ClientStore, list_door_index};

use super::sanitize::{sanitize_multiline, sanitize_single_line};

/// Maximum number of log lines retained in the scrollable output ring buffer.
pub const MAX_LOG_LINES: usize = 500;

/// Maximum number of submitted commands retained in input history.
pub const MAX_HISTORY_LEN: usize = 100;

/// Maximum UTF-8 byte length permitted in the prompt input buffer (`N3`).
pub const MAX_INPUT_BYTES: usize = 4096;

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

/// Live pending SAS verification view for an active PO Box door knock.
///
/// The 6-digit `sas_code` is displayed on both the joining device and the approver screen so the
/// operator can compare them and confirm with `[y/N]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDoorKnockView {
    pub knock_id: String,
    pub door_id_hex: String,
    pub door_kind: DoorKind,
    pub handle: String,
    pub device_name: String,
    pub fingerprint: String,
    pub wants_host: bool,
    pub sas_code: String,
    pub warning: Option<String>,
    pub is_owner_own_device: bool,
}

/// Live PO Box door status rendered in the banner above the output log.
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
    /// Confirming device revocation (`RevokeDevice`). Requires `y`/`yes` or exact `KICK`.
    Kick {
        pen_slug: String,
        target_summary: String,
        device_pubkeys: Vec<Ed25519PublicKey>,
    },
    /// Confirming a Unified PO Box door drop (`JoinPen` or `AddOwnDevice`).
    /// Displays `sas_code` for visual comparison with the joining device and requires `y`/`yes`.
    DoorKnock {
        knock_id: String,
        door_id_hex: String,
        door_kind: DoorKind,
        pen_slug: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        wants_host: bool,
        sas_code: String,
        is_owner_own_device: bool,
        from_live_door: bool,
    },
    /// Second-step confirmation after SAS match (or owner-handle directory backfill)
    /// requiring exact typed `"SERVER"` or `"OWNER-HANDLE"`.
    PoboxEscalation {
        pen_slug: String,
        knock_id: String,
        door_id_hex: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        required_token: &'static str,
        from_live_door: bool,
        backfill_only: bool,
    },
    /// Owner confirmation for an already-SAS-verified owner-lane `DeviceAddRequest` (`y`/`yes`).
    OwnerDeviceAdd {
        pen_slug: String,
        msg_id_hex: String,
        authoritative_handle: String,
        requester_device_name: String,
        new_device_name: String,
        fingerprint: String,
    },
}

/// Per-user background service health for the active machine (default state dir only).
#[derive(Debug, Clone, Default)]
pub struct ServiceHealthSummary {
    pub daemon: Option<ServiceStatus>,
    pub hostd: Option<ServiceStatus>,
}

/// Locally tracked unexpired PO Box door for a pen (read from `pobox_doors.json` without
/// touching secrets or network), so `vt100` surfaces `[DOOR OPEN]` even for shell-opened doors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedDoorBanner {
    pub door_id_hex: String,
    pub expires_at_unix: i64,
}

/// Point-in-time read-only view backing the TUI layout.
#[derive(Debug, Clone, Default)]
pub struct TuiSnapshot {
    pub dashboard: AdminDashboardSnapshot,
    pub status: Option<StatusReport>,
    pub services: ServiceHealthSummary,
    pub pending_approvals_by_pen: BTreeMap<String, usize>,
    /// Unexpired locally tracked PO Box doors keyed by pen slug.
    pub open_doors_by_pen: BTreeMap<String, PersistedDoorBanner>,
    /// Fatal local state load error (e.g. corrupt/incompatible `client_state.json`), surfaced
    /// prominently in the TUI instead of falling back to `(no pen)`.
    pub state_error: Option<String>,
    /// Non-fatal subsystem warnings (corrupt authority log, daemon IPC error, service check error).
    pub snapshot_warnings: Vec<String>,
    pub daemon_running: bool,
    pub last_refresh_unix: i64,
}

/// Section grouping inside the on-demand `Ctrl-A` / `/admin` overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminOverlaySection {
    Members,
    Shares,
    PendingApprovals,
}

/// One selectable row in the `Ctrl-A` / `/admin` overlay.
///
/// Selecting a row with `Enter` strictly fills `state.input` with `command_template`; it NEVER
/// executes or confirms any action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminOverlayEntry {
    pub key: String,
    pub section: AdminOverlaySection,
    pub tag: &'static str,
    pub primary: String,
    pub secondary: Option<String>,
    pub command_template: String,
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
    pub input_filled_at: Option<Instant>,
    input_cap_warned: bool,
    pub history: Vec<String>,
    pub history_index: Option<usize>,
    pub history_draft: Option<String>,
    pub pending_confirm: Option<PendingConfirmation>,
    pub confirm_installed_at: Option<Instant>,
    pub in_flight_commit: Option<&'static str>,
    pub admin_overlay_open: bool,
    pub admin_selected: usize,
    pub admin_selected_key: Option<String>,
    pub queued_door_knocks: VecDeque<PendingDoorKnockView>,
    pub busy_status: Option<(String, usize)>,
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
            input_filled_at: None,
            input_cap_warned: false,
            history: Vec::new(),
            history_index: None,
            history_draft: None,
            pending_confirm: None,
            confirm_installed_at: None,
            in_flight_commit: None,
            admin_overlay_open: false,
            admin_selected: 0,
            admin_selected_key: None,
            queued_door_knocks: VecDeque::new(),
            busy_status: None,
            scroll_offset: 0,
            should_quit: false,
        }
    }

    /// Advances the active wait-spinner animation frame counter, if a busy status is set.
    pub fn advance_spinner(&mut self) {
        if let Some((_, ref mut frame)) = self.busy_status {
            *frame = frame.wrapping_add(1);
        }
    }

    /// Replaces `self.snapshot`, preserving cached pending-approval badge counts for pens not
    /// polled on this tick, keeping `active_pen` pointing to an existing pen when possible,
    /// logging any newly surfaced state errors or warnings, and re-syncing `admin_selected`
    /// against `admin_selected_key`.
    pub fn apply_snapshot(&mut self, mut snapshot: TuiSnapshot) {
        let prev_state_error = self.snapshot.state_error.clone();
        let prev_warnings = self.snapshot.snapshot_warnings.clone();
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
            self.admin_selected = 0;
            self.admin_selected_key = None;
        }
        self.snapshot = snapshot;
        self.record_snapshot_diagnostics(prev_state_error.as_deref(), &prev_warnings);
        if let Some(ref key) = self.admin_selected_key {
            let entries = build_admin_overlay_entries(self);
            if let Some(pos) = entries.iter().position(|e| &e.key == key) {
                self.admin_selected = pos;
            } else {
                // Keep the stale key until the user moves, closes, or confirms so Enter refuses
                // rather than silently filling whichever row shifted into this index.
                self.admin_selected = 0;
            }
        }
    }

    /// Logs newly surfaced snapshot errors/warnings once per transition so failures are always
    /// visible in the terminal log without spamming identical lines on every refresh tick.
    pub fn record_snapshot_diagnostics(
        &mut self,
        prev_state_error: Option<&str>,
        prev_warnings: &[String],
    ) {
        match (prev_state_error, self.snapshot.state_error.clone()) {
            (prev, Some(err)) if prev != Some(err.as_str()) => {
                self.push_log(
                    LogLevel::Error,
                    format!(
                        "State error: {} — run /doctor here or `hogman doctor` in your shell (`hogman doctor --reset-state` for confirmed backup-and-reset).",
                        sanitize_single_line(&err)
                    ),
                );
            }
            (Some(_), None) => {
                self.push_log(LogLevel::Ok, "Local state loaded cleanly.");
            }
            _ => {}
        }
        let new_warnings: Vec<String> = self
            .snapshot
            .snapshot_warnings
            .iter()
            .filter(|w| !prev_warnings.iter().any(|p| p == *w))
            .cloned()
            .collect();
        for warning in new_warnings {
            self.push_log(
                LogLevel::Warn,
                format!("Warning: {}", sanitize_single_line(&warning)),
            );
        }
    }

    /// Installs `confirm` as the active confirmation prompt, clearing any in-progress input and
    /// arming the [`CONFIRM_ENTER_DEBOUNCE`] window.
    pub fn install_confirmation(&mut self, confirm: PendingConfirmation) {
        self.install_confirmation_at(confirm, Instant::now());
    }

    /// Deterministic clock variant of [`Self::install_confirmation`] for unit tests.
    pub fn install_confirmation_at(&mut self, confirm: PendingConfirmation, now: Instant) {
        self.pending_confirm = Some(confirm);
        self.admin_overlay_open = false;
        self.input.clear();
        self.cursor = 0;
        self.input_filled_at = None;
        self.input_cap_warned = false;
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
        self.input_filled_at = None;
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
                .or_else(|| self.active_pen.clone())
                .unwrap_or_default();
            let from_live_door = self
                .active_door
                .as_ref()
                .is_some_and(|d| d.window_id_hex == next_knock.door_id_hex);
            let role_tag = if next_knock.wants_host {
                " [SERVER]"
            } else {
                ""
            };
            let handle_clean = sanitize_single_line(&next_knock.handle);
            let dev_clean = sanitize_single_line(&next_knock.device_name);
            let fp_clean = sanitize_single_line(&next_knock.fingerprint);
            let sas_clean = sanitize_single_line(&next_knock.sas_code);
            let pen_clean = sanitize_single_line(&pen_slug);
            self.install_confirmation_at(
                PendingConfirmation::DoorKnock {
                    knock_id: next_knock.knock_id,
                    door_id_hex: next_knock.door_id_hex,
                    door_kind: next_knock.door_kind,
                    pen_slug,
                    handle: next_knock.handle,
                    device_name: next_knock.device_name,
                    fingerprint: next_knock.fingerprint,
                    wants_host: next_knock.wants_host,
                    sas_code: next_knock.sas_code,
                    is_owner_own_device: next_knock.is_owner_own_device,
                    from_live_door,
                },
                now,
            );
            self.push_blank_line();
            self.push_log(
                LogLevel::Warn,
                format!("Next join request on '{pen_clean}':"),
            );
            self.push_log(
                LogLevel::Info,
                format!("  Device:  {handle_clean} / {dev_clean}{role_tag}"),
            );
            self.push_log(LogLevel::Info, format!("  Key ID:  {fp_clean}"));
            self.push_log(LogLevel::Warn, format!("  Code:    {sas_clean}"));
            self.push_log(
                LogLevel::Info,
                "  Action:  Verify this matches the joining device — type y to approve (n to skip)",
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

    /// Returns `true` if `self.input` was recently filled from an overlay/click template and is
    /// still inside [`CONFIRM_ENTER_DEBOUNCE`].
    pub fn is_input_fill_debounced(&self, now: Instant) -> bool {
        self.input_filled_at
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
            Some(PendingConfirmation::DoorKnock { knock_id, .. })
                | Some(PendingConfirmation::PoboxEscalation { knock_id, .. })
                if knock_id == &knock.knock_id
        );
        let already_queued = self
            .queued_door_knocks
            .iter()
            .any(|q| q.knock_id == knock.knock_id);
        if already_showing || already_queued {
            return;
        }
        if self.pending_confirm.is_none() {
            let role_tag = if knock.wants_host { " [SERVER]" } else { "" };
            let pen_clean = sanitize_single_line(pen_slug);
            let handle_clean = sanitize_single_line(&knock.handle);
            let dev_clean = sanitize_single_line(&knock.device_name);
            let fp_clean = sanitize_single_line(&knock.fingerprint);
            let sas_clean = sanitize_single_line(&knock.sas_code);
            self.install_confirmation_at(
                PendingConfirmation::DoorKnock {
                    knock_id: knock.knock_id,
                    door_id_hex: knock.door_id_hex,
                    door_kind: knock.door_kind,
                    pen_slug: pen_slug.to_owned(),
                    handle: knock.handle,
                    device_name: knock.device_name,
                    fingerprint: knock.fingerprint,
                    wants_host: knock.wants_host,
                    sas_code: knock.sas_code,
                    is_owner_own_device: knock.is_owner_own_device,
                    from_live_door: true,
                },
                now,
            );
            self.push_blank_line();
            self.push_log(LogLevel::Warn, format!("Join request on '{pen_clean}':"));
            self.push_log(
                LogLevel::Info,
                format!("  Device:  {handle_clean} / {dev_clean}{role_tag}"),
            );
            self.push_log(LogLevel::Info, format!("  Key ID:  {fp_clean}"));
            self.push_log(LogLevel::Warn, format!("  Code:    {sas_clean}"));
            self.push_log(
                LogLevel::Info,
                "  Action:  Verify this matches the joining device — type y to approve (n to skip)",
            );
        } else {
            self.queued_door_knocks.push_back(knock);
            self.push_log(
                LogLevel::Info,
                "Queued incoming join request — finish or cancel current prompt first.",
            );
        }
    }

    /// Clears stale live `DoorKnock` confirmations and queued knocks that no longer match
    /// `current_pending_id`, without touching active `Kick`, `/approve`, or escalation prompts.
    ///
    /// When `announce_external` is `true`, logs a clear note explaining why the prompt cleared
    /// (e.g., approved or removed from another CLI session).
    pub fn prune_stale_door_knock(
        &mut self,
        current_pending_id: Option<&str>,
        now: Instant,
        announce_external: bool,
    ) {
        let cleared_label: Option<(String, String)> = match current_pending_id {
            None => {
                self.queued_door_knocks.clear();
                match self.pending_confirm.as_ref() {
                    Some(PendingConfirmation::DoorKnock {
                        handle,
                        device_name,
                        from_live_door: true,
                        ..
                    }) => Some((handle.clone(), device_name.clone())),
                    _ => None,
                }
            }
            Some(active_id) => {
                self.queued_door_knocks.retain(|q| q.knock_id == active_id);
                match self.pending_confirm.as_ref() {
                    Some(PendingConfirmation::DoorKnock {
                        knock_id,
                        handle,
                        device_name,
                        from_live_door: true,
                        ..
                    }) if knock_id != active_id => Some((handle.clone(), device_name.clone())),
                    _ => None,
                }
            }
        };
        if let Some((handle, device_name)) = cleared_label {
            self.clear_confirmation_at(now);
            if announce_external {
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "Join request for '{} / {}' was approved or removed elsewhere — prompt cleared.",
                        sanitize_single_line(&handle),
                        sanitize_single_line(&device_name),
                    ),
                );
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

    /// Returns `true` if the local device is an owner of the currently active pen.
    pub fn is_active_pen_owner(&self) -> bool {
        self.active_pen_status().is_some_and(|s| s.is_owner)
    }

    /// Returns `true` if the local device is an owner of `pen_slug`.
    pub fn is_pen_owner(&self, pen_slug: &str) -> bool {
        self.snapshot
            .status
            .as_ref()
            .and_then(|st| st.pens.iter().find(|p| p.pen_slug == pen_slug))
            .is_some_and(|p| p.is_owner)
    }

    /// Returns the persisted unexpired open door banner for the currently active pen, if any.
    pub fn active_pen_persisted_door(&self) -> Option<&PersistedDoorBanner> {
        let slug = self.active_pen.as_deref()?;
        self.snapshot.open_doors_by_pen.get(slug)
    }

    /// Returns `true` if the active pen currently has either a live or persisted open PO Box door.
    pub fn active_pen_has_open_door(&self) -> bool {
        let Some(slug) = self.active_pen.as_deref() else {
            return false;
        };
        self.active_door
            .as_ref()
            .is_some_and(|d| d.pen_slug == slug)
            || self.snapshot.open_doors_by_pen.contains_key(slug)
    }

    /// Opens the on-demand admin overlay (ignored while a confirmation prompt is active).
    pub fn open_admin_overlay(&mut self) -> bool {
        if self.pending_confirm.is_some() {
            return false;
        }
        self.admin_overlay_open = true;
        let entries = build_admin_overlay_entries(self);
        if entries.is_empty() {
            self.admin_selected = 0;
            self.admin_selected_key = None;
        } else if let Some(ref key) = self.admin_selected_key
            && let Some(pos) = entries.iter().position(|e| &e.key == key)
        {
            self.admin_selected = pos;
        } else {
            self.admin_selected = self.admin_selected.min(entries.len() - 1);
            self.admin_selected_key = Some(entries[self.admin_selected].key.clone());
        }
        true
    }

    /// Closes the on-demand admin overlay.
    pub fn close_admin_overlay(&mut self) {
        self.admin_overlay_open = false;
    }

    /// Moves admin overlay selection up by one row.
    pub fn admin_select_prev(&mut self) {
        let entries = build_admin_overlay_entries(self);
        if entries.is_empty() {
            self.admin_selected = 0;
            self.admin_selected_key = None;
        } else {
            self.admin_selected = self.admin_selected.saturating_sub(1).min(entries.len() - 1);
            self.admin_selected_key = Some(entries[self.admin_selected].key.clone());
        }
    }

    /// Moves admin overlay selection down by one row, clamped to available entries.
    pub fn admin_select_next(&mut self) {
        let entries = build_admin_overlay_entries(self);
        if entries.is_empty() {
            self.admin_selected = 0;
            self.admin_selected_key = None;
        } else {
            self.admin_selected = (self.admin_selected + 1).min(entries.len() - 1);
            self.admin_selected_key = Some(entries[self.admin_selected].key.clone());
        }
    }

    /// Moves admin overlay selection to the first entry.
    pub fn admin_select_home(&mut self) {
        let entries = build_admin_overlay_entries(self);
        self.admin_selected = 0;
        self.admin_selected_key = entries.first().map(|e| e.key.clone());
    }

    /// Moves admin overlay selection to the last entry.
    pub fn admin_select_end(&mut self) {
        let entries = build_admin_overlay_entries(self);
        if entries.is_empty() {
            self.admin_selected = 0;
            self.admin_selected_key = None;
        } else {
            self.admin_selected = entries.len() - 1;
            self.admin_selected_key = Some(entries[self.admin_selected].key.clone());
        }
    }

    /// Fills `self.input` with `text` and moves the cursor to the end without submitting,
    /// arming [`CONFIRM_ENTER_DEBOUNCE`] via `input_filled_at`.
    ///
    /// Rejects (never truncates) templates exceeding [`MAX_INPUT_BYTES`], leaving `self.input`
    /// and `self.cursor` unchanged and returning `false`.
    pub fn set_input_text(&mut self, text: String, now: Instant) -> bool {
        if text.len() > MAX_INPUT_BYTES {
            self.push_log(
                LogLevel::Warn,
                format!("Command template exceeded {MAX_INPUT_BYTES}-byte input limit; rejected."),
            );
            return false;
        }
        self.input = text;
        self.cursor = self.input.len();
        self.input_filled_at = Some(now);
        self.input_cap_warned = false;
        self.history_index = None;
        self.history_draft = None;
        true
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
            self.admin_selected = 0;
            self.admin_selected_key = None;
            true
        } else {
            false
        }
    }

    /// Switches `active_pen` to the pen at `index` (0-based) if it exists in the current snapshot.
    pub fn select_pen_index(&mut self, index: usize) -> Option<String> {
        let slug = self.snapshot.dashboard.pens.get(index)?.pen_slug.clone();
        self.active_pen = Some(slug.clone());
        self.admin_selected = 0;
        self.admin_selected_key = None;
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
        self.admin_selected = 0;
        self.admin_selected_key = None;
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
        self.admin_selected = 0;
        self.admin_selected_key = None;
        Some(slug)
    }

    /// Appends a single blank separator line if the log is non-empty and does not already end
    /// with a blank line.
    pub fn push_blank_line(&mut self) {
        if self.log_lines.last().is_some_and(|l| !l.text.is_empty()) {
            self.log_lines.push(LogLine {
                level: LogLevel::Info,
                text: String::new(),
            });
            if self.log_lines.len() > MAX_LOG_LINES {
                let excess = self.log_lines.len() - MAX_LOG_LINES;
                self.log_lines.drain(0..excess);
            }
        }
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

    /// Inserts one character at `self.cursor` (UTF-8 boundary safe), enforcing
    /// [`MAX_INPUT_BYTES`]. Emits at most one warning until space is freed or input is reset.
    pub fn insert_char(&mut self, ch: char) -> bool {
        if self.input.len().saturating_add(ch.len_utf8()) > MAX_INPUT_BYTES {
            if !self.input_cap_warned {
                self.input_cap_warned = true;
                self.push_log(
                    LogLevel::Warn,
                    format!("Input limit reached ({MAX_INPUT_BYTES} bytes)."),
                );
            }
            return false;
        }
        let idx = self.cursor.min(self.input.len());
        self.input.insert(idx, ch);
        self.cursor = idx + ch.len_utf8();
        self.input_cap_warned = false;
        true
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
        self.input_cap_warned = false;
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
        self.input_cap_warned = false;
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
        self.input_filled_at = None;
        self.input_cap_warned = false;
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

fn format_command_arg(sanitized: &str) -> String {
    let needs_quotes = sanitized.is_empty()
        || sanitized
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));
    if !needs_quotes {
        return sanitized.to_owned();
    }
    let mut out = String::with_capacity(sanitized.len() + 2);
    out.push('"');
    for ch in sanitized.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Builds the ordered selectable rows shown in the on-demand `Ctrl-A` / `/admin` overlay.
///
/// Security invariants:
/// - Never includes 6-digit verify codes for pending approvals (`B1`).
/// - Pending approvals are shown only when the local device is an owner of the active pen.
/// - Every display string is sanitized via [`sanitize_single_line`].
pub fn build_admin_overlay_entries(state: &TuiState) -> Vec<AdminOverlayEntry> {
    let mut entries = Vec::new();
    if let Some(pen) = state.active_pen_view() {
        for m in &pen.members {
            let handle = sanitize_single_line(&m.handle);
            let device = sanitize_single_line(&m.device_name);
            let tag = if m.is_host { "[SRV]" } else { "[DEV]" };
            let command_template = if device.is_empty() {
                format!("/kick {}", format_command_arg(&handle))
            } else {
                format!(
                    "/kick {} --device {}",
                    format_command_arg(&handle),
                    format_command_arg(&device)
                )
            };
            entries.push(AdminOverlayEntry {
                key: format!("member:{}", m.device_pubkey_hex),
                section: AdminOverlaySection::Members,
                tag,
                primary: handle,
                secondary: (!device.is_empty()).then_some(device),
                command_template,
            });
        }
        for s in &pen.shares {
            let slug = sanitize_single_line(&s.share_slug);
            let name = sanitize_single_line(&s.display_name);
            let tag = share_tag(s.cert_status.as_deref());
            let command_template = format!("/unshare {}", format_command_arg(&slug));
            let secondary = (!name.is_empty() && name != slug).then_some(name);
            entries.push(AdminOverlayEntry {
                key: format!("share:{}", s.fqdn),
                section: AdminOverlaySection::Shares,
                tag,
                primary: slug,
                secondary,
                command_template,
            });
        }
    }
    if state.is_active_pen_owner() {
        entries.push(AdminOverlayEntry {
            key: "action:approve".to_owned(),
            section: AdminOverlaySection::PendingApprovals,
            tag: "[APP]",
            primary: "Review pending PO Box approvals".to_owned(),
            secondary: Some("doors & device-add requests".to_owned()),
            command_template: "/approve".to_owned(),
        });
        if state.active_pen_has_open_door() {
            entries.push(AdminOverlayEntry {
                key: "action:close".to_owned(),
                section: AdminOverlaySection::PendingApprovals,
                tag: "[CLS]",
                primary: "Close open PO Box door".to_owned(),
                secondary: None,
                command_template: "/close".to_owned(),
            });
        } else {
            entries.push(AdminOverlayEntry {
                key: "action:open".to_owned(),
                section: AdminOverlaySection::PendingApprovals,
                tag: "[OPN]",
                primary: "Open a PO Box door (1h)".to_owned(),
                secondary: None,
                command_template: "/open".to_owned(),
            });
        }
    }
    entries
}

fn share_tag(cert_status: Option<&str>) -> &'static str {
    match cert_status {
        Some(raw) => {
            let lower = raw.to_ascii_lowercase();
            if lower.contains("tcp") {
                "[TCP]"
            } else if lower.contains("udp") {
                "[UDP]"
            } else if lower.contains("ready") || lower.contains("valid") || lower.contains("active")
            {
                "[TLS]"
            } else if lower.contains("mint") || lower.contains("pending") || lower.contains("wait")
            {
                "[MNT]"
            } else if lower.contains("err") || lower.contains("fail") || lower.contains("limit") {
                "[ERR]"
            } else {
                "[WEB]"
            }
        }
        None => "[---]",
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
/// Local state, daemon IPC, and service errors are captured explicitly in
/// [`TuiSnapshot::state_error`] and [`TuiSnapshot::snapshot_warnings`] so the UI never swallows
/// failures into a misleading `(no pen)` / healthy state.
pub async fn load_tui_snapshot(
    state_dir: &Path,
    using_default_state_dir: bool,
    _allow_insecure_http: bool,
    config: &HogmanConfig,
    _active_pen_hint: Option<&str>,
    _include_remote_approvals: bool,
    _include_inactive_pens: bool,
) -> TuiSnapshot {
    let sock_path = daemon_socket_path(state_dir, config);
    let mut snapshot_warnings: Vec<String> = Vec::new();
    let mut push_warning = |msg: String| {
        let clean = sanitize_single_line(&msg);
        if !clean.is_empty() && !snapshot_warnings.contains(&clean) {
            snapshot_warnings.push(clean);
        }
    };

    let (status, status_err) = match build_status_report(state_dir, config, &sock_path, None) {
        Ok(report) => {
            if let Some(ref sock_err) = report.daemon_socket_error {
                push_warning(format!("daemon socket error: {sock_err}"));
            }
            for pen in &report.pens {
                for warn in &pen.warnings {
                    push_warning(format!("pen '{}': {warn}", pen.pen_slug));
                }
            }
            (Some(report), None)
        }
        Err(err) => (None, Some(sanitize_single_line(&err.to_string()))),
    };
    let daemon_running = status.as_ref().is_some_and(|s| s.daemon_socket_ready);

    let services = if using_default_state_dir {
        let env = ServiceEnv::from_system(state_dir.to_path_buf());
        let runner = SystemCommandRunner::new();
        let daemon = match service_status(&env, &runner, ServiceKind::Daemon) {
            Ok(st) => Some(st),
            Err(err) => {
                push_warning(format!(
                    "background service check (hogman-daemon) failed: {err}"
                ));
                None
            }
        };
        let hostd = match service_status(&env, &runner, ServiceKind::Hostd) {
            Ok(st) => Some(st),
            Err(err) => {
                push_warning(format!(
                    "background service check (hogman-hostd) failed: {err}"
                ));
                None
            }
        };
        ServiceHealthSummary { daemon, hostd }
    } else {
        ServiceHealthSummary::default()
    };

    let pending_approvals_by_pen = BTreeMap::new();
    let mut open_doors_by_pen = BTreeMap::new();
    let mut state_error = None;
    let now_unix = unix_now_secs();

    let dashboard = match ClientStore::open(state_dir.to_path_buf()) {
        Ok(mut store) => {
            match list_door_index(&store) {
                Ok(doors) => {
                    for door in doors {
                        if door.expires_at_unix <= now_unix {
                            continue;
                        }
                        if let Ok(gid) = hogman_dag::GroupId::from_hex(&door.group_id_hex)
                            && let Some(rec) = store.get_pen(&gid)
                        {
                            let replace = open_doors_by_pen.get(&rec.pen_slug).is_none_or(
                                |prev: &PersistedDoorBanner| {
                                    door.expires_at_unix > prev.expires_at_unix
                                },
                            );
                            if replace {
                                open_doors_by_pen.insert(
                                    rec.pen_slug.clone(),
                                    PersistedDoorBanner {
                                        door_id_hex: door.door_id_hex,
                                        expires_at_unix: door.expires_at_unix,
                                    },
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    push_warning(format!("failed loading open PO Box doors index: {err}"));
                }
            }
            let source = create_daemon_snapshot_source(sock_path);
            let proxy_ports =
                match crate::cli::runtime::fetch_live_daemon_proxy_ports(&store, source.as_ref())
                    .await
                {
                    Ok(ports) => ports,
                    Err(err) => {
                        if daemon_running {
                            push_warning(format!(
                                "daemon socket is ready but live snapshot IPC failed: {err}"
                            ));
                        }
                        std::collections::HashMap::new()
                    }
                };
            let snap = build_admin_dashboard_snapshot(&mut store, &proxy_ports);
            for warn in &snap.warnings {
                // Avoid duplicating an authority-log failure already captured from `status.pens`.
                let dup_auth_log = status.as_ref().is_some_and(|st| {
                    warn.contains("failed loading authority log")
                        && st.pens.iter().any(|p| {
                            warn.starts_with(&format!("pen '{}':", p.pen_slug))
                                && p.warnings.iter().any(|w| w.contains("authority log"))
                        })
                });
                if !dup_auth_log {
                    push_warning(warn.clone());
                }
            }
            if let Some(err) = status_err {
                push_warning(format!("local status report failed: {err}"));
            }
            snap
        }
        Err(err) => {
            let err_clean = sanitize_single_line(&err.to_string());
            if let Some(st_err) = status_err
                && st_err != err_clean
            {
                push_warning(format!("local status report failed: {st_err}"));
            }
            state_error = Some(err_clean);
            AdminDashboardSnapshot::default()
        }
    };

    TuiSnapshot {
        dashboard,
        status,
        services,
        pending_approvals_by_pen,
        open_doors_by_pen,
        state_error,
        snapshot_warnings,
        daemon_running,
        last_refresh_unix: now_unix,
    }
}
