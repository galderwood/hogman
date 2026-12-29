//! Shared live state, modal inputs, key-stable panel cursors, and single-pass snapshot loader
//! for `hogman vt100`.
//!
//! All local data is loaded in a single pass per refresh without calling `build_status_report`
//! or hitting the registry:
//! - Opens [`ClientStore`] once per refresh and runs [`build_admin_dashboard_snapshot`] once.
//! - Queries live daemon proxy ports once via [`crate::cli::runtime::fetch_live_daemon_proxy_ports`].
//! - Loads `pobox_doors.json` once via [`list_door_index`].
//! - Loads [`ServiceHealthSummary`] once when `using_default_state_dir` is `true`.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hogman_dag::{Ed25519PublicKey, GroupId};
use hogman_dag::pobox::DoorKind;
use zeroize::{Zeroize, Zeroizing};

use crate::config::HogmanConfig;
use crate::daemon::{
    AdminDashboardSnapshot, AdminInboxMessageView, AdminMemberView, AdminPenView, AdminShareView,
    DaemonEvent, build_admin_dashboard_snapshot,
};
use crate::send::{PendingOfferSummary, TransferIpcStreamEvent};
use crate::native_host::{check_daemon_socket_status, daemon_snapshot_source};
use crate::service::{
    CommandRunner, ServiceEnv, ServiceKind, ServicePlatform, ServiceStatus, SystemCommandRunner,
    launchd, service_status, systemd,
};
use crate::state::{
    ClientStore, MAX_OWNER_PASSWORD_BYTES, OwnerUnlockCache, PenLifecycleStatus, SentDmEntry,
    list_door_index, list_sent_dm_entries, strip_single_trailing_newline,
};

use super::config::Vt100Config;
use super::sanitize::{sanitize_multiline, sanitize_single_line};

/// Maximum number of log lines retained in the bounded `Activity` ring buffer.
pub const MAX_LOG_LINES: usize = 500;

/// Maximum UTF-8 byte length permitted in any modal input buffer (`N3`).
pub const MAX_INPUT_BYTES: usize = 4096;

/// Minimum delay after installing a confirmation modal before `Enter` is accepted, preventing
/// accidental approval by a held or queued `Enter` keypress.
pub const CONFIRM_ENTER_DEBOUNCE: Duration = Duration::from_millis(500);

/// Default lifetime of transient bottom-bar status toasts.
pub const TOAST_TTL: Duration = Duration::from_secs(5);

/// Severity level for entries in the `Activity` log and bottom-bar toasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Ok,
    Warn,
    Error,
}

/// One sanitized entry in the bounded `Activity` ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub level: LogLevel,
    pub text: String,
    pub timestamp_unix: i64,
    pub repeat_count: usize,
}

/// Focusable accordion panels in the left rail (`1`–`4` / `Tab` / `Shift+Tab`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FocusPanel {
    Pens,
    Members,
    Shares,
    DoorsRequests,
}

impl FocusPanel {
    pub const ALL: [Self; 4] = [Self::Pens, Self::Members, Self::Shares, Self::DoorsRequests];

    pub const fn index(self) -> usize {
        match self {
            Self::Pens => 0,
            Self::Members => 1,
            Self::Shares => 2,
            Self::DoorsRequests => 3,
        }
    }

    pub const fn number(self) -> u8 {
        (self.index() as u8) + 1
    }

    pub const fn from_digit(digit: u8) -> Option<Self> {
        match digit {
            1 => Some(Self::Pens),
            2 => Some(Self::Members),
            3 => Some(Self::Shares),
            4 => Some(Self::DoorsRequests),
            _ => None,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Pens => Self::Members,
            Self::Members => Self::Shares,
            Self::Shares => Self::DoorsRequests,
            Self::DoorsRequests => Self::Pens,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Pens => Self::DoorsRequests,
            Self::Members => Self::Pens,
            Self::Shares => Self::Members,
            Self::DoorsRequests => Self::Shares,
        }
    }
}

/// Sub-tabs in the non-focusable right main pane (`[` / `]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RightTab {
    Details,
    Messages,
    Activity,
}

impl RightTab {
    pub const ALL: [Self; 3] = [Self::Details, Self::Messages, Self::Activity];

    pub const fn index(self) -> usize {
        match self {
            Self::Details => 0,
            Self::Messages => 1,
            Self::Activity => 2,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Details => Self::Messages,
            Self::Messages => Self::Activity,
            Self::Activity => Self::Details,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Details => Self::Activity,
            Self::Messages => Self::Details,
            Self::Activity => Self::Messages,
        }
    }
}

/// Returned when the previously highlighted item disappeared during a snapshot refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleSelection;

/// Key-stable cursor for one left-rail list panel.
///
/// Tracks the stable domain key of the highlighted item across background snapshot refreshes so
/// list reorders follow the item and item removals mark `stale_disappeared = true`, forcing
/// destructive/approval hotkeys to fail closed until the operator explicitly moves selection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanelListState {
    pub selected_index: usize,
    pub selected_key: Option<String>,
    pub stale_disappeared: bool,
}

impl PanelListState {
    /// Synchronizes `selected_index` against `keys` after a snapshot or approval refresh.
    pub fn sync_keys(&mut self, keys: &[String]) {
        if keys.is_empty() {
            if self.selected_key.is_some() {
                self.stale_disappeared = true;
            }
            self.selected_index = 0;
            return;
        }
        if let Some(ref key) = self.selected_key {
            if let Some(pos) = keys.iter().position(|k| k == key) {
                self.selected_index = pos;
                self.stale_disappeared = false;
            } else {
                // Keep `selected_key` intact and flag `stale_disappeared` so destructive actions
                // fail closed instead of silently targeting whichever row shifted into index 0.
                self.selected_index = 0;
                self.stale_disappeared = true;
            }
        } else {
            self.selected_index = 0;
            self.selected_key = Some(keys[0].clone());
            self.stale_disappeared = false;
        }
    }

    /// Explicitly selects `index` within `keys`, clearing `stale_disappeared`.
    pub fn select_index(&mut self, index: usize, keys: &[String]) {
        self.stale_disappeared = false;
        if keys.is_empty() {
            self.selected_index = 0;
            self.selected_key = None;
        } else {
            let clamped = index.min(keys.len() - 1);
            self.selected_index = clamped;
            self.selected_key = Some(keys[clamped].clone());
        }
    }

    /// Explicitly selects `key` if present in `keys`.
    pub fn select_key(&mut self, key: &str, keys: &[String]) -> bool {
        if let Some(pos) = keys.iter().position(|k| k == key) {
            self.selected_index = pos;
            self.selected_key = Some(keys[pos].clone());
            self.stale_disappeared = false;
            true
        } else {
            false
        }
    }

    /// Moves selection down by one row (clamped to the end).
    pub fn move_next(&mut self, keys: &[String]) {
        if keys.is_empty() {
            self.selected_index = 0;
            self.selected_key = None;
            self.stale_disappeared = false;
            return;
        }
        let next = if self.stale_disappeared {
            0
        } else {
            (self.selected_index + 1).min(keys.len() - 1)
        };
        self.select_index(next, keys);
    }

    /// Moves selection up by one row (clamped to `0`).
    pub fn move_prev(&mut self, keys: &[String]) {
        if keys.is_empty() {
            self.selected_index = 0;
            self.selected_key = None;
            self.stale_disappeared = false;
            return;
        }
        let prev = if self.stale_disappeared {
            0
        } else {
            self.selected_index.saturating_sub(1).min(keys.len() - 1)
        };
        self.select_index(prev, keys);
    }

    /// Jumps to the first row.
    pub fn move_home(&mut self, keys: &[String]) {
        self.select_index(0, keys);
    }

    /// Jumps to the last row.
    pub fn move_end(&mut self, keys: &[String]) {
        if keys.is_empty() {
            self.select_index(0, keys);
        } else {
            self.select_index(keys.len() - 1, keys);
        }
    }

    /// Resets selection cleanly (used when switching pens).
    pub fn reset(&mut self) {
        self.selected_index = 0;
        self.selected_key = None;
        self.stale_disappeared = false;
    }

    /// Resolves the live index for `selected_key` in `keys`, returning [`Err(StaleSelection)`] if
    /// the previously selected key vanished on refresh (fail-closed) and `Ok(None)` when empty.
    pub fn resolve_index(&self, keys: &[String]) -> Result<Option<usize>, StaleSelection> {
        if self.stale_disappeared {
            return Err(StaleSelection);
        }
        if keys.is_empty() {
            return Ok(None);
        }
        if let Some(ref key) = self.selected_key {
            match keys.iter().position(|k| k == key) {
                Some(pos) => Ok(Some(pos)),
                None => Err(StaleSelection),
            }
        } else {
            Ok(Some(self.selected_index.min(keys.len() - 1)))
        }
    }
}

/// Result of attempting to insert a character into [`ModalInput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalInputInsert {
    Inserted,
    /// First hit against [`MAX_INPUT_BYTES`] since the buffer had free space (caller should warn once).
    SaturatedFirst,
    /// Repeated hit while already saturated (caller should stay silent).
    SaturatedRepeat,
}

/// Reusable single-line UTF-8 modal text input enforcing [`MAX_INPUT_BYTES`], single saturation
/// warning, and fail-closed bracketed paste protection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModalInput {
    pub text: String,
    pub cursor: usize,
    cap_warned: bool,
}

impl ModalInput {
    pub fn new(initial: impl Into<String>) -> Self {
        let text = initial.into();
        let cursor = text.len();
        Self {
            text,
            cursor,
            cap_warned: false,
        }
    }

    /// Inserts `ch` at `self.cursor` (UTF-8 safe), enforcing [`MAX_INPUT_BYTES`].
    pub fn insert_char(&mut self, ch: char) -> ModalInputInsert {
        if self.text.len().saturating_add(ch.len_utf8()) > MAX_INPUT_BYTES {
            if !self.cap_warned {
                self.cap_warned = true;
                return ModalInputInsert::SaturatedFirst;
            }
            return ModalInputInsert::SaturatedRepeat;
        }
        let idx = self.cursor.min(self.text.len());
        self.text.insert(idx, ch);
        self.cursor = idx + ch.len_utf8();
        self.cap_warned = false;
        ModalInputInsert::Inserted
    }

    /// Deletes the UTF-8 character immediately before `self.cursor`.
    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let prev = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
        self.text.replace_range(prev..self.cursor, "");
        self.cursor = prev;
        self.cap_warned = false;
    }

    /// Deletes the UTF-8 character at `self.cursor`.
    pub fn delete_char(&mut self) {
        if self.cursor >= self.text.len() {
            return;
        }
        let next = self.text[self.cursor..]
            .chars()
            .next()
            .map_or(self.text.len(), |c| self.cursor + c.len_utf8());
        self.text.replace_range(self.cursor..next, "");
        self.cap_warned = false;
    }

    pub fn move_left(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.cursor = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
    }

    pub fn move_right(&mut self) {
        if self.cursor >= self.text.len() {
            return;
        }
        if let Some(ch) = self.text[self.cursor..].chars().next() {
            self.cursor += ch.len_utf8();
        }
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.text.len();
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.cap_warned = false;
    }

    /// Inserts a bracketed paste fail-closed:
    /// - Rejects any paste containing `\r` or `\n` (prevents newline injection / auto-submit).
    /// - Rejects `raw.len() > MAX_INPUT_BYTES` or pre-sanitize overflow BEFORE allocating via
    ///   [`sanitize_single_line`].
    /// - Re-checks post-sanitize byte length to block Unicode escape expansion bombs (e.g. U+200B).
    pub fn paste(&mut self, raw: &str) -> Result<(), String> {
        if raw.contains('\r') || raw.contains('\n') {
            return Err("Multi-line paste rejected — paste one line at a time.".to_owned());
        }
        if raw.len() > MAX_INPUT_BYTES
            || self.text.len().saturating_add(raw.len()) > MAX_INPUT_BYTES
        {
            return Err(format!(
                "Paste rejected — exceeds {MAX_INPUT_BYTES}-byte input limit."
            ));
        }
        let clean = sanitize_single_line(raw);
        if self.text.len().saturating_add(clean.len()) > MAX_INPUT_BYTES {
            return Err(format!(
                "Paste rejected — exceeds {MAX_INPUT_BYTES}-byte input limit."
            ));
        }
        for ch in clean.chars() {
            let _ = self.insert_char(ch);
        }
        Ok(())
    }
}

/// Live pending SAS verification view for an active PO Box door knock.
///
/// The 6-digit `sas_code` is strictly hidden in passive list/detail rows (`B1`) and displayed
/// ONLY inside [`ModalState::ApproveKnock`] for comparison against the joining device.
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
    pub pending_restore_member_id: Option<String>,
}

/// Live PO Box door session opened inside this `hogman vt100` process.
#[derive(Clone, PartialEq, Eq)]
pub struct ActiveDoorView {
    pub window_id_hex: String,
    pub pen_slug: String,
    pub door_code: String,
    pub door_kind: DoorKind,
    pub role_label: String,
    pub expires_label: String,
    pub knocks_count: u64,
    pub max_knocks: u64,
    pub pending_knocks: Vec<PendingDoorKnockView>,
}

impl std::fmt::Debug for ActiveDoorView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveDoorView")
            .field("window_id_hex", &self.window_id_hex)
            .field("pen_slug", &self.pen_slug)
            .field("door_code", &"<redacted>")
            .field("door_kind", &self.door_kind)
            .field("role_label", &self.role_label)
            .field("expires_label", &self.expires_label)
            .field("knocks_count", &self.knocks_count)
            .field("max_knocks", &self.max_knocks)
            .field("pending_knocks", &self.pending_knocks)
            .finish()
    }
}

/// Maximum finalized transfer IDs retained in the short-lived dedup ring so a transfer
/// completed via both `ReceiveAccept` stream and `DaemonEvent::TransferCompleted` never double-toasts.
const MAX_COMPLETED_TRANSFER_DEDUP: usize = 32;

/// Formats a byte count cleanly for `[SND]` rows, modals, and transfer progress views.
pub fn format_transfer_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else if b < TIB {
        format!("{:.2} GiB", b / GIB)
    } else {
        format!("{:.2} TiB", b / TIB)
    }
}

/// Formats a sanitized sender/peer display label (`@handle/device`, `@handle`, or `<device>`).
pub fn format_send_peer_label(handle: &str, device: &str) -> String {
    let h = sanitize_single_line(handle);
    let d = sanitize_single_line(device);
    match (!h.is_empty(), !d.is_empty()) {
        (true, true) => format!("@{h}/{d}"),
        (true, false) => format!("@{h}"),
        (false, true) => d,
        (false, false) => "unknown".to_owned(),
    }
}

/// Derives an uppercase `XXXX-XXXX` short fingerprint from a 64-hex peer pubkey string.
fn short_fingerprint_from_hex(peer_hex: &str) -> String {
    let hex_chars: String = peer_hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(8)
        .collect::<String>()
        .to_ascii_uppercase();
    if hex_chars.len() == 8 {
        format!("{}-{}", &hex_chars[0..4], &hex_chars[4..8])
    } else if !hex_chars.is_empty() {
        hex_chars
    } else {
        "????-????".to_owned()
    }
}

#[cfg(unix)]
fn format_home_short_dir(path: &Path) -> String {
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && let Ok(rel) = path.strip_prefix(&home)
    {
        if rel.as_os_str().is_empty() {
            return "~".to_owned();
        }
        return format!("~/{}", sanitize_single_line(&rel.display().to_string()));
    }
    sanitize_single_line(&path.display().to_string())
}

/// Resolves the explicit default download destination preview (`~/Downloads/<name>` or collision
/// preview `~/Downloads/<name> (1)... (existing file kept)`) plus validated `dest_dir` or
/// confinement error for `ModalState::AcceptIncomingSend`.
pub fn resolve_send_dest_preview(
    state_dir: &Path,
    root_name: &str,
    kind_str: &str,
) -> (String, Option<PathBuf>, Option<String>) {
    let safe_root = sanitize_single_line(root_name);
    #[cfg(not(unix))]
    {
        let _ = (state_dir, kind_str);
        (
            format!("~/Downloads/{safe_root} (unavailable)"),
            None,
            Some(crate::send::WINDOWS_UNSUPPORTED_SEND_MSG.to_owned()),
        )
    }
    #[cfg(unix)]
    {
        let kind = crate::send::parse_transfer_kind_str(kind_str)
            .unwrap_or(hogman_net::send::TransferKind::File);
        let dir_path = match crate::send::resolve_default_receive_dir_path() {
            Ok(p) => p,
            Err(err) => {
                let msg = sanitize_single_line(&err.to_string());
                return (format!("~/Downloads/{safe_root} (unavailable)"), None, Some(msg));
            }
        };
        let display_dir = format_home_short_dir(&dir_path);
        if std::fs::symlink_metadata(&dir_path).is_err() {
            return (
                format!("{display_dir}/{safe_root} (unavailable)"),
                None,
                Some(format!(
                    "Default download directory {display_dir} does not exist; create it or use CLI --dir."
                )),
            );
        }
        match crate::send::open_validated_receive_dir(&dir_path, state_dir) {
            Ok(confined_dir) => {
                let (candidate, collided) =
                    crate::send::predict_collision_free_name(&confined_dir, root_name, kind);
                let safe_cand = sanitize_single_line(&candidate);
                let preview = if collided {
                    let noun = match kind {
                        hogman_net::send::TransferKind::Folder => "folder",
                        hogman_net::send::TransferKind::File => "file",
                    };
                    format!("{display_dir}/{safe_cand} (existing {noun} kept)")
                } else {
                    format!("{display_dir}/{safe_cand}")
                };
                (preview, Some(dir_path), None)
            }
            Err(err) => {
                let msg = sanitize_single_line(&err.to_string());
                (
                    format!("{display_dir}/{safe_root} (unavailable)"),
                    None,
                    Some(msg),
                )
            }
        }
    }
}

/// Live incoming direct-only P2P file/folder send offer tracked in `TuiState` via `ipc.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingSendOfferView {
    pub transfer_id_hex: String,
    pub short_id: String,
    pub pen_slug: String,
    pub group_id_hex: String,
    pub sender_peer_id: String,
    pub sender_handle: String,
    pub sender_device: String,
    pub sender_fingerprint: String,
    pub root_name: String,
    /// `"file" | "folder"`
    pub kind: String,
    pub file_count: u32,
    pub total_bytes: u64,
    pub dest_preview: String,
    pub dest_dir: Option<PathBuf>,
    pub dest_error: Option<String>,
    pub expires_at_unix: i64,
}

impl IncomingSendOfferView {
    pub fn to_pending_request_item(&self) -> PendingRequestItem {
        PendingRequestItem::IncomingSend {
            transfer_id_hex: self.transfer_id_hex.clone(),
            short_id: self.short_id.clone(),
            pen_slug: self.pen_slug.clone(),
            group_id_hex: self.group_id_hex.clone(),
            sender_handle: self.sender_handle.clone(),
            sender_device: self.sender_device.clone(),
            sender_fingerprint: self.sender_fingerprint.clone(),
            root_name: self.root_name.clone(),
            kind: self.kind.clone(),
            file_count: self.file_count,
            total_bytes: self.total_bytes,
            dest_preview: self.dest_preview.clone(),
            expires_at_unix: self.expires_at_unix,
        }
    }
}

/// Live progress for an active direct-only P2P file/folder transfer surfaced via `ipc.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTransferView {
    pub pen_slug: String,
    pub group_id_hex: String,
    pub transfer_id_hex: String,
    pub short_id: String,
    /// `"inbound" | "outbound"`
    pub direction: String,
    pub peer_label: String,
    pub root_name: String,
    pub files_done: u32,
    pub file_count: u32,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub status_note: Option<String>,
}

impl ActiveTransferView {
    /// Returns integer progress percentage in `0..=100`.
    pub fn percent(&self) -> u8 {
        if self.total_bytes == 0 {
            if self.file_count > 0 && self.files_done >= self.file_count {
                100
            } else {
                0
            }
        } else {
            ((self.bytes_done.min(self.total_bytes) as u128 * 100) / self.total_bytes as u128)
                .min(100) as u8
        }
    }
}

/// One of the pending approval / transfer request types surfaced in `[4] Doors & Requests`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingRequestItem {
    JoinDrop {
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        wants_host: bool,
        sas_code: String,
        is_owner_handle_collision: bool,
        pending_restore_member_id: Option<String>,
        from_live_door: bool,
    },
    JoinBackfill {
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        is_owner_handle_collision: bool,
        pending_restore_member_id: Option<String>,
    },
    AddOwnDrop {
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        sas_code: String,
        from_live_door: bool,
    },
    AddOwnBackfill {
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        sas_code: String,
    },
    OwnerDeviceAdd {
        msg_id_hex: String,
        authoritative_handle: String,
        requester_device_name: String,
        new_device_name: String,
        fingerprint: String,
    },
    IncomingSend {
        transfer_id_hex: String,
        short_id: String,
        pen_slug: String,
        group_id_hex: String,
        sender_handle: String,
        sender_device: String,
        sender_fingerprint: String,
        root_name: String,
        kind: String,
        file_count: u32,
        total_bytes: u64,
        dest_preview: String,
        expires_at_unix: i64,
    },
}

impl PendingRequestItem {
    /// Stable key identifying this request across refreshes.
    pub fn key(&self) -> String {
        match self {
            Self::JoinDrop {
                door_id_hex,
                knock_id,
                ..
            } => format!("req:join:{door_id_hex}:{knock_id}"),
            Self::JoinBackfill {
                door_id_hex,
                knock_id,
                ..
            } => format!("req:backfill:{door_id_hex}:{knock_id}"),
            Self::AddOwnDrop {
                door_id_hex,
                knock_id,
                ..
            } => format!("req:addown:{door_id_hex}:{knock_id}"),
            Self::AddOwnBackfill {
                door_id_hex,
                knock_id,
                ..
            } => format!("req:addownbf:{door_id_hex}:{knock_id}"),
            Self::OwnerDeviceAdd { msg_id_hex, .. } => format!("req:owneradd:{msg_id_hex}"),
            Self::IncomingSend {
                transfer_id_hex, ..
            } => format!("req:send:{transfer_id_hex}"),
        }
    }

    /// Short copyable device fingerprint (`Key ID`).
    pub fn fingerprint(&self) -> &str {
        match self {
            Self::JoinDrop { fingerprint, .. }
            | Self::JoinBackfill { fingerprint, .. }
            | Self::AddOwnDrop { fingerprint, .. }
            | Self::AddOwnBackfill { fingerprint, .. }
            | Self::OwnerDeviceAdd { fingerprint, .. }
            | Self::IncomingSend {
                sender_fingerprint: fingerprint,
                ..
            } => fingerprint,
        }
    }
}

/// Zeroizing single-line secret input used exclusively by [`ModalState::UnlockOwnerVault`].
///
/// Always redacts its contents and length in `Debug` output, preserves leading and trailing spaces
/// verbatim (never `.trim()`), bounds input strictly to [`MAX_OWNER_PASSWORD_BYTES`] without
/// silent truncation, tracks a wrapping `activity_tick` for fixed-width non-length-leaking UI
/// feedback, and zeroizes on clear/drop (`Crypto P2-2`).
#[derive(Clone, Default)]
pub struct SecretModalInput {
    text: Zeroizing<String>,
    pub cursor: usize,
    cap_warned: bool,
    activity_tick: u8,
}

impl fmt::Debug for SecretModalInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretModalInput")
            .field("text", &"[REDACTED]")
            .field("non_empty", &!self.text.is_empty())
            .finish()
    }
}

impl PartialEq for SecretModalInput {
    fn eq(&self, other: &Self) -> bool {
        self.text.as_str() == other.text.as_str() && self.cursor == other.cursor
    }
}

impl Eq for SecretModalInput {}

impl SecretModalInput {
    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn activity_tick(&self) -> u8 {
        self.activity_tick
    }

    pub fn to_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new((*self.text).clone())
    }

    pub fn char_len(&self) -> usize {
        self.text.chars().count()
    }

    pub fn cursor_char_index(&self) -> usize {
        let byte_idx = self.cursor.min(self.text.len());
        self.text[..byte_idx].chars().count()
    }

    pub fn insert_char(&mut self, ch: char) -> ModalInputInsert {
        if self.text.len().saturating_add(ch.len_utf8()) > MAX_OWNER_PASSWORD_BYTES {
            if !self.cap_warned {
                self.cap_warned = true;
                return ModalInputInsert::SaturatedFirst;
            }
            return ModalInputInsert::SaturatedRepeat;
        }
        let idx = self.cursor.min(self.text.len());
        self.text.insert(idx, ch);
        self.cursor = idx + ch.len_utf8();
        self.cap_warned = false;
        self.activity_tick = self.activity_tick.wrapping_add(1);
        ModalInputInsert::Inserted
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let prev = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
        self.text.replace_range(prev..self.cursor, "");
        self.cursor = prev;
        self.cap_warned = false;
        self.activity_tick = self.activity_tick.wrapping_add(1);
    }

    pub fn delete_char(&mut self) {
        if self.cursor >= self.text.len() {
            return;
        }
        let next = self.text[self.cursor..]
            .chars()
            .next()
            .map_or(self.text.len(), |c| self.cursor + c.len_utf8());
        self.text.replace_range(self.cursor..next, "");
        self.cap_warned = false;
        self.activity_tick = self.activity_tick.wrapping_add(1);
    }

    pub fn move_left(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.cursor = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
    }

    pub fn move_right(&mut self) {
        if self.cursor >= self.text.len() {
            return;
        }
        self.cursor = self.text[self.cursor..]
            .chars()
            .next()
            .map_or(self.text.len(), |c| self.cursor + c.len_utf8());
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.text.len();
    }

    pub fn clear(&mut self) {
        self.text.zeroize();
        self.cursor = 0;
        self.cap_warned = false;
        self.activity_tick = 0;
    }

    /// Pastes a single password line (stripping at most ONE trailing `\r?\n` without trimming
    /// spaces), rejecting control characters or oversized payloads fail-closed.
    pub fn paste(&mut self, raw: &str) -> Result<(), String> {
        let stripped = strip_single_trailing_newline(raw);
        if stripped.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(
                "Password paste rejected: control characters or multiple lines are not allowed."
                    .to_owned(),
            );
        }
        if self.text.len().saturating_add(stripped.len()) > MAX_OWNER_PASSWORD_BYTES {
            return Err(format!(
                "Password paste rejected: exceeds {MAX_OWNER_PASSWORD_BYTES}-byte limit."
            ));
        }
        let idx = self.cursor.min(self.text.len());
        self.text.insert_str(idx, stripped);
        self.cursor = idx + stripped.len();
        self.cap_warned = false;
        if !stripped.is_empty() {
            self.activity_tick = self.activity_tick.wrapping_add(1);
        }
        Ok(())
    }
}

/// Cached PO Box pending approvals for a single pen (all 4 request types).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PenPendingApprovals {
    pub items: Vec<PendingRequestItem>,
    pub invalid_owner_requests: usize,
    pub last_checked_unix: i64,
    /// `true` when this pen's local owner vault is password-sealed and currently locked, so
    /// `[4] Doors & Requests` displays a clear unlock prompt instead of claiming "0 pending".
    pub vault_locked: bool,
}

/// Member group in `[2] Members` (one handle owning 1+ active devices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberGroupView {
    pub handle: String,
    pub is_owner_handle: bool,
    pub has_this_device: bool,
    pub host_count: usize,
    pub total_share_count: usize,
    pub devices: Vec<AdminMemberView>,
}

/// Selectable row inside `[2] Members` (collapsed member headers + expanded child devices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberPanelRow {
    Member(MemberGroupView),
    Device(AdminMemberView),
}

impl MemberPanelRow {
    pub fn key(&self) -> String {
        match self {
            Self::Member(group) => format!("member:{}", group.handle.to_ascii_lowercase()),
            Self::Device(dev) => format!("dev:{}", dev.device_pubkey_hex),
        }
    }
}

/// Selectable row inside `[4] Doors & Requests`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorPanelRow {
    LiveDoor(ActiveDoorView),
    PersistedDoor(PersistedDoorBanner),
    NoDoor,
    Request(PendingRequestItem),
    ActiveTransfer(ActiveTransferView),
}

impl DoorPanelRow {
    pub fn key(&self) -> String {
        match self {
            Self::LiveDoor(d) => format!("door:{}", d.window_id_hex),
            Self::PersistedDoor(d) => format!("door:{}", d.door_id_hex),
            Self::NoDoor => "door:none".to_owned(),
            Self::Request(r) => r.key(),
            Self::ActiveTransfer(x) => format!("xfr:{}", x.transfer_id_hex),
        }
    }
}

/// TTL preset selectable in [`ModalState::OpenDoorConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorTtlPreset {
    OneHour,
    TwentyFourHours,
    SevenDays,
}

impl DoorTtlPreset {
    pub const ALL: [Self; 3] = [Self::OneHour, Self::TwentyFourHours, Self::SevenDays];

    pub const fn secs(self) -> i64 {
        match self {
            Self::OneHour => 3_600,
            Self::TwentyFourHours => 86_400,
            Self::SevenDays => 604_800,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::OneHour => "1h",
            Self::TwentyFourHours => "24h",
            Self::SevenDays => "7d",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::OneHour => Self::TwentyFourHours,
            Self::TwentyFourHours => Self::SevenDays,
            Self::SevenDays => Self::OneHour,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::OneHour => Self::SevenDays,
            Self::TwentyFourHours => Self::OneHour,
            Self::SevenDays => Self::TwentyFourHours,
        }
    }
}

/// Active input field inside [`ModalState::NewShare`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewShareField {
    Slug,
    Target,
    DisplayName,
}

impl NewShareField {
    pub const fn next(self) -> Self {
        match self {
            Self::Slug => Self::Target,
            Self::Target => Self::DisplayName,
            Self::DisplayName => Self::Slug,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Slug => Self::DisplayName,
            Self::Target => Self::Slug,
            Self::DisplayName => Self::Target,
        }
    }
}

/// Message delivery mode inside [`ModalState::ComposeMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeMode {
    Direct,
    Shout,
}

/// Active input field inside [`ModalState::ComposeMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeField {
    Recipient,
    Body,
}

/// Device summary displayed inside [`ModalState::KickMember`] for whole-member revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KickMemberDeviceSummary {
    pub device_name: String,
    pub device_pubkey_hex: String,
    pub fingerprint: String,
    pub is_host: bool,
}

/// Inline modal state rendered over the main workspace (unconditionally clearing OSC 8 links).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalState {
    OpenDoorConfig {
        pen_slug: String,
        local_is_owner: bool,
        door_kind: DoorKind,
        ttl_preset: DoorTtlPreset,
        error: Option<String>,
    },
    OpenDoorAlreadyExists {
        pen_slug: String,
        door_id_hex: String,
        expires_at_unix: i64,
    },
    OpenDoorLive {
        pen_slug: String,
    },
    ApproveKnock {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        door_kind: DoorKind,
        handle: String,
        device_name: String,
        fingerprint: String,
        wants_host: bool,
        client_only: bool,
        sas_code: String,
        is_owner_handle_collision: bool,
        pending_restore_member_id: Option<String>,
        from_live_door: bool,
        input: ModalInput,
        error: Option<String>,
    },
    ApproveEscalation {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        client_only: bool,
        required_token: String,
        restore_member_id: Option<String>,
        from_live_door: bool,
        input: ModalInput,
        error: Option<String>,
    },
    ApproveOwnerDeviceAdd {
        pen_slug: String,
        msg_id_hex: String,
        authoritative_handle: String,
        requester_device_name: String,
        new_device_name: String,
        fingerprint: String,
        client_only: bool,
        input: ModalInput,
        error: Option<String>,
    },
    ApproveBackfill {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        is_owner_handle_collision: bool,
        pending_restore_member_id: Option<String>,
        input: ModalInput,
        error: Option<String>,
    },
    ApproveOwnDeviceBackfill {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        handle: String,
        device_name: String,
        fingerprint: String,
        sas_code: String,
        input: ModalInput,
        error: Option<String>,
    },
    KickDevice {
        pen_slug: String,
        handle: String,
        device_name: String,
        device_pubkey_hex: String,
        fingerprint: String,
        is_host: bool,
        is_owner_handle: bool,
        require_exact_kick: bool,
        input: ModalInput,
        error: Option<String>,
    },
    KickMember {
        pen_slug: String,
        handle: String,
        devices: Vec<KickMemberDeviceSummary>,
        expected_pks: BTreeSet<Ed25519PublicKey>,
        require_exact_kick: bool,
        input: ModalInput,
        error: Option<String>,
    },
    NewShare {
        pen_slug: String,
        pen_apex: String,
        active_field: NewShareField,
        slug: ModalInput,
        target: ModalInput,
        display_name: ModalInput,
        error: Option<String>,
    },
    RemoveShare {
        pen_slug: String,
        share_slug: String,
        fqdn: String,
        input: ModalInput,
        error: Option<String>,
    },
    ComposeMessage {
        pen_slug: String,
        is_owner: bool,
        mode: ComposeMode,
        active_field: ComposeField,
        recipient: ModalInput,
        body: ModalInput,
        pinned: bool,
        error: Option<String>,
    },
    UnlockOwnerVault {
        pen_slug: String,
        group_id_hex: String,
        input: SecretModalInput,
        error: Option<String>,
        has_pending_action: bool,
    },
    /// Strictly zero-text-input confirmation modal for incoming direct-only P2P file/folder
    /// sends (`hogman send` / `hogman receive`, `#6178`).
    AcceptIncomingSend {
        pen_slug: String,
        group_id_hex: String,
        transfer_id_hex: String,
        short_id: String,
        sender_handle: String,
        sender_device: String,
        sender_fingerprint: String,
        root_name: String,
        kind: String,
        file_count: u32,
        total_bytes: u64,
        dest_preview: String,
        dest_dir: Option<PathBuf>,
        dest_error: Option<String>,
        expires_at_unix: i64,
        error: Option<String>,
    },
    Help,
}

impl ModalState {
    /// Returns `true` for security/destructive confirmation modals that enforce 500ms `Enter`
    /// debounce, reject `KeyEventKind::Repeat`, and strictly disable bracketed paste.
    pub const fn is_confirmation(&self) -> bool {
        matches!(
            self,
            Self::ApproveKnock { .. }
                | Self::ApproveEscalation { .. }
                | Self::ApproveOwnerDeviceAdd { .. }
                | Self::ApproveBackfill { .. }
                | Self::ApproveOwnDeviceBackfill { .. }
                | Self::KickDevice { .. }
                | Self::KickMember { .. }
                | Self::RemoveShare { .. }
                | Self::AcceptIncomingSend { .. }
        )
    }

    /// Returns a mutable reference to the currently focused [`ModalInput`], if this modal accepts
    /// free-text typing.
    pub fn active_input_mut(&mut self) -> Option<&mut ModalInput> {
        match self {
            Self::ApproveKnock { input, .. }
            | Self::ApproveEscalation { input, .. }
            | Self::ApproveOwnerDeviceAdd { input, .. }
            | Self::ApproveBackfill { input, .. }
            | Self::ApproveOwnDeviceBackfill { input, .. }
            | Self::KickDevice { input, .. }
            | Self::KickMember { input, .. }
            | Self::RemoveShare { input, .. } => Some(input),
            Self::NewShare {
                active_field,
                slug,
                target,
                display_name,
                ..
            } => Some(match active_field {
                NewShareField::Slug => slug,
                NewShareField::Target => target,
                NewShareField::DisplayName => display_name,
            }),
            Self::ComposeMessage {
                mode,
                active_field,
                recipient,
                body,
                ..
            } => Some(match (*mode, *active_field) {
                (ComposeMode::Direct, ComposeField::Recipient) => recipient,
                _ => body,
            }),
            Self::OpenDoorConfig { .. }
            | Self::OpenDoorAlreadyExists { .. }
            | Self::OpenDoorLive { .. }
            | Self::UnlockOwnerVault { .. }
            | Self::AcceptIncomingSend { .. }
            | Self::Help => None,
        }
    }

    /// Returns a mutable reference to the masked [`SecretModalInput`] when the unlock modal is active.
    pub fn active_secret_input_mut(&mut self) -> Option<&mut SecretModalInput> {
        match self {
            Self::UnlockOwnerVault { input, .. } => Some(input),
            _ => None,
        }
    }

    /// Sets or clears the inline validation error displayed inside the modal.
    pub fn set_error(&mut self, err: Option<String>) {
        match self {
            Self::OpenDoorConfig { error, .. }
            | Self::ApproveKnock { error, .. }
            | Self::ApproveEscalation { error, .. }
            | Self::ApproveOwnerDeviceAdd { error, .. }
            | Self::ApproveBackfill { error, .. }
            | Self::ApproveOwnDeviceBackfill { error, .. }
            | Self::KickDevice { error, .. }
            | Self::KickMember { error, .. }
            | Self::NewShare { error, .. }
            | Self::RemoveShare { error, .. }
            | Self::ComposeMessage { error, .. }
            | Self::UnlockOwnerVault { error, .. }
            | Self::AcceptIncomingSend { error, .. } => *error = err,
            Self::OpenDoorAlreadyExists { .. } | Self::OpenDoorLive { .. } | Self::Help => {}
        }
    }
}

/// Per-user background service health for the active machine (default state dir only).
#[derive(Debug, Clone, Default)]
pub struct ServiceHealthSummary {
    pub daemon: Option<ServiceStatus>,
    /// Populated ONLY when a retired legacy per-user `ServiceKind::Hostd` unit is still
    /// installed or running (matching `hogman doctor` semantics; `None` on normal unified-daemon
    /// workstations).
    pub legacy_hostd: Option<ServiceStatus>,
}

/// Locally tracked unexpired PO Box door for a pen (read from `pobox_doors.json` without
/// touching secrets or network), so `vt100` surfaces `[DOOR OPEN]` even for shell-opened doors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedDoorBanner {
    pub door_id_hex: String,
    pub expires_at_unix: i64,
}

/// Point-in-time read-only view backing the `lazygit`-style `hogman vt100` workspace.
#[derive(Debug, Clone, Default)]
pub struct TuiSnapshot {
    pub dashboard: AdminDashboardSnapshot,
    /// Default pen resolved from local state + config (single active pen or `config.default_pen`).
    pub default_pen: Option<String>,
    pub services: ServiceHealthSummary,
    /// Unexpired locally tracked PO Box doors keyed by pen slug.
    pub open_doors_by_pen: BTreeMap<String, PersistedDoorBanner>,
    /// Locally persisted sent DM echo entries keyed by pen slug (`sent_dms.json`).
    pub sent_dms_by_pen: BTreeMap<String, Vec<SentDmEntry>>,
    /// Fatal local state load error (e.g. corrupt/incompatible `client_state.json`), surfaced
    /// prominently in the TUI instead of falling back to `(no pen)`.
    pub state_error: Option<String>,
    /// Non-fatal subsystem warnings (corrupt authority log, daemon IPC error, service check error).
    pub snapshot_warnings: Vec<String>,
    pub daemon_running: bool,
    pub last_refresh_unix: i64,
}

/// Mutable in-memory state owned by the `hogman vt100` event loop.
#[derive(Debug, Clone)]
pub struct TuiState {
    pub config: Vt100Config,
    pub active_pen: Option<String>,
    pub snapshot: TuiSnapshot,
    pub active_door: Option<ActiveDoorView>,
    pub focus: FocusPanel,
    pub right_tab: RightTab,
    pub panel_lists: [PanelListState; 4],
    expanded_members: BTreeSet<String>,
    pub right_scroll: [usize; 3],
    pub right_scroll_paused: [bool; 3],
    pub last_right_max_scroll: [usize; 3],
    right_max_scroll_measured: [bool; 3],
    pub unread_messages: usize,
    seen_message_counts: BTreeMap<String, usize>,
    seen_shout_counts: BTreeMap<String, usize>,
    pub unread_activity_warn: bool,
    pending_bell: bool,
    pub pending_approvals: BTreeMap<String, PenPendingApprovals>,
    /// Live incoming direct-only P2P send offers synced from `hogman daemon` over `ipc.sock`.
    pub incoming_send_offers: Vec<IncomingSendOfferView>,
    /// Active in-progress P2P file/folder transfers tracked via `ipc.sock`.
    pub active_transfers: Vec<ActiveTransferView>,
    completed_transfer_ids: VecDeque<String>,
    pub log_lines: Vec<LogLine>,
    pub toast: Option<(LogLevel, String, Instant)>,
    pub modal: Option<ModalState>,
    pub confirm_installed_at: Option<Instant>,
    pub queued_door_knocks: VecDeque<PendingDoorKnockView>,
    pub in_flight_commit: Option<&'static str>,
    pub busy_status: Option<(String, usize)>,
    /// Lowercase 64-hex `GroupId`s whose sealed `HGO1` owner vault is currently unlocked in memory.
    pub unlocked_owner_pens: HashSet<String>,
    /// `true` while an active `JoinPen` door poller is paused because its owner vault auto-locked.
    pub door_paused_vault_locked: bool,
    pub should_quit: bool,
}

impl TuiState {
    /// Creates a new [`TuiState`] initialized from `snapshot`, optional explicit pen slug, and
    /// built-in default [`Vt100Config`].
    pub fn new(requested_pen: Option<String>, snapshot: TuiSnapshot) -> Self {
        Self::new_with_config(requested_pen, snapshot, Vt100Config::default())
    }

    /// Creates a new [`TuiState`] initialized from `snapshot`, optional explicit pen slug, and
    /// validated [`Vt100Config`] preferences (`default_panel`, `default_tab`,
    /// `show_agent_results`, `bell_on_message`, `muted_pens`, etc.).
    pub fn new_with_config(
        requested_pen: Option<String>,
        snapshot: TuiSnapshot,
        config: Vt100Config,
    ) -> Self {
        let active_pen = resolve_initial_active_pen(requested_pen, &snapshot);
        let mut seen_message_counts = BTreeMap::new();
        let mut seen_shout_counts = BTreeMap::new();
        for pen in &snapshot.dashboard.pens {
            seen_message_counts.insert(
                pen.pen_slug.clone(),
                pen_total_message_items(pen, config.show_agent_results),
            );
            seen_shout_counts.insert(pen.pen_slug.clone(), pen_total_shouts(pen));
        }
        let focus = config.default_panel.to_focus_panel();
        let right_tab = config.default_tab.to_right_tab();
        let mut state = Self {
            config,
            active_pen,
            snapshot,
            active_door: None,
            focus,
            right_tab,
            panel_lists: [
                PanelListState::default(),
                PanelListState::default(),
                PanelListState::default(),
                PanelListState::default(),
            ],
            expanded_members: BTreeSet::new(),
            right_scroll: [0; 3],
            right_scroll_paused: [false; 3],
            last_right_max_scroll: [0; 3],
            right_max_scroll_measured: [false; 3],
            unread_messages: 0,
            seen_message_counts,
            seen_shout_counts,
            unread_activity_warn: false,
            pending_bell: false,
            pending_approvals: BTreeMap::new(),
            incoming_send_offers: Vec::new(),
            active_transfers: Vec::new(),
            completed_transfer_ids: VecDeque::new(),
            log_lines: Vec::new(),
            toast: None,
            modal: None,
            confirm_installed_at: None,
            queued_door_knocks: VecDeque::new(),
            in_flight_commit: None,
            busy_status: None,
            unlocked_owner_pens: HashSet::new(),
            door_paused_vault_locked: false,
            should_quit: false,
        };
        if let Some(slug) = state.active_pen.clone() {
            let pen_keys = state.pen_keys();
            state.panel_lists[FocusPanel::Pens.index()].select_key(&slug, &pen_keys);
        }
        state.sync_all_panel_selections();
        state
    }

    /// Returns `true` if `group_id_hex` is currently unlocked in the session owner vault cache.
    pub fn is_pen_vault_unlocked(&self, group_id_hex: &str) -> bool {
        self.unlocked_owner_pens.contains(group_id_hex)
    }

    /// Returns `true` when the active pen is locally owned, password-sealed, and currently locked.
    pub fn is_active_pen_vault_locked(&self) -> bool {
        self.active_pen_view().is_some_and(|p| {
            p.local_is_owner
                && p.owner_vault_sealed
                && !self.unlocked_owner_pens.contains(&p.group_id_hex)
        })
    }

    /// Returns `true` when the active pen's cached approvals refresh reported a locked owner vault.
    pub fn active_pen_approvals_vault_locked(&self) -> bool {
        if self.is_active_pen_vault_locked() {
            return true;
        }
        self.active_pen
            .as_deref()
            .and_then(|slug| self.pending_approvals.get(slug))
            .is_some_and(|a| a.vault_locked)
    }

    /// Synchronizes [`Self::unlocked_owner_pens`] from the live [`OwnerUnlockCache`] without
    /// extending idle timers.
    pub fn sync_unlocked_pens_from_cache(&mut self, cache: &OwnerUnlockCache) {
        let mut next = HashSet::new();
        for pen in &self.snapshot.dashboard.pens {
            if let Ok(gid) = GroupId::from_hex(&pen.group_id_hex)
                && cache.is_unlocked(gid)
            {
                next.insert(pen.group_id_hex.clone());
            }
        }
        self.unlocked_owner_pens = next;
    }

    /// Arms a post-flush terminal bell (`\x07`) when `bell_on_message` is enabled and `pen_slug`
    /// is not listed in `muted_pens`.
    pub(crate) fn trigger_bell_for_pen(&mut self, pen_slug: &str) {
        if self.config.bell_on_message && !self.config.is_pen_muted(pen_slug) {
            self.pending_bell = true;
        }
    }

    /// Consumes and returns whether a post-flush `\x07` terminal bell should be emitted.
    pub fn take_pending_bell(&mut self) -> bool {
        std::mem::take(&mut self.pending_bell)
    }

    /// Advances the active non-blocking busy spinner frame counter.
    pub fn advance_spinner(&mut self) {
        if let Some((_, ref mut frame)) = self.busy_status {
            *frame = frame.wrapping_add(1);
        }
    }

    /// Returns the panel cursor state for `panel`.
    pub fn panel_state(&self, panel: FocusPanel) -> &PanelListState {
        &self.panel_lists[panel.index()]
    }

    /// Returns a mutable reference to the panel cursor state for `panel`.
    pub fn panel_state_mut(&mut self, panel: FocusPanel) -> &mut PanelListState {
        &mut self.panel_lists[panel.index()]
    }

    /// Sets a transient bottom-bar toast message (redacting secrets and stripping ANSI controls).
    pub fn set_toast(&mut self, level: LogLevel, msg: impl AsRef<str>, now: Instant) {
        let redacted = crate::registry_client::redact_invite_tokens(msg.as_ref());
        self.toast = Some((level, sanitize_single_line(&redacted), now));
    }

    /// Clears `self.toast` once [`TOAST_TTL`] has elapsed.
    pub fn expire_toast(&mut self, now: Instant) {
        if let Some((_, _, installed)) = self.toast
            && now.saturating_duration_since(installed) >= TOAST_TTL
        {
            self.toast = None;
        }
    }

    /// Installs `modal`, arming [`CONFIRM_ENTER_DEBOUNCE`] when `modal.is_confirmation()`.
    pub fn open_modal_at(&mut self, modal: ModalState, now: Instant) {
        self.confirm_installed_at = modal.is_confirmation().then_some(now);
        self.modal = Some(modal);
    }

    /// Closes any active modal and disarms `confirm_installed_at`.
    pub fn close_modal(&mut self) {
        self.modal = None;
        self.confirm_installed_at = None;
    }

    /// Returns `true` if a confirmation modal is active and still inside
    /// [`CONFIRM_ENTER_DEBOUNCE`].
    pub fn is_confirm_debounced(&self, now: Instant) -> bool {
        self.modal.as_ref().is_some_and(ModalState::is_confirmation)
            && self
                .confirm_installed_at
                .is_some_and(|t| now.saturating_duration_since(t) < CONFIRM_ENTER_DEBOUNCE)
    }

    /// Replaces `self.snapshot`, keeping `active_pen` stable when possible, tracking per-pen
    /// unread message/shout arrivals without prematurely clearing unseen pens, logging newly
    /// surfaced state errors/warnings once per transition, and reconciling all 4 panel cursors.
    pub fn apply_snapshot(&mut self, snapshot: TuiSnapshot) {
        let show_agent_results = self.config.show_agent_results;
        let prev_state_error = self.snapshot.state_error.clone();
        let prev_warnings = self.snapshot.snapshot_warnings.clone();
        let prev_shout_totals: BTreeMap<String, usize> = self
            .snapshot
            .dashboard
            .pens
            .iter()
            .map(|p| (p.pen_slug.clone(), pen_total_shouts(p)))
            .collect();
        let prev_bell_state: BTreeMap<String, (usize, HashSet<(u8, String)>)> = self
            .snapshot
            .dashboard
            .pens
            .iter()
            .map(|p| {
                (
                    p.pen_slug.clone(),
                    (
                        pen_total_message_items(p, show_agent_results),
                        pen_message_item_ids(p, show_agent_results),
                    ),
                )
            })
            .collect();
        let mut shout_toast: Option<String> = None;
        let mut bell_pens: Vec<String> = Vec::new();

        // Track unread message & shout counts per pen. Only mark a pen's messages as seen when
        // the operator is actively viewing `RightTab::Messages` on that pen and not paused.
        for pen in &snapshot.dashboard.pens {
            let new_total = pen_total_message_items(pen, show_agent_results);
            let new_shouts = pen_total_shouts(pen);
            let has_new_bell_item = match prev_bell_state.get(&pen.pen_slug) {
                Some((prev_total, prev_ids)) => {
                    new_total > *prev_total
                        || pen_message_item_ids(pen, show_agent_results)
                            .iter()
                            .any(|id| !prev_ids.contains(id))
                }
                None => new_total > 0,
            };
            if has_new_bell_item {
                bell_pens.push(pen.pen_slug.clone());
            }
            let viewing_this_pen_messages = self.active_pen.as_deref()
                == Some(pen.pen_slug.as_str())
                && self.right_tab == RightTab::Messages
                && !self.right_scroll_paused[RightTab::Messages.index()];

            if !self.seen_message_counts.contains_key(&pen.pen_slug) || viewing_this_pen_messages {
                self.seen_message_counts
                    .insert(pen.pen_slug.clone(), new_total);
                self.seen_shout_counts
                    .insert(pen.pen_slug.clone(), new_shouts);
            } else {
                if let Some(seen) = self.seen_message_counts.get_mut(&pen.pen_slug)
                    && new_total < *seen
                {
                    *seen = new_total;
                }
                if let Some(seen_s) = self.seen_shout_counts.get_mut(&pen.pen_slug)
                    && new_shouts < *seen_s
                {
                    *seen_s = new_shouts;
                }
                let prev_shouts = prev_shout_totals.get(&pen.pen_slug).copied().unwrap_or(0);
                if new_shouts > prev_shouts
                    && let Some(latest_shout) = pen
                        .inbox_messages
                        .iter()
                        .rev()
                        .find(|m| is_shout_message(m))
                {
                    let sender = sanitize_single_line(&latest_shout.sender_handle);
                    let pen_clean = sanitize_single_line(&pen.pen_slug);
                    let body_clean = sanitize_single_line(&latest_shout.body_text);
                    let snippet = if body_clean.chars().count() > 48 {
                        let mut s: String = body_clean.chars().take(47).collect();
                        s.push('…');
                        s
                    } else {
                        body_clean
                    };
                    shout_toast = Some(format!("SHOUT @{sender} ({pen_clean}): {snippet}"));
                }
            }
        }

        // Prune cached pending approvals and unread trackers for removed pens.
        let live_slugs: HashSet<&str> = snapshot
            .dashboard
            .pens
            .iter()
            .map(|p| p.pen_slug.as_str())
            .collect();
        self.pending_approvals
            .retain(|slug, _| live_slugs.contains(slug.as_str()));
        self.incoming_send_offers
            .retain(|offer| live_slugs.contains(offer.pen_slug.as_str()));
        self.active_transfers
            .retain(|xfr| live_slugs.contains(xfr.pen_slug.as_str()));
        self.seen_message_counts
            .retain(|slug, _| live_slugs.contains(slug.as_str()));
        self.seen_shout_counts
            .retain(|slug, _| live_slugs.contains(slug.as_str()));

        let current_valid = self
            .active_pen
            .as_deref()
            .is_some_and(|slug| live_slugs.contains(slug));
        if !current_valid {
            self.active_pen = resolve_initial_active_pen(self.active_pen.take(), &snapshot);
            self.reset_child_panels();
        }

        self.snapshot = snapshot;
        // Backfill sender handle/device/fingerprint on any live incoming send offer whose member
        // profile was not yet hydrated when the offer event arrived.
        for offer in &mut self.incoming_send_offers {
            if offer.sender_handle.is_empty()
                && let Some(pen) = self
                    .snapshot
                    .dashboard
                    .pens
                    .iter()
                    .find(|p| p.pen_slug == offer.pen_slug || p.group_id_hex == offer.group_id_hex)
                && let Some(member) = pen
                    .members
                    .iter()
                    .find(|m| m.device_pubkey_hex.eq_ignore_ascii_case(&offer.sender_peer_id))
            {
                offer.sender_handle = member.handle.clone();
                offer.sender_device = member.device_name.clone();
                offer.sender_fingerprint = member.fingerprint.clone();
            }
        }
        let live_member_handles: HashSet<String> = self
            .member_groups()
            .into_iter()
            .map(|g| g.handle.to_ascii_lowercase())
            .collect();
        self.expanded_members
            .retain(|h| live_member_handles.contains(h));
        if self.right_tab == RightTab::Messages
            && !self.right_scroll_paused[RightTab::Messages.index()]
        {
            self.mark_active_pen_messages_seen();
        } else {
            self.unread_messages = self
                .active_pen
                .as_deref()
                .map_or(0, |slug| self.unread_messages_for_pen(slug));
        }
        if let Some(msg) = shout_toast {
            self.set_toast(LogLevel::Warn, msg, Instant::now());
        }
        for pen_slug in bell_pens {
            self.trigger_bell_for_pen(&pen_slug);
        }
        self.record_snapshot_diagnostics(prev_state_error.as_deref(), &prev_warnings);
        self.sync_all_panel_selections();
    }

    /// Returns the number of unread received messages/secrets (and agents when
    /// `show_agent_results` is enabled) for `pen_slug` (never counting locally sent DMs as unread).
    pub fn unread_messages_for_pen(&self, pen_slug: &str) -> usize {
        let Some(pen) = self
            .snapshot
            .dashboard
            .pens
            .iter()
            .find(|p| p.pen_slug == pen_slug)
        else {
            return 0;
        };
        let total = pen_total_message_items(pen, self.config.show_agent_results);
        let seen = self
            .seen_message_counts
            .get(pen_slug)
            .copied()
            .unwrap_or(total);
        total.saturating_sub(seen)
    }

    /// Returns the number of unread received shouts for `pen_slug`.
    pub fn unread_shouts_for_pen(&self, pen_slug: &str) -> usize {
        let Some(pen) = self
            .snapshot
            .dashboard
            .pens
            .iter()
            .find(|p| p.pen_slug == pen_slug)
        else {
            return 0;
        };
        let total = pen_total_shouts(pen);
        let seen = self
            .seen_shout_counts
            .get(pen_slug)
            .copied()
            .unwrap_or(total);
        total.saturating_sub(seen)
    }

    /// Returns `true` if any pen has at least one unread received shout.
    pub fn any_unread_shout(&self) -> bool {
        self.snapshot
            .dashboard
            .pens
            .iter()
            .any(|p| self.unread_shouts_for_pen(&p.pen_slug) > 0)
    }

    /// Returns the effective unread message count for the active pen's `Messages(N)` tab header.
    pub fn active_pen_unread_messages(&self) -> usize {
        let pen_unread = self
            .active_pen
            .as_deref()
            .map_or(0, |slug| self.unread_messages_for_pen(slug));
        self.unread_messages.max(pen_unread)
    }

    /// Marks all currently loaded messages and shouts on the active pen as seen.
    fn mark_active_pen_messages_seen(&mut self) {
        self.unread_messages = 0;
        let show_agent_results = self.config.show_agent_results;
        if let Some(pen) = self.active_pen_view() {
            let slug = pen.pen_slug.clone();
            let total = pen_total_message_items(pen, show_agent_results);
            let shouts = pen_total_shouts(pen);
            self.seen_message_counts.insert(slug.clone(), total);
            self.seen_shout_counts.insert(slug, shouts);
        }
    }

    /// Updates cached pending approvals for `pen_slug` and re-syncs `[4] Doors & Requests`.
    pub fn apply_pen_pending_approvals(
        &mut self,
        pen_slug: String,
        approvals: PenPendingApprovals,
    ) {
        let had_prior = self.pending_approvals.contains_key(&pen_slug);
        let prev_keys: HashSet<String> = if had_prior {
            self.pending_requests_for_pen(&pen_slug)
                .into_iter()
                .map(|r| r.key())
                .collect()
        } else {
            HashSet::new()
        };
        self.pending_approvals.insert(pen_slug.clone(), approvals);
        if had_prior
            && self
                .pending_requests_for_pen(&pen_slug)
                .into_iter()
                .any(|r| !prev_keys.contains(&r.key()))
        {
            self.trigger_bell_for_pen(&pen_slug);
        }
        let door_keys = self.door_panel_keys();
        self.panel_lists[FocusPanel::DoorsRequests.index()].sync_keys(&door_keys);
    }

    /// Logs newly surfaced snapshot errors/warnings once per transition so failures are always
    /// visible in `Activity` without spamming identical lines on every refresh tick.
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
                        "State error: {} — press D for doctor or run `hogman doctor --reset-state` in your shell.",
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

    /// Queues an incoming live door knock into `[4] Doors & Requests` and notifies via toast +
    /// `Activity` without EVER clobbering an open modal.
    pub fn enqueue_live_door_knock(
        &mut self,
        pen_slug: &str,
        knock: PendingDoorKnockView,
        now: Instant,
    ) -> bool {
        let already_queued = self
            .queued_door_knocks
            .iter()
            .any(|q| q.door_id_hex == knock.door_id_hex && q.knock_id == knock.knock_id);
        let already_in_modal = matches!(
            self.modal.as_ref(),
            Some(ModalState::ApproveKnock {
                door_id_hex,
                knock_id,
                ..
            }) | Some(ModalState::ApproveEscalation {
                door_id_hex,
                knock_id,
                ..
            }) if door_id_hex == &knock.door_id_hex && knock_id == &knock.knock_id
        );
        if already_queued || already_in_modal {
            return false;
        }
        let pen_clean = sanitize_single_line(pen_slug);
        let handle_clean = sanitize_single_line(&knock.handle);
        let dev_clean = sanitize_single_line(&knock.device_name);
        let role_tag = if knock.wants_host && !knock.is_owner_own_device {
            " [HOST]"
        } else {
            ""
        };
        self.queued_door_knocks.push_back(knock);
        let door_keys = self.door_panel_keys();
        self.panel_lists[FocusPanel::DoorsRequests.index()].sync_keys(&door_keys);
        self.push_log(
            LogLevel::Warn,
            format!(
                "Incoming knock on '{pen_clean}' from @{handle_clean} / {dev_clean}{role_tag} — queued in [4] Doors & Requests."
            ),
        );
        self.set_toast(
            LogLevel::Warn,
            format!("New knock on '{pen_clean}' — queued in [4] (press a to review)"),
            now,
        );
        self.trigger_bell_for_pen(pen_slug);
        true
    }

    /// Prunes queued live knocks (and any stale live `ApproveKnock` modal) that disappeared
    /// remotely (e.g. approved or closed from another CLI session), without EVER touching
    /// `KickDevice`, `NewShare`, `ComposeMessage`, or non-live modals.
    pub fn prune_stale_live_door_knocks(
        &mut self,
        door_id_hex: &str,
        live_knock_ids: &HashSet<String>,
        announce_external: bool,
    ) {
        self.queued_door_knocks
            .retain(|q| q.door_id_hex != door_id_hex || live_knock_ids.contains(&q.knock_id));

        let stale_modal = match self.modal.as_ref() {
            Some(ModalState::ApproveKnock {
                door_id_hex: mid,
                knock_id,
                handle,
                device_name,
                from_live_door: true,
                ..
            })
            | Some(ModalState::ApproveEscalation {
                door_id_hex: mid,
                knock_id,
                handle,
                device_name,
                from_live_door: true,
                ..
            }) if mid == door_id_hex && !live_knock_ids.contains(knock_id) => {
                Some((handle.clone(), device_name.clone()))
            }
            _ => None,
        };
        if let Some((handle, device_name)) = stale_modal {
            self.close_modal();
            if announce_external {
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "Join request for '{} / {}' was approved or removed elsewhere — modal closed.",
                        sanitize_single_line(&handle),
                        sanitize_single_line(&device_name),
                    ),
                );
            }
        }
        let door_keys = self.door_panel_keys();
        self.panel_lists[FocusPanel::DoorsRequests.index()].sync_keys(&door_keys);
    }

    /// Removes a resolved request from local live queue & cached approvals immediately so the
    /// UI reflects completion before the next refresh finishes.
    pub fn remove_resolved_request(
        &mut self,
        pen_slug: &str,
        door_id_hex: Option<&str>,
        knock_or_msg_id: &str,
    ) {
        if let Some(did) = door_id_hex {
            self.queued_door_knocks
                .retain(|q| !(q.door_id_hex == did && q.knock_id == knock_or_msg_id));
            if let Some(ref mut active) = self.active_door
                && active.window_id_hex == did
            {
                active
                    .pending_knocks
                    .retain(|k| k.knock_id != knock_or_msg_id);
            }
        }
        if let Some(cached) = self.pending_approvals.get_mut(pen_slug) {
            cached.items.retain(|item| match item {
                PendingRequestItem::JoinDrop {
                    door_id_hex: d,
                    knock_id: k,
                    ..
                }
                | PendingRequestItem::JoinBackfill {
                    door_id_hex: d,
                    knock_id: k,
                    ..
                }
                | PendingRequestItem::AddOwnDrop {
                    door_id_hex: d,
                    knock_id: k,
                    ..
                }
                | PendingRequestItem::AddOwnBackfill {
                    door_id_hex: d,
                    knock_id: k,
                    ..
                } => !(door_id_hex == Some(d.as_str()) && k == knock_or_msg_id),
                PendingRequestItem::OwnerDeviceAdd { msg_id_hex, .. } => {
                    msg_id_hex != knock_or_msg_id
                }
                PendingRequestItem::IncomingSend {
                    transfer_id_hex, ..
                } => transfer_id_hex != knock_or_msg_id,
            });
        }
        let door_keys = self.door_panel_keys();
        self.panel_lists[FocusPanel::DoorsRequests.index()].sync_keys(&door_keys);
    }

    /// Looks up a live pending incoming send offer by exact `transfer_id_hex`.
    pub fn incoming_send_offer_by_id(&self, transfer_id_hex: &str) -> Option<&IncomingSendOfferView> {
        self.incoming_send_offers
            .iter()
            .find(|o| o.transfer_id_hex.eq_ignore_ascii_case(transfer_id_hex))
    }

    /// Returns all active transfers currently associated with `pen_slug`.
    pub fn active_transfers_for_pen(&self, pen_slug: &str) -> Vec<&ActiveTransferView> {
        self.active_transfers
            .iter()
            .filter(|x| x.pen_slug == pen_slug)
            .collect()
    }

    fn resolve_peer_display(
        &self,
        pen_slug: &str,
        group_id_hex: &str,
        peer_pubkey_hex: &str,
    ) -> (String, String, String) {
        if let Some(pen) = self
            .snapshot
            .dashboard
            .pens
            .iter()
            .find(|p| p.pen_slug == pen_slug || p.group_id_hex.eq_ignore_ascii_case(group_id_hex))
            && let Some(m) = pen
                .members
                .iter()
                .find(|m| m.device_pubkey_hex.eq_ignore_ascii_case(peer_pubkey_hex))
        {
            return (
                m.handle.clone(),
                m.device_name.clone(),
                m.fingerprint.clone(),
            );
        }
        let fp = short_fingerprint_from_hex(peer_pubkey_hex);
        let fallback_dev: String = sanitize_single_line(peer_pubkey_hex)
            .chars()
            .take(12)
            .collect();
        (String::new(), fallback_dev, fp)
    }

    fn record_finalized_transfer(&mut self, transfer_id_hex: &str) -> bool {
        if self
            .completed_transfer_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(transfer_id_hex))
        {
            return false;
        }
        self.completed_transfer_ids
            .push_back(transfer_id_hex.to_ascii_lowercase());
        while self.completed_transfer_ids.len() > MAX_COMPLETED_TRANSFER_DEDUP {
            self.completed_transfer_ids.pop_front();
        }
        true
    }

    fn close_send_modal_if_matching(&mut self, transfer_id_hex: &str) {
        if matches!(
            self.modal.as_ref(),
            Some(ModalState::AcceptIncomingSend {
                transfer_id_hex: mid,
                ..
            }) if mid.eq_ignore_ascii_case(transfer_id_hex)
        ) {
            self.close_modal();
        }
    }

    /// Synchronizes live pending incoming send offers fetched via `ReceiveList` over `ipc.sock`.
    pub fn sync_incoming_send_offers_with<F>(
        &mut self,
        offers: Vec<PendingOfferSummary>,
        ring_on_new: bool,
        dest_resolver: F,
        now: Instant,
    ) where
        F: Fn(&str, &str) -> (String, Option<PathBuf>, Option<String>),
    {
        let prev_ids: HashSet<String> = self
            .incoming_send_offers
            .iter()
            .map(|o| o.transfer_id_hex.to_ascii_lowercase())
            .collect();
        let mut next = Vec::with_capacity(offers.len());
        let mut new_bell_pens: Vec<String> = Vec::new();
        for summary in offers {
            let tid_norm = summary.transfer_id.to_ascii_lowercase();
            // Do not re-add an offer whose acceptance is already actively transferring.
            if self
                .active_transfers
                .iter()
                .any(|x| x.transfer_id_hex.eq_ignore_ascii_case(&tid_norm))
            {
                continue;
            }
            let (fallback_h, fallback_d, fallback_fp) = self.resolve_peer_display(
                &summary.pen_slug,
                &summary.group_id,
                &summary.sender_peer_id,
            );
            let sender_handle = summary.sender_handle.unwrap_or(fallback_h);
            let sender_device = summary.sender_device_name.unwrap_or(fallback_d);
            let sender_fingerprint = if summary.sender_fingerprint.is_empty() {
                fallback_fp
            } else {
                summary.sender_fingerprint
            };
            let short_id: String = summary.transfer_id.chars().take(8).collect();
            let (dest_preview, dest_dir, dest_error) =
                dest_resolver(&summary.root_name, &summary.kind);
            if ring_on_new && !prev_ids.contains(&tid_norm) {
                new_bell_pens.push(summary.pen_slug.clone());
                let peer_lbl = format_send_peer_label(&sender_handle, &sender_device);
                let safe_root = sanitize_single_line(&summary.root_name);
                let size_str = format_transfer_bytes(summary.total_bytes);
                self.push_log(
                    LogLevel::Warn,
                    format!(
                        "Incoming send [{short_id}] on '{}' from {peer_lbl} · {safe_root} ({size_str}) — review in [4] Doors & Requests.",
                        sanitize_single_line(&summary.pen_slug),
                    ),
                );
                self.set_toast(
                    LogLevel::Warn,
                    format!("Incoming send from {peer_lbl}: {safe_root} — review in [4]"),
                    now,
                );
            }
            next.push(IncomingSendOfferView {
                transfer_id_hex: summary.transfer_id,
                short_id,
                pen_slug: summary.pen_slug,
                group_id_hex: summary.group_id,
                sender_peer_id: summary.sender_peer_id,
                sender_handle,
                sender_device,
                sender_fingerprint,
                root_name: summary.root_name,
                kind: summary.kind,
                file_count: summary.file_count,
                total_bytes: summary.total_bytes,
                dest_preview,
                dest_dir,
                dest_error,
                expires_at_unix: summary.expires_at_unix,
            });
        }
        let live_ids: HashSet<String> = next
            .iter()
            .map(|o| o.transfer_id_hex.to_ascii_lowercase())
            .collect();
        if let Some(ModalState::AcceptIncomingSend {
            transfer_id_hex, ..
        }) = self.modal.as_ref()
            && !live_ids.contains(&transfer_id_hex.to_ascii_lowercase())
        {
            self.close_modal();
        }
        self.incoming_send_offers = next;
        for pen_slug in new_bell_pens {
            self.trigger_bell_for_pen(&pen_slug);
        }
        self.sync_all_panel_selections();
    }

    /// Processes a host-only `DaemonEvent::Transfer*` event from `ipc.sock`, updating pending
    /// `[SND]` offers, live transfer progress, logs/toasts, and terminal bell cleanly.
    pub fn apply_daemon_transfer_event(
        &mut self,
        event: DaemonEvent,
        state_dir: &Path,
        now: Instant,
    ) {
        self.apply_daemon_transfer_event_with(
            event,
            |root_name, kind| resolve_send_dest_preview(state_dir, root_name, kind),
            now,
        );
    }

    /// Testable variant of [`Self::apply_daemon_transfer_event`] accepting an explicit destination
    /// resolver closure.
    pub fn apply_daemon_transfer_event_with<F>(
        &mut self,
        event: DaemonEvent,
        dest_resolver: F,
        now: Instant,
    ) where
        F: Fn(&str, &str) -> (String, Option<PathBuf>, Option<String>),
    {
        match event {
            DaemonEvent::TransferOfferReceived {
                pen,
                group_id,
                transfer_id,
                sender_peer_id,
                kind,
                root_name,
                file_count,
                total_bytes,
                expires_at_unix,
            } => {
                let (sender_handle, sender_device, sender_fingerprint) =
                    self.resolve_peer_display(&pen, &group_id, &sender_peer_id);
                let short_id: String = transfer_id.chars().take(8).collect();
                let (dest_preview, dest_dir, dest_error) = dest_resolver(&root_name, &kind);
                let is_new = !self
                    .incoming_send_offers
                    .iter()
                    .any(|o| o.transfer_id_hex.eq_ignore_ascii_case(&transfer_id));
                let offer = IncomingSendOfferView {
                    transfer_id_hex: transfer_id.clone(),
                    short_id: short_id.clone(),
                    pen_slug: pen.clone(),
                    group_id_hex: group_id,
                    sender_peer_id,
                    sender_handle: sender_handle.clone(),
                    sender_device: sender_device.clone(),
                    sender_fingerprint,
                    root_name: root_name.clone(),
                    kind,
                    file_count,
                    total_bytes,
                    dest_preview,
                    dest_dir,
                    dest_error,
                    expires_at_unix,
                };
                if let Some(slot) = self
                    .incoming_send_offers
                    .iter_mut()
                    .find(|o| o.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                {
                    *slot = offer;
                } else {
                    self.incoming_send_offers.push(offer);
                }
                if is_new {
                    let peer_lbl = format_send_peer_label(&sender_handle, &sender_device);
                    let safe_root = sanitize_single_line(&root_name);
                    let size_str = format_transfer_bytes(total_bytes);
                    self.push_log(
                        LogLevel::Warn,
                        format!(
                            "Incoming send [{short_id}] on '{}' from {peer_lbl} · {safe_root} ({size_str}) — review in [4] Doors & Requests.",
                            sanitize_single_line(&pen),
                        ),
                    );
                    self.set_toast(
                        LogLevel::Warn,
                        format!("Incoming send from {peer_lbl}: {safe_root} — review in [4]"),
                        now,
                    );
                    self.trigger_bell_for_pen(&pen);
                }
                self.sync_all_panel_selections();
            }
            DaemonEvent::TransferProgress {
                pen,
                group_id,
                transfer_id,
                direction,
                files_done,
                file_count,
                bytes_done,
                total_bytes,
            } => {
                // Moving into active transfer: remove from pending offers if still present.
                let removed_offer = self
                    .incoming_send_offers
                    .iter()
                    .position(|o| o.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                    .map(|idx| self.incoming_send_offers.remove(idx));
                self.close_send_modal_if_matching(&transfer_id);

                if let Some(existing) = self
                    .active_transfers
                    .iter_mut()
                    .find(|x| x.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                {
                    existing.files_done = files_done;
                    existing.file_count = file_count.max(existing.file_count);
                    existing.bytes_done = bytes_done;
                    existing.total_bytes = total_bytes.max(existing.total_bytes);
                    existing.status_note = None;
                } else {
                    let short_id: String = transfer_id.chars().take(8).collect();
                    let (peer_label, root_name) = match removed_offer {
                        Some(o) => (
                            format_send_peer_label(&o.sender_handle, &o.sender_device),
                            o.root_name,
                        ),
                        None => (direction.clone(), format!("transfer {short_id}")),
                    };
                    self.active_transfers.push(ActiveTransferView {
                        pen_slug: pen,
                        group_id_hex: group_id,
                        transfer_id_hex: transfer_id,
                        short_id,
                        direction,
                        peer_label,
                        root_name,
                        files_done,
                        file_count,
                        bytes_done,
                        total_bytes,
                        status_note: None,
                    });
                }
                self.sync_all_panel_selections();
            }
            DaemonEvent::TransferCompleted {
                pen: _,
                group_id: _,
                transfer_id,
                direction: _,
                files_verified,
                bytes_verified,
            } => {
                let removed_offer = self
                    .incoming_send_offers
                    .iter()
                    .position(|o| o.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                    .map(|idx| self.incoming_send_offers.remove(idx));
                let removed_active = self
                    .active_transfers
                    .iter()
                    .position(|x| x.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                    .map(|idx| self.active_transfers.remove(idx));
                self.close_send_modal_if_matching(&transfer_id);

                if self.record_finalized_transfer(&transfer_id) {
                    let short_id: String = transfer_id.chars().take(8).collect();
                    let name = removed_active
                        .as_ref()
                        .map(|x| x.root_name.as_str())
                        .or_else(|| removed_offer.as_ref().map(|o| o.root_name.as_str()))
                        .unwrap_or(&short_id);
                    let msg = format!(
                        "Transfer [{short_id}] completed: {} ({files_verified} file(s), {} verified).",
                        sanitize_single_line(name),
                        format_transfer_bytes(bytes_verified),
                    );
                    self.push_log(LogLevel::Ok, &msg);
                    self.set_toast(LogLevel::Ok, msg, now);
                }
                self.sync_all_panel_selections();
            }
            DaemonEvent::TransferFailed {
                pen: _,
                group_id: _,
                transfer_id,
                direction: _,
                reason,
            } => {
                let removed_offer = self
                    .incoming_send_offers
                    .iter()
                    .position(|o| o.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                    .map(|idx| self.incoming_send_offers.remove(idx));
                let removed_active = self
                    .active_transfers
                    .iter()
                    .position(|x| x.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                    .map(|idx| self.active_transfers.remove(idx));
                self.close_send_modal_if_matching(&transfer_id);

                if self.record_finalized_transfer(&transfer_id) {
                    let short_id: String = transfer_id.chars().take(8).collect();
                    let name = removed_active
                        .as_ref()
                        .map(|x| x.root_name.as_str())
                        .or_else(|| removed_offer.as_ref().map(|o| o.root_name.as_str()))
                        .unwrap_or(&short_id);
                    let msg = format!(
                        "Transfer [{short_id}] failed for {}: {}",
                        sanitize_single_line(name),
                        sanitize_single_line(&reason),
                    );
                    self.push_log(LogLevel::Error, &msg);
                    self.set_toast(LogLevel::Error, msg, now);
                }
                self.sync_all_panel_selections();
            }
            DaemonEvent::TransferDeclined {
                pen: _,
                group_id: _,
                transfer_id,
                direction: _,
                reason,
            } => {
                let removed_offer = self
                    .incoming_send_offers
                    .iter()
                    .position(|o| o.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                    .map(|idx| self.incoming_send_offers.remove(idx));
                self.active_transfers
                    .retain(|x| !x.transfer_id_hex.eq_ignore_ascii_case(&transfer_id));
                self.close_send_modal_if_matching(&transfer_id);

                if self.record_finalized_transfer(&transfer_id) {
                    let short_id: String = transfer_id.chars().take(8).collect();
                    let name = removed_offer
                        .as_ref()
                        .map(|o| o.root_name.as_str())
                        .unwrap_or(&short_id);
                    let safe_reason = sanitize_single_line(&reason);
                    let msg = if safe_reason == "expired" {
                        format!(
                            "Incoming send [{short_id}] ({}) expired.",
                            sanitize_single_line(name),
                        )
                    } else {
                        format!(
                            "Incoming send [{short_id}] ({}) declined ({safe_reason}).",
                            sanitize_single_line(name),
                        )
                    };
                    self.push_log(LogLevel::Warn, &msg);
                    self.set_toast(LogLevel::Warn, msg, now);
                }
                self.sync_all_panel_selections();
            }
            _ => {}
        }
    }

    /// Transitions a pending incoming offer into `active_transfers` immediately when the operator
    /// confirms acceptance in `ModalState::AcceptIncomingSend`.
    pub fn begin_accepting_incoming_send(
        &mut self,
        pen_slug: &str,
        group_id_hex: &str,
        transfer_id_hex: &str,
        root_name: &str,
        peer_label: &str,
        now: Instant,
    ) {
        let removed_offer = self
            .incoming_send_offers
            .iter()
            .position(|o| o.transfer_id_hex.eq_ignore_ascii_case(transfer_id_hex))
            .map(|idx| self.incoming_send_offers.remove(idx));
        let short_id: String = transfer_id_hex.chars().take(8).collect();
        let (file_count, total_bytes) = removed_offer
            .as_ref()
            .map_or((1, 0), |o| (o.file_count, o.total_bytes));
        if !self
            .active_transfers
            .iter()
            .any(|x| x.transfer_id_hex.eq_ignore_ascii_case(transfer_id_hex))
        {
            self.active_transfers.push(ActiveTransferView {
                pen_slug: pen_slug.to_owned(),
                group_id_hex: group_id_hex.to_owned(),
                transfer_id_hex: transfer_id_hex.to_owned(),
                short_id: short_id.clone(),
                direction: "inbound".to_owned(),
                peer_label: peer_label.to_owned(),
                root_name: root_name.to_owned(),
                files_done: 0,
                file_count,
                bytes_done: 0,
                total_bytes,
                status_note: Some("Accepting transfer…".to_owned()),
            });
        }
        let msg = format!(
            "Accepted incoming send [{short_id}] ({}) — receiving…",
            sanitize_single_line(root_name),
        );
        self.push_log(LogLevel::Info, &msg);
        self.set_toast(LogLevel::Info, msg, now);
        self.sync_all_panel_selections();
    }

    /// Applies an event streamed directly from an operator-initiated `ReceiveAccept` IPC stream
    /// (carrying final `saved_path` and `collided` metadata omitted from the broadcast event bus).
    pub fn apply_transfer_ipc_stream_event(
        &mut self,
        pen_slug: &str,
        group_id_hex: &str,
        transfer_id_hex: &str,
        event: TransferIpcStreamEvent,
        now: Instant,
    ) {
        match event {
            TransferIpcStreamEvent::Progress {
                transfer_id,
                files_done,
                file_count,
                bytes_done,
                total_bytes,
            } => {
                self.apply_daemon_transfer_event_with(
                    DaemonEvent::TransferProgress {
                        pen: pen_slug.to_owned(),
                        group_id: group_id_hex.to_owned(),
                        transfer_id,
                        direction: "inbound".to_owned(),
                        files_done,
                        file_count,
                        bytes_done,
                        total_bytes,
                    },
                    |r, _| (sanitize_single_line(r), None, None),
                    now,
                );
            }
            TransferIpcStreamEvent::Completed {
                transfer_id,
                files_verified,
                bytes_verified,
                saved_path,
                collided,
            } => {
                let removed_active = self
                    .active_transfers
                    .iter()
                    .position(|x| x.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                    .map(|idx| self.active_transfers.remove(idx));
                self.incoming_send_offers
                    .retain(|o| !o.transfer_id_hex.eq_ignore_ascii_case(&transfer_id));
                self.close_send_modal_if_matching(&transfer_id);

                if self.record_finalized_transfer(&transfer_id) {
                    let short_id: String = transfer_id.chars().take(8).collect();
                    let name = removed_active
                        .as_ref()
                        .map(|x| x.root_name.as_str())
                        .unwrap_or(&short_id);
                    let dest_suffix = match saved_path {
                        Some(p) => {
                            #[cfg(unix)]
                            let p_disp = format_home_short_dir(&p);
                            #[cfg(not(unix))]
                            let p_disp = sanitize_single_line(&p.display().to_string());
                            let col_note = if collided {
                                " (existing kept)"
                            } else {
                                ""
                            };
                            format!(" -> {p_disp}{col_note}")
                        }
                        None => String::new(),
                    };
                    let msg = format!(
                        "Saved [{short_id}] {} ({files_verified} file(s), {}){dest_suffix}",
                        sanitize_single_line(name),
                        format_transfer_bytes(bytes_verified),
                    );
                    self.push_log(LogLevel::Ok, &msg);
                    self.set_toast(LogLevel::Ok, msg, now);
                }
                self.sync_all_panel_selections();
            }
            TransferIpcStreamEvent::Failed {
                transfer_id,
                reason,
                message,
            } => {
                self.incoming_send_offers
                    .retain(|o| !o.transfer_id_hex.eq_ignore_ascii_case(&transfer_id));
                let removed_active = self
                    .active_transfers
                    .iter()
                    .position(|x| x.transfer_id_hex.eq_ignore_ascii_case(&transfer_id))
                    .map(|idx| self.active_transfers.remove(idx));
                self.close_send_modal_if_matching(&transfer_id);

                if self.record_finalized_transfer(&transfer_id) {
                    let short_id: String = transfer_id.chars().take(8).collect();
                    let name = removed_active
                        .as_ref()
                        .map(|x| x.root_name.as_str())
                        .unwrap_or(&short_id);
                    let detail = if message.is_empty() {
                        sanitize_single_line(&reason)
                    } else {
                        sanitize_single_line(&message)
                    };
                    let msg = format!(
                        "Transfer [{short_id}] failed for {}: {detail}",
                        sanitize_single_line(name),
                    );
                    self.push_log(LogLevel::Error, &msg);
                    self.set_toast(LogLevel::Error, msg, now);
                }
                self.sync_all_panel_selections();
            }
            TransferIpcStreamEvent::Declined {
                transfer_id,
                reason,
            } => {
                self.apply_daemon_transfer_event_with(
                    DaemonEvent::TransferDeclined {
                        pen: pen_slug.to_owned(),
                        group_id: group_id_hex.to_owned(),
                        transfer_id,
                        direction: "inbound".to_owned(),
                        reason,
                    },
                    |r, _| (sanitize_single_line(r), None, None),
                    now,
                );
            }
            TransferIpcStreamEvent::OfferAccepted { .. }
            | TransferIpcStreamEvent::OfferSent { .. }
            | TransferIpcStreamEvent::OfferReceived { .. } => {
                let _ = transfer_id_hex;
            }
        }
    }

    /// Handles a local `ipc.sock` error while accepting or streaming an inbound transfer.
    pub fn apply_transfer_local_error(
        &mut self,
        transfer_id_hex: &str,
        message: &str,
        now: Instant,
    ) {
        self.active_transfers
            .retain(|x| !x.transfer_id_hex.eq_ignore_ascii_case(transfer_id_hex));
        let short_id: String = transfer_id_hex.chars().take(8).collect();
        let msg = format!(
            "Receive [{short_id}] error: {}",
            sanitize_single_line(message)
        );
        self.push_log(LogLevel::Error, &msg);
        self.set_toast(LogLevel::Error, msg, now);
        self.sync_all_panel_selections();
    }

    /// Handles completion of an operator-initiated `ReceiveDecline` RPC.
    pub fn apply_transfer_decline_result(
        &mut self,
        transfer_id_hex: &str,
        root_name: &str,
        result: Result<String, String>,
        now: Instant,
    ) {
        let short_id: String = transfer_id_hex.chars().take(8).collect();
        match result {
            Ok(_) => {
                self.incoming_send_offers
                    .retain(|o| !o.transfer_id_hex.eq_ignore_ascii_case(transfer_id_hex));
                self.close_send_modal_if_matching(transfer_id_hex);
                if self.record_finalized_transfer(transfer_id_hex) {
                    let msg = format!(
                        "Declined incoming send [{short_id}] ({}).",
                        sanitize_single_line(root_name),
                    );
                    self.push_log(LogLevel::Warn, &msg);
                    self.set_toast(LogLevel::Warn, msg, now);
                }
            }
            Err(err) => {
                let msg = format!(
                    "Decline [{short_id}] failed: {}",
                    sanitize_single_line(&err)
                );
                self.push_log(LogLevel::Error, &msg);
                self.set_toast(LogLevel::Error, msg, now);
            }
        }
        self.sync_all_panel_selections();
    }

    /// Removes locally expired incoming send offers (defense-in-depth alongside daemon TTL).
    pub fn prune_expired_incoming_sends(&mut self, now_unix: i64) {
        let before = self.incoming_send_offers.len();
        self.incoming_send_offers
            .retain(|o| o.expires_at_unix > now_unix);
        if self.incoming_send_offers.len() != before {
            let live_ids: HashSet<String> = self
                .incoming_send_offers
                .iter()
                .map(|o| o.transfer_id_hex.to_ascii_lowercase())
                .collect();
            if let Some(ModalState::AcceptIncomingSend {
                transfer_id_hex, ..
            }) = self.modal.as_ref()
                && !live_ids.contains(&transfer_id_hex.to_ascii_lowercase())
            {
                self.close_modal();
            }
            self.sync_all_panel_selections();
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

    /// Returns `true` if the local device is an owner of the currently active pen.
    pub fn is_active_pen_owner(&self) -> bool {
        self.active_pen_view().is_some_and(|p| p.local_is_owner)
    }

    /// Returns `true` if the local device is an owner of `pen_slug`.
    pub fn is_pen_owner(&self, pen_slug: &str) -> bool {
        self.snapshot
            .dashboard
            .pens
            .iter()
            .find(|p| p.pen_slug == pen_slug)
            .is_some_and(|p| p.local_is_owner)
    }

    /// Returns the persisted unexpired open door banner for the currently active pen, if any.
    pub fn active_pen_persisted_door(&self) -> Option<&PersistedDoorBanner> {
        let slug = self.active_pen.as_deref()?;
        self.snapshot.open_doors_by_pen.get(slug)
    }

    /// Returns `true` if `pen_slug` has either a live or persisted open PO Box door.
    pub fn pen_has_open_door(&self, pen_slug: &str) -> bool {
        self.active_door
            .as_ref()
            .is_some_and(|d| d.pen_slug == pen_slug)
            || self.snapshot.open_doors_by_pen.contains_key(pen_slug)
    }

    /// Returns `true` if the active pen currently has either a live or persisted open PO Box door.
    pub fn active_pen_has_open_door(&self) -> bool {
        let Some(slug) = self.active_pen.as_deref() else {
            return false;
        };
        self.pen_has_open_door(slug)
    }

    /// Returns all pending request rows for `pen_slug` (deduplicating live knocks against cached
    /// `inspect_pen_pending_approvals` items).
    pub fn pending_requests_for_pen(&self, pen_slug: &str) -> Vec<PendingRequestItem> {
        let mut out = Vec::new();
        let mut seen_drops: HashSet<(String, String)> = HashSet::new();

        // 1. Live door knocks queued for this pen (prefer `from_live_door = true`).
        if let Some(ref door) = self.active_door
            && door.pen_slug == pen_slug
        {
            for k in &self.queued_door_knocks {
                if k.door_id_hex == door.window_id_hex
                    && seen_drops.insert((k.door_id_hex.clone(), k.knock_id.clone()))
                {
                    out.push(live_knock_to_request(k));
                }
            }
            for k in &door.pending_knocks {
                if seen_drops.insert((k.door_id_hex.clone(), k.knock_id.clone())) {
                    out.push(live_knock_to_request(k));
                }
            }
        }

        // 2. Cached `inspect_pen_pending_approvals` items for this pen.
        if let Some(cached) = self.pending_approvals.get(pen_slug) {
            for item in &cached.items {
                match item {
                    PendingRequestItem::JoinDrop {
                        door_id_hex,
                        knock_id,
                        ..
                    }
                    | PendingRequestItem::AddOwnDrop {
                        door_id_hex,
                        knock_id,
                        ..
                    } => {
                        if seen_drops.insert((door_id_hex.clone(), knock_id.clone())) {
                            out.push(item.clone());
                        }
                    }
                    PendingRequestItem::JoinBackfill { .. }
                    | PendingRequestItem::AddOwnBackfill { .. }
                    | PendingRequestItem::OwnerDeviceAdd { .. }
                    | PendingRequestItem::IncomingSend { .. } => {
                        out.push(item.clone());
                    }
                }
            }
        }

        // 3. Live incoming direct-only P2P file/folder send offers (`[SND]`).
        for offer in &self.incoming_send_offers {
            if offer.pen_slug == pen_slug {
                out.push(offer.to_pending_request_item());
            }
        }

        out
    }

    /// Total count of pending approval requests for `pen_slug`.
    pub fn pending_count_for_pen(&self, pen_slug: &str) -> usize {
        self.pending_requests_for_pen(pen_slug).len()
    }

    /// Builds the ordered selectable rows for `[4] Doors & Requests` on the active pen.
    pub fn door_panel_rows(&self) -> Vec<DoorPanelRow> {
        let Some(slug) = self.active_pen.as_deref() else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        if let Some(ref live) = self.active_door
            && live.pen_slug == slug
        {
            rows.push(DoorPanelRow::LiveDoor(live.clone()));
        } else if let Some(persisted) = self.snapshot.open_doors_by_pen.get(slug) {
            rows.push(DoorPanelRow::PersistedDoor(persisted.clone()));
        } else {
            rows.push(DoorPanelRow::NoDoor);
        }
        for req in self.pending_requests_for_pen(slug) {
            rows.push(DoorPanelRow::Request(req));
        }
        for xfr in self.active_transfers_for_pen(slug) {
            rows.push(DoorPanelRow::ActiveTransfer(xfr.clone()));
        }
        rows
    }

    /// Stable keys for `[1] Pens`.
    pub fn pen_keys(&self) -> Vec<String> {
        self.snapshot
            .dashboard
            .pens
            .iter()
            .map(|p| p.pen_slug.clone())
            .collect()
    }

    /// Groups active pen devices by member handle for `[2] Members`.
    pub fn member_groups(&self) -> Vec<MemberGroupView> {
        let Some(pen) = self.active_pen_view() else {
            return Vec::new();
        };
        let mut by_handle: BTreeMap<String, MemberGroupView> = BTreeMap::new();
        for dev in &pen.members {
            let key = dev.handle.to_ascii_lowercase();
            let entry = by_handle.entry(key).or_insert_with(|| MemberGroupView {
                handle: dev.handle.clone(),
                is_owner_handle: false,
                has_this_device: false,
                host_count: 0,
                total_share_count: 0,
                devices: Vec::new(),
            });
            entry.is_owner_handle |= dev.is_owner_handle;
            entry.has_this_device |= dev.is_this_device;
            if dev.is_host {
                entry.host_count += 1;
            }
            entry.total_share_count += dev.share_count;
            entry.devices.push(dev.clone());
        }
        let mut groups: Vec<MemberGroupView> = by_handle.into_values().collect();
        for group in &mut groups {
            group.devices.sort_by(|a, b| {
                a.device_name
                    .to_ascii_lowercase()
                    .cmp(&b.device_name.to_ascii_lowercase())
                    .then_with(|| a.device_pubkey_hex.cmp(&b.device_pubkey_hex))
            });
        }
        groups
    }

    /// Returns whether `handle`'s device dropdown is currently expanded in `[2] Members`.
    pub fn is_member_expanded(&self, handle: &str) -> bool {
        self.expanded_members.contains(&handle.to_ascii_lowercase())
    }

    /// Expands `handle` in `[2] Members` (idempotent) and reconciles panel keys.
    pub fn expand_member(&mut self, handle: &str) -> bool {
        let inserted = self.expanded_members.insert(handle.to_ascii_lowercase());
        self.sync_all_panel_selections();
        inserted
    }

    /// Toggles `handle`'s device dropdown in `[2] Members`, returning `true` if now expanded.
    pub fn toggle_member_expanded(&mut self, handle: &str) -> bool {
        let key = handle.to_ascii_lowercase();
        let now_expanded = if self.expanded_members.contains(&key) {
            self.expanded_members.remove(&key);
            false
        } else {
            self.expanded_members.insert(key);
            true
        };
        self.sync_all_panel_selections();
        now_expanded
    }

    /// Collapses `handle` in `[2] Members` and moves cursor cleanly onto its member header row.
    pub fn collapse_member_and_select(&mut self, handle: &str) {
        let norm = handle.to_ascii_lowercase();
        self.expanded_members.remove(&norm);
        let keys = self.member_panel_keys();
        let member_key = format!("member:{norm}");
        self.panel_lists[FocusPanel::Members.index()].select_key(&member_key, &keys);
        self.reset_details_scroll();
    }

    /// Ordered visible rows for `[2] Members` (collapsed member headers + expanded devices).
    pub fn member_panel_rows(&self) -> Vec<MemberPanelRow> {
        let mut rows = Vec::new();
        for group in self.member_groups() {
            let expanded = self.is_member_expanded(&group.handle);
            let devices = if expanded {
                group.devices.clone()
            } else {
                Vec::new()
            };
            rows.push(MemberPanelRow::Member(group));
            for dev in devices {
                rows.push(MemberPanelRow::Device(dev));
            }
        }
        rows
    }

    /// Stable keys for `[2] Members` on the active pen.
    pub fn member_panel_keys(&self) -> Vec<String> {
        self.member_panel_rows()
            .iter()
            .map(MemberPanelRow::key)
            .collect()
    }

    /// Stable keys for `[3] Shares` on the active pen.
    pub fn share_keys(&self) -> Vec<String> {
        self.active_pen_view()
            .map(|p| {
                p.shares
                    .iter()
                    .map(|s| match s.kind {
                        hogman_dag::HostShareKind::Stream => {
                            format!("stream:{}:{}", s.host_pubkey_hex, s.share_slug)
                        }
                        hogman_dag::HostShareKind::Web
                        | hogman_dag::HostShareKind::Folder
                        | hogman_dag::HostShareKind::Game => format!("share:{}", s.fqdn),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Stable keys for `[4] Doors & Requests` on the active pen.
    pub fn door_panel_keys(&self) -> Vec<String> {
        self.door_panel_rows()
            .iter()
            .map(DoorPanelRow::key)
            .collect()
    }

    /// Returns stable keys for `panel`.
    pub fn keys_for_panel(&self, panel: FocusPanel) -> Vec<String> {
        match panel {
            FocusPanel::Pens => self.pen_keys(),
            FocusPanel::Members => self.member_panel_keys(),
            FocusPanel::Shares => self.share_keys(),
            FocusPanel::DoorsRequests => self.door_panel_keys(),
        }
    }

    /// Synchronizes all 4 key-stable panel cursors against current snapshot/approvals.
    pub fn sync_all_panel_selections(&mut self) {
        let pk = self.pen_keys();
        self.panel_lists[FocusPanel::Pens.index()].sync_keys(&pk);
        let mk = self.member_panel_keys();
        self.panel_lists[FocusPanel::Members.index()].sync_keys(&mk);
        let sk = self.share_keys();
        self.panel_lists[FocusPanel::Shares.index()].sync_keys(&sk);
        let rk = self.door_panel_keys();
        let door_panel = &mut self.panel_lists[FocusPanel::DoorsRequests.index()];
        // `"door:none"` is an inert empty-door placeholder, not an actionable destructive target:
        // when a door opens (replacing `"door:none"` with `"door:<hex>"`) or closes (returning to
        // `"door:none"`), follow row 0 cleanly without flagging `stale_disappeared`.
        let prev_is_placeholder = door_panel.selected_key.as_deref() == Some("door:none");
        let prev_is_closed_door_only_placeholder_left = door_panel
            .selected_key
            .as_deref()
            .is_some_and(|k| k.starts_with("door:"))
            && rk.first().map(String::as_str) == Some("door:none");
        if (prev_is_placeholder && !rk.iter().any(|k| k == "door:none"))
            || prev_is_closed_door_only_placeholder_left
        {
            door_panel.select_index(0, &rk);
        } else {
            door_panel.sync_keys(&rk);
        }
    }

    /// Resets Members/Shares/Doors cursors, expanded members, and Details/Messages scroll when
    /// switching pens.
    pub fn reset_child_panels(&mut self) {
        self.expanded_members.clear();
        self.panel_lists[FocusPanel::Members.index()].reset();
        self.panel_lists[FocusPanel::Shares.index()].reset();
        self.panel_lists[FocusPanel::DoorsRequests.index()].reset();
        self.right_scroll[RightTab::Details.index()] = 0;
        self.right_scroll_paused[RightTab::Details.index()] = false;
        self.right_max_scroll_measured[RightTab::Details.index()] = false;
        self.right_scroll[RightTab::Messages.index()] = 0;
        self.right_scroll_paused[RightTab::Messages.index()] = false;
        self.right_max_scroll_measured[RightTab::Messages.index()] = false;
    }

    /// Resets the `Details` right-pane scroll offset when focus or list selection changes.
    pub fn reset_details_scroll(&mut self) {
        let idx = RightTab::Details.index();
        self.right_scroll[idx] = 0;
        self.right_scroll_paused[idx] = false;
        self.right_max_scroll_measured[idx] = false;
    }

    /// Caches the rendered `max_scroll` for the active right-pane tab and clamps
    /// `right_scroll` / `right_scroll_paused` so short logs never display `[PAUSED · ↓ new]`.
    pub fn record_right_max_scroll(&mut self, max_scroll: usize) {
        let idx = self.right_tab.index();
        self.last_right_max_scroll[idx] = max_scroll;
        self.right_max_scroll_measured[idx] = true;
        if self.right_scroll[idx] > max_scroll {
            self.right_scroll[idx] = max_scroll;
        }
        if max_scroll == 0 || self.right_scroll[idx] == 0 {
            self.right_scroll_paused[idx] = false;
            if self.right_tab == RightTab::Messages {
                self.mark_active_pen_messages_seen();
            }
        }
    }

    /// Selects pen `slug` if present, resetting child cursors and syncing keys.
    ///
    /// Does NOT mark the newly selected pen's messages as seen unless `self.right_tab ==
    /// RightTab::Messages` so unread badges stay visible until the operator opens `Messages`.
    pub fn select_pen(&mut self, slug: &str) -> bool {
        let pen_keys = self.pen_keys();
        if !self.panel_lists[FocusPanel::Pens.index()].select_key(slug, &pen_keys) {
            return false;
        }
        let changed = self.active_pen.as_deref() != Some(slug);
        self.active_pen = Some(slug.to_owned());
        if changed {
            self.reset_child_panels();
            if self.right_tab == RightTab::Messages {
                self.mark_active_pen_messages_seen();
            } else {
                self.unread_messages = self.unread_messages_for_pen(slug);
            }
        }
        self.sync_all_panel_selections();
        true
    }

    /// Returns the currently highlighted row in `[2] Members` (fail-closed if stale).
    pub fn selected_member_row(&self) -> Result<Option<MemberPanelRow>, StaleSelection> {
        let rows = self.member_panel_rows();
        let keys: Vec<String> = rows.iter().map(MemberPanelRow::key).collect();
        let Some(idx) = self.panel_state(FocusPanel::Members).resolve_index(&keys)? else {
            return Ok(None);
        };
        Ok(rows.into_iter().nth(idx))
    }

    /// Returns the currently highlighted device in `[2] Members` if a child device row is selected
    /// (returns `Ok(None)` on a member header row or empty list, fail-closed if stale).
    pub fn selected_device(&self) -> Result<Option<AdminMemberView>, StaleSelection> {
        match self.selected_member_row()? {
            Some(MemberPanelRow::Device(dev)) => Ok(Some(dev)),
            _ => Ok(None),
        }
    }

    /// Returns the currently highlighted share in `[3] Shares` (fail-closed if stale).
    pub fn selected_share(&self) -> Result<Option<&AdminShareView>, StaleSelection> {
        let keys = self.share_keys();
        let Some(idx) = self.panel_state(FocusPanel::Shares).resolve_index(&keys)? else {
            return Ok(None);
        };
        Ok(self.active_pen_view().and_then(|p| p.shares.get(idx)))
    }

    /// Returns the currently highlighted row in `[4] Doors & Requests` (fail-closed if stale).
    pub fn selected_door_row(&self) -> Result<Option<DoorPanelRow>, StaleSelection> {
        let rows = self.door_panel_rows();
        let keys: Vec<String> = rows.iter().map(DoorPanelRow::key).collect();
        let Some(idx) = self
            .panel_state(FocusPanel::DoorsRequests)
            .resolve_index(&keys)?
        else {
            return Ok(None);
        };
        Ok(rows.into_iter().nth(idx))
    }

    /// Switches right-pane sub-tab and clears corresponding unread badges.
    pub fn set_right_tab(&mut self, tab: RightTab) {
        self.right_tab = tab;
        match tab {
            RightTab::Messages => {
                self.mark_active_pen_messages_seen();
            }
            RightTab::Activity => {
                self.unread_activity_warn = false;
            }
            RightTab::Details => {}
        }
    }

    /// Scrolls the active right-pane tab upward (older/earlier content).
    pub fn scroll_right_up(&mut self, lines: usize) {
        let idx = self.right_tab.index();
        let measured = self.right_max_scroll_measured[idx];
        let max_scroll = self.last_right_max_scroll[idx];
        match self.right_tab {
            RightTab::Activity | RightTab::Messages => {
                // Bottom-anchored tabs: scroll offset counts lines UP from the bottom.
                if measured && max_scroll == 0 {
                    self.right_scroll[idx] = 0;
                    self.right_scroll_paused[idx] = false;
                    return;
                }
                let next = self.right_scroll[idx].saturating_add(lines);
                self.right_scroll[idx] = if measured { next.min(max_scroll) } else { next };
                self.right_scroll_paused[idx] = self.right_scroll[idx] > 0;
            }
            RightTab::Details => {
                // Top-anchored inspector: scroll offset counts lines DOWN from the top.
                let next = self.right_scroll[idx].saturating_sub(lines);
                self.right_scroll[idx] = if measured { next.min(max_scroll) } else { next };
                self.right_scroll_paused[idx] =
                    self.right_scroll[idx] > 0 && (!measured || max_scroll > 0);
            }
        }
    }

    /// Scrolls the active right-pane tab downward (newer/later content).
    pub fn scroll_right_down(&mut self, lines: usize) {
        let idx = self.right_tab.index();
        let measured = self.right_max_scroll_measured[idx];
        let max_scroll = self.last_right_max_scroll[idx];
        match self.right_tab {
            RightTab::Activity | RightTab::Messages => {
                let next = self.right_scroll[idx].saturating_sub(lines);
                self.right_scroll[idx] = if measured { next.min(max_scroll) } else { next };
                self.right_scroll_paused[idx] =
                    self.right_scroll[idx] > 0 && (!measured || max_scroll > 0);
                if self.right_tab == RightTab::Messages && !self.right_scroll_paused[idx] {
                    self.mark_active_pen_messages_seen();
                }
            }
            RightTab::Details => {
                if measured && max_scroll == 0 {
                    self.right_scroll[idx] = 0;
                    self.right_scroll_paused[idx] = false;
                    return;
                }
                let next = self.right_scroll[idx].saturating_add(lines);
                self.right_scroll[idx] = if measured { next.min(max_scroll) } else { next };
                self.right_scroll_paused[idx] = self.right_scroll[idx] > 0;
            }
        }
    }

    /// Appends a sanitized (possibly multi-line) entry to the bounded `Activity` ring buffer,
    /// collapsing consecutive identical `(level, text)` entries by incrementing `repeat_count`.
    pub fn push_log(&mut self, level: LogLevel, text: impl AsRef<str>) {
        self.push_log_at(level, text, unix_now_secs());
    }

    /// Deterministic-timestamp variant of [`Self::push_log`].
    pub fn push_log_at(&mut self, level: LogLevel, text: impl AsRef<str>, ts_unix: i64) {
        let mut added = 0usize;
        let mut had_new_entry = false;
        let redacted = crate::registry_client::redact_invite_tokens(text.as_ref());
        for line in sanitize_multiline(&redacted) {
            if let Some(last) = self.log_lines.last_mut()
                && last.level == level
                && last.text == line
            {
                last.repeat_count = last.repeat_count.saturating_add(1);
                last.timestamp_unix = ts_unix;
                continue;
            }
            self.log_lines.push(LogLine {
                level,
                text: line,
                timestamp_unix: ts_unix,
                repeat_count: 1,
            });
            added += 1;
            had_new_entry = true;
        }
        if had_new_entry
            && matches!(level, LogLevel::Warn | LogLevel::Error)
            && self.right_tab != RightTab::Activity
        {
            self.unread_activity_warn = true;
        }
        if added > 0 && self.right_scroll_paused[RightTab::Activity.index()] {
            self.right_scroll[RightTab::Activity.index()] = self.right_scroll
                [RightTab::Activity.index()]
            .saturating_add(added)
            .min(MAX_LOG_LINES);
        }
        if self.log_lines.len() > MAX_LOG_LINES {
            let excess = self.log_lines.len() - MAX_LOG_LINES;
            self.log_lines.drain(0..excess);
        }
    }
}

fn live_knock_to_request(k: &PendingDoorKnockView) -> PendingRequestItem {
    match k.door_kind {
        DoorKind::JoinPen => PendingRequestItem::JoinDrop {
            door_id_hex: k.door_id_hex.clone(),
            knock_id: k.knock_id.clone(),
            handle: k.handle.clone(),
            device_name: k.device_name.clone(),
            fingerprint: k.fingerprint.clone(),
            wants_host: k.wants_host,
            sas_code: k.sas_code.clone(),
            is_owner_handle_collision: k.is_owner_own_device,
            pending_restore_member_id: k.pending_restore_member_id.clone(),
            from_live_door: true,
        },
        DoorKind::AddOwnDevice => PendingRequestItem::AddOwnDrop {
            door_id_hex: k.door_id_hex.clone(),
            knock_id: k.knock_id.clone(),
            handle: k.handle.clone(),
            device_name: k.device_name.clone(),
            fingerprint: k.fingerprint.clone(),
            sas_code: k.sas_code.clone(),
            from_live_door: true,
        },
    }
}

fn is_shout_message(msg: &AdminInboxMessageView) -> bool {
    msg.pinned || matches!(msg.kind_label.as_str(), "shout" | "pinned_shout")
}

fn pen_total_shouts(pen: &AdminPenView) -> usize {
    pen.inbox_messages
        .iter()
        .filter(|m| is_shout_message(m))
        .count()
}

pub(crate) fn pen_total_message_items(pen: &AdminPenView, show_agent_results: bool) -> usize {
    let base = pen
        .inbox_messages
        .len()
        .saturating_add(pen.sealed_secrets.len());
    if show_agent_results {
        base.saturating_add(pen.agent_results.len())
    } else {
        base
    }
}

fn pen_message_item_ids(pen: &AdminPenView, show_agent_results: bool) -> HashSet<(u8, String)> {
    let mut ids = HashSet::new();
    for msg in &pen.inbox_messages {
        ids.insert((0, msg.msg_id_hex.clone()));
    }
    for sec in &pen.sealed_secrets {
        ids.insert((1, sec.msg_id_hex.clone()));
    }
    if show_agent_results {
        for ar in &pen.agent_results {
            ids.insert((2, ar.msg_id_hex.clone()));
        }
    }
    ids
}

fn resolve_initial_active_pen(requested: Option<String>, snapshot: &TuiSnapshot) -> Option<String> {
    if let Some(req) = requested {
        if snapshot.dashboard.pens.iter().any(|p| p.pen_slug == req) {
            return Some(req);
        }
        if snapshot.dashboard.pens.is_empty() && snapshot.state_error.is_none() {
            return Some(req);
        }
    }
    if let Some(default_slug) = snapshot.default_pen.as_deref()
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

fn legacy_hostd_unit_file_exists(env: &ServiceEnv) -> bool {
    match env.platform {
        ServicePlatform::Launchd => launchd::plist_path(env, ServiceKind::Hostd)
            .ok()
            .is_some_and(|p| std::fs::symlink_metadata(p).is_ok()),
        ServicePlatform::Systemd => {
            systemd::unit_path(env, ServiceKind::Hostd)
                .ok()
                .is_some_and(|p| std::fs::symlink_metadata(p).is_ok())
                || systemd::wants_symlink_path(env, ServiceKind::Hostd)
                    .ok()
                    .is_some_and(|p| std::fs::symlink_metadata(p).is_ok())
        }
        ServicePlatform::Windows => false,
    }
}

/// Probes unified `ServiceKind::Daemon` status and only checks retired `ServiceKind::Hostd`
/// when a legacy unit file is present on disk (or when `probe_legacy_hostd_without_file` is
/// explicitly set on startup / while a legacy unit is still active), matching `doctor/checks.rs`
/// semantics without spamming `launchctl`/`systemctl`/`schtasks` on periodic refreshes.
pub(crate) fn probe_service_health(
    env: &ServiceEnv,
    runner: &dyn CommandRunner,
    probe_legacy_hostd_without_file: bool,
) -> (ServiceHealthSummary, Vec<String>) {
    let mut warnings = Vec::new();
    let daemon = match service_status(env, runner, ServiceKind::Daemon) {
        Ok(st) => Some(st),
        Err(err) => {
            warnings.push(format!(
                "background service check (hogman-daemon) failed: {err}"
            ));
            None
        }
    };

    let should_probe_legacy = probe_legacy_hostd_without_file || legacy_hostd_unit_file_exists(env);
    let legacy_hostd = if should_probe_legacy {
        match service_status(env, runner, ServiceKind::Hostd) {
            Ok(h) if h.installed || h.running => {
                warnings.push(format!(
                    "legacy per-user {} service ({}) is still {} — hosting is now unified into hogman-daemon; run `hogman service install` to cut over or `hogman service uninstall --hostd`",
                    h.label,
                    h.unit_path,
                    if h.running { "running" } else { "installed" }
                ));
                Some(h)
            }
            Ok(_) | Err(_) => None,
        }
    } else {
        None
    };

    (
        ServiceHealthSummary {
            daemon,
            legacy_hostd,
        },
        warnings,
    )
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Loads a fresh [`TuiSnapshot`] in a single local pass per refresh (zero duplicate
/// `build_status_report` authority-log reads and zero registry HTTP calls).
///
/// Local state, daemon IPC, and service errors are captured explicitly in
/// [`TuiSnapshot::state_error`] and [`TuiSnapshot::snapshot_warnings`] so the UI never swallows
/// failures into a misleading `(no pen)` / healthy state.
pub async fn load_tui_snapshot(
    state_dir: &Path,
    using_default_state_dir: bool,
    config: &HogmanConfig,
) -> TuiSnapshot {
    load_tui_snapshot_with_legacy_probe(state_dir, using_default_state_dir, config, false).await
}

/// Like [`load_tui_snapshot`], allowing the caller to opt into probing retired
/// `ServiceKind::Hostd` even when no legacy unit file is present on disk (used once on startup
/// or while a previously detected legacy unit is still active).
pub(crate) async fn load_tui_snapshot_with_legacy_probe(
    state_dir: &Path,
    using_default_state_dir: bool,
    config: &HogmanConfig,
    probe_legacy_hostd_without_file: bool,
) -> TuiSnapshot {
    let sock_path = config.resolved_daemon_socket_path(state_dir);
    let mut snapshot_warnings: Vec<String> = Vec::new();
    let mut push_warning = |msg: String| {
        let clean = sanitize_single_line(&msg);
        if !clean.is_empty() && !snapshot_warnings.contains(&clean) {
            snapshot_warnings.push(clean);
        }
    };

    let (daemon_socket_ready, daemon_socket_error) = check_daemon_socket_status(&sock_path);
    if let Some(sock_err) = daemon_socket_error {
        push_warning(format!("daemon socket: {sock_err}"));
    }

    let services = if using_default_state_dir {
        let env = ServiceEnv::from_system(state_dir.to_path_buf());
        let runner = SystemCommandRunner::new();
        let (summary, svc_warnings) =
            probe_service_health(&env, &runner, probe_legacy_hostd_without_file);
        for w in svc_warnings {
            push_warning(w);
        }
        summary
    } else {
        ServiceHealthSummary::default()
    };

    let mut open_doors_by_pen = BTreeMap::new();
    let mut sent_dms_by_pen = BTreeMap::new();
    let mut state_error = None;
    let mut default_pen = None;
    let mut daemon_running = daemon_socket_ready;
    let now_unix = unix_now_secs();

    let dashboard = match ClientStore::open(state_dir.to_path_buf()) {
        Ok(mut store) => {
            // Compute default pen from the already-opened store (single active pen or config).
            let mut active_slugs: Vec<String> = store
                .list_pens()
                .into_iter()
                .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
                .map(|r| r.pen_slug.clone())
                .collect();
            active_slugs.sort();
            default_pen = if active_slugs.len() == 1 {
                Some(active_slugs[0].clone())
            } else if let Some(ref configured) = config.default_pen {
                store
                    .find_by_slug(configured)
                    .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
                    .map(|r| r.pen_slug.clone())
            } else {
                None
            };

            // Load locally tracked unexpired PO Box doors once.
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

            // Fetch live daemon proxy ports once.
            let source = daemon_snapshot_source(sock_path);
            let proxy_ports =
                match crate::cli::runtime::fetch_live_daemon_proxy_ports(&store, source.as_ref())
                    .await
                {
                    Ok(ports) => {
                        daemon_running = true;
                        ports
                    }
                    Err(err) => {
                        if daemon_socket_ready {
                            push_warning(format!("daemon IPC failed: {err}"));
                        }
                        std::collections::HashMap::new()
                    }
                };

            // Build the full single-pass admin dashboard snapshot once per pen.
            let snap = build_admin_dashboard_snapshot(&mut store, &proxy_ports);
            for warn in &snap.warnings {
                push_warning(warn.clone());
            }
            for pen in &snap.pens {
                if let Ok(gid) = hogman_dag::GroupId::from_hex(&pen.group_id_hex) {
                    match list_sent_dm_entries(&store, &gid) {
                        Ok(entries) if !entries.is_empty() => {
                            sent_dms_by_pen.insert(pen.pen_slug.clone(), entries);
                        }
                        Ok(_) => {}
                        Err(err) => {
                            push_warning(format!(
                                "failed loading sent DMs for '{}': {err}",
                                sanitize_single_line(&pen.pen_slug)
                            ));
                        }
                    }
                }
            }
            snap
        }
        Err(err) => {
            state_error = Some(sanitize_single_line(&err.to_string()));
            AdminDashboardSnapshot::default()
        }
    };

    TuiSnapshot {
        dashboard,
        default_pen,
        services,
        open_doors_by_pen,
        sent_dms_by_pen,
        state_error,
        snapshot_warnings,
        daemon_running,
        last_refresh_unix: now_unix,
    }
}

#[cfg(test)]
mod wave4_state_tests {
    use super::*;

    #[test]
    fn active_door_view_debug_redacts_door_code_and_state_scrubs_logs_and_toasts() {
        let door = ActiveDoorView {
            window_id_hex: "0123456789abcdef0123456789abcdef".to_owned(),
            pen_slug: "homepen".to_owned(),
            door_code: "hgd1.0123456789abcdef.secret_payload_xyz".to_owned(),
            door_kind: DoorKind::JoinPen,
            role_label: "JoinPen".to_owned(),
            expires_label: "10m left".to_owned(),
            knocks_count: 0,
            max_knocks: 1,
            pending_knocks: Vec::new(),
        };
        let dbg = format!("{door:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("secret_payload_xyz"));
        assert!(!dbg.contains("hgd1."));

        let mut state = TuiState::new(None, TuiSnapshot::default());
        state.push_log_at(
            LogLevel::Warn,
            "bad invite hoginv_tok99 door hgd1.abc.def code PIG-AB12-CD34",
            1_700_000_000,
        );
        let logged = &state.log_lines.last().expect("log entry").text;
        assert!(logged.contains("[REDACTED_INVITE_TOKEN]"));
        assert!(logged.contains("[REDACTED_DOOR_KEY]"));
        assert!(logged.contains("[REDACTED_CLAIM_CODE]"));
        assert!(!logged.contains("hoginv_tok99"));
        assert!(!logged.contains("hgd1.abc.def"));
        assert!(!logged.contains("PIG-AB12-CD34"));

        state.set_toast(
            LogLevel::Error,
            "failed PIG-9K4M-7Q2W hoginv_toast1",
            Instant::now(),
        );
        let (_, toast, _) = state.toast.as_ref().expect("toast set");
        assert!(toast.contains("[REDACTED_CLAIM_CODE]"));
        assert!(toast.contains("[REDACTED_INVITE_TOKEN]"));
        assert!(!toast.contains("PIG-9K4M-7Q2W"));
        assert!(!toast.contains("hoginv_toast1"));
    }
}
