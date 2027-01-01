//! Normal-mode keymap handler, bracketed paste guard, allowlisted clipboard resolver, and
//! panel action triggers for `hogman vt100`.

use std::collections::BTreeSet;
#[cfg(any(windows, test))]
use std::time::Duration;
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};
use hogman_dag::names::ShareLabel;
use hogman_dag::pobox::DoorKind;
use hogman_dag::{
    Ed25519PublicKey, HostShareKind, MAX_ADDITIONAL_REVOKE_DEVICES, normalize_member_handle,
};

use crate::daemon::AdminPenView;

use super::super::commands::check_pen_mutable;
use super::super::osc8::build_validated_share_https_url;
use super::super::render::format_stream_connect_cmd;
use super::super::sanitize::sanitize_single_line;
use super::super::state::{
    ComposeField, ComposeMode, DoorPanelRow, DoorTtlPreset, FocusPanel, KickMemberDeviceSummary,
    LogLevel, MemberPanelRow, ModalInput, ModalState, NewShareField, PendingRequestItem, RightTab,
    TuiState,
};
use super::KeyAction;
use super::modals::handle_modal_key_event;
#[cfg(any(windows, test))]
use super::modals::reject_confirmation_rapid_burst;

#[cfg(any(windows, test))]
pub(crate) const RAPID_BURST_KEY_GAP: Duration = Duration::from_millis(20);
#[cfg(any(windows, test))]
pub(crate) const RAPID_BURST_ENTER_GAP: Duration = Duration::from_millis(35);
#[cfg(any(windows, test))]
pub(crate) const RAPID_BURST_COOLDOWN: Duration = Duration::from_millis(150);
#[cfg(any(windows, test))]
const RAPID_BURST_MIN_GAPS: u32 = 2;

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RapidBurstDecision {
    Allowed,
    BlockedFirst,
    BlockedRepeat,
}

/// Rapid-burst keystroke detector defending `N3` confirmation modals on Windows consoles.
#[cfg(any(windows, test))]
#[derive(Debug, Default)]
pub(crate) struct RapidBurstPasteGuard {
    last_key_at: Option<Instant>,
    rapid_streak: u32,
    suppress_until: Option<Instant>,
}

#[cfg(any(windows, test))]
impl RapidBurstPasteGuard {
    fn record_non_confirmation_key(&mut self, now: Instant) {
        self.suppress_until = self
            .suppress_until
            .filter(|&until| now < until)
            .map(|_| now + RAPID_BURST_COOLDOWN);
        if self
            .last_key_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < RAPID_BURST_KEY_GAP)
        {
            self.rapid_streak = self.rapid_streak.saturating_add(1);
        } else {
            self.rapid_streak = 0;
        }
        self.last_key_at = Some(now);
    }

    fn clear_burst_on_escape(&mut self, now: Instant) {
        self.suppress_until = None;
        self.rapid_streak = 0;
        self.last_key_at = Some(now);
    }

    fn check_confirmation_key(&mut self, code: KeyCode, now: Instant) -> RapidBurstDecision {
        if self.suppress_until.is_some_and(|until| now < until) {
            self.suppress_until = Some(now + RAPID_BURST_COOLDOWN);
            self.last_key_at = Some(now);
            return RapidBurstDecision::BlockedRepeat;
        }
        self.suppress_until = None;

        let dt = self.last_key_at.map(|prev| now.saturating_duration_since(prev));
        self.last_key_at = Some(now);

        if code == KeyCode::Enter && dt.is_some_and(|d| d < RAPID_BURST_ENTER_GAP) {
            self.rapid_streak = self.rapid_streak.saturating_add(1);
            self.suppress_until = Some(now + RAPID_BURST_COOLDOWN);
            return RapidBurstDecision::BlockedFirst;
        }
        if dt.is_some_and(|d| d < RAPID_BURST_KEY_GAP) {
            self.rapid_streak = self.rapid_streak.saturating_add(1);
            if self.rapid_streak >= RAPID_BURST_MIN_GAPS {
                self.suppress_until = Some(now + RAPID_BURST_COOLDOWN);
                return RapidBurstDecision::BlockedFirst;
            }
        } else {
            self.rapid_streak = 0;
        }
        RapidBurstDecision::Allowed
    }
}

#[cfg(any(windows, test))]
pub(crate) fn handle_key_event_with_burst_guard_at(
    state: &mut TuiState,
    guard: &mut RapidBurstPasteGuard,
    code: KeyCode,
    modifiers: KeyModifiers,
    kind: KeyEventKind,
    now: Instant,
) -> KeyAction {
    if kind == KeyEventKind::Release {
        return KeyAction::None;
    }
    if modifiers.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c' | 'C')) {
        state.should_quit = true;
        return KeyAction::Quit;
    }

    let in_confirmation = state.modal.as_ref().is_some_and(ModalState::is_confirmation);
    if kind == KeyEventKind::Repeat && (code == KeyCode::Enter || in_confirmation) {
        return KeyAction::None;
    }
    if in_confirmation {
        if code == KeyCode::Esc {
            guard.clear_burst_on_escape(now);
            return handle_key_event_at(state, code, modifiers, kind, now);
        }
        match guard.check_confirmation_key(code, now) {
            RapidBurstDecision::Allowed => {}
            RapidBurstDecision::BlockedFirst => {
                reject_confirmation_rapid_burst(state);
                return KeyAction::None;
            }
            RapidBurstDecision::BlockedRepeat => return KeyAction::None,
        }
    } else {
        guard.record_non_confirmation_key(now);
    }
    handle_key_event_at(state, code, modifiers, kind, now)
}

/// Handles a bracketed paste event fail-closed (`N3`) across all plain and masked modals.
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
        Ok(()) => modal.set_error(None),
        Err(err) => {
            modal.set_error(Some(err.clone()));
            state.push_log(LogLevel::Warn, err);
        }
    }
}

/// Resolves the strictly allowlisted clipboard copy payload for the `y` hotkey.
pub(crate) fn resolve_copy_payload(state: &TuiState) -> Result<(String, String), String> {
    if let Some(ModalState::OpenDoorLive { ref pen_slug }) = state.modal {
        let door = state
            .active_door
            .as_ref()
            .filter(|d| d.pen_slug == *pen_slug)
            .ok_or_else(|| {
                format!(
                    "No active live door key in memory for '{}'.",
                    sanitize_single_line(pen_slug)
                )
            })?;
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
        FocusPanel::Members => match state.selected_member_row() {
            Ok(Some(MemberPanelRow::Member(group))) => {
                let handle = format!("@{}", group.handle);
                Ok((handle.clone(), format!("handle {}", sanitize_single_line(&handle))))
            }
            Ok(Some(MemberPanelRow::Device(dev))) => Ok((
                dev.fingerprint.clone(),
                format!("Key ID {}", sanitize_single_line(&dev.fingerprint)),
            )),
            Ok(None) => Err("No member or device selected.".to_owned()),
            Err(_) => Err("Selection changed after refresh — move with j/k first.".to_owned()),
        },
        FocusPanel::Shares => match state.selected_share() {
            Ok(Some(share)) => match share.kind {
                HostShareKind::Stream => {
                    let cmd = format_stream_connect_cmd(pen, share);
                    Ok((cmd.clone(), format!("'{}'", sanitize_single_line(&cmd))))
                }
                HostShareKind::Web | HostShareKind::Folder => {
                    let url = build_validated_share_https_url(&share.fqdn).ok_or_else(|| {
                        "Share FQDN failed strict HTTPS validation — copy refused.".to_owned()
                    })?;
                    Ok((url.clone(), url))
                }
            },
            Ok(None) => Err("No share selected.".to_owned()),
            Err(_) => Err("Selection changed after refresh — move with j/k first.".to_owned()),
        },
        FocusPanel::DoorsRequests => match state.selected_door_row() {
            Ok(Some(DoorPanelRow::LiveDoor(d))) => Ok((
                d.door_code,
                "hgd1. door key (clear clipboard after use; SAS still protects join)".to_owned(),
            )),
            Ok(Some(DoorPanelRow::PersistedDoor(_))) => Err(
                "Shell-opened door key is not attached yet — press o or Enter to attach & copy."
                    .to_owned(),
            ),
            Ok(Some(DoorPanelRow::NoDoor)) | Ok(None) => {
                Err("No open door or request to copy — press o to open a door.".to_owned())
            }
            Ok(Some(DoorPanelRow::Request(req))) => {
                let fp = req.fingerprint().to_owned();
                Ok((fp.clone(), format!("request Key ID {}", sanitize_single_line(&fp))))
            }
            Err(_) => Err("Selection changed after refresh — move with j/k first.".to_owned()),
        },
    }
}

/// Resolves and strictly validates the `https://<fqdn>` share URL for the uppercase `O` hotkey.
pub(crate) fn resolve_open_share_url(state: &TuiState) -> Result<(String, String), String> {
    let Some(pen) = state.active_pen_view() else {
        return Err("No active pen selected.".to_owned());
    };
    if pen.status != "active" {
        return Err(format!(
            "Cannot open share while pen '{}' is {} (must be active).",
            sanitize_single_line(&pen.pen_slug),
            sanitize_single_line(&pen.status),
        ));
    }
    let share = match state.selected_share() {
        Ok(Some(s)) => s,
        Ok(None) => return Err("No share selected.".to_owned()),
        Err(_) => return Err("Selection changed after refresh — move with j/k first.".to_owned()),
    };
    if share.kind == HostShareKind::Stream {
        return Err(
            "Listeners use hogman connect, not a browser — press y to copy the connect command."
                .to_owned(),
        );
    }
    match ShareLabel::parse_fqdn(&share.fqdn, &pen.pen_apex) {
        Ok(label) if label.pen() == pen.pen_slug => {}
        _ => return Err("Share FQDN does not match this active pen — browser open refused.".to_owned()),
    }
    let url = build_validated_share_https_url(&share.fqdn).ok_or_else(|| {
        "Share FQDN failed strict HTTPS validation — browser open refused.".to_owned()
    })?;
    Ok((url, share.share_slug.clone()))
}

fn reject_if_busy(state: &mut TuiState, now: Instant) -> bool {
    if state.busy_status.is_some() || state.in_flight_commit.is_some() {
        state.set_toast(LogLevel::Warn, "Operation in progress — wait for it to finish.", now);
        true
    } else {
        false
    }
}

fn require_mutable_active_pen(state: &mut TuiState, now: Instant) -> Option<AdminPenView> {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return None;
    };
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return None;
    }
    Some(pen)
}

pub(crate) fn handle_key_event_at(
    state: &mut TuiState,
    code: KeyCode,
    modifiers: KeyModifiers,
    kind: KeyEventKind,
    now: Instant,
) -> KeyAction {
    if kind == KeyEventKind::Release {
        return KeyAction::None;
    }
    if modifiers.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c' | 'C')) {
        state.should_quit = true;
        return KeyAction::Quit;
    }
    if kind == KeyEventKind::Repeat
        && (code == KeyCode::Enter
            || state.modal.as_ref().is_some_and(ModalState::is_confirmation))
    {
        return KeyAction::None;
    }
    if state.modal.is_some() {
        return handle_modal_key_event(state, code, modifiers, now);
    }

    let no_ctrl = !modifiers.contains(KeyModifiers::CONTROL);
    let no_mod = no_ctrl && !modifiers.contains(KeyModifiers::ALT);
    if modifiers.contains(KeyModifiers::CONTROL) {
        match code {
            KeyCode::Char('u' | 'U') => {
                state.scroll_right_up(10);
                return KeyAction::None;
            }
            KeyCode::Char('d' | 'D') => {
                state.scroll_right_down(10);
                return KeyAction::None;
            }
            _ => {}
        }
    }

    match code {
        KeyCode::PageUp => state.scroll_right_up(10),
        KeyCode::PageDown => state.scroll_right_down(10),
        KeyCode::Char('K') if no_ctrl => state.scroll_right_up(3),
        KeyCode::Char('J') if no_ctrl => state.scroll_right_down(3),
        KeyCode::Char('[') | KeyCode::Left if no_mod => state.set_right_tab(state.right_tab.prev()),
        KeyCode::Char(']') | KeyCode::Right if no_mod => state.set_right_tab(state.right_tab.next()),
        KeyCode::Char('?') if no_ctrl => state.open_modal_at(ModalState::Help, now),
        KeyCode::Char('q') if no_ctrl => {
            state.should_quit = true;
            return KeyAction::Quit;
        }
        KeyCode::Char(d @ '1'..='4') if no_mod => {
            if let Some(panel) = FocusPanel::from_digit(d as u8 - b'0') {
                return set_focus_panel(state, panel);
            }
        }
        KeyCode::Tab => return set_focus_panel(state, state.focus.next()),
        KeyCode::BackTab => return set_focus_panel(state, state.focus.prev()),
        KeyCode::Char('j') | KeyCode::Down if no_ctrl => {
            return move_focused_selection(state, ListMove::Next);
        }
        KeyCode::Char('k') | KeyCode::Up if no_ctrl => {
            return move_focused_selection(state, ListMove::Prev);
        }
        KeyCode::Char('g') | KeyCode::Home if no_ctrl => {
            return move_focused_selection(state, ListMove::Home);
        }
        KeyCode::Char('G') | KeyCode::End if no_ctrl => {
            return move_focused_selection(state, ListMove::End);
        }
        KeyCode::Char('y') if no_ctrl => match resolve_copy_payload(state) {
            Ok((payload, label)) => return KeyAction::CopyToClipboard { payload, label },
            Err(msg) => state.set_toast(LogLevel::Warn, msg, now),
        },
        KeyCode::Char('O') if no_ctrl => {
            if state.focus != FocusPanel::Shares {
                state.set_toast(
                    LogLevel::Info,
                    "Select a web/folder share in [3] Shares and press O to open in browser.",
                    now,
                );
            } else {
                match resolve_open_share_url(state) {
                    Ok((url, share_slug)) => {
                        return KeyAction::OpenShareInBrowser { url, share_slug };
                    }
                    Err(msg) => state.set_toast(LogLevel::Warn, msg, now),
                }
            }
        }
        KeyCode::Char('o') if no_ctrl && !reject_if_busy(state, now) => {
            return trigger_open_door(state, now);
        }
        KeyCode::Char('c') if no_ctrl && !reject_if_busy(state, now) => {
            return trigger_close_door(state, now);
        }
        KeyCode::Char('a') if no_ctrl && !reject_if_busy(state, now) => {
            trigger_approve_request(state, now);
        }
        KeyCode::Char('x' | 'd') if no_ctrl && !reject_if_busy(state, now) => match state.focus {
            FocusPanel::Members => trigger_kick_device(state, now),
            FocusPanel::Shares => trigger_remove_share(state, now),
            _ => state.set_toast(
                LogLevel::Info,
                "Select a device in [2] to kick or a local share in [3] to remove.",
                now,
            ),
        },
        KeyCode::Char('n') if no_ctrl && !reject_if_busy(state, now) => trigger_new_share(state, now),
        KeyCode::Char('m') if no_ctrl && !reject_if_busy(state, now) => {
            trigger_compose(state, ComposeMode::Direct, now)
        }
        KeyCode::Char('s') if no_ctrl && !reject_if_busy(state, now) => {
            trigger_compose(state, ComposeMode::Shout, now)
        }
        KeyCode::Char('r') if no_ctrl && !reject_if_busy(state, now) => {
            match state.active_pen.clone() {
                Some(pen_slug) => return KeyAction::SyncPen { pen_slug },
                None => state.set_toast(LogLevel::Warn, "No active pen selected to sync.", now),
            }
        }
        KeyCode::Char('D') if no_ctrl && !reject_if_busy(state, now) => {
            state.set_right_tab(RightTab::Activity);
            return KeyAction::RunDoctor;
        }
        KeyCode::Char('U') if no_ctrl && !reject_if_busy(state, now) => {
            trigger_unlock_owner_vault(state, now);
        }
        KeyCode::Char('L') if no_ctrl && !reject_if_busy(state, now) => {
            return KeyAction::LockOwnerVaults;
        }
        KeyCode::Char(' ') if no_ctrl && state.focus == FocusPanel::Members => {
            match state.selected_member_row() {
                Ok(Some(MemberPanelRow::Member(group))) => {
                    state.toggle_member_expanded(&group.handle);
                    state.reset_details_scroll();
                }
                Ok(Some(MemberPanelRow::Device(dev))) => {
                    state.collapse_member_and_select(&dev.handle);
                }
                Ok(None) => {}
                Err(_) => state.set_toast(
                    LogLevel::Warn,
                    "Selection changed after refresh — move with j/k first.",
                    now,
                ),
            }
        }
        KeyCode::Enter => match state.focus {
            FocusPanel::Pens => return set_focus_panel(state, FocusPanel::Members),
            FocusPanel::DoorsRequests => {
                if reject_if_busy(state, now) {
                    return KeyAction::None;
                }
                match state.selected_door_row() {
                    Ok(Some(DoorPanelRow::Request(_))) => trigger_approve_request(state, now),
                    Ok(Some(_)) => return trigger_open_door(state, now),
                    Ok(None) => {}
                    Err(_) => state.set_toast(
                        LogLevel::Warn,
                        "Selection changed after refresh — try again.",
                        now,
                    ),
                }
            }
            FocusPanel::Members => match state.selected_member_row() {
                Ok(Some(MemberPanelRow::Member(group))) => {
                    state.toggle_member_expanded(&group.handle);
                    state.reset_details_scroll();
                }
                Ok(Some(MemberPanelRow::Device(_))) => state.set_right_tab(RightTab::Details),
                Ok(None) => {}
                Err(_) => state.set_toast(
                    LogLevel::Warn,
                    "Selection changed after refresh — move with j/k first.",
                    now,
                ),
            },
            FocusPanel::Shares => state.set_right_tab(RightTab::Details),
        },
        _ => {}
    }
    KeyAction::None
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
    state.reset_details_scroll();
    if panel == FocusPanel::DoorsRequests
        && let Some(pen_slug) = state.active_pen.clone()
    {
        return KeyAction::RefreshApprovals {
            pen_slug,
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
    state.reset_details_scroll();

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

fn trigger_unlock_owner_vault(state: &mut TuiState, now: Instant) {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return;
    };
    if !pen.owner_vault_sealed {
        state.set_toast(
            LogLevel::Info,
            "Active pen's owner key is not password-sealed (use `hogman pen lock` to enable).",
            now,
        );
        return;
    }
    if state.is_pen_vault_unlocked(&pen.group_id_hex) {
        state.set_toast(
            LogLevel::Info,
            format!(
                "Owner vault for '{}' is already unlocked (press L to lock).",
                sanitize_single_line(&pen.pen_slug)
            ),
            now,
        );
        return;
    }
    state.open_modal_at(
        ModalState::UnlockOwnerVault {
            pen_slug: pen.pen_slug,
            group_id_hex: pen.group_id_hex,
            input: ModalInput::masked(),
            error: None,
            has_pending_action: false,
        },
        now,
    );
}

pub(super) fn open_door_config_for_pen(state: &mut TuiState, pen_slug: &str, now: Instant) {
    let Some(pen) = state
        .snapshot
        .dashboard
        .pens
        .iter()
        .find(|p| p.pen_slug == pen_slug)
        .cloned()
    else {
        state.set_toast(
            LogLevel::Warn,
            format!("Pen '{}' is no longer available.", sanitize_single_line(pen_slug)),
            now,
        );
        return;
    };
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
    state.open_modal_at(
        ModalState::OpenDoorConfig {
            pen_slug: pen.pen_slug,
            local_is_owner: pen.local_is_owner,
            door_kind: if pen.local_is_owner {
                DoorKind::JoinPen
            } else {
                DoorKind::AddOwnDevice
            },
            ttl_preset: DoorTtlPreset::OneHour,
            error: None,
        },
        now,
    );
}

fn trigger_open_door(state: &mut TuiState, now: Instant) -> KeyAction {
    let Some(pen) = state.active_pen_view().cloned() else {
        state.set_toast(LogLevel::Warn, "No active pen selected.", now);
        return KeyAction::None;
    };
    if state.active_door.as_ref().is_some_and(|d| d.pen_slug == pen.pen_slug) {
        state.open_modal_at(ModalState::OpenDoorLive { pen_slug: pen.pen_slug }, now);
        return KeyAction::None;
    }
    if let Err(msg) = check_pen_mutable(&pen) {
        state.push_log(LogLevel::Warn, &msg);
        state.set_toast(LogLevel::Warn, msg, now);
        return KeyAction::None;
    }
    if let Some(persisted) = state.snapshot.open_doors_by_pen.get(&pen.pen_slug).cloned() {
        return KeyAction::AttachDoor {
            pen_slug: pen.pen_slug,
            door_id_hex: persisted.door_id_hex,
            expires_at_unix: persisted.expires_at_unix,
        };
    }
    open_door_config_for_pen(state, &pen.pen_slug, now);
    KeyAction::None
}

pub(super) fn trigger_close_door_for_pen(
    state: &mut TuiState,
    pen_slug: &str,
    now: Instant,
) -> KeyAction {
    if !state.pen_has_open_door(pen_slug) {
        state.set_toast(
            LogLevel::Info,
            format!("No open PO Box door on '{}'.", sanitize_single_line(pen_slug)),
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
                .get(pen_slug)
                .map(|d| d.door_id_hex.clone())
        });
    KeyAction::CloseDoor {
        pen_slug: Some(pen_slug.to_owned()),
        door_id,
        reopen_after: false,
    }
}

fn trigger_close_door(state: &mut TuiState, now: Instant) -> KeyAction {
    match state.active_pen.clone() {
        Some(pen_slug) => trigger_close_door_for_pen(state, &pen_slug, now),
        None => {
            state.set_toast(LogLevel::Warn, "No active pen selected.", now);
            KeyAction::None
        }
    }
}

fn trigger_approve_request(state: &mut TuiState, now: Instant) {
    let Some(pen) = require_mutable_active_pen(state, now) else {
        return;
    };
    let selected_req = if state.focus == FocusPanel::DoorsRequests {
        match state.selected_door_row() {
            Ok(Some(DoorPanelRow::Request(req))) => Some(req),
            Ok(Some(_)) => state.pending_requests_for_pen(&pen.pen_slug).into_iter().next(),
            Ok(None) => None,
            Err(_) => {
                state.set_toast(LogLevel::Warn, "Selection changed after refresh — try again.", now);
                return;
            }
        }
    } else {
        state.focus = FocusPanel::DoorsRequests;
        state.pending_requests_for_pen(&pen.pen_slug).into_iter().next()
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
            pending_restore_member_id,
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
            client_only: false,
            sas_code,
            is_owner_handle_collision,
            pending_restore_member_id,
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
            client_only: false,
            sas_code,
            is_owner_handle_collision: false,
            pending_restore_member_id: None,
            from_live_door,
            input: ModalInput::default(),
            error: None,
        },
        PendingRequestItem::AddOwnBackfill {
            door_id_hex,
            knock_id,
            handle,
            device_name,
            fingerprint,
            sas_code,
        } => ModalState::ApproveOwnDeviceBackfill {
            pen_slug: pen.pen_slug,
            door_id_hex,
            knock_id,
            handle,
            device_name,
            fingerprint,
            sas_code,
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
            client_only: false,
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
            pending_restore_member_id,
        } => ModalState::ApproveBackfill {
            pen_slug: pen.pen_slug,
            door_id_hex,
            knock_id,
            handle,
            device_name,
            fingerprint,
            is_owner_handle_collision,
            pending_restore_member_id,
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
    let dev = match state.selected_member_row() {
        Ok(Some(MemberPanelRow::Device(d))) => d,
        Ok(Some(MemberPanelRow::Member(group))) => {
            if group.is_owner_handle || group.has_this_device {
                let msg =
                    "Cannot kick owner handle as a whole — expand and select a specific secondary device";
                state.push_log(LogLevel::Warn, msg);
                state.set_toast(LogLevel::Warn, msg, now);
                return;
            }
            if group.devices.is_empty() {
                state.set_toast(LogLevel::Info, "Selected member has no active devices.", now);
                return;
            }
            let Ok(norm_handle) = normalize_member_handle(&group.handle) else {
                let msg = "Cannot whole-kick member without a verified directory handle — expand and select a specific device.";
                state.push_log(LogLevel::Warn, msg);
                state.set_toast(LogLevel::Warn, msg, now);
                return;
            };
            const MAX_ATOMIC_KICK_DEVICES: usize = MAX_ADDITIONAL_REVOKE_DEVICES + 1;
            if group.devices.len() > MAX_ATOMIC_KICK_DEVICES {
                let msg = format!(
                    "@{} has {} active devices (max {MAX_ATOMIC_KICK_DEVICES} per atomic kick) — expand and kick devices in batches.",
                    sanitize_single_line(&norm_handle),
                    group.devices.len(),
                );
                state.push_log(LogLevel::Warn, &msg);
                state.set_toast(LogLevel::Warn, msg, now);
                return;
            }
            let mut devices = Vec::with_capacity(group.devices.len());
            let mut expected_pks = BTreeSet::new();
            for d in &group.devices {
                let Ok(pk) = Ed25519PublicKey::from_hex(d.device_pubkey_hex.trim()) else {
                    let msg = format!(
                        "Cannot kick @{}: invalid cached device key for '{}'; refresh and retry.",
                        sanitize_single_line(&norm_handle),
                        sanitize_single_line(&d.device_name),
                    );
                    state.push_log(LogLevel::Error, &msg);
                    state.set_toast(LogLevel::Error, msg, now);
                    return;
                };
                expected_pks.insert(pk);
                devices.push(KickMemberDeviceSummary {
                    device_name: d.device_name.clone(),
                    device_pubkey_hex: d.device_pubkey_hex.clone(),
                    fingerprint: d.fingerprint.clone(),
                    is_host: d.is_host,
                });
            }
            let require_exact_kick = group.host_count > 0 || devices.iter().any(|d| d.is_host);
            state.open_modal_at(
                ModalState::KickMember {
                    pen_slug: pen.pen_slug,
                    handle: norm_handle,
                    devices,
                    expected_pks,
                    require_exact_kick,
                    input: ModalInput::default(),
                    error: None,
                },
                now,
            );
            return;
        }
        Ok(None) => {
            state.set_toast(LogLevel::Info, "No member or device selected.", now);
            return;
        }
        Err(_) => {
            state.set_toast(LogLevel::Warn, "Selection changed after refresh — try again.", now);
            return;
        }
    };
    if dev.is_this_device {
        let msg = "Cannot kick this active owner device — use hogman pen recover";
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
    let Some(pen) = require_mutable_active_pen(state, now) else {
        return;
    };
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
            error: None,
        },
        now,
    );
}

fn trigger_remove_share(state: &mut TuiState, now: Instant) {
    let Some(pen) = require_mutable_active_pen(state, now) else {
        return;
    };
    let share = match state.selected_share() {
        Ok(Some(s)) => s.clone(),
        Ok(None) => {
            state.set_toast(LogLevel::Info, "No share selected.", now);
            return;
        }
        Err(_) => {
            state.set_toast(LogLevel::Warn, "Selection changed after refresh — try again.", now);
            return;
        }
    };
    if share.kind == HostShareKind::Stream {
        let safe_slug = sanitize_single_line(&share.share_slug);
        let safe_pen = sanitize_single_line(&pen.pen_slug);
        let msg = if share.hosted_by_this_device {
            format!(
                "Listener '{safe_slug}' — run `hogman listen remove {safe_slug} --pen {safe_pen}` (or manage via hogman.toml + `hogman apply --prune`).",
            )
        } else {
            format!(
                "Listener '{safe_slug}' is hosted on {} — remove it on that host via `hogman listen remove {safe_slug} --pen {safe_pen}` (or hogman.toml + `hogman apply --prune`).",
                sanitize_single_line(&share.host_device_name),
            )
        };
        state.set_toast(LogLevel::Warn, msg, now);
        return;
    }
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
    let Some(pen) = require_mutable_active_pen(state, now) else {
        return;
    };
    let mut prefill_recipient = String::new();
    if state.focus == FocusPanel::Members {
        match state.selected_member_row() {
            Ok(Some(MemberPanelRow::Member(group))) if !group.has_this_device => {
                prefill_recipient = group.handle;
            }
            Ok(Some(MemberPanelRow::Device(dev))) if !dev.is_this_device => {
                prefill_recipient = dev.handle;
            }
            _ => {}
        }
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
