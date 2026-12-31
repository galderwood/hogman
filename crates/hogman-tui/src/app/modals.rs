//! Modal key handling, fail-closed lifecycle TOCTOU re-checks, and confirmation submission for
//! `hogman vt100`.

use std::time::Instant;

use crossterm::event::{KeyCode, KeyModifiers};
use hogman_dag::names::ShareLabel;
use hogman_dag::pobox::{DoorKind, POBOX_DEFAULT_MAX_DROPS};

use super::super::commands::{ModalConfirmDecision, check_pen_mutable, evaluate_modal_confirmation};
use super::super::sanitize::sanitize_single_line;
use super::super::state::{
    ComposeField, ComposeMode, LogLevel, ModalInput, ModalInputInsert, ModalState, TuiState,
};
use super::keys::{resolve_copy_payload, trigger_close_door_for_pen};
use super::{DoorKnockDecision, KeyAction};

/// Clears the active confirmation modal input and records a single fail-closed `N3` warning
/// when a Windows rapid-burst paste is detected.
#[cfg(any(windows, test))]
pub(super) fn reject_confirmation_rapid_burst(state: &mut TuiState) {
    const MSG: &str = "Paste disabled during confirmation prompts — type your answer manually.";
    if let Some(ref mut modal) = state.modal
        && modal.is_confirmation()
    {
        if let Some(input) = modal.active_input_mut() {
            input.clear();
        }
        modal.set_error(Some(MSG.to_owned()));
        state.push_log(LogLevel::Warn, MSG);
    }
}

/// Re-checks fail-closed pen mutability at submission time so a pen transitioning to
/// `pending_delete` / `frozen` / `quarantined` / `pending` (or disappearing) while a modal is
/// already open can never execute a mutation.
fn check_modal_pen_mutable(state: &mut TuiState, pen_slug: &str, now: Instant) -> bool {
    let err_msg = match state
        .snapshot
        .dashboard
        .pens
        .iter()
        .find(|p| p.pen_slug == pen_slug)
    {
        Some(view) => match check_pen_mutable(view) {
            Ok(()) => return true,
            Err(msg) => msg,
        },
        None => format!(
            "Pen '{}' is no longer present in local state — mutation canceled.",
            sanitize_single_line(pen_slug)
        ),
    };
    state.close_modal();
    state.push_log(LogLevel::Warn, &err_msg);
    state.set_toast(LogLevel::Warn, err_msg, now);
    false
}

pub(super) fn handle_modal_key_event(
    state: &mut TuiState,
    code: KeyCode,
    modifiers: KeyModifiers,
    now: Instant,
) -> KeyAction {
    if code == KeyCode::Esc {
        state.close_modal();
        return KeyAction::None;
    }

    // Non-text-input modals.
    match state.modal.as_mut() {
        Some(ModalState::Help) => {
            if code == KeyCode::Char('?') {
                state.close_modal();
            }
            return KeyAction::None;
        }
        Some(ModalState::OpenDoorLive { pen_slug }) => {
            let target_pen = pen_slug.clone();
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
                    trigger_close_door_for_pen(state, &target_pen, now)
                }
                _ => KeyAction::None,
            };
        }
        Some(ModalState::OpenDoorAlreadyExists {
            pen_slug,
            door_id_hex,
            ..
        }) => {
            if code == KeyCode::Char('c') && !modifiers.contains(KeyModifiers::CONTROL) {
                let (pen, did) = (pen_slug.clone(), door_id_hex.clone());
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
            local_is_owner,
            door_kind,
            ttl_preset,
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
                KeyCode::Up | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab | KeyCode::Char(' ')
                    if *local_is_owner =>
                {
                    *door_kind = match *door_kind {
                        DoorKind::JoinPen => DoorKind::AddOwnDevice,
                        DoorKind::AddOwnDevice => DoorKind::JoinPen,
                    };
                    *error = None;
                }
                KeyCode::Enter => {
                    let pen = pen_slug.clone();
                    let ttl_secs = ttl_preset.secs();
                    let own_device = *door_kind == DoorKind::AddOwnDevice;
                    let max_drops = if own_device { 1 } else { POBOX_DEFAULT_MAX_DROPS };
                    if !check_modal_pen_mutable(state, &pen, now) {
                        return KeyAction::None;
                    }
                    state.close_modal();
                    return KeyAction::OpenDoor {
                        pen_slug: pen,
                        ttl_secs,
                        max_drops,
                        own_device,
                    };
                }
                _ => {}
            }
            return KeyAction::None;
        }
        _ => {}
    }

    // Modal-specific field navigation and mode toggles.
    match state.modal.as_mut() {
        Some(ModalState::ApproveKnock {
            client_only,
            is_owner_handle_collision,
            error,
            ..
        }) if matches!(code, KeyCode::Tab | KeyCode::BackTab) => {
            if !*is_owner_handle_collision {
                *client_only = !*client_only;
                *error = None;
            }
            return KeyAction::None;
        }
        Some(ModalState::ApproveOwnerDeviceAdd {
            client_only, error, ..
        }) if matches!(code, KeyCode::Tab | KeyCode::BackTab) => {
            *client_only = !*client_only;
            *error = None;
            return KeyAction::None;
        }
        Some(ModalState::NewShare { active_field, .. })
            if matches!(
                code,
                KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down
            ) =>
        {
            *active_field = active_field.toggle();
            return KeyAction::None;
        }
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
                && matches!(code, KeyCode::Char('t' | 'T'))
            {
                *mode = match *mode {
                    ComposeMode::Direct => ComposeMode::Shout,
                    ComposeMode::Shout => ComposeMode::Direct,
                };
                *active_field = match *mode {
                    ComposeMode::Direct if recipient.as_str().trim().is_empty() => {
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
                && matches!(code, KeyCode::Char('p' | 'P'))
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

    if code == KeyCode::Enter {
        return submit_active_modal(state, now);
    }

    // Unified single-line UTF-8 editing for both plain and masked `ModalInput`.
    let mut cap_warn_msg: Option<String> = None;
    if let Some(ref mut modal) = state.modal
        && let Some(input) = modal.active_input_mut()
    {
        let ctrl_only =
            modifiers.contains(KeyModifiers::CONTROL) && !modifiers.contains(KeyModifiers::ALT);
        let alt_only =
            modifiers.contains(KeyModifiers::ALT) && !modifiers.contains(KeyModifiers::CONTROL);
        let masked = input.is_masked();
        let max_bytes = input.max_bytes();
        match code {
            KeyCode::Char('u' | 'U') if masked && ctrl_only => {
                input.clear();
                modal.set_error(None);
            }
            // Masked inputs ignore mid-buffer navigation so typing stays predictably at EOF.
            KeyCode::Left if !masked => input.move_left(),
            KeyCode::Right if !masked => input.move_right(),
            KeyCode::Home if !masked => input.move_home(),
            KeyCode::End if !masked => input.move_end(),
            KeyCode::Delete if !masked => {
                input.delete_char();
                modal.set_error(None);
            }
            KeyCode::Backspace => {
                input.backspace();
                modal.set_error(None);
            }
            KeyCode::Char(ch) if !ctrl_only && !alt_only && (!masked || !ch.is_control()) => {
                match input.insert_char(ch) {
                    ModalInputInsert::Inserted => modal.set_error(None),
                    ModalInputInsert::SaturatedFirst => {
                        let kind = if masked { "Password" } else { "Input" };
                        let msg = format!("{kind} limit reached ({max_bytes} bytes).");
                        modal.set_error(Some(msg.clone()));
                        cap_warn_msg = Some(msg);
                    }
                    ModalInputInsert::SaturatedRepeat => {}
                }
            }
            _ => {}
        }
    }
    if let Some(msg) = cap_warn_msg {
        state.push_log(LogLevel::Warn, msg);
    }
    KeyAction::None
}

fn decline_door_knock_action(
    pen_slug: String,
    door_id_hex: String,
    knock_id: String,
    from_live_door: bool,
) -> KeyAction {
    if from_live_door {
        KeyAction::ResolveLiveKnock {
            pen_slug,
            door_id_hex: door_id_hex.clone(),
            decision: DoorKnockDecision::Decline {
                door_id_hex,
                knock_id,
            },
        }
    } else {
        KeyAction::DeclineDoorDrop {
            pen_slug,
            door_id_hex,
            knock_id,
        }
    }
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

    // Re-check pen mutability right before executing any modal mutation (closes lifecycle TOCTOU).
    let target_pen_slug = match &modal_snapshot {
        ModalState::ApproveKnock { pen_slug, .. }
        | ModalState::ApproveEscalation { pen_slug, .. }
        | ModalState::ApproveOwnerDeviceAdd { pen_slug, .. }
        | ModalState::ApproveBackfill { pen_slug, .. }
        | ModalState::ApproveOwnDeviceBackfill { pen_slug, .. }
        | ModalState::KickDevice { pen_slug, .. }
        | ModalState::KickMember { pen_slug, .. }
        | ModalState::NewShare { pen_slug, .. }
        | ModalState::RemoveShare { pen_slug, .. }
        | ModalState::ComposeMessage { pen_slug, .. } => Some(pen_slug.as_str()),
        ModalState::OpenDoorConfig { .. }
        | ModalState::OpenDoorAlreadyExists { .. }
        | ModalState::OpenDoorLive { .. }
        | ModalState::UnlockOwnerVault { .. }
        | ModalState::Help => None,
    };
    if let Some(pen_slug) = target_pen_slug
        && !check_modal_pen_mutable(state, pen_slug, now)
    {
        return KeyAction::None;
    }

    // Evaluate confirmation modals once and handle `Invalid` uniformly across all 8 variants.
    let confirmed = match &modal_snapshot {
        ModalState::ApproveKnock { input, .. }
        | ModalState::ApproveEscalation { input, .. }
        | ModalState::ApproveOwnerDeviceAdd { input, .. }
        | ModalState::ApproveBackfill { input, .. }
        | ModalState::ApproveOwnDeviceBackfill { input, .. }
        | ModalState::KickDevice { input, .. }
        | ModalState::KickMember { input, .. }
        | ModalState::RemoveShare { input, .. } => {
            match evaluate_modal_confirmation(&modal_snapshot, input.as_str()) {
                ModalConfirmDecision::Confirmed => Some(true),
                ModalConfirmDecision::Declined => Some(false),
                ModalConfirmDecision::Invalid(err) => {
                    if let Some(ref mut m) = state.modal {
                        m.set_error(Some(err));
                    }
                    return KeyAction::None;
                }
            }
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
            client_only,
            is_owner_handle_collision,
            pending_restore_member_id,
            from_live_door,
            ..
        } => {
            if !confirmed.expect("confirmation modal") {
                state.close_modal();
                return decline_door_knock_action(pen_slug, door_id_hex, knock_id, from_live_door);
            }
            if door_kind == DoorKind::JoinPen
                && (is_owner_handle_collision || pending_restore_member_id.is_some())
            {
                let (required_token, restore_member_id, esc_client_only) =
                    if is_owner_handle_collision {
                        ("OWNER-HANDLE".to_owned(), None, false)
                    } else {
                        let req_h = hogman_dag::normalize_member_handle_for_write(&handle)
                            .unwrap_or_else(|_| handle.clone());
                        (req_h, pending_restore_member_id, client_only)
                    };
                state.open_modal_at(
                    ModalState::ApproveEscalation {
                        pen_slug,
                        door_id_hex,
                        knock_id,
                        handle,
                        device_name,
                        fingerprint,
                        client_only: esc_client_only,
                        required_token,
                        restore_member_id,
                        from_live_door,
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
                    door_id_hex: door_id_hex.clone(),
                    decision: DoorKnockDecision::Approve {
                        door_id_hex,
                        knock_id,
                        client_only,
                        confirm_owner_handle: false,
                        confirm_restore_handle: None,
                    },
                }
            } else if door_kind == DoorKind::JoinPen {
                KeyAction::CommitJoinApproval {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    client_only,
                    confirm_owner_handle: false,
                    confirm_restore_handle: None,
                }
            } else {
                KeyAction::CommitAddOwnForward {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    client_only,
                }
            }
        }
        ModalState::ApproveEscalation {
            pen_slug,
            door_id_hex,
            knock_id,
            client_only,
            required_token,
            restore_member_id,
            from_live_door,
            ..
        } => {
            state.close_modal();
            if !confirmed.expect("confirmation modal") {
                state.push_log(
                    LogLevel::Warn,
                    format!("Approval declined (required {required_token})."),
                );
                return decline_door_knock_action(pen_slug, door_id_hex, knock_id, from_live_door);
            }
            let (effective_client_only, confirm_owner_handle, confirm_restore_handle) =
                if restore_member_id.is_some() {
                    (client_only, false, Some(required_token))
                } else {
                    (false, required_token == "OWNER-HANDLE", None)
                };
            if from_live_door {
                KeyAction::ResolveLiveKnock {
                    pen_slug,
                    door_id_hex: door_id_hex.clone(),
                    decision: DoorKnockDecision::Approve {
                        door_id_hex,
                        knock_id,
                        client_only: effective_client_only,
                        confirm_owner_handle,
                        confirm_restore_handle,
                    },
                }
            } else {
                KeyAction::CommitJoinApproval {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    client_only: effective_client_only,
                    confirm_owner_handle,
                    confirm_restore_handle,
                }
            }
        }
        ModalState::ApproveOwnerDeviceAdd {
            pen_slug,
            msg_id_hex,
            client_only,
            ..
        } => {
            state.close_modal();
            if !confirmed.expect("confirmation modal") {
                state.push_log(LogLevel::Warn, "Owner device-add request skipped.");
                state.set_toast(LogLevel::Warn, "Skipped device-add request.", now);
                return KeyAction::None;
            }
            KeyAction::CommitOwnerDeviceAdd {
                pen_slug,
                msg_id_hex,
                client_only,
            }
        }
        ModalState::ApproveBackfill {
            pen_slug,
            door_id_hex,
            knock_id,
            handle,
            device_name,
            is_owner_handle_collision,
            pending_restore_member_id,
            ..
        } => {
            state.close_modal();
            if !confirmed.expect("confirmation modal") {
                state.push_log(LogLevel::Warn, "Directory backfill skipped.");
                state.set_toast(LogLevel::Warn, "Skipped directory backfill.", now);
                return KeyAction::None;
            }
            let confirm_restore_handle = pending_restore_member_id.map(|_| {
                hogman_dag::normalize_member_handle_for_write(&handle)
                    .unwrap_or_else(|_| handle.clone())
            });
            KeyAction::CommitJoinBackfill {
                pen_slug,
                door_id_hex,
                knock_id,
                handle,
                device_name,
                confirm_owner_handle: is_owner_handle_collision,
                confirm_restore_handle,
            }
        }
        ModalState::ApproveOwnDeviceBackfill {
            pen_slug,
            door_id_hex,
            knock_id,
            handle,
            device_name,
            input,
            ..
        } => {
            state.close_modal();
            if !confirmed.expect("confirmation modal") {
                state.push_log(LogLevel::Warn, "Own-device directory backfill skipped.");
                state.set_toast(LogLevel::Warn, "Skipped own-device directory backfill.", now);
                return KeyAction::None;
            }
            KeyAction::CommitOwnDeviceBackfill {
                pen_slug,
                door_id_hex,
                knock_id,
                handle,
                device_name,
                typed_sas: input.as_str().trim().to_owned(),
            }
        }
        ModalState::KickDevice {
            pen_slug,
            handle,
            device_name,
            device_pubkey_hex,
            ..
        } => {
            state.close_modal();
            if !confirmed.expect("confirmation modal") {
                state.push_log(LogLevel::Warn, "Kick canceled.");
                return KeyAction::None;
            }
            KeyAction::KickDevice {
                pen_slug,
                device_pubkey_hex,
                target_summary: format!(
                    "@{} / {}",
                    sanitize_single_line(&handle),
                    sanitize_single_line(&device_name)
                ),
            }
        }
        ModalState::KickMember {
            pen_slug,
            handle,
            expected_pks,
            ..
        } => {
            state.close_modal();
            if !confirmed.expect("confirmation modal") {
                state.push_log(LogLevel::Warn, "Kick canceled.");
                return KeyAction::None;
            }
            KeyAction::KickMember {
                pen_slug,
                handle,
                expected_pks: expected_pks.into_iter().collect(),
            }
        }
        ModalState::RemoveShare {
            pen_slug,
            share_slug,
            ..
        } => {
            state.close_modal();
            if !confirmed.expect("confirmation modal") {
                return KeyAction::None;
            }
            KeyAction::RemoveShare {
                pen_slug,
                share_slug,
            }
        }
        ModalState::NewShare {
            pen_slug,
            slug,
            target,
            ..
        } => {
            let slug_clean = slug.as_str().trim().to_ascii_lowercase();
            if let Err(err) = ShareLabel::new(&slug_clean, &pen_slug) {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(sanitize_single_line(&err.to_string())));
                }
                return KeyAction::None;
            }
            let target_clean = target.as_str().trim().to_owned();
            if target_clean.is_empty() {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some(
                        "Target (http://127.0.0.1:PORT or /local/dir) is required.".to_owned(),
                    ));
                }
                return KeyAction::None;
            }
            state.close_modal();
            KeyAction::PublishShare {
                pen_slug,
                slug: slug_clean,
                target: target_clean,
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
            let body_clean = body.as_str().trim().to_owned();
            if body_clean.is_empty() {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some("Message cannot be empty.".to_owned()));
                }
                return KeyAction::None;
            }
            match mode {
                ComposeMode::Direct => {
                    let rec_clean = recipient.as_str().trim().trim_start_matches('@').to_owned();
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
        ModalState::UnlockOwnerVault {
            pen_slug,
            group_id_hex,
            input,
            ..
        } => {
            if input.is_empty() {
                if let Some(ref mut m) = state.modal {
                    m.set_error(Some("Owner password cannot be empty.".to_owned()));
                }
                return KeyAction::None;
            }
            let pw = input.to_zeroizing();
            state.close_modal();
            KeyAction::UnlockOwnerVault {
                pen_slug,
                group_id_hex,
                password: super::RedactedPassword(pw),
            }
        }
        ModalState::OpenDoorConfig { .. }
        | ModalState::OpenDoorAlreadyExists { .. }
        | ModalState::OpenDoorLive { .. }
        | ModalState::Help => KeyAction::None,
    }
}
