//! Asynchronous background task spawners, epoch-guarded result reducers, and door/tracing
//! event drainers for `hogman vt100`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;

use super::super::commands::{
    ActionReport, CommandContext, DoctorRunner, execute_commit_add_own_forward,
    execute_commit_join_approval, execute_commit_join_backfill, execute_commit_own_device_backfill,
    execute_commit_owner_device_add, execute_decline_door_drop, execute_doctor,
    execute_kick_device, execute_kick_member, execute_refresh_approvals, execute_send_dm,
    execute_send_shout, execute_share_publish, execute_share_remove, execute_sync_pen,
    execute_unlock_owner_vault,
};
use super::super::sanitize::{format_safe_error, sanitize_single_line};
use super::super::state::{
    ActiveDoorView, LogLevel, ModalState, PenPendingApprovals, RightTab, TuiSnapshot, TuiState,
    load_tui_snapshot,
};
use super::keys::open_door_config_for_pen;
use super::{
    AttachDoorOutcome, DoorController, DoorEvent, DoorKnockDecision, DoorKnockResolution, KeyAction,
};

/// Completed non-blocking foreground background-task result awaited directly via `JoinHandle`.
pub(crate) enum BgTaskResult {
    Action(ActionReport),
    DoorOpened {
        result: anyhow::Result<ActiveDoorView>,
    },
    DoorAttached {
        pen_slug: String,
        door_id_hex: String,
        expires_at_unix: i64,
        result: anyhow::Result<AttachDoorOutcome>,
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
    OwnerVaultUnlocked {
        pen_slug: String,
        group_id_hex: String,
        result: Result<String, String>,
    },
}

/// Completed passive pending-approvals refresh result tagged with its monotonic `epoch`.
pub(crate) struct PassiveApprovalsResult {
    pub epoch: u64,
    pub pen_slug: String,
    pub approvals: Option<PenPendingApprovals>,
    pub logs: Vec<(LogLevel, String)>,
}

/// Follow-up refresh/epoch directives returned by [`apply_bg_task_result`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct BgApplyOutcome {
    pub trigger_snapshot: bool,
    pub bump_approvals_epoch: bool,
    pub refresh_approvals_pen: Option<String>,
}

pub(super) fn spawn_local_snapshot_refresh(ctx: CommandContext) -> JoinHandle<TuiSnapshot> {
    tokio::spawn(async move {
        load_tui_snapshot(
            &ctx.state_dir,
            ctx.using_default_state_dir,
            &ctx.config,
        )
        .await
    })
}

pub(super) fn spawn_passive_approvals_refresh(
    ctx: CommandContext,
    pen_slug: String,
    epoch: u64,
) -> JoinHandle<PassiveApprovalsResult> {
    tokio::spawn(async move {
        let report = execute_refresh_approvals(ctx, pen_slug.clone(), false).await;
        let approvals = report.updated_approvals.map(|(_, a)| a);
        PassiveApprovalsResult {
            epoch,
            pen_slug,
            approvals,
            logs: report.logs,
        }
    })
}

pub(super) fn spawn_foreground_action(
    action: KeyAction,
    ctx: CommandContext,
    door: Arc<AsyncMutex<Box<dyn DoorController>>>,
    doctor_runner: Arc<dyn DoctorRunner>,
) -> Option<JoinHandle<BgTaskResult>> {
    match action {
        KeyAction::None
        | KeyAction::Quit
        | KeyAction::LockOwnerVaults
        | KeyAction::CopyToClipboard { .. }
        | KeyAction::OpenShareInBrowser { .. }
        | KeyAction::RefreshApprovals { .. } => None,
        foreground => Some(tokio::spawn(async move {
            match foreground {
                KeyAction::OpenDoor {
                    pen_slug,
                    ttl_secs,
                    max_drops,
                    own_device,
                } => {
                    let mut guard = door.lock().await;
                    let result = guard.open(&pen_slug, ttl_secs, max_drops, own_device).await;
                    BgTaskResult::DoorOpened { result }
                }
                KeyAction::AttachDoor {
                    pen_slug,
                    door_id_hex,
                    expires_at_unix,
                } => {
                    let mut guard = door.lock().await;
                    let result = guard.attach(&pen_slug, &door_id_hex).await;
                    BgTaskResult::DoorAttached {
                        pen_slug,
                        door_id_hex,
                        expires_at_unix,
                        result,
                    }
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
                        | DoorKnockDecision::Decline { knock_id, .. } => knock_id.clone(),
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
                    client_only,
                    confirm_owner_handle,
                    confirm_restore_handle,
                } => BgTaskResult::Action(
                    execute_commit_join_approval(
                        ctx,
                        pen_slug,
                        door_id_hex,
                        knock_id,
                        client_only,
                        confirm_owner_handle,
                        confirm_restore_handle,
                    )
                    .await,
                ),
                KeyAction::DeclineDoorDrop {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                } => BgTaskResult::Action(
                    execute_decline_door_drop(ctx, pen_slug, door_id_hex, knock_id).await,
                ),
                KeyAction::CommitAddOwnForward {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    client_only,
                } => BgTaskResult::Action(
                    execute_commit_add_own_forward(
                        ctx,
                        pen_slug,
                        door_id_hex,
                        knock_id,
                        client_only,
                    )
                    .await,
                ),
                KeyAction::CommitOwnerDeviceAdd {
                    pen_slug,
                    msg_id_hex,
                    client_only,
                } => BgTaskResult::Action(
                    execute_commit_owner_device_add(ctx, pen_slug, msg_id_hex, client_only).await,
                ),
                KeyAction::CommitJoinBackfill {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    handle,
                    device_name,
                    confirm_owner_handle,
                    confirm_restore_handle,
                } => BgTaskResult::Action(
                    execute_commit_join_backfill(
                        ctx,
                        pen_slug,
                        door_id_hex,
                        knock_id,
                        handle,
                        device_name,
                        confirm_owner_handle,
                        confirm_restore_handle,
                    )
                    .await,
                ),
                KeyAction::CommitOwnDeviceBackfill {
                    pen_slug,
                    door_id_hex,
                    knock_id,
                    handle,
                    device_name,
                    typed_sas,
                } => BgTaskResult::Action(
                    execute_commit_own_device_backfill(
                        ctx,
                        pen_slug,
                        door_id_hex,
                        knock_id,
                        handle,
                        device_name,
                        typed_sas,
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
                KeyAction::KickMember {
                    pen_slug,
                    handle,
                    expected_pks,
                } => BgTaskResult::Action(
                    execute_kick_member(ctx, pen_slug, handle, expected_pks).await,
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
                KeyAction::UnlockOwnerVault {
                    pen_slug,
                    group_id_hex,
                    password,
                } => {
                    let result = execute_unlock_owner_vault(
                        ctx,
                        pen_slug.clone(),
                        group_id_hex.clone(),
                        password.0,
                    )
                    .await;
                    BgTaskResult::OwnerVaultUnlocked {
                        pen_slug,
                        group_id_hex,
                        result,
                    }
                }
                KeyAction::RunDoctor => {
                    BgTaskResult::Action(execute_doctor(ctx, doctor_runner).await)
                }
                KeyAction::None
                | KeyAction::Quit
                | KeyAction::LockOwnerVaults
                | KeyAction::CopyToClipboard { .. }
                | KeyAction::OpenShareInBrowser { .. }
                | KeyAction::RefreshApprovals { .. } => unreachable!(),
            }
        })),
    }
}

/// Applies `PassiveApprovalsResult` only when `res.epoch >= current_epoch`, discarding stale
/// pre-mutation refreshes so resolved requests can never resurrect in `[4] Doors & Requests`.
pub(crate) fn apply_passive_approvals_result(
    state: &mut TuiState,
    res: PassiveApprovalsResult,
    current_epoch: u64,
) -> bool {
    if res.epoch < current_epoch {
        return false;
    }
    for (level, text) in res.logs {
        state.push_log(level, text);
    }
    if let Some(a) = res.approvals {
        state.apply_pen_pending_approvals(res.pen_slug, a);
    }
    true
}

/// Applies a background `TuiSnapshot` only when `task_epoch == current_epoch`, discarding
/// pre-mutation snapshots so closed doors or completed mutations can never be overwritten.
pub(crate) fn apply_snapshot_if_current(
    state: &mut TuiState,
    next: TuiSnapshot,
    task_epoch: u64,
    current_epoch: u64,
) -> bool {
    if task_epoch != current_epoch {
        return false;
    }
    state.apply_snapshot(next);
    true
}

fn clear_closed_door_state(
    state: &mut TuiState,
    closed_door_id: Option<&str>,
    closed_pen_slug: Option<&str>,
) {
    let closed_active = match (&state.active_door, closed_door_id) {
        (Some(active), Some(id)) => active.window_id_hex.eq_ignore_ascii_case(id.trim()),
        (Some(active), None) => closed_pen_slug.is_none_or(|slug| slug == active.pen_slug),
        (None, _) => false,
    };
    if closed_active && let Some(active) = state.active_door.take() {
        state.prune_stale_live_door_knocks(&active.window_id_hex, &HashSet::new(), false);
        state.snapshot.open_doors_by_pen.remove(&active.pen_slug);
        if matches!(
            state.modal.as_ref(),
            Some(ModalState::OpenDoorLive { pen_slug }) if pen_slug == &active.pen_slug
        ) {
            state.close_modal();
        }
    }
    if let Some(slug) = closed_pen_slug {
        state.snapshot.open_doors_by_pen.remove(slug);
    }
    if let Some(id) = closed_door_id {
        let trimmed = id.trim();
        state
            .snapshot
            .open_doors_by_pen
            .retain(|_, banner| !banner.door_id_hex.eq_ignore_ascii_case(trimmed));
    }
}

pub(crate) fn apply_bg_task_result(
    state: &mut TuiState,
    res: BgTaskResult,
    now: Instant,
) -> BgApplyOutcome {
    match res {
        BgTaskResult::Action(report) => apply_action_report(state, report, now),
        BgTaskResult::OwnerVaultUnlocked { .. } => BgApplyOutcome::default(),
        BgTaskResult::DoorOpened { result } => match result {
            Ok(view) => {
                let pen_slug = view.pen_slug.clone();
                let cap_note = if view.max_knocks == 1 {
                    "single-use".to_owned()
                } else {
                    format!("up to {} pending", view.max_knocks)
                };
                state.push_log(
                    LogLevel::Ok,
                    format!(
                        "Opened {} PO Box door on '{}' ({}, {cap_note}).",
                        sanitize_single_line(&view.role_label),
                        sanitize_single_line(&view.pen_slug),
                        sanitize_single_line(&view.expires_label),
                    ),
                );
                state.active_door = Some(view);
                state.sync_all_panel_selections();
                state.open_modal_at(
                    ModalState::OpenDoorLive {
                        pen_slug: pen_slug.clone(),
                    },
                    now,
                );
                BgApplyOutcome {
                    trigger_snapshot: true,
                    bump_approvals_epoch: true,
                    refresh_approvals_pen: Some(pen_slug),
                }
            }
            Err(err) => {
                let msg = format_safe_error("Open door failed", err);
                state.push_log(LogLevel::Error, &msg);
                state.set_toast(LogLevel::Error, msg, now);
                BgApplyOutcome::default()
            }
        },
        BgTaskResult::DoorAttached {
            pen_slug,
            door_id_hex,
            expires_at_unix,
            result,
        } => match result {
            Ok(AttachDoorOutcome::Attached(view)) => {
                let attached_pen = view.pen_slug.clone();
                let cap_note = if view.max_knocks == 1 {
                    "single-use".to_owned()
                } else {
                    format!("up to {} pending", view.max_knocks)
                };
                state.push_log(
                    LogLevel::Ok,
                    format!(
                        "Attached to open {} PO Box door on '{}' ({}, {cap_note}).",
                        sanitize_single_line(&view.role_label),
                        sanitize_single_line(&view.pen_slug),
                        sanitize_single_line(&view.expires_label),
                    ),
                );
                state.active_door = Some(view);
                state.sync_all_panel_selections();
                state.open_modal_at(
                    ModalState::OpenDoorLive {
                        pen_slug: attached_pen.clone(),
                    },
                    now,
                );
                BgApplyOutcome {
                    trigger_snapshot: true,
                    bump_approvals_epoch: true,
                    refresh_approvals_pen: Some(attached_pen),
                }
            }
            Ok(AttachDoorOutcome::RemoteClosedOrExpired) => {
                clear_closed_door_state(state, Some(&door_id_hex), Some(&pen_slug));
                state.sync_all_panel_selections();
                let msg = format!(
                    "Previous door on '{}' was already closed/expired.",
                    sanitize_single_line(&pen_slug),
                );
                state.push_log(LogLevel::Info, &msg);
                state.set_toast(LogLevel::Info, msg, now);
                open_door_config_for_pen(state, &pen_slug, now);
                BgApplyOutcome {
                    trigger_snapshot: true,
                    bump_approvals_epoch: true,
                    refresh_approvals_pen: Some(pen_slug),
                }
            }
            Ok(AttachDoorOutcome::MissingLocalSecret) => {
                let msg = format!(
                    "Local door key secret for '{}' is unavailable on this device — close and open a new door.",
                    sanitize_single_line(&pen_slug),
                );
                state.push_log(LogLevel::Warn, &msg);
                state.set_toast(LogLevel::Warn, msg, now);
                state.open_modal_at(
                    ModalState::OpenDoorAlreadyExists {
                        pen_slug,
                        door_id_hex,
                        expires_at_unix,
                    },
                    now,
                );
                BgApplyOutcome::default()
            }
            Err(err) => {
                let msg = format_safe_error("Attach to open door failed", err);
                state.push_log(LogLevel::Warn, &msg);
                state.set_toast(LogLevel::Warn, msg, now);
                state.open_modal_at(
                    ModalState::OpenDoorAlreadyExists {
                        pen_slug,
                        door_id_hex,
                        expires_at_unix,
                    },
                    now,
                );
                BgApplyOutcome::default()
            }
        },
        BgTaskResult::DoorClosed {
            pen_slug,
            door_id,
            reopen_after,
            result,
        } => match result {
            Ok(msg) => {
                clear_closed_door_state(state, door_id.as_deref(), pen_slug.as_deref());
                state.sync_all_panel_selections();
                let clean = sanitize_single_line(&msg);
                state.push_log(LogLevel::Ok, &clean);
                state.set_toast(LogLevel::Ok, clean, now);
                if reopen_after {
                    let target_pen = pen_slug.clone().or_else(|| state.active_pen.clone());
                    if let Some(target) = target_pen {
                        open_door_config_for_pen(state, &target, now);
                    }
                }
                BgApplyOutcome {
                    trigger_snapshot: true,
                    bump_approvals_epoch: true,
                    refresh_approvals_pen: pen_slug,
                }
            }
            Err(err) => {
                let msg = format_safe_error("Close door failed", err);
                state.push_log(LogLevel::Error, &msg);
                state.set_toast(LogLevel::Error, msg, now);
                // Always trigger snapshot refresh on close error in case local secrets were wiped.
                BgApplyOutcome {
                    trigger_snapshot: true,
                    bump_approvals_epoch: true,
                    refresh_approvals_pen: pen_slug,
                }
            }
        },
        BgTaskResult::LiveKnockResolved {
            pen_slug,
            door_id_hex,
            knock_id,
            result,
        } => {
            match result {
                Ok(DoorKnockResolution::ApprovedJoin {
                    pen_slug: resolved_pen,
                    handle,
                    device_name,
                    is_host,
                    entry_seq,
                    door_closed,
                }) => {
                    state.remove_resolved_request(&pen_slug, Some(&door_id_hex), &knock_id);
                    let role = if is_host { "SERVER" } else { "personal" };
                    let h = sanitize_single_line(&handle);
                    let d = sanitize_single_line(&device_name);
                    let p = sanitize_single_line(&resolved_pen);
                    state.push_log(
                        LogLevel::Ok,
                        format!("Approved '@{h}' ({d}, {role}) in pen '{p}' (seq={entry_seq})."),
                    );
                    state.set_toast(LogLevel::Ok, format!("Approved @{h} / {d} ({role})"), now);
                    if door_closed {
                        clear_closed_door_state(state, Some(&door_id_hex), Some(&resolved_pen));
                        state.push_log(LogLevel::Info, "Single-use door auto-closed.");
                    }
                    state.sync_all_panel_selections();
                    BgApplyOutcome {
                        trigger_snapshot: true,
                        bump_approvals_epoch: true,
                        refresh_approvals_pen: Some(resolved_pen),
                    }
                }
                Ok(DoorKnockResolution::ApprovedOwnerOwnDevice {
                    pen_slug: resolved_pen,
                    handle,
                    device_name,
                    entry_seq,
                    door_closed,
                }) => {
                    state.remove_resolved_request(&pen_slug, Some(&door_id_hex), &knock_id);
                    let h = sanitize_single_line(&handle);
                    let d = sanitize_single_line(&device_name);
                    let p = sanitize_single_line(&resolved_pen);
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Approved own device '{d}' for '@{h}' in pen '{p}' (seq={entry_seq}). To host on that device: hogman server enable {h} {d}"
                        ),
                    );
                    state.set_toast(LogLevel::Ok, format!("Approved own device @{h} / {d}"), now);
                    if door_closed {
                        clear_closed_door_state(state, Some(&door_id_hex), Some(&resolved_pen));
                        state.push_log(LogLevel::Info, "Single-use door auto-closed.");
                    }
                    state.sync_all_panel_selections();
                    BgApplyOutcome {
                        trigger_snapshot: true,
                        bump_approvals_epoch: true,
                        refresh_approvals_pen: Some(resolved_pen),
                    }
                }
                Ok(DoorKnockResolution::ForwardedDeviceAdd {
                    pen_slug: resolved_pen,
                    device_name,
                    door_closed,
                }) => {
                    state.remove_resolved_request(&pen_slug, Some(&door_id_hex), &knock_id);
                    let d = sanitize_single_line(&device_name);
                    let p = sanitize_single_line(&resolved_pen);
                    if door_closed {
                        state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Forwarded device-add for '{d}' in '{p}' to pen owner (door closed; local door secret wiped)."
                        ),
                    );
                        state.set_toast(
                        LogLevel::Ok,
                        format!("Forwarded '{d}' to pen owner (door closed; local door secret wiped)"),
                        now,
                    );
                        clear_closed_door_state(state, Some(&door_id_hex), Some(&resolved_pen));
                    } else {
                        state.push_log(
                            LogLevel::Ok,
                            format!("Forwarded device-add for '{d}' in '{p}' to pen owner."),
                        );
                        state.push_log(
                        LogLevel::Warn,
                        format!(
                            "Failed closing door for '{p}'; door remains open and local door secret was preserved so you can retry closing."
                        ),
                    );
                        state.set_toast(
                        LogLevel::Warn,
                        format!("Forwarded '{d}', but door close failed (local door secret preserved; retry closing)"),
                        now,
                    );
                    }
                    state.sync_all_panel_selections();
                    BgApplyOutcome {
                        trigger_snapshot: true,
                        bump_approvals_epoch: true,
                        refresh_approvals_pen: Some(resolved_pen),
                    }
                }
                Ok(DoorKnockResolution::Declined) => {
                    state.remove_resolved_request(&pen_slug, Some(&door_id_hex), &knock_id);
                    state.push_log(LogLevel::Warn, "Declined join request.");
                    state.set_toast(LogLevel::Warn, "Declined join request.", now);
                    BgApplyOutcome {
                        trigger_snapshot: false,
                        bump_approvals_epoch: true,
                        refresh_approvals_pen: None,
                    }
                }
                Err(err) => {
                    // Keep the knock visible and retryable on transient errors!
                    let msg = format_safe_error("Door approval failed", err);
                    state.push_log(LogLevel::Error, &msg);
                    state.set_toast(LogLevel::Error, msg, now);
                    BgApplyOutcome {
                        trigger_snapshot: true,
                        bump_approvals_epoch: false,
                        refresh_approvals_pen: None,
                    }
                }
            }
        }
    }
}

pub(crate) fn apply_action_report(
    state: &mut TuiState,
    report: ActionReport,
    now: Instant,
) -> BgApplyOutcome {
    for (level, text) in report.logs {
        state.push_log(level, text);
    }
    if let Some((level, msg)) = report.toast {
        state.set_toast(level, msg, now);
    }
    let has_updated_approvals = report.updated_approvals.is_some();
    if let Some((slug, approvals)) = report.updated_approvals {
        state.apply_pen_pending_approvals(slug, approvals);
    }
    let has_resolved = report.resolved_request.is_some();
    if let Some((pen_slug, door_id_hex, req_id)) = report.resolved_request {
        state.remove_resolved_request(&pen_slug, door_id_hex.as_deref(), &req_id);
    }
    let has_closed_door = report.close_live_door_id.is_some();
    if let Some(closed_id) = report.close_live_door_id {
        clear_closed_door_state(state, Some(&closed_id), None);
        state.sync_all_panel_selections();
    }
    if report.focus_activity_tab {
        state.set_right_tab(RightTab::Activity);
    } else if report.focus_messages_tab {
        state.set_right_tab(RightTab::Messages);
    }
    let bump_approvals_epoch = has_updated_approvals
        || has_resolved
        || has_closed_door
        || report.refresh_approvals_pen.is_some();
    BgApplyOutcome {
        trigger_snapshot: report.refresh_snapshot,
        bump_approvals_epoch,
        refresh_approvals_pen: report.refresh_approvals_pen,
    }
}

fn strip_leading_rfc3339_timestamp(s: &str) -> &str {
    let b = s.as_bytes();
    // Minimum RFC3339 timestamp: `YYYY-MM-DDTHH:MM:SSZ` (20 bytes)
    if b.len() < 20 {
        return s;
    }
    let digits = |range: std::ops::Range<usize>| b[range].iter().all(u8::is_ascii_digit);
    if !(digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && matches!(b[10], b'T' | b't' | b' ')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19))
    {
        return s;
    }
    let mut i = 19usize;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return s;
        }
    }
    if i < b.len() && matches!(b[i], b'Z' | b'z') {
        i += 1;
    } else if i + 6 <= b.len()
        && matches!(b[i], b'+' | b'-')
        && b[i + 1..i + 3].iter().all(u8::is_ascii_digit)
        && b[i + 3] == b':'
        && b[i + 4..i + 6].iter().all(u8::is_ascii_digit)
    {
        i += 6;
    } else {
        return s;
    }
    if i < b.len() && b[i] == b' ' {
        s[i..].trim_start()
    } else {
        s
    }
}

/// Parses and logs a single `tracing` sink line, stripping any leading RFC3339 timestamp and
/// mapping `ERROR`/`WARN`/`INFO` prefixes to [`LogLevel`] so tracing lines do not display
/// duplicate timestamps and repeated retries collapse cleanly in `Activity`.
pub(crate) fn push_tracing_line(state: &mut TuiState, raw: &str) {
    let redacted = crate::registry_client::redact_invite_tokens(raw);
    let clean = sanitize_single_line(&redacted);
    if clean.is_empty() {
        return;
    }
    let without_ts = strip_leading_rfc3339_timestamp(&clean);
    let (level, body) = if let Some(rest) = without_ts.strip_prefix("ERROR")
        && (rest.is_empty() || rest.starts_with(' '))
    {
        (LogLevel::Error, rest.trim_start())
    } else if let Some(rest) = without_ts.strip_prefix("WARN")
        && (rest.is_empty() || rest.starts_with(' '))
    {
        (LogLevel::Warn, rest.trim_start())
    } else if let Some(rest) = without_ts.strip_prefix("INFO")
        && (rest.is_empty() || rest.starts_with(' '))
    {
        (LogLevel::Info, rest.trim_start())
    } else if let Some(rest) = without_ts.strip_prefix("DEBUG")
        && (rest.is_empty() || rest.starts_with(' '))
    {
        (LogLevel::Info, rest.trim_start())
    } else if let Some(rest) = without_ts.strip_prefix("TRACE")
        && (rest.is_empty() || rest.starts_with(' '))
    {
        (LogLevel::Info, rest.trim_start())
    } else {
        (LogLevel::Warn, without_ts)
    };
    if !body.is_empty() {
        state.push_log(level, body);
    }
}

/// Maximum tracing log lines drained into [`TuiState`] on a single event-loop tick (`CC-08`).
pub(super) const MAX_TRACING_LINES_PER_TICK: usize = 64;

pub(super) fn drain_tracing_logs(state: &mut TuiState, tracing_rx: &mut mpsc::Receiver<String>) {
    for _ in 0..MAX_TRACING_LINES_PER_TICK {
        match tracing_rx.try_recv() {
            Ok(line) => push_tracing_line(state, &line),
            Err(_) => break,
        }
    }
    let dropped = super::super::tracing_sink::take_tui_tracing_dropped_delta();
    if dropped > 0 {
        state.push_log(
            LogLevel::Warn,
            format!("Dropped {dropped} tracing log event(s) due to TUI backpressure."),
        );
    }
}

/// Drains queued [`DoorEvent`]s into `state` without EVER clobbering an open modal.
///
/// Returns `true` when a door closed so the event loop can bump snapshot/approvals epochs cleanly.
pub(crate) fn drain_door_events_at(
    state: &mut TuiState,
    door: &mut dyn DoorController,
    now: Instant,
) -> bool {
    let mut door_lifecycle_changed = false;
    while let Some(ev) = door.poll_event() {
        match ev {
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
                state.door_paused_vault_locked = false;
                clear_closed_door_state(state, None, None);
                state.sync_all_panel_selections();
                state.push_log(
                    LogLevel::Warn,
                    format!("Door closed: {}", sanitize_single_line(&reason)),
                );
                door_lifecycle_changed = true;
            }
            DoorEvent::VaultLocked { paused } => {
                state.door_paused_vault_locked = paused;
                if paused {
                    state.push_log(
                        LogLevel::Warn,
                        "Door paused (vault locked) — press U to resume.",
                    );
                } else {
                    state.push_log(LogLevel::Ok, "Door polling resumed after vault unlock.");
                }
            }
        }
    }
    door_lifecycle_changed
}

#[cfg(test)]
mod wave4_task_tests {
    use super::*;

    #[test]
    fn drain_tracing_logs_caps_at_64_lines_per_tick() {
        let mut state = TuiState::new(None, TuiSnapshot::default());
        let (tx, mut rx) = mpsc::channel(256);
        for i in 0..100 {
            tx.try_send(format!("WARN unique-line-{i}")).unwrap();
        }
        drain_tracing_logs(&mut state, &mut rx);
        assert_eq!(state.log_lines.len(), MAX_TRACING_LINES_PER_TICK);
        drain_tracing_logs(&mut state, &mut rx);
        assert_eq!(state.log_lines.len(), 100);
    }
}
