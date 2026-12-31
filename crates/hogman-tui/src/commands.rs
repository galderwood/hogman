//! Thin `ActionReport` formatting adapters, fail-closed mutation guards, and declarative
//! modal confirmation evaluator for `hogman vt100`.
//!
//! All crypto, registry, vault, PO Box, share, and membership orchestration lives in
//! `hogman_client_ops::ops::*`.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use hogman_dag::{Ed25519PublicKey, GroupId};
use zeroize::Zeroizing;

use crate::client_config::HogmanConfig;
use crate::client_state::{
    ClientStore, OwnerUnlockCache, open_hot_keychain, open_owner_vault_with_cache,
};
use crate::daemon::AdminPenView;
use crate::ops::pobox_door::{OwnerRequestAction, verify_typed_sas};
use crate::ops::{
    OwnerVaultUnlockError, kick_device_for_pen, kick_member_for_pen, publish_share_for_pen,
    remove_share_for_pen, send_dm_for_pen, send_shout_for_pen, sync_pen_inbox, sync_pen_once,
    unix_now_secs, unlock_owner_vault_into_cache,
};

use super::pobox_door::{
    ApprovalAction, ApprovalOutcome, commit_approval, inspect_pen_pending_approvals,
    pending_approvals_from_snapshot,
};
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{LogLevel, ModalState, PenPendingApprovals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorCheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheckView {
    pub name: String,
    pub status: DoctorCheckStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

pub type DoctorFuture<'a> = Pin<Box<dyn Future<Output = Vec<DoctorCheckView>> + Send + 'a>>;

pub trait DoctorRunner: Send + Sync {
    fn run_doctor<'a>(
        &'a self,
        state_dir: &'a Path,
        using_default_state_dir: bool,
        config: &'a HogmanConfig,
        allow_insecure_http: bool,
    ) -> DoctorFuture<'a>;
}

#[derive(Debug, Clone)]
pub struct CommandContext {
    pub state_dir: PathBuf,
    pub using_default_state_dir: bool,
    pub allow_insecure_http: bool,
    pub config: HogmanConfig,
    pub owner_unlock_cache: Arc<OwnerUnlockCache>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalConfirmDecision {
    Confirmed,
    Declined,
    Invalid(String),
}

#[derive(Debug, Clone, Default)]
pub struct ActionReport {
    pub logs: Vec<(LogLevel, String)>,
    pub toast: Option<(LogLevel, String)>,
    pub refresh_snapshot: bool,
    pub updated_approvals: Option<(String, PenPendingApprovals)>,
    pub resolved_request: Option<(String, Option<String>, String)>,
    pub refresh_approvals_pen: Option<String>,
    pub close_live_door_id: Option<String>,
    pub focus_activity_tab: bool,
    pub focus_messages_tab: bool,
}

impl ActionReport {
    fn error(toast_msg: impl Into<String>, log_msg: impl Into<String>) -> Self {
        Self {
            logs: vec![(LogLevel::Error, sanitize_single_line(&log_msg.into()))],
            toast: Some((LogLevel::Error, sanitize_single_line(&toast_msg.into()))),
            ..Self::default()
        }
    }

    fn err_with_refresh(prefix: &str, err: anyhow::Error, refresh_snapshot: bool) -> Self {
        let msg = format_safe_error(prefix, err);
        Self {
            logs: vec![(LogLevel::Error, msg.clone())],
            toast: Some((LogLevel::Error, msg)),
            refresh_snapshot,
            ..Self::default()
        }
    }

    fn ok_refresh(log: String, toast: String) -> Self {
        Self {
            logs: vec![(LogLevel::Ok, log)],
            toast: Some((LogLevel::Ok, toast)),
            refresh_snapshot: true,
            ..Self::default()
        }
    }

    fn approval_report(
        logs: Vec<(LogLevel, String)>,
        toast: (LogLevel, String),
        refresh_snapshot: bool,
        resolved_request: Option<(String, Option<String>, String)>,
        refresh_approvals_pen: Option<String>,
        close_live_door_id: Option<String>,
    ) -> Self {
        Self {
            logs,
            toast: Some(toast),
            refresh_snapshot,
            resolved_request,
            refresh_approvals_pen,
            close_live_door_id,
            ..Self::default()
        }
    }
}

/// Unlocks a password-sealed `HGO1` owner vault off the TUI event loop via `spawn_blocking`.
pub async fn execute_unlock_owner_vault(
    ctx: CommandContext,
    pen_slug: String,
    group_id_hex: String,
    password: Zeroizing<String>,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        let gid = GroupId::from_hex(&group_id_hex)
            .map_err(|err| format_safe_error("Invalid group_id", err))?;
        unlock_owner_vault_into_cache(
            &ctx.state_dir,
            gid,
            &sanitize_single_line(&pen_slug),
            &password,
            &ctx.owner_unlock_cache,
        )
        .map_err(|err| match err {
            OwnerVaultUnlockError::WrongPassword => "Wrong owner password — try again.".to_owned(),
            OwnerVaultUnlockError::Other(e) => sanitize_single_line(&e.to_string()),
        })
    })
    .await
    .map_err(|err| format_safe_error("Vault unlock task failed", err))?
}

pub fn format_in_flight_interrupt_warning(op: &str) -> String {
    format!("Interrupted during {op}; run `hogman sync` to reconcile local state.")
}

/// Fail-closed mutation guard blocking `o`, `a`, `x`, `n`, `m`, and `s` on non-active pens.
pub fn check_pen_mutable(pen: &AdminPenView) -> Result<(), String> {
    let slug = sanitize_single_line(&pen.pen_slug);
    let lower = pen.status.to_ascii_lowercase();
    if lower.starts_with("pending_delete") || lower.starts_with("pending delete") {
        return Err(format!(
            "Pen '{slug}' is pending deletion — cancel with `hogman pen cancel-delete {slug}` first."
        ));
    }
    if lower.starts_with("frozen") {
        return Err(format!(
            "Pen '{slug}' is frozen — recover with `hogman recover --pen {slug}` before mutating."
        ));
    }
    if lower.starts_with("quarantined") {
        return Err(format!(
            "Pen '{slug}' is quarantined — recover with `hogman recover --pen {slug}` before mutating."
        ));
    }
    if lower == "pending" || pen.head_seq == 0 {
        return Err(format!(
            "Pen '{slug}' is pending initial approval (seq=0) — wait for approval and sync first."
        ));
    }
    if lower != "active" {
        return Err(format!(
            "Pen '{slug}' is not active (status: {}) — mutations blocked.",
            sanitize_single_line(&pen.status)
        ));
    }
    Ok(())
}

/// Declarative fail-closed confirmation rule evaluated by [`evaluate_modal_confirmation`].
enum ConfirmRule {
    YesNo {
        allow_decline: bool,
        invalid: String,
    },
    TypedSas {
        expected: String,
        invalid: String,
    },
    ExactToken {
        token: String,
        allow_decline: bool,
        invalid: String,
    },
    YesOrKick {
        invalid: String,
    },
}

impl ConfirmRule {
    fn for_modal(modal: &ModalState) -> Option<Self> {
        match modal {
            ModalState::ApproveKnock {
                door_kind,
                sas_code,
                ..
            } => Some(if *door_kind == hogman_dag::pobox::DoorKind::AddOwnDevice {
                Self::TypedSas {
                    expected: sas_code.clone(),
                    invalid: "Type the matching 6-digit verify code to continue (or n to decline)."
                        .to_owned(),
                }
            } else {
                Self::YesNo {
                    allow_decline: true,
                    invalid: "Type y to approve or n to decline (bare Enter never approves)."
                        .to_owned(),
                }
            }),
            ModalState::ApproveEscalation {
                required_token,
                restore_member_id,
                ..
            } => Some(Self::ExactToken {
                token: required_token.clone(),
                allow_decline: true,
                invalid: if restore_member_id.is_some() {
                    format!(
                        "Must type exact handle '{required_token}' to confirm identity restore (or type n to decline)."
                    )
                } else {
                    format!(
                        "Must match exact case-sensitive token: {required_token} (or type n to decline)."
                    )
                },
            }),
            ModalState::ApproveOwnerDeviceAdd { .. } => Some(Self::YesNo {
                allow_decline: true,
                invalid: "Type y to approve or n to skip.".to_owned(),
            }),
            ModalState::ApproveBackfill {
                handle,
                is_owner_handle_collision,
                pending_restore_member_id,
                ..
            } => Some(if pending_restore_member_id.is_some() {
                let req = hogman_dag::normalize_member_handle_for_write(handle)
                    .unwrap_or_else(|_| handle.clone());
                Self::ExactToken {
                    invalid: format!(
                        "Identity restore backfill requires typing exact handle '{req}' (or n to skip)."
                    ),
                    token: req,
                    allow_decline: true,
                }
            } else if *is_owner_handle_collision {
                Self::ExactToken {
                    token: "OWNER-HANDLE".to_owned(),
                    allow_decline: true,
                    invalid: "Owner-handle collision requires exact case-sensitive OWNER-HANDLE (or n to skip)."
                        .to_owned(),
                }
            } else {
                Self::YesNo {
                    allow_decline: true,
                    invalid: "Type y to backfill directory or n to skip.".to_owned(),
                }
            }),
            ModalState::ApproveOwnDeviceBackfill { sas_code, .. } => Some(Self::TypedSas {
                expected: sas_code.clone(),
                invalid:
                    "Type the matching 6-digit verify code to backfill directory (or n to skip)."
                        .to_owned(),
            }),
            ModalState::KickDevice {
                require_exact_kick, ..
            } => Some(if *require_exact_kick {
                Self::ExactToken {
                    token: "KICK".to_owned(),
                    allow_decline: false,
                    invalid: "Server or owner-handle devices require exact case-sensitive KICK (Esc cancels)."
                        .to_owned(),
                }
            } else {
                Self::YesOrKick {
                    invalid: "Type y or KICK to revoke (Esc cancels).".to_owned(),
                }
            }),
            ModalState::KickMember {
                require_exact_kick, ..
            } => Some(if *require_exact_kick {
                Self::ExactToken {
                    token: "KICK".to_owned(),
                    allow_decline: false,
                    invalid: "Members with [HOST] devices require exact case-sensitive KICK (Esc cancels)."
                        .to_owned(),
                }
            } else {
                Self::YesOrKick {
                    invalid: "Type y or KICK to revoke all listed devices (Esc cancels)."
                        .to_owned(),
                }
            }),
            ModalState::RemoveShare { .. } => Some(Self::YesNo {
                allow_decline: false,
                invalid: "Type y + Enter to remove share (Esc cancels).".to_owned(),
            }),
            _ => None,
        }
    }

    fn evaluate(self, trimmed: &str) -> ModalConfirmDecision {
        let is_yes = trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes");
        let is_no = trimmed.eq_ignore_ascii_case("n") || trimmed.eq_ignore_ascii_case("no");
        match self {
            Self::YesNo {
                allow_decline,
                invalid,
            } => {
                if is_yes {
                    ModalConfirmDecision::Confirmed
                } else if allow_decline && is_no {
                    ModalConfirmDecision::Declined
                } else {
                    ModalConfirmDecision::Invalid(invalid)
                }
            }
            Self::TypedSas { expected, invalid } => {
                if is_no {
                    ModalConfirmDecision::Declined
                } else if verify_typed_sas(&expected, trimmed) {
                    ModalConfirmDecision::Confirmed
                } else {
                    ModalConfirmDecision::Invalid(invalid)
                }
            }
            Self::ExactToken {
                token,
                allow_decline,
                invalid,
            } => {
                if trimmed == token {
                    ModalConfirmDecision::Confirmed
                } else if allow_decline && is_no {
                    ModalConfirmDecision::Declined
                } else {
                    ModalConfirmDecision::Invalid(invalid)
                }
            }
            Self::YesOrKick { invalid } => {
                if trimmed == "KICK" || is_yes {
                    ModalConfirmDecision::Confirmed
                } else {
                    ModalConfirmDecision::Invalid(invalid)
                }
            }
        }
    }
}

/// Evaluates an operator's typed confirmation input for a security/destructive modal strictly
/// fail-closed (`y`/`yes`, constant-time 6-digit SAS, exact `OWNER-HANDLE`/restore handle, or `KICK`).
pub fn evaluate_modal_confirmation(modal: &ModalState, raw_input: &str) -> ModalConfirmDecision {
    match ConfirmRule::for_modal(modal) {
        Some(rule) => rule.evaluate(raw_input.trim()),
        None => ModalConfirmDecision::Invalid("Not a confirmation modal.".to_owned()),
    }
}

pub async fn execute_kick_device(
    ctx: CommandContext,
    pen_slug: String,
    device_pubkey_hex: String,
    target_summary: String,
) -> ActionReport {
    let device_pk = match Ed25519PublicKey::from_hex(device_pubkey_hex.trim()) {
        Ok(pk) => pk,
        Err(err) => {
            return ActionReport::error(
                "Invalid device public key",
                format_safe_error("Invalid device public key", err),
            );
        }
    };
    match kick_device_for_pen(
        &ctx.state_dir,
        &pen_slug,
        device_pk,
        ctx.allow_insecure_http,
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok(out) => {
            let target = sanitize_single_line(&target_summary);
            ActionReport::ok_refresh(
                format!(
                    "Revoked {target} in pen '{}' (seq={}, new gmk_epoch={}).",
                    sanitize_single_line(&out.pen_slug),
                    out.entry_seq,
                    out.gmk_epoch
                ),
                format!("Kicked {target} (GMK epoch {})", out.gmk_epoch),
            )
        }
        Err(err) => ActionReport::err_with_refresh("Kick failed", err, true),
    }
}

pub async fn execute_kick_member(
    ctx: CommandContext,
    pen_slug: String,
    handle: String,
    expected_pks: Vec<Ed25519PublicKey>,
) -> ActionReport {
    match kick_member_for_pen(
        &ctx.state_dir,
        &pen_slug,
        &handle,
        &expected_pks,
        ctx.allow_insecure_http,
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok(out) => {
            let count = out.revoked_devices.len();
            let noun = if count == 1 { "device" } else { "devices" };
            let safe_handle = sanitize_single_line(&handle);
            ActionReport::ok_refresh(
                format!(
                    "Revoked @{safe_handle} ({count} {noun}) in pen '{}' (seq={}, new gmk_epoch={}).",
                    sanitize_single_line(&out.pen_slug),
                    out.entry_seq,
                    out.gmk_epoch
                ),
                format!("Kicked @{safe_handle} ({count} {noun}, GMK epoch {})", out.gmk_epoch),
            )
        }
        Err(err) => ActionReport::err_with_refresh("Kick failed", err, true),
    }
}

pub async fn execute_share_publish(
    ctx: CommandContext,
    pen_slug: String,
    slug: String,
    raw_target: String,
) -> ActionReport {
    match publish_share_for_pen(
        &ctx.state_dir,
        &pen_slug,
        slug,
        &raw_target,
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(res) => {
            let out = res.outcome;
            let mut logs = vec![(
                LogLevel::Ok,
                format!(
                    "Published '{}' -> {} (seq={}, synced={}).",
                    sanitize_single_line(&out.slug),
                    sanitize_single_line(&out.url),
                    out.shares_seq,
                    out.registry_synced,
                ),
            )];
            if let Some(notice) = res.ct_log_notice {
                logs.push((LogLevel::Info, notice));
            }
            ActionReport {
                logs,
                toast: Some((
                    LogLevel::Ok,
                    format!("Published {}", sanitize_single_line(&out.url)),
                )),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
        Err(err) => ActionReport::err_with_refresh("Share publish failed", err, false),
    }
}

pub async fn execute_share_remove(
    ctx: CommandContext,
    pen_slug: String,
    slug: String,
) -> ActionReport {
    match remove_share_for_pen(&ctx.state_dir, &pen_slug, &slug, ctx.allow_insecure_http).await {
        Ok(out) => ActionReport::ok_refresh(
            format!(
                "Removed share '{}' ({}) (seq={}, synced={}).",
                sanitize_single_line(&out.slug),
                sanitize_single_line(&out.fqdn),
                out.shares_seq,
                out.registry_synced,
            ),
            format!("Removed share '{}'", sanitize_single_line(&out.slug)),
        ),
        Err(err) => ActionReport::err_with_refresh("Remove share failed", err, false),
    }
}

pub async fn execute_sync_pen(ctx: CommandContext, pen_slug: String) -> ActionReport {
    let mut report = ActionReport {
        refresh_snapshot: true,
        ..ActionReport::default()
    };
    let (mut store, hot, owner) = match (
        ClientStore::open(ctx.state_dir.clone()),
        open_hot_keychain(&ctx.state_dir),
        open_owner_vault_with_cache(&ctx.state_dir, Arc::clone(&ctx.owner_unlock_cache)),
    ) {
        (Ok(s), Ok(h), Ok(o)) => (s, h, o),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            return ActionReport::err_with_refresh("Failed opening local state", e.into(), false);
        }
    };

    let is_pending_delete = match sync_pen_once(
        &mut store,
        &hot,
        &owner,
        &pen_slug,
        None,
        false,
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(out) => {
            let slug = sanitize_single_line(&out.pen_slug);
            if out.pending_delete {
                report.logs.push((
                    LogLevel::Warn,
                    format!(
                        "Pen '{slug}' is pending deletion (seq={}). Cancel within 72h with `hogman pen cancel-delete {slug}`.",
                        out.head_seq
                    ),
                ));
                report.toast = Some((
                    LogLevel::Warn,
                    format!("Synced '{slug}' (PENDING DELETE, seq={})", out.head_seq),
                ));
            } else {
                report.logs.push((
                    LogLevel::Ok,
                    format!(
                        "Synced '{slug}': seq={}, owner_epoch={}, gmk_epoch={}, dir_seq={}.",
                        out.head_seq, out.owner_epoch, out.gmk_epoch, out.directory_seq
                    ),
                ));
                if out.self_revokes_since_gmk_rotation > 0 {
                    report.logs.push((
                        LogLevel::Warn,
                        format!(
                            "{} device(s) left '{slug}' since last GMK rotation (gmk_epoch={}).",
                            out.self_revokes_since_gmk_rotation, out.gmk_epoch
                        ),
                    ));
                }
                report.toast = Some((
                    LogLevel::Ok,
                    format!("Synced '{slug}' (seq={})", out.head_seq),
                ));
            }
            out.pending_delete
        }
        Err(err) => return ActionReport::err_with_refresh("Sync failed", err, false),
    };

    if !is_pending_delete {
        report
            .logs
            .extend(execute_sync_inbox(ctx.clone(), pen_slug.clone()).await.logs);
        let approvals_res = execute_refresh_approvals(ctx, pen_slug, true).await;
        report.logs.extend(approvals_res.logs);
        report.updated_approvals = approvals_res.updated_approvals;
    }
    report
}

pub async fn execute_doctor(
    ctx: CommandContext,
    doctor_runner: Arc<dyn DoctorRunner>,
) -> ActionReport {
    let checks = doctor_runner
        .run_doctor(
            &ctx.state_dir,
            ctx.using_default_state_dir,
            &ctx.config,
            ctx.allow_insecure_http,
        )
        .await;
    let mut logs = vec![(LogLevel::Info, "--- hogman doctor ---".to_owned())];
    let (mut ok_count, mut warn_count, mut fail_count) = (0usize, 0usize, 0usize);
    for check in &checks {
        let (tag, level) = match check.status {
            DoctorCheckStatus::Pass => {
                ok_count += 1;
                ("[PASS]", LogLevel::Ok)
            }
            DoctorCheckStatus::Warn => {
                warn_count += 1;
                ("[WARN]", LogLevel::Warn)
            }
            DoctorCheckStatus::Fail => {
                fail_count += 1;
                ("[FAIL]", LogLevel::Error)
            }
        };
        logs.push((
            level,
            format!(
                "{tag} {}: {}",
                sanitize_single_line(&check.name),
                sanitize_single_line(&check.detail)
            ),
        ));
        if let Some(ref fix) = check.remediation {
            logs.push((
                LogLevel::Info,
                format!("       fix: {}", sanitize_single_line(fix)),
            ));
        }
    }
    let toast_level = if fail_count > 0 {
        LogLevel::Error
    } else if warn_count > 0 {
        LogLevel::Warn
    } else {
        LogLevel::Ok
    };
    ActionReport {
        logs,
        toast: Some((
            toast_level,
            format!(
                "Doctor: {ok_count} pass, {warn_count} warn, {fail_count} fail (see Activity tab)"
            ),
        )),
        focus_activity_tab: true,
        ..ActionReport::default()
    }
}

pub async fn execute_send_dm(
    ctx: CommandContext,
    pen_slug: String,
    recipient_handle: String,
    body_text: String,
) -> ActionReport {
    match send_dm_for_pen(
        &ctx.state_dir,
        &pen_slug,
        &recipient_handle,
        body_text,
        ctx.allow_insecure_http,
        true,
    )
    .await
    {
        Ok(res) => {
            let safe_recipient = sanitize_single_line(&res.recipient);
            let accepted = res.outcome.accepted_msg_ids.len();
            let total = res.outcome.target_devices.len();
            let mut logs = Vec::new();
            if let Some(echo_err) = res.sent_echo_error {
                logs.push((
                    LogLevel::Warn,
                    format!(
                        "Could not persist local sent DM echo: {}",
                        sanitize_single_line(&echo_err)
                    ),
                ));
            }
            let level = if res.outcome.rejected.is_empty() {
                LogLevel::Ok
            } else {
                LogLevel::Warn
            };
            logs.push((
                level,
                format!("Sent DM to @{safe_recipient} ({accepted}/{total} device(s) accepted)."),
            ));
            for rej in &res.outcome.rejected {
                let dev_hex = rej.recipient_device_pubkey.to_hex();
                let short = &dev_hex[..dev_hex.len().min(12)];
                logs.push((
                    LogLevel::Warn,
                    format!(
                        "  rejected device {short} (msg {}): {}",
                        hex::encode(rej.msg_id),
                        sanitize_single_line(&rej.reason)
                    ),
                ));
            }
            let toast_msg = if res.outcome.rejected.is_empty() {
                format!("Sent DM to @{safe_recipient} ({accepted}/{total} accepted)")
            } else {
                format!(
                    "DM to @{safe_recipient}: {accepted}/{total} accepted, {} rejected (see Activity)",
                    res.outcome.rejected.len()
                )
            };
            ActionReport {
                logs,
                toast: Some((level, toast_msg)),
                refresh_snapshot: accepted > 0,
                focus_messages_tab: res.outcome.rejected.is_empty(),
                focus_activity_tab: !res.outcome.rejected.is_empty(),
                ..ActionReport::default()
            }
        }
        Err(err) => ActionReport::err_with_refresh("Send DM failed", err, false),
    }
}

pub async fn execute_send_shout(
    ctx: CommandContext,
    pen_slug: String,
    body_text: String,
    pinned: bool,
) -> ActionReport {
    match send_shout_for_pen(
        &ctx.state_dir,
        &pen_slug,
        body_text,
        pinned,
        ctx.allow_insecure_http,
        &ctx.owner_unlock_cache,
        true,
    )
    .await
    {
        Ok(res) => {
            let safe_pen = sanitize_single_line(&res.pen_slug);
            let label = if res.outcome.pinned {
                "pinned shout"
            } else {
                "shout"
            };
            let msg = format!(
                "Posted {label} #{} to #{safe_pen} (epoch {}).",
                res.outcome.seq, res.outcome.gmk_epoch
            );
            ActionReport {
                logs: vec![(LogLevel::Ok, msg.clone())],
                toast: Some((LogLevel::Ok, msg)),
                refresh_snapshot: true,
                focus_messages_tab: true,
                ..ActionReport::default()
            }
        }
        Err(err) => ActionReport::err_with_refresh("Send shout failed", err, false),
    }
}

pub async fn execute_sync_inbox(ctx: CommandContext, pen_slug: String) -> ActionReport {
    match sync_pen_inbox(&ctx.state_dir, &pen_slug, ctx.allow_insecure_http).await {
        Ok(out) => {
            let mut logs = Vec::new();
            let safe_pen = sanitize_single_line(&out.pen_slug);
            if out.direct_accepted > 0 {
                logs.push((
                    LogLevel::Info,
                    format!(
                        "Inbox sync '{safe_pen}': {} new direct envelope(s).",
                        out.direct_accepted
                    ),
                ));
            }
            if out.shouts_accepted > 0 {
                logs.push((
                    LogLevel::Info,
                    format!("Synced {} new shout(s) for '#{safe_pen}'.", out.shouts_accepted),
                ));
            }
            for warn in out.warnings {
                logs.push((LogLevel::Warn, sanitize_single_line(&warn)));
            }
            ActionReport {
                logs,
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
        Err(err) => ActionReport {
            logs: vec![(LogLevel::Warn, format_safe_error("Inbox sync skipped", err))],
            ..ActionReport::default()
        },
    }
}

pub async fn execute_refresh_approvals(
    ctx: CommandContext,
    pen_slug: String,
    auto_handle_recovery: bool,
) -> ActionReport {
    match inspect_pen_pending_approvals(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        auto_handle_recovery,
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok(inspected) => {
            let note_level = if auto_handle_recovery {
                LogLevel::Ok
            } else {
                LogLevel::Warn
            };
            let mut logs: Vec<(LogLevel, String)> = inspected
                .auto_handled_notes
                .iter()
                .map(|n| (note_level, sanitize_single_line(n)))
                .collect();
            if inspected.invalid_owner_requests > 0 {
                logs.push((
                    LogLevel::Warn,
                    format!(
                        "Skipped {} invalid/unverified owner-lane envelope(s) on '{}'.",
                        inspected.invalid_owner_requests,
                        sanitize_single_line(&inspected.pen_slug)
                    ),
                ));
            }
            let slug = inspected.pen_slug.clone();
            let approvals = pending_approvals_from_snapshot(inspected, unix_now_secs());
            ActionReport {
                logs,
                updated_approvals: Some((slug, approvals)),
                refresh_snapshot: auto_handle_recovery,
                ..ActionReport::default()
            }
        }
        Err(err) => ActionReport {
            logs: vec![(
                LogLevel::Warn,
                format_safe_error("Pending approvals refresh failed", err),
            )],
            ..ActionReport::default()
        },
    }
}

/// Executes any of the 6 PO Box approval/backfill/decline actions via `ops::pobox_door::workflow::commit_approval`
/// and formats the resulting [`ActionReport`].
pub async fn execute_approval_action(
    ctx: CommandContext,
    action: ApprovalAction,
    fallback_target: Option<(String, String)>,
) -> ActionReport {
    let (pen_slug, door_opt, req_id, err_prefix, refresh_on_err) = match &action {
        ApprovalAction::JoinApproval {
            pen_slug,
            door_id_hex,
            knock_id,
            ..
        } => (
            pen_slug.clone(),
            Some(door_id_hex.clone()),
            knock_id.clone(),
            "Approval failed",
            true,
        ),
        ApprovalAction::JoinBackfill {
            pen_slug,
            door_id_hex,
            knock_id,
            ..
        } => (
            pen_slug.clone(),
            Some(door_id_hex.clone()),
            knock_id.clone(),
            "Directory backfill failed",
            true,
        ),
        ApprovalAction::AddOwnForward {
            pen_slug,
            door_id_hex,
            knock_id,
            ..
        } => (
            pen_slug.clone(),
            Some(door_id_hex.clone()),
            knock_id.clone(),
            "Device-add approval failed",
            true,
        ),
        ApprovalAction::AddOwnBackfill {
            pen_slug,
            door_id_hex,
            knock_id,
            ..
        } => (
            pen_slug.clone(),
            Some(door_id_hex.clone()),
            knock_id.clone(),
            "Own-device directory backfill failed",
            true,
        ),
        ApprovalAction::OwnerDeviceAdd {
            pen_slug,
            msg_id_hex,
            ..
        } => (
            pen_slug.clone(),
            None,
            msg_id_hex.clone(),
            "Owner device-add approval failed",
            true,
        ),
        ApprovalAction::DeclineDrop {
            pen_slug,
            door_id_hex,
            knock_id,
        } => (
            pen_slug.clone(),
            Some(door_id_hex.clone()),
            knock_id.clone(),
            "Decline door drop failed",
            false,
        ),
    };

    let outcome = match Box::pin(commit_approval(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &ctx.owner_unlock_cache,
        action,
    ))
    .await
    {
        Ok(o) => o,
        Err(err) => return ActionReport::err_with_refresh(err_prefix, err, refresh_on_err),
    };

    let resolved_request = Some((pen_slug.clone(), door_opt.clone(), req_id));
    let refresh_approvals_pen = Some(pen_slug.clone());
    let close_fail_warn = |p: &str| {
        format!(
            "Failed closing door for '{p}'; door remains open and local door secret was preserved so you can retry closing."
        )
    };

    match outcome {
        ApprovalOutcome::ApprovedJoin(approved) => {
            let role = if approved.is_host { "SERVER" } else { "personal" };
            let (h, d, p) = (
                sanitize_single_line(&approved.handle),
                sanitize_single_line(&approved.device_name),
                sanitize_single_line(&approved.pen_slug),
            );
            let mut logs = vec![(
                LogLevel::Ok,
                format!("Approved '@{h}' ({d}, {role}) in pen '{p}' (seq={}).", approved.entry_seq),
            )];
            if approved.door_closed {
                logs.push((LogLevel::Info, "Single-use door auto-closed.".to_owned()));
            }
            ActionReport::approval_report(
                logs,
                (LogLevel::Ok, format!("Approved @{h} / {d} ({role})")),
                true,
                resolved_request,
                refresh_approvals_pen,
                approved.door_closed.then_some(door_opt).flatten(),
            )
        }
        ApprovalOutcome::ApprovedOwnerOwnDevice(approved) => {
            let (h, d, p) = (
                sanitize_single_line(&approved.handle),
                sanitize_single_line(&approved.device_name),
                sanitize_single_line(&approved.pen_slug),
            );
            let msg = if approved.is_host {
                format!("Approved own device '{d}' for '@{h}' in '{p}' (desktop hosting enabled; seq={}).", approved.entry_seq)
            } else {
                format!("Approved own device '{d}' for '@{h}' in '{p}' (client-only; seq={}). To host on that device: hogman server enable {h} {d}", approved.entry_seq)
            };
            let (logs, toast, close_id) = if approved.door_closed {
                (vec![(LogLevel::Ok, msg)], (LogLevel::Ok, format!("Approved own device @{h} / {d}")), door_opt)
            } else {
                (
                    vec![(LogLevel::Ok, msg), (LogLevel::Warn, close_fail_warn(&p))],
                    (LogLevel::Warn, format!("Approved own device @{h} / {d}, but door close failed (retry closing)")),
                    None,
                )
            };
            ActionReport::approval_report(logs, toast, true, resolved_request, refresh_approvals_pen, close_id)
        }
        ApprovalOutcome::ForwardedToOwner(out) => {
            let (d, p) = (sanitize_single_line(&out.device_name), sanitize_single_line(&pen_slug));
            let (logs, toast, close_id) = if out.door_closed {
                (
                    vec![(LogLevel::Ok, format!("Forwarded device-add request for '{d}' in '{p}' to pen owner (door closed; local door secret wiped)."))],
                    (LogLevel::Ok, format!("Forwarded '{d}' to pen owner (door closed; local door secret wiped)")),
                    door_opt,
                )
            } else {
                (
                    vec![
                        (LogLevel::Ok, format!("Forwarded device-add request for '{d}' in '{p}' to pen owner.")),
                        (LogLevel::Warn, close_fail_warn(&p)),
                    ],
                    (LogLevel::Warn, format!("Forwarded '{d}', but door close failed (local door secret preserved; retry closing)")),
                    None,
                )
            };
            ActionReport::approval_report(logs, toast, true, resolved_request, refresh_approvals_pen, close_id)
        }
        ApprovalOutcome::BackfilledDirectory { handle, device_name, dir_seq } => {
            let (h, d) = (sanitize_single_line(&handle), sanitize_single_line(&device_name));
            ActionReport::approval_report(
                vec![(LogLevel::Ok, format!("Backfilled directory entry for '@{h}' ({d}) (dir_seq={dir_seq})."))],
                (LogLevel::Ok, format!("Backfilled @{h} / {d}")),
                true,
                resolved_request,
                refresh_approvals_pen,
                None,
            )
        }
        ApprovalOutcome::DirectoryAlreadyUpToDate => {
            let (h, d) = fallback_target
                .map(|(h, d)| (sanitize_single_line(&h), sanitize_single_line(&d)))
                .unwrap_or_else(|| ("?".to_owned(), "?".to_owned()));
            ActionReport::approval_report(
                vec![(LogLevel::Info, format!("Directory entry for '@{h}' ({d}) is already up to date."))],
                (LogLevel::Info, "Directory already up to date".to_owned()),
                true,
                resolved_request,
                refresh_approvals_pen,
                None,
            )
        }
        ApprovalOutcome::OwnerRequest(req_action) => {
            let (level, log, toast) = match req_action {
                OwnerRequestAction::ApprovedAndAcked(approved) => {
                    let (h, d, p) = (
                        sanitize_single_line(&approved.handle),
                        sanitize_single_line(&approved.device_name),
                        sanitize_single_line(&approved.pen_slug),
                    );
                    (LogLevel::Ok, format!("Approved device '{d}' for '@{h}' in '{p}' (seq={}).", approved.entry_seq), format!("Approved @{h} / {d}"))
                }
                OwnerRequestAction::BackfilledDirectoryAndAcked { handle, device_name, .. } => {
                    let (h, d) = (sanitize_single_line(&handle), sanitize_single_line(&device_name));
                    (LogLevel::Ok, format!("Backfilled directory entry for '@{h}' ({d}) and acknowledged."), format!("Backfilled @{h} / {d}"))
                }
                OwnerRequestAction::AutoAckedAlreadyPresent { .. } => (
                    LogLevel::Info,
                    "Device was already active in pen; acknowledged request.".to_owned(),
                    "Already active — acknowledged".to_owned(),
                ),
                OwnerRequestAction::AutoAckedRevoked { .. } => (
                    LogLevel::Warn,
                    "Device was previously revoked; acknowledged request.".to_owned(),
                    "Previously revoked — acknowledged".to_owned(),
                ),
            };
            ActionReport::approval_report(
                vec![(level, log)],
                (level, toast),
                true,
                resolved_request,
                refresh_approvals_pen,
                None,
            )
        }
        ApprovalOutcome::DeclinedDrop { .. } => ActionReport::approval_report(
            vec![(LogLevel::Warn, "Declined join request.".to_owned())],
            (LogLevel::Warn, "Declined join request.".to_owned()),
            false,
            resolved_request,
            refresh_approvals_pen,
            None,
        ),
    }
}

#[cfg(test)]
mod doctor_runner_tests {
    use super::*;

    struct FakeDoctorRunner(Vec<DoctorCheckView>);

    impl DoctorRunner for FakeDoctorRunner {
        fn run_doctor<'a>(
            &'a self,
            _state_dir: &'a Path,
            _using_default_state_dir: bool,
            _config: &'a HogmanConfig,
            _allow_insecure_http: bool,
        ) -> DoctorFuture<'a> {
            let checks = self.0.clone();
            Box::pin(async move { checks })
        }
    }

    #[tokio::test]
    async fn execute_doctor_maps_runner_checks_into_activity_logs_and_toast() {
        let ctx = CommandContext {
            state_dir: PathBuf::from("/tmp/fake-tui-doctor"),
            using_default_state_dir: false,
            allow_insecure_http: false,
            config: HogmanConfig::default(),
            owner_unlock_cache: Arc::new(OwnerUnlockCache::new()),
        };
        let runner = Arc::new(FakeDoctorRunner(vec![
            DoctorCheckView {
                name: "relay".to_owned(),
                status: DoctorCheckStatus::Pass,
                detail: "reachable".to_owned(),
                remediation: None,
            },
            DoctorCheckView {
                name: "daemon".to_owned(),
                status: DoctorCheckStatus::Warn,
                detail: "not running".to_owned(),
                remediation: Some("run hogman daemon".to_owned()),
            },
            DoctorCheckView {
                name: "vault".to_owned(),
                status: DoctorCheckStatus::Fail,
                detail: "bad\x1b[31mperm".to_owned(),
                remediation: None,
            },
        ]));

        let report = execute_doctor(ctx, runner).await;
        assert!(report.focus_activity_tab);
        assert_eq!(
            report.toast,
            Some((
                LogLevel::Error,
                "Doctor: 1 pass, 1 warn, 1 fail (see Activity tab)".to_owned()
            ))
        );
        assert!(
            report
                .logs
                .iter()
                .any(|(lvl, msg)| *lvl == LogLevel::Ok && msg == "[PASS] relay: reachable")
        );
        assert!(
            report
                .logs
                .iter()
                .any(|(lvl, msg)| *lvl == LogLevel::Info && msg == "       fix: run hogman daemon")
        );
        assert!(
            report
                .logs
                .iter()
                .any(|(lvl, msg)| *lvl == LogLevel::Error && msg == "[FAIL] vault: badperm")
        );
    }
}
