//! Typed action executors, fail-closed mutation guards, and modal confirmation evaluators
//! for `hogman vt100`.
//!
//! Business logic delegates strictly to lower-layer helpers (`hogman_client_ops::ops::*`,
//! injected [`DoctorRunner`]). Every executor runs asynchronously with owned inputs so the event
//! loop stays non-blocking while mutations are in flight.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use hogman_dag::pobox::MailBody;
use hogman_dag::{AuthorityState, Ed25519PublicKey, GroupId, derive_pen_transport_key};
use zeroize::Zeroizing;

use crate::client_config::HogmanConfig;
use crate::daemon::AdminPenView;
use crate::ops::pobox::{
    load_or_hydrate_directory, send_direct_message, send_shout, sync_direct_inbox, sync_shouts,
    sync_shouts_with_options,
};
use crate::ops::pobox_door::{OwnerRequestAction, sweep_expired_doors, verify_typed_sas};
use crate::ops::{
    PenTarget, PublishHostShareRequest, PublishShareTarget, format_ct_log_visibility_notice,
    infer_publish_target, kick_devices, kick_devices_checked, load_device_hybrid_kem,
    load_master_seed_readonly, load_or_unwrap_verified_pen_gmk, load_owner_secret_key,
    load_verified_pen_gmk, publish_host_share, remove_host_share, resolve_pen,
    should_emit_ct_log_notice_before_write, sync_authority_state_from_registry, sync_pen_once,
    unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::client_state::{
    ClientStore, HotKeychain, OwnerCustodyKind, OwnerKeyVault, OwnerKeyVaultStore,
    OwnerUnlockCache, PenClientRecord, PenLifecycleStatus, SentDmEntry, UnlockedOwnerKeys,
    append_sent_dm_entry, open_hot_keychain, open_owner_vault_with_cache, seal_active_hgo1_bundle,
    sweep_expired_sealed_secrets, unseal_active_hgo1_bundle,
};

use super::pobox_door::{
    AddOwnCommitOutcome, commit_pobox_add_own_backfill, commit_pobox_add_own_forward,
    commit_pobox_join_approval, commit_pobox_join_backfill, commit_pobox_owner_device_add,
    decline_pobox_door_drop, inspect_pen_pending_approvals,
};
use super::sanitize::{format_safe_error, sanitize_single_line};
use super::state::{LogLevel, ModalState, PenPendingApprovals};

/// Outcome severity for one diagnostic check returned by [`DoctorRunner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorCheckStatus {
    Pass,
    Warn,
    Fail,
}

/// Owned diagnostic check view rendered by `hogman vt100` in the `Activity` tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheckView {
    pub name: String,
    pub status: DoctorCheckStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

/// Boxed `Send` future alias returned by [`DoctorRunner::run_doctor`].
pub type DoctorFuture<'a> = Pin<Box<dyn Future<Output = Vec<DoctorCheckView>> + Send + 'a>>;

/// Callback interface allowing `hogman-cli` to inject `hogman doctor` execution into `hogman-tui`
/// without creating a dependency cycle from `hogman-tui` back to `hogman-cli::doctor`.
pub trait DoctorRunner: Send + Sync {
    fn run_doctor<'a>(
        &'a self,
        state_dir: &'a Path,
        using_default_state_dir: bool,
        config: &'a HogmanConfig,
        allow_insecure_http: bool,
    ) -> DoctorFuture<'a>;
}

/// Owned execution context passed into async action tasks spawned from the `vt100` event loop.
#[derive(Debug, Clone)]
pub struct CommandContext {
    pub state_dir: PathBuf,
    pub using_default_state_dir: bool,
    pub allow_insecure_http: bool,
    pub config: HogmanConfig,
    pub owner_unlock_cache: Arc<OwnerUnlockCache>,
}

/// Evaluated operator decision for an active confirmation modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalConfirmDecision {
    Confirmed,
    Declined,
    Invalid(String),
}

/// Structured result emitted by a typed async action executor.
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
        let log_clean = sanitize_single_line(&log_msg.into());
        let toast_clean = sanitize_single_line(&toast_msg.into());
        Self {
            logs: vec![(LogLevel::Error, log_clean)],
            toast: Some((LogLevel::Error, toast_clean)),
            ..Self::default()
        }
    }
}

/// Opens [`ClientStore`], [`HotKeychain`], and [`OwnerKeyVault`] (sharing
/// `ctx.owner_unlock_cache`) for `ctx`, mapping I/O failures to a sanitized [`ActionReport`] error.
fn open_store_and_keychains(
    ctx: &CommandContext,
) -> Result<(ClientStore, HotKeychain, OwnerKeyVault), Box<ActionReport>> {
    let store = ClientStore::open(ctx.state_dir.clone()).map_err(|err| {
        Box::new(ActionReport::error(
            "Failed opening local store",
            format_safe_error("Failed opening store", err),
        ))
    })?;
    let hot = open_hot_keychain(&ctx.state_dir).map_err(|err| {
        Box::new(ActionReport::error(
            "Failed opening hot keychain",
            format_safe_error("Failed opening hot keychain", err),
        ))
    })?;
    let owner =
        open_owner_vault_with_cache(&ctx.state_dir, Arc::clone(&ctx.owner_unlock_cache)).map_err(
            |err| {
                Box::new(ActionReport::error(
                    "Failed opening owner vault",
                    format_safe_error("Failed opening owner vault", err),
                ))
            },
        )?;
    Ok((store, hot, owner))
}

/// Unlocks a password-sealed `HGO1` owner vault (or promotes a matching sealed
/// `pending-owner-vault`) off the async TUI event loop via `tokio::task::spawn_blocking`,
/// caching the unlocked bundle in `ctx.owner_unlock_cache`.
pub async fn execute_unlock_owner_vault(
    ctx: CommandContext,
    pen_slug: String,
    group_id_hex: String,
    password: Zeroizing<String>,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        let gid = GroupId::from_hex(&group_id_hex)
            .map_err(|err| format_safe_error("Invalid group_id", err))?;
        let mut store = ClientStore::open(ctx.state_dir.clone())
            .map_err(|err| format_safe_error("Failed opening store", err))?;
        let vault =
            open_owner_vault_with_cache(&ctx.state_dir, Arc::clone(&ctx.owner_unlock_cache))
                .map_err(|err| format_safe_error("Failed opening owner vault", err))?;
        let rec = store
            .get_pen(&gid)
            .cloned()
            .ok_or_else(|| format!("Pen '{}' not found in local store.", sanitize_single_line(&pen_slug)))?;
        let auth_state = store
            .load_pen_authority_log_readonly(&gid)
            .ok()
            .flatten();
        let effective_pk_owner = auth_state
            .as_ref()
            .map_or(rec.pk_owner, |st| st.pk_owner());

        let info = vault
            .inspect_owner_state(gid)
            .map_err(|err| format_safe_error("Failed inspecting owner vault", err))?;
        info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)
            .map_err(|err| sanitize_single_line(&err.to_string()))?;

        // Handle crash-recovery promotion of matching sealed `pending-owner-vault` directly.
        let pending_matches_pk = info
            .staged_sk
            .as_ref()
            .is_some_and(|s| s.sealed && s.pending_pk_owner == Some(effective_pk_owner));
        if pending_matches_pk {
            let pending = vault
                .unlock_pending_vault(gid, &password)
                .map_err(|err| match err {
                    crate::CliError::WrongOwnerPassword => {
                        "Wrong owner password — try again.".to_owned()
                    }
                    other => sanitize_single_line(&other.to_string()),
                })?
                .ok_or_else(|| "Pending owner vault vanished while unlocking.".to_owned())?;
            let sk_owner = pending
                .pending_sk_owner
                .ok_or_else(|| "Pending owner vault missing signing key.".to_owned())?;
            if sk_owner.public_key() != effective_pk_owner {
                return Err(
                    "Pending owner vault key does not match verified Layer-0 owner key.".to_owned(),
                );
            }
            let owner_kem = pending.pending_owner_kem;
            let active_sealed =
                seal_active_hgo1_bundle(gid, &sk_owner, owner_kem.as_ref(), &password)
                    .map_err(|err| format_safe_error("Failed sealing active vault", err))?;
            let _ = unseal_active_hgo1_bundle(gid, &active_sealed, &password)
                .map_err(|err| format_safe_error("Failed verifying active vault", err))?;
            store
                .mutate_pen_with_locked_post_commit(
                    &gid,
                    None,
                    |r| {
                        r.owner_vault_sealed = true;
                        Ok(())
                    },
                    |_, _| {
                        vault.write_sealed_active_owner_vault(gid, &active_sealed)?;
                        vault.delete_sealed_pending_owner_vault(gid)?;
                        let _ = vault.wipe_legacy_plaintext_owner_files(gid)?;
                        Ok(())
                    },
                )
                .map_err(|err| format_safe_error("Failed promoting pending owner vault", err))?;
            ctx.owner_unlock_cache.insert_unlocked(
                gid,
                UnlockedOwnerKeys {
                    sk_owner,
                    owner_kem,
                },
            );
            return Ok(rec.pen_slug);
        }

        if info.custody != OwnerCustodyKind::PasswordSealed {
            return Ok(rec.pen_slug);
        }
        let unlocked = vault
            .unlock_active_vault(gid, &password)
            .map_err(|err| match err {
                crate::CliError::WrongOwnerPassword => {
                    "Wrong owner password — try again.".to_owned()
                }
                other => sanitize_single_line(&other.to_string()),
            })?
            .ok_or_else(|| "Sealed owner vault not found on disk.".to_owned())?;
        ctx.owner_unlock_cache.insert_unlocked(gid, unlocked);
        Ok(rec.pen_slug)
    })
    .await
    .map_err(|err| format_safe_error("Vault unlock task failed", err))?
}

/// Fail-closed lifecycle guard against local [`PenClientRecord`] state before sending messages.
fn check_pen_record_mutable(rec: &PenClientRecord) -> Result<(), String> {
    let slug = sanitize_single_line(&rec.pen_slug);
    if rec.is_pending_delete() {
        return Err(format!(
            "Pen '{slug}' is pending deletion — cancel with `hogman pen cancel-delete {slug}` first."
        ));
    }
    if rec.is_quarantined() {
        return Err(format!(
            "Pen '{slug}' is quarantined — recover with `hogman recover --pen {slug}` before mutating."
        ));
    }
    if matches!(rec.status, PenLifecycleStatus::Frozen { .. }) {
        return Err(format!(
            "Pen '{slug}' is frozen — recover with `hogman recover --pen {slug}` before mutating."
        ));
    }
    if rec.head_seq == 0 {
        return Err(format!(
            "Pen '{slug}' is pending initial approval (seq=0) — wait for approval and sync first."
        ));
    }
    Ok(())
}

/// Fail-closed lifecycle guard against synced Layer-0 [`AuthorityState`] before sending messages.
fn check_authority_state_mutable(pen_slug: &str, state: &AuthorityState) -> Result<(), String> {
    let slug = sanitize_single_line(pen_slug);
    if state.is_pending_delete() {
        return Err(format!(
            "Pen '{slug}' is pending deletion — cancel with `hogman pen cancel-delete {slug}` first."
        ));
    }
    if state.is_frozen() {
        return Err(format!(
            "Pen '{slug}' is frozen — recover with `hogman recover --pen {slug}` before mutating."
        ));
    }
    Ok(())
}

/// Formats the stderr reconciliation notice printed when `Ctrl-C` interrupts an in-flight
/// commit (`N4`).
pub fn format_in_flight_interrupt_warning(op: &str) -> String {
    format!("Interrupted during {op}; run `hogman sync` to reconcile local state.")
}

/// Fail-closed mutation guard blocking `o`, `a`, `x`, `n`, `m`, and `s` on `pending_delete`,
/// `frozen`, `quarantined`, and `pending` (`head_seq == 0`) pens.
///
/// Closing a door (`c`) intentionally bypasses this guard so operators can always wipe local
/// door secrets.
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

/// Evaluates an operator's typed confirmation input for a security/destructive modal strictly
/// fail-closed:
/// - `ApproveKnock` (`JoinPen`) / `ApproveOwnerDeviceAdd` / `RemoveShare`: typed `y`/`yes`
///   (case-insensitive) confirms; `n`/`no` declines (for approval modals); anything else
///   (including empty) is invalid.
/// - `ApproveKnock` (`AddOwnDevice`) / `ApproveOwnDeviceBackfill`: requires exact typed 6-digit
///   SAS (constant-time match via `verify_typed_sas`; bare `y` is rejected); `n`/`no` declines.
/// - `ApproveBackfill`: requires exact case-sensitive `OWNER-HANDLE` on owner-handle collisions,
///   or typed `y`/`yes` otherwise; `n`/`no` declines.
/// - `ApproveEscalation`: requires exact case-sensitive `SERVER` or `OWNER-HANDLE`; `n`/`no`
///   declines.
/// - `KickDevice`: requires exact case-sensitive `KICK` when `require_exact_kick` (`[HOST]` or
///   secondary owner-handle), or typed `y`/`yes`/`KICK` for personal non-owner-handle devices.
pub fn evaluate_modal_confirmation(modal: &ModalState, raw_input: &str) -> ModalConfirmDecision {
    let trimmed = raw_input.trim();
    match modal {
        ModalState::ApproveKnock {
            door_kind,
            sas_code,
            ..
        } => {
            if trimmed.eq_ignore_ascii_case("n") || trimmed.eq_ignore_ascii_case("no") {
                ModalConfirmDecision::Declined
            } else if *door_kind == hogman_dag::pobox::DoorKind::AddOwnDevice {
                if verify_typed_sas(sas_code, trimmed) {
                    ModalConfirmDecision::Confirmed
                } else {
                    ModalConfirmDecision::Invalid(
                        "Type the matching 6-digit verify code to continue (or n to decline)."
                            .to_owned(),
                    )
                }
            } else if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
                ModalConfirmDecision::Confirmed
            } else {
                ModalConfirmDecision::Invalid(
                    "Type y to approve or n to decline (bare Enter never approves).".to_owned(),
                )
            }
        }
        ModalState::ApproveEscalation {
            required_token,
            restore_member_id,
            ..
        } => {
            if trimmed == *required_token {
                ModalConfirmDecision::Confirmed
            } else if trimmed.eq_ignore_ascii_case("n") || trimmed.eq_ignore_ascii_case("no") {
                ModalConfirmDecision::Declined
            } else if restore_member_id.is_some() {
                ModalConfirmDecision::Invalid(format!(
                    "Must type exact handle '{required_token}' to confirm identity restore (or type n to decline)."
                ))
            } else {
                ModalConfirmDecision::Invalid(format!(
                    "Must match exact case-sensitive token: {required_token} (or type n to decline)."
                ))
            }
        }
        ModalState::ApproveOwnerDeviceAdd { .. } => {
            if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
                ModalConfirmDecision::Confirmed
            } else if trimmed.eq_ignore_ascii_case("n") || trimmed.eq_ignore_ascii_case("no") {
                ModalConfirmDecision::Declined
            } else {
                ModalConfirmDecision::Invalid("Type y to approve or n to skip.".to_owned())
            }
        }
        ModalState::ApproveBackfill {
            handle,
            is_owner_handle_collision,
            pending_restore_member_id,
            ..
        } => {
            if pending_restore_member_id.is_some() {
                let required_handle = hogman_dag::normalize_member_handle_for_write(handle)
                    .unwrap_or_else(|_| handle.clone());
                if trimmed == required_handle {
                    ModalConfirmDecision::Confirmed
                } else if trimmed.eq_ignore_ascii_case("n") || trimmed.eq_ignore_ascii_case("no") {
                    ModalConfirmDecision::Declined
                } else {
                    ModalConfirmDecision::Invalid(format!(
                        "Identity restore backfill requires typing exact handle '{required_handle}' (or n to skip)."
                    ))
                }
            } else if trimmed.eq_ignore_ascii_case("n") || trimmed.eq_ignore_ascii_case("no") {
                ModalConfirmDecision::Declined
            } else if *is_owner_handle_collision {
                if trimmed == "OWNER-HANDLE" {
                    ModalConfirmDecision::Confirmed
                } else {
                    ModalConfirmDecision::Invalid(
                        "Owner-handle collision requires exact case-sensitive OWNER-HANDLE (or n to skip)."
                            .to_owned(),
                    )
                }
            } else if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
                ModalConfirmDecision::Confirmed
            } else {
                ModalConfirmDecision::Invalid(
                    "Type y to backfill directory or n to skip.".to_owned(),
                )
            }
        }
        ModalState::ApproveOwnDeviceBackfill { sas_code, .. } => {
            if trimmed.eq_ignore_ascii_case("n") || trimmed.eq_ignore_ascii_case("no") {
                ModalConfirmDecision::Declined
            } else if verify_typed_sas(sas_code, trimmed) {
                ModalConfirmDecision::Confirmed
            } else {
                ModalConfirmDecision::Invalid(
                    "Type the matching 6-digit verify code to backfill directory (or n to skip)."
                        .to_owned(),
                )
            }
        }
        ModalState::KickDevice {
            require_exact_kick, ..
        } => {
            if *require_exact_kick {
                if trimmed == "KICK" {
                    ModalConfirmDecision::Confirmed
                } else {
                    ModalConfirmDecision::Invalid(
                        "Server or owner-handle devices require exact case-sensitive KICK (Esc cancels)."
                            .to_owned(),
                    )
                }
            } else if trimmed == "KICK"
                || trimmed.eq_ignore_ascii_case("y")
                || trimmed.eq_ignore_ascii_case("yes")
            {
                ModalConfirmDecision::Confirmed
            } else {
                ModalConfirmDecision::Invalid("Type y or KICK to revoke (Esc cancels).".to_owned())
            }
        }
        ModalState::KickMember {
            require_exact_kick, ..
        } => {
            if *require_exact_kick {
                if trimmed == "KICK" {
                    ModalConfirmDecision::Confirmed
                } else {
                    ModalConfirmDecision::Invalid(
                        "Members with [HOST] devices require exact case-sensitive KICK (Esc cancels)."
                            .to_owned(),
                    )
                }
            } else if trimmed == "KICK"
                || trimmed.eq_ignore_ascii_case("y")
                || trimmed.eq_ignore_ascii_case("yes")
            {
                ModalConfirmDecision::Confirmed
            } else {
                ModalConfirmDecision::Invalid(
                    "Type y or KICK to revoke all listed devices (Esc cancels).".to_owned(),
                )
            }
        }
        ModalState::RemoveShare { .. } => {
            if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
                ModalConfirmDecision::Confirmed
            } else {
                ModalConfirmDecision::Invalid(
                    "Type y + Enter to remove share (Esc cancels).".to_owned(),
                )
            }
        }
        _ => ModalConfirmDecision::Invalid("Not a confirmation modal.".to_owned()),
    }
}

/// Revokes a single device identified by its exact 64-hex Ed25519 public key.
///
/// Refuses to kick the local active owner device with `hogman recover` guidance.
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
    let (mut store, hot, owner) = match open_store_and_keychains(&ctx) {
        Ok(triple) => triple,
        Err(report) => return *report,
    };
    let rec = match resolve_pen(&store, &pen_slug) {
        Ok(r) => r.clone(),
        Err(err) => {
            return ActionReport::error(
                "Pen not found",
                format_safe_error("Kick lookup failed", err),
            );
        }
    };
    if device_pk == rec.device_pubkey {
        let msg = "Cannot kick this active owner device — use hogman recover";
        return ActionReport::error(msg, msg);
    }

    match kick_devices(
        &mut store,
        &hot,
        &owner,
        &pen_slug,
        &[device_pk],
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(out) => {
            let msg = format!(
                "Revoked {} in pen '{}' (seq={}, new gmk_epoch={}).",
                sanitize_single_line(&target_summary),
                sanitize_single_line(&out.pen_slug),
                out.entry_seq,
                out.gmk_epoch
            );
            ActionReport {
                logs: vec![(LogLevel::Ok, msg)],
                toast: Some((
                    LogLevel::Ok,
                    format!(
                        "Kicked {} (GMK epoch {})",
                        sanitize_single_line(&target_summary),
                        out.gmk_epoch
                    ),
                )),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Kick failed", err);
            ActionReport {
                logs: vec![(LogLevel::Error, msg.clone())],
                toast: Some((LogLevel::Error, msg)),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
    }
}

/// Atomically revokes all expected active devices for `handle` in `pen_slug` with commit-time
/// TOCTOU device-set and owner-handle verification (`#6372`, `#6374`).
pub async fn execute_kick_member(
    ctx: CommandContext,
    pen_slug: String,
    handle: String,
    expected_pks: Vec<Ed25519PublicKey>,
) -> ActionReport {
    if expected_pks.is_empty() {
        let msg = "No active devices to revoke.";
        return ActionReport::error(msg, msg);
    }
    let (mut store, hot, owner) = match open_store_and_keychains(&ctx) {
        Ok(triple) => triple,
        Err(report) => return *report,
    };
    let rec = match resolve_pen(&store, &pen_slug) {
        Ok(r) => r.clone(),
        Err(err) => {
            return ActionReport::error(
                "Pen not found",
                format_safe_error("Kick lookup failed", err),
            );
        }
    };
    if expected_pks.contains(&rec.device_pubkey) {
        let msg = "Cannot kick this active owner device — use hogman recover";
        return ActionReport::error(msg, msg);
    }

    match kick_devices_checked(
        &mut store,
        &hot,
        &owner,
        &pen_slug,
        &expected_pks,
        Some(&handle),
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(out) => {
            let count = out.revoked_devices.len();
            let noun = if count == 1 { "device" } else { "devices" };
            let safe_handle = sanitize_single_line(&handle);
            let msg = format!(
                "Revoked @{safe_handle} ({count} {noun}) in pen '{}' (seq={}, new gmk_epoch={}).",
                sanitize_single_line(&out.pen_slug),
                out.entry_seq,
                out.gmk_epoch
            );
            ActionReport {
                logs: vec![(LogLevel::Ok, msg)],
                toast: Some((
                    LogLevel::Ok,
                    format!(
                        "Kicked @{safe_handle} ({count} {noun}, GMK epoch {})",
                        out.gmk_epoch
                    ),
                )),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Kick failed", err);
            ActionReport {
                logs: vec![(LogLevel::Error, msg.clone())],
                toast: Some((LogLevel::Error, msg)),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
    }
}

/// Publishes a new local share on the active host (`slug`, `target`, optional `display_name`).
///
/// Fails closed if this device is not an active host.
pub async fn execute_share_publish(
    ctx: CommandContext,
    pen_slug: String,
    slug: String,
    raw_target: String,
    _display_name: Option<String>,
) -> ActionReport {
    let target = match infer_publish_target(&raw_target) {
            Ok(t) => t,
            Err(err) => {
                let msg = format_safe_error("Invalid share target", err);
                return ActionReport::error(msg.clone(), msg);
            }
        };
    let (mut store, hot, _owner) = match open_store_and_keychains(&ctx) {
        Ok(triple) => triple,
        Err(report) => return *report,
    };
    let rec = match resolve_pen(&store, &pen_slug) {
        Ok(r) => r.clone(),
        Err(err) => {
            let msg = format_safe_error("Pen lookup failed", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };
    let is_local_host = store
        .load_pen_authority_log(&rec.group_id)
        .ok()
        .flatten()
        .is_some_and(|st| st.is_host_active(&rec.device_pubkey));
    if !is_local_host {
        let msg = format!(
            "This device is not an active host server for '{}' — publish shares from a host device.",
            sanitize_single_line(&pen_slug)
        );
        return ActionReport::error(msg.clone(), msg);
    }

    let emit_ct_notice = matches!(
        target,
        PublishShareTarget::Web { .. } | PublishShareTarget::Folder { .. }
    ) && should_emit_ct_log_notice_before_write(&store, &ctx.state_dir, &rec.group_id);

    let pen_target = PenTarget { pen_slug };
    match publish_host_share(
        &mut store,
        &hot,
        PublishHostShareRequest {
            pen_target,
            slug,
            target,
            direct_only: false,
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: ctx.allow_insecure_http,
        },
    )
    .await
    {
        Ok(out) => {
            let log_msg = format!(
                "Published '{}' -> {} (seq={}, synced={}).",
                sanitize_single_line(&out.slug),
                sanitize_single_line(&out.url),
                out.shares_seq,
                out.registry_synced,
            );
            let mut logs = vec![(LogLevel::Ok, log_msg)];
            if emit_ct_notice && out.kind.requires_cert_grant() {
                logs.push((
                    LogLevel::Info,
                    format_ct_log_visibility_notice(&out.fqdn),
                ));
                let _ = store.mutate_pen_atomic(&out.group_id, |r| {
                    r.ct_log_notice_shown = true;
                    Ok(())
                });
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
        Err(err) => {
            let msg = format_safe_error("Share publish failed", err);
            ActionReport::error(msg.clone(), msg)
        }
    }
}

/// Removes a locally hosted share on this device.
pub async fn execute_share_remove(
    ctx: CommandContext,
    pen_slug: String,
    slug: String,
) -> ActionReport {
    let (mut store, hot, _owner) = match open_store_and_keychains(&ctx) {
        Ok(triple) => triple,
        Err(report) => return *report,
    };
    let pen_target = PenTarget { pen_slug };
    match remove_host_share(
        &mut store,
        &hot,
        &pen_target,
        &slug,
        None,
        false,
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(out) => {
            let log_msg = format!(
                "Removed share '{}' ({}) (seq={}, synced={}).",
                sanitize_single_line(&out.slug),
                sanitize_single_line(&out.fqdn),
                out.shares_seq,
                out.registry_synced,
            );
            ActionReport {
                logs: vec![(LogLevel::Ok, log_msg)],
                toast: Some((
                    LogLevel::Ok,
                    format!("Removed share '{}'", sanitize_single_line(&out.slug)),
                )),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Remove share failed", err);
            ActionReport::error(msg.clone(), msg)
        }
    }
}

/// Syncs active pen authority + local PO Box inbox + pending approvals (`auto_handle_recovery = true`).
pub async fn execute_sync_pen(ctx: CommandContext, pen_slug: String) -> ActionReport {
    let mut report = ActionReport {
        refresh_snapshot: true,
        ..ActionReport::default()
    };

    let (mut store, hot, owner) = match open_store_and_keychains(&ctx) {
        Ok(triple) => triple,
        Err(report) => return *report,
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
                let msg = format!(
                    "Pen '{slug}' is pending deletion (seq={}). Cancel within 72h with `hogman pen cancel-delete {slug}`.",
                    out.head_seq
                );
                report.logs.push((LogLevel::Warn, msg));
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
        Err(err) => {
            let msg = format_safe_error("Sync failed", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };

    if !is_pending_delete {
        let inbox_res = execute_sync_inbox(ctx.clone(), pen_slug.clone()).await;
        report.logs.extend(inbox_res.logs);

        let approvals_res = execute_refresh_approvals(ctx, pen_slug, true).await;
        report.logs.extend(approvals_res.logs);
        report.updated_approvals = approvals_res.updated_approvals;
    }

    report
}

/// Runs `hogman doctor` diagnostics via `doctor_runner` and returns formatted lines for `Activity`.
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
    let mut ok_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;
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
    let toast_msg =
        format!("Doctor: {ok_count} pass, {warn_count} warn, {fail_count} fail (see Activity tab)");
    ActionReport {
        logs,
        toast: Some((toast_level, toast_msg)),
        focus_activity_tab: true,
        ..ActionReport::default()
    }
}

/// Seals and sends a Direct Message (`TextMessage`) to `@recipient_handle`, explicitly surfacing
/// partial delivery (`accepted` vs `rejected` devices).
pub async fn execute_send_dm(
    ctx: CommandContext,
    pen_slug: String,
    recipient_handle: String,
    body_text: String,
) -> ActionReport {
    let recipient = recipient_handle.trim().trim_start_matches('@').to_owned();
    if recipient.is_empty() {
        return ActionReport::error(
            "Recipient @handle is required",
            "DM canceled: empty handle.",
        );
    }
    if body_text.trim().is_empty() {
        return ActionReport::error("Message cannot be empty", "DM canceled: empty message.");
    }

    let (mut store, hot, _owner) = match open_store_and_keychains(&ctx) {
        Ok(triple) => triple,
        Err(report) => return *report,
    };
    let rec = match resolve_pen(&store, &pen_slug) {
        Ok(r) => r.clone(),
        Err(err) => {
            let msg = format_safe_error("Pen lookup failed", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };
    if let Err(msg) = check_pen_record_mutable(&rec) {
        return ActionReport::error(msg.clone(), msg);
    }
    let now_unix = unix_now_secs();
    if let Err(err) = sweep_expired_doors(&store, &hot) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors before DM");
    }
    if let Err(err) = sweep_expired_sealed_secrets(&store, &rec.group_id, now_unix) {
        tracing::warn!(
            pen = %rec.pen_slug,
            %err,
            "failed sweeping expired sealed secrets before DM"
        );
    }
    let master_seed = match load_master_seed_readonly(&hot) {
        Ok(m) => m,
        Err(err) => {
            let msg = format_safe_error("Failed loading master seed", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client = match RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    ) {
        Ok(c) => c,
        Err(err) => {
            let msg = format_safe_error("Failed creating registry client", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };
    let (state, _) =
        match sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id)
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let msg = format_safe_error("Authority sync failed before DM", err);
                return ActionReport::error(msg.clone(), msg);
            }
        };
    if let Err(msg) = check_authority_state_mutable(&rec.pen_slug, &state) {
        return ActionReport::error(msg.clone(), msg);
    }
    if let Err(err) =
        load_or_unwrap_verified_pen_gmk(&mut store, &hot, &client, &sk_device, &state).await
    {
        let msg = format_safe_error("Failed loading pen GMK before DM", err);
        return ActionReport::error(msg.clone(), msg);
    }
    let dir = match load_or_hydrate_directory(&store, &hot, &state, Some(&client), &sk_device).await
    {
        Ok(d) => d,
        Err(err) => {
            let msg = format_safe_error("Failed loading directory before DM", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };

    let sent_body = body_text.clone();
    match send_direct_message(
        &client,
        &sk_device,
        &state,
        &dir,
        &recipient,
        MailBody::TextMessage(body_text),
        now_unix,
    )
    .await
    {
        Ok(out) => {
            let safe_recipient = sanitize_single_line(&recipient);
            let accepted = out.accepted_msg_ids.len();
            let total = out.target_devices.len();
            let mut logs = Vec::new();
            if accepted > 0
                && let Some(first_msg_id) = out.accepted_msg_ids.first()
                && let Err(err) = append_sent_dm_entry(
                    &store,
                    &rec.group_id,
                    SentDmEntry {
                        msg_id_hex: hex::encode(first_msg_id),
                        recipient: recipient.clone(),
                        sent_at_unix: now_unix,
                        body_text: sent_body,
                        delivered_devices: accepted,
                    },
                )
            {
                logs.push((
                    LogLevel::Warn,
                    format_safe_error("Could not persist local sent DM echo", err),
                ));
            }
            let summary =
                format!("Sent DM to @{safe_recipient} ({accepted}/{total} device(s) accepted).");
            let level = if out.rejected.is_empty() {
                LogLevel::Ok
            } else {
                LogLevel::Warn
            };
            logs.push((level, summary));
            for rej in &out.rejected {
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
            let toast_msg = if out.rejected.is_empty() {
                format!("Sent DM to @{safe_recipient} ({accepted}/{total} accepted)")
            } else {
                format!(
                    "DM to @{safe_recipient}: {accepted}/{total} accepted, {} rejected (see Activity)",
                    out.rejected.len()
                )
            };
            ActionReport {
                logs,
                toast: Some((level, toast_msg)),
                refresh_snapshot: accepted > 0,
                focus_messages_tab: out.rejected.is_empty(),
                focus_activity_tab: !out.rejected.is_empty(),
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Send DM failed", err);
            ActionReport::error(msg.clone(), msg)
        }
    }
}

/// Seals and sends a `#pen` shout (with owner-only `pinned` flag).
pub async fn execute_send_shout(
    ctx: CommandContext,
    pen_slug: String,
    body_text: String,
    pinned: bool,
) -> ActionReport {
    if body_text.trim().is_empty() {
        return ActionReport::error(
            "Shout text cannot be empty",
            "Shout canceled: empty message.",
        );
    }

    let (mut store, hot, owner) = match open_store_and_keychains(&ctx) {
        Ok(triple) => triple,
        Err(report) => return *report,
    };
    let rec = match resolve_pen(&store, &pen_slug) {
        Ok(r) => r.clone(),
        Err(err) => {
            let msg = format_safe_error("Pen lookup failed", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };
    if let Err(msg) = check_pen_record_mutable(&rec) {
        return ActionReport::error(msg.clone(), msg);
    }
    let now_unix = unix_now_secs();
    if let Err(err) = sweep_expired_doors(&store, &hot) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors before shout");
    }
    if let Err(err) = sweep_expired_sealed_secrets(&store, &rec.group_id, now_unix) {
        tracing::warn!(
            pen = %rec.pen_slug,
            %err,
            "failed sweeping expired sealed secrets before shout"
        );
    }
    let master_seed = match load_master_seed_readonly(&hot) {
        Ok(m) => m,
        Err(err) => {
            let msg = format_safe_error("Failed loading master seed", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let sk_sender = if pinned {
        match load_owner_secret_key(&owner, rec.group_id) {
            Ok(sk) => sk,
            Err(_) => {
                let msg = "Pinned shouts require the pen owner signing key.";
                return ActionReport::error(msg, msg);
            }
        }
    } else {
        sk_device.clone()
    };

    let client = match RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    ) {
        Ok(c) => c,
        Err(err) => {
            let msg = format_safe_error("Failed creating registry client", err);
            return ActionReport::error(msg.clone(), msg);
        }
    };
    let (state, _) =
        match sync_authority_state_from_registry(&mut store, &client, &sk_sender, &rec.group_id)
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let msg = format_safe_error("Authority sync failed before shout", err);
                return ActionReport::error(msg.clone(), msg);
            }
        };
    if let Err(msg) = check_authority_state_mutable(&rec.pen_slug, &state) {
        return ActionReport::error(msg.clone(), msg);
    }
    let gmk = match load_verified_pen_gmk(&hot, &state) {
        Ok(g) => g,
        Err(_) => {
            match load_or_unwrap_verified_pen_gmk(&mut store, &hot, &client, &sk_device, &state)
                .await
            {
                Ok(g) => g,
                Err(err) => {
                    let msg = format_safe_error("Failed loading pen GMK before shout", err);
                    return ActionReport::error(msg.clone(), msg);
                }
            }
        }
    };

    match send_shout(
        &client, &sk_sender, &state, &gmk, &body_text, pinned, now_unix,
    )
    .await
    {
        Ok(out) => {
            // Pull our own shout right back into local `inbox.json` so `Messages` updates immediately.
            if let Err(err) = sync_shouts(&client, &store, &state, &gmk, &sk_device, now_unix).await
            {
                tracing::warn!(
                    pen = %rec.pen_slug,
                    %err,
                    "failed syncing shouts back into local inbox immediately after posting shout"
                );
            }
            let safe_pen = sanitize_single_line(&rec.pen_slug);
            let label = if out.pinned { "pinned shout" } else { "shout" };
            let msg = format!(
                "Posted {label} #{} to #{safe_pen} (epoch {}).",
                out.seq, out.gmk_epoch
            );
            ActionReport {
                logs: vec![(LogLevel::Ok, msg.clone())],
                toast: Some((LogLevel::Ok, msg)),
                refresh_snapshot: true,
                focus_messages_tab: true,
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Send shout failed", err);
            ActionReport::error(msg.clone(), msg)
        }
    }
}

/// Syncs direct PO Box inbox + `#pen` shouts into local `pobox/<gid>/inbox.json` and metadata
/// indexes (never decrypting sealed secrets or reading raw agent result bytes).
pub async fn execute_sync_inbox(ctx: CommandContext, pen_slug: String) -> ActionReport {
    let mut logs = Vec::new();
    let (mut store, hot, _owner) = match open_store_and_keychains(&ctx) {
        Ok(triple) => triple,
        Err(report) => return *report,
    };
    let rec = match resolve_pen(&store, &pen_slug) {
        Ok(r) => r.clone(),
        Err(err) => {
            return ActionReport::error(
                "Pen not found",
                format_safe_error("Inbox sync lookup failed", err),
            );
        }
    };
    let now_unix = unix_now_secs();
    if let Err(err) = sweep_expired_sealed_secrets(&store, &rec.group_id, now_unix) {
        tracing::warn!(
            pen = %rec.pen_slug,
            %err,
            "failed sweeping expired sealed secrets before inbox sync"
        );
    }
    let master_seed = match load_master_seed_readonly(&hot) {
        Ok(m) => m,
        Err(err) => {
            logs.push((
                LogLevel::Warn,
                format_safe_error("Inbox sync skipped (master seed)", err),
            ));
            return ActionReport {
                logs,
                ..ActionReport::default()
            };
        }
    };
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client = match RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    ) {
        Ok(c) => c,
        Err(err) => {
            logs.push((
                LogLevel::Warn,
                format_safe_error("Inbox sync skipped (registry client)", err),
            ));
            return ActionReport {
                logs,
                ..ActionReport::default()
            };
        }
    };
    let (mut state, _) =
        match sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id)
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                logs.push((
                    LogLevel::Warn,
                    format_safe_error("Inbox sync skipped (authority)", err),
                ));
                return ActionReport {
                    logs,
                    ..ActionReport::default()
                };
            }
        };

    match load_device_hybrid_kem(&hot, rec.group_id) {
        Ok(device_kp) => {
            match sync_direct_inbox(&client, &store, &state, &sk_device, &device_kp, now_unix).await
            {
                Ok(out) => {
                    let total_new =
                        out.accepted_text + out.accepted_secrets + out.accepted_agent_results;
                    if total_new > 0 {
                        logs.push((
                            LogLevel::Info,
                            format!(
                                "Inbox sync '{}': {total_new} new direct item(s) ({} msg, {} secret, {} agent).",
                                sanitize_single_line(&rec.pen_slug),
                                out.accepted_text,
                                out.accepted_secrets,
                                out.accepted_agent_results,
                            ),
                        ));
                    }
                }
                Err(err) => {
                    logs.push((
                        LogLevel::Warn,
                        format_safe_error("Direct inbox sync failed", err),
                    ));
                }
            }
        }
        Err(err) => {
            logs.push((
                LogLevel::Warn,
                format_safe_error("Device encryption key unavailable for direct inbox", err),
            ));
        }
    }

    match load_or_unwrap_verified_pen_gmk(&mut store, &hot, &client, &sk_device, &state).await
    {
        Ok(gmk) => match sync_shouts(&client, &store, &state, &gmk, &sk_device, now_unix).await {
            Ok(out) if out.needs_layer0_resync => {
                match sync_authority_state_from_registry(
                    &mut store,
                    &client,
                    &sk_device,
                    &rec.group_id,
                )
                .await
                {
                    Ok((resynced, _)) => {
                        state = resynced;
                        match load_or_unwrap_verified_pen_gmk(
                            &mut store, &hot, &client, &sk_device, &state,
                        )
                        .await
                        {
                            Ok(new_gmk) => {
                                if let Err(err) = sync_shouts_with_options(
                                    &client,
                                    &store,
                                    &state,
                                    &new_gmk,
                                    &sk_device,
                                    now_unix,
                                    &out.future_epoch_seqs,
                                )
                                .await
                                {
                                    tracing::warn!(
                                        pen = %rec.pen_slug,
                                        %err,
                                        "shout retry sync failed after Layer-0 resync"
                                    );
                                    logs.push((
                                        LogLevel::Warn,
                                        format_safe_error("Shout retry sync failed", err),
                                    ));
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    pen = %rec.pen_slug,
                                    %err,
                                    "failed unwrapping pen GMK after Layer-0 resync for future-epoch shout"
                                );
                                logs.push((
                                    LogLevel::Warn,
                                    format_safe_error(
                                        "Pen GMK unwrap failed after Layer-0 resync",
                                        err,
                                    ),
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            pen = %rec.pen_slug,
                            %err,
                            "Layer-0 resync failed for future-epoch shout"
                        );
                        logs.push((
                            LogLevel::Warn,
                            format_safe_error("Layer-0 resync failed for shout epoch", err),
                        ));
                    }
                }
            }
            Ok(out) => {
                if out.accepted > 0 {
                    logs.push((
                        LogLevel::Info,
                        format!(
                            "Synced {} new shout(s) for '#{}'.",
                            out.accepted,
                            sanitize_single_line(&rec.pen_slug)
                        ),
                    ));
                }
            }
            Err(err) => {
                logs.push((LogLevel::Warn, format_safe_error("Shout sync failed", err)));
            }
        },
        Err(err) => {
            logs.push((
                LogLevel::Warn,
                format_safe_error("GMK unavailable for shout sync", err),
            ));
        }
    }

    ActionReport {
        logs,
        refresh_snapshot: true,
        ..ActionReport::default()
    }
}

/// Refreshes all 4 PO Box pending approval request types for `pen_slug`.
///
/// Pass `auto_handle_recovery = false` for passive refreshes (startup, pen switch, `[4]` focus,
/// 60s backstop) and `true` only on explicit operator-triggered sync (`r`).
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
            let mut logs = Vec::new();
            for note in &inspected.auto_handled_notes {
                logs.push((
                    if auto_handle_recovery {
                        LogLevel::Ok
                    } else {
                        LogLevel::Warn
                    },
                    note.clone(),
                ));
            }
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
            let approvals = inspected.into_pen_pending_approvals(unix_now_secs());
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

/// Commits a standalone `JoinPen` door drop approval (after D-109 SAS + optional
/// `OWNER-HANDLE` or identity-restore handle escalation).
#[allow(clippy::too_many_arguments)]
pub async fn execute_commit_join_approval(
    ctx: CommandContext,
    pen_slug: String,
    door_id_hex: String,
    knock_id: String,
    client_only: bool,
    confirm_owner_handle: bool,
    confirm_restore_handle: Option<String>,
) -> ActionReport {
    match commit_pobox_join_approval(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        &door_id_hex,
        &knock_id,
        client_only,
        confirm_owner_handle,
        confirm_restore_handle.as_deref(),
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok((approved, door_closed)) => {
            let role = if approved.is_host {
                "SERVER"
            } else {
                "personal"
            };
            let handle = sanitize_single_line(&approved.handle);
            let dev = sanitize_single_line(&approved.device_name);
            let pen = sanitize_single_line(&approved.pen_slug);
            let mut logs = vec![(
                LogLevel::Ok,
                format!(
                    "Approved '@{handle}' ({dev}, {role}) in pen '{pen}' (seq={}).",
                    approved.entry_seq
                ),
            )];
            if door_closed {
                logs.push((LogLevel::Info, "Single-use door auto-closed.".to_owned()));
            }
            ActionReport {
                logs,
                toast: Some((LogLevel::Ok, format!("Approved @{handle} / {dev} ({role})"))),
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), Some(door_id_hex.clone()), knock_id)),
                refresh_approvals_pen: Some(pen_slug),
                close_live_door_id: door_closed.then_some(door_id_hex),
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Approval failed", err);
            ActionReport {
                logs: vec![(LogLevel::Error, msg.clone())],
                toast: Some((LogLevel::Error, msg)),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
    }
}

/// Declines a standalone (e.g. shell-opened) PO Box door knock by acknowledging/deleting it on the
/// registry and removing it from `[4] Doors & Requests`.
pub async fn execute_decline_door_drop(
    ctx: CommandContext,
    pen_slug: String,
    door_id_hex: String,
    knock_id: String,
) -> ActionReport {
    match decline_pobox_door_drop(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        &door_id_hex,
        &knock_id,
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok(_) => ActionReport {
            logs: vec![(LogLevel::Warn, "Declined join request.".to_owned())],
            toast: Some((LogLevel::Warn, "Declined join request.".to_owned())),
            refresh_snapshot: false,
            resolved_request: Some((pen_slug.clone(), Some(door_id_hex), knock_id)),
            refresh_approvals_pen: Some(pen_slug),
            ..ActionReport::default()
        },
        Err(err) => {
            let msg = format_safe_error("Decline door drop failed", err);
            ActionReport {
                logs: vec![(LogLevel::Error, msg.clone())],
                toast: Some((LogLevel::Error, msg)),
                ..ActionReport::default()
            }
        }
    }
}

/// Approves an owner-opened `AddOwnDevice` door drop directly in a single step, or forwards a
/// non-owner `AddOwnDevice` door drop to the pen owner's mailbox after SAS match.
pub async fn execute_commit_add_own_forward(
    ctx: CommandContext,
    pen_slug: String,
    door_id_hex: String,
    knock_id: String,
    client_only: bool,
) -> ActionReport {
    match commit_pobox_add_own_forward(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        &door_id_hex,
        &knock_id,
        client_only,
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok(AddOwnCommitOutcome::ApprovedByOwner(approved)) => {
            let handle = sanitize_single_line(&approved.handle);
            let dev = sanitize_single_line(&approved.device_name);
            let pen = sanitize_single_line(&approved.pen_slug);
            let approved_msg = if approved.is_host {
                format!(
                    "Approved own device '{dev}' for '@{handle}' in '{pen}' (desktop hosting enabled; seq={}).",
                    approved.entry_seq
                )
            } else {
                format!(
                    "Approved own device '{dev}' for '@{handle}' in '{pen}' (client-only; seq={}). To host on that device: hogman server enable {handle} {dev}",
                    approved.entry_seq
                )
            };
            let (logs, toast, close_live_door_id) = if approved.door_closed {
                (
                    vec![(LogLevel::Ok, approved_msg)],
                    Some((LogLevel::Ok, format!("Approved own device @{handle} / {dev}"))),
                    Some(door_id_hex.clone()),
                )
            } else {
                (
                    vec![
                        (LogLevel::Ok, approved_msg),
                        (
                            LogLevel::Warn,
                            format!(
                                "Failed closing door for '{pen}'; door remains open and local door secret was preserved so you can retry closing."
                            ),
                        ),
                    ],
                    Some((
                        LogLevel::Warn,
                        format!(
                            "Approved own device @{handle} / {dev}, but door close failed (retry closing)"
                        ),
                    )),
                    None,
                )
            };
            ActionReport {
                logs,
                toast,
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), Some(door_id_hex), knock_id)),
                refresh_approvals_pen: Some(pen_slug),
                close_live_door_id,
                ..ActionReport::default()
            }
        }
        Ok(AddOwnCommitOutcome::ForwardedToOwner(out)) => {
            let dev = sanitize_single_line(&out.device_name);
            let pen = sanitize_single_line(&pen_slug);
            let (logs, toast, close_live_door_id) = if out.door_closed {
                (
                    vec![(
                        LogLevel::Ok,
                        format!(
                            "Forwarded device-add request for '{dev}' in '{pen}' to pen owner (door closed; local door secret wiped)."
                        ),
                    )],
                    Some((
                        LogLevel::Ok,
                        format!(
                            "Forwarded '{dev}' to pen owner (door closed; local door secret wiped)"
                        ),
                    )),
                    Some(door_id_hex.clone()),
                )
            } else {
                (
                    vec![
                        (
                            LogLevel::Ok,
                            format!(
                                "Forwarded device-add request for '{dev}' in '{pen}' to pen owner."
                            ),
                        ),
                        (
                            LogLevel::Warn,
                            format!(
                                "Failed closing door for '{pen}'; door remains open and local door secret was preserved so you can retry closing."
                            ),
                        ),
                    ],
                    Some((
                        LogLevel::Warn,
                        format!(
                            "Forwarded '{dev}', but door close failed (local door secret preserved; retry closing)"
                        ),
                    )),
                    None,
                )
            };
            ActionReport {
                logs,
                toast,
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), Some(door_id_hex), knock_id)),
                refresh_approvals_pen: Some(pen_slug),
                close_live_door_id,
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Device-add approval failed", err);
            ActionReport {
                logs: vec![(LogLevel::Error, msg.clone())],
                toast: Some((LogLevel::Error, msg)),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
    }
}

/// Approves an owner-lane `DeviceAddRequest` forwarded by an existing member device.
pub async fn execute_commit_owner_device_add(
    ctx: CommandContext,
    pen_slug: String,
    msg_id_hex: String,
    client_only: bool,
) -> ActionReport {
    match commit_pobox_owner_device_add(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        &msg_id_hex,
        client_only,
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok(OwnerRequestAction::ApprovedAndAcked(approved)) => {
            let handle = sanitize_single_line(&approved.handle);
            let dev = sanitize_single_line(&approved.device_name);
            let pen = sanitize_single_line(&approved.pen_slug);
            ActionReport {
                logs: vec![(
                    LogLevel::Ok,
                    format!(
                        "Approved device '{dev}' for '@{handle}' in '{pen}' (seq={}).",
                        approved.entry_seq
                    ),
                )],
                toast: Some((LogLevel::Ok, format!("Approved @{handle} / {dev}"))),
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), None, msg_id_hex)),
                refresh_approvals_pen: Some(pen_slug),
                ..ActionReport::default()
            }
        }
        Ok(OwnerRequestAction::BackfilledDirectoryAndAcked {
            handle,
            device_name,
            ..
        }) => {
            let h = sanitize_single_line(&handle);
            let d = sanitize_single_line(&device_name);
            ActionReport {
                logs: vec![(
                    LogLevel::Ok,
                    format!("Backfilled directory entry for '@{h}' ({d}) and acknowledged."),
                )],
                toast: Some((LogLevel::Ok, format!("Backfilled @{h} / {d}"))),
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), None, msg_id_hex)),
                refresh_approvals_pen: Some(pen_slug),
                ..ActionReport::default()
            }
        }
        Ok(OwnerRequestAction::AutoAckedAlreadyPresent { .. }) => ActionReport {
            logs: vec![(
                LogLevel::Info,
                "Device was already active in pen; acknowledged request.".to_owned(),
            )],
            toast: Some((LogLevel::Info, "Already active — acknowledged".to_owned())),
            refresh_snapshot: true,
            resolved_request: Some((pen_slug.clone(), None, msg_id_hex)),
            refresh_approvals_pen: Some(pen_slug),
            ..ActionReport::default()
        },
        Ok(OwnerRequestAction::AutoAckedRevoked { .. }) => ActionReport {
            logs: vec![(
                LogLevel::Warn,
                "Device was previously revoked; acknowledged request.".to_owned(),
            )],
            toast: Some((
                LogLevel::Warn,
                "Previously revoked — acknowledged".to_owned(),
            )),
            refresh_snapshot: true,
            resolved_request: Some((pen_slug.clone(), None, msg_id_hex)),
            refresh_approvals_pen: Some(pen_slug),
            ..ActionReport::default()
        },
        Err(err) => {
            let msg = format_safe_error("Owner device-add approval failed", err);
            ActionReport {
                logs: vec![(LogLevel::Error, msg.clone())],
                toast: Some((LogLevel::Error, msg)),
                refresh_snapshot: true,
                ..ActionReport::default()
            }
        }
    }
}

/// Backfills a missing encrypted directory entry for an already-active `JoinPen` device.
#[allow(clippy::too_many_arguments)]
pub async fn execute_commit_join_backfill(
    ctx: CommandContext,
    pen_slug: String,
    door_id_hex: String,
    knock_id: String,
    handle: String,
    device_name: String,
    confirm_owner_handle: bool,
    confirm_restore_handle: Option<String>,
) -> ActionReport {
    match commit_pobox_join_backfill(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        &door_id_hex,
        &knock_id,
        confirm_owner_handle,
        confirm_restore_handle.as_deref(),
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok(Some((h, dn, dir_seq))) => {
            let hc = sanitize_single_line(&h);
            let dc = sanitize_single_line(&dn);
            ActionReport {
                logs: vec![(
                    LogLevel::Ok,
                    format!("Backfilled directory entry for '@{hc}' ({dc}) (dir_seq={dir_seq})."),
                )],
                toast: Some((LogLevel::Ok, format!("Backfilled @{hc} / {dc}"))),
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), Some(door_id_hex), knock_id)),
                refresh_approvals_pen: Some(pen_slug),
                ..ActionReport::default()
            }
        }
        Ok(None) => {
            let hc = sanitize_single_line(&handle);
            let dc = sanitize_single_line(&device_name);
            ActionReport {
                logs: vec![(
                    LogLevel::Info,
                    format!("Directory entry for '@{hc}' ({dc}) is already up to date."),
                )],
                toast: Some((LogLevel::Info, "Directory already up to date".to_owned())),
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), Some(door_id_hex), knock_id)),
                refresh_approvals_pen: Some(pen_slug),
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Directory backfill failed", err);
            ActionReport {
                logs: vec![(LogLevel::Error, msg.clone())],
                toast: Some((LogLevel::Error, msg)),
                ..ActionReport::default()
            }
        }
    }
}

/// Backfills a missing encrypted directory entry for an already-active owner `AddOwnDevice`
/// device after operator verification of the 6-digit SAS code.
pub async fn execute_commit_own_device_backfill(
    ctx: CommandContext,
    pen_slug: String,
    door_id_hex: String,
    knock_id: String,
    handle: String,
    device_name: String,
    typed_sas: String,
) -> ActionReport {
    match commit_pobox_add_own_backfill(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        &door_id_hex,
        &knock_id,
        &typed_sas,
        &ctx.owner_unlock_cache,
    )
    .await
    {
        Ok(Some((h, dn, dir_seq))) => {
            let hc = sanitize_single_line(&h);
            let dc = sanitize_single_line(&dn);
            ActionReport {
                logs: vec![(
                    LogLevel::Ok,
                    format!(
                        "Backfilled own-device directory entry for '@{hc}' ({dc}) (dir_seq={dir_seq})."
                    ),
                )],
                toast: Some((LogLevel::Ok, format!("Backfilled @{hc} / {dc}"))),
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), Some(door_id_hex), knock_id)),
                refresh_approvals_pen: Some(pen_slug),
                ..ActionReport::default()
            }
        }
        Ok(None) => {
            let hc = sanitize_single_line(&handle);
            let dc = sanitize_single_line(&device_name);
            ActionReport {
                logs: vec![(
                    LogLevel::Info,
                    format!("Directory entry for '@{hc}' ({dc}) is already up to date."),
                )],
                toast: Some((LogLevel::Info, "Directory already up to date".to_owned())),
                refresh_snapshot: true,
                resolved_request: Some((pen_slug.clone(), Some(door_id_hex), knock_id)),
                refresh_approvals_pen: Some(pen_slug),
                ..ActionReport::default()
            }
        }
        Err(err) => {
            let msg = format_safe_error("Own-device directory backfill failed", err);
            ActionReport {
                logs: vec![(LogLevel::Error, msg.clone())],
                toast: Some((LogLevel::Error, msg)),
                ..ActionReport::default()
            }
        }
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
