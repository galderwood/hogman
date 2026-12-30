//! Pen lifecycle command handlers: `init`, `recover`, `member`, and `pen` subcommands.

mod init;
mod lifecycle;
mod recovery;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::Path;

use anyhow::bail;
use hogman_dag::sanitize_device_name_for_render;
use serde::Serialize;

use crate::config::{HogmanConfig, mutate_config_atomic};
use crate::ops::{
    cancel_restore_member, canonical_relay_url_str, collect_directory_relay_urls,
    plan_restore_member, plan_upgrade_pen_format, rename_member, resolve_pen, restore_member,
    set_pen_members_can_host, set_pen_relays, unix_now_secs, upgrade_pen_format,
};
use crate::state::{
    ClientStore, OwnerKeyVaultStore, PenLifecycleStatus, SessionDeviceKeychains,
    open_owner_vault_readonly,
};

use super::knock::{ApprovePromptIo, StdApproveIo};
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::terminal::sanitize_cli_display;
use super::{CliContext, MemberCommand, PenCommand, note_implicit_pen};

use self::lifecycle::{
    format_lifecycle_status_label, run_pen_cancel_delete_with_io, run_pen_delete_with_io,
    run_pen_register,
};

#[cfg(test)]
pub(crate) use self::init::should_use_color;
pub use self::init::{
    CLAIM_CODE_UNUSED_NOTICE, POSITIONAL_CLAIM_CODE_ARGV_WARNING, resolve_init_prompts_with_io,
    resolve_init_prompts_with_proposal_io,
};
pub(super) use self::init::{InitCommandArgs, run_init_with_verbosity};

pub(super) use self::lifecycle::run_leave;
pub use self::lifecycle::{
    B2_BACKUP_RETENTION_DISCLOSURE, PenDeleteCliOptions, execute_leave_pen_with_io,
    execute_pen_cancel_delete_with_io, execute_pen_delete_with_io,
};

pub(crate) use self::recovery::RecoverCliOptions;
pub(super) use self::recovery::run_recover;
#[cfg(test)]
pub(crate) use self::recovery::{
    format_recovery_audit_summary, format_recovery_phrase_callout, run_recover_with_io,
};

/// Secret-free JSON output for `hogman pen list --json` / `hogman pens --json` (`#6101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PenListReport {
    pub default_pen: Option<String>,
    pub pens: Vec<PenListEntry>,
}

/// Summary row for one local pen in [`PenListReport`] (strictly secret-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PenListEntry {
    pub pen_slug: String,
    pub pen_apex: String,
    pub group_id: String,
    pub status: String,
    pub is_default: bool,
    pub is_owner: bool,
    pub member_count: usize,
    pub share_count: usize,
}

fn sanitize_pen_list_field(raw: &str) -> String {
    sanitize_cli_display(&sanitize_device_name_for_render(raw))
}

/// Builds a strictly local, read-only [`PenListReport`] without network calls or disk writes.
pub(crate) fn build_pen_list_report(
    state_dir: &Path,
    config: &HogmanConfig,
) -> anyhow::Result<PenListReport> {
    let store = ClientStore::open_readonly(state_dir.to_path_buf())?;
    let owner_vault = open_owner_vault_readonly(state_dir);
    let now_unix = unix_now_secs();

    let mut active_slugs: Vec<String> = store
        .list_pens()
        .into_iter()
        .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
        .map(|r| r.pen_slug.clone())
        .collect();
    active_slugs.sort();

    let default_pen = if active_slugs.len() == 1 {
        Some(sanitize_pen_list_field(&active_slugs[0]))
    } else if let Some(ref configured) = config.default_pen {
        store
            .find_by_slug(configured)
            .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
            .map(|r| sanitize_pen_list_field(&r.pen_slug))
    } else {
        None
    };

    let mut records = store.list_pens();
    records.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });

    let mut pens = Vec::with_capacity(records.len());
    for rec in records {
        let auth_state = store
            .load_pen_authority_log_readonly(&rec.group_id)
            .ok()
            .flatten();
        let status = match &rec.status {
            PenLifecycleStatus::Active if rec.head_seq == 0 => "pending approval".to_owned(),
            PenLifecycleStatus::Active => "active".to_owned(),
            PenLifecycleStatus::Quarantined { .. } => "quarantined".to_owned(),
            PenLifecycleStatus::Frozen { .. } => "frozen".to_owned(),
            PenLifecycleStatus::PendingDelete { .. } => "pending delete".to_owned(),
        };
        let effective_pk_owner = auth_state.as_ref().map_or(rec.pk_owner, |st| st.pk_owner());
        let is_owner = owner_vault
            .inspect_owner_state(rec.group_id)
            .ok()
            .and_then(|info| info.matches_active_owner(&effective_pk_owner).ok())
            .unwrap_or(false);

        let mut member_handles: BTreeSet<String> = BTreeSet::new();
        if let Some(ref st) = auth_state {
            for pk in st.active_devices().keys() {
                let raw_handle = rec
                    .directory
                    .as_ref()
                    .and_then(|d| d.members.get(pk))
                    .map(|p| p.handle.as_str())
                    .unwrap_or("(unknown)");
                member_handles.insert(sanitize_pen_list_field(raw_handle));
            }
        } else if let Some(ref dir) = rec.directory {
            for profile in dir.members.values() {
                member_handles.insert(sanitize_pen_list_field(&profile.handle));
            }
        }

        let share_count =
            super::status::collect_pen_shares_readonly(auth_state.as_ref(), rec, now_unix).len();
        let safe_slug = sanitize_pen_list_field(&rec.pen_slug);
        let is_default = matches!(rec.status, PenLifecycleStatus::Active)
            && default_pen.as_deref() == Some(safe_slug.as_str());

        pens.push(PenListEntry {
            pen_slug: safe_slug,
            pen_apex: sanitize_pen_list_field(&rec.pen_apex),
            group_id: rec.group_id.to_hex(),
            status,
            is_default,
            is_owner,
            member_count: member_handles.len(),
            share_count,
        });
    }

    Ok(PenListReport { default_pen, pens })
}

/// Renders [`PenListReport`] for human terminal output.
pub(crate) fn render_pen_list_with_color(report: &PenListReport, use_color: bool) -> String {
    if report.pens.is_empty() {
        return "No pens configured locally. Run `hogman init` or `hogman knock`.\n".to_owned();
    }

    let slug_width = report
        .pens
        .iter()
        .map(|p| p.pen_slug.chars().count())
        .max()
        .unwrap_or(0)
        .clamp(1, 20);
    let mut out = String::new();
    for pen in &report.pens {
        let marker = if pen.is_default { "*" } else { " " };
        let slug_pad = slug_width.saturating_sub(pen.pen_slug.chars().count());
        let owner_badge = if pen.is_owner { " [Owner]" } else { "" };
        let member_word = if pen.member_count == 1 {
            "member"
        } else {
            "members"
        };
        let share_word = if pen.share_count == 1 {
            "share"
        } else {
            "shares"
        };
        out.push_str(&format!(
            "{marker} {}{}  {}{}  ({} {member_word}, {} {share_word})  {}\n",
            super::style::pen_name(&pen.pen_slug, use_color),
            " ".repeat(slug_pad),
            pen.status,
            owner_badge,
            pen.member_count,
            pen.share_count,
            super::style::dim(&pen.pen_apex, use_color),
        ));
    }
    out
}

pub(super) fn run_pen_list(ctx: &CliContext) -> anyhow::Result<()> {
    let report = build_pen_list_report(&ctx.state_dir, &ctx.config)?;
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!(
            "{}",
            render_pen_list_with_color(&report, super::style::stdout_color(ctx.json))
        );
    }
    Ok(())
}

pub(super) async fn run_member(ctx: &CliContext, action: MemberCommand) -> anyhow::Result<()> {
    match action {
        MemberCommand::Rename {
            old,
            new,
            pen,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            let resolved = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);
            if let Ok(rec) = resolve_pen(&store, &resolved.pen) {
                let gid = rec.group_id;
                let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);
                reconcile_and_unlock_pen_record(&mut store, &keychain, gid, true, &pw_source)?;
            }
            let out = rename_member(
                &mut store,
                &keychain,
                &resolved.pen,
                &old,
                &new,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if ctx.verbose {
                println!(
                    "Renamed member '{}' -> '{}' across {} active device(s) in pen '{}' (dir_seq={}, {}).",
                    sanitize_cli_display(&out.old_handle),
                    sanitize_cli_display(&out.new_handle),
                    out.updated_device_count,
                    sanitize_cli_display(&out.pen_slug),
                    out.dir_seq,
                    if out.registry_synced {
                        "synced to registry"
                    } else {
                        "offline"
                    }
                );
            } else {
                let offline_note = if out.registry_synced {
                    ""
                } else {
                    " (offline)"
                };
                let dev_word = if out.updated_device_count == 1 {
                    "device"
                } else {
                    "devices"
                };
                println!(
                    "Renamed member '{}' -> '{}' across {} active {dev_word} in pen '{}'{offline_note}.",
                    sanitize_cli_display(&out.old_handle),
                    sanitize_cli_display(&out.new_handle),
                    out.updated_device_count,
                    sanitize_cli_display(&out.pen_slug),
                );
            }
            Ok(())
        }
        MemberCommand::Restore {
            handle,
            pen,
            cancel,
            yes,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            let resolved = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);

            if cancel {
                let out = cancel_restore_member(&mut store, &keychain, &resolved.pen, &handle)?;
                if ctx.json {
                    println!("{}", serde_json::to_string_pretty(&out)?);
                } else {
                    let safe_handle = sanitize_cli_display(&out.handle);
                    let safe_pen = sanitize_cli_display(&out.pen_slug);
                    println!(
                        "Cancelled pending restore for '@{safe_handle}' (member_id={}) in pen '{safe_pen}'; '@{safe_handle}' remains retired.",
                        out.original_member_id
                    );
                }
                return Ok(());
            }

            if let Ok(rec) = resolve_pen(&store, &resolved.pen) {
                let gid = rec.group_id;
                let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);
                reconcile_and_unlock_pen_record(&mut store, &keychain, gid, true, &pw_source)?;
            }

            let plan = plan_restore_member(
                &mut store,
                &keychain,
                &resolved.pen,
                &handle,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            let interactive = std::io::stdin().is_terminal() && !ctx.json;
            if !yes {
                if !interactive {
                    bail!(
                        "restoring retired handle '@{}' requires explicit confirmation; pass --yes non-interactively",
                        sanitize_cli_display(&plan.handle)
                    );
                }
                let mut io = StdApproveIo;
                let safe_handle = sanitize_cli_display(&plan.handle);
                let safe_pen = sanitize_cli_display(&plan.pen_slug);
                let existing_note = plan
                    .existing_pending_expires_at_unix
                    .map(|ts| {
                        format!(
                            "\n  Existing pending restore expires: {} (will refresh 7-day window)",
                            super::style::format_unix_brief(ts)
                        )
                    })
                    .unwrap_or_default();
                io.write_prompt(&format!(
                    "Authorize restore of retired member handle '@{safe_handle}' in pen '{safe_pen}':\n  Original member_id: {}\n  Restore window: 7 days{existing_note}\n\nWARNING: Approving a knock as '@{safe_handle}' within 7 days will restore their original identity (member_id {}) and inherit all app accounts keyed to '@{safe_handle}'.\n'@{safe_handle}' remains in retired_handles until you explicitly confirm '{safe_handle}' during `hogman approve`.\n\nType RESTORE to confirm [anything else cancels]: ",
                    plan.original_member_id, plan.original_member_id
                ))?;
                let Some(line) = io.read_line()? else {
                    io.write_output("Canceled.\n")?;
                    return Ok(());
                };
                if line.trim() != "RESTORE" {
                    io.write_output("Canceled.\n")?;
                    return Ok(());
                }
            }

            let out = restore_member(
                &mut store,
                &keychain,
                &resolved.pen,
                &handle,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                let safe_handle = sanitize_cli_display(&out.handle);
                let safe_pen = sanitize_cli_display(&out.pen_slug);
                let expires_str = super::style::format_unix_brief(out.expires_at_unix);
                println!(
                    "Authorized 7-day pending restore for '@{safe_handle}' (member_id={}) in pen '{safe_pen}' (expires {expires_str}).",
                    out.original_member_id
                );
                println!(
                    "'@{safe_handle}' remains in retired_handles until explicitly confirmed during `hogman approve --pen {safe_pen}` (cancel any time with `hogman member restore {safe_handle} --cancel --pen {safe_pen}`)."
                );
            }
            Ok(())
        }
    }
}

pub(super) async fn run_pen(ctx: &CliContext, action: PenCommand) -> anyhow::Result<()> {
    match action {
        PenCommand::List => run_pen_list(ctx),
        PenCommand::Policy {
            pen,
            pen_flag,
            members_can_host,
            yes,
            offline,
        } => {
            let explicit = pen.or(pen_flag);
            let Some(toggle) = members_can_host else {
                let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
                let resolved =
                    ctx.resolve_effective_pen_or_pick(&store, explicit.as_deref(), true)?;
                let rec = resolve_pen(&store, &resolved.pen)?;
                let current = rec.directory.as_ref().is_none_or(|d| d.members_can_host);
                if ctx.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "group_id": rec.group_id.to_hex(),
                            "pen_slug": rec.pen_slug,
                            "members_can_host": current,
                        }))?
                    );
                } else {
                    println!(
                        "Pen '{}' policy:\n  members_can_host: {}",
                        sanitize_cli_display(&rec.pen_slug),
                        if current { "on" } else { "off" }
                    );
                }
                return Ok(());
            };

            let target_enabled = toggle.as_bool();
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            let resolved = ctx.resolve_effective_pen_or_pick(&store, explicit.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);
            let safe_slug = sanitize_cli_display(&resolved.pen);

            if !target_enabled && !yes {
                let interactive = std::io::stdin().is_terminal() && !ctx.json;
                if !interactive {
                    bail!(
                        "disabling members_can_host writes a v0.2.15 directory policy field (<= v0.2.14 peers will stop syncing until updated); pass --yes to confirm non-interactively"
                    );
                }
                let mut io = StdApproveIo;
                io.write_prompt(&format!(
                    "Disabling member hosting for pen '{safe_slug}' writes a v0.2.15 directory policy field (CBOR key 10=false).\n  - Devices on Hogman <= 0.2.14 will stop syncing until updated via `hogman update`.\n  - Existing member hosts stay active (use `hogman server disable` to demote existing hosts).\n\nType OFF (or '{safe_slug}') to confirm [anything else cancels]: "
                ))?;
                let Some(line) = io.read_line()? else {
                    io.write_output("Canceled.\n")?;
                    return Ok(());
                };
                let typed = line.trim();
                if typed != "OFF" && typed != resolved.pen {
                    io.write_output("Canceled.\n")?;
                    return Ok(());
                }
            }

            if let Ok(rec) = resolve_pen(&store, &resolved.pen) {
                let gid = rec.group_id;
                let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);
                reconcile_and_unlock_pen_record(&mut store, &keychain, gid, true, &pw_source)?;
            }

            let out = set_pen_members_can_host(
                &mut store,
                &keychain,
                &resolved.pen,
                target_enabled,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                let offline_note = if out.registry_synced {
                    ""
                } else {
                    " (offline)"
                };
                let mode = if out.members_can_host { "on" } else { "off" };
                println!(
                    "Updated pen '{}' policy: members_can_host={mode}{offline_note}.",
                    sanitize_cli_display(&out.pen_slug)
                );
                if !out.members_can_host {
                    if out.existing_non_owner_hosts.is_empty() {
                        println!(
                            "  Future non-owner approvals will default to client-only (no existing non-owner hosts)."
                        );
                    } else {
                        println!(
                            "  Future non-owner approvals will default to client-only. Existing non-owner hosts remain enabled unless disabled via `hogman server disable`:"
                        );
                        for h in &out.existing_non_owner_hosts {
                            println!(
                                "    - @{}/{}  (hogman server disable {} {} --pen {})",
                                sanitize_cli_display(&h.handle),
                                sanitize_cli_display(&h.device_name),
                                sanitize_cli_display(&h.handle),
                                sanitize_cli_display(&h.device_name),
                                sanitize_cli_display(&out.pen_slug),
                            );
                        }
                    }
                }
            }
            Ok(())
        }
        PenCommand::UpgradeFormat { pen, yes, offline } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            let resolved = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);
            if let Ok(rec) = resolve_pen(&store, &resolved.pen) {
                let gid = rec.group_id;
                let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);
                reconcile_and_unlock_pen_record(&mut store, &keychain, gid, true, &pw_source)?;
            }

            let plan = plan_upgrade_pen_format(
                &mut store,
                &keychain,
                &resolved.pen,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if plan.already_active {
                let out = upgrade_pen_format(
                    &mut store,
                    &keychain,
                    &resolved.pen,
                    offline,
                    ctx.allow_insecure_http,
                )
                .await?;
                if ctx.json {
                    println!("{}", serde_json::to_string_pretty(&out)?);
                } else {
                    println!(
                        "Pen '{}' is already using Layer-1 Phase-B identity format ({} member(s), {} device(s)).",
                        sanitize_cli_display(&out.pen_slug),
                        out.upgraded_member_count,
                        out.upgraded_device_count,
                    );
                }
                return Ok(());
            }

            if !yes {
                let interactive = std::io::stdin().is_terminal() && !ctx.json;
                if !interactive {
                    bail!(
                        "upgrading pen '{}' directory format requires explicit confirmation (devices on Hogman <= 0.2.13 will stop syncing until updated); pass --yes non-interactively",
                        sanitize_cli_display(&plan.pen_slug)
                    );
                }
                let mut io = StdApproveIo;
                let safe_slug = sanitize_cli_display(&plan.pen_slug);
                let mut preview = format!(
                    "Upgrade pen '{safe_slug}' to Layer-1 Phase-B identity format:\n  Active members to assign immutable member_id ({}):\n",
                    plan.member_groups.len()
                );
                for g in &plan.member_groups {
                    preview.push_str(&format!(
                        "    - @{} ({} device{})\n",
                        sanitize_cli_display(&g.handle),
                        g.device_count,
                        if g.device_count == 1 { "" } else { "s" }
                    ));
                }
                if plan.stale_revoked_to_prune > 0 {
                    preview.push_str(&format!(
                        "  Stale revoked directory entries to prune: {}\n",
                        plan.stale_revoked_to_prune
                    ));
                }
                preview.push_str(
                    "\nWARNING: devices on Hogman <= 0.2.13 will stop syncing, and so won't get revocations or GMK rotations, until updated.\nNote: handle retirement cannot retroactively cover handles removed before upgrading; audit existing handle-keyed app accounts after upgrading.\n\n",
                );
                preview.push_str(&format!(
                    "Type UPGRADE (or '{safe_slug}') to confirm [anything else cancels]: "
                ));
                io.write_prompt(&preview)?;
                let Some(line) = io.read_line()? else {
                    io.write_output("Canceled.\n")?;
                    return Ok(());
                };
                let typed = line.trim();
                if typed != "UPGRADE" && typed != plan.pen_slug {
                    io.write_output("Canceled.\n")?;
                    return Ok(());
                }
            }

            let out = upgrade_pen_format(
                &mut store,
                &keychain,
                &resolved.pen,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;
            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                let offline_note = if out.registry_synced {
                    ""
                } else {
                    " (offline)"
                };
                println!(
                    "Upgraded pen '{}' to Layer-1 Phase-B identity format ({} member(s), {} device(s), dir_seq={}){offline_note}.",
                    sanitize_cli_display(&out.pen_slug),
                    out.upgraded_member_count,
                    out.upgraded_device_count,
                    out.dir_seq,
                );
            }
            Ok(())
        }
        PenCommand::Use { slug, clear } => {
            if clear {
                if ctx.state_dir.exists() {
                    mutate_config_atomic(&ctx.state_dir, ctx.allow_insecure_http, |cfg| {
                        cfg.default_pen = None;
                        Ok(())
                    })?;
                }
                if ctx.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "default_pen": serde_json::Value::Null,
                        }))?
                    );
                } else {
                    println!("Cleared default pen.");
                }
                return Ok(());
            }

            if let Some(target_slug) = slug {
                let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
                let rec = resolve_pen(&store, &target_slug)?;
                if !matches!(rec.status, PenLifecycleStatus::Active) {
                    bail!(
                        "cannot set default pen to '{}': pen is {}",
                        sanitize_cli_display(&rec.pen_slug),
                        format_lifecycle_status_label(&rec.status)
                    );
                }
                let next_pen = rec.pen_slug.clone();
                mutate_config_atomic(&ctx.state_dir, ctx.allow_insecure_http, |cfg| {
                    cfg.default_pen = Some(next_pen.clone());
                    Ok(())
                })?;

                if ctx.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "default_pen": rec.pen_slug,
                        }))?
                    );
                } else {
                    println!(
                        "Default pen set to '{}'.",
                        sanitize_cli_display(&rec.pen_slug)
                    );
                }
                return Ok(());
            }

            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "default_pen": ctx.config.default_pen,
                    }))?
                );
            } else {
                match ctx.config.default_pen.as_deref() {
                    Some(p) => println!("{}", sanitize_cli_display(p)),
                    None => println!("(none)"),
                }
            }
            Ok(())
        }
        PenCommand::Relays { pen, pen_flag } => {
            let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
            let explicit = pen.or(pen_flag);
            let resolved = ctx.resolve_effective_pen_or_pick(&store, explicit.as_deref(), true)?;
            let rec = resolve_pen(&store, &resolved.pen)?;
            let owner_signed: Vec<String> = rec
                .owner_signed_relay_urls
                .iter()
                .map(canonical_relay_url_str)
                .collect();
            let active: Vec<String> = rec
                .allowed_relay_urls
                .iter()
                .map(canonical_relay_url_str)
                .collect();
            let using_owner_signed = !owner_signed.is_empty();

            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "pen_slug": rec.pen_slug,
                        "owner_signed_relay_urls": owner_signed,
                        "active_relay_urls": active,
                        "using_owner_signed_relays": using_owner_signed,
                    }))?
                );
            } else {
                let use_color = super::style::stdout_color(ctx.json);
                let safe_slug = sanitize_cli_display(&rec.pen_slug);
                if ctx.verbose {
                    println!(
                        "Pen '{}' (GroupID: {}):",
                        super::style::pen_name(&safe_slug, use_color),
                        rec.group_id.to_hex()
                    );
                } else {
                    println!("Pen '{}':", super::style::pen_name(&safe_slug, use_color));
                }
                if owner_signed.is_empty() {
                    println!("  Owner-signed relays: (none — using unsigned registry relays)");
                } else {
                    println!("  Owner-signed relays (authoritative):");
                    for url in &owner_signed {
                        println!("    - {url}");
                    }
                }
                if active.is_empty() {
                    println!("  Active/registry relays: (none)");
                } else {
                    println!("  Active/registry relays:");
                    for url in &active {
                        println!("    - {url}");
                    }
                }
            }
            Ok(())
        }
        PenCommand::SetRelays {
            pen,
            pen_flag,
            relays,
            clear,
            offline,
        } => {
            if !clear && relays.is_empty() {
                bail!(
                    "pass at least one --relay <https-url> or pass --clear to clear owner-signed relays"
                );
            }
            let validated_display = if clear {
                Vec::new()
            } else {
                collect_directory_relay_urls(&relays)?
            };
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            let explicit = pen.or(pen_flag);
            let resolved = ctx.resolve_effective_pen_or_pick(&store, explicit.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);
            let pen = resolved.pen;
            if let Ok(rec) = resolve_pen(&store, &pen) {
                let gid = rec.group_id;
                let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);
                reconcile_and_unlock_pen_record(&mut store, &keychain, gid, true, &pw_source)?;
            }
            if !ctx.json {
                if clear {
                    println!(
                        "Clearing owner-signed relay URL allowlist for pen '{pen}' (signing empty list)."
                    );
                } else {
                    println!("Signing owner-authoritative relay URL allowlist for pen '{pen}':");
                    for url in &validated_display {
                        println!("  - {url}");
                    }
                }
            }

            let out = set_pen_relays(
                &mut store,
                &keychain,
                &pen,
                if clear { &[] } else { &relays },
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if ctx.verbose {
                if out.owner_signed_relay_urls.is_empty() {
                    println!(
                        "Published cleared owner-signed relay list for pen '{}' (dir_seq={}, {}).",
                        out.pen_slug,
                        out.dir_seq,
                        if out.registry_synced {
                            "synced to registry"
                        } else {
                            "offline"
                        }
                    );
                } else {
                    println!(
                        "Published {} owner-signed relay URL(s) for pen '{}' (dir_seq={}, {}).",
                        out.owner_signed_relay_urls.len(),
                        out.pen_slug,
                        out.dir_seq,
                        if out.registry_synced {
                            "synced to registry"
                        } else {
                            "offline"
                        }
                    );
                }
            } else {
                let offline_note = if out.registry_synced {
                    ""
                } else {
                    " (offline)"
                };
                let safe_slug = sanitize_cli_display(&out.pen_slug);
                if out.owner_signed_relay_urls.is_empty() {
                    println!(
                        "Cleared owner-signed relay list for pen '{safe_slug}'{offline_note}."
                    );
                } else {
                    println!(
                        "Published {} owner-signed relay URL(s) for pen '{safe_slug}'{offline_note}.",
                        out.owner_signed_relay_urls.len(),
                    );
                }
            }
            Ok(())
        }
        PenCommand::Delete {
            pen,
            confirm,
            cancel_subscription,
            signup_url,
            offline,
        } => {
            let interactive = std::io::stdin().is_terminal() && !ctx.json;
            let mut std_io = StdApproveIo;
            run_pen_delete_with_io(
                ctx,
                PenDeleteCliOptions {
                    pen,
                    confirm,
                    offline,
                    cancel_subscription,
                    signup_url,
                },
                interactive,
                &mut std_io,
            )
            .await
        }
        PenCommand::CancelDelete {
            pen,
            recovery,
            phrase_file,
            offline,
        } => {
            let interactive = std::io::stdin().is_terminal() && !ctx.json;
            let mut std_io = StdApproveIo;
            run_pen_cancel_delete_with_io(
                ctx,
                pen,
                recovery,
                phrase_file,
                offline,
                interactive,
                true,
                &mut std_io,
            )
            .await
        }
        PenCommand::Register(args) => run_pen_register(ctx, *args).await,
    }
}
