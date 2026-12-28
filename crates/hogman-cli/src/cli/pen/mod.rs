//! Pen lifecycle command handlers: `init`, `recover`, `member`, and `pen` subcommands.

mod init;
mod lifecycle;
mod recovery;
#[cfg(test)]
mod tests;

use std::io::IsTerminal;

use anyhow::bail;

use crate::config::{mutate_config_atomic, resolve_effective_pen_arg};
use crate::ops::{
    canonical_relay_url_str, collect_directory_relay_urls, rename_member, resolve_pen,
    set_pen_relays,
};
use crate::state::{ClientStore, PenLifecycleStatus, SessionDeviceKeychains};

use super::knock::StdApproveIo;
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
            let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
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
    }
}

pub(super) async fn run_pen(ctx: &CliContext, action: PenCommand) -> anyhow::Result<()> {
    match action {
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
            let resolved =
                resolve_effective_pen_arg(&store, &ctx.config, explicit.as_deref(), true)?;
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
            let resolved =
                resolve_effective_pen_arg(&store, &ctx.config, explicit.as_deref(), true)?;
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
