//! ACME `CertGrant` (`grant renew` and hidden `issue-grant`) CLI handlers.

use std::sync::Arc;

use anyhow::bail;

use crate::ops::{
    issue_cert_grant, parse_pen_target, prepare_issue_grant_target, renew_due_cert_grants,
    resolve_pen, unix_now_secs,
};
use crate::state::{
    ClientStore, OwnerKeyVaultStore, OwnerUnlockCache, PenLifecycleStatus, open_hot_keychain,
    open_owner_vault_with_cache,
};

use super::CliContext;
use super::args::GrantCommand;
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::style;
use super::terminal::sanitize_cli_display;

/// Executes `hogman grant <subcommand>`.
pub(super) async fn run_grant(ctx: &CliContext, action: GrantCommand) -> anyhow::Result<()> {
    match action {
        GrantCommand::Renew { pen, offline } => run_grant_renew(ctx, pen, offline).await,
    }
}

/// Executes `hogman grant renew [--pen <pen>]`.
async fn run_grant_renew(
    ctx: &CliContext,
    pen: Option<String>,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let owner = open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
    let now_unix = unix_now_secs();
    let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);

    let target_selectors: Vec<String> = if let Some(explicit) = pen {
        let rec = resolve_pen(&store, &explicit)?;
        vec![rec.group_id.to_hex()]
    } else {
        let mut owned: Vec<(String, String)> = Vec::new();
        for rec in store.list_pens() {
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                continue;
            }
            let effective_pk_owner = store
                .load_pen_authority_log_readonly(&rec.group_id)
                .ok()
                .flatten()
                .map_or(rec.pk_owner, |st| st.pk_owner());
            let is_owner = owner
                .inspect_owner_state(rec.group_id)
                .ok()
                .and_then(|info| info.matches_active_owner(&effective_pk_owner).ok())
                .unwrap_or(false);
            if is_owner {
                owned.push((rec.pen_slug.clone(), rec.group_id.to_hex()));
            }
        }
        owned.sort();
        if owned.is_empty() {
            bail!("no active pens owned by this device found; pass --pen <slug> to target a specific pen");
        }
        owned.into_iter().map(|(_, gid)| gid).collect()
    };

    let mut outcomes = Vec::with_capacity(target_selectors.len());
    for selector in target_selectors {
        if let Ok(rec) = resolve_pen(&store, &selector) {
            let gid = rec.group_id;
            reconcile_and_unlock_pen_record(&mut store, &owner, gid, true, &pw_source)?;
        }
        let out = renew_due_cert_grants(
            &mut store,
            &owner,
            &selector,
            offline,
            ctx.allow_insecure_http,
            now_unix,
        )
        .await?;
        outcomes.push(out);
    }

    if ctx.json {
        if outcomes.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&outcomes[0])?);
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({ "pens": outcomes }))?
            );
        }
        return Ok(());
    }

    for out in &outcomes {
        let safe_slug = sanitize_cli_display(&out.pen_slug);
        if out.renewed.is_empty() {
            if let Some(rem) = out.earliest_remaining_secs {
                let days = (rem.max(0)) / 86_400;
                println!(
                    "All host CertGrants in pen '{safe_slug}' are up to date (earliest expiry in {days}d)."
                );
            } else {
                println!("No expiring host CertGrants found in pen '{safe_slug}'.");
            }
        } else {
            println!(
                "Renewed {} host CertGrant(s) in pen '{safe_slug}':",
                out.renewed.len()
            );
            for item in &out.renewed {
                let grant_short = style::short_hex_fingerprint(&item.new_grant_id.to_hex());
                let host_fp = style::short_hex_fingerprint(&item.host_pubkey.to_hex());
                let expires_str = style::format_unix_brief(item.expires_at_unix);
                println!(
                    "  - [{grant_short}] host [{host_fp}] ttl={}d expires {expires_str} (seq {})",
                    item.ttl_days, item.entry_seq
                );
            }
        }
    }
    Ok(())
}

/// Executes `hogman issue-grant --pen <pen> --server <handle|machine|64hex>`.
pub(super) async fn run_issue_grant(
    ctx: &CliContext,
    pen: String,
    server: String,
    ttl_days: u64,
    auto_renew: bool,
    offline: bool,
) -> anyhow::Result<()> {
    let pen_target = parse_pen_target(&pen)?;
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
    let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);
    if let Ok(rec) = resolve_pen(&store, &pen_target.pen_slug) {
        let gid = rec.group_id;
        reconcile_and_unlock_pen_record(&mut store, &owner, gid, true, &pw_source)?;
    }

    if !ctx.json {
        let preview = prepare_issue_grant_target(
            &mut store,
            &hot,
            &owner,
            &pen_target,
            &server,
            offline,
            ctx.allow_insecure_http,
        )
        .await?;
        let handle = preview.handle.as_deref().unwrap_or("<unknown>");
        let device_name = preview.device_name.as_deref().unwrap_or("<unknown>");
        println!(
            "Issuing ACME CertGrant for SERVER '{}' ({}, [{}])...",
            sanitize_cli_display(handle),
            sanitize_cli_display(device_name),
            preview.fingerprint,
        );
        println!(
            "  Scope: {}  (ttl {}d)",
            sanitize_cli_display(&preview.cert_scope_pattern),
            ttl_days,
        );
    }

    let out = issue_cert_grant(
        &mut store,
        &hot,
        &owner,
        &pen_target,
        &server,
        ttl_days,
        auto_renew,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "grant_id": out.grant_id.to_hex(),
                "host_pubkey": out.host_pubkey.to_hex(),
                "signer_pubkey": out.signer_pubkey.to_hex(),
                "owner_epoch": out.owner_epoch,
                "expires_at_unix": out.expires_at_unix,
                "entry_seq": out.entry_seq,
                "registry_synced": out.registry_synced,
                "auto_renew_enabled": out.auto_renew_enabled,
            }))?
        );
    } else if ctx.verbose {
        println!(
            "Issued ACME CertGrant {} for host {} in pen '{}' (seq={}, expires_at={}, auto_renew={}).",
            out.grant_id.to_hex(),
            out.host_pubkey.to_hex(),
            sanitize_cli_display(&out.pen_slug),
            out.entry_seq,
            out.expires_at_unix,
            out.auto_renew_enabled,
        );
    } else {
        let grant_short = style::short_hex_fingerprint(&out.grant_id.to_hex());
        let host_fp = style::short_hex_fingerprint(&out.host_pubkey.to_hex());
        let expires_str = style::format_unix_brief(out.expires_at_unix);
        let renew_note = if out.auto_renew_enabled {
            "auto-renew on"
        } else {
            "auto-renew off"
        };
        println!(
            "Issued ACME CertGrant [{grant_short}] for host [{host_fp}] in pen '{}'.",
            sanitize_cli_display(&out.pen_slug),
        );
        println!(
            "  Expires: {expires_str} ({renew_note}, seq {})",
            out.entry_seq,
        );
    }
    Ok(())
}
