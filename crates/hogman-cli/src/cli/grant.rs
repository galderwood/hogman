//! ACME `CertGrant` (hidden `issue-grant`) CLI handler.

use std::sync::Arc;

use crate::ops::{issue_cert_grant, parse_pen_target, prepare_issue_grant_target, resolve_pen};
use crate::state::{
    ClientStore, OwnerUnlockCache, open_hot_keychain, open_owner_vault_with_cache,
};

use super::CliContext;
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::style;
use super::terminal::sanitize_cli_display;

/// Executes `hogman issue-grant --pen <pen> --server <handle|machine|64hex>`.
pub(super) async fn run_issue_grant(
    ctx: &CliContext,
    pen: String,
    server: String,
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
            "  Scope: {}  (valid until revoked)",
            sanitize_cli_display(&preview.cert_scope_pattern),
        );
    }

    let out = issue_cert_grant(
        &mut store,
        &hot,
        &owner,
        &pen_target,
        &server,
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
            }))?
        );
    } else if ctx.verbose {
        println!(
            "Issued ACME CertGrant {} for host {} in pen '{}' (seq={}, valid until revoked).",
            out.grant_id.to_hex(),
            out.host_pubkey.to_hex(),
            sanitize_cli_display(&out.pen_slug),
            out.entry_seq,
        );
    } else {
        let grant_short = style::short_hex_fingerprint(&out.grant_id.to_hex());
        let host_fp = style::short_hex_fingerprint(&out.host_pubkey.to_hex());
        println!(
            "Issued ACME CertGrant [{grant_short}] for host [{host_fp}] in pen '{}'.",
            sanitize_cli_display(&out.pen_slug),
        );
        println!("  Validity: valid until revoked (seq {})", out.entry_seq);
    }
    Ok(())
}
