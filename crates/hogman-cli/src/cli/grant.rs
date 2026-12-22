//! ACME `CertGrant` (`issue-grant`) CLI handler.

use crate::ops::{issue_cert_grant, parse_pen_target, prepare_issue_grant_target};
use crate::state::{ClientStore, LocalFileKeychain};

use super::CliContext;
use super::terminal::sanitize_cli_display;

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
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;

    if !ctx.json {
        let preview = prepare_issue_grant_target(
            &mut store,
            &keychain,
            &pen_target,
            &server,
            offline,
            ctx.allow_insecure_http,
        )
        .await?;
        let handle = preview.handle.as_deref().unwrap_or("<unknown>");
        let device_name = preview.device_name.as_deref().unwrap_or("<unknown>");
        println!(
            "Issuing ACME CertGrant for SERVER '{}' ({}, fingerprint={}, scope={}, ttl={}d)...",
            sanitize_cli_display(handle),
            sanitize_cli_display(device_name),
            preview.fingerprint,
            sanitize_cli_display(&preview.cert_scope_pattern),
            ttl_days,
        );
    }

    let out = issue_cert_grant(
        &mut store,
        &keychain,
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
    } else {
        println!(
            "Issued ACME CertGrant {} for host {} in pen '{}' (seq={}, expires_at={}, auto_renew={}).",
            out.grant_id.to_hex(),
            out.host_pubkey.to_hex(),
            sanitize_cli_display(&out.pen_slug),
            out.entry_seq,
            out.expires_at_unix,
            out.auto_renew_enabled,
        );
    }
    Ok(())
}
