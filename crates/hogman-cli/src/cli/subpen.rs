//! Sub-Pen (`<pen>/<subpen>`) and ACME `CertGrant` (`issue-grant`) CLI handlers
//! (`#4424`, `#4427`, `#4430`, `#4433`, `#4434`).

use std::io::{self, IsTerminal};
use std::path::Path;

use anyhow::bail;

use hogman_dag::{ScopeSalt, SubPenId, compute_dns_scope_commit};

use crate::ops::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, SubpenTargetSelector, create_subpen, issue_cert_grant,
    parse_pen_target, prepare_issue_grant_target, prepare_subpen_targets, subpen_add_target,
    subpen_remove_target,
};
use crate::state::{ClientStore, LocalFileKeychain};

use super::approve::{ApprovePromptIo, StdApproveIo};
use super::terminal::sanitize_cli_display;
use super::{CliContext, SubpenCommand};

/// Executes `hogman issue-grant --pen <pen[/subpen]> --server <handle|machine|64hex>`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_issue_grant(
    ctx: &CliContext,
    pen: String,
    server: String,
    scope_salt: Option<String>,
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
        scope_salt,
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
                "scope": out.scope,
                "subpen_id": out.subpen_id.map(|id| id.to_hex()),
                "dns_scope_commit": out.dns_scope_commit.map(|c| c.to_hex()),
                "owner_epoch": out.owner_epoch,
                "expires_at_unix": out.expires_at_unix,
                "entry_seq": out.entry_seq,
                "registry_synced": out.registry_synced,
                "auto_renew_enabled": out.auto_renew_enabled,
            }))?
        );
    } else {
        println!(
            "Issued {} ACME CertGrant {} for host {} in pen '{}' (seq={}, expires_at={}, auto_renew={}).",
            out.scope,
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

/// Executes `hogman subpen <commit|create|add|remove>`.
pub(super) async fn run_subpen(ctx: &CliContext, action: SubpenCommand) -> anyhow::Result<()> {
    let interactive = io::stdin().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    run_subpen_with_io(ctx, action, interactive, &mut std_io).await
}

/// Executes `hogman subpen` against an explicit [`ApprovePromptIo`] for deterministic tests.
pub async fn execute_subpen_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    action: SubpenCommand,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http,
        config: crate::config::load_config(state_dir, allow_insecure_http).unwrap_or_default(),
    };
    run_subpen_with_io(&ctx, action, interactive, io).await
}

async fn run_subpen_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    action: SubpenCommand,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    match action {
        SubpenCommand::Commit { target } => {
            let parsed = parse_pen_target(&target)?;
            let subpen = parsed.subpen_slug.as_deref().ok_or_else(|| {
                anyhow::anyhow!("expected <pen>/<subpen> target (got '{target}')")
            })?;
            let store = ClientStore::open(ctx.state_dir.clone())?;
            let Some(rec) = store.find_by_slug(&parsed.pen_slug) else {
                bail!("pen '{}' not found", parsed.pen_slug);
            };
            let subpen_id = SubPenId::generate()?;
            let salt = ScopeSalt::generate()?;
            let commit = compute_dns_scope_commit(&rec.group_id, subpen, &salt)?;
            io.write_output(&format!(
                "{}\n",
                serde_json::to_string_pretty(&serde_json::json!({
                    "group_id": rec.group_id.to_hex(),
                    "subpen_id": subpen_id.to_hex(),
                    "subpen_slug": subpen,
                    "scope_salt": salt.to_hex(),
                    "dns_scope_commit": commit.to_hex(),
                }))?
            ))?;
            Ok(())
        }
        SubpenCommand::Create {
            target,
            admin,
            offline,
        } => {
            let parsed = parse_pen_target(&target)?;
            let subpen = parsed.subpen_slug.as_deref().ok_or_else(|| {
                anyhow::anyhow!("expected <pen>/<subpen> target (got '{target}')")
            })?;
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let out = create_subpen(
                &mut store,
                &keychain,
                &parsed.pen_slug,
                subpen,
                admin,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                io.write_output(&format!(
                    "{}\n",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": out.group_id.to_hex(),
                        "subpen_id": out.subpen_id.to_hex(),
                        "subpen_slug": out.subpen_slug,
                        "admin_device_pubkey": out.admin_device_pubkey.to_hex(),
                        "scope_salt": out.scope_salt.to_hex(),
                        "dns_scope_commit": out.dns_scope_commit.to_hex(),
                        "entry_seq": out.entry_seq,
                        "directory_seq": out.directory_seq,
                        "registry_synced": out.registry_synced,
                    }))?
                ))?;
            } else {
                io.write_output(&format!(
                    "Created Sub-Pen '{}/{}' (subpen_id={}, seq={}, dir_seq={}, registry_synced={}).\n",
                    sanitize_cli_display(&out.pen_slug),
                    sanitize_cli_display(&out.subpen_slug),
                    out.subpen_id.to_hex(),
                    out.entry_seq,
                    out.directory_seq,
                    out.registry_synced,
                ))?;
            }
            Ok(())
        }
        SubpenCommand::Add {
            target,
            handle,
            handle_flag,
            server,
            no_auto_renew,
            yes,
            offline,
        } => {
            let parsed = parse_pen_target(&target)?;
            if parsed.subpen_slug.is_none() {
                bail!("expected <pen>/<subpen> target (got '{target}')");
            }
            let effective_handle = handle.or(handle_flag);
            let selector = match (effective_handle.as_deref(), server.as_deref()) {
                (Some(h), None) => SubpenTargetSelector::MemberHandle(h),
                (None, Some(s)) => SubpenTargetSelector::ServerDevice(s),
                (None, None) => bail!(
                    "pass either a member handle (`hogman subpen add {target} <handle>`) or `--server <device>` (`hogman subpen add {target} --server <device>`)"
                ),
                (Some(_), Some(_)) => {
                    bail!("cannot pass both a member handle and `--server`; pass one or the other")
                }
            };
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;

            if !yes {
                if !interactive {
                    bail!("non-interactive `hogman subpen add` requires --yes");
                }
                let preview = prepare_subpen_targets(
                    &mut store,
                    &keychain,
                    &parsed,
                    selector,
                    true,
                    offline,
                    ctx.allow_insecure_http,
                )
                .await?;
                let mut prompt = format!(
                    "Add '{}' to Sub-Pen '{}/{}':\n",
                    sanitize_cli_display(&selector.display_label()),
                    sanitize_cli_display(&preview.pen_slug),
                    sanitize_cli_display(&preview.subpen_slug),
                );
                for dev in &preview.devices {
                    let role = if dev.is_host { "SERVER" } else { "personal" };
                    let h = dev.handle.as_deref().unwrap_or("<unknown>");
                    let dn = dev.device_name.as_deref().unwrap_or("<unknown>");
                    prompt.push_str(&format!(
                        "  - handle={} | device={} | role={} | fingerprint={}\n",
                        sanitize_cli_display(h),
                        sanitize_cli_display(dn),
                        role,
                        dev.fingerprint,
                    ));
                    if matches!(selector, SubpenTargetSelector::ServerDevice(_)) && dev.is_host {
                        prompt.push_str(&format!(
                            "    -> grants HTTPS certificates for {} for {} days{}\n",
                            sanitize_cli_display(&preview.cert_scope_pattern),
                            AUTO_SERVER_CERT_GRANT_TTL_DAYS,
                            if no_auto_renew {
                                " (auto-renew disabled)"
                            } else {
                                " (auto-renew enabled)"
                            },
                        ));
                    }
                }
                prompt.push_str("Proceed? [y/N]: ");
                io.write_prompt(&prompt)?;
                let Some(line) = io.read_line()? else {
                    bail!("subpen add canceled");
                };
                let trimmed = line.trim();
                if !(trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")) {
                    bail!("subpen add canceled");
                }
            }

            let out = subpen_add_target(
                &mut store,
                &keychain,
                &parsed,
                selector,
                no_auto_renew,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                io.write_output(&format!("{}\n", serde_json::to_string_pretty(&out)?))?;
            } else {
                io.write_output(&format!(
                    "Added {} device(s) (grants issued: {}) to Sub-Pen '{}/{}' (seq={}, registry_synced={}).\n",
                    out.added_devices.len(),
                    out.issued_grants.len(),
                    sanitize_cli_display(&out.pen_slug),
                    sanitize_cli_display(&out.subpen_slug),
                    out.head_seq,
                    out.registry_synced,
                ))?;
            }
            Ok(())
        }
        SubpenCommand::Remove {
            target,
            handle,
            handle_flag,
            server,
            yes,
            offline,
        } => {
            let parsed = parse_pen_target(&target)?;
            if parsed.subpen_slug.is_none() {
                bail!("expected <pen>/<subpen> target (got '{target}')");
            }
            let effective_handle = handle.or(handle_flag);
            let selector = match (effective_handle.as_deref(), server.as_deref()) {
                (Some(h), None) => SubpenTargetSelector::MemberHandle(h),
                (None, Some(s)) => SubpenTargetSelector::ServerDevice(s),
                (None, None) => bail!(
                    "pass either a member handle (`hogman subpen remove {target} <handle>`) or `--server <device>` (`hogman subpen remove {target} --server <device>`)"
                ),
                (Some(_), Some(_)) => {
                    bail!("cannot pass both a member handle and `--server`; pass one or the other")
                }
            };
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;

            if !yes {
                if !interactive {
                    bail!("non-interactive `hogman subpen remove` requires --yes");
                }
                let preview = prepare_subpen_targets(
                    &mut store,
                    &keychain,
                    &parsed,
                    selector,
                    false,
                    offline,
                    ctx.allow_insecure_http,
                )
                .await?;
                let mut prompt = format!(
                    "Remove '{}' from Sub-Pen '{}/{}':\n",
                    sanitize_cli_display(&selector.display_label()),
                    sanitize_cli_display(&preview.pen_slug),
                    sanitize_cli_display(&preview.subpen_slug),
                );
                for dev in &preview.devices {
                    let role = if dev.is_host { "SERVER" } else { "personal" };
                    let h = dev.handle.as_deref().unwrap_or("<unknown>");
                    let dn = dev.device_name.as_deref().unwrap_or("<unknown>");
                    prompt.push_str(&format!(
                        "  - handle={} | device={} | role={} | fingerprint={}\n",
                        sanitize_cli_display(h),
                        sanitize_cli_display(dn),
                        role,
                        dev.fingerprint,
                    ));
                    if dev.is_host {
                        prompt.push_str(&format!(
                            "    -> active Sub-Pen CertGrant(s) for {} will be revoked immediately\n",
                            sanitize_cli_display(&preview.cert_scope_pattern),
                        ));
                    }
                }
                prompt.push_str("Proceed? [y/N]: ");
                io.write_prompt(&prompt)?;
                let Some(line) = io.read_line()? else {
                    bail!("subpen remove canceled");
                };
                let trimmed = line.trim();
                if !(trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")) {
                    bail!("subpen remove canceled");
                }
            }

            let out = subpen_remove_target(
                &mut store,
                &keychain,
                &parsed,
                selector,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                io.write_output(&format!("{}\n", serde_json::to_string_pretty(&out)?))?;
            } else {
                io.write_output(&format!(
                    "Removed {} device(s) (grants revoked: {}) from Sub-Pen '{}/{}' (seq={}, registry_synced={}).\n",
                    out.removed_devices.len(),
                    out.revoked_grants.len(),
                    sanitize_cli_display(&out.pen_slug),
                    sanitize_cli_display(&out.subpen_slug),
                    out.head_seq,
                    out.registry_synced,
                ))?;
            }
            Ok(())
        }
    }
}
