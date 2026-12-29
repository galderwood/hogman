//! Owner-only `hogman server enable|disable <handle> [device]` CLI handler with TTY multi-device
//! picker showing short fingerprints (`#4664`, `#4665` §3, `#4673`, `#4675`).

use std::io::{self, IsTerminal};
use std::path::Path;

use anyhow::bail;

use crate::config::load_config;
use crate::ops::{
    ServerDeviceCandidate, ServerTargetResolution, prepare_server_target_candidates, resolve_pen,
    server_disable, server_enable,
};
use crate::state::{ClientStore, SessionDeviceKeychains};

use super::knock::{ApprovePromptIo, StdApproveIo};
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::style;
use super::terminal::{resolve_effective_pen_or_pick_with_io, sanitize_cli_display};
use super::{CliContext, ServerCommand, note_implicit_pen};

pub(super) async fn run_server(ctx: &CliContext, action: ServerCommand) -> anyhow::Result<()> {
    let interactive = io::stdin().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    run_server_with_io(ctx, action, interactive, &mut std_io).await
}

/// Executes `hogman server enable|disable` against an explicit [`ApprovePromptIo`] for
/// deterministic TTY and non-TTY testing (`#4673`, `#4675`).
pub async fn execute_server_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    action: ServerCommand,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http,
        password_file: None,
        config: load_config(state_dir, allow_insecure_http)?,
    };
    run_server_with_io(&ctx, action, interactive, io).await
}

async fn run_server_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    action: ServerCommand,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    match action {
        ServerCommand::Enable {
            handle,
            device,
            pen,
            no_auto_renew,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            let resolved = resolve_effective_pen_or_pick_with_io(
                &store,
                &ctx.config,
                pen.as_deref(),
                true,
                ctx.json || !interactive,
                ctx.password_file.as_deref(),
                io,
            )?;
            note_implicit_pen(ctx, &resolved);
            if let Ok(rec) = resolve_pen(&store, &resolved.pen) {
                let gid = rec.group_id;
                let pw_source = PasswordSource::InteractiveOrFile {
                    password_file: ctx.password_file.as_deref(),
                    interactive: interactive && !ctx.json,
                };
                reconcile_and_unlock_pen_record(&mut store, &keychain, gid, true, &pw_source)?;
            }

            let resolution = prepare_server_target_candidates(
                &mut store,
                &keychain,
                &resolved.pen,
                &handle,
                device.as_deref(),
                ctx.allow_insecure_http,
            )
            .await?;
            let chosen = pick_server_device_with_io(
                &resolved.pen,
                "enable",
                resolution,
                interactive && !ctx.json,
                io,
            )?;

            let out = server_enable(
                &mut store,
                &keychain,
                &resolved.pen,
                chosen.device_pubkey,
                no_auto_renew,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                io.write_output(&format!("{}\n", serde_json::to_string_pretty(&out)?))?;
            } else if ctx.verbose {
                io.write_output(&format!(
                    "Enabled hosting on '{}' ({}, {}) in pen '{}' (seq={}, cert_grant={}, *.{}, 90d, auto_renew={}).\n",
                    sanitize_cli_display(&out.handle),
                    sanitize_cli_display(&out.device_name),
                    out.short_fingerprint,
                    sanitize_cli_display(&out.pen_slug),
                    out.set_host_seq,
                    out.cert_grant_id.to_hex(),
                    sanitize_cli_display(&out.pen_apex),
                    out.auto_renew_enabled,
                ))?;
            } else {
                let grant_short = style::short_hex_fingerprint(&out.cert_grant_id.to_hex());
                let renew_note = if out.auto_renew_enabled {
                    "auto-renew on"
                } else {
                    "auto-renew off"
                };
                io.write_output(&format!(
                    "Enabled hosting on '{}' ({}, [{}]) in pen '{}'.\n  Cert grant [{grant_short}] for *.{} (90d, {renew_note}, seq {}).\n",
                    sanitize_cli_display(&out.handle),
                    sanitize_cli_display(&out.device_name),
                    out.short_fingerprint,
                    sanitize_cli_display(&out.pen_slug),
                    sanitize_cli_display(&out.pen_apex),
                    out.set_host_seq,
                ))?;
                if !out.pen_members_can_host {
                    io.write_output(
                        "  Note: pen policy members_can_host is currently off; this device was explicitly enabled as an owner override.\n",
                    )?;
                }
            }
            Ok(())
        }
        ServerCommand::Disable {
            handle,
            device,
            pen,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            let resolved = resolve_effective_pen_or_pick_with_io(
                &store,
                &ctx.config,
                pen.as_deref(),
                true,
                ctx.json || !interactive,
                ctx.password_file.as_deref(),
                io,
            )?;
            note_implicit_pen(ctx, &resolved);
            if let Ok(rec) = resolve_pen(&store, &resolved.pen) {
                let gid = rec.group_id;
                let pw_source = PasswordSource::InteractiveOrFile {
                    password_file: ctx.password_file.as_deref(),
                    interactive: interactive && !ctx.json,
                };
                reconcile_and_unlock_pen_record(&mut store, &keychain, gid, true, &pw_source)?;
            }

            let resolution = prepare_server_target_candidates(
                &mut store,
                &keychain,
                &resolved.pen,
                &handle,
                device.as_deref(),
                ctx.allow_insecure_http,
            )
            .await?;
            let chosen = pick_server_device_with_io(
                &resolved.pen,
                "disable",
                resolution,
                interactive && !ctx.json,
                io,
            )?;

            let out = server_disable(
                &mut store,
                &keychain,
                &resolved.pen,
                chosen.device_pubkey,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                io.write_output(&format!("{}\n", serde_json::to_string_pretty(&out)?))?;
            } else if ctx.verbose {
                io.write_output(&format!(
                    "Disabled hosting on '{}' ({}, {}) in pen '{}' (seq={}, grants_revoked={}).\n",
                    sanitize_cli_display(&out.handle),
                    sanitize_cli_display(&out.device_name),
                    out.short_fingerprint,
                    sanitize_cli_display(&out.pen_slug),
                    out.set_host_seq,
                    out.revoked_grants.len(),
                ))?;
            } else {
                let grants_note = match out.revoked_grants.len() {
                    0 => "no active grants revoked".to_owned(),
                    1 => "1 grant revoked".to_owned(),
                    n => format!("{n} grants revoked"),
                };
                io.write_output(&format!(
                    "Disabled hosting on '{}' ({}, [{}]) in pen '{}' ({grants_note}, seq {}).\n",
                    sanitize_cli_display(&out.handle),
                    sanitize_cli_display(&out.device_name),
                    out.short_fingerprint,
                    sanitize_cli_display(&out.pen_slug),
                    out.set_host_seq,
                ))?;
            }
            Ok(())
        }
    }
}

fn pick_server_device_with_io<IO: ApprovePromptIo>(
    pen_slug: &str,
    verb: &str,
    resolution: ServerTargetResolution,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<ServerDeviceCandidate> {
    match resolution {
        ServerTargetResolution::Single(cand) => Ok(cand),
        ServerTargetResolution::Multiple {
            handle,
            device_filter,
            mut candidates,
        } => {
            if interactive {
                let mut prompt = match device_filter {
                    Some(ref name) => format!(
                        "Multiple devices for '{}' match '{}' in pen '{}':\n",
                        sanitize_cli_display(&handle),
                        sanitize_cli_display(name),
                        sanitize_cli_display(pen_slug),
                    ),
                    None => format!(
                        "Member '{}' has multiple active devices in pen '{}':\n",
                        sanitize_cli_display(&handle),
                        sanitize_cli_display(pen_slug),
                    ),
                };
                for (idx, c) in candidates.iter().enumerate() {
                    prompt.push_str(&format!(
                        "  [{}] {} ({}) [{}]\n",
                        idx + 1,
                        sanitize_cli_display(&c.device_name),
                        c.short_fingerprint,
                        c.role_label(),
                    ));
                }
                prompt.push_str("\nSelect device number (or press Enter to cancel): ");
                io.write_prompt(&prompt)?;
                let Some(line) = io.read_line()? else {
                    bail!("server {verb} canceled");
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    bail!("server {verb} canceled");
                }
                let choice: usize = trimmed
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid device selection '{trimmed}'"))?;
                if choice == 0 || choice > candidates.len() {
                    bail!("selection {choice} out of range (1..={})", candidates.len());
                }
                Ok(candidates.remove(choice - 1))
            } else if let Some(ref name) = device_filter {
                let listing: Vec<String> = candidates
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}, [{}], {})",
                            sanitize_cli_display(&c.device_name),
                            c.short_fingerprint,
                            c.role_label(),
                            c.device_pubkey.to_hex(),
                        )
                    })
                    .collect();
                bail!(
                    "multiple active devices for '{}' share device name '{}' in pen '{}' ({}); pass the exact 64-hex device pubkey: hogman server {verb} {} <64-hex-pubkey>",
                    sanitize_cli_display(&handle),
                    sanitize_cli_display(name),
                    sanitize_cli_display(pen_slug),
                    listing.join("; "),
                    sanitize_cli_display(&handle),
                );
            } else {
                let listing: Vec<String> = candidates
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({}) [{}]",
                            sanitize_cli_display(&c.device_name),
                            c.short_fingerprint,
                            c.role_label(),
                        )
                    })
                    .collect();
                bail!(
                    "member '{}' has {} active devices in pen '{}' ({}); pass the device name or 64-hex pubkey: hogman server {verb} {} <device>",
                    sanitize_cli_display(&handle),
                    candidates.len(),
                    sanitize_cli_display(pen_slug),
                    listing.join("; "),
                    sanitize_cli_display(&handle),
                );
            }
        }
    }
}
