//! Handle-default `hogman kick` CLI handler with hoisted owner-handle protection,
//! strict handle-only bare targeting, interactive `--device` picker, typed `KICK`
//! escalation parity with `vt100`, and commit-time TOCTOU verification
//! (`#4414`, `#4416`, `#4424`, `#4429`, `#6371`, `#6372`, `#6374`, `#6418`).

use std::io::{self, IsTerminal};
use std::path::Path;
use std::sync::Arc;

use anyhow::bail;

use hogman_dag::{Ed25519PublicKey, format_device_name_for_render};

use crate::config::{load_config, resolve_effective_pen_arg};
use crate::ops::{
    KickResolution, KickRiskAssessment, ResolvedDeviceCandidate, is_owner_handle_candidate,
    kick_devices_checked, parse_kick_target, prepare_kick_state_with_owner_info,
    resolve_kick_target, resolve_pen,
};
use crate::state::{ClientStore, OwnerUnlockCache, open_hot_keychain, open_owner_vault_with_cache};

use super::knock::{ApprovePromptIo, StdApproveIo};
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::style;
use super::terminal::sanitize_cli_display;
use super::{CliContext, note_implicit_pen};

pub(super) async fn run_kick(
    ctx: &CliContext,
    pen: Option<String>,
    target: Option<String>,
    device: Option<Option<String>>,
    yes: bool,
) -> anyhow::Result<()> {
    let store = ClientStore::open(ctx.state_dir.clone())?;
    // `allow_multi_default = false`: keep `--pen` explicitly required when multiple active pens exist.
    let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), false)?;
    note_implicit_pen(ctx, &resolved);
    drop(store);

    let interactive = io::stdin().is_terminal() && io::stderr().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    run_kick_with_io(ctx, resolved.pen, target, device, yes, interactive, &mut std_io).await
}

/// Executes `hogman kick` against an explicit [`ApprovePromptIo`] for deterministic tests.
#[allow(clippy::too_many_arguments)]
pub async fn execute_kick_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: String,
    target: Option<String>,
    device: Option<Option<String>>,
    yes: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    execute_kick_with_io_and_password_file(state_dir, allow_insecure_http, json, pen, target, device, yes, interactive, None, io).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_kick_with_io_and_password_file<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: String,
    target: Option<String>,
    device: Option<Option<String>>,
    yes: bool,
    interactive: bool,
    password_file: Option<&Path>,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http,
        password_file: password_file.map(Path::to_path_buf),
        config: load_config(state_dir, allow_insecure_http)?,
    };
    run_kick_with_io(&ctx, pen, target, device, yes, interactive, io).await
}

#[allow(clippy::too_many_arguments)]
async fn run_kick_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    pen: String,
    target: Option<String>,
    device: Option<Option<String>>,
    confirm: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let spec = parse_kick_target(&pen, target, device)?;

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
    if let Ok(rec) = resolve_pen(&store, &pen) {
        let gid = rec.group_id;
        let pw_source = PasswordSource::InteractiveOrFile {
            password_file: ctx.password_file.as_deref(),
            interactive: interactive && !ctx.json,
        };
        reconcile_and_unlock_pen_record(&mut store, &owner, gid, true, &pw_source)?;
    }

    let prepared =
        prepare_kick_state_with_owner_info(&mut store, &hot, &owner, &pen, ctx.allow_insecure_http)
            .await?;

    let (selected, expected_handle, risk) = match resolve_kick_target(&prepared, spec)? {
        KickResolution::Selected {
            devices,
            expected_handle,
            risk,
        } => (devices, expected_handle, risk),
        KickResolution::NeedsDevicePick {
            handle,
            mut pickable,
        } => {
            let sh = sanitize_cli_display(&handle);
            let safe_pen = sanitize_cli_display(&prepared.pen_slug);
            if !interactive {
                let mut listing = String::new();
                for cand in &pickable {
                    let dev_display = display_device_name(cand);
                    let fp = style::short_hex_fingerprint(&cand.device_pubkey.to_hex());
                    let host_badge = if cand.is_host { " [HOST]" } else { "" };
                    listing.push_str(&format!(
                        "  - @{sh}/{} [{fp}]{host_badge}\n",
                        sanitize_cli_display(&dev_display),
                    ));
                }
                let example_dev = pickable[0]
                    .device_name
                    .as_deref()
                    .map(sanitize_cli_display)
                    .unwrap_or_else(|| pickable[0].device_pubkey.to_hex());
                bail!(
                    "interactive `--device` picker requires a TTY; active devices for '@{sh}' in pen '{safe_pen}':\n{listing}pass `--device <name>` (e.g. `hogman kick {sh} --device {example_dev}`) or `hogman kick @{sh}/{example_dev}`"
                );
            }

            let mut prompt = format!("Active devices for @{sh} in pen '{safe_pen}':\n");
            for (idx, cand) in pickable.iter().enumerate() {
                prompt.push_str(&format!(
                    "  {}. {}\n",
                    idx + 1,
                    format_kick_device_entry(
                        cand,
                        is_owner_handle_candidate(cand, prepared.owner_handle.as_deref()),
                    ),
                ));
            }
            prompt.push_str(&format!(
                "\nSelect device number to revoke (1-{}, or Enter to cancel): ",
                pickable.len()
            ));
            io.write_prompt(&prompt)?;
            let Some(line) = io.read_line()? else {
                bail!("kick canceled");
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                bail!("kick canceled");
            }
            let choice: usize = trimmed.parse().map_err(|_| {
                anyhow::anyhow!(
                    "invalid device selection '{}' (expected 1..={})",
                    sanitize_cli_display(trimmed),
                    pickable.len()
                )
            })?;
            if choice == 0 || choice > pickable.len() {
                bail!("selection {choice} out of range (1..={})", pickable.len());
            }
            let chosen = vec![pickable.remove(choice - 1)];
            let risk =
                KickRiskAssessment::assess(&chosen, prepared.owner_handle.as_deref(), false);
            (chosen, None, risk)
        }
    };

    if !confirm {
        if !interactive {
            if let Some(ref handle) = expected_handle {
                let sh = sanitize_cli_display(handle);
                bail!(
                    "RevokeDevice is a high-privilege Owner mutation affecting {} device(s) for @{sh}; pass --yes to proceed (or revoke a single device via 'hogman kick @{sh}/<device>')",
                    selected.len()
                );
            }
            bail!(
                "RevokeDevice is a high-privilege Owner mutation affecting {} device(s); pass --yes to proceed",
                selected.len()
            );
        }
        let count = selected.len();
        let noun = if count == 1 { "device" } else { "devices" };
        let mut prompt = if let Some(ref handle) = expected_handle {
            format!(
                "Revoke @{} ({count} active {noun}) in pen '{}':\n",
                sanitize_cli_display(handle),
                sanitize_cli_display(&prepared.pen_slug),
            )
        } else if let Some(handle) = selected.first().and_then(|c| c.handle.as_deref()) {
            format!(
                "Revoke {count} {noun} for @{} in pen '{}':\n",
                sanitize_cli_display(handle),
                sanitize_cli_display(&prepared.pen_slug),
            )
        } else {
            format!(
                "Revoke {count} {noun} in pen '{}':\n",
                sanitize_cli_display(&prepared.pen_slug),
            )
        };
        for cand in &selected {
            prompt.push_str(&format!(
                "  - {}\n",
                format_kick_device_entry(
                    cand,
                    is_owner_handle_candidate(cand, prepared.owner_handle.as_deref())
                ),
            ));
        }
        if let Some(ref handle) = expected_handle {
            let sh = sanitize_cli_display(handle);
            prompt.push_str(&format!(
                "\nThis revokes the entire member (all {count} active {noun}). To kick a single device instead, cancel and run: hogman kick @{sh}/<device>\n",
            ));
        }
        if risk.any_host {
            prompt.push_str(
                "\nWarning: Hosted shares/listeners on [HOST] device(s) will stop serving immediately.\n",
            );
        }
        if risk.any_owner_handle {
            if let Some(ref owner_h) = prepared.owner_handle {
                prompt.push_str(&format!(
                    "\nWarning: Target belongs to the owner's own handle (@{}).\n",
                    sanitize_cli_display(owner_h),
                ));
            } else {
                prompt.push_str(
                    "\nWarning: Owner's own handle could not be verified from directory.\n",
                );
            }
        }
        if risk.require_exact_kick_confirmation {
            prompt.push_str("\nType KICK to confirm revocation [anything else cancels]: ");
            io.write_prompt(&prompt)?;
            confirm_exact_token(io, "KICK", "kick canceled")?;
        } else {
            prompt.push_str("\nProceed? [y/N]: ");
            io.write_prompt(&prompt)?;
            confirm_yes_no_default_no(io, "kick canceled")?;
        }
    }

    let target_pks: Vec<Ed25519PublicKey> = selected.iter().map(|c| c.device_pubkey).collect();
    let out = kick_devices_checked(
        &mut store,
        &hot,
        &owner,
        &prepared.pen_slug,
        &target_pks,
        expected_handle.as_deref(),
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        let payload = if out.revoked_devices.len() == 1 {
            serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "revoked_device": out.revoked_device.to_hex(),
                "gmk_epoch": out.gmk_epoch,
                "gmk_rotated": out.gmk_rotated,
                "entry_seq": out.entry_seq,
                "registry_synced": out.registry_synced,
            })
        } else {
            let revoked_devices: Vec<String> =
                out.revoked_devices.iter().map(|pk| pk.to_hex()).collect();
            serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "revoked_devices": revoked_devices,
                "count": out.revoked_devices.len(),
                "gmk_epoch": out.gmk_epoch,
                "gmk_rotated": out.gmk_rotated,
                "entry_seq": out.entry_seq,
                "registry_synced": out.registry_synced,
            })
        };
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
        return Ok(());
    }

    let safe_pen = sanitize_cli_display(&out.pen_slug);
    let offline_note = if out.registry_synced { "" } else { " (offline)" };
    if out.revoked_devices.len() == 1 {
        let line = if ctx.verbose {
            format!(
                "Revoked device {} in pen '{safe_pen}' (GroupID: {}, seq: {}, new GMK epoch: {}, registry_synced: {})\n",
                out.revoked_device.to_hex(),
                out.group_id.to_hex(),
                out.entry_seq,
                out.gmk_epoch,
                out.registry_synced,
            )
        } else {
            let fp = style::short_hex_fingerprint(&out.revoked_device.to_hex());
            format!(
                "Revoked device [{fp}] from pen '{safe_pen}'{offline_note}.\n  GMK rotated to epoch {} (seq {}).\n",
                out.gmk_epoch, out.entry_seq,
            )
        };
        io.write_output(&line)?;
    } else {
        let header = if ctx.verbose {
            format!(
                "Revoked {} devices atomically in pen '{safe_pen}' (GroupID: {}, seq: {}, new GMK epoch: {}, registry_synced: {}):\n",
                out.revoked_devices.len(),
                out.group_id.to_hex(),
                out.entry_seq,
                out.gmk_epoch,
                out.registry_synced,
            )
        } else {
            format!(
                "Revoked {} devices from pen '{safe_pen}'{offline_note} (GMK epoch {}, seq {}):\n",
                out.revoked_devices.len(),
                out.gmk_epoch,
                out.entry_seq,
            )
        };
        io.write_output(&header)?;
        for pk in &out.revoked_devices {
            if ctx.verbose {
                io.write_output(&format!("  - {}\n", pk.to_hex()))?;
            } else {
                io.write_output(&format!(
                    "  - [{}]\n",
                    style::short_hex_fingerprint(&pk.to_hex())
                ))?;
            }
        }
    }

    Ok(())
}

fn display_device_name(cand: &ResolvedDeviceCandidate) -> String {
    cand.device_name
        .as_deref()
        .map(|raw| format_device_name_for_render(raw, &cand.device_pubkey))
        .unwrap_or_else(|| "<unknown>".to_owned())
}

fn format_kick_device_entry(cand: &ResolvedDeviceCandidate, is_owner_handle: bool) -> String {
    let device_display = display_device_name(cand);
    let short_fp = style::short_hex_fingerprint(&cand.device_pubkey.to_hex());
    let host_badge = if cand.is_host { " [HOST]" } else { "" };
    let owner_badge = if is_owner_handle {
        " [OWNER-HANDLE]"
    } else {
        ""
    };
    format!(
        "{} [{short_fp}]{host_badge}{owner_badge}",
        sanitize_cli_display(&device_display),
    )
}

fn confirm_kick_line<IO: ApprovePromptIo>(
    io: &mut IO,
    cancel_msg: &str,
    accept: impl FnOnce(&str) -> bool,
) -> anyhow::Result<()> {
    match io.read_line()? {
        Some(line) if accept(line.trim()) => Ok(()),
        _ => bail!("{cancel_msg}"),
    }
}

fn confirm_yes_no_default_no<IO: ApprovePromptIo>(io: &mut IO, cancel_msg: &str) -> anyhow::Result<()> {
    confirm_kick_line(io, cancel_msg, |t| t.eq_ignore_ascii_case("y") || t.eq_ignore_ascii_case("yes"))
}

fn confirm_exact_token<IO: ApprovePromptIo>(
    io: &mut IO,
    expected_token: &str,
    cancel_msg: &str,
) -> anyhow::Result<()> {
    confirm_kick_line(io, cancel_msg, |t| t == expected_token)
}
