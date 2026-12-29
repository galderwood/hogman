//! Handle/machine/pubkey `hogman kick` CLI handler with owner self-exclusion,
//! interactive disambiguation, `--device` narrowing, and `--all` revocation
//! (`#4414`, `#4416`, `#4424`, `#4429`).

use std::io::{self, IsTerminal};
use std::path::Path;

use anyhow::bail;

use hogman_dag::{Ed25519PublicKey, format_device_name_for_render};

use crate::config::{load_config, resolve_effective_pen_arg};
use crate::ops::{
    ResolvedDeviceCandidate, ResolvedDeviceMatch, kick_devices,
    prepare_kick_targets_with_owner_info, resolve_pen,
};
use crate::state::{ClientStore, SessionDeviceKeychains};

use super::knock::{ApprovePromptIo, StdApproveIo};
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::style;
use super::terminal::sanitize_cli_display;
use super::{CliContext, format_revoked_published_waker_warning, note_implicit_pen};

pub(super) async fn run_kick(
    ctx: &CliContext,
    pen: Option<String>,
    target: Option<String>,
    device: Option<String>,
    all: bool,
    yes: bool,
) -> anyhow::Result<()> {
    let store = ClientStore::open(ctx.state_dir.clone())?;
    // `allow_multi_default = false`: keep `--pen` explicitly required when multiple active pens exist.
    let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), false)?;
    note_implicit_pen(ctx, &resolved);
    drop(store);

    let interactive = io::stdin().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    run_kick_with_io(
        ctx,
        resolved.pen,
        target,
        device,
        all,
        yes,
        interactive,
        &mut std_io,
    )
    .await
}

/// Executes `hogman kick` against an explicit [`ApprovePromptIo`] for deterministic tests.
#[allow(clippy::too_many_arguments)]
pub async fn execute_kick_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: String,
    target: Option<String>,
    device: Option<String>,
    all: bool,
    yes: bool,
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
    run_kick_with_io(&ctx, pen, target, device, all, yes, interactive, io).await
}

#[allow(clippy::too_many_arguments)]
async fn run_kick_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    pen: String,
    target: Option<String>,
    device: Option<String>,
    all: bool,
    confirm: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let (primary_query, narrowing_device) = match (target, device) {
        (Some(t), narrowing) => (t, narrowing),
        (None, Some(d)) => (d, None),
        (None, None) => {
            bail!(
                "pass a target handle/machine/pubkey or --device <name|64hex> (e.g. `hogman kick --pen {pen} alice`)"
            );
        }
    };

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
    if let Ok(rec) = resolve_pen(&store, &pen) {
        let gid = rec.group_id;
        let pw_source = PasswordSource::InteractiveOrFile {
            password_file: ctx.password_file.as_deref(),
            interactive: interactive && !ctx.json,
        };
        reconcile_and_unlock_pen_record(&mut store, &keychain, gid, true, &pw_source)?;
    }
    let (resolved, owner_device_pubkey, owner_handle) = prepare_kick_targets_with_owner_info(
        &mut store,
        &keychain,
        &pen,
        &primary_query,
        ctx.allow_insecure_http,
    )
    .await?;

    // S1 (`#4680` §4): Refuse `hogman kick <owner-handle> --all` (both interactive and `--yes`)
    // so secondary owner devices can only be revoked individually with `--device <name>`.
    // Fail closed if `all == true` and the owner's own handle cannot be resolved from the
    // verified directory.
    if all {
        let Some(ref resolved_owner_handle) = owner_handle else {
            bail!(
                "refusing `hogman kick --all`: unable to verify the owner's own handle from the pen directory; revoke devices individually via `hogman kick <target> --device <name>`"
            );
        };
        if let ResolvedDeviceMatch::Handle { ref handle, .. } = resolved
            && resolved_owner_handle == handle
        {
            bail!(
                "refusing `hogman kick {} --all` against the owner's own handle; revoke individual secondary owner devices explicitly via `hogman kick {} --device <name>`",
                sanitize_cli_display(handle),
                sanitize_cli_display(handle),
            );
        }
    }

    let mut candidates = match resolved {
        ResolvedDeviceMatch::ExactPubkey(c) | ResolvedDeviceMatch::UniqueDeviceName(c) => vec![c],
        ResolvedDeviceMatch::Handle { devices, .. } => devices,
        ResolvedDeviceMatch::Ambiguous(cands) => {
            let listing = cands
                .iter()
                .map(format_kick_candidate_inline)
                .collect::<Vec<_>>()
                .join("; ");
            bail!(
                "kick target '{}' is ambiguous ({} devices match: {}); specify the handle, --device <64hex>, or exact 64-hex pubkey",
                sanitize_cli_display(&primary_query),
                cands.len(),
                listing,
            );
        }
    };

    if let Some(ref narrow) = narrowing_device {
        candidates = narrow_kick_candidates(&candidates, narrow)?;
    }
    if candidates.is_empty() {
        bail!(
            "no revocable active devices matched '{}'",
            sanitize_cli_display(&primary_query)
        );
    }
    if candidates
        .iter()
        .any(|c| c.device_pubkey == owner_device_pubkey)
    {
        bail!("cannot kick the active owner device; use 'hogman recover' to rotate owner keys");
    }

    let interactive_flow = interactive && !confirm;
    let selected: Vec<ResolvedDeviceCandidate> = if candidates.len() == 1 {
        let cand = candidates.remove(0);
        if !confirm {
            if !interactive_flow {
                bail!("RevokeDevice is a high-privilege Owner mutation; pass --yes to proceed");
            }
            io.write_prompt(&format!(
                "Revoke device in pen '{}':\n  {}\n\nProceed? [y/N]: ",
                sanitize_cli_display(&pen),
                format_kick_candidate_line(&cand),
            ))?;
            confirm_yes_no_default_no(io, "kick canceled")?;
        }
        vec![cand]
    } else if all {
        if !confirm {
            if !interactive_flow {
                bail!(
                    "non-interactive `hogman kick --all` requires --yes (affecting {} devices)",
                    candidates.len()
                );
            }
            let mut prompt = format!(
                "Revoke ALL {} active devices matching '{}' in pen '{}':\n",
                candidates.len(),
                sanitize_cli_display(&primary_query),
                sanitize_cli_display(&pen),
            );
            for cand in &candidates {
                prompt.push_str(&format!("  - {}\n", format_kick_candidate_line(cand)));
            }
            prompt.push_str("\nRevoke all listed devices? [y/N]: ");
            io.write_prompt(&prompt)?;
            confirm_yes_no_default_no(io, "kick canceled")?;
        }
        candidates
    } else if interactive_flow {
        let mut prompt = format!(
            "Multiple active devices match '{}' in pen '{}':\n",
            sanitize_cli_display(&primary_query),
            sanitize_cli_display(&pen),
        );
        for (idx, cand) in candidates.iter().enumerate() {
            prompt.push_str(&format!(
                "  [{}] {}\n",
                idx + 1,
                format_kick_candidate_line(cand)
            ));
        }
        prompt.push_str("\nSelect device number to revoke (or press Enter to cancel): ");
        io.write_prompt(&prompt)?;
        let Some(line) = io.read_line()? else {
            bail!("kick canceled");
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            bail!("kick canceled");
        }
        let choice: usize = trimmed
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid device selection '{trimmed}'"))?;
        if choice == 0 || choice > candidates.len() {
            bail!("selection {choice} out of range (1..={})", candidates.len());
        }
        let chosen = candidates.remove(choice - 1);
        io.write_prompt(&format!(
            "Revoke {}? [y/N]: ",
            format_kick_candidate_line(&chosen)
        ))?;
        confirm_yes_no_default_no(io, "kick canceled")?;
        vec![chosen]
    } else {
        let listing = candidates
            .iter()
            .map(format_kick_candidate_inline)
            .collect::<Vec<_>>()
            .join("; ");
        bail!(
            "handle '{}' has {} active devices ({}); pass --device <name|64hex> or --all --yes",
            sanitize_cli_display(&primary_query),
            candidates.len(),
            listing,
        );
    };

    let target_pks: Vec<Ed25519PublicKey> = selected.iter().map(|c| c.device_pubkey).collect();
    let out = kick_devices(
        &mut store,
        &keychain,
        &pen,
        &target_pks,
        ctx.allow_insecure_http,
    )
    .await?;

    for rw in &out.revoked_published_wakers {
        let handle_device = selected
            .iter()
            .find(|c| c.device_pubkey.to_hex() == rw.waker_device_pubkey_hex)
            .and_then(|c| Some((c.handle.as_deref()?, c.device_name.as_deref()?)));
        let warning = format_revoked_published_waker_warning(rw, handle_device);
        io.write_prompt(&format!("{warning}\n"))?;
    }

    if ctx.json {
        if out.revoked_devices.len() == 1 {
            io.write_output(&format!(
                "{}\n",
                serde_json::to_string_pretty(&serde_json::json!({
                    "group_id": out.group_id.to_hex(),
                    "revoked_device": out.revoked_device.to_hex(),
                    "gmk_epoch": out.gmk_epoch,
                    "gmk_rotated": out.gmk_rotated,
                    "entry_seq": out.entry_seq,
                    "registry_synced": out.registry_synced,
                }))?
            ))?;
        } else {
            let revoked_devices: Vec<String> =
                out.revoked_devices.iter().map(|pk| pk.to_hex()).collect();
            io.write_output(&format!(
                "{}\n",
                serde_json::to_string_pretty(&serde_json::json!({
                    "group_id": out.group_id.to_hex(),
                    "revoked_devices": revoked_devices,
                    "count": out.revoked_devices.len(),
                    "gmk_epoch": out.gmk_epoch,
                    "gmk_rotated": out.gmk_rotated,
                    "entry_seq": out.entry_seq,
                    "registry_synced": out.registry_synced,
                }))?
            ))?;
        }
    } else if out.revoked_devices.len() == 1 {
        if ctx.verbose {
            io.write_output(&format!(
                "Revoked device {} in pen '{}' (GroupID: {}, seq: {}, new GMK epoch: {}, registry_synced: {})\n",
                out.revoked_device.to_hex(),
                sanitize_cli_display(&out.pen_slug),
                out.group_id.to_hex(),
                out.entry_seq,
                out.gmk_epoch,
                out.registry_synced,
            ))?;
        } else {
            let fp = style::short_hex_fingerprint(&out.revoked_device.to_hex());
            let offline_note = if out.registry_synced {
                ""
            } else {
                " (offline)"
            };
            io.write_output(&format!(
                "Revoked device [{fp}] from pen '{}'{offline_note}.\n  GMK rotated to epoch {} (seq {}).\n",
                sanitize_cli_display(&out.pen_slug),
                out.gmk_epoch,
                out.entry_seq,
            ))?;
        }
    } else if ctx.verbose {
        io.write_output(&format!(
            "Revoked {} devices atomically in pen '{}' (GroupID: {}, seq: {}, new GMK epoch: {}, registry_synced: {}):\n",
            out.revoked_devices.len(),
            sanitize_cli_display(&out.pen_slug),
            out.group_id.to_hex(),
            out.entry_seq,
            out.gmk_epoch,
            out.registry_synced,
        ))?;
        for pk in &out.revoked_devices {
            io.write_output(&format!("  - {}\n", pk.to_hex()))?;
        }
    } else {
        let offline_note = if out.registry_synced {
            ""
        } else {
            " (offline)"
        };
        io.write_output(&format!(
            "Revoked {} devices from pen '{}'{offline_note} (GMK epoch {}, seq {}):\n",
            out.revoked_devices.len(),
            sanitize_cli_display(&out.pen_slug),
            out.gmk_epoch,
            out.entry_seq,
        ))?;
        for pk in &out.revoked_devices {
            io.write_output(&format!(
                "  - [{}]\n",
                style::short_hex_fingerprint(&pk.to_hex())
            ))?;
        }
    }

    Ok(())
}

fn narrow_kick_candidates(
    candidates: &[ResolvedDeviceCandidate],
    raw_device: &str,
) -> anyhow::Result<Vec<ResolvedDeviceCandidate>> {
    let trimmed = raw_device.trim();
    if trimmed.is_empty() {
        bail!("--device selector must not be empty");
    }
    let lower = trimmed.to_ascii_lowercase();
    let is_hex_selector =
        (16..=64).contains(&lower.len()) && lower.bytes().all(|b| b.is_ascii_hexdigit());

    let mut matched = Vec::new();
    for c in candidates {
        if is_hex_selector && c.device_pubkey.to_hex().starts_with(&lower) {
            matched.push(c.clone());
            continue;
        }
        if c.device_name
            .as_deref()
            .is_some_and(|dn| dn.eq_ignore_ascii_case(trimmed))
        {
            matched.push(c.clone());
        }
    }
    match matched.len() {
        0 => bail!(
            "no active device for this target matches --device '{}'",
            sanitize_cli_display(trimmed)
        ),
        1 => Ok(matched),
        _ => bail!(
            "--device '{}' matched {} devices; pass the exact 64-hex pubkey",
            sanitize_cli_display(trimmed),
            matched.len()
        ),
    }
}

fn format_kick_role(cand: &ResolvedDeviceCandidate) -> &'static str {
    if cand.is_host { "SERVER" } else { "DEVICE" }
}

fn format_kick_candidate_line(cand: &ResolvedDeviceCandidate) -> String {
    let device_display = cand
        .device_name
        .as_deref()
        .map(|raw| format_device_name_for_render(raw, &cand.device_pubkey))
        .unwrap_or_else(|| "<unknown>".to_owned());
    format!(
        "handle={} | device={} | role={} | fingerprint={}",
        sanitize_cli_display(cand.handle.as_deref().unwrap_or("<unknown>")),
        sanitize_cli_display(&device_display),
        format_kick_role(cand),
        cand.fingerprint,
    )
}

fn format_kick_candidate_inline(cand: &ResolvedDeviceCandidate) -> String {
    let device_display = cand
        .device_name
        .as_deref()
        .map(|raw| format_device_name_for_render(raw, &cand.device_pubkey))
        .unwrap_or_else(|| "<unknown>".to_owned());
    format!(
        "{} ({}, {}, {})",
        sanitize_cli_display(cand.handle.as_deref().unwrap_or("<unknown>")),
        sanitize_cli_display(&device_display),
        format_kick_role(cand),
        cand.fingerprint,
    )
}

fn confirm_yes_no_default_no<IO: ApprovePromptIo>(
    io: &mut IO,
    cancel_msg: &str,
) -> anyhow::Result<()> {
    let Some(line) = io.read_line()? else {
        bail!("{cancel_msg}");
    };
    let trimmed = line.trim();
    if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        bail!("{cancel_msg}")
    }
}
