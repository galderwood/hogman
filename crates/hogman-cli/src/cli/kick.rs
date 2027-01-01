//! Handle-default `hogman kick` CLI handler with hoisted owner-handle protection,
//! strict handle-only bare targeting, interactive `--device` picker, typed `KICK`
//! escalation parity with `vt100`, and commit-time TOCTOU verification
//! (`#4414`, `#4416`, `#4424`, `#4429`, `#6371`, `#6372`, `#6374`, `#6418`).

use std::io::{self, IsTerminal};
use std::path::Path;
use std::sync::Arc;

use anyhow::bail;

use hogman_dag::{
    Ed25519PublicKey, MAX_ADDITIONAL_REVOKE_DEVICES, format_device_name_for_render,
    normalize_member_handle,
};

use crate::config::{load_config, resolve_effective_pen_arg};
use crate::ops::{
    PreparedKickState, ResolvedDeviceCandidate, kick_devices_checked,
    prepare_kick_state_with_owner_info, resolve_pen,
};
use crate::state::{ClientStore, OwnerUnlockCache, open_hot_keychain, open_owner_vault_with_cache};

use super::knock::{ApprovePromptIo, StdApproveIo};
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::style;
use super::terminal::sanitize_cli_display;
use super::{CliContext, note_implicit_pen};

const MAX_ATOMIC_KICK_DEVICES: usize = MAX_ADDITIONAL_REVOKE_DEVICES + 1;

enum KickRequest {
    /// `hogman kick alice` / `hogman kick @alice`: revoke ALL active devices of a member.
    WholeMember { raw_handle: String },
    /// `hogman kick alice --device`: pick one active device (TTY picker / non-TTY fail-closed).
    PickMemberDevice { raw_handle: String },
    /// `hogman kick @alice/laptop` or `hogman kick alice --device laptop|<16..64-hex>`.
    MemberDevice {
        raw_handle: String,
        raw_device: String,
    },
    /// `hogman kick <64-hex>` or `hogman kick --device <64-hex>`.
    ExactPubkey { pubkey: Ed25519PublicKey },
    /// `hogman kick --device <non-64-hex-no-slash>` with no positional handle (fail-closed + hint).
    BareDeviceWithoutHandle { raw_device: String },
}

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
    run_kick_with_io(
        ctx,
        resolved.pen,
        target,
        device,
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
    device: Option<Option<String>>,
    yes: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    execute_kick_with_io_and_password_file(
        state_dir,
        allow_insecure_http,
        json,
        pen,
        target,
        device,
        yes,
        interactive,
        None,
        io,
    )
    .await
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
    let request = parse_kick_request(&pen, target, device)?;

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

    let (selected, expected_handle) =
        resolve_kick_request(&prepared, request, interactive, io)?;

    if selected.is_empty() {
        bail!("no revocable active devices matched target");
    }
    if selected
        .iter()
        .any(|c| c.device_pubkey == prepared.owner_device_pubkey)
    {
        bail!("cannot kick the active owner device; use 'hogman pen recover' to rotate owner keys");
    }

    let any_host = selected.iter().any(|c| c.is_host);
    let any_owner_handle = selected
        .iter()
        .any(|c| is_owner_handle_candidate(c, prepared.owner_handle.as_deref()));
    let require_exact_kick =
        any_host || any_owner_handle || (expected_handle.is_some() && selected.len() > 1);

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
        if any_host {
            prompt.push_str(
                "\nWarning: Hosted shares/listeners on [HOST] device(s) will stop serving immediately.\n",
            );
        }
        if any_owner_handle {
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
        if require_exact_kick {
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
    super::grant::maybe_renew_expiring_cert_grants_opportunistically(
        ctx.allow_insecure_http,
        ctx.json,
        &mut store,
        &owner,
        out.group_id,
        false,
    )
    .await;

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

fn is_exact_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn strip_optional_leading_at(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.strip_prefix('@').unwrap_or(trimmed)
}

fn parse_handle_slash_device(raw: &str) -> anyhow::Result<(String, String)> {
    let (h_raw, d_raw) = raw.split_once('/').expect("caller verified '/'");
    if d_raw.contains('/') {
        bail!(
            "invalid device target '{}'; expected '@<handle>/<device>'",
            sanitize_cli_display(raw)
        );
    }
    let h = h_raw.trim();
    let d = d_raw.trim();
    if h.is_empty() || d.is_empty() {
        bail!(
            "invalid device target '{}'; expected '@<handle>/<device>'",
            sanitize_cli_display(raw)
        );
    }
    Ok((h.to_owned(), d.to_owned()))
}

fn parse_kick_request(
    pen: &str,
    target: Option<String>,
    device: Option<Option<String>>,
) -> anyhow::Result<KickRequest> {
    match (target, device) {
        (None, None) => bail!(
            "pass a target member handle (`alice` / `@alice`), single device (`@alice/laptop`), or 64-hex pubkey (e.g. `hogman kick --pen {} alice`)",
            sanitize_cli_display(pen)
        ),
        (None, Some(None)) => bail!(
            "pass a member handle with `--device` (e.g. `hogman kick --pen {} alice --device`)",
            sanitize_cli_display(pen)
        ),
        (None, Some(Some(raw_d))) => {
            let d = raw_d.trim();
            if d.is_empty() {
                bail!("--device selector must not be empty");
            }
            if is_exact_64_hex(d) {
                let pk = Ed25519PublicKey::from_hex(&d.to_ascii_lowercase())?;
                pk.validate()?;
                Ok(KickRequest::ExactPubkey { pubkey: pk })
            } else if d.contains('/') {
                let (h, dev) = parse_handle_slash_device(d)?;
                Ok(KickRequest::MemberDevice {
                    raw_handle: h,
                    raw_device: dev,
                })
            } else {
                Ok(KickRequest::BareDeviceWithoutHandle {
                    raw_device: d.to_owned(),
                })
            }
        }
        (Some(raw_t), dev_opt) => {
            let t = raw_t.trim();
            if t.is_empty() {
                bail!("kick target must not be empty");
            }
            if is_exact_64_hex(t) {
                if dev_opt.is_some() {
                    bail!(
                        "cannot combine exact 64-hex pubkey target '{}' with `--device`",
                        sanitize_cli_display(t)
                    );
                }
                let pk = Ed25519PublicKey::from_hex(&t.to_ascii_lowercase())?;
                pk.validate()?;
                Ok(KickRequest::ExactPubkey { pubkey: pk })
            } else if t.contains('/') {
                if dev_opt.is_some() {
                    bail!(
                        "cannot combine '@handle/device' target '{}' with `--device`; use either '{}' or `hogman kick <handle> --device <device>`",
                        sanitize_cli_display(t),
                        sanitize_cli_display(t),
                    );
                }
                let (h, dev) = parse_handle_slash_device(t)?;
                Ok(KickRequest::MemberDevice {
                    raw_handle: h,
                    raw_device: dev,
                })
            } else {
                match dev_opt {
                    None => Ok(KickRequest::WholeMember {
                        raw_handle: t.to_owned(),
                    }),
                    Some(None) => Ok(KickRequest::PickMemberDevice {
                        raw_handle: t.to_owned(),
                    }),
                    Some(Some(raw_d)) => {
                        let d = raw_d.trim();
                        if d.is_empty() {
                            bail!("--device selector must not be empty");
                        }
                        Ok(KickRequest::MemberDevice {
                            raw_handle: t.to_owned(),
                            raw_device: d.to_owned(),
                        })
                    }
                }
            }
        }
    }
}

fn active_devices_matching_handle(
    prepared: &PreparedKickState,
    norm_handle: &str,
) -> Vec<ResolvedDeviceCandidate> {
    prepared
        .active_devices
        .iter()
        .filter(|c| {
            c.handle
                .as_deref()
                .and_then(|h| normalize_member_handle(h).ok())
                .is_some_and(|h| h == norm_handle)
        })
        .cloned()
        .collect()
}

fn active_devices_matching_name<'a>(
    prepared: &'a PreparedKickState,
    raw_name: &str,
) -> Vec<&'a ResolvedDeviceCandidate> {
    prepared
        .active_devices
        .iter()
        .filter(|c| {
            c.device_name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(raw_name))
        })
        .collect()
}

fn format_missing_handle_error(prepared: &PreparedKickState, raw_query: &str) -> anyhow::Error {
    let safe_q = sanitize_cli_display(raw_query);
    let safe_pen = sanitize_cli_display(&prepared.pen_slug);
    let name_matches = active_devices_matching_name(prepared, raw_query);
    if !name_matches.is_empty() {
        let non_self: Vec<&ResolvedDeviceCandidate> = name_matches
            .iter()
            .copied()
            .filter(|c| c.device_pubkey != prepared.owner_device_pubkey)
            .collect();
        if non_self.is_empty() {
            return anyhow::anyhow!(
                "no member handle '{safe_q}' found in pen '{safe_pen}' (device '{safe_q}' is the active owner device; use 'hogman pen recover' to rotate owner keys)"
            );
        }
        if non_self.len() == 1 {
            let c = non_self[0];
            if let (Some(h), Some(d)) = (c.handle.as_deref(), c.device_name.as_deref()) {
                let sh = sanitize_cli_display(h);
                let sd = sanitize_cli_display(d);
                return anyhow::anyhow!(
                    "no member handle '{safe_q}' found in pen '{safe_pen}' (did you mean 'hogman kick @{sh}/{sd}' or 'hogman kick {sh} --device {sd}'?)"
                );
            }
        }
        let listing = non_self
            .iter()
            .map(|c| {
                let h = sanitize_cli_display(c.handle.as_deref().unwrap_or("<unknown>"));
                let d = sanitize_cli_display(c.device_name.as_deref().unwrap_or("<unknown>"));
                format!("@{h}/{d}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        return anyhow::anyhow!(
            "no member handle '{safe_q}' found in pen '{safe_pen}' (found device(s): {listing} — run 'hogman kick @<handle>/<device>' or 'hogman kick <handle> --device <name>' to revoke a single device)"
        );
    }
    anyhow::anyhow!("no active member handle '{safe_q}' found in pen '{safe_pen}'")
}

fn resolve_kick_request<IO: ApprovePromptIo>(
    prepared: &PreparedKickState,
    request: KickRequest,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<(Vec<ResolvedDeviceCandidate>, Option<String>)> {
    match request {
        KickRequest::BareDeviceWithoutHandle { raw_device } => {
            let stripped = strip_optional_leading_at(&raw_device);
            if let Ok(norm_h) = normalize_member_handle(stripped)
                && !active_devices_matching_handle(prepared, &norm_h).is_empty()
            {
                let sh = sanitize_cli_display(&norm_h);
                bail!(
                    "'--device' expects a device selector after the member handle; to pick a device for '@{sh}', run `hogman kick {sh} --device` or `hogman kick {sh} --device <name>`"
                );
            }
            let matches = active_devices_matching_name(prepared, &raw_device);
            if !matches.is_empty() {
                let non_self: Vec<&ResolvedDeviceCandidate> = matches
                    .into_iter()
                    .filter(|c| c.device_pubkey != prepared.owner_device_pubkey)
                    .collect();
                if non_self.len() == 1
                    && let (Some(h), Some(d)) = (
                        non_self[0].handle.as_deref(),
                        non_self[0].device_name.as_deref(),
                    )
                {
                    let sh = sanitize_cli_display(h);
                    let sd = sanitize_cli_display(d);
                    bail!(
                        "pass a member handle with '--device' (did you mean `hogman kick @{sh}/{sd}` or `hogman kick {sh} --device {sd}`?)"
                    );
                }
            }
            bail!(
                "pass a member handle with `--device` (e.g. `hogman kick --pen {} alice --device <name>`), or pass an exact 64-hex pubkey",
                sanitize_cli_display(&prepared.pen_slug)
            );
        }
        KickRequest::ExactPubkey { pubkey } => {
            if pubkey == prepared.owner_device_pubkey {
                bail!(
                    "cannot kick the active owner device; use 'hogman pen recover' to rotate owner keys"
                );
            }
            let Some(cand) = prepared
                .active_devices
                .iter()
                .find(|c| c.device_pubkey == pubkey)
                .cloned()
            else {
                bail!(
                    "device {} is not an active device in pen '{}'",
                    pubkey.to_hex(),
                    sanitize_cli_display(&prepared.pen_slug)
                );
            };
            Ok((vec![cand], None))
        }
        KickRequest::WholeMember { raw_handle } => {
            // Hoisted owner-handle fail-closed guard (`#6371`, `#6372`): ALWAYS verify the
            // owner's own handle before permitting any whole-member kick.
            let Some(ref resolved_owner_handle) = prepared.owner_handle else {
                bail!(
                    "refusing whole-member kick: unable to verify the owner's own handle from the pen directory; revoke devices individually via 'hogman kick @<handle>/<device>' or 'hogman kick <64-hex>'"
                );
            };
            let stripped = strip_optional_leading_at(&raw_handle);
            let norm_handle = match normalize_member_handle(stripped) {
                Ok(h) => h,
                Err(_) => return Err(format_missing_handle_error(prepared, stripped)),
            };
            if resolved_owner_handle == &norm_handle {
                let sh = sanitize_cli_display(&norm_handle);
                bail!(
                    "refusing to kick the owner's own handle '@{sh}'; revoke individual secondary owner devices explicitly via 'hogman kick @{sh}/<device>' or 'hogman kick {sh} --device' (or run 'hogman pen recover' to rotate owner keys)"
                );
            }
            let devices = active_devices_matching_handle(prepared, &norm_handle);
            if devices.is_empty() {
                return Err(format_missing_handle_error(prepared, stripped));
            }
            if devices.len() > MAX_ATOMIC_KICK_DEVICES {
                let sh = sanitize_cli_display(&norm_handle);
                bail!(
                    "member '@{sh}' has {} active devices, exceeding the single-op limit of {MAX_ATOMIC_KICK_DEVICES}; revoke devices in batches via 'hogman kick @{sh}/<device>'",
                    devices.len()
                );
            }
            Ok((devices, Some(norm_handle)))
        }
        KickRequest::PickMemberDevice { raw_handle } => {
            let stripped = strip_optional_leading_at(&raw_handle);
            let norm_handle = match normalize_member_handle(stripped) {
                Ok(h) => h,
                Err(_) => return Err(format_missing_handle_error(prepared, stripped)),
            };
            let all_for_handle = active_devices_matching_handle(prepared, &norm_handle);
            if all_for_handle.is_empty() {
                return Err(format_missing_handle_error(prepared, stripped));
            }
            // Filter out the active owner device so `hogman kick <owner> --device` lets the
            // owner choose cleanly among their secondary devices.
            let mut pickable: Vec<ResolvedDeviceCandidate> = all_for_handle
                .into_iter()
                .filter(|c| c.device_pubkey != prepared.owner_device_pubkey)
                .collect();
            if pickable.is_empty() {
                let sh = sanitize_cli_display(&norm_handle);
                bail!(
                    "owner handle '@{sh}' has no secondary devices to kick (cannot kick the active owner device; use 'hogman pen recover' to rotate owner keys)"
                );
            }
            let sh = sanitize_cli_display(&norm_handle);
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
            let chosen = pickable.remove(choice - 1);
            Ok((vec![chosen], None))
        }
        KickRequest::MemberDevice {
            raw_handle,
            raw_device,
        } => {
            let stripped = strip_optional_leading_at(&raw_handle);
            let norm_handle = match normalize_member_handle(stripped) {
                Ok(h) => h,
                Err(_) => return Err(format_missing_handle_error(prepared, stripped)),
            };
            let all_for_handle = active_devices_matching_handle(prepared, &norm_handle);
            if all_for_handle.is_empty() {
                return Err(format_missing_handle_error(prepared, stripped));
            }
            let narrowed = narrow_kick_candidates(&all_for_handle, &raw_device)?;
            Ok((narrowed, None))
        }
    }
}

fn is_owner_handle_candidate(
    cand: &ResolvedDeviceCandidate,
    owner_handle: Option<&str>,
) -> bool {
    match owner_handle {
        // Fail safe when the owner's own handle cannot be verified from directory.
        None => true,
        Some(oh) => cand
            .handle
            .as_deref()
            .and_then(|h| normalize_member_handle(h).ok())
            .is_some_and(|h| h == oh),
    }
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

fn confirm_exact_token<IO: ApprovePromptIo>(
    io: &mut IO,
    expected_token: &str,
    cancel_msg: &str,
) -> anyhow::Result<()> {
    let Some(line) = io.read_line()? else {
        bail!("{cancel_msg}");
    };
    if line.trim() == expected_token {
        Ok(())
    } else {
        bail!("{cancel_msg}")
    }
}
