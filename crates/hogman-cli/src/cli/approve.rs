//! Owner Step-3 `hogman approve` CLI handler supporting 6-digit verify code matching,
//! interactive SAS verification without leaking expected codes, owner-side handle collision
//! resolution (`#4395`), SAS warning (`#4380`), and fail-closed `SERVER` confirmation
//! (`#4385`, `#4386`).

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;

use anyhow::bail;

use hogman_dag::{SubPenId, format_device_name_for_render, format_verify_code, parse_verify_code};

use crate::config::{load_config, resolve_effective_pen_arg};
use crate::ops::{
    ApproveCommitOptions, PreparedApproveInvite, SAS_VERIFY_CODE_WARNING,
    commit_approve_invite_with_options, list_verified_pending_approvals,
    prepare_approve_invite_with_options, resolve_pen,
};
use crate::state::{ClientStore, LocalFileKeychain};

use super::style;
use super::terminal::sanitize_cli_display;
use super::{CliContext, note_implicit_pen};

/// Exact interactive prompt asking the owner to enter the 6-digit SAS verify code shown on
/// the joining device (without ever displaying the expected code first).
pub const VERIFY_CODE_PROMPT: &str =
    "Enter the 6-digit verify code shown on the joining device (NNN-NNN): ";

/// Abstract terminal I/O channel for `hogman approve` so interactive prompts never hold
/// `stdin`/`stderr` locks across `.await` points and can be tested deterministically.
pub trait ApprovePromptIo {
    fn write_prompt(&mut self, text: &str) -> io::Result<()>;
    fn read_line(&mut self) -> io::Result<Option<String>>;
    fn write_output(&mut self, text: &str) -> io::Result<()>;
}

pub(super) struct StdApproveIo;

impl ApprovePromptIo for StdApproveIo {
    fn write_prompt(&mut self, text: &str) -> io::Result<()> {
        let mut stderr = io::stderr().lock();
        stderr.write_all(text.as_bytes())?;
        stderr.flush()
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        let mut line = String::new();
        let n = io::stdin().lock().read_line(&mut line)?;
        if n == 0 { Ok(None) } else { Ok(Some(line)) }
    }

    fn write_output(&mut self, text: &str) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(text.as_bytes())?;
        stdout.flush()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_approve(
    ctx: &CliContext,
    pen: Option<String>,
    verify_code: Option<String>,
    invite_id: Option<String>,
    device: Option<String>,
    handle_override: Option<String>,
    yes: bool,
    confirm_server: bool,
    no_auto_renew: bool,
    add_to_subpens: Option<String>,
) -> anyhow::Result<()> {
    let store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved);
    drop(store);

    let interactive = io::stdin().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    run_approve_with_io(
        ctx,
        resolved.pen,
        verify_code,
        invite_id,
        device,
        handle_override,
        yes,
        confirm_server,
        no_auto_renew,
        add_to_subpens,
        interactive,
        &mut std_io,
    )
    .await
}

/// Runs `hogman approve` against an explicit [`ApprovePromptIo`] and `interactive` flag
/// (used by CLI end-to-end tests to exercise interactive SAS code entry and `SERVER`
/// confirmation deterministically).
#[allow(clippy::too_many_arguments)]
pub async fn execute_approve_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: String,
    verify_code: Option<String>,
    invite_id: Option<String>,
    device: Option<String>,
    handle_override: Option<String>,
    yes: bool,
    confirm_server: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    execute_approve_with_options_io(
        state_dir,
        allow_insecure_http,
        json,
        pen,
        verify_code,
        invite_id,
        device,
        handle_override,
        yes,
        confirm_server,
        false,
        None,
        interactive,
        io,
    )
    .await
}

/// Extended [`execute_approve_with_io`] exposing `--no-auto-renew` and `--add-to-subpens`
/// for deterministic CLI approval tests (`#4393`, `#4402`, `#4433`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_approve_with_options_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: String,
    verify_code: Option<String>,
    invite_id: Option<String>,
    device: Option<String>,
    handle_override: Option<String>,
    yes: bool,
    confirm_server: bool,
    no_auto_renew: bool,
    add_to_subpens: Option<String>,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        allow_insecure_http,
        config: load_config(state_dir, allow_insecure_http).unwrap_or_default(),
    };
    run_approve_with_io(
        &ctx,
        pen,
        verify_code,
        invite_id,
        device,
        handle_override,
        yes,
        confirm_server,
        no_auto_renew,
        add_to_subpens,
        interactive,
        io,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_approve_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    pen: String,
    verify_code: Option<String>,
    invite_id: Option<String>,
    device: Option<String>,
    handle_override: Option<String>,
    yes: bool,
    confirm_server: bool,
    no_auto_renew: bool,
    add_to_subpens_csv: Option<String>,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let interactive_flow = interactive && !yes;

    let (mut selected, prompted_sas_warning) = select_pending_approval(
        &mut store,
        &keychain,
        &pen,
        verify_code.as_deref(),
        invite_id.as_deref(),
        device.as_deref(),
        handle_override.as_deref(),
        interactive_flow,
        yes,
        ctx.allow_insecure_http,
        io,
    )
    .await?;

    if selected.device_name_collision {
        bail!(
            "member '{}' already has an active device named '{}' in pen '{}'; have the joiner re-run with a different --device-name (submission remains pending)",
            sanitize_cli_display(&selected.handle),
            sanitize_cli_display(&selected.device_name),
            sanitize_cli_display(&selected.pen_slug),
        );
    }

    if selected.handle_collision {
        if interactive_flow {
            io.write_prompt(&format!(
                "Handle '{}' is already taken in this pen.\n\
                 If '{}' is adding another device, press Enter to cancel and have them run `hogman device add`.\n",
                sanitize_cli_display(&selected.submitted_handle),
                sanitize_cli_display(&selected.submitted_handle),
            ))?;
            loop {
                io.write_prompt(
                    "Enter an alternate handle for this new member (or press Enter to cancel and keep pending): ",
                )?;
                let Some(line) = io.read_line()? else {
                    bail!("approval canceled; pending invite submission remains available");
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    bail!("approval canceled; pending invite submission remains available");
                }
                match selected.apply_handle_override(trimmed) {
                    Ok(()) => break,
                    Err(err) => io.write_prompt(&format!("Invalid handle: {err}\n"))?,
                }
            }
        } else {
            bail!(
                "handle '{}' is already taken in pen '{}'; re-run with --handle <distinct-handle> for a new member, or have '{}' run `hogman device add` to add another device (submission remains pending)",
                selected.submitted_handle,
                selected.pen_slug,
                selected.submitted_handle,
            );
        }
    }

    let membership_kind = selected.membership_label();
    let role_label = if selected.approved_is_host {
        "SERVER"
    } else {
        "PERSONAL DEVICE"
    };

    if !ctx.json {
        let use_color = style::stdout_color(ctx.json);
        let mut summary = String::new();
        summary.push('\n');
        summary.push_str(&format!(
            "Pending device approval for pen '{}':\n",
            style::pen_name(&sanitize_cli_display(&selected.pen_slug), use_color)
        ));
        if let Some(warning) = selected.stolen_device_warning() {
            summary.push_str(&format!(
                "  {}\n",
                style::warn(&format!("WARNING: {warning}"), use_color)
            ));
        }
        summary.push_str(&format!(
            "  Assigned handle: {}\n",
            sanitize_cli_display(&selected.handle)
        ));
        if !selected.is_device_add
            && selected.submitted_handle != selected.handle
            && selected.pinned_handle.is_none()
        {
            summary.push_str(&format!(
                "  Requested:       {} (overridden)\n",
                sanitize_cli_display(&selected.submitted_handle)
            ));
        }
        summary.push_str(&format!(
            "  Device name:     {}\n",
            sanitize_cli_display(&format_device_name_for_render(
                &selected.device_name,
                &selected.submitter_device_pubkey
            ))
        ));
        summary.push_str(&format!("  Membership:      {membership_kind}\n"));
        summary.push_str(&format!("  Role:            {role_label}\n"));
        summary.push_str(&format!(
            "  Fingerprint:     {}\n",
            selected.submitter_fingerprint
        ));
        if selected.is_door_vouched {
            let via = selected
                .requester_device_name
                .as_deref()
                .map(sanitize_cli_display)
                .unwrap_or_else(|| "member device".to_owned());
            summary.push_str(&format!(
                "  Vouched via:     {} (SAS verified over member's Timed Door)\n",
                style::ok(&via, use_color)
            ));
        } else {
            summary.push_str(&format!(
                "  Verify code:     {}\n",
                style::code(&selected.verify_code_formatted, use_color)
            ));
            if !prompted_sas_warning {
                summary.push_str(&format!("  {SAS_VERIFY_CODE_WARNING}\n"));
            }
        }
        io.write_prompt(&summary)?;
    }

    if !yes {
        if !interactive {
            bail!(
                "non-interactive approval requires --yes (and --confirm-server when approving a SERVER request)"
            );
        }
        confirm_approval_interactive_io(&selected, io)?;
    } else if selected.approved_is_host && !confirm_server {
        bail!(
            "refusing non-interactive SERVER approval for '{}' without --confirm-server",
            selected.handle
        );
    }

    // Explicit Sub-Pen enrollment for `--for <handle>` devices (NEVER implicit per #4433 #2!).
    let add_to_subpens = resolve_explicit_approve_subpens(
        &store,
        &selected,
        add_to_subpens_csv.as_deref(),
        interactive_flow,
        io,
    )?;

    let commit_opts = ApproveCommitOptions {
        add_to_subpens,
        no_auto_renew,
    };
    let out = commit_approve_invite_with_options(
        &mut store,
        &keychain,
        &selected,
        &commit_opts,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&out)?))?;
    } else {
        io.write_output(&format!(
            "Approved {role_label} '{}' ({}, {}) for pen '{}' (seq={}, gmk_epoch={}, wrap={} B, dir_seq={}).\n",
            sanitize_cli_display(&out.handle),
            sanitize_cli_display(&format_device_name_for_render(
                &out.device_name,
                &out.approved_device_pubkey
            )),
            out.approved_device_pubkey.to_hex(),
            sanitize_cli_display(&out.pen_slug),
            out.entry_seq,
            out.gmk_epoch,
            out.wrapped_gmk_bytes,
            out.directory_seq,
        ))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn select_pending_approval<IO: ApprovePromptIo>(
    store: &mut ClientStore,
    keychain: &LocalFileKeychain,
    pen: &str,
    verify_code: Option<&str>,
    invite_id: Option<&str>,
    device: Option<&str>,
    handle_override: Option<&str>,
    interactive_flow: bool,
    yes: bool,
    allow_insecure_http: bool,
    io: &mut IO,
) -> anyhow::Result<(PreparedApproveInvite, bool)> {
    let parsed_device = device.map(parse_device_selector).transpose()?;

    if yes && verify_code.is_none() && parsed_device.is_none() {
        bail!(
            "non-interactive --yes requires either the 6-digit verify code or --device <pubkey/fingerprint> to verify the joining device"
        );
    }

    if let Some(inv_hex) = invite_id {
        let prepared = prepare_approve_invite_with_options(
            store,
            keychain,
            pen,
            inv_hex,
            handle_override,
            false,
            interactive_flow,
            allow_insecure_http,
        )
        .await?;
        if let Some(dev_hex) = parsed_device.as_deref() {
            verify_device_matches(&prepared, dev_hex)?;
        }
        if let Some(raw_code) = verify_code {
            verify_entered_code_for_invite(&prepared, raw_code)?;
            return Ok((prepared, false));
        }
        if parsed_device.is_some() {
            if !interactive_flow && !yes {
                bail!(
                    "non-interactive approval requires --yes (and --confirm-server when approving a SERVER request)"
                );
            }
            return Ok((prepared, false));
        }
        if interactive_flow {
            verify_selected_code_interactive_io(&prepared, io)?;
            return Ok((prepared, true));
        }
        bail!(
            "non-interactive approval requires --yes together with either the 6-digit verify code or --device <pubkey/fingerprint> (and --confirm-server when approving a SERVER request)"
        );
    }

    let candidates =
        list_verified_pending_approvals(store, keychain, pen, allow_insecure_http).await?;

    let (mut chosen, prompted_sas_warning) = if let Some(raw_code) = verify_code {
        let matched = match_candidate_by_verify_code(candidates, raw_code)?;
        if let Some(dev_hex) = parsed_device.as_deref() {
            verify_device_matches(&matched, dev_hex)?;
        }
        (matched, false)
    } else if let Some(dev_hex) = parsed_device.as_deref() {
        (match_candidate_by_device(candidates, dev_hex)?, false)
    } else {
        if !interactive_flow {
            bail!(
                "pass a 6-digit verify code or --device <pubkey/fingerprint> in non-interactive mode"
            );
        }
        (select_candidate_interactive_io(pen, candidates, io)?, true)
    };

    if let Some(raw_override) = handle_override {
        chosen.apply_handle_override(raw_override)?;
    }

    Ok((chosen, prompted_sas_warning))
}

/// Validates and normalizes a `--device` pubkey or prefix fingerprint selector:
/// strictly `16..=64` ASCII hex characters (case-insensitive), normalized to lowercase.
pub(super) fn parse_device_selector(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if !(16..=64).contains(&trimmed.len()) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!(
            "invalid --device selector: expected a 64-hex Ed25519 public key or 16..=64 hex prefix fingerprint"
        );
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Verifies that `prepared.submitter_device_pubkey` matches the normalized lowercase hex
/// `--device` selector (full 64-hex key or `16..=64`-hex prefix).
pub(super) fn verify_device_matches(
    prepared: &PreparedApproveInvite,
    normalized_device_hex: &str,
) -> anyhow::Result<()> {
    let actual_hex = prepared.submitter_device_pubkey.to_hex();
    if !actual_hex.starts_with(normalized_device_hex) {
        bail!(
            "--device selector does not match pending invite {} device {} ({})",
            invite_id_prefix(&prepared.invite_id_hex),
            prepared.submitter_fingerprint,
            actual_hex,
        );
    }
    Ok(())
}

pub(super) fn match_candidate_by_device(
    candidates: Vec<PreparedApproveInvite>,
    normalized_device_hex: &str,
) -> anyhow::Result<PreparedApproveInvite> {
    let mut matches: Vec<PreparedApproveInvite> = candidates
        .into_iter()
        .filter(|c| {
            c.submitter_device_pubkey
                .to_hex()
                .starts_with(normalized_device_hex)
        })
        .collect();
    match matches.len() {
        0 => bail!("no pending invite submission matches --device selector"),
        1 => {
            let matched = matches.remove(0);
            if let Some(ref reason) = matched.unapprovable_reason {
                bail!(
                    "cannot approve pending invite {} for '{}': {reason}",
                    invite_id_prefix(&matched.invite_id_hex),
                    sanitize_cli_display(&matched.handle),
                );
            }
            Ok(matched)
        }
        _ => bail!(
            "multiple pending invites match --device prefix; pass the full 64-hex pubkey or disambiguate with --invite-id"
        ),
    }
}

fn invite_id_prefix(invite_id_hex: &str) -> &str {
    &invite_id_hex[..12.min(invite_id_hex.len())]
}

fn format_pending_candidate_line(cand: &PreparedApproveInvite) -> String {
    let role = if cand.approved_is_host {
        "SERVER"
    } else {
        "personal"
    };
    let mut notes = String::new();
    if cand.is_door_vouched {
        let req = cand
            .requester_device_name
            .as_deref()
            .map(sanitize_cli_display)
            .unwrap_or_else(|| "device".to_owned());
        notes.push_str(&format!(" [DOOR-VOUCHED via {req}]"));
    } else if cand.is_device_add {
        let req = cand
            .requester_device_name
            .as_deref()
            .map(sanitize_cli_display)
            .unwrap_or_else(|| "device".to_owned());
        notes.push_str(&format!(" [DEVICE-ADD via {req}]"));
    }
    if cand.handle_collision {
        notes.push_str(" [HANDLE TAKEN]");
    }
    if cand.device_name_collision {
        notes.push_str(" [DEVICE NAME TAKEN]");
    }
    if let Some(ref reason) = cand.unapprovable_reason {
        notes.push_str(&format!(
            " [NOT APPROVABLE: {}]",
            sanitize_cli_display(reason)
        ));
    }
    format!(
        "  - handle={}{notes} | device={} | role={role} | invite={}\n",
        sanitize_cli_display(&cand.handle),
        sanitize_cli_display(&format_device_name_for_render(
            &cand.device_name,
            &cand.submitter_device_pubkey
        )),
        invite_id_prefix(&cand.invite_id_hex),
    )
}

fn verify_entered_code_for_invite(
    prepared: &PreparedApproveInvite,
    raw_code: &str,
) -> anyhow::Result<()> {
    let parsed = parse_verify_code(raw_code)?;
    if parsed != prepared.verify_code {
        bail!(
            "verify code {} does not match pending invite {}",
            format_verify_code(parsed),
            invite_id_prefix(&prepared.invite_id_hex),
        );
    }
    Ok(())
}

/// Interactive pending-invite list + 6-digit SAS code prompt.
///
/// Strictly NEVER prints the expected 6-digit verify code; the owner must read it
/// out-of-band from the joining device and type it to select the matching submission.
pub(super) fn select_candidate_interactive_io<IO: ApprovePromptIo>(
    pen: &str,
    candidates: Vec<PreparedApproveInvite>,
    io: &mut IO,
) -> anyhow::Result<PreparedApproveInvite> {
    if candidates.is_empty() {
        bail!("no pending submitted invites found for pen '{pen}'");
    }

    let mut listing = format!(
        "Pending submitted invites for pen '{}':\n",
        sanitize_cli_display(pen)
    );
    for cand in &candidates {
        listing.push_str(&format_pending_candidate_line(cand));
    }
    if candidates.iter().all(|c| c.unapprovable_reason.is_some()) {
        io.write_prompt(&listing)?;
        bail!(
            "no approvable pending invite submissions found for pen '{}' (see non-approvable submissions listed above)",
            sanitize_cli_display(pen)
        );
    }
    let approvable_count = candidates
        .iter()
        .filter(|c| c.unapprovable_reason.is_none())
        .count();
    let door_vouched_only = candidates
        .iter()
        .filter(|c| c.unapprovable_reason.is_none())
        .all(|c| c.is_door_vouched);
    if approvable_count == 1 && door_vouched_only {
        io.write_prompt(&listing)?;
        let idx = candidates
            .iter()
            .position(|c| c.unapprovable_reason.is_none())
            .expect("one approvable candidate");
        return Ok(candidates.into_iter().nth(idx).expect("checked index"));
    }
    if door_vouched_only && approvable_count > 1 {
        io.write_prompt(&listing)?;
        bail!(
            "multiple door-vouched device-add requests are pending for pen '{}'; pass --invite-id <hex> to select one",
            sanitize_cli_display(pen)
        );
    }
    let approvable_count = candidates
        .iter()
        .filter(|c| c.unapprovable_reason.is_none())
        .count();
    let door_vouched_only = candidates
        .iter()
        .filter(|c| c.unapprovable_reason.is_none())
        .all(|c| c.is_door_vouched);
    if approvable_count == 1 && door_vouched_only {
        io.write_prompt(&listing)?;
        let idx = candidates
            .iter()
            .position(|c| c.unapprovable_reason.is_none())
            .expect("one approvable candidate");
        return Ok(candidates.into_iter().nth(idx).expect("checked index"));
    }
    if door_vouched_only && approvable_count > 1 {
        io.write_prompt(&listing)?;
        bail!(
            "multiple door-vouched device-add requests are pending for pen '{}'; pass --invite-id <hex> to select one",
            sanitize_cli_display(pen)
        );
    }
    listing.push_str(&format!("  {SAS_VERIFY_CODE_WARNING}\n"));
    io.write_prompt(&listing)?;
    io.write_prompt(VERIFY_CODE_PROMPT)?;

    let Some(line) = io.read_line()? else {
        bail!("approval canceled (EOF)");
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        bail!("approval canceled (no verify code entered)");
    }
    match_candidate_by_verify_code(candidates, trimmed)
}

/// Interactive 6-digit SAS code prompt when `--invite-id` was provided without positional `CODE`.
///
/// Strictly NEVER prints the expected 6-digit verify code before the owner enters it.
pub(super) fn verify_selected_code_interactive_io<IO: ApprovePromptIo>(
    prepared: &PreparedApproveInvite,
    io: &mut IO,
) -> anyhow::Result<()> {
    if prepared.is_door_vouched {
        // Member-opened Timed Door already completed commit-then-reveal 6-digit SAS pairing
        // and sealed `DoorDeviceAddPayload` under `owner_ek` (`D-98`, `#4795`).
        return Ok(());
    }
    let mut listing = format!(
        "Pending submitted invite for pen '{}':\n",
        sanitize_cli_display(&prepared.pen_slug)
    );
    listing.push_str(&format_pending_candidate_line(prepared));
    listing.push_str(&format!("  {SAS_VERIFY_CODE_WARNING}\n"));
    io.write_prompt(&listing)?;
    io.write_prompt(VERIFY_CODE_PROMPT)?;

    let Some(line) = io.read_line()? else {
        bail!("approval canceled (EOF)");
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        bail!("approval canceled (no verify code entered)");
    }
    verify_entered_code_for_invite(prepared, trimmed)
}

/// Interactive final approval confirmation:
/// - For `SERVER` requests (`approved_is_host == true`): requires exact case-sensitive `SERVER`.
/// - For personal devices (`approved_is_host == false`): accepts `y` or `yes` (case-insensitive).
pub(super) fn confirm_approval_interactive_io<IO: ApprovePromptIo>(
    selected: &PreparedApproveInvite,
    io: &mut IO,
) -> anyhow::Result<()> {
    if selected.approved_is_host {
        let prompt = format!(
            "Type SERVER to approve server access for '{}' ({}) and grant certificates for *.{} for 90 days [anything else cancels]: ",
            sanitize_cli_display(&selected.handle),
            sanitize_cli_display(&format_device_name_for_render(
                &selected.device_name,
                &selected.submitter_device_pubkey
            )),
            sanitize_cli_display(&selected.pen_apex),
        );
        io.write_prompt(&prompt)?;
        let Some(line) = io.read_line()? else {
            bail!("approval canceled by owner (must type SERVER to approve server access)");
        };
        if line.trim() != "SERVER" {
            bail!("approval canceled by owner (must type SERVER to approve server access)");
        }
        Ok(())
    } else {
        io.write_prompt("Approve this device? [y/N]: ")?;
        let Some(line) = io.read_line()? else {
            bail!("approval canceled by owner");
        };
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
            Ok(())
        } else {
            bail!("approval canceled by owner");
        }
    }
}

fn resolve_explicit_approve_subpens<IO: ApprovePromptIo>(
    store: &ClientStore,
    selected: &PreparedApproveInvite,
    add_to_subpens_csv: Option<&str>,
    interactive_flow: bool,
    io: &mut IO,
) -> anyhow::Result<Vec<SubPenId>> {
    if let Some(csv) = add_to_subpens_csv {
        if !selected.is_additional_device {
            bail!(
                "--add-to-subpens is only valid when approving an additional device for an existing member"
            );
        }
        let requested: Vec<&str> = csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if requested.is_empty() {
            bail!("--add-to-subpens must list at least one Sub-Pen slug");
        }
        let rec = resolve_pen(store, &selected.pen_slug)?;
        let dir = rec.directory.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "local directory snapshot missing for pen '{}'; run `hogman sync` first",
                selected.pen_slug
            )
        })?;
        let mut out = Vec::with_capacity(requested.len());
        for slug in requested {
            let sp_id = selected
                .existing_handle_subpens
                .iter()
                .find_map(|(id, s)| (s == slug).then_some(*id))
                .or_else(|| {
                    dir.subpens
                        .iter()
                        .find_map(|(id, sp)| (sp.slug == slug).then_some(*id))
                })
                .ok_or_else(|| {
                    anyhow::anyhow!("Sub-Pen '{slug}' not found in pen '{}'", selected.pen_slug)
                })?;
            if !out.contains(&sp_id) {
                out.push(sp_id);
            }
        }
        return Ok(out);
    }

    if interactive_flow
        && selected.is_additional_device
        && !selected.is_device_add
        && !selected.existing_handle_subpens.is_empty()
    {
        let names: Vec<String> = selected
            .existing_handle_subpens
            .iter()
            .map(|(_, slug)| sanitize_cli_display(slug))
            .collect();
        io.write_prompt(&format!(
            "also add to Sub-Pens: {}? [y/N]: ",
            names.join(", ")
        ))?;
        if let Some(line) = io.read_line()? {
            let trimmed = line.trim();
            if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
                return Ok(selected
                    .existing_handle_subpens
                    .iter()
                    .map(|(id, _)| *id)
                    .collect());
            }
        }
    }

    Ok(Vec::new())
}

pub(super) fn match_candidate_by_verify_code(
    candidates: Vec<PreparedApproveInvite>,
    raw_code: &str,
) -> anyhow::Result<PreparedApproveInvite> {
    let target = parse_verify_code(raw_code)?;
    let formatted = format_verify_code(target);
    let mut matches: Vec<PreparedApproveInvite> = candidates
        .into_iter()
        .filter(|c| c.verify_code == target)
        .collect();
    match matches.len() {
        0 => bail!("no pending invite submission matches verify code {formatted}"),
        1 => {
            let matched = matches.remove(0);
            if let Some(ref reason) = matched.unapprovable_reason {
                bail!(
                    "cannot approve pending invite {} for '{}': {reason}",
                    invite_id_prefix(&matched.invite_id_hex),
                    sanitize_cli_display(&matched.handle),
                );
            }
            Ok(matched)
        }
        _ => {
            bail!("multiple pending invites match code {formatted}; disambiguate with --invite-id")
        }
    }
}
